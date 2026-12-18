//! Device keys, signer files and the agent environment (Requirements 7, 13).
//!
//! - **Device keys.** [`current_signer`] loads this OS user's Device_Key for
//!   the Repository's algorithm binding from a [`KeyStore`], normally
//!   [`KeyStore::device_default`], creating it silently on first use and
//!   printing its Key_ID once (Requirements 7.1 to 7.7). The CLI never reads
//!   the Signing_Tool's key directory or its variable (Requirements 17.3 to
//!   17.5).
//! - **Agent runs.** With both [`AGENT_RUN_VAR`] and [`AGENT_KEY_VAR`] set,
//!   the signer is the Agent_Key, accepted only when the run's Delegation in
//!   `.sor/runs/<Run_ID hex>/delegation` verifies under a device key in
//!   `.sor/signers/`, is for this run, a local workload and this Repository,
//!   names this key, and covers the current time (Requirements 13.6, 13.7;
//!   M1 Requirement 11.18). Exactly one of the two set is
//!   [`CliError::AgentEnv`].
//! - **Signer files.** [`ensure_signer_file`] writes `.sor/signers/<Key_ID
//!   hex>` before a signer's first Operation (Requirements 5.9, 7.8).
//!
//! Key text is read into a `Zeroizing` buffer, and no error, notice or
//! `Debug` output holds key bytes or Secret_Key_Text (Requirement 7.9).

use std::ffi::OsString;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::path::{Component, Path, PathBuf};

use pqvcs_kernel::crypto::{
    default_composite_algorithm, KeyId, KeyPair, Profile, PublicKey, SecretKey, SigAlgorithm,
};
use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::identity::verify_delegation;
use pqvcs_kernel::record::{DelegationRecord, PublicKeyFile, SignedRecord, StoredRecord};
use pqvcs_kernel::KernelError;
use pqvcs_keystore::file::{DEVICE_KEY_DIR_NAME, DEVICE_KEY_DIR_VAR};
use pqvcs_keystore::{device_entry_name, Created, KeyStore, KeyStoreError};
use zeroize::{Zeroize, Zeroizing};

use crate::display::escape;
#[cfg(not(windows))]
use crate::display::shell_quote;
use crate::error::CliError;
use crate::repo::{flush_dir, Repo};

/// The environment variable that holds the Agent_Run's Run_ID, in hex.
pub const AGENT_RUN_VAR: &str = "ORD_AGENT_RUN";
/// The environment variable that holds the Agent_Key as Secret_Key_Text.
pub const AGENT_KEY_VAR: &str = "ORD_AGENT_KEY";
/// The workload ID prefix of every Delegation `ord agent` signs (Requirement 13.2).
pub const LOCAL_WORKLOAD_PREFIX: &[u8] = b"local:";

/// Largest signer file read. A composite public key file is about 2.7 KB.
const MAX_SIGNER_FILE_LEN: u64 = 16 * 1024;
/// Largest Delegation file read. A composite Delegation is about 6 KB.
const MAX_DELEGATION_FILE_LEN: u64 = 64 * 1024;

/// The key this process signs Operations with.
#[derive(Debug)]
pub enum Signer {
    /// This OS user's Device_Key.
    Device(KeyPair),
    /// An Agent_Key, authorized by its run's Delegation.
    Agent {
        /// The Agent_Key.
        key: KeyPair,
        /// The run's Delegation, as stored.
        delegation: SignedRecord<DelegationRecord>,
        /// The Delegation's Entry_ID under the Repository's Hash_Algorithm.
        delegation_id: Vec<u8>,
        /// The Run_ID.
        run: [u8; 16],
    },
}

impl Signer {
    /// The key pair that signs.
    pub fn key(&self) -> &KeyPair {
        match self {
            Self::Device(key) | Self::Agent { key, .. } => key,
        }
    }
}

/// The signer for this process: the Agent_Key when [`AGENT_RUN_VAR`] and
/// [`AGENT_KEY_VAR`] are both set, else the Device_Key from `store`, created
/// if missing. `now` is the current time in milliseconds since the Unix epoch.
pub fn current_signer(repo: &Repo, store: &KeyStore, now: u64) -> Result<Signer, CliError> {
    signer_from(
        repo,
        store,
        now,
        |name| std::env::var_os(name),
        &mut io::stderr(),
    )
}

/// [`current_signer`], reading variables through `env` and writing the
/// one-time device key notice to `notice`. An empty variable counts as unset.
fn signer_from(
    repo: &Repo,
    store: &KeyStore,
    now: u64,
    env: impl Fn(&str) -> Option<OsString>,
    notice: &mut dyn Write,
) -> Result<Signer, CliError> {
    let run = env(AGENT_RUN_VAR).filter(|v| !v.is_empty());
    // Into a clearing buffer at once, before anything can fail.
    let key = env(AGENT_KEY_VAR)
        .filter(|v| !v.is_empty())
        .map(secret_string);
    match (run, key) {
        (None, None) => device_signer(repo, store, notice),
        (Some(run), Some(key)) => agent_signer(repo, now, &run, key?),
        (Some(_), None) => Err(CliError::AgentEnv(
            "ORD_AGENT_RUN is set but ORD_AGENT_KEY is not",
        )),
        (None, Some(_)) => Err(CliError::AgentEnv(
            "ORD_AGENT_KEY is set but ORD_AGENT_RUN is not",
        )),
    }
}

/// Moves a variable's value into a buffer cleared on drop, clearing it too
/// when it isn't valid text.
fn secret_string(value: OsString) -> Result<Zeroizing<String>, CliError> {
    value.into_string().map(Zeroizing::new).map_err(|value| {
        value.into_encoded_bytes().zeroize();
        CliError::AgentEnv("ORD_AGENT_KEY is not a valid secret key")
    })
}

/// The Device_Key's algorithm binding for `profile` in this build.
fn device_algorithm(profile: Profile) -> SigAlgorithm {
    match profile {
        Profile::Default => default_composite_algorithm(),
        Profile::Strict => SigAlgorithm::MlDsa87,
    }
}

/// Loads or creates the Device_Key (Requirements 7.1, 7.5) and prints
/// `Created device key <Key_ID> (stored in <directory>)` to `notice` when
/// it is new.
pub fn device_signer(
    repo: &Repo,
    store: &KeyStore,
    notice: &mut dyn Write,
) -> Result<Signer, CliError> {
    ensure_key_store_outside_repo(repo.root(), store)?;
    let profile = repo.config().profile;
    let alg = device_algorithm(profile);
    let entry = device_entry_name(alg);
    let (secret, created) = store.load_or_create(entry, profile)?;
    if secret.alg() != alg {
        // The entry name fixes the binding; a key bound otherwise is not this entry's.
        return Err(KeyStoreError::Damaged {
            entry: entry.to_owned(),
        }
        .into());
    }
    let key = secret.key_pair()?;
    if created == Created::New {
        // Best effort: a closed stderr must not stop the command.
        let _ = writeln!(
            notice,
            "Created device key {} (stored in {})",
            hex::encode(key.key_id().as_bytes()),
            store.describe()
        );
    }
    Ok(Signer::Device(key))
}

/// Loads the Device_Key when its entry already exists, without creating one.
/// Agent-mode dead-run recovery uses this so a scoped empty key store cannot
/// mint a substitute device identity (Requirement 13.10).
pub fn existing_device_signer(repo: &Repo, store: &KeyStore) -> Result<Option<Signer>, CliError> {
    ensure_key_store_outside_repo(repo.root(), store)?;
    let profile = repo.config().profile;
    let alg = device_algorithm(profile);
    let entry = device_entry_name(alg);
    let Some(secret) = store.load(entry)? else {
        return Ok(None);
    };
    if secret.alg() != alg {
        // The entry name fixes the binding; a key bound otherwise is not this entry's.
        return Err(KeyStoreError::Damaged {
            entry: entry.to_owned(),
        }
        .into());
    }
    store.confirm_durability(entry)?;
    let key = secret.key_pair()?;
    Ok(Some(Signer::Device(key)))
}

/// The Agent_Key, checked against its run's Delegation (Requirement 13.7).
fn agent_signer(
    repo: &Repo,
    now: u64,
    run: &OsString,
    key_text: Zeroizing<String>,
) -> Result<Signer, CliError> {
    let run = parse_run(run).ok_or(CliError::AgentEnv(
        "ORD_AGENT_RUN is not a 32-digit hex Run_ID",
    ))?;
    // The kernel's messages never echo key text, but none is needed here.
    let bad_key = |_| CliError::AgentEnv("ORD_AGENT_KEY is not a valid secret key");
    let key = SecretKey::from_text(&key_text)
        .and_then(|secret| secret.key_pair())
        .map_err(bad_key)?;
    drop(key_text);

    let config = repo.config();
    let delegation = read_delegation(repo, &run)?;
    let delegator = delegation
        .decode_record()
        .map_err(KernelError::from)?
        .delegator;
    let delegator_key = read_signer(repo, &delegator)?.ok_or(CliError::AgentEnv(
        "the run's delegation names a device key with no signer file",
    ))?;
    let record = verify_delegation(&delegation, config.profile, &delegator_key)?;
    // A Delegation covers only its own run and workload (M1 Requirement 11.18).
    if record.agent_run != run {
        return Err(CliError::AgentEnv(
            "the delegation is for another agent run",
        ));
    }
    if !record.workload.starts_with(LOCAL_WORKLOAD_PREFIX) {
        return Err(CliError::AgentEnv(
            "the delegation is not for a local workload",
        ));
    }
    if !record
        .scopes
        .iter()
        .any(|s| s.repository == config.repository)
    {
        return Err(CliError::AgentEnv(
            "the delegation is for another repository",
        ));
    }
    if key.key_id() != record.agent_public_key.key_id() {
        return Err(CliError::AgentEnv(
            "ORD_AGENT_KEY is not the agent key of the run's delegation",
        ));
    }
    if now < record.not_before || now >= record.expiry {
        return Err(CliError::AgentWindow);
    }
    let delegation_id = delegation.entry_id(config.hash);
    Ok(Signer::Agent {
        key,
        delegation,
        delegation_id,
        run,
    })
}

/// A Run_ID from exactly 32 hex digits.
fn parse_run(value: &OsString) -> Option<[u8; 16]> {
    let text = value.to_str().filter(|t| t.len() == 32)?;
    let mut run = [0u8; 16];
    hex::decode_to_slice(text, &mut run).ok()?;
    Some(run)
}

/// `.sor/signers/<Key_ID hex>`.
pub fn signer_path(repo: &Repo, id: &KeyId) -> PathBuf {
    repo.dir().join("signers").join(hex::encode(id.as_bytes()))
}

/// `.sor/runs/<Run_ID hex>/delegation`.
pub fn delegation_path(repo: &Repo, run: &[u8; 16]) -> PathBuf {
    repo.dir()
        .join("runs")
        .join(hex::encode(run))
        .join("delegation")
}

/// Reads the run's Delegation. [`CliError::UnknownRun`] if it has none.
pub(crate) fn read_delegation(
    repo: &Repo,
    run: &[u8; 16],
) -> Result<SignedRecord<DelegationRecord>, CliError> {
    let path = delegation_path(repo, run);
    let bytes = match read_bounded(&path, MAX_DELEGATION_FILE_LEN) {
        Ok(bytes) => bytes,
        Err(e) if e.kind() == io::ErrorKind::NotFound => {
            return Err(CliError::UnknownRun(hex::encode(run)))
        }
        Err(source) => return Err(io_err(&path, source)),
    };
    let stored = StoredRecord::decode(&bytes).map_err(KernelError::from)?;
    Ok(stored.to_signed().map_err(KernelError::from)?)
}

/// Reads a signer's public key file, or `None` if it has none. A file that
/// doesn't decode, or holds a key with another Key_ID, is corrupt.
pub(crate) fn read_signer(repo: &Repo, id: &KeyId) -> Result<Option<PublicKey>, CliError> {
    let path = signer_path(repo, id);
    let bytes = match read_bounded(&path, MAX_SIGNER_FILE_LEN) {
        Ok(bytes) => bytes,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(source) => return Err(io_err(&path, source)),
    };
    match PublicKeyFile::decode(&bytes) {
        Ok(file) if file.key.key_id() == *id => Ok(Some(file.key)),
        _ => Err(corrupt_signer(&path)),
    }
}

/// Makes sure `.sor/signers/<Key_ID hex>` holds `key` (Requirements 5.9, 7.8).
///
/// A new file is created with `create_new`, written, flushed with
/// `sync_all`, and its directory flushed, before this returns. An existing
/// file must hold exactly this key's `pqvcs/publickey/v1` bytes; anything else
/// is a corrupt signer file, and the file is left as it is.
pub fn ensure_signer_file(repo: &Repo, key: &PublicKey) -> Result<(), CliError> {
    let path = signer_path(repo, &key.key_id());
    let bytes = PublicKeyFile { key: key.clone() }.encode()?;
    match OpenOptions::new().write(true).create_new(true).open(&path) {
        Ok(mut file) => {
            if let Err(source) = file.write_all(&bytes).and_then(|()| file.sync_all()) {
                drop(file);
                // Ours, and no Operation names it yet.
                let _ = fs::remove_file(&path);
                return Err(io_err(&path, source));
            }
            match path.parent() {
                Some(dir) => flush_dir(dir),
                None => Ok(()),
            }
        }
        Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {
            // shortcut: a crash between create_new and sync_all can leave a
            // short file here, reported as corrupt; no Operation names it, so
            // completing it would be safe if that ever happens in practice.
            match read_bounded(&path, MAX_SIGNER_FILE_LEN) {
                Ok(existing) if existing == bytes => Ok(()),
                Ok(_) => Err(corrupt_signer(&path)),
                Err(source) => Err(io_err(&path, source)),
            }
        }
        Err(source) => Err(io_err(&path, source)),
    }
}

/// Publishes run `run`'s Delegation (Requirements 5.9, 13.2): first the
/// delegator's signer file through [`ensure_signer_file`], then the new
/// `.sor/runs/<Run_ID hex>/delegation`, each flushed with its directory. A
/// Delegation file therefore never exists without the signer file it verifies
/// under, even in a repository where the delegator has recorded nothing yet.
///
/// [`KernelError::InvalidParams`] when `delegator` isn't the Delegation's
/// delegator, with nothing written. The run directory must not exist.
pub fn publish_delegation(
    repo: &Repo,
    run: &[u8; 16],
    delegation: &SignedRecord<DelegationRecord>,
    delegator: &PublicKey,
) -> Result<(), CliError> {
    let record = delegation.decode_record().map_err(KernelError::from)?;
    if record.delegator != delegator.key_id() {
        return Err(KernelError::InvalidParams("the key is not the delegation's delegator").into());
    }
    ensure_signer_file(repo, delegator)?;
    let bytes = StoredRecord::from_signed(delegation).encode()?;
    let runs = repo.dir().join("runs");
    let dir = runs.join(hex::encode(run));
    fs::create_dir(&dir).map_err(|e| io_err(&dir, e))?;
    flush_dir(&runs)?;
    let path = delegation_path(repo, run);
    let mut file = File::create_new(&path).map_err(|e| io_err(&path, e))?;
    file.write_all(&bytes)
        .and_then(|()| file.sync_all())
        .map_err(|e| io_err(&path, e))?;
    flush_dir(&dir)
}

/// Reads at most `max` bytes of `path`; a longer file is `InvalidData`.
fn read_bounded(path: &Path, max: u64) -> io::Result<Vec<u8>> {
    let mut bytes = Vec::new();
    File::open(path)?
        .take(max.saturating_add(1))
        .read_to_end(&mut bytes)?;
    if u64::try_from(bytes.len()).map_or(true, |n| n > max) {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "file too long"));
    }
    Ok(bytes)
}

fn corrupt_signer(path: &Path) -> CliError {
    io_err(
        path,
        io::Error::new(
            io::ErrorKind::InvalidData,
            "corrupt signer file: it doesn't hold this signer's public key",
        ),
    )
}

/// Refuses to use `store` if it resolves inside `repo_root`.
///
/// The error carries display-escaped paths and a full copyable
/// `PQVCS_KEY_DIR` setting pointing to a safe platform default outside the
/// repository (or a placeholder when no platform default lies outside it).
pub fn ensure_key_store_outside_repo(repo_root: &Path, store: &KeyStore) -> Result<(), CliError> {
    let cwd = std::env::current_dir().map_err(|source| CliError::Io {
        path: PathBuf::from("<current directory>"),
        source,
    })?;
    ensure_key_store_outside_repo_in(repo_root, &cwd, store, |name| std::env::var_os(name))
}

fn ensure_key_store_outside_repo_in(
    repo_root: &Path,
    cwd: &Path,
    store: &KeyStore,
    env: impl Fn(&str) -> Option<OsString>,
) -> Result<(), CliError> {
    let resolved_root = resolve_path(repo_root, cwd)?;
    let resolved_store = resolve_path(store.dir(), cwd)?;
    if !path_starts_with(&resolved_store, &resolved_root) {
        return Ok(());
    }
    let safe_default = safe_default_outside(&resolved_root, cwd, &env)?;
    Err(key_store_in_wc_error(
        store.dir(),
        repo_root,
        safe_default.as_deref(),
    ))
}

/// Platform default key-store candidates (ignoring `PQVCS_KEY_DIR`), returning
/// the first one that resolves outside `resolved_root`.
fn safe_default_outside(
    resolved_root: &Path,
    cwd: &Path,
    env: &impl Fn(&str) -> Option<OsString>,
) -> Result<Option<PathBuf>, CliError> {
    let non_empty = |name: &str| env(name).filter(|v| !v.is_empty());
    let mut candidates = Vec::new();
    #[cfg(windows)]
    if let Some(base) = non_empty("LOCALAPPDATA") {
        candidates.push(PathBuf::from(base).join(DEVICE_KEY_DIR_NAME));
    }
    #[cfg(not(windows))]
    {
        if let Some(base) = non_empty("XDG_DATA_HOME") {
            candidates.push(PathBuf::from(base).join(DEVICE_KEY_DIR_NAME));
        }
        if let Some(home) = non_empty("HOME") {
            candidates.push(
                PathBuf::from(home)
                    .join(".local")
                    .join("share")
                    .join(DEVICE_KEY_DIR_NAME),
            );
        }
    }

    for candidate in candidates {
        let resolved = resolve_path(&candidate, cwd)?;
        if !path_starts_with(&resolved, resolved_root) {
            return Ok(Some(candidate));
        }
    }
    Ok(None)
}

fn escape_path(path: &Path) -> String {
    escape(path.as_os_str().as_encoded_bytes())
}

fn key_store_in_wc_error(
    key_dir: &Path,
    repo_root: &Path,
    safe_default: Option<&Path>,
) -> CliError {
    let guidance = match safe_default.and_then(env_setting_hint) {
        Some(hint) => format!("move any existing key files outside the repository and set {hint}"),
        None => format!(
            "set {DEVICE_KEY_DIR_VAR} to a private directory outside the repository (for example: {})",
            env_setting_placeholder()
        ),
    };
    CliError::KeyStoreInWorkingCopy {
        key_dir: escape_path(key_dir),
        repo_root: escape_path(repo_root),
        guidance,
    }
}

fn env_setting_hint(dir: &Path) -> Option<String> {
    let text = dir.to_str()?;
    if text.chars().any(char::is_control) {
        return None;
    }
    #[cfg(windows)]
    {
        Some(format!(
            "$env:{DEVICE_KEY_DIR_VAR} = '{}'",
            ps_single_quote(text)
        ))
    }
    #[cfg(not(windows))]
    {
        Some(format!("export {DEVICE_KEY_DIR_VAR}={}", shell_quote(text)))
    }
}

#[cfg(windows)]
fn ps_single_quote(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for ch in text.chars() {
        if matches!(ch, '\'' | '\u{2018}' | '\u{2019}' | '\u{201A}' | '\u{201B}') {
            out.push(ch);
            out.push(ch);
        } else {
            out.push(ch);
        }
    }
    out
}

fn env_setting_placeholder() -> &'static str {
    #[cfg(windows)]
    {
        "$env:PQVCS_KEY_DIR = 'C:\\path\\outside\\repo'"
    }
    #[cfg(not(windows))]
    {
        "export PQVCS_KEY_DIR=/path/outside/repo"
    }
}

/// Resolves `path` (relative to `base` if not absolute) by canonicalizing its
/// deepest existing ancestor and replaying any non-existent trailing components.
fn resolve_path(path: &Path, base: &Path) -> Result<PathBuf, CliError> {
    let abs = if path.is_absolute() {
        path.to_path_buf()
    } else {
        base.join(path)
    };
    let mut comps = abs.components();
    let mut tail = Vec::new();
    let mut resolved = loop {
        let cur = comps.as_path();
        match fs::canonicalize(cur) {
            Ok(canon) => break canon,
            Err(e)
                if matches!(
                    e.kind(),
                    io::ErrorKind::NotFound | io::ErrorKind::NotADirectory
                ) =>
            {
                let Some(comp) = comps.next_back() else {
                    return Ok(normalize_lexical(&abs));
                };
                tail.push(comp);
            }
            Err(source) => return Err(io_err(cur, source)),
        }
    };
    for comp in tail.into_iter().rev() {
        match comp {
            Component::CurDir => {}
            Component::ParentDir => {
                resolved.pop();
            }
            Component::Normal(part) => resolved.push(part),
            Component::RootDir | Component::Prefix(_) => {}
        }
    }
    Ok(resolved)
}

fn normalize_lexical(path: &Path) -> PathBuf {
    let mut out = PathBuf::new();
    for comp in path.components() {
        match comp {
            Component::CurDir => {}
            Component::ParentDir => {
                out.pop();
            }
            other => out.push(other.as_os_str()),
        }
    }
    out
}

fn path_starts_with(candidate: &Path, root: &Path) -> bool {
    #[cfg(windows)]
    {
        let mut c_iter = candidate.components();
        for r_comp in root.components() {
            let Some(c_comp) = c_iter.next() else {
                return false;
            };
            if c_comp.as_os_str().to_string_lossy().to_lowercase()
                != r_comp.as_os_str().to_string_lossy().to_lowercase()
            {
                return false;
            }
        }
        true
    }
    #[cfg(not(windows))]
    {
        candidate.starts_with(root)
    }
}

fn io_err(path: &Path, source: io::Error) -> CliError {
    CliError::Io {
        path: path.to_path_buf(),
        source,
    }
}

/// Signature-dependent tests: they generate, load and verify keys, so they
/// run in both builds (the `backend_tests` marker of issue #20).
#[cfg(test)]
mod backend_tests {
    use super::*;
    use pqvcs_kernel::error::DelegationError;
    use pqvcs_kernel::hash::HashAlgorithm;
    use pqvcs_kernel::record::{ActionType, DelegationScope};
    use pqvcs_keystore::file::{DEVICE_KEY_DIR_NAME, DEVICE_KEY_DIR_VAR};
    use std::sync::atomic::{AtomicU64, Ordering};

    static COUNTER: AtomicU64 = AtomicU64::new(0);

    /// A temporary directory, removed on drop (no `tempfile` crate is pinned).
    struct TestDir(PathBuf);

    impl TestDir {
        fn new() -> Self {
            let n = COUNTER.fetch_add(1, Ordering::Relaxed);
            let path = std::env::temp_dir().join(format!(
                "sor-keys-test-{}-{n}-{}",
                std::process::id(),
                hex::encode(pqvcs_kernel::history::ChangeId::random().unwrap().0)
            ));
            fs::create_dir_all(&path).unwrap();
            Self(path)
        }
    }

    impl Drop for TestDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    const NOT_BEFORE: u64 = 1_800_000_000_000;
    const EXPIRY: u64 = NOT_BEFORE + 8 * 3_600_000;
    const NOW: u64 = NOT_BEFORE + 1;
    const RUN: [u8; 16] = [7; 16];

    /// A repository, its key store and its Device_Key, with the device's signer file.
    struct Fixture {
        _dir: TestDir,
        repo: Repo,
        store: KeyStore,
        device: KeyPair,
    }

    fn fixture_with(profile: Profile) -> Fixture {
        let dir = TestDir::new();
        let root = dir.0.join("wc");
        fs::create_dir(&root).unwrap();
        let repo = Repo::init(&root, HashAlgorithm::Sha384, profile).unwrap();
        let store = KeyStore::file(dir.0.join("keys"));
        let device = match signer_from(&repo, &store, NOW, no_env, &mut Vec::new()).unwrap() {
            Signer::Device(key) => key,
            other => panic!("expected the device key, got {other:?}"),
        };
        ensure_signer_file(&repo, device.public()).unwrap();
        Fixture {
            _dir: dir,
            repo,
            store,
            device,
        }
    }

    fn fixture() -> Fixture {
        fixture_with(Profile::Default)
    }

    fn no_env(_: &str) -> Option<OsString> {
        None
    }

    /// An environment holding exactly `vars`.
    fn env_of(vars: &[(&str, &str)]) -> impl Fn(&str) -> Option<OsString> {
        let vars: Vec<(String, String)> = vars
            .iter()
            .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
            .collect();
        move |name| {
            vars.iter()
                .find(|(k, _)| k == name)
                .map(|(_, v)| OsString::from(v))
        }
    }

    /// A fresh Agent_Key and its Secret_Key_Text.
    fn agent_key(profile: Profile) -> (KeyPair, String) {
        let (pair, secret) = KeyPair::generate_exportable(profile).unwrap();
        (pair, secret.to_text().unwrap().as_str().to_owned())
    }

    /// The Delegation `ord agent` would sign for `agent` in `f.repo`.
    fn delegation(f: &Fixture, agent: &KeyPair) -> DelegationRecord {
        DelegationRecord {
            delegator: f.device.key_id(),
            agent_public_key: agent.public().clone(),
            workload: b"local:agent".to_vec(),
            agent_run: RUN.to_vec(),
            scopes: vec![DelegationScope {
                repository: f.repo.config().repository.to_vec(),
                patterns: vec![b"**".to_vec()],
                actions: vec![ActionType::Land],
            }],
            not_before: NOT_BEFORE,
            expiry: EXPIRY,
        }
    }

    /// Signs `record` with the device key and stores it as run `run`'s Delegation.
    fn write_run(f: &Fixture, run: &[u8; 16], record: &DelegationRecord) -> StoredRecord {
        let signed = SignedRecord::sign(record, &f.device, f.repo.config().profile).unwrap();
        let stored = StoredRecord::from_signed(&signed);
        write_stored(f, run, &stored);
        stored
    }

    fn write_stored(f: &Fixture, run: &[u8; 16], stored: &StoredRecord) {
        let path = delegation_path(&f.repo, run);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(&path, stored.encode().unwrap()).unwrap();
    }

    /// Runs [`signer_from`] as an agent with `key_text` at `now`.
    fn as_agent(f: &Fixture, key_text: &str, now: u64) -> Result<Signer, CliError> {
        let run = hex::encode(RUN);
        let env = env_of(&[(AGENT_RUN_VAR, &run), (AGENT_KEY_VAR, key_text)]);
        signer_from(&f.repo, &f.store, now, env, &mut Vec::new())
    }

    #[test]
    fn device_key_is_created_once_and_its_key_id_printed() {
        let dir = TestDir::new();
        let root = dir.0.join("wc");
        fs::create_dir(&root).unwrap();
        let repo = Repo::init(&root, HashAlgorithm::Sha384, Profile::Default).unwrap();
        let store = KeyStore::file(dir.0.join("keys"));
        let mut first = Vec::new();
        let a = signer_from(&repo, &store, NOW, no_env, &mut first).unwrap();
        let id = hex::encode(a.key().key_id().as_bytes());
        let first = String::from_utf8(first).unwrap();
        assert_eq!(
            first,
            format!("Created device key {id} (stored in {})\n", store.describe())
        );
        let entry = device_entry_name(default_composite_algorithm());
        assert!(store.path(entry).is_file());

        let mut second = Vec::new();
        let b = signer_from(&repo, &store, NOW, no_env, &mut second).unwrap();
        assert!(second.is_empty(), "the Key_ID is printed only once");
        assert!(matches!(b, Signer::Device(_)));
        assert_eq!(b.key().key_id(), a.key().key_id());
    }

    #[test]
    fn strict_repository_uses_the_strict_device_key() {
        let f = fixture_with(Profile::Strict);
        assert_eq!(f.device.alg(), SigAlgorithm::MlDsa87);
        assert!(f.store.path("device-key-strict").is_file());
    }

    #[test]
    fn empty_variables_count_as_unset() {
        let f = fixture();
        let env = env_of(&[(AGENT_RUN_VAR, ""), (AGENT_KEY_VAR, "")]);
        let s = signer_from(&f.repo, &f.store, NOW, env, &mut Vec::new()).unwrap();
        assert_eq!(s.key().key_id(), f.device.key_id());
    }

    #[test]
    fn matching_delegation_gives_the_agent_signer() {
        let f = fixture();
        let (agent, text) = agent_key(Profile::Default);
        let stored = write_run(&f, &RUN, &delegation(&f, &agent));
        match as_agent(&f, &text, NOW).unwrap() {
            Signer::Agent {
                key,
                delegation,
                delegation_id,
                run,
            } => {
                assert_eq!(key.key_id(), agent.key_id());
                assert_eq!(run, RUN);
                assert_eq!(delegation.payload, stored.payload);
                assert_eq!(delegation_id, HashAlgorithm::Sha384.digest(&stored.payload));
            }
            other => panic!("expected the agent signer, got {other:?}"),
        }
        // The window's first and last valid milliseconds.
        assert!(as_agent(&f, &text, NOT_BEFORE).is_ok());
        assert!(as_agent(&f, &text, EXPIRY - 1).is_ok());
    }

    #[test]
    fn a_published_delegation_verifies_in_a_repository_with_no_device_operation() {
        let f = fixture();
        // As in a fresh repository: no Operation has written the device's signer file.
        let device_signer = signer_path(&f.repo, &f.device.key_id());
        fs::remove_file(&device_signer).unwrap();
        let (agent, text) = agent_key(Profile::Default);
        let signed =
            SignedRecord::sign(&delegation(&f, &agent), &f.device, f.repo.config().profile)
                .unwrap();

        publish_delegation(&f.repo, &RUN, &signed, f.device.public()).unwrap();
        assert!(device_signer.is_file());
        let stored = fs::read(delegation_path(&f.repo, &RUN)).unwrap();
        assert_eq!(stored, StoredRecord::from_signed(&signed).encode().unwrap());
        match as_agent(&f, &text, NOW).unwrap() {
            Signer::Agent { key, run, .. } => {
                assert_eq!(key.key_id(), agent.key_id());
                assert_eq!(run, RUN);
            }
            other => panic!("expected the agent signer, got {other:?}"),
        }
    }

    #[test]
    fn a_delegation_file_alone_does_not_verify() {
        let f = fixture();
        fs::remove_file(signer_path(&f.repo, &f.device.key_id())).unwrap();
        let (agent, text) = agent_key(Profile::Default);
        write_run(&f, &RUN, &delegation(&f, &agent));
        let err = as_agent(&f, &text, NOW).unwrap_err();
        assert!(
            matches!(err, CliError::AgentEnv(m) if m.contains("no signer file")),
            "{err}"
        );
    }

    #[test]
    fn a_delegation_is_not_published_with_another_delegator_key() {
        let f = fixture();
        let (agent, _) = agent_key(Profile::Default);
        let other = KeyPair::generate(Profile::Default).unwrap();
        let signed =
            SignedRecord::sign(&delegation(&f, &agent), &f.device, f.repo.config().profile)
                .unwrap();
        let err = publish_delegation(&f.repo, &RUN, &signed, other.public()).unwrap_err();
        assert!(
            matches!(err, CliError::Kernel(KernelError::InvalidParams(_))),
            "{err}"
        );
        assert!(!signer_path(&f.repo, &other.key_id()).exists());
        assert!(!delegation_path(&f.repo, &RUN).exists());
    }

    #[test]
    fn only_the_run_variable_is_refused() {
        let f = fixture();
        let env = env_of(&[(AGENT_RUN_VAR, &hex::encode(RUN))]);
        let err = signer_from(&f.repo, &f.store, NOW, env, &mut Vec::new()).unwrap_err();
        assert!(matches!(err, CliError::AgentEnv(_)), "{err}");
    }

    #[test]
    fn only_the_key_variable_is_refused() {
        let f = fixture();
        let (_, text) = agent_key(Profile::Default);
        let env = env_of(&[(AGENT_KEY_VAR, &text)]);
        let err = signer_from(&f.repo, &f.store, NOW, env, &mut Vec::new()).unwrap_err();
        assert!(matches!(err, CliError::AgentEnv(_)), "{err}");
    }

    #[test]
    fn a_key_that_is_not_the_delegations_agent_key_is_refused() {
        let f = fixture();
        let (agent, _) = agent_key(Profile::Default);
        let (_, other_text) = agent_key(Profile::Default);
        write_run(&f, &RUN, &delegation(&f, &agent));
        let err = as_agent(&f, &other_text, NOW).unwrap_err();
        assert!(matches!(err, CliError::AgentEnv(m) if m.contains("agent key")));
    }

    #[test]
    fn a_not_yet_valid_delegation_is_refused() {
        let f = fixture();
        let (agent, text) = agent_key(Profile::Default);
        write_run(&f, &RUN, &delegation(&f, &agent));
        let err = as_agent(&f, &text, NOT_BEFORE - 1).unwrap_err();
        assert!(matches!(err, CliError::AgentWindow), "{err}");
    }

    #[test]
    fn an_expired_delegation_is_refused() {
        let f = fixture();
        let (agent, text) = agent_key(Profile::Default);
        write_run(&f, &RUN, &delegation(&f, &agent));
        for now in [EXPIRY, EXPIRY + 1] {
            let err = as_agent(&f, &text, now).unwrap_err();
            assert!(matches!(err, CliError::AgentWindow), "{err}");
        }
    }

    #[test]
    fn a_tampered_delegation_signature_is_refused() {
        let f = fixture();
        let (agent, text) = agent_key(Profile::Default);
        let stored = write_run(&f, &RUN, &delegation(&f, &agent));
        let mut sig = stored.signature.bytes().to_vec();
        sig[10] ^= 1;
        let tampered = StoredRecord {
            payload: stored.payload.clone(),
            signature: pqvcs_kernel::crypto::Signature::new(stored.signature.alg(), sig),
        };
        write_stored(&f, &RUN, &tampered);
        let err = as_agent(&f, &text, NOW).unwrap_err();
        assert!(
            matches!(
                err,
                CliError::Kernel(KernelError::Delegation(DelegationError::BadSignature))
            ),
            "{err}"
        );
    }

    #[test]
    fn a_delegation_signed_by_another_key_is_refused() {
        let f = fixture();
        let (agent, text) = agent_key(Profile::Default);
        let record = delegation(&f, &agent);
        // Signed by a key that claims to be the device key but isn't.
        let (impostor, _) = agent_key(Profile::Default);
        let signed = SignedRecord::sign(&record, &impostor, Profile::Default).unwrap();
        write_stored(&f, &RUN, &StoredRecord::from_signed(&signed));
        let err = as_agent(&f, &text, NOW).unwrap_err();
        assert!(
            matches!(
                err,
                CliError::Kernel(KernelError::Delegation(DelegationError::BadSignature))
            ),
            "{err}"
        );
    }

    #[test]
    fn a_delegation_longer_than_seven_days_is_refused() {
        let f = fixture();
        let (agent, text) = agent_key(Profile::Default);
        let mut record = delegation(&f, &agent);
        record.expiry = NOT_BEFORE + 8 * 24 * 3_600_000;
        write_run(&f, &RUN, &record);
        let err = as_agent(&f, &text, NOW).unwrap_err();
        assert!(
            matches!(
                err,
                CliError::Kernel(KernelError::Delegation(DelegationError::TooLong))
            ),
            "{err}"
        );
    }

    #[test]
    fn a_delegation_for_another_run_is_refused() {
        let f = fixture();
        let (agent, text) = agent_key(Profile::Default);
        let mut record = delegation(&f, &agent);
        record.agent_run = vec![8; 16];
        // Copied into this run's directory.
        write_run(&f, &RUN, &record);
        let err = as_agent(&f, &text, NOW).unwrap_err();
        assert!(matches!(err, CliError::AgentEnv(m) if m.contains("another agent run")));
    }

    #[test]
    fn a_delegation_for_another_workload_is_refused() {
        let f = fixture();
        let (agent, text) = agent_key(Profile::Default);
        let mut record = delegation(&f, &agent);
        record.workload = b"ci:build".to_vec();
        write_run(&f, &RUN, &record);
        let err = as_agent(&f, &text, NOW).unwrap_err();
        assert!(matches!(err, CliError::AgentEnv(m) if m.contains("local workload")));
    }

    #[test]
    fn a_delegation_for_another_repository_is_refused() {
        let f = fixture();
        let (agent, text) = agent_key(Profile::Default);
        let mut record = delegation(&f, &agent);
        record.scopes[0].repository = vec![0xee; 16];
        write_run(&f, &RUN, &record);
        let err = as_agent(&f, &text, NOW).unwrap_err();
        assert!(matches!(err, CliError::AgentEnv(m) if m.contains("another repository")));
    }

    #[test]
    fn a_run_with_no_delegation_is_unknown() {
        let f = fixture();
        let (_, text) = agent_key(Profile::Default);
        let err = as_agent(&f, &text, NOW).unwrap_err();
        assert!(matches!(err, CliError::UnknownRun(r) if r == hex::encode(RUN)));
    }

    #[test]
    fn a_malformed_run_id_is_refused() {
        let f = fixture();
        let (_, text) = agent_key(Profile::Default);
        for run in ["07", "zz".repeat(16).as_str(), &"0".repeat(34)] {
            let env = env_of(&[(AGENT_RUN_VAR, run), (AGENT_KEY_VAR, &text)]);
            let err = signer_from(&f.repo, &f.store, NOW, env, &mut Vec::new()).unwrap_err();
            assert!(matches!(err, CliError::AgentEnv(m) if m.contains("Run_ID")));
        }
    }

    #[test]
    fn a_malformed_agent_key_is_refused() {
        let f = fixture();
        let (agent, text) = agent_key(Profile::Default);
        write_run(&f, &RUN, &delegation(&f, &agent));
        let truncated = &text[..text.len() - 2];
        let err = as_agent(&f, truncated, NOW).unwrap_err();
        assert!(matches!(err, CliError::AgentEnv(m) if m.contains("not a valid secret key")));
    }

    #[test]
    fn a_delegator_with_no_signer_file_is_refused() {
        let f = fixture();
        let (agent, text) = agent_key(Profile::Default);
        write_run(&f, &RUN, &delegation(&f, &agent));
        fs::remove_file(signer_path(&f.repo, &f.device.key_id())).unwrap();
        let err = as_agent(&f, &text, NOW).unwrap_err();
        assert!(matches!(err, CliError::AgentEnv(m) if m.contains("no signer file")));
    }

    #[test]
    fn bounded_files_accept_the_cap_and_refuse_one_byte_more() {
        let dir = TestDir::new();
        let path = dir.0.join("bounded");
        let max = usize::try_from(MAX_SIGNER_FILE_LEN).unwrap();
        fs::write(&path, vec![0; max]).unwrap();
        assert_eq!(read_bounded(&path, MAX_SIGNER_FILE_LEN).unwrap().len(), max);
        fs::write(&path, vec![0; max + 1]).unwrap();
        let err = read_bounded(&path, MAX_SIGNER_FILE_LEN).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);
    }

    #[test]
    fn oversized_delegation_and_signer_files_are_refused_before_decoding() {
        let f = fixture();
        let delegation = delegation_path(&f.repo, &RUN);
        fs::create_dir_all(delegation.parent().unwrap()).unwrap();
        fs::write(
            &delegation,
            vec![0; usize::try_from(MAX_DELEGATION_FILE_LEN).unwrap() + 1],
        )
        .unwrap();
        let err = read_delegation(&f.repo, &RUN).unwrap_err();
        assert!(
            matches!(&err, CliError::Io { path, source } if *path == delegation && source.kind() == io::ErrorKind::InvalidData),
            "{err}"
        );

        let signer = signer_path(&f.repo, &f.device.key_id());
        fs::write(
            &signer,
            vec![0; usize::try_from(MAX_SIGNER_FILE_LEN).unwrap() + 1],
        )
        .unwrap();
        let err = read_signer(&f.repo, &f.device.key_id()).unwrap_err();
        assert!(
            matches!(&err, CliError::Io { path, source } if *path == signer && source.kind() == io::ErrorKind::InvalidData),
            "{err}"
        );
        let err = ensure_signer_file(&f.repo, f.device.public()).unwrap_err();
        assert!(
            matches!(&err, CliError::Io { path, source } if *path == signer && source.kind() == io::ErrorKind::InvalidData),
            "{err}"
        );
    }

    #[test]
    fn signer_file_holds_the_public_key_and_is_written_once() {
        let f = fixture();
        let path = signer_path(&f.repo, &f.device.key_id());
        let bytes = fs::read(&path).unwrap();
        assert_eq!(
            PublicKeyFile::decode(&bytes).unwrap().key,
            f.device.public().clone()
        );
        ensure_signer_file(&f.repo, f.device.public()).unwrap();
        assert_eq!(fs::read(&path).unwrap(), bytes);
    }

    #[test]
    fn an_existing_signer_file_with_another_key_is_corrupt() {
        let f = fixture();
        let (other, _) = agent_key(Profile::Default);
        let path = signer_path(&f.repo, &other.key_id());
        let wrong = PublicKeyFile {
            key: f.device.public().clone(),
        }
        .encode()
        .unwrap();
        fs::write(&path, &wrong).unwrap();
        let err = ensure_signer_file(&f.repo, other.public()).unwrap_err();
        assert!(
            matches!(&err, CliError::Io { path: p, source }
                if *p == path && source.kind() == io::ErrorKind::InvalidData),
            "{err}"
        );
        assert!(err.to_string().contains("corrupt signer file"));
        assert_eq!(fs::read(&path).unwrap(), wrong, "the file is left as it is");
    }

    #[test]
    fn no_key_text_in_any_error_notice_or_debug() {
        let f = fixture();
        let (agent, text) = agent_key(Profile::Default);
        let device_text = f
            .store
            .load(device_entry_name(f.device.alg()))
            .unwrap()
            .unwrap()
            .to_text()
            .unwrap()
            .as_str()
            .to_owned();
        let record = delegation(&f, &agent);
        let mut outputs = Vec::new();
        let mut keep = |r: Result<Signer, CliError>| match r {
            Ok(s) => outputs.push(format!("{s:?}")),
            Err(e) => outputs.push(format!("{e} {e:?}")),
        };

        keep(as_agent(&f, &text, NOW)); // unknown run
        write_run(&f, &RUN, &record);
        keep(as_agent(&f, &text, NOW)); // the agent signer itself
        keep(as_agent(&f, &text, EXPIRY)); // window
        keep(as_agent(&f, &text[..text.len() - 2], NOW)); // malformed key
        keep(as_agent(&f, &device_text, NOW)); // wrong key
        let only_key = env_of(&[(AGENT_KEY_VAR, &text)]);
        keep(signer_from(
            &f.repo,
            &f.store,
            NOW,
            only_key,
            &mut Vec::new(),
        ));
        let mut bad = record.clone();
        bad.agent_run = vec![1; 16];
        write_run(&f, &RUN, &bad);
        keep(as_agent(&f, &text, NOW)); // another run
        keep(signer_from(&f.repo, &f.store, NOW, no_env, &mut Vec::new()));
        let mut notice = Vec::new();
        let fresh = KeyStore::file(f._dir.0.join("fresh"));
        keep(signer_from(&f.repo, &fresh, NOW, no_env, &mut notice));
        outputs.push(String::from_utf8(notice).unwrap());
        assert_eq!(outputs.len(), 10);

        for secret in [&text, &device_text] {
            let digits = secret.strip_prefix("pqvcs-secret-key-v1:").unwrap();
            let middle = &digits[digits.len() / 2..digits.len() / 2 + 32];
            for out in &outputs {
                assert!(!out.contains(digits), "key text in {out}");
                assert!(!out.contains(middle), "key hex in {out}");
            }
        }
    }

    #[test]
    fn the_cli_never_reads_the_signing_tools_key_directory() {
        // The variable's name, built so this file doesn't contain it.
        let sign_var = concat!("PQVCS_SIGN", "_KEY_DIR");
        fn scan(dir: &Path, needle: &str) {
            for entry in fs::read_dir(dir).unwrap() {
                let path = entry.unwrap().path();
                if path.is_dir() {
                    scan(&path, needle);
                } else if path.extension().is_some_and(|e| e == "rs") {
                    let text = fs::read_to_string(&path).unwrap();
                    assert!(!text.contains(needle), "{} reads {needle}", path.display());
                }
            }
        }
        scan(&Path::new(env!("CARGO_MANIFEST_DIR")).join("src"), sign_var);

        // With only the Signing_Tool's variable set, the Device_Key_Dir is not it.
        let env = env_of(&[
            (sign_var, "/sign-keys"),
            ("HOME", "/home/u"),
            ("LOCALAPPDATA", "/home/u/AppData/Local"),
        ]);
        let store = KeyStore::locate(DEVICE_KEY_DIR_VAR, DEVICE_KEY_DIR_NAME, env).unwrap();
        assert_ne!(store.dir(), Path::new("/sign-keys"));
        #[cfg(not(windows))]
        assert_eq!(store.dir(), Path::new("/home/u/.local/share/pqvcs"));
    }

    fn safe_base_env(safe_base: &Path) -> impl Fn(&str) -> Option<OsString> {
        let base = safe_base.to_string_lossy().into_owned();
        move |name| match name {
            "LOCALAPPDATA" | "XDG_DATA_HOME" | "HOME" => Some(OsString::from(&base)),
            _ => None,
        }
    }

    #[test]
    fn key_store_outside_working_copy_and_shared_prefix_sibling_pass() {
        let dir = TestDir::new();
        let root = dir.0.join("work");
        let sibling = dir.0.join("work-keys");
        fs::create_dir_all(&root).unwrap();

        ensure_key_store_outside_repo_in(&root, &root, &KeyStore::file(&sibling), no_env).unwrap();
    }

    #[test]
    fn key_store_inside_working_copy_refuses_with_copyable_setting() {
        let dir = TestDir::new();
        let root = dir.0.join("work");
        let safe_base = dir.0.join("safe base");
        let inside = root.join(".keys");
        fs::create_dir_all(&root).unwrap();
        fs::create_dir_all(&safe_base).unwrap();

        let err = ensure_key_store_outside_repo_in(
            &root,
            &root,
            &KeyStore::file(&inside),
            safe_base_env(&safe_base),
        )
        .unwrap_err();
        assert!(
            matches!(err, CliError::KeyStoreInWorkingCopy { .. }),
            "{err}"
        );
        let msg = err.to_string();
        let expected_safe = safe_base.join(DEVICE_KEY_DIR_NAME);
        assert!(msg.contains(&escape_path(&inside)), "{msg}");
        assert!(msg.contains(&escape_path(&root)), "{msg}");
        assert!(
            msg.contains(&env_setting_hint(&expected_safe).unwrap()),
            "{msg}"
        );
        assert!(!expected_safe.exists(), "refusal must not create safe dir");
    }

    #[test]
    fn key_store_inside_working_copy_with_no_safe_default_uses_placeholder() {
        let dir = TestDir::new();
        let root = dir.0.join("home");
        let inside = root.join(DEVICE_KEY_DIR_NAME);
        fs::create_dir_all(&root).unwrap();

        let err = ensure_key_store_outside_repo_in(
            &root,
            &root,
            &KeyStore::file(&inside),
            safe_base_env(&root),
        )
        .unwrap_err();
        assert!(
            matches!(err, CliError::KeyStoreInWorkingCopy { .. }),
            "{err}"
        );
        let msg = err.to_string();
        assert!(msg.contains(env_setting_placeholder()), "{msg}");
    }

    #[test]
    fn relative_key_store_inside_working_copy_is_refused() {
        let dir = TestDir::new();
        let root = dir.0.join("work");
        let sub = root.join("sub");
        fs::create_dir_all(&sub).unwrap();

        let err = ensure_key_store_outside_repo_in(&root, &sub, &KeyStore::file(".keys"), no_env)
            .unwrap_err();
        assert!(
            matches!(err, CliError::KeyStoreInWorkingCopy { .. }),
            "{err}"
        );
    }

    #[test]
    fn device_signer_refuses_key_store_inside_working_copy_without_creating_key() {
        let f = fixture();
        let inside = f.repo.root().join(".keys");
        let store = KeyStore::file(&inside);
        let mut notice = Vec::new();

        let err = device_signer(&f.repo, &store, &mut notice).unwrap_err();
        assert!(
            matches!(err, CliError::KeyStoreInWorkingCopy { .. }),
            "{err}"
        );
        assert!(
            notice.is_empty(),
            "unexpected notice: {:?}",
            String::from_utf8_lossy(&notice)
        );
        assert!(
            !inside.exists(),
            "device_signer must not create key directory inside the working copy"
        );
    }

    #[test]
    fn refusal_escapes_control_characters_and_quotes_special_paths() {
        let key_dir = PathBuf::from("wc/.keys\x1b[31m\n");
        let repo_root = PathBuf::from("wc\x1b[0m");
        let safe_dir = PathBuf::from("safe dir/it's/$(pqvcs)");
        let err = key_store_in_wc_error(&key_dir, &repo_root, Some(&safe_dir));
        let msg = err.to_string();
        assert!(!msg.contains('\x1b'), "no raw ESC in error: {msg:?}");
        assert!(!msg.contains('\n'), "no raw newline in error: {msg:?}");
        assert!(msg.contains("\\x1b[31m\\x0a"), "{msg}");
        assert!(msg.contains("\\x1b[0m"), "{msg}");
        assert!(msg.contains(&env_setting_hint(&safe_dir).unwrap()), "{msg}");
        #[cfg(not(windows))]
        {
            assert!(
                msg.contains("export PQVCS_KEY_DIR='safe dir/it'\\''s/$(pqvcs)'"),
                "{msg}"
            );
            let utf8_dir = PathBuf::from("/home/josé/a\\b/pqvcs");
            assert_eq!(
                env_setting_hint(&utf8_dir).as_deref(),
                Some("export PQVCS_KEY_DIR='/home/josé/a\\b/pqvcs'")
            );
        }
        #[cfg(windows)]
        {
            assert!(
                msg.contains("$env:PQVCS_KEY_DIR = 'safe dir/it''s/$(pqvcs)'"),
                "{msg}"
            );
            let curly_dir = PathBuf::from("C:\\Users\\O\u{2019}Neil\\pqvcs");
            assert_eq!(
                env_setting_hint(&curly_dir).as_deref(),
                Some("$env:PQVCS_KEY_DIR = 'C:\\Users\\O\u{2019}\u{2019}Neil\\pqvcs'")
            );
        }

        // Control characters in the suggested default fall back to the placeholder.
        let control_safe = PathBuf::from("safe dir/it's\x1b/pqvcs");
        let fallback = key_store_in_wc_error(&key_dir, &repo_root, Some(&control_safe));
        let fallback_msg = fallback.to_string();
        assert!(!fallback_msg.contains('\x1b'), "{fallback_msg:?}");
        assert!(
            fallback_msg.contains(env_setting_placeholder()),
            "{fallback_msg}"
        );
    }
}
