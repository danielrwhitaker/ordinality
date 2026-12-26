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
//!   `.ord/runs/<Run_ID hex>/delegation` verifies under a device key in
//!   `.ord/signers/`, is for this run, a local workload and this Repository,
//!   names this key, and covers the current time (Requirements 13.6, 13.7;
//!   M1 Requirement 11.18). Exactly one of the two set is
//!   [`CliError::AgentEnv`].
//! - **Signer files.** [`ensure_signer_file`] writes `.ord/signers/<Key_ID
//!   hex>` before a signer's first Operation (Requirements 5.9, 7.8).
//!
//! Key text is read into a `Zeroizing` buffer, and no error, notice or
//! `Debug` output holds key bytes or Secret_Key_Text (Requirement 7.9).

use std::cell::{OnceCell, RefCell};
use std::ffi::OsString;
use std::fmt;
use std::fs::{self, File};
use std::io::{self, Write};
use std::path::{Path, PathBuf};

use pqvcs_kernel::atomic_rename::{atomic_publish_file, rename_with_retry, AtomicPublishOptions};
use pqvcs_kernel::crypto::{
    default_composite_algorithm, KeyId, KeyPair, Profile, PublicKey, SecretKey, SigAlgorithm,
};
use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::history::ChangeId;
use pqvcs_kernel::identity::verify_delegation;
use pqvcs_kernel::record::{DelegationRecord, PublicKeyFile, SignedRecord, StoredRecord};
use pqvcs_kernel::KernelError;
use pqvcs_keystore::{device_entry_name, Created, KeyStore, KeyStoreError};
use zeroize::{Zeroize, Zeroizing};

mod boundary;

pub use boundary::{ensure_key_store_outside_repo, VerifiedKeyStore};
#[cfg(test)]
use boundary::{
    ensure_key_store_outside_repo_in, ensure_key_store_outside_repo_with, env_setting_hint,
    env_setting_placeholder, escape_path, key_store_in_wc_error,
};
#[cfg(any(test, debug_assertions))]
pub use boundary::{key_store_check_count, reset_key_store_check_count};

use crate::error::CliError;
use crate::helpers::read_bounded;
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
/// Attempts to pick an unused temporary name in the repository metadata directory.
const TEMP_TRIES: usize = 32;

/// Resolves the Device_Key_Dir using the CLI's environment overlay
/// ([`crate::env::var_os`]), honoring thread-local test overrides in debug and
/// test builds while delegating directly to `std::env::var_os` in release
/// builds.
pub fn device_key_store() -> Result<KeyStore, KeyStoreError> {
    KeyStore::locate_device(crate::env::var_os).ok_or(KeyStoreError::NoLocation)
}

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

/// A source of a [`Signer`] that may already be loaded or resolved lazily on
/// the first operation that actually needs to sign.
pub trait SignerProvider {
    /// Returns the resolved [`Signer`], loading or creating it on first use.
    fn resolve(&self) -> Result<&Signer, CliError>;

    /// Returns a witness attesting that [`ensure_key_store_outside_repo`]
    /// already succeeded, if this provider has verified it.
    fn verified_key_store(&self) -> Option<&VerifiedKeyStore<'_>> {
        None
    }
}

/// A source of a [`VerifiedKeyStore`] proof that may already be verified or
/// verify the key-store boundary lazily on first use.
pub trait KeyStoreProvider {
    /// Ensures the underlying key store resolves outside `repo_root` and
    /// returns a [`VerifiedKeyStore`] proof bound to `repo_root`.
    fn verify_for_repo(&self, repo_root: &Path) -> Result<VerifiedKeyStore<'_>, CliError>;
}

impl KeyStoreProvider for VerifiedKeyStore<'_> {
    fn verify_for_repo(&self, repo_root: &Path) -> Result<VerifiedKeyStore<'_>, CliError> {
        if self.repo_root() == repo_root {
            return Ok(self.clone());
        }
        ensure_key_store_outside_repo(repo_root, self.store())
    }
}

impl KeyStoreProvider for LazySigner<'_> {
    fn verify_for_repo(&self, repo_root: &Path) -> Result<VerifiedKeyStore<'_>, CliError> {
        let verified = self.ensure_verified_key_store()?;
        verified.verify_for_repo(repo_root)
    }
}

impl KeyStoreProvider for KeyStore {
    fn verify_for_repo(&self, repo_root: &Path) -> Result<VerifiedKeyStore<'_>, CliError> {
        ensure_key_store_outside_repo(repo_root, self)
    }
}

impl SignerProvider for Signer {
    fn resolve(&self) -> Result<&Signer, CliError> {
        Ok(self)
    }
}

/// Adapts any `&(impl SignerProvider + ?Sized)` into a `Sized` wrapper so
/// generic public wrappers can coerce directly to `&dyn SignerProvider`.
#[doc(hidden)]
#[allow(missing_debug_implementations)]
pub struct DynSignerRef<'a, S: SignerProvider + ?Sized>(pub &'a S);

impl<S: SignerProvider + ?Sized> SignerProvider for DynSignerRef<'_, S> {
    fn resolve(&self) -> Result<&Signer, CliError> {
        self.0.resolve()
    }

    fn verified_key_store(&self) -> Option<&VerifiedKeyStore<'_>> {
        self.0.verified_key_store()
    }
}

/// Explicit agent-credential override for in-process command execution.
///
/// Secret key text is stored in a [`Zeroizing`] buffer and redacted in
/// [`fmt::Debug`] output (Requirement 7.9).
#[derive(Clone, PartialEq, Eq)]
pub enum AgentCredentials {
    /// Explicitly sign as the device key, ignoring process-global
    /// [`AGENT_RUN_VAR`] and [`AGENT_KEY_VAR`] environment variables.
    DeviceOnly,
    /// Explicitly sign as an agent with the supplied [`AGENT_RUN_VAR`] and
    /// [`AGENT_KEY_VAR`] values.
    Agent {
        /// The `ORD_AGENT_RUN` value (32-digit hex `Run_ID`).
        run: String,
        /// The `ORD_AGENT_KEY` value (`Secret_Key_Text`), zeroized on drop and
        /// never printed in [`fmt::Debug`] output.
        key: Zeroizing<String>,
    },
}

impl AgentCredentials {
    /// Creates explicit agent credentials from a `Run_ID` hex string and a
    /// zeroizing `Secret_Key_Text` buffer.
    pub fn new(run: impl Into<String>, key: Zeroizing<String>) -> Self {
        Self::Agent {
            run: run.into(),
            key,
        }
    }

    /// Creates explicit agent credentials from string slices, immediately
    /// storing `key` in a [`Zeroizing`] buffer.
    pub fn from_str_pair(run: impl Into<String>, key: &str) -> Self {
        Self::new(run, Zeroizing::new(key.to_owned()))
    }

    /// Explicitly selects the device signer and ignores process-global
    /// `ORD_AGENT_*` environment variables.
    pub const fn device_only() -> Self {
        Self::DeviceOnly
    }

    /// Returns the explicit `Run_ID` string when configured for an agent run.
    pub fn run(&self) -> Option<&str> {
        match self {
            Self::DeviceOnly => None,
            Self::Agent { run, .. } => Some(run.as_str()),
        }
    }

    /// Returns whether these explicit credentials represent an active agent run.
    pub fn has_agent_credentials(&self) -> bool {
        match self {
            Self::DeviceOnly => false,
            Self::Agent { run, key } => !run.is_empty() || !key.is_empty(),
        }
    }
}

impl fmt::Debug for AgentCredentials {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::DeviceOnly => f.write_str("AgentCredentials::DeviceOnly"),
            Self::Agent { run, key: _ } => f
                .debug_struct("AgentCredentials::Agent")
                .field("run", run)
                .field("key", &"<redacted>")
                .finish(),
        }
    }
}

enum LazySignerMode {
    Device,
    Agent {
        run: OsString,
        key_text: RefCell<Option<Zeroizing<String>>>,
    },
}

/// A lazy signer handle that validates agent environment variables eagerly in
/// memory at construction, while deferring [`ensure_key_store_outside_repo`],
/// [`KeyStore::load_or_create`], and [`SecretKey::key_pair`] expansion until
/// an operation actually needs a device key.
///
/// Because boundary verification is deferred until first key use, clean
/// read-only runs with an in-repo `ORD_KEY_DIR` succeed until an operation
/// needs to load or create a device key, at which point it fails with
/// [`CliError::KeyStoreInWorkingCopy`] before touching disk.
pub struct LazySigner<'a> {
    repo: &'a Repo,
    store: &'a KeyStore,
    verified: OnceCell<VerifiedKeyStore<'a>>,
    now: u64,
    mode: LazySignerMode,
    notice: Option<RefCell<Box<dyn Write + 'a>>>,
    resolved: OnceCell<Signer>,
}

impl fmt::Debug for LazySigner<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("LazySigner")
            .field("is_agent", &self.is_agent())
            .field("resolved", &self.resolved.get().is_some())
            .finish()
    }
}

impl<'a> LazySigner<'a> {
    /// Creates a lazy signer handle, eagerly validating in memory that the
    /// agent environment variables are well-paired and valid UTF-8 if set.
    /// Defers [`ensure_key_store_outside_repo`], device key loading/creation,
    /// and cryptographic key pair expansion until [`Self::resolve`] or
    /// [`Self::ensure_verified_key_store`] is called.
    pub fn new(repo: &'a Repo, store: &'a KeyStore, now: u64) -> Result<Self, CliError> {
        Self::with_credentials(repo, store, now, None)
    }

    /// Like [`Self::new`], using explicit `credentials` when provided and
    /// falling back to process-global [`AGENT_RUN_VAR`] and [`AGENT_KEY_VAR`]
    /// when `credentials` is `None`.
    pub fn with_credentials(
        repo: &'a Repo,
        store: &'a KeyStore,
        now: u64,
        credentials: Option<&AgentCredentials>,
    ) -> Result<Self, CliError> {
        Self::build(
            repo,
            store,
            OnceCell::new(),
            now,
            credentials,
            crate::env::var_os,
        )
    }

    /// Creates a lazy signer handle from an already-verified key store token,
    /// pre-populating the cached verification proof so callers that already
    /// verified `store` for `repo.root()` perform zero extra canonicalization.
    pub fn from_verified(
        repo: &'a Repo,
        store: VerifiedKeyStore<'a>,
        now: u64,
    ) -> Result<Self, CliError> {
        Self::from_verified_with_credentials(repo, store, now, None)
    }

    /// Like [`Self::from_verified`], using explicit `credentials` when provided
    /// and falling back to process-global [`AGENT_RUN_VAR`] and
    /// [`AGENT_KEY_VAR`] when `credentials` is `None`.
    pub fn from_verified_with_credentials(
        repo: &'a Repo,
        store: VerifiedKeyStore<'a>,
        now: u64,
        credentials: Option<&AgentCredentials>,
    ) -> Result<Self, CliError> {
        let verified = store.for_repo(repo.root())?;
        let raw_store = verified.store();
        Self::build(
            repo,
            raw_store,
            OnceCell::from(verified),
            now,
            credentials,
            crate::env::var_os,
        )
    }

    /// Routes the one-time device key creation notice to `notice` instead of
    /// process `stderr`.
    pub fn with_notice(mut self, notice: impl Write + 'a) -> Self {
        self.notice = Some(RefCell::new(Box::new(notice)));
        self
    }

    /// Like [`Self::new`], reading variables through `env`.
    #[cfg(test)]
    fn from_env(
        repo: &'a Repo,
        store: &'a KeyStore,
        now: u64,
        env: impl Fn(&str) -> Option<OsString>,
    ) -> Result<Self, CliError> {
        Self::build(repo, store, OnceCell::new(), now, None, env)
    }

    #[cfg(test)]
    fn from_verified_env(
        repo: &'a Repo,
        store: VerifiedKeyStore<'a>,
        now: u64,
        env: impl Fn(&str) -> Option<OsString>,
    ) -> Result<Self, CliError> {
        let verified = store.for_repo(repo.root())?;
        let raw_store = verified.store();
        Self::build(repo, raw_store, OnceCell::from(verified), now, None, env)
    }

    fn build(
        repo: &'a Repo,
        store: &'a KeyStore,
        verified: OnceCell<VerifiedKeyStore<'a>>,
        now: u64,
        credentials: Option<&AgentCredentials>,
        env: impl Fn(&str) -> Option<OsString>,
    ) -> Result<Self, CliError> {
        let mode = match credentials {
            None => {
                let run = env(AGENT_RUN_VAR).filter(|v| !v.is_empty());
                // Into a clearing buffer at once, before anything can fail.
                let key = env(AGENT_KEY_VAR)
                    .filter(|v| !v.is_empty())
                    .map(secret_string);
                match (run, key) {
                    (None, None) => LazySignerMode::Device,
                    (Some(run), Some(key)) => LazySignerMode::Agent {
                        run,
                        key_text: RefCell::new(Some(key?)),
                    },
                    (Some(_), None) => {
                        return Err(CliError::AgentEnv(
                            "ORD_AGENT_RUN is set but ORD_AGENT_KEY is not",
                        ));
                    }
                    (None, Some(_)) => {
                        return Err(CliError::AgentEnv(
                            "ORD_AGENT_KEY is set but ORD_AGENT_RUN is not",
                        ));
                    }
                }
            }
            Some(AgentCredentials::DeviceOnly) => LazySignerMode::Device,
            Some(AgentCredentials::Agent { run, key }) => match (run.is_empty(), key.is_empty()) {
                (true, true) => LazySignerMode::Device,
                (false, false) => LazySignerMode::Agent {
                    run: OsString::from(run),
                    key_text: RefCell::new(Some(key.clone())),
                },
                (false, true) => {
                    return Err(CliError::AgentEnv(
                        "ORD_AGENT_RUN is set but ORD_AGENT_KEY is not",
                    ));
                }
                (true, false) => {
                    return Err(CliError::AgentEnv(
                        "ORD_AGENT_KEY is set but ORD_AGENT_RUN is not",
                    ));
                }
            },
        };
        Ok(Self {
            repo,
            store,
            verified,
            now,
            mode,
            notice: None,
            resolved: OnceCell::new(),
        })
    }

    /// Lazily verifies that `self.store` resolves outside `self.repo.root()`,
    /// caching the resulting [`VerifiedKeyStore`] proof so subsequent calls
    /// perform zero filesystem canonicalization.
    pub fn ensure_verified_key_store(&self) -> Result<&VerifiedKeyStore<'a>, CliError> {
        if let Some(verified) = self.verified.get() {
            return Ok(verified);
        }
        let verified = ensure_key_store_outside_repo(self.repo.root(), self.store)?;
        Ok(self.verified.get_or_init(|| verified))
    }

    /// Whether this handle is configured for an Agent_Run.
    pub fn is_agent(&self) -> bool {
        matches!(self.mode, LazySignerMode::Agent { .. })
    }

    /// Resolves and caches the underlying [`Signer`], writing the one-time
    /// device key creation notice to the configured notice writer (or stderr
    /// by default) if a new device key is created.
    pub fn resolve(&self) -> Result<&Signer, CliError> {
        if let Some(notice) = &self.notice {
            let mut writer = notice.borrow_mut();
            self.resolve_with_notice(&mut **writer)
        } else {
            self.resolve_with_notice(&mut io::stderr())
        }
    }

    fn resolve_with_notice(&self, notice: &mut dyn Write) -> Result<&Signer, CliError> {
        if let Some(signer) = self.resolved.get() {
            return Ok(signer);
        }
        let signer = match &self.mode {
            LazySignerMode::Device => {
                let verified = self.ensure_verified_key_store()?;
                device_signer_verified(self.repo, verified, notice)?
            }
            LazySignerMode::Agent { run, key_text } => {
                let text = key_text.borrow_mut().take().ok_or(CliError::AgentEnv(
                    "ORD_AGENT_KEY is not a valid secret key",
                ))?;
                agent_signer(self.repo, self.now, run, text)?
            }
        };
        Ok(self.resolved.get_or_init(|| signer))
    }
}

impl SignerProvider for LazySigner<'_> {
    fn resolve(&self) -> Result<&Signer, CliError> {
        LazySigner::resolve(self)
    }

    fn verified_key_store(&self) -> Option<&VerifiedKeyStore<'_>> {
        self.verified.get()
    }
}

/// The signer for this process: the Agent_Key when [`AGENT_RUN_VAR`] and
/// [`AGENT_KEY_VAR`] are both set, else the Device_Key from `store`, created
/// if missing. `now` is the current time in milliseconds since the Unix epoch.
pub fn current_signer(repo: &Repo, store: &KeyStore, now: u64) -> Result<Signer, CliError> {
    signer_with_credentials(repo, store, now, None)
}

/// Like [`current_signer`], writing any one-time device key creation notice to
/// `notice` instead of process `stderr`.
pub fn current_signer_with_notice(
    repo: &Repo,
    store: &KeyStore,
    now: u64,
    notice: &mut dyn Write,
) -> Result<Signer, CliError> {
    signer_with_credentials_and_notice(repo, store, now, None, notice)
}

/// Resolves the signer using explicit `credentials` when provided, falling back
/// to process-global [`AGENT_RUN_VAR`] and [`AGENT_KEY_VAR`] when `credentials`
/// is `None`.
pub fn signer_with_credentials(
    repo: &Repo,
    store: &KeyStore,
    now: u64,
    credentials: Option<&AgentCredentials>,
) -> Result<Signer, CliError> {
    signer_with_credentials_and_notice(repo, store, now, credentials, &mut io::stderr())
}

/// Like [`signer_with_credentials`], writing any one-time device key creation
/// notice to `notice` instead of process `stderr`.
pub fn signer_with_credentials_and_notice(
    repo: &Repo,
    store: &KeyStore,
    now: u64,
    credentials: Option<&AgentCredentials>,
    notice: &mut dyn Write,
) -> Result<Signer, CliError> {
    match credentials {
        None => signer_from(repo, store, now, crate::env::var_os, notice),
        Some(AgentCredentials::DeviceOnly) => device_signer(repo, store, notice),
        Some(AgentCredentials::Agent { run, key }) => match (run.is_empty(), key.is_empty()) {
            (true, true) => device_signer(repo, store, notice),
            (false, false) => agent_signer(repo, now, &OsString::from(run), key.clone()),
            (false, true) => Err(CliError::AgentEnv(
                "ORD_AGENT_RUN is set but ORD_AGENT_KEY is not",
            )),
            (true, false) => Err(CliError::AgentEnv(
                "ORD_AGENT_KEY is set but ORD_AGENT_RUN is not",
            )),
        },
    }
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
    let verified = ensure_key_store_outside_repo(repo.root(), store)?;
    device_signer_verified(repo, &verified, notice)
}

/// Like [`device_signer`], reusing a [`VerifiedKeyStore`] proof without
/// repeating canonicalization when it is already bound to `repo.root()`.
pub fn device_signer_verified(
    repo: &Repo,
    store: &VerifiedKeyStore<'_>,
    notice: &mut dyn Write,
) -> Result<Signer, CliError> {
    store.ensure_for_repo(repo.root())?;
    device_signer_for_profile(repo.config().profile, store, notice)
}

/// Loads or creates the Device_Key for `profile` using an already-verified key
/// store token. Used by `ord init` while staging inside the validated target
/// root.
pub fn device_signer_for_profile(
    profile: Profile,
    store: &VerifiedKeyStore<'_>,
    notice: &mut dyn Write,
) -> Result<Signer, CliError> {
    let alg = device_algorithm(profile);
    let entry = device_entry_name(alg);
    let (key, created) = store.store().load_or_create_key_pair(entry, profile)?;
    if key.alg() != alg {
        // The entry name fixes the binding; a key bound otherwise is not this entry's.
        return Err(KeyStoreError::Damaged {
            entry: entry.to_owned(),
        }
        .into());
    }
    if created == Created::New {
        // Best effort: a closed stderr must not stop the command.
        let _ = writeln!(
            notice,
            "Created device key {} (stored in {})",
            hex::encode(key.key_id().as_bytes()),
            store.store().describe()
        );
    }
    Ok(Signer::Device(key))
}

/// Loads the Device_Key when its entry already exists, without creating one.
/// Agent-mode dead-run recovery uses this so a scoped empty key store cannot
/// mint a substitute device identity (Requirement 13.10).
pub fn existing_device_signer(repo: &Repo, store: &KeyStore) -> Result<Option<Signer>, CliError> {
    let verified = ensure_key_store_outside_repo(repo.root(), store)?;
    existing_device_signer_verified(repo, &verified)
}

/// Like [`existing_device_signer`], reusing a [`VerifiedKeyStore`] proof
/// without repeating canonicalization when it is already bound to `repo.root()`.
pub fn existing_device_signer_verified(
    repo: &Repo,
    store: &VerifiedKeyStore<'_>,
) -> Result<Option<Signer>, CliError> {
    store.ensure_for_repo(repo.root())?;
    let profile = repo.config().profile;
    let alg = device_algorithm(profile);
    let entry = device_entry_name(alg);
    let Some(key) = store.store().load_confirmed_key_pair(entry)? else {
        return Ok(None);
    };
    if key.alg() != alg {
        // The entry name fixes the binding; a key bound otherwise is not this entry's.
        return Err(KeyStoreError::Damaged {
            entry: entry.to_owned(),
        }
        .into());
    }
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
    let (secret, key) = SecretKey::from_text_with_key_pair(&key_text).map_err(bad_key)?;
    drop(secret);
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

/// `.ord/signers/<Key_ID hex>`.
pub fn signer_path(repo: &Repo, id: &KeyId) -> PathBuf {
    repo.dir().join("signers").join(hex::encode(id.as_bytes()))
}

/// `.ord/runs/<Run_ID hex>/delegation`.
pub fn delegation_path(repo: &Repo, run: &[u8; 16]) -> PathBuf {
    repo.dir()
        .join("runs")
        .join(hex::encode(run))
        .join("delegation")
}

/// Reads the run's Delegation. [`CliError::UnknownRun`] if it has none.
pub fn read_delegation(
    repo: &Repo,
    run: &[u8; 16],
) -> Result<SignedRecord<DelegationRecord>, CliError> {
    let path = delegation_path(repo, run);
    let bytes = match read_bounded(&path, MAX_DELEGATION_FILE_LEN) {
        Ok(bytes) => bytes,
        Err(e) if e.kind() == io::ErrorKind::NotFound => {
            return Err(CliError::UnknownRun(hex::encode(run)))
        }
        Err(source) => return Err(CliError::io(path, source)),
    };
    let stored = StoredRecord::decode(&bytes).map_err(KernelError::from)?;
    Ok(stored.to_signed().map_err(KernelError::from)?)
}

/// Reads a signer's public key file, or `None` if it has none. A file that
/// doesn't decode, or holds a key with another Key_ID, is corrupt.
pub fn read_signer(repo: &Repo, id: &KeyId) -> Result<Option<PublicKey>, CliError> {
    let path = signer_path(repo, id);
    let bytes = match read_bounded(&path, MAX_SIGNER_FILE_LEN) {
        Ok(bytes) => bytes,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(source) => return Err(CliError::io(path, source)),
    };
    match PublicKeyFile::decode(&bytes) {
        Ok(file) if file.key.key_id() == *id => Ok(Some(file.key)),
        _ => Err(corrupt_signer(&path)),
    }
}

/// Makes sure `.ord/signers/<Key_ID hex>` holds `key` (Requirements 5.9, 7.8).
///
/// An existing file must hold exactly this key's `pqvcs/publickey/v1` bytes;
/// anything else is a corrupt signer file, and the file is left as it is. When
/// the file is absent, the bytes are staged in a unique temporary file in
/// `repo.dir()`, flushed with `sync_all`, closed, renamed atomically into
/// `signers/<Key_ID hex>`, and `signers/` is flushed before this returns.
pub fn ensure_signer_file(repo: &Repo, key: &PublicKey) -> Result<(), CliError> {
    let path = signer_path(repo, &key.key_id());
    let bytes = PublicKeyFile { key: key.clone() }.encode()?;
    match read_bounded(&path, MAX_SIGNER_FILE_LEN) {
        Ok(existing) if existing == bytes => return Ok(()),
        Ok(_) => return Err(corrupt_signer(&path)),
        Err(e) if e.kind() == io::ErrorKind::NotFound => {}
        Err(source) => return Err(CliError::io(path, source)),
    }

    atomic_publish_file(
        &path,
        &bytes,
        AtomicPublishOptions::default()
            .with_temp_prefix("signer.tmp")
            .with_temp_dir(repo.dir())
            .with_sync_parent_dir(false),
    )
    .map_err(|err| CliError::io(err.path, err.source))?;
    match path.parent() {
        Some(dir) => flush_dir(dir),
        None => Ok(()),
    }
}

/// Publishes run `run`'s Delegation (Requirements 5.9, 13.2): first the
/// delegator's signer file through [`ensure_signer_file`], then the new
/// `.ord/runs/<Run_ID hex>/delegation` staged in a unique temporary directory
/// in `repo.dir()`, flushed, renamed atomically into `runs/<Run_ID hex>`, and
/// `runs/` flushed. A Delegation file therefore never exists without the signer
/// file it verifies under, even in a repository where the delegator has
/// recorded nothing yet.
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
    match fs::symlink_metadata(&dir) {
        Ok(_) => {
            return Err(CliError::io(
                dir,
                io::Error::new(io::ErrorKind::AlreadyExists, "agent run already exists"),
            ));
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => {}
        Err(source) => return Err(CliError::io(dir, source)),
    }

    let staging = make_temp_dir(repo.dir(), "run.tmp")?;
    let staged_delegation = staging.join("delegation");
    let write_result = File::create_new(&staged_delegation).and_then(|mut file| {
        file.write_all(&bytes)?;
        file.sync_all()
    });
    if let Err(source) = write_result {
        let _ = fs::remove_dir_all(&staging);
        return Err(CliError::io(staged_delegation, source));
    }
    if let Err(err) = flush_dir(&staging) {
        let _ = fs::remove_dir_all(&staging);
        return Err(err);
    }
    if let Err(source) = rename_with_retry(&staging, &dir) {
        let _ = fs::remove_dir_all(&staging);
        return Err(CliError::io(dir, source));
    }
    flush_dir(&runs)
}

/// Creates a unique staging directory in `repo_dir`.
fn make_temp_dir(repo_dir: &Path, prefix: &str) -> Result<PathBuf, CliError> {
    for _ in 0..TEMP_TRIES {
        let random = hex::encode(ChangeId::random()?.0);
        let path = repo_dir.join(format!("{prefix}-{}-{random}", std::process::id()));
        match fs::create_dir(&path) {
            Ok(()) => return Ok(path),
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {}
            Err(source) => return Err(CliError::io(path, source)),
        }
    }
    Err(CliError::io(
        repo_dir,
        io::Error::new(
            io::ErrorKind::AlreadyExists,
            "no free temporary staging directory name",
        ),
    ))
}

fn corrupt_signer(path: &Path) -> CliError {
    CliError::io(
        path,
        io::Error::new(
            io::ErrorKind::InvalidData,
            "corrupt signer file: it doesn't hold this signer's public key",
        ),
    )
}

/// Signature-dependent tests: they generate, load and verify keys, so they
/// run in both builds (the `backend_tests` marker of issue #20).
#[cfg(test)]
mod backend_tests;

#[cfg(test)]
mod env_tests;
