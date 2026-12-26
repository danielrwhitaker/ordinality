use boundary::ensure_key_store_outside_repo;
use cases_1::safe_base_env;
use pqvcs_cli_core::error::CliError;
use pqvcs_cli_core::helpers::read_bounded;
use pqvcs_cli_core::keys::boundary::{
    ensure_key_store_outside_repo_in, ensure_key_store_outside_repo_with, env_setting_hint,
    env_setting_placeholder, escape_path, key_store_in_wc_error,
};
use pqvcs_cli_core::keys::{
    boundary, delegation_path, device_signer, device_signer_verified, ensure_signer_file,
    existing_device_signer_verified, key_store_check_count, publish_delegation, read_delegation,
    read_signer, reset_key_store_check_count, signer_from, signer_path,
    signer_with_credentials_and_notice, AgentCredentials, LazySigner, Signer, SignerProvider,
    AGENT_KEY_VAR, AGENT_RUN_VAR, MAX_DELEGATION_FILE_LEN, MAX_SIGNER_FILE_LEN,
};
use pqvcs_cli_core::repo::Repo;
use pqvcs_kernel::crypto::{default_composite_algorithm, KeyPair, Profile, SigAlgorithm};
use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::record::{DelegationRecord, PublicKeyFile, SignedRecord, StoredRecord};
use pqvcs_kernel::KernelError;
use pqvcs_keystore::{device_entry_name, KeyStore};
use std::ffi::OsString;
use std::fs::{self};
use std::io::{self};
use std::path::{Path, PathBuf};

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
        let path = pqvcs_cli_core::test_tmp::temp_root().join(format!(
            "ord-keys-test-{}-{n}-{}",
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
fn env_of(vars: &[(&str, &str)]) -> impl Fn(&str) -> Option<OsString> + use<> {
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
        SignedRecord::sign(&delegation(&f, &agent), &f.device, f.repo.config().profile).unwrap();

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
        SignedRecord::sign(&delegation(&f, &agent), &f.device, f.repo.config().profile).unwrap();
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

fn temp_entries(dir: &Path) -> Vec<String> {
    fs::read_dir(dir)
        .unwrap()
        .filter_map(|entry| {
            let name = entry.unwrap().file_name().to_string_lossy().into_owned();
            name.contains(".tmp-").then_some(name)
        })
        .collect()
}

#[test]
fn ensure_signer_file_publishes_atomically_and_leaves_directories_clean() {
    let f = fixture();
    let (other, _) = agent_key(Profile::Default);
    let path = signer_path(&f.repo, &other.key_id());
    let signers_dir = f.repo.dir().join("signers");
    let _ = pqvcs_cli_core::repo::dir_flush_log::take();

    ensure_signer_file(&f.repo, other.public()).unwrap();

    let flushed = pqvcs_cli_core::repo::dir_flush_log::take();
    assert_eq!(flushed, vec![signers_dir.clone()]);
    assert_eq!(
        PublicKeyFile::decode(&fs::read(&path).unwrap())
            .unwrap()
            .key,
        other.public().clone()
    );
    assert!(
        temp_entries(f.repo.dir()).is_empty(),
        "no staging files left in repo dir"
    );
    assert!(
        temp_entries(&signers_dir).is_empty(),
        "no staging files left in signers dir"
    );

    // Re-running with the same key is a no-op and does not flush again.
    ensure_signer_file(&f.repo, other.public()).unwrap();
    assert!(pqvcs_cli_core::repo::dir_flush_log::take().is_empty());
}

mod cases_1;
mod credentials_tests;
mod verified_store_tests;
