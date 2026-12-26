//! The benchmark runner and its per-action measurements (Requirements 15.1,
//! 15.3, 15.4, 15.5).
//!
//! Each configuration is one signature algorithm, one writer count and one
//! change size. For the two log profiles the runner:
//!
//! 1. enrolls one real key per writer in a fresh Identity_Log, as first-device
//!    enrollments. That log's [`KeyStateModel`] is the [`KeyResolver`] and its
//!    length is the `identity_position` (design.md, "Writer keys");
//! 2. opens a file-backed repository log behind a [`Mutex`], so appends are
//!    serialized as they would be on a single server that orders lands;
//! 3. starts one OS thread per writer. Each builds its workload, fills in the
//!    actor Key_ID from its own key, and for each action times signing,
//!    standalone verification and `append`.
//!
//! Append time is measured from just after the mutex is acquired to when
//! `append` returns. It includes the one signature verification that `append`
//! does while it holds the mutex, the key-state checks, and the durable write
//! (`sync_data`) of the file-backed storage. It excludes time spent waiting
//! for the mutex.
//!
//! ECDSA P-384 alone is never a log profile (Requirement 15.3). It is
//! measured as a raw sign and verify primitive over the same payloads, with
//! each writer thread holding its own key and no log.
//!
//! Whichever writer's append makes the repository log's length a multiple of
//! the batch size closes the batch while it still holds the mutex, and
//! `close_batch` is timed. After the writers finish, a final partial batch is
//! closed, so every entry is under a checkpoint. Then the Identity_Log is
//! verified with `verify_identity_log` and the repository log with
//! `verify_full_log`, using the model the first returned and the log's own
//! root. The repository log's entries are read from storage before the clock
//! starts, so the full-log verification time is the check itself. A report
//! that doesn't pass is an error, not a number.
//!
//! Throughput is actions per second of wall-clock time, from the moment the
//! first writer starts its first action (after building its workload) to
//! the moment the last writer finishes its last append.
use std::fmt;
use std::io;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use aws_lc_rs::rand::SystemRandom;
use aws_lc_rs::signature::{
    EcdsaKeyPair, KeyPair as _, UnparsedPublicKey, ECDSA_P384_SHA384_ASN1,
    ECDSA_P384_SHA384_ASN1_SIGNING,
};
use pqvcs_kernel::clock::SystemClock;
use pqvcs_kernel::crypto::{KeyPair, Profile};
use pqvcs_kernel::encoding::{Canonical, DomainTag};
use pqvcs_kernel::error::KernelError;
use pqvcs_kernel::hash::HashAlgorithm;
use pqvcs_kernel::identity::{KeyStateModel, RecoveryPolicy};
use pqvcs_kernel::log::{
    ActionLog, ConcurrentActionLog, FileLogStorage, LogConfig, LogKind, LogStorage,
    MemoryLogStorage, StoredEntry,
};
use pqvcs_kernel::record::{
    verify_payload, IdentityChange, IdentityRecord, Payload, SignedHeader, SignedRecord,
};
use pqvcs_kernel::verify::Verifier;

use crate::stats::Summary;
use crate::workload::{generate, WorkloadConfig};

/// Bytes the file log adds around each stored entry: a 4-byte length prefix
/// and a 4-byte CRC32C (see `pqvcs_kernel::log::file`). The runner's tests
/// check the per-action sizes against the real file length.
pub const FRAME_OVERHEAD: u64 = 8;

/// The hash used for Object_IDs, Entry_IDs and the logs.
const HASH: HashAlgorithm = HashAlgorithm::Sha384;

/// The client time stamped on enrollments. Informational only.
const ENROLL_CLIENT_TIME: u64 = 1_700_000_000_000;

/// A signature algorithm under comparison (Requirement 15.3).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Algorithm {
    /// The composite Default_Profile signature: ML-DSA-87 and ECDSA P-384.
    Composite,
    /// ML-DSA-87 alone: the Strict_Profile.
    MlDsa87,
    /// ECDSA P-384 alone. A raw primitive, never a log profile.
    EcdsaP384,
}

impl Algorithm {
    /// Every algorithm, in report order.
    pub const ALL: [Self; 3] = [Self::Composite, Self::MlDsa87, Self::EcdsaP384];

    /// The name used in reports and file names.
    pub fn label(&self) -> &'static str {
        match self {
            Self::Composite => "composite",
            Self::MlDsa87 => "ml-dsa-87",
            Self::EcdsaP384 => "ecdsa-p384",
        }
    }

    /// The log profile this algorithm is, or `None` for the raw primitive.
    pub fn profile(&self) -> Option<Profile> {
        match self {
            Self::Composite => Some(Profile::Default),
            Self::MlDsa87 => Some(Profile::Strict),
            Self::EcdsaP384 => None,
        }
    }
}

/// An error from a benchmark run.
#[derive(Debug)]
pub enum BenchError {
    /// The kernel rejected something.
    Kernel(KernelError),
    /// A file or thread could not be created.
    Io(io::Error),
    /// A cryptographic primitive outside the kernel failed.
    Crypto(&'static str),
    /// A writer thread panicked, or the log's mutex was poisoned.
    Thread(&'static str),
    /// The options can't produce a run.
    Config(&'static str),
    /// A finished log failed verification, so its timing means nothing.
    Verification(String),
}

impl fmt::Display for BenchError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Kernel(e) => write!(f, "kernel error: {e}"),
            Self::Io(e) => write!(f, "I/O error: {e}"),
            Self::Crypto(what) => write!(f, "crypto error: {what}"),
            Self::Thread(what) => write!(f, "thread error: {what}"),
            Self::Config(what) => write!(f, "invalid options: {what}"),
            Self::Verification(what) => write!(f, "log verification failed: {what}"),
        }
    }
}

impl std::error::Error for BenchError {}

impl From<KernelError> for BenchError {
    fn from(e: KernelError) -> Self {
        Self::Kernel(e)
    }
}

impl From<io::Error> for BenchError {
    fn from(e: io::Error) -> Self {
        Self::Io(e)
    }
}

/// The options of a whole benchmark run.
#[derive(Debug, Clone)]
pub struct BenchConfig {
    /// The workload seed.
    pub seed: u64,
    /// Writer counts, one configuration each.
    pub writers: Vec<usize>,
    /// Change sizes in bytes, one configuration each.
    pub sizes: Vec<usize>,
    /// Actions in each configuration, split across its writers as evenly as
    /// possible. A configuration never runs more writers than actions.
    pub actions_per_config: usize,
    /// Entries per checkpoint batch. A batch closes each time the repository
    /// log's length reaches a multiple of this.
    pub batch_size: usize,
    /// The chunking report's file size in MiB.
    pub chunking_file_mib: usize,
    /// Where the results go. Log files live in a scratch directory inside it
    /// for the length of the run.
    pub out: PathBuf,
}

/// The measurements for one configuration.
#[derive(Debug, Clone, PartialEq)]
pub struct ConfigResult {
    /// The signature algorithm.
    pub algorithm: Algorithm,
    /// The configured writer count (all of them are enrolled).
    pub writers: usize,
    /// The change size in bytes.
    pub change_size: usize,
    /// Actions signed.
    pub actions: usize,
    /// Per-action signing time, in nanoseconds.
    pub sign_ns: Summary,
    /// Per-action standalone verification time, in nanoseconds.
    pub verify_ns: Summary,
    /// Per-action `append` time under the mutex, in nanoseconds. Log profiles only.
    pub append_ns: Option<Summary>,
    /// Signature length in bytes (the DER ECDSA half varies).
    pub signature_bytes: Summary,
    /// Stored bytes per action: envelope, payload, signature and framing.
    /// Log profiles only.
    pub bytes_per_action: Option<Summary>,
    /// Signature bytes over signature, payload and change content bytes,
    /// summed over the configuration. Log profiles only.
    pub signature_share: Option<f64>,
    /// Time to sign each batch's checkpoint, in nanoseconds. Log profiles only.
    pub checkpoint_ns: Option<Summary>,
    /// Batches closed: one per full batch, plus one for a final partial batch.
    /// Zero for raw ECDSA.
    pub checkpoints: usize,
    /// Time to verify the finished repository log with `verify_full_log`, in
    /// nanoseconds. Log profiles only.
    pub full_log_verify_ns: Option<u64>,
    /// Actions per second of wall-clock time, first writer start to last append.
    pub throughput: f64,
}
/// Raw measurements from one or more writers.
#[derive(Debug, Default)]
struct Samples {
    sign_ns: Vec<u64>,
    verify_ns: Vec<u64>,
    append_ns: Vec<u64>,
    signature_bytes: Vec<u64>,
    entry_bytes: Vec<u64>,
    /// Sum of signature bytes.
    signature_total: u64,
    /// Sum of signature, payload and change content bytes.
    share_total: u64,
    /// Nanoseconds `close_batch` took, one per batch.
    checkpoint_ns: Vec<u64>,
    /// When the earliest writer started its first action.
    first_start: Option<Instant>,
    /// When the latest writer finished its last action.
    last_end: Option<Instant>,
}
impl Samples {
    fn merge(&mut self, other: Samples) {
        self.sign_ns.extend(other.sign_ns);
        self.verify_ns.extend(other.verify_ns);
        self.append_ns.extend(other.append_ns);
        self.signature_bytes.extend(other.signature_bytes);
        self.entry_bytes.extend(other.entry_bytes);
        self.signature_total = self.signature_total.saturating_add(other.signature_total);
        self.share_total = self.share_total.saturating_add(other.share_total);
        self.checkpoint_ns.extend(other.checkpoint_ns);
        self.first_start = match (self.first_start, other.first_start) {
            (Some(a), Some(b)) => Some(a.min(b)),
            (a, b) => a.or(b),
        };
        self.last_end = match (self.last_end, other.last_end) {
            (Some(a), Some(b)) => Some(a.max(b)),
            (a, b) => a.or(b),
        };
    }
    /// Wall-clock time from the first writer's start to the last append.
    fn wall(&self) -> Duration {
        match (self.first_start, self.last_end) {
            (Some(a), Some(b)) => b.saturating_duration_since(a),
            _ => Duration::ZERO,
        }
    }
}

fn nanos(since: Instant) -> u64 {
    u64::try_from(since.elapsed().as_nanos()).unwrap_or(u64::MAX)
}

fn len64(n: usize) -> u64 {
    u64::try_from(n).unwrap_or(u64::MAX)
}

/// How many of `total` actions writer `index` of `writers` does: an even
/// split, with the first `total % writers` writers doing one more.
fn share(total: usize, writers: usize, index: usize) -> usize {
    let base = total.checked_div(writers).unwrap_or(0);
    let extra = total.checked_rem(writers).unwrap_or(0);
    if index < extra {
        base.saturating_add(1)
    } else {
        base
    }
}

/// Everything the writers of one log configuration share.
struct Shared<'a> {
    profile: Profile,
    seed: u64,
    change_size: usize,
    keys: &'a [KeyPair],
    resolver: &'a KeyStateModel,
    identity_position: u64,
    log: &'a ConcurrentActionLog<FileLogStorage>,
    log_key: &'a KeyPair,
    batch_size: u64,
}

/// Closes a batch and returns how long `close_batch` took, in nanoseconds.
fn timed_close<S: LogStorage>(
    log: &mut ActionLog<S>,
    log_key: &KeyPair,
) -> Result<u64, BenchError> {
    let start = Instant::now();
    let checkpoint = log.close_batch(log_key)?;
    let ns = nanos(start);
    // The checkpoint is only timed, not kept.
    drop(checkpoint);
    Ok(ns)
}

/// Closes a batch on a concurrent log and returns how long `close_batch` took, in nanoseconds.
fn timed_close_concurrent<S: LogStorage>(
    log: &ConcurrentActionLog<S>,
    log_key: &KeyPair,
) -> Result<u64, BenchError> {
    let start = Instant::now();
    let checkpoint = log.close_batch(log_key)?;
    let ns = nanos(start);
    drop(checkpoint);
    Ok(ns)
}

/// Generates one key per writer for `profile`.
pub fn generate_keys(profile: Profile, count: usize) -> Result<Vec<KeyPair>, BenchError> {
    (0..count)
        .map(|_| KeyPair::generate(profile).map_err(BenchError::from))
        .collect()
}

/// An Identity_Log with every key enrolled, ready to resolve writer keys.
struct Enrolled {
    model: KeyStateModel,
    /// The Identity_Log's length: every enrolled key is `Valid` at this position.
    position: u64,
    /// The Identity_Log's entries, for `verify_identity_log`.
    entries: Vec<StoredEntry>,
    /// The Identity_Log's recovery policy.
    policy: RecoveryPolicy,
    /// The Identity_Log's own root.
    root: Vec<u8>,
}

/// Enrolls each key as the first device of its own account in a fresh
/// Identity_Log of `profile`, through `ActionLog::append`, so each enrollment
/// is verified and authorized as in production.
fn enroll(profile: Profile, keys: &[KeyPair]) -> Result<Enrolled, BenchError> {
    // The policy needs an admin key; no enrollment here requires admin approval.
    let admin = KeyPair::generate(profile)?;
    let policy = RecoveryPolicy::new(&[admin.public().clone()], 1, false)?;
    let mut log = ActionLog::open(
        MemoryLogStorage::new(),
        LogConfig {
            log_id: b"bench/identity".to_vec(),
            kind: LogKind::Identity { policy },
            profile,
            alg: HASH,
        },
        Box::new(SystemClock),
    )?;
    // An identity log resolves keys from its own records, so this resolver is not consulted.
    let unused = KeyStateModel::new();
    for (i, key) in keys.iter().enumerate() {
        let record = IdentityRecord {
            account: format!("writer-{i}").into_bytes(),
            subject: key.key_id(),
            change: IdentityChange::FirstDeviceEnrollment {
                public_key: key.public().clone(),
            },
            client_time: ENROLL_CLIENT_TIME,
        };
        let signed = SignedRecord::sign(&record, key, profile)?;
        log.append(&signed.payload, &signed.signature, &unused, 0)?;
    }
    let model = log
        .key_state_model()
        .cloned()
        .ok_or(BenchError::Thread("identity log has no key-state model"))?;
    let entries = log.storage().iter().collect::<Result<Vec<_>, _>>()?;
    Ok(Enrolled {
        model,
        position: log.len(),
        entries,
        policy: log
            .policy()
            .cloned()
            .ok_or(BenchError::Thread("identity log has no policy"))?,
        root: log.root()?,
    })
}

/// One writer: builds its workload, then signs, verifies and appends each action.
fn run_writer(shared: &Shared<'_>, writer: usize, count: usize) -> Result<Samples, BenchError> {
    let key = shared
        .keys
        .get(writer)
        .ok_or(BenchError::Config("fewer keys than writers"))?;
    let workload = generate(&WorkloadConfig {
        seed: shared.seed,
        writer: len64(writer),
        change_size: shared.change_size,
        actions: count,
        alg: HASH,
    })?;
    let header = SignedHeader::for_key(key.public());
    let mut out = Samples {
        first_start: Some(Instant::now()),
        ..Samples::default()
    };
    for (mut record, change) in workload.actions.into_iter().zip(&workload.changes) {
        // The generator's actor is a placeholder; the real key signs.
        record.actor = key.key_id();
        let payload = Payload {
            header: header.clone(),
            record,
        }
        .encode()?;

        let start = Instant::now();
        let signature = key.sign(&payload)?;
        out.sign_ns.push(nanos(start));

        let start = Instant::now();
        verify_payload(
            DomainTag::ACTION,
            shared.profile,
            key.public(),
            &payload,
            &signature,
        )?;
        out.verify_ns.push(nanos(start));

        let start = Instant::now();
        let envelope = shared.log.append(
            &payload,
            &signature,
            shared.resolver,
            shared.identity_position,
        )?;
        out.append_ns.push(nanos(start));
        if envelope
            .index
            .checked_add(1)
            .and_then(|n| n.checked_rem(shared.batch_size))
            == Some(0)
        {
            out.checkpoint_ns
                .push(timed_close_concurrent(shared.log, shared.log_key)?);
        }
        out.last_end = Some(Instant::now());

        let sig_len = len64(signature.bytes().len());
        let payload_len = len64(payload.len());
        let content_len = len64(change.content.len());
        let stored = StoredEntry {
            envelope: envelope.encode()?,
            payload,
            signature,
        };
        out.entry_bytes
            .push(len64(stored.encode()?.len()).saturating_add(FRAME_OVERHEAD));
        out.signature_bytes.push(sig_len);
        out.signature_total = out.signature_total.saturating_add(sig_len);
        out.share_total = out
            .share_total
            .saturating_add(sig_len)
            .saturating_add(payload_len)
            .saturating_add(content_len);
    }
    Ok(out)
}

/// Runs one composite or ML-DSA-87 configuration through real logs.
///
/// `pool` holds at least `writers` keys of the algorithm's profile, and
/// `log_key` signs the checkpoints and must be of that profile. The
/// repository log is written to `log_path`, which must not exist.
pub fn run_log_config(
    algorithm: Algorithm,
    pool: &[KeyPair],
    log_key: &KeyPair,
    config: &RunConfig,
    log_path: &Path,
) -> Result<ConfigResult, BenchError> {
    let profile = algorithm
        .profile()
        .ok_or(BenchError::Config("not a log profile"))?;
    let keys = pool
        .get(..config.writers)
        .ok_or(BenchError::Config("fewer keys than writers"))?;
    let batch_size = u64::try_from(config.batch_size)
        .ok()
        .filter(|&b| b > 0)
        .ok_or(BenchError::Config("batch size must be at least 1"))?;
    let enrolled = enroll(profile, keys)?;
    let (action_log, _) = ActionLog::open_file(
        log_path,
        LogConfig {
            log_id: b"bench/repo".to_vec(),
            kind: LogKind::Repo,
            profile,
            alg: HASH,
        },
        Box::new(SystemClock),
    )?;
    let log = ConcurrentActionLog::new(action_log);
    let shared = Shared {
        profile,
        seed: config.seed,
        change_size: config.change_size,
        keys,
        resolver: &enrolled.model,
        identity_position: enrolled.position,
        log: &log,
        log_key,
        batch_size,
    };
    let mut samples = run_writers(config, |writer, count| run_writer(&shared, writer, count))?;
    let mut log = log.into_inner()?;
    // Close the final partial batch, so every entry is under a checkpoint.
    if log.len().checked_rem(batch_size) != Some(0) {
        samples.checkpoint_ns.push(timed_close(&mut log, log_key)?);
    }
    let full_log_verify_ns = verify_logs(profile, &enrolled, &log)?;
    let mut result = summarize(algorithm, config, samples, true)?;
    result.full_log_verify_ns = Some(full_log_verify_ns);
    Ok(result)
}

/// Verifies the Identity_Log, then the repository log, and returns the time
/// the repository log's `verify_full_log` took, in nanoseconds.
///
/// The repository log is checked against the model `verify_identity_log`
/// rebuilt and against its own root.
fn verify_logs(
    profile: Profile,
    enrolled: &Enrolled,
    log: &ActionLog<FileLogStorage>,
) -> Result<u64, BenchError> {
    let verifier = Verifier::new(profile, HASH);
    let (report, model) = verifier.verify_identity_log(
        enrolled.entries.iter().cloned(),
        &enrolled.policy,
        Some(&enrolled.root),
    );
    if !report.passed() {
        return Err(BenchError::Verification(format!(
            "identity log: {:?}",
            report.first_failure
        )));
    }
    // Read the entries before the clock starts, so the time is the check itself.
    let entries = log.storage().iter().collect::<Result<Vec<_>, _>>()?;
    let root = log.root()?;
    let start = Instant::now();
    let report = verifier.verify_full_log(entries, &model, &model, Some(&root));
    let ns = nanos(start);
    if !report.passed() {
        return Err(BenchError::Verification(format!(
            "repo log: {:?}",
            report.first_failure
        )));
    }
    Ok(ns)
}

/// One raw ECDSA writer: its own key, no log.
fn run_ecdsa_writer(
    seed: u64,
    change_size: usize,
    writer: usize,
    count: usize,
) -> Result<Samples, BenchError> {
    let key = EcdsaKeyPair::generate(&ECDSA_P384_SHA384_ASN1_SIGNING)
        .map_err(|_| BenchError::Crypto("ECDSA key generation"))?;
    let public = UnparsedPublicKey::new(&ECDSA_P384_SHA384_ASN1, key.public_key().as_ref());
    let rng = SystemRandom::new();
    let workload = generate(&WorkloadConfig {
        seed,
        writer: len64(writer),
        change_size,
        actions: count,
        alg: HASH,
    })?;
    let mut out = Samples {
        first_start: Some(Instant::now()),
        ..Samples::default()
    };
    for payload in workload.encoded_actions()? {
        let start = Instant::now();
        let signature = key
            .sign(&rng, &payload)
            .map_err(|_| BenchError::Crypto("ECDSA sign"))?;
        out.sign_ns.push(nanos(start));

        let start = Instant::now();
        public
            .verify(&payload, signature.as_ref())
            .map_err(|_| BenchError::Crypto("ECDSA verify"))?;
        out.verify_ns.push(nanos(start));

        out.signature_bytes.push(len64(signature.as_ref().len()));
        out.last_end = Some(Instant::now());
    }
    Ok(out)
}

/// Runs one ECDSA P-384 configuration: a raw sign and verify primitive.
pub fn run_ecdsa_config(config: &RunConfig) -> Result<ConfigResult, BenchError> {
    let samples = run_writers(config, |writer, count| {
        run_ecdsa_writer(config.seed, config.change_size, writer, count)
    })?;
    summarize(Algorithm::EcdsaP384, config, samples, false)
}

/// One configuration's parameters.
#[derive(Debug, Clone, Copy)]
pub struct RunConfig {
    /// The workload seed.
    pub seed: u64,
    /// The writer count.
    pub writers: usize,
    /// The change size in bytes.
    pub change_size: usize,
    /// Total actions, split across the writers.
    pub actions: usize,
    /// Entries per checkpoint batch.
    pub batch_size: usize,
}

/// Runs `body(writer, action_count)` on one scoped thread per writer that has
/// at least one action, and merges the samples.
fn run_writers<F>(config: &RunConfig, body: F) -> Result<Samples, BenchError>
where
    F: Fn(usize, usize) -> Result<Samples, BenchError> + Sync,
{
    if config.writers == 0 || config.actions == 0 {
        return Err(BenchError::Config("writers and actions must be at least 1"));
    }
    let body = &body;
    let results = std::thread::scope(|scope| {
        let mut handles = Vec::new();
        for writer in 0..config.writers {
            let count = share(config.actions, config.writers, writer);
            if count == 0 {
                continue;
            }
            let handle = std::thread::Builder::new()
                .name(format!("writer-{writer}"))
                .spawn_scoped(scope, move || body(writer, count))
                .map_err(BenchError::Io)?;
            handles.push(handle);
        }
        Ok::<_, BenchError>(
            handles
                .into_iter()
                .map(|h| {
                    h.join()
                        .map_err(|_| BenchError::Thread("writer thread panicked"))?
                })
                .collect::<Vec<_>>(),
        )
    })?;
    let mut merged = Samples::default();
    for r in results {
        merged.merge(r?);
    }
    Ok(merged)
}

fn summarize(
    algorithm: Algorithm,
    config: &RunConfig,
    samples: Samples,
    is_log: bool,
) -> Result<ConfigResult, BenchError> {
    let summary = |v: &[u64]| Summary::of(v).ok_or(BenchError::Thread("no measurements"));
    let wall_secs = samples.wall().as_secs_f64().max(1e-9);
    let throughput = samples.sign_ns.len() as f64 / wall_secs;
    let share = if is_log && samples.share_total > 0 {
        Some(samples.signature_total as f64 / samples.share_total as f64)
    } else {
        None
    };
    Ok(ConfigResult {
        algorithm,
        writers: config.writers,
        change_size: config.change_size,
        actions: samples.sign_ns.len(),
        sign_ns: summary(&samples.sign_ns)?,
        verify_ns: summary(&samples.verify_ns)?,
        append_ns: if is_log {
            Some(summary(&samples.append_ns)?)
        } else {
            None
        },
        signature_bytes: summary(&samples.signature_bytes)?,
        bytes_per_action: if is_log {
            Some(summary(&samples.entry_bytes)?)
        } else {
            None
        },
        signature_share: share,
        checkpoint_ns: if is_log {
            Some(summary(&samples.checkpoint_ns)?)
        } else {
            None
        },
        checkpoints: samples.checkpoint_ns.len(),
        full_log_verify_ns: None,
        throughput,
    })
}

/// Runs every algorithm at every writer count and change size.
///
/// `scratch` is a directory this function may create files in; each log file
/// is removed after its configuration. `progress` is called with one line per
/// configuration.
pub fn run_all(
    config: &BenchConfig,
    scratch: &Path,
    progress: &mut dyn FnMut(&str),
) -> Result<Vec<ConfigResult>, BenchError> {
    if config.writers.is_empty() || config.sizes.is_empty() {
        return Err(BenchError::Config("writers and sizes must not be empty"));
    }
    let most = config.writers.iter().copied().max().unwrap_or(0);
    let mut results = Vec::new();
    for algorithm in Algorithm::ALL {
        let pool = match algorithm.profile() {
            Some(profile) => generate_keys(profile, most)?,
            None => Vec::new(),
        };
        // One log key per profile, of that profile.
        let log_key = match algorithm.profile() {
            Some(profile) => Some(KeyPair::generate(profile)?),
            None => None,
        };
        for &writers in &config.writers {
            for &change_size in &config.sizes {
                let run = RunConfig {
                    seed: config.seed,
                    writers,
                    change_size,
                    actions: config.actions_per_config,
                    batch_size: config.batch_size,
                };
                progress(&format!(
                    "{} writers={writers} size={change_size} actions={}",
                    algorithm.label(),
                    config.actions_per_config
                ));
                let result = if let Some(log_key) = &log_key {
                    let path = scratch.join(format!(
                        "{}-w{writers}-s{change_size}.log",
                        algorithm.label()
                    ));
                    let r = run_log_config(algorithm, &pool, log_key, &run, &path);
                    // Best effort: the scratch directory is removed by the caller too.
                    let _ = std::fs::remove_file(&path);
                    r?
                } else {
                    run_ecdsa_config(&run)?
                };
                results.push(result);
            }
        }
    }
    Ok(results)
}

#[cfg(test)]
mod tests;
