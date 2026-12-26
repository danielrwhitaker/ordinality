//! Stop-priority intake (task 3.14).
//!
//! This module serializes validated same-account stops against ordinary land
//! installation with one compare-and-published fenced prefix state. The state
//! carries the ordinary HWM tuple and three monotone deny cursors: installed
//! entries, independently floored entries and entries already drained to the
//! journal. Stops remain reducible while ordinary admission is closed, but an
//! ordinary land may install only when the exact HWM and deny generation it
//! prepared against are still current.
//!
//! The durable order is deliberately narrow: create and synchronize the exact
//! immutable deny entry first, then compare-advance the fenced prefix state and
//! synchronize it, and only then accept independent floor statements. A stop
//! is `Pending` after local durable intake; it becomes `Received` only after a
//! quorum of distinct signed floor statements binds that exact tip entry and
//! the local floor cursor is synchronized. Restart always begins closed for
//! ordinary work and must reconcile fresh independent floor evidence before
//! reopening.
//!
//! Stop credential signatures and proof-of-possession are validated by the
//! authority-intake caller before constructing [`StopPriorityRequest`]. This
//! module owns the durable ordering, generation linearization, replay key and
//! fence interaction; it does not perform network I/O, wall-clock expiry or
//! journal sequencing beyond the explicit fenced cursors supplied here.

use std::collections::BTreeSet;
use std::error::Error;
use std::fmt;

use pqvcs_server_error::error::StorageFailure;
use pqvcs_server_foundation::rec_codec::{
    check_record_size, put_b, put_u64, HashAlg, Reader, RecordError, RecordErrorKind,
    MAX_RECORD_BYTES,
};
use pqvcs_server_foundation::storage::{
    FenceToken, PublishMode, PublishReceipt, StorageFs, StoragePath,
};
use pqvcs_server_identity::identity_replay::NativeDigest;
use pqvcs_server_identity::lineage_stop::{
    LineageStops, StopEdgeId, StopError, StopLineage, StopRequest,
};
use pqvcs_server_ops::envelope_v2::NativeHash;
use pqvcs_server_ops::group_boundary::Tuple;
use pqvcs_server_proofs::floor_custody::{
    deny_entry_digest, validate_exact_prefix, verify_empty_floor_read, verify_signed_floor,
    FloorCustodyError, FloorQuorum, FloorRecovery, FloorRecoveryInput, FloorRecoveryOutcome,
    FloorSignatureVerifier, FloorStorageFs,
};
use pqvcs_server_proofs::intake_fence::{
    DenyEntry, DenyPackage, FloorChallenge, FloorReadResponse, Signed,
};

const STATE_TAG: &[u8] = b"pqvcs/stop-priority/state/v1\0";
const MAX_STATE_BYTES: usize = 256;

fn native(hash: HashAlg) -> NativeHash {
    match hash {
        HashAlg::Sha384 => NativeHash::Sha384,
        HashAlg::Sha512 => NativeHash::Sha512,
    }
}

fn tuple_shape(tuple: &Tuple, quorum: &FloorQuorum) -> bool {
    tuple
        .validate_shape(quorum.storage_role, native(quorum.native_hash))
        .is_ok()
}

fn tuple_advances(old: &Tuple, new: &Tuple) -> bool {
    new.count > old.count && new.end > old.end
}

/// Facts and exact bytes for one validated stop request.
///
/// `stop_payload` is the unsigned original payload whose native digest is the
/// replay key. `packages` are the detached original credential signatures in
/// any order; intake canonicalizes them into the immutable deny-entry list and
/// refuses duplicate packages. The issuer/target fields must be replayed at
/// the pre-state under which those credentials were validated.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StopPriorityRequest {
    /// Issuer resolved at the signed pre-state.
    pub issuer: StopLineage,
    /// Target resolved at the signed pre-state.
    pub target: StopLineage,
    /// Target generation signed in the stop payload.
    pub expected_generation: u64,
    /// HWM tuple at the authority-validation pre-state.
    pub validated_hwm: Tuple,
    /// Deny generation at the authority-validation pre-state.
    pub validated_deny_generation: u64,
    /// Target successor key signed in the stop payload.
    pub target_key: [u8; 48],
    /// Exact unsigned stop payload bytes.
    pub stop_payload: Vec<u8>,
    /// Detached original credential signature packages.
    pub packages: Vec<DenyPackage>,
    /// Serialized acceptance time for issuer-key validity.
    pub at_ms: u64,
    /// Active lineages in the target account immediately before intake.
    pub active_lineages: usize,
}

/// Durable acknowledgement state for one intake request.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum StopIntakeStatus {
    /// The exact deny entry and local fence are durable, but the independent
    /// floor quorum has not yet been synchronized.
    Pending,
    /// The exact tip entry has a quorum of independently signed floor
    /// statements and the local floor cursor is durable.
    Received,
}

/// Result of a successful stop intake or exact retry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StopIntakeReceipt {
    /// Native digest of the exact original stop payload.
    pub payload_digest: Vec<u8>,
    /// Global zero-based deny fence assigned to this entry.
    pub fence: u64,
    /// Signed pre-stop target generation.
    pub expected_generation: u64,
    /// Installed stop generation.
    pub installed_generation: u64,
    /// Current durable acknowledgement state.
    pub status: StopIntakeStatus,
}

/// Expected ordinary-install fence facts captured before ordinary work.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OrdinaryInstallFence {
    /// HWM tuple the ordinary installer prepared against.
    pub old_hwm: Tuple,
    /// Installed deny-entry count (next zero-based fence) at preparation time.
    pub deny_generation: u64,
    /// Lineages whose ordinary power the pending land depends on.
    pub dependent_lineages: Vec<[u8; 16]>,
}

/// Recovery proof produced only by the intake's signed-evidence verifiers.
#[derive(Debug)]
pub struct VerifiedStopFloor {
    domain: [u8; 16],
    head_generation: u64,
    head_fence: FenceToken,
    entries: Vec<DenyEntry>,
    operators: BTreeSet<[u8; 16]>,
}

/// Exact stop-priority intake failure.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StopPriorityError {
    /// Semantically inconsistent input before any storage mutation.
    MalformedInput(&'static str),
    /// Canonical record codec failure.
    Codec(RecordError),
    /// Task-2.14 stop-authority refusal.
    Stop(StopError),
    /// Storage failed.
    Storage(StorageFailure),
    /// Independent floor evidence or recovery failed.
    Floor(FloorCustodyError),
    /// The compare-and-published HWM/deny-generation fence changed underneath
    /// this operation. The loser is refused rather than rebased.
    FencedPrefixChanged,
    /// Ordinary admission is closed because a floor/journal reconciliation is
    /// missing or a persistence result is uncertain.
    Closed,
    /// Recovered independent floor evidence does not cover the exact durable
    /// deny tip.
    MissingFloor {
        /// Lowest unsigned or unfloored deny fence.
        fence: u64,
    },
    /// An ordinary land depends on a lineage with a live inbound stop edge.
    StoppedDependency {
        /// Dependent stopped lineage.
        lineage: [u8; 16],
        /// Live inbound stop edge.
        edge: StopEdgeId,
    },
    /// A generation or fence does not fit in the wire type.
    GenerationOverflow,
    /// A core invariant failed.
    Internal,
}

impl StopPriorityError {
    /// Stable machine-readable refusal code.
    pub fn code(&self) -> &'static str {
        match self {
            Self::MalformedInput(_) => "ERR_STOP_PRIORITY_MALFORMED_INPUT",
            Self::Codec(error) => error.kind.code(),
            Self::Stop(error) => error.code(),
            Self::Storage(error) => error.code(),
            Self::Floor(error) => error.code(),
            Self::FencedPrefixChanged => "ERR_STOP_PRIORITY_FENCED_PREFIX_CHANGED",
            Self::Closed => "ERR_STOP_PRIORITY_CLOSED",
            Self::MissingFloor { .. } => "ERR_STOP_PRIORITY_MISSING_FLOOR",
            Self::StoppedDependency { .. } => "ERR_STOP_PRIORITY_STOPPED_DEPENDENCY",
            Self::GenerationOverflow => "ERR_STOP_PRIORITY_GENERATION_OVERFLOW",
            Self::Internal => "ERR_INTERNAL",
        }
    }
}

impl fmt::Display for StopPriorityError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::MalformedInput(what) => write!(f, "{}: {what}", self.code()),
            Self::Stop(error) => write!(f, "{}", error.code()),
            Self::Floor(error) => write!(f, "{error}"),
            Self::MissingFloor { fence } => write!(f, "{} at fence {fence}", self.code()),
            _ => f.write_str(self.code()),
        }
    }
}

impl Error for StopPriorityError {}

impl From<RecordError> for StopPriorityError {
    fn from(value: RecordError) -> Self {
        Self::Codec(value)
    }
}

impl From<StopError> for StopPriorityError {
    fn from(value: StopError) -> Self {
        Self::Stop(value)
    }
}

impl From<StorageFailure> for StopPriorityError {
    fn from(value: StorageFailure) -> Self {
        Self::Storage(value)
    }
}

impl From<FloorCustodyError> for StopPriorityError {
    fn from(value: FloorCustodyError) -> Self {
        Self::Floor(value)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
#[doc(hidden)]
pub struct StopPriorityState {
    #[doc(hidden)]
    pub domain: [u8; 16],
    #[doc(hidden)]
    pub deny_next: u64,
    #[doc(hidden)]
    pub floor_next: u64,
    #[doc(hidden)]
    pub journal_next: u64,
    #[doc(hidden)]
    pub tip_hash: Vec<u8>,
    #[doc(hidden)]
    pub hwm: Tuple,
}

impl StopPriorityState {
    #[doc(hidden)]
    pub fn encode(&self, quorum: &FloorQuorum) -> Result<Vec<u8>, StopPriorityError> {
        let tip_shape = if self.deny_next == 0 {
            self.tip_hash.is_empty()
        } else {
            self.tip_hash.len() == quorum.native_hash.width()
        };
        if self.floor_next > self.deny_next
            || self.journal_next > self.deny_next
            || !tip_shape
            || !tuple_shape(&self.hwm, quorum)
        {
            return Err(StopPriorityError::MalformedInput("state cursor order"));
        }
        let mut out = STATE_TAG.to_vec();
        put_b(&mut out, &self.domain)?;
        put_u64(&mut out, self.deny_next);
        put_u64(&mut out, self.floor_next);
        put_u64(&mut out, self.journal_next);
        put_b(&mut out, &self.tip_hash)?;
        put_u64(&mut out, self.hwm.count);
        put_u64(&mut out, self.hwm.end);
        put_b(&mut out, &self.hwm.root)?;
        if out.len() > MAX_STATE_BYTES {
            return Err(StopPriorityError::MalformedInput("oversized state"));
        }
        Ok(out)
    }

    #[doc(hidden)]
    pub fn decode(bytes: &[u8], quorum: &FloorQuorum) -> Result<Self, StopPriorityError> {
        check_record_size(bytes)?;
        if !bytes.starts_with(STATE_TAG) {
            return Err(RecordError::new(RecordErrorKind::UnknownRecord, 0).into());
        }
        let mut reader = Reader::new(
            bytes
                .get(STATE_TAG.len()..)
                .ok_or(StopPriorityError::Internal)?,
        );
        let domain_span = reader.b_max(16)?;
        let domain: [u8; 16] = domain_span
            .bytes
            .try_into()
            .map_err(|_| RecordError::new(RecordErrorKind::Malformed, domain_span.start))?;
        let deny_next = reader.u64()?;
        let floor_next = reader.u64()?;
        let journal_next = reader.u64()?;
        let tip_span = reader.b_max(64)?;
        let tip_hash = tip_span.bytes.to_vec();
        let count = reader.u64()?;
        let end = reader.u64()?;
        let root_span = reader.b_max(64)?;
        let root = root_span.bytes.to_vec();
        reader.finish()?;
        if domain != quorum.domain {
            return Err(RecordError::new(RecordErrorKind::ScopeMismatch, domain_span.start).into());
        }
        let hwm = Tuple { count, end, root };
        let tip_shape = if deny_next == 0 {
            tip_hash.is_empty()
        } else {
            tip_hash.len() == quorum.native_hash.width()
        };
        if floor_next > deny_next
            || journal_next > deny_next
            || !tip_shape
            || !tuple_shape(&hwm, quorum)
        {
            return Err(RecordError::new(RecordErrorKind::InvalidValue, 0).into());
        }
        Ok(Self {
            domain,
            deny_next,
            floor_next,
            journal_next,
            tip_hash,
            hwm,
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct HeadState {
    state: StopPriorityState,
    generation: u64,
    fence: FenceToken,
}

fn hex_bytes(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len().saturating_mul(2));
    for byte in bytes {
        out.push_str(&format!("{byte:02x}"));
    }
    out
}

fn hex16(bytes: &[u8; 16]) -> String {
    hex_bytes(bytes)
}

fn path(parts: &[String]) -> Result<StoragePath, StopPriorityError> {
    StoragePath::parse(parts.join("/").as_bytes())
        .map_err(|_| StopPriorityError::MalformedInput("stop-priority path"))
}

fn base_path(domain: &[u8; 16]) -> String {
    format!("stop-priority/{}", hex16(domain))
}

fn state_path(domain: &[u8; 16]) -> Result<StoragePath, StopPriorityError> {
    path(&[base_path(domain), "state.bin".to_owned()])
}

fn entries_dir(domain: &[u8; 16]) -> String {
    format!("{}/entries", base_path(domain))
}

fn entry_path(domain: &[u8; 16], digest: &[u8]) -> Result<StoragePath, StopPriorityError> {
    path(&[entries_dir(domain), hex_bytes(digest)])
}

fn read_object<S: StorageFs>(
    storage: &mut S,
    path: &StoragePath,
    maximum: usize,
) -> Result<Vec<u8>, StopPriorityError> {
    use pqvcs_server_foundation::storage::{
        read_bounded_object, BoundedReadError, BoundedReadOptions,
    };
    let chunk_bytes = 8192.min(maximum.saturating_add(1)).max(1);
    let options = BoundedReadOptions::new(chunk_bytes, Some(maximum));
    match read_bounded_object(storage, path, options) {
        Ok(output) => Ok(output.bytes),
        Err(BoundedReadError::NotFoundAtStart | BoundedReadError::NotFoundMidRead) => {
            Err(StorageFailure::NotFound.into())
        }
        Err(BoundedReadError::SizeLimitExceeded { .. }) => {
            Err(StopPriorityError::MalformedInput("oversized stored object"))
        }
        Err(BoundedReadError::OffsetOverflow { .. }) => {
            Err(StopPriorityError::MalformedInput("stored object offset"))
        }
        Err(BoundedReadError::ZeroReadBound | BoundedReadError::ProtocolCountViolation { .. }) => {
            Err(StopPriorityError::Internal)
        }
        Err(BoundedReadError::Storage(error)) => Err(error.into()),
    }
}

fn object_metadata_if_exists<S: FloorStorageFs>(
    storage: &S,
    path: &StoragePath,
) -> Result<Option<(u64, FenceToken)>, StopPriorityError> {
    match storage.object_metadata(path) {
        Ok(metadata) => Ok(Some(metadata)),
        Err(StorageFailure::NotFound) => Ok(None),
        Err(error) => Err(error.into()),
    }
}

fn read_object_versioned<S: FloorStorageFs>(
    storage: &mut S,
    path: &StoragePath,
    maximum: usize,
) -> Result<Option<(Vec<u8>, u64, FenceToken)>, StopPriorityError> {
    for _ in 0..8 {
        let before = object_metadata_if_exists(storage, path)?;
        let bytes = match read_object(storage, path, maximum) {
            Ok(bytes) => Some(bytes),
            Err(StopPriorityError::Storage(StorageFailure::NotFound)) => None,
            Err(error) => return Err(error),
        };
        let after = object_metadata_if_exists(storage, path)?;
        match (before, bytes, after) {
            (None, None, None) => return Ok(None),
            (Some((generation, fence)), Some(bytes), Some((after_generation, after_fence)))
                if generation == after_generation && fence == after_fence =>
            {
                return Ok(Some((bytes, generation, fence)));
            }
            _ => {}
        }
    }
    Err(StorageFailure::Busy.into())
}

/// A storage-backed fenced stop-priority intake machine.
#[derive(Debug)]
pub struct StopPriorityIntake<S> {
    storage: S,
    quorum: FloorQuorum,
    stops: LineageStops,
    entries: Vec<DenyEntry>,
    head: HeadState,
    ordinary_open: bool,
    recovery_reconciled: bool,
    uncertain: bool,
}

impl<S: FloorStorageFs> StopPriorityIntake<S> {
    /// Bootstraps the initial fenced state for a domain that has no deny
    /// entries. Ordinary admission remains closed until an explicit recovery
    /// reconciliation, even for this empty floor.
    pub fn bootstrap<D: NativeDigest + ?Sized>(
        mut storage: S,
        quorum: FloorQuorum,
        initial_hwm: Tuple,
        stops: LineageStops,
        digester: &D,
    ) -> Result<Self, StopPriorityError> {
        quorum.check()?;
        if !tuple_shape(&initial_hwm, &quorum) {
            return Err(StopPriorityError::MalformedInput("initial HWM"));
        }
        let state = StopPriorityState {
            domain: quorum.domain,
            deny_next: 0,
            floor_next: 0,
            journal_next: 0,
            tip_hash: Vec::new(),
            hwm: initial_hwm,
        };
        let bytes = state.encode(&quorum)?;
        let path = state_path(&quorum.domain)?;
        match storage.publish(&path, &bytes, PublishMode::NoReplace) {
            Ok(receipt) => {
                storage.sync_dir(&path.parent())?;
                return Ok(Self {
                    storage,
                    quorum,
                    stops,
                    entries: Vec::new(),
                    head: HeadState {
                        state,
                        generation: receipt.generation,
                        fence: receipt.fence,
                    },
                    ordinary_open: false,
                    recovery_reconciled: true,
                    uncertain: false,
                });
            }
            Err(StorageFailure::AlreadyExists) => {}
            Err(error) => return Err(error.into()),
        }
        Self::open(storage, quorum, stops, digester)
    }

    /// Opens durable intake state and replays the exact zero-based deny-entry
    /// prefix selected by the fenced state. Restarted ordinary admission is
    /// always closed; call [`Self::reopen_after_recovery`] after independent
    /// floor reconciliation.
    ///
    /// `stops` is the live task-2.14 stop-edge projection replayed by the
    /// authority caller. Entries are immutable and externally replayable, but
    /// they intentionally do not re-judge issuer authority here.
    pub fn open<D: NativeDigest + ?Sized>(
        mut storage: S,
        quorum: FloorQuorum,
        mut stops: LineageStops,
        digester: &D,
    ) -> Result<Self, StopPriorityError> {
        quorum.check()?;
        let path = state_path(&quorum.domain)?;
        let (bytes, generation, fence) =
            read_object_versioned(&mut storage, &path, MAX_STATE_BYTES)?
                .ok_or(FloorCustodyError::MissingEntry { fence: 0 })?;
        let state = StopPriorityState::decode(&bytes, &quorum)?;
        let mut entries = Vec::new();
        let mut expected_hash = state.tip_hash.clone();
        for expected_fence in (0..state.deny_next).rev() {
            let entry_path = entry_path(&quorum.domain, &expected_hash)?;
            let bytes =
                read_object(&mut storage, &entry_path, MAX_RECORD_BYTES).map_err(|error| {
                    if matches!(error, StopPriorityError::Storage(StorageFailure::NotFound)) {
                        StopPriorityError::Floor(FloorCustodyError::MissingEntry {
                            fence: expected_fence,
                        })
                    } else {
                        error
                    }
                })?;
            let entry = DenyEntry::decode(&bytes)?;
            let digest = deny_entry_digest(digester, quorum.native_hash, &entry)?;
            if digest != expected_hash || entry.fence != expected_fence {
                return Err(FloorCustodyError::ChainConflict {
                    fence: expected_fence,
                }
                .into());
            }
            expected_hash = entry.prev_hash.clone();
            entries.push(entry);
        }
        if state.deny_next != 0 && !expected_hash.is_empty() {
            return Err(FloorCustodyError::IncompleteChain { fence: 0 }.into());
        }
        entries.reverse();
        if !entries.is_empty() {
            validate_exact_prefix(&entries, &quorum, digester).map_err(StopPriorityError::Floor)?;
        }
        for entry in entries
            .iter()
            .skip(usize::try_from(state.journal_next).map_err(|_| StopPriorityError::Internal)?)
        {
            let payload_digest = digester
                .digest(quorum.native_hash.name(), &entry.stop_payload)
                .filter(|digest| digest.len() == quorum.native_hash.width())
                .ok_or(StopPriorityError::MalformedInput(
                    "native hasher unavailable",
                ))?;
            let edge = StopEdgeId {
                issuer: entry.issuer,
                target: entry.target,
            };
            if let Some(existing) = stops.inbound(&entry.target) {
                if existing.edge != edge
                    || existing.account != entry.account
                    || existing.generation != entry.installed
                    || existing.payload_id != payload_digest
                {
                    return Err(FloorCustodyError::ChainConflict { fence: entry.fence }.into());
                }
            } else {
                stops.restore_durable_edge(edge, entry.account, entry.installed, payload_digest);
            }
        }
        storage.sync_dir(&path.parent())?;
        let (durable_bytes, durable_generation, durable_fence) =
            read_object_versioned(&mut storage, &path, MAX_STATE_BYTES)?
                .ok_or(FloorCustodyError::MissingEntry { fence: 0 })?;
        if bytes != durable_bytes || generation != durable_generation || fence != durable_fence {
            return Err(StopPriorityError::FencedPrefixChanged);
        }
        Ok(Self {
            storage,
            quorum,
            stops,
            entries,
            head: HeadState {
                state,
                generation,
                fence,
            },
            ordinary_open: false,
            recovery_reconciled: false,
            uncertain: false,
        })
    }

    /// Consumes the machine and returns its storage adapter.
    pub fn into_storage(self) -> S {
        self.storage
    }

    /// Exact replayed deny entries.
    pub fn entries(&self) -> &[DenyEntry] {
        &self.entries
    }

    /// Installed deny-entry count, equal to the next zero-based fence.
    pub fn deny_generation(&self) -> u64 {
        self.head.state.deny_next
    }

    /// Independent-floor-confirmed deny-entry count.
    pub fn floor_generation(&self) -> u64 {
        self.head.state.floor_next
    }

    /// Current ordinary HWM tuple in the joint fenced state.
    pub fn hwm(&self) -> &Tuple {
        &self.head.state.hwm
    }

    /// Whether ordinary admission is currently open.
    pub fn ordinary_open(&self) -> bool {
        self.ordinary_open
    }

    /// Live task-2.14 stop projection used for dependency inhibition.
    pub fn stops(&self) -> &LineageStops {
        &self.stops
    }

    fn ensure_usable(&self) -> Result<(), StopPriorityError> {
        if self.uncertain {
            Err(StopPriorityError::Closed)
        } else {
            Ok(())
        }
    }

    fn close_uncertain(&mut self, error: StopPriorityError) -> StopPriorityError {
        self.uncertain = true;
        self.ordinary_open = false;
        error
    }

    fn publish_state(
        &mut self,
        state: StopPriorityState,
    ) -> Result<PublishReceipt, StopPriorityError> {
        self.publish_state_with_retry(state, true)
    }

    fn publish_state_with_retry(
        &mut self,
        state: StopPriorityState,
        accept_identical_head: bool,
    ) -> Result<PublishReceipt, StopPriorityError> {
        let bytes = state.encode(&self.quorum)?;
        let path = state_path(&self.quorum.domain)?;
        let mode = PublishMode::ReplaceExpected {
            generation: self.head.generation,
            fence: self.head.fence,
        };
        let receipt = match self.storage.publish(&path, &bytes, mode) {
            Ok(receipt) => receipt,
            Err(
                StorageFailure::AlreadyExists
                | StorageFailure::GenerationMismatch { .. }
                | StorageFailure::FenceMismatch { .. },
            ) => {
                let (stored, generation, fence) =
                    read_object_versioned(&mut self.storage, &path, MAX_STATE_BYTES)?
                        .ok_or(StopPriorityError::FencedPrefixChanged)?;
                if !accept_identical_head || stored != bytes {
                    return Err(StopPriorityError::FencedPrefixChanged);
                }
                PublishReceipt { generation, fence }
            }
            Err(error) => return Err(error.into()),
        };
        if let Err(error) = self.storage.sync_dir(&path.parent()) {
            return Err(self.close_uncertain(error.into()));
        }
        self.head = HeadState {
            state,
            generation: receipt.generation,
            fence: receipt.fence,
        };
        Ok(receipt)
    }

    fn payload_digest<D: NativeDigest + ?Sized>(
        &self,
        payload: &[u8],
        digester: &D,
    ) -> Result<Vec<u8>, StopPriorityError> {
        let digest = digester
            .digest(self.quorum.native_hash.name(), payload)
            .ok_or(StopPriorityError::MalformedInput(
                "native hasher unavailable",
            ))?;
        if digest.len() == self.quorum.native_hash.width() {
            Ok(digest)
        } else {
            Err(StopPriorityError::MalformedInput("native digest width"))
        }
    }

    fn receipt_for(&self, entry: &DenyEntry, payload_digest: Vec<u8>) -> StopIntakeReceipt {
        let status = if self.head.state.floor_next > entry.fence {
            StopIntakeStatus::Received
        } else {
            StopIntakeStatus::Pending
        };
        StopIntakeReceipt {
            payload_digest,
            fence: entry.fence,
            expected_generation: entry.expected,
            installed_generation: entry.installed,
            status,
        }
    }

    fn find_exact_request<D: NativeDigest + ?Sized>(
        &self,
        request: &StopPriorityRequest,
        payload_digest: &[u8],
        digester: &D,
    ) -> Result<Option<&DenyEntry>, StopPriorityError> {
        for entry in &self.entries {
            if entry.domain != self.quorum.domain
                || entry.account != request.target.account
                || entry.target != request.target.lineage
            {
                continue;
            }
            let stored_digest = self.payload_digest(&entry.stop_payload, digester)?;
            if stored_digest == payload_digest {
                if entry.stop_payload == request.stop_payload {
                    return Ok(Some(entry));
                }
                return Err(StopPriorityError::MalformedInput(
                    "stop payload digest conflict",
                ));
            }
        }
        Ok(None)
    }

    /// Validates, serializes and durably installs one stop. Success is always
    /// `Pending`: callers must complete [`Self::confirm_floor`] before using
    /// `Received` externally. A byte-identical redelivery returns the original
    /// durable state without advancing either generation space.
    pub fn submit_stop<D: NativeDigest + ?Sized>(
        &mut self,
        request: &StopPriorityRequest,
        digester: &D,
    ) -> Result<StopIntakeReceipt, StopPriorityError> {
        self.ensure_usable()?;
        if request.stop_payload.is_empty()
            || request.stop_payload.len() > MAX_RECORD_BYTES
            || request.packages.is_empty()
        {
            return Err(StopPriorityError::MalformedInput("stop payload or package"));
        }
        let payload_digest = self.payload_digest(&request.stop_payload, digester)?;
        if let Some(existing) = self.find_exact_request(request, &payload_digest, digester)? {
            return Ok(self.receipt_for(existing, payload_digest));
        }
        if request.validated_hwm != self.head.state.hwm
            || request.validated_deny_generation != self.head.state.deny_next
        {
            return Err(StopPriorityError::FencedPrefixChanged);
        }

        let stop_request = StopRequest {
            issuer: request.issuer,
            target: request.target,
            expected_generation: request.expected_generation,
            target_key: request.target_key,
            payload_id: &payload_digest,
            at_ms: request.at_ms,
        };
        let plan = self
            .stops
            .plan_install(&stop_request, request.active_lineages)?;
        let fence = self.head.state.deny_next;
        let previous_hash = match self.entries.last() {
            Some(previous) => deny_entry_digest(digester, self.quorum.native_hash, previous)?,
            None => Vec::new(),
        };
        let mut packages = request.packages.clone();
        packages.sort();
        let before = packages.len();
        packages.dedup();
        if packages.len() != before {
            return Err(StopPriorityError::MalformedInput("duplicate deny package"));
        }
        let entry = DenyEntry {
            domain: self.quorum.domain,
            fence,
            prev_hash: previous_hash,
            old_count: self.head.state.hwm.count,
            old_end: self.head.state.hwm.end,
            old_root: self.head.state.hwm.root.clone(),
            account: request.target.account,
            issuer: request.issuer.lineage,
            target: request.target.lineage,
            expected: request.expected_generation,
            installed: plan.installed_generation,
            stop_payload: request.stop_payload.clone(),
            packages,
        };
        let entry_bytes = entry.encode()?;
        if self.entries.len() != usize::try_from(fence).unwrap_or(usize::MAX) {
            return Err(StopPriorityError::Internal);
        }
        let entry_digest = deny_entry_digest(digester, self.quorum.native_hash, &entry)?;
        let entry_path = entry_path(&self.quorum.domain, &entry_digest)?;
        if let Err(error) = self.storage.create_exclusive(&entry_path, &entry_bytes) {
            if error != StorageFailure::AlreadyExists {
                return Err(error.into());
            }
            let stored = read_object(&mut self.storage, &entry_path, MAX_RECORD_BYTES)?;
            if stored != entry_bytes {
                return Err(FloorCustodyError::ChainConflict { fence }.into());
            }
        }
        if let Err(error) = self.storage.sync_dir(&entry_path.parent()) {
            return Err(self.close_uncertain(error.into()));
        }

        let mut state = self.head.state.clone();
        state.deny_next = fence
            .checked_add(1)
            .ok_or(StopPriorityError::GenerationOverflow)?;
        state.tip_hash = entry_digest;
        self.publish_state(state)?;
        self.entries.push(entry.clone());
        self.stops.apply(&plan);
        self.ordinary_open = false;
        Ok(self.receipt_for(&entry, payload_digest))
    }

    /// Verifies a quorum of distinct signed floor statements for the exact
    /// current deny tip and synchronizes the durable floor cursor. Only after
    /// this succeeds may the intake acknowledgement be represented as
    /// `Received`.
    pub fn confirm_floor<D, V>(
        &mut self,
        statements: &[pqvcs_server_proofs::intake_fence::Signed<
            pqvcs_server_proofs::intake_fence::FloorStatement,
        >],
        digester: &D,
        verifier: &V,
    ) -> Result<StopIntakeReceipt, StopPriorityError>
    where
        D: NativeDigest + ?Sized,
        V: pqvcs_server_proofs::floor_custody::FloorSignatureVerifier + ?Sized,
    {
        self.ensure_usable()?;
        let tip = self
            .entries
            .last()
            .cloned()
            .ok_or(StopPriorityError::MalformedInput("empty deny floor"))?;
        let mut operators = BTreeSet::new();
        for signed in statements {
            if signed.payload.fence != tip.fence {
                return Err(StopPriorityError::MalformedInput(
                    "floor confirmation fence",
                ));
            }
            verify_signed_floor(signed, &self.entries, &self.quorum, digester, verifier)?;
            operators.insert(signed.payload.operator);
        }
        if u64::try_from(operators.len()).unwrap_or(u64::MAX) < self.quorum.q {
            return Err(FloorCustodyError::QuorumUnavailable.into());
        }
        let payload_digest = self.payload_digest(&tip.stop_payload, digester)?;
        if self.head.state.floor_next != self.head.state.deny_next {
            let mut state = self.head.state.clone();
            state.floor_next = state.deny_next;
            self.publish_state(state)?;
        }
        if self.recovery_reconciled && self.head.state.journal_next == self.head.state.deny_next {
            self.ordinary_open = true;
        }
        Ok(self.receipt_for(&tip, payload_digest))
    }

    /// Records that the oldest pending deny was drained to the journal and
    /// compare-advances the joint HWM. The caller supplies the post-commit HWM;
    /// task 3.6 journal sequencing is deliberately outside this module.
    pub fn mark_stop_journalized(
        &mut self,
        fence: u64,
        new_hwm: Tuple,
    ) -> Result<(), StopPriorityError> {
        self.ensure_usable()?;
        let already_installed = fence.checked_add(1) == Some(self.head.state.journal_next)
            && fence < self.head.state.deny_next
            && new_hwm == self.head.state.hwm;
        if already_installed {
            return Ok(());
        }
        if fence != self.head.state.journal_next
            || fence >= self.head.state.deny_next
            || !tuple_shape(&new_hwm, &self.quorum)
            || !tuple_advances(&self.head.state.hwm, &new_hwm)
        {
            return Err(StopPriorityError::MalformedInput("journalized stop fence"));
        }
        let mut state = self.head.state.clone();
        state.journal_next = fence
            .checked_add(1)
            .ok_or(StopPriorityError::GenerationOverflow)?;
        state.hwm = new_hwm;
        self.publish_state(state)?;
        if self.recovery_reconciled
            && self.head.state.floor_next == self.head.state.deny_next
            && self.head.state.journal_next == self.head.state.deny_next
        {
            self.ordinary_open = true;
        }
        Ok(())
    }

    fn check_ordinary_fence(
        &self,
        fence: &OrdinaryInstallFence,
        new_hwm: &Tuple,
    ) -> Result<(), StopPriorityError> {
        if fence.old_hwm != self.head.state.hwm
            || fence.deny_generation != self.head.state.deny_next
        {
            return Err(StopPriorityError::FencedPrefixChanged);
        }
        for lineage in &fence.dependent_lineages {
            if let Some(stop) = self.stops.inbound(lineage) {
                return Err(StopPriorityError::StoppedDependency {
                    lineage: *lineage,
                    edge: stop.edge,
                });
            }
        }
        if !tuple_shape(new_hwm, &self.quorum) || !tuple_advances(&fence.old_hwm, new_hwm) {
            return Err(StopPriorityError::MalformedInput("ordinary land HWM"));
        }
        Ok(())
    }

    /// Purely checks ordinary admission for one exact fence transition. This
    /// performs the same openness, usability, HWM, deny-generation and
    /// dependent-stop comparisons as [`Self::install_ordinary_land`] without
    /// publishing the fence.
    pub fn check_ordinary_land_admission(
        &self,
        fence: &OrdinaryInstallFence,
        new_hwm: &Tuple,
    ) -> Result<(), StopPriorityError> {
        self.ensure_usable()?;
        if !self.ordinary_open {
            return Err(StopPriorityError::Closed);
        }
        self.check_ordinary_fence(fence, new_hwm)
    }

    /// Installs ordinary work only when the exact prepared HWM tuple and deny
    /// generation still win the one compare-and-published fence. No stale
    /// generation is rebased: either this CAS or a concurrent stop wins.
    pub fn install_ordinary_land(
        &mut self,
        fence: &OrdinaryInstallFence,
        new_hwm: Tuple,
    ) -> Result<PublishReceipt, StopPriorityError> {
        self.check_ordinary_land_admission(fence, &new_hwm)?;
        let mut state = self.head.state.clone();
        state.hwm = new_hwm;
        self.publish_state_with_retry(state, false)
    }

    /// Completes the stop-fence half of an ordinary install whose exact group
    /// the caller has already revalidated as durable. Restart recovery keeps
    /// ordinary admission closed, so this method deliberately does not use the
    /// open-for-new-work latch; it still performs every semantic fence check
    /// before the same compare-and-publish transition. It must never be used
    /// for a group that has not already been proven installed.
    pub fn complete_interrupted_ordinary_land(
        &mut self,
        fence: &OrdinaryInstallFence,
        new_hwm: Tuple,
    ) -> Result<PublishReceipt, StopPriorityError> {
        self.ensure_usable()?;
        self.check_ordinary_fence(fence, &new_hwm)?;
        let mut state = self.head.state.clone();
        state.hwm = new_hwm;
        self.publish_state_with_retry(state, false)
    }

    /// Verifies a fresh quorum of signed reads proving the floor is empty.
    pub fn verify_empty_recovery<V: FloorSignatureVerifier + ?Sized>(
        &self,
        challenge: &FloorChallenge,
        now_ms: u64,
        reads: &[Signed<FloorReadResponse>],
        verifier: &V,
    ) -> Result<VerifiedStopFloor, StopPriorityError> {
        let mut operators = BTreeSet::new();
        for read in reads {
            verify_empty_floor_read(read, &self.quorum, challenge, now_ms, verifier)?;
            operators.insert(read.payload.floor.operator);
        }
        if u64::try_from(operators.len()).unwrap_or(u64::MAX) < self.quorum.q {
            return Err(FloorCustodyError::QuorumUnavailable.into());
        }
        Ok(VerifiedStopFloor {
            domain: self.quorum.domain,
            head_generation: self.head.generation,
            head_fence: self.head.fence,
            entries: Vec::new(),
            operators,
        })
    }

    /// Runs the configured floor recovery verifier and accepts only a quorum
    /// proof for the exact durable deny prefix.
    pub fn verify_floor_recovery<D, V>(
        &self,
        input: FloorRecoveryInput,
        digester: &D,
        verifier: &V,
    ) -> Result<VerifiedStopFloor, StopPriorityError>
    where
        D: NativeDigest + ?Sized,
        V: FloorSignatureVerifier + ?Sized,
    {
        let mut recovery = FloorRecovery::new(self.quorum.clone())?;
        match recovery.recover(input, digester, verifier)? {
            FloorRecoveryOutcome::Open(recovered)
                if recovered.entries == self.entries
                    && recovered.fence.checked_add(1) == Some(self.head.state.deny_next) =>
            {
                Ok(VerifiedStopFloor {
                    domain: self.quorum.domain,
                    head_generation: self.head.generation,
                    head_fence: self.head.fence,
                    entries: recovered.entries,
                    operators: recovered.operators,
                })
            }
            _ => Err(StopPriorityError::MissingFloor {
                fence: self.head.state.floor_next,
            }),
        }
    }

    /// Reconciles restart evidence and reopens ordinary admission only when
    /// every durable deny entry is covered by the exact independent floor and
    /// the persisted journal cursor. Failure leaves admission closed.
    pub fn reopen_after_recovery(
        &mut self,
        evidence: VerifiedStopFloor,
        current_hwm: Tuple,
    ) -> Result<(), StopPriorityError> {
        self.ensure_usable()?;
        if !tuple_shape(&current_hwm, &self.quorum) {
            self.ordinary_open = false;
            return Err(StopPriorityError::MalformedInput("recovery HWM"));
        }
        if current_hwm != self.head.state.hwm {
            self.ordinary_open = false;
            return Err(StopPriorityError::FencedPrefixChanged);
        }
        let enough_operators =
            u64::try_from(evidence.operators.len()).unwrap_or(u64::MAX) >= self.quorum.q;
        let exact = evidence.domain == self.quorum.domain
            && evidence.head_generation == self.head.generation
            && evidence.head_fence == self.head.fence
            && evidence.entries == self.entries
            && enough_operators
            && (self.head.state.deny_next == 0
                || evidence.entries.len() as u64 == self.head.state.deny_next);
        if !exact {
            self.ordinary_open = false;
            return Err(StopPriorityError::MissingFloor {
                fence: self.head.state.floor_next,
            });
        }
        let mut state = self.head.state.clone();
        state.floor_next = state.deny_next;
        self.publish_state(state)?;
        self.recovery_reconciled = true;
        self.ordinary_open = self.head.state.journal_next == self.head.state.deny_next;
        Ok(())
    }
}
