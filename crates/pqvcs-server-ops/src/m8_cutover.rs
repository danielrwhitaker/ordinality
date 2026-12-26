//! M8 readers-first activation, migration checkpoints and writer floors.
//!
//! This module is the M8-2.1 sans-I/O core state machine. It does not replace
//! the cryptographic roster verifier, service admission, storage adapter or a
//! rollout runner. Instead it consumes typed facts those boundaries have
//! already verified and owns the compatibility-unit safety rules that must be
//! atomic across them:
//!
//! * one bounded verification path of at most 64 roster transitions;
//! * checkpoint re-anchoring only after independent authority verification,
//!   overlap replay, explicit installation and retention of the complete old
//!   prefix;
//! * the all-or-none candidate compatibility unit, including its public
//!   descriptor, roster, receipt and state dependencies;
//! * distinct strict and composite/default activation profile pins with no
//!   in-place profile migration;
//! * one bounded readers-first shadow window, with laggard abort and no write
//!   during shadowing;
//! * one compare-and-swap activation commit that installs policy, roster,
//!   cut, generation, history floor and minimum writer generation together;
//! * forward-only recovery and durable fencing of stale writers.
//!
//! The reducer never reads a clock, filesystem, network or process state.
//! Time values, capability reports, readiness evidence, checkpoint authority
//! evidence and authoritative rereads are caller-supplied typed inputs. A
//! successful transition link is migration bookkeeping only; the canonical
//! package must already have been accepted by
//! [`pqvcs_wire::roster_transition::VerifiedRosterEpoch::verify_transition`].
//!
//! The 262,144-byte transition-package ceiling enforced for activation is the
//! proposed M8 candidate-unit ceiling. It is deliberately narrower than the
//! historical standalone decoder ceiling in [`pqvcs_wire::roster_transition`], and
//! this module never widens that older decoder contract.

use std::collections::{BTreeMap, BTreeSet};
use std::error::Error;
use std::fmt;

use pqvcs_server_foundation::config::Profile;
use pqvcs_server_foundation::rec_codec::HashAlg;
use pqvcs_server_foundation::wire::{ALG_COMPOSITE_RFC, ALG_STRICT};
use pqvcs_wire::roster_transition::{
    RosterEpochScope, RosterPolicyPin, RosterQuorumShape, RosterTransitionCut,
    SignedTransitionPackage, MAX_TRANSITIONS_PER_PATH, MAX_TRANSITION_EVIDENCE_BYTES,
    MAX_TRANSITION_TARGET_BYTES,
};
use pqvcs_wire::sha384;
use pqvcs_wire::signer_roster::{Roster, MAX_ORIGIN_BYTES};
use pqvcs_wire::EvidenceKind;

/// One qualification shadow window is at most thirty minutes.
#[doc(hidden)]
pub const M8_SHADOW_WINDOW_MAX_MS: u64 = 1_800_000;
/// Legacy unprotected writer generation used before activation.
#[doc(hidden)]
pub const LEGACY_WRITER_VERSION: u64 = 1;
/// First protected candidate writer generation.
#[doc(hidden)]
pub const PROTECTED_WRITER_VERSION: u64 = 2;
/// Proposed M8 candidate-unit complete transition-package ceiling.
#[doc(hidden)]
pub const M8_UNIT_TRANSITION_PACKAGE_BYTES: usize = 262_144;
/// Maximum active role instances in one rollout inventory.
#[doc(hidden)]
pub const MAX_ROLLOUT_INVENTORY_INSTANCES: usize = 1024;

const CHECKPOINT_EVIDENCE_MAX_BYTES: usize = MAX_TRANSITION_EVIDENCE_BYTES;

fn push_u64(out: &mut Vec<u8>, value: u64) {
    out.extend_from_slice(&value.to_be_bytes());
}

fn push_bytes(out: &mut Vec<u8>, bytes: &[u8]) {
    let len = u64::try_from(bytes.len()).unwrap_or(u64::MAX);
    push_u64(out, len);
    out.extend_from_slice(bytes);
}

#[doc(hidden)]
pub fn nonzero48(bytes: &[u8; 48]) -> bool {
    bytes.iter().any(|byte| *byte != 0)
}

fn quorum_valid(shape: &RosterQuorumShape) -> bool {
    let n = u64::try_from(shape.operators.len()).unwrap_or(u64::MAX);
    if shape.q == 0 || shape.q > n || shape.f >= shape.q {
        return false;
    }
    shape
        .q
        .checked_mul(2)
        .zip(n.checked_add(shape.f))
        .is_some_and(|(two_q, n_plus_f)| two_q > n_plus_f)
}

/// Exact M8 failure returned by the migration and activation reducer.
#[derive(Debug, Clone, PartialEq, Eq)]
#[doc(hidden)]
pub enum CutoverError {
    /// Typed input is outside the state-machine shape.
    MalformedInput(&'static str),
    /// A capability identifier is outside the closed compatibility unit.
    UnknownCapability,
    /// A required unit capability is absent from a peer report.
    MissingCapability(CompatibilityCapability),
    /// A peer advertises a capability under the wrong exact format digest.
    CapabilityFormatMismatch(CompatibilityCapability),
    /// A peer attempted independent downgrade negotiation.
    CapabilityDowngradeNegotiation,
    /// A strict/default profile pin or rotation crossed profiles.
    ProfileMismatch(&'static str),
    /// An ordered profile component is absent, reordered or otherwise wrong.
    ProfileComponentMismatch(&'static str),
    /// A required active inventory role or report is absent.
    InventoryIncomplete(&'static str),
    /// A non-reader became ready before all active readers.
    ReadersNotFirst,
    /// Backup and restore capability was not verified before shadowing.
    BackupRestoreUnverified,
    /// Shadow window start, deadline or duration is invalid.
    ShadowWindowInvalid(&'static str),
    /// The pinned shadow window has not started.
    ShadowWindowNotOpen,
    /// The pinned shadow deadline has been reached.
    ShadowWindowExpired,
    /// The same shadow attempt was finalized and cannot be extended by retry.
    ShadowAttemptFinalized,
    /// A protected write was attempted before activation.
    ShadowWriteDenied,
    /// Activation preconditions are not met.
    ActivationNotReady(&'static str),
    /// A pending intent was neither drained nor reconciled.
    PendingIntentUnresolved,
    /// The durable generation changed before the activation compare-and-swap.
    ActivationCasConflict {
        /// Generation expected by the caller.
        expected: u64,
        /// Generation actually present in authoritative state.
        actual: u64,
    },
    /// A new write is below the durable writer floor.
    WriterFloorViolation {
        /// Installed minimum writer generation.
        floor: u64,
        /// Offered writer generation.
        writer: u64,
    },
    /// A queued write was created from durable state before the activation generation.
    StaleWriterGeneration {
        /// Durable activation generation.
        floor_generation: u64,
        /// Source generation carried by the queued write.
        offered_generation: u64,
    },
    /// The target drain fence is active while activation is prepared.
    TargetDrainFence,
    /// A rollback was requested after the activation commit.
    ForwardOnlyRecovery,
    /// An uncertain commit or restore lacked an authoritative reread.
    MissingAuthoritativeReread,
    /// A verification path exceeded the inclusive 64-transition bound.
    TransitionChainBound {
        /// Zero-based index of the first refused transition; always 64 here.
        index: usize,
    },
    /// A transition does not continue the pinned migration path.
    TransitionChainMismatch(&'static str),
    /// A candidate-unit transition package exceeds 262,144 bytes.
    TransitionPackageTooLarge {
        /// Actual package length.
        bytes: usize,
        /// Inclusive candidate-unit ceiling.
        limit: usize,
    },
    /// Checkpoint overlap facts do not match the current verified state.
    CheckpointOverlapMismatch(&'static str),
    /// Independent checkpoint authority evidence did not verify.
    CheckpointAuthorityInvalid,
    /// Migration or activation would discard pre-cut verification history.
    HistoryTruncated(&'static str),
    /// Retention claims a private signing key is needed for replay.
    PrivateKeyRetentionRequired,
}

impl CutoverError {
    /// Stable machine-readable refusal code.
    #[doc(hidden)]
    pub fn code(&self) -> &'static str {
        match self {
            Self::MalformedInput(_) => "ERR_M8_CUTOVER_MALFORMED",
            Self::UnknownCapability => "ERR_M8_CAPABILITY_UNKNOWN",
            Self::MissingCapability(_) => "ERR_M8_CAPABILITY_MISSING",
            Self::CapabilityFormatMismatch(_) => "ERR_M8_CAPABILITY_FORMAT",
            Self::CapabilityDowngradeNegotiation => "ERR_M8_CAPABILITY_DOWNGRADE_NEGOTIATION",
            Self::ProfileMismatch(_) => "ERR_M8_PROFILE_MISMATCH",
            Self::ProfileComponentMismatch(_) => "ERR_M8_PROFILE_COMPONENT",
            Self::InventoryIncomplete(_) => "ERR_M8_INVENTORY_INCOMPLETE",
            Self::ReadersNotFirst => "ERR_M8_READERS_NOT_FIRST",
            Self::BackupRestoreUnverified => "ERR_M8_BACKUP_RESTORE_UNVERIFIED",
            Self::ShadowWindowInvalid(_) => "ERR_M8_SHADOW_WINDOW_INVALID",
            Self::ShadowWindowNotOpen => "ERR_M8_SHADOW_WINDOW_NOT_OPEN",
            Self::ShadowWindowExpired => "ERR_M8_SHADOW_WINDOW_EXPIRED",
            Self::ShadowAttemptFinalized => "ERR_M8_SHADOW_ATTEMPT_FINALIZED",
            Self::ShadowWriteDenied => "ERR_M8_SHADOW_WRITE",
            Self::ActivationNotReady(_) => "ERR_M8_ACTIVATION_NOT_READY",
            Self::PendingIntentUnresolved => "ERR_M8_PENDING_INTENT",
            Self::ActivationCasConflict { .. } => "ERR_M8_ACTIVATION_CAS_CONFLICT",
            Self::WriterFloorViolation { .. } => "ERR_M8_WRITER_FLOOR",
            Self::StaleWriterGeneration { .. } => "ERR_M8_STALE_GENERATION",
            Self::TargetDrainFence => "ERR_M8_TARGET_DRAIN_FENCE",
            Self::ForwardOnlyRecovery => "ERR_M8_FORWARD_ONLY",
            Self::MissingAuthoritativeReread => "ERR_M8_AUTHORITATIVE_REREAD_MISSING",
            Self::TransitionChainBound { .. } => "ERR_TRANSITION_CHAIN_BOUND",
            Self::TransitionChainMismatch(_) => "ERR_M8_TRANSITION_CHAIN_MISMATCH",
            Self::TransitionPackageTooLarge { .. } => "ERR_M8_TRANSITION_PACKAGE_BOUND",
            Self::CheckpointOverlapMismatch(_) => "ERR_M8_CHECKPOINT_OVERLAP",
            Self::CheckpointAuthorityInvalid => "ERR_M8_CHECKPOINT_AUTHORITY",
            Self::HistoryTruncated(_) => "ERR_M8_HISTORY_TRUNCATED",
            Self::PrivateKeyRetentionRequired => "ERR_M8_PRIVATE_KEY_RETENTION",
        }
    }
}

impl fmt::Display for CutoverError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.code())
    }
}

impl Error for CutoverError {}

/// One format capability in the proposed all-or-none compatibility unit.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
#[doc(hidden)]
pub enum CompatibilityCapability {
    /// Inherited canonical witness-roster bootstrap package.
    WitnessRosterBootstrapV1,
    /// Canonical hosted witness request format.
    HostedWitnessRequestV1,
    /// Canonical hosted witness receipt format.
    HostedWitnessReceiptV1,
    /// Candidate hosted policy release format.
    HostedPolicyReleaseV2,
    /// Candidate roster transition format.
    RosterTransitionV1,
    /// Candidate witness state format.
    WitnessStateV2,
    /// Canonical witness-evidence descriptor format.
    WitnessEvidenceV1,
    /// Candidate protected change-proof format.
    ChangeProofV2,
}

impl CompatibilityCapability {
    /// Every required capability in deterministic order.
    #[doc(hidden)]
    pub const ALL: [Self; 8] = [
        Self::WitnessRosterBootstrapV1,
        Self::HostedWitnessRequestV1,
        Self::HostedWitnessReceiptV1,
        Self::HostedPolicyReleaseV2,
        Self::RosterTransitionV1,
        Self::WitnessStateV2,
        Self::WitnessEvidenceV1,
        Self::ChangeProofV2,
    ];

    /// Stable logical capability identifier, without a wire-tag NUL.
    #[doc(hidden)]
    pub const fn wire_id(self) -> &'static [u8] {
        match self {
            Self::WitnessRosterBootstrapV1 => b"witness-roster-bootstrap/v1",
            Self::HostedWitnessRequestV1 => b"hosted-witness/request/v1",
            Self::HostedWitnessReceiptV1 => b"hosted-witness/receipt/v1",
            Self::HostedPolicyReleaseV2 => b"hosted-policy-release/v2",
            Self::RosterTransitionV1 => b"rostertransition/v1",
            Self::WitnessStateV2 => b"witnessstate/v2",
            Self::WitnessEvidenceV1 => b"witnessevidence/v1",
            Self::ChangeProofV2 => b"change-proof/v2",
        }
    }

    /// Parses one exact logical capability identifier.
    #[doc(hidden)]
    pub fn from_wire_id(bytes: &[u8]) -> Result<Self, CutoverError> {
        Self::ALL
            .iter()
            .copied()
            .find(|capability| capability.wire_id() == bytes)
            .ok_or(CutoverError::UnknownCapability)
    }
}

/// Exact new-activation signature profile pin.
///
/// Historical interim composite replay remains a read-only compatibility
/// obligation outside this type. New activation uses the strict algorithm or
/// the RFC composite algorithm and compares component Key_IDs in exact order.
#[derive(Debug, Clone, PartialEq, Eq)]
#[doc(hidden)]
pub struct ProfilePin {
    profile: Profile,
    algorithm: Vec<u8>,
    key_ids: Vec<[u8; 48]>,
}

impl ProfilePin {
    /// Validates a new-activation profile pin.
    #[doc(hidden)]
    pub fn new(
        profile: Profile,
        algorithm: impl Into<Vec<u8>>,
        key_ids: Vec<[u8; 48]>,
    ) -> Result<Self, CutoverError> {
        let algorithm = algorithm.into();
        let expected_components = match profile {
            Profile::Strict => {
                if algorithm != ALG_STRICT {
                    return Err(CutoverError::ProfileMismatch("strict-algorithm"));
                }
                1
            }
            Profile::Default => {
                if algorithm != ALG_COMPOSITE_RFC {
                    return Err(CutoverError::ProfileMismatch(
                        "default-rfc-composite-algorithm",
                    ));
                }
                2
            }
        };
        if key_ids.len() != expected_components {
            return Err(CutoverError::ProfileComponentMismatch("component-count"));
        }
        let mut seen = BTreeSet::new();
        for key_id in &key_ids {
            if !nonzero48(key_id) || !seen.insert(*key_id) {
                return Err(CutoverError::ProfileComponentMismatch("component-key-id"));
            }
        }
        Ok(Self {
            profile,
            algorithm,
            key_ids,
        })
    }

    fn encode(&self, out: &mut Vec<u8>) {
        push_u64(out, u64::from(matches!(self.profile, Profile::Default)));
        push_bytes(out, &self.algorithm);
        push_u64(out, u64::try_from(self.key_ids.len()).unwrap_or(u64::MAX));
        for key_id in &self.key_ids {
            push_bytes(out, key_id);
        }
    }
}

/// Pins for the complete proposed compatibility unit.
///
/// The unit is all-or-none: there is no negotiated subset, independent
/// downgrade or partial activation path.
#[derive(Debug, Clone, PartialEq, Eq)]
#[doc(hidden)]
pub struct CompatibilityUnitPin {
    profile: ProfilePin,
    format_digests: BTreeMap<CompatibilityCapability, [u8; 48]>,
    unit_digest: [u8; 48],
}

impl CompatibilityUnitPin {
    /// Constructs a unit pin from exactly the eight required nonzero format digests.
    #[doc(hidden)]
    pub fn new(
        profile: ProfilePin,
        entries: &[(CompatibilityCapability, [u8; 48])],
    ) -> Result<Self, CutoverError> {
        if entries.len() != CompatibilityCapability::ALL.len() {
            return Err(CutoverError::MalformedInput("compatibility-unit-length"));
        }
        let mut format_digests = BTreeMap::new();
        for (capability, digest) in entries {
            if !nonzero48(digest) || format_digests.insert(*capability, *digest).is_some() {
                return Err(CutoverError::MalformedInput("compatibility-unit-format"));
            }
        }
        for capability in CompatibilityCapability::ALL {
            if !format_digests.contains_key(&capability) {
                return Err(CutoverError::MissingCapability(capability));
            }
        }
        let mut preimage = b"pqvcs/m8-compatibility-unit-pin/v1\0".to_vec();
        profile.encode(&mut preimage);
        for capability in CompatibilityCapability::ALL {
            push_bytes(&mut preimage, capability.wire_id());
            if let Some(digest) = format_digests.get(&capability) {
                push_bytes(&mut preimage, digest);
            }
        }
        let unit_digest = sha384(&preimage);
        Ok(Self {
            profile,
            format_digests,
            unit_digest,
        })
    }

    /// New-activation profile pin.
    #[doc(hidden)]
    pub const fn profile(&self) -> &ProfilePin {
        &self.profile
    }

    /// Exact pinned digest of one required format.
    #[doc(hidden)]
    pub fn format_digest(&self, capability: CompatibilityCapability) -> Option<&[u8; 48]> {
        self.format_digests.get(&capability)
    }
}

/// Active rollout role that must be inventoried before shadowing.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
#[doc(hidden)]
pub enum PeerRole {
    /// Live reader.
    Reader,
    /// Evidence or proof writer.
    Writer,
    /// Background worker.
    Worker,
    /// Recovery image or restored binary.
    RecoveryImage,
    /// Witness or policy operator.
    Operator,
}

impl PeerRole {
    fn name(self) -> &'static str {
        match self {
            Self::Reader => "reader",
            Self::Writer => "writer",
            Self::Worker => "worker",
            Self::RecoveryImage => "recovery-image",
            Self::Operator => "operator",
        }
    }
}

/// One active role instance in the rollout inventory.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
#[doc(hidden)]
pub struct InventoryEntry {
    /// Stable process/instance identifier.
    pub instance: [u8; 16],
    /// Exactly one active role represented by this row.
    pub role: PeerRole,
}

/// Complete active rollout inventory.
#[derive(Debug, Clone, PartialEq, Eq)]
#[doc(hidden)]
pub struct RolloutInventory {
    entries: BTreeMap<[u8; 16], PeerRole>,
}

impl RolloutInventory {
    /// Validates unique instances and coverage of every active role family.
    #[doc(hidden)]
    pub fn new(entries: Vec<InventoryEntry>) -> Result<Self, CutoverError> {
        if entries.is_empty() || entries.len() > MAX_ROLLOUT_INVENTORY_INSTANCES {
            return Err(CutoverError::InventoryIncomplete("inventory-bound"));
        }
        let mut map = BTreeMap::new();
        let mut seen_roles = BTreeSet::new();
        for entry in entries {
            if map.insert(entry.instance, entry.role).is_some() {
                return Err(CutoverError::InventoryIncomplete("duplicate-instance"));
            }
            seen_roles.insert(entry.role);
        }
        for role in [
            PeerRole::Reader,
            PeerRole::Writer,
            PeerRole::Worker,
            PeerRole::RecoveryImage,
            PeerRole::Operator,
        ] {
            if !seen_roles.contains(&role) {
                return Err(CutoverError::InventoryIncomplete(role.name()));
            }
        }
        Ok(Self { entries: map })
    }

    /// Iterates in deterministic instance order.
    #[doc(hidden)]
    pub fn iter(&self) -> impl Iterator<Item = ([u8; 16], PeerRole)> + '_ {
        self.entries
            .iter()
            .map(|(instance, role)| (*instance, *role))
    }

    /// Role of one instance, if inventoried.
    #[doc(hidden)]
    pub fn role_of(&self, instance: &[u8; 16]) -> Option<PeerRole> {
        self.entries.get(instance).copied()
    }
}

/// Authenticated capability advertisement and readiness sequence for one active
/// instance. The transport or operator-channel boundary must authenticate this
/// report before supplying it; the reducer checks exact pins but not transport identity.
#[derive(Debug, Clone, PartialEq, Eq)]
#[doc(hidden)]
pub struct PeerCapabilityReport {
    instance: [u8; 16],
    capabilities: BTreeSet<CompatibilityCapability>,
    format_digests: BTreeMap<CompatibilityCapability, [u8; 48]>,
    profile: ProfilePin,
    ready_sequence: u64,
    offers_independent_downgrade: bool,
}

impl PeerCapabilityReport {
    /// Constructs one typed report. Missing capabilities are representable so
    /// activation can refuse a partial peer without mutating durable state.
    #[doc(hidden)]
    pub fn new(
        instance: [u8; 16],
        capabilities: BTreeSet<CompatibilityCapability>,
        format_digests: BTreeMap<CompatibilityCapability, [u8; 48]>,
        profile: ProfilePin,
        ready_sequence: u64,
        offers_independent_downgrade: bool,
    ) -> Result<Self, CutoverError> {
        if ready_sequence == 0 {
            return Err(CutoverError::MalformedInput("readiness-sequence"));
        }
        for (capability, digest) in &format_digests {
            if !nonzero48(digest) || !capabilities.contains(capability) {
                return Err(CutoverError::MalformedInput("capability-format-digest"));
            }
        }
        Ok(Self {
            instance,
            capabilities,
            format_digests,
            profile,
            ready_sequence,
            offers_independent_downgrade,
        })
    }

    /// Inventoried instance identifier.
    #[doc(hidden)]
    pub const fn instance(&self) -> [u8; 16] {
        self.instance
    }

    /// Strictly ordered readiness sequence.
    #[doc(hidden)]
    pub const fn ready_sequence(&self) -> u64 {
        self.ready_sequence
    }

    fn validate_against_unit(
        &self,
        unit: &CompatibilityUnitPin,
        expected_instance: [u8; 16],
    ) -> Result<(), CutoverError> {
        if self.instance != expected_instance {
            return Err(CutoverError::InventoryIncomplete("report-instance"));
        }
        if self.offers_independent_downgrade {
            return Err(CutoverError::CapabilityDowngradeNegotiation);
        }
        for capability in CompatibilityCapability::ALL {
            if !self.capabilities.contains(&capability) {
                return Err(CutoverError::MissingCapability(capability));
            }
            let advertised = self
                .format_digests
                .get(&capability)
                .ok_or(CutoverError::MissingCapability(capability))?;
            if unit.format_digest(capability) != Some(advertised) {
                return Err(CutoverError::CapabilityFormatMismatch(capability));
            }
        }
        if self.profile != *unit.profile() {
            return Err(CutoverError::ProfileMismatch("peer-profile-pin"));
        }
        Ok(())
    }
}

/// Outcome of the shadow/control comparison.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[doc(hidden)]
pub enum ShadowControlOutcome {
    /// Shadow reads matched the pinned control within the comparison contract.
    Matching,
    /// Shadow reads diverged from the control or the comparison did not complete.
    Divergent,
}

/// Typed shadow/control comparison evidence.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[doc(hidden)]
pub struct ShadowControlComparison {
    outcome: ShadowControlOutcome,
    evidence_digest: [u8; 48],
}

impl ShadowControlComparison {
    /// Constructs comparison evidence with a nonzero digest of the compared transcripts.
    #[doc(hidden)]
    pub fn new(
        outcome: ShadowControlOutcome,
        evidence_digest: [u8; 48],
    ) -> Result<Self, CutoverError> {
        if !nonzero48(&evidence_digest) {
            return Err(CutoverError::MalformedInput("shadow-control-digest"));
        }
        Ok(Self {
            outcome,
            evidence_digest,
        })
    }

    /// Comparison outcome.
    #[doc(hidden)]
    pub const fn outcome(self) -> ShadowControlOutcome {
        self.outcome
    }
}

/// Readers-first readiness and shadow-control evidence.
#[derive(Debug, Clone, PartialEq, Eq)]
#[doc(hidden)]
pub struct ShadowReadiness {
    reports: BTreeMap<[u8; 16], PeerCapabilityReport>,
    backup_restore_verified: bool,
    control_comparison: Option<ShadowControlComparison>,
}

impl ShadowReadiness {
    /// Collects unique readiness reports. Backup verification and the shadow
    /// control comparison remain typed evidence inputs; this reducer checks
    /// their presence and binding shape but does not infer them from a host.
    #[doc(hidden)]
    pub fn new(
        reports: Vec<PeerCapabilityReport>,
        backup_restore_verified: bool,
        control_comparison: Option<ShadowControlComparison>,
    ) -> Result<Self, CutoverError> {
        let mut map = BTreeMap::new();
        let mut sequences = BTreeSet::new();
        for report in reports {
            if !sequences.insert(report.ready_sequence())
                || map.insert(report.instance(), report).is_some()
            {
                return Err(CutoverError::MalformedInput("readiness-ordering"));
            }
        }
        Ok(Self {
            reports: map,
            backup_restore_verified,
            control_comparison,
        })
    }

    fn validate_readers_first(
        &self,
        inventory: &RolloutInventory,
        unit: &CompatibilityUnitPin,
    ) -> Result<(), CutoverError> {
        if !self.backup_restore_verified {
            return Err(CutoverError::BackupRestoreUnverified);
        }
        let mut maximum_reader_sequence = 0u64;
        let mut reader_missing = false;
        for (instance, role) in inventory.iter() {
            if role != PeerRole::Reader {
                continue;
            }
            if let Some(report) = self.reports.get(&instance) {
                report.validate_against_unit(unit, instance)?;
                maximum_reader_sequence = maximum_reader_sequence.max(report.ready_sequence());
            } else {
                reader_missing = true;
            }
        }
        for (instance, role) in inventory.iter() {
            if role == PeerRole::Reader {
                continue;
            }
            if let Some(report) = self.reports.get(&instance)
                && (reader_missing || report.ready_sequence() < maximum_reader_sequence)
            {
                return Err(CutoverError::ReadersNotFirst);
            }
        }
        Ok(())
    }

    /// Validates that readers may enter the bounded shadow window.
    #[doc(hidden)]
    pub fn validate_shadow_admission(
        &self,
        inventory: &RolloutInventory,
        unit: &CompatibilityUnitPin,
    ) -> Result<(), CutoverError> {
        self.validate_readers_first(inventory, unit)
    }

    /// Validates complete activation readiness for every inventoried role.
    #[doc(hidden)]
    pub fn validate_activation(
        &self,
        inventory: &RolloutInventory,
        unit: &CompatibilityUnitPin,
    ) -> Result<(), CutoverError> {
        self.validate_readers_first(inventory, unit)?;
        if self.control_comparison.is_none() {
            return Err(CutoverError::ActivationNotReady(
                "shadow-control-comparison",
            ));
        }
        if self
            .control_comparison
            .is_some_and(|comparison| comparison.outcome() != ShadowControlOutcome::Matching)
        {
            return Err(CutoverError::ActivationNotReady(
                "shadow-control-divergence",
            ));
        }
        for (instance, _) in inventory.iter() {
            let report = self
                .reports
                .get(&instance)
                .ok_or(CutoverError::InventoryIncomplete("activation-peer"))?;
            report.validate_against_unit(unit, instance)?;
        }
        Ok(())
    }
}

/// One canonical candidate transition package admitted to the activation unit.
#[derive(Debug, Clone, PartialEq, Eq)]
#[doc(hidden)]
pub struct UnitTransitionPackagePin {
    digest: [u8; 48],
    bytes: usize,
}

impl UnitTransitionPackagePin {
    /// SHA-384 of the complete canonical package bytes.
    #[doc(hidden)]
    pub const fn digest(&self) -> [u8; 48] {
        self.digest
    }

    /// Complete package length in bytes.
    #[doc(hidden)]
    pub const fn bytes(&self) -> usize {
        self.bytes
    }
}

/// Validates exact candidate-unit package bytes before activation.
///
/// Structural decoding here does not verify authorization. It ensures that
/// the narrower proposed M8 ceiling and canonical package shape are enforced
/// before a package can participate in activation migration bookkeeping.
#[doc(hidden)]
pub fn validate_unit_transition_package(
    package_bytes: &[u8],
) -> Result<UnitTransitionPackagePin, CutoverError> {
    if package_bytes.len() > M8_UNIT_TRANSITION_PACKAGE_BYTES {
        return Err(CutoverError::TransitionPackageTooLarge {
            bytes: package_bytes.len(),
            limit: M8_UNIT_TRANSITION_PACKAGE_BYTES,
        });
    }
    SignedTransitionPackage::decode(package_bytes)
        .map_err(|_| CutoverError::MalformedInput("transition-package-canonical"))?;
    Ok(UnitTransitionPackagePin {
        digest: sha384(package_bytes),
        bytes: package_bytes.len(),
    })
}

/// Migration bookkeeping facts extracted from a canonical transition package.
#[derive(Debug, Clone, PartialEq, Eq)]
#[doc(hidden)]
pub struct TransitionLink {
    /// Predecessor roster epoch.
    pub from_epoch: u64,
    /// Digest of the predecessor roster.
    pub from_roster: [u8; 48],
    /// Exact predecessor transition ID.
    pub previous_transition: [u8; 48],
    /// Successor roster epoch.
    pub to_epoch: u64,
    /// Digest of the successor roster.
    pub to_roster: [u8; 48],
    /// SHA-384 transition ID of the exact signed payload.
    pub transition_id: [u8; 48],
    /// Successor policy pin authenticated by the roster verifier.
    pub policy: RosterPolicyPin,
    /// Inclusive cut closing the predecessor epoch.
    pub cut: RosterTransitionCut,
    /// Quorum shape of the successor roster.
    pub quorum: RosterQuorumShape,
    /// Continuity floor imposed by this transition.
    pub continuity_floor: u64,
    /// Exact activation profile pin for this lineage.
    pub profile: ProfilePin,
    /// Complete candidate-unit package digest.
    pub package_digest: [u8; 48],
    /// Complete candidate-unit package length.
    pub package_len: usize,
}

impl TransitionLink {
    /// Extracts migration facts from a canonical package already authorized by
    /// the roster verifier. The successor policy and profile pins are supplied
    /// by that verified authorization context.
    #[doc(hidden)]
    pub fn from_canonical_package(
        package_bytes: &[u8],
        successor_policy: RosterPolicyPin,
        profile: ProfilePin,
    ) -> Result<Self, CutoverError> {
        let package_pin = validate_unit_transition_package(package_bytes)?;
        let package = SignedTransitionPackage::decode(package_bytes)
            .map_err(|_| CutoverError::MalformedInput("transition-package-canonical"))?;
        let transition = package.transition;
        let roster = Roster::decode(&transition.next_roster_bytes)
            .map_err(|_| CutoverError::MalformedInput("transition-next-roster"))?;
        let canonical_roster = roster
            .encode()
            .map_err(|_| CutoverError::MalformedInput("transition-next-roster"))?;
        if canonical_roster != transition.next_roster_bytes
            || roster.epoch != transition.to_epoch
            || sha384(&canonical_roster) != transition.to_roster
        {
            return Err(CutoverError::TransitionChainMismatch(
                "next-roster-canonical",
            ));
        }
        let transition_id =
            pqvcs_wire::roster_transition::RosterTransition::transition_id(&package.payload_bytes);
        Ok(Self {
            from_epoch: transition.from_epoch,
            from_roster: transition.from_roster,
            previous_transition: transition.previous_transition,
            to_epoch: transition.to_epoch,
            to_roster: transition.to_roster,
            transition_id,
            policy: successor_policy,
            cut: RosterTransitionCut {
                last_old_size: transition.last_old_size,
                last_old_root: transition.last_old_root,
                last_old_receipt: transition.last_old_receipt,
            },
            quorum: RosterQuorumShape {
                f: roster.f,
                q: roster.q,
                operators: roster
                    .operators
                    .iter()
                    .map(|operator| operator.id)
                    .collect(),
            },
            continuity_floor: transition.last_old_size,
            profile,
            package_digest: package_pin.digest(),
            package_len: package_pin.bytes(),
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct TransitionAnchor {
    scope: RosterEpochScope,
    policy: RosterPolicyPin,
    roster_epoch: u64,
    roster_digest: [u8; 48],
    transition_id: [u8; 48],
    cut: Option<RosterTransitionCut>,
    quorum: RosterQuorumShape,
    continuity_floor: u64,
}

impl TransitionAnchor {
    fn encode(&self, out: &mut Vec<u8>) {
        push_bytes(out, &self.scope.authority_domain);
        push_bytes(out, &self.scope.journal);
        push_bytes(out, &self.scope.repository);
        push_bytes(out, &self.scope.team);
        push_bytes(out, &self.scope.target);
        push_bytes(out, &self.scope.publication_log);
        push_bytes(out, &self.scope.origin);
        push_bytes(out, &self.policy.policy_id);
        push_bytes(out, &self.policy.digest);
        push_u64(out, self.policy.epoch);
        push_u64(out, self.roster_epoch);
        push_bytes(out, &self.roster_digest);
        push_bytes(out, &self.transition_id);
        push_u64(out, u64::from(self.cut.is_some()));
        if let Some(cut) = &self.cut {
            encode_cut(out, cut);
        }
        encode_quorum(out, &self.quorum);
        push_u64(out, self.continuity_floor);
    }
}

fn encode_cut(out: &mut Vec<u8>, cut: &RosterTransitionCut) {
    push_u64(out, cut.last_old_size);
    push_bytes(out, cut.last_old_root.alg.name());
    push_bytes(out, &cut.last_old_root.digest);
    push_bytes(out, &cut.last_old_receipt);
}

fn encode_quorum(out: &mut Vec<u8>, quorum: &RosterQuorumShape) {
    push_u64(out, quorum.f);
    push_u64(out, quorum.q);
    push_u64(
        out,
        u64::try_from(quorum.operators.len()).unwrap_or(u64::MAX),
    );
    for operator in &quorum.operators {
        push_bytes(out, operator);
    }
}

fn encode_link(out: &mut Vec<u8>, link: &TransitionLink) {
    push_u64(out, link.from_epoch);
    push_bytes(out, &link.from_roster);
    push_bytes(out, &link.previous_transition);
    push_u64(out, link.to_epoch);
    push_bytes(out, &link.to_roster);
    push_bytes(out, &link.transition_id);
    push_bytes(out, &link.policy.policy_id);
    push_bytes(out, &link.policy.digest);
    push_u64(out, link.policy.epoch);
    encode_cut(out, &link.cut);
    encode_quorum(out, &link.quorum);
    push_u64(out, link.continuity_floor);
    link.profile.encode(out);
    push_bytes(out, &link.package_digest);
    push_u64(out, u64::try_from(link.package_len).unwrap_or(u64::MAX));
}

fn validate_scope(scope: &RosterEpochScope) -> Result<(), CutoverError> {
    if scope.target.is_empty() || scope.target.len() > MAX_TRANSITION_TARGET_BYTES {
        return Err(CutoverError::MalformedInput("scope-target"));
    }
    if scope.origin.is_empty() || scope.origin.len() > MAX_ORIGIN_BYTES {
        return Err(CutoverError::MalformedInput("scope-origin"));
    }
    Ok(())
}

fn validate_policy(policy: &RosterPolicyPin) -> Result<(), CutoverError> {
    if !nonzero48(&policy.policy_id) || !nonzero48(&policy.digest) {
        return Err(CutoverError::MalformedInput("policy-pin"));
    }
    Ok(())
}

fn validate_link_shape(link: &TransitionLink) -> Result<(), CutoverError> {
    validate_policy(&link.policy)?;
    if !nonzero48(&link.from_roster)
        || !nonzero48(&link.to_roster)
        || !nonzero48(&link.transition_id)
        || !nonzero48(&link.package_digest)
    {
        return Err(CutoverError::TransitionChainMismatch("zero-digest"));
    }
    if link.package_len == 0 || link.package_len > M8_UNIT_TRANSITION_PACKAGE_BYTES {
        return Err(CutoverError::TransitionPackageTooLarge {
            bytes: link.package_len,
            limit: M8_UNIT_TRANSITION_PACKAGE_BYTES,
        });
    }
    if link.cut.last_old_size == 0 || link.continuity_floor != link.cut.last_old_size {
        return Err(CutoverError::TransitionChainMismatch("continuity-floor"));
    }
    if !quorum_valid(&link.quorum) {
        return Err(CutoverError::TransitionChainMismatch("successor-quorum"));
    }
    if link.from_epoch.checked_add(1) != Some(link.to_epoch) {
        return Err(CutoverError::TransitionChainMismatch("epoch-successor"));
    }
    if link.cut.last_old_root.alg != HashAlg::Sha384
        && link.cut.last_old_root.alg != HashAlg::Sha512
    {
        return Err(CutoverError::TransitionChainMismatch("cut-root-algorithm"));
    }
    if link.cut.last_old_root.digest.len() != link.cut.last_old_root.alg.width() {
        return Err(CutoverError::TransitionChainMismatch("cut-root-width"));
    }
    Ok(())
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct RetainedTransitionPrefix {
    anchor: TransitionAnchor,
    links: Vec<TransitionLink>,
    outcome_digest: [u8; 48],
}

fn digest_retained_prefix(prefix: &RetainedTransitionPrefix) -> [u8; 48] {
    let mut bytes = b"pqvcs/m8-transition-prefix/v1\0".to_vec();
    prefix.anchor.encode(&mut bytes);
    push_u64(
        &mut bytes,
        u64::try_from(prefix.links.len()).unwrap_or(u64::MAX),
    );
    for link in &prefix.links {
        encode_link(&mut bytes, link);
    }
    sha384(&bytes)
}

/// A verified migration path with a bounded uncheckpointed suffix.
///
/// All mutating methods preserve the complete genesis prefix. Re-anchoring
/// changes the verification starting point only; it never truncates retained
/// public history or makes a private key a replay dependency.
#[derive(Debug, Clone, PartialEq, Eq)]
#[doc(hidden)]
pub struct TransitionPathState {
    profile: ProfilePin,
    anchor: TransitionAnchor,
    links: Vec<TransitionLink>,
    retained_prefixes: Vec<RetainedTransitionPrefix>,
}

impl TransitionPathState {
    /// Constructs genesis bookkeeping from the exact canonical epoch-zero roster.
    #[doc(hidden)]
    pub fn genesis_from_roster(
        roster_bytes: &[u8],
        scope: RosterEpochScope,
        policy: RosterPolicyPin,
        profile: ProfilePin,
    ) -> Result<Self, CutoverError> {
        validate_scope(&scope)?;
        validate_policy(&policy)?;
        let roster = Roster::decode(roster_bytes)
            .map_err(|_| CutoverError::MalformedInput("genesis-roster"))?;
        let canonical = roster
            .encode()
            .map_err(|_| CutoverError::MalformedInput("genesis-roster"))?;
        if canonical != roster_bytes || roster.epoch != 0 {
            return Err(CutoverError::TransitionChainMismatch("genesis-roster"));
        }
        if roster.log != scope.publication_log || roster.origin != scope.origin {
            return Err(CutoverError::TransitionChainMismatch("genesis-scope"));
        }
        let quorum = RosterQuorumShape {
            f: roster.f,
            q: roster.q,
            operators: roster
                .operators
                .iter()
                .map(|operator| operator.id)
                .collect(),
        };
        if !quorum_valid(&quorum) {
            return Err(CutoverError::TransitionChainMismatch("genesis-quorum"));
        }
        Ok(Self {
            profile,
            anchor: TransitionAnchor {
                scope,
                policy,
                roster_epoch: 0,
                roster_digest: sha384(roster_bytes),
                transition_id: [0; 48],
                cut: None,
                quorum,
                continuity_floor: 0,
            },
            links: Vec::new(),
            retained_prefixes: Vec::new(),
        })
    }

    /// Exact activation profile pin of this lineage.
    #[doc(hidden)]
    pub const fn profile(&self) -> &ProfilePin {
        &self.profile
    }

    /// Number of transitions since the current trusted anchor.
    #[doc(hidden)]
    pub fn verification_path_len(&self) -> usize {
        self.links.len()
    }

    /// Number of complete retained re-anchor prefixes.
    #[doc(hidden)]
    pub fn retained_prefix_count(&self) -> usize {
        self.retained_prefixes.len()
    }

    /// Current roster epoch.
    #[doc(hidden)]
    pub fn current_roster_epoch(&self) -> u64 {
        self.links
            .last()
            .map_or(self.anchor.roster_epoch, |link| link.to_epoch)
    }

    /// Current roster digest.
    #[doc(hidden)]
    pub fn current_roster_digest(&self) -> [u8; 48] {
        self.links
            .last()
            .map_or(self.anchor.roster_digest, |link| link.to_roster)
    }

    /// Current transition ID, zero at genesis.
    #[doc(hidden)]
    pub fn current_transition_id(&self) -> [u8; 48] {
        self.links
            .last()
            .map_or(self.anchor.transition_id, |link| link.transition_id)
    }

    /// Current successor policy pin.
    #[doc(hidden)]
    pub fn current_policy(&self) -> RosterPolicyPin {
        self.links
            .last()
            .map_or(self.anchor.policy, |link| link.policy)
    }

    /// Current inclusive predecessor cut, absent at genesis.
    #[doc(hidden)]
    pub fn current_cut(&self) -> Option<&RosterTransitionCut> {
        self.links
            .last()
            .map_or(self.anchor.cut.as_ref(), |link| Some(&link.cut))
    }

    /// Current continuity floor.
    #[doc(hidden)]
    pub fn current_continuity_floor(&self) -> u64 {
        self.links
            .last()
            .map_or(self.anchor.continuity_floor, |link| link.continuity_floor)
    }

    fn current_quorum(&self) -> &RosterQuorumShape {
        self.links
            .last()
            .map_or(&self.anchor.quorum, |link| &link.quorum)
    }

    fn encode_current_state(&self) -> Vec<u8> {
        let mut out = b"pqvcs/m8-transition-current/v1\0".to_vec();
        self.anchor.scope.encode_scopeless_identity(&mut out);
        self.current_policy().encode_pin(&mut out);
        push_u64(&mut out, self.current_roster_epoch());
        push_bytes(&mut out, &self.current_roster_digest());
        push_bytes(&mut out, &self.current_transition_id());
        push_u64(&mut out, u64::from(self.current_cut().is_some()));
        if let Some(cut) = self.current_cut() {
            encode_cut(&mut out, cut);
        }
        encode_quorum(&mut out, self.current_quorum());
        push_u64(&mut out, self.current_continuity_floor());
        self.profile.encode(&mut out);
        out
    }

    /// Digest of the current replay outcome, independent of anchor choice.
    #[doc(hidden)]
    pub fn current_outcome_digest(&self) -> [u8; 48] {
        sha384(&self.encode_current_state())
    }

    fn path_digest(&self) -> [u8; 48] {
        let mut bytes = b"pqvcs/m8-transition-path/v1\0".to_vec();
        self.anchor.encode(&mut bytes);
        push_u64(
            &mut bytes,
            u64::try_from(self.links.len()).unwrap_or(u64::MAX),
        );
        for link in &self.links {
            encode_link(&mut bytes, link);
        }
        sha384(&bytes)
    }

    /// Digest covering every retained prefix plus the active bounded path.
    #[doc(hidden)]
    pub fn retained_history_digest(&self) -> [u8; 48] {
        let mut bytes = b"pqvcs/m8-transition-history/v1\0".to_vec();
        push_u64(
            &mut bytes,
            u64::try_from(self.retained_prefixes.len()).unwrap_or(u64::MAX),
        );
        for prefix in &self.retained_prefixes {
            push_bytes(&mut bytes, &digest_retained_prefix(prefix));
            push_bytes(&mut bytes, &prefix.outcome_digest);
        }
        push_bytes(&mut bytes, &self.path_digest());
        sha384(&bytes)
    }

    /// Whether the bookkeeping still starts at the genesis prefix.
    #[doc(hidden)]
    pub fn history_is_complete_from_genesis(&self) -> bool {
        self.anchor.roster_epoch == 0
            || self
                .retained_prefixes
                .first()
                .is_some_and(|prefix| prefix.anchor.roster_epoch == 0)
    }

    /// Records one already roster-verified transition in the bounded path.
    #[doc(hidden)]
    pub fn record_verified_transition(&mut self, link: TransitionLink) -> Result<(), CutoverError> {
        if self.links.len() >= MAX_TRANSITIONS_PER_PATH {
            return Err(CutoverError::TransitionChainBound {
                index: MAX_TRANSITIONS_PER_PATH,
            });
        }
        validate_link_shape(&link)?;
        if link.profile != self.profile {
            return Err(CutoverError::ProfileMismatch("cross-profile-rotation"));
        }
        if link.from_epoch != self.current_roster_epoch() {
            return Err(CutoverError::TransitionChainMismatch("from-epoch"));
        }
        if link.from_roster != self.current_roster_digest() {
            return Err(CutoverError::TransitionChainMismatch("from-roster"));
        }
        if link.previous_transition != self.current_transition_id() {
            return Err(CutoverError::TransitionChainMismatch("previous-transition"));
        }
        let current_policy = self.current_policy();
        if link.policy.policy_id != current_policy.policy_id {
            return Err(CutoverError::TransitionChainMismatch("policy-id"));
        }
        if current_policy.epoch.checked_add(1) != Some(link.policy.epoch) {
            return Err(CutoverError::TransitionChainMismatch("policy-epoch"));
        }
        if link.cut.last_old_size < self.current_continuity_floor() {
            return Err(CutoverError::TransitionChainMismatch(
                "continuity-floor-regression",
            ));
        }
        self.links.push(link);
        Ok(())
    }

    /// Constructs the exact checkpoint pin for the current state.
    #[doc(hidden)]
    pub fn checkpoint_pin(&self) -> Result<TransitionCheckpoint, CutoverError> {
        let cut = self
            .current_cut()
            .cloned()
            .ok_or(CutoverError::CheckpointOverlapMismatch(
                "genesis-checkpoint",
            ))?;
        if self.current_transition_id() == [0; 48] {
            return Err(CutoverError::CheckpointOverlapMismatch(
                "genesis-checkpoint",
            ));
        }
        Ok(TransitionCheckpoint {
            scope: self.anchor.scope.clone(),
            policy: self.current_policy(),
            roster_epoch: self.current_roster_epoch(),
            roster_digest: self.current_roster_digest(),
            last_transition: self.current_transition_id(),
            cut,
            quorum: self.current_quorum().clone(),
            continuity_floor: self.current_continuity_floor(),
            profile: self.profile.clone(),
        })
    }

    /// Verifies and explicitly installs a checkpoint overlap pin.
    #[doc(hidden)]
    pub fn install_checkpoint(
        &self,
        checkpoint: &TransitionCheckpoint,
        authority_evidence: &[u8],
        verifier: &dyn CheckpointAuthorityVerifier,
        overlap: &CheckpointOverlapProof,
    ) -> Result<InstalledTransitionCheckpoint, CutoverError> {
        self.check_checkpoint_matches(checkpoint)?;
        if authority_evidence.is_empty() || authority_evidence.len() > CHECKPOINT_EVIDENCE_MAX_BYTES
        {
            return Err(CutoverError::CheckpointAuthorityInvalid);
        }
        if !verifier.verify_checkpoint_authority(checkpoint, authority_evidence) {
            return Err(CutoverError::CheckpointAuthorityInvalid);
        }
        let outcome = self.current_outcome_digest();
        if overlap.prior_anchor_outcome_digest != outcome
            || overlap.checkpoint_outcome_digest != outcome
        {
            return Err(CutoverError::CheckpointOverlapMismatch("outcome-digest"));
        }
        if !nonzero48(&overlap.prior_anchor_export_digest)
            || !nonzero48(&overlap.checkpoint_export_digest)
        {
            return Err(CutoverError::CheckpointOverlapMismatch("export-digest"));
        }
        if overlap.retained_history_digest != self.retained_history_digest() {
            return Err(CutoverError::CheckpointOverlapMismatch("retained-history"));
        }
        Ok(InstalledTransitionCheckpoint {
            checkpoint: checkpoint.clone(),
            overlap: overlap.clone(),
        })
    }

    fn check_checkpoint_matches(
        &self,
        checkpoint: &TransitionCheckpoint,
    ) -> Result<(), CutoverError> {
        if checkpoint.scope != self.anchor.scope {
            return Err(CutoverError::CheckpointOverlapMismatch("scope"));
        }
        if checkpoint.policy != self.current_policy() {
            return Err(CutoverError::CheckpointOverlapMismatch("policy"));
        }
        if checkpoint.roster_epoch != self.current_roster_epoch() {
            return Err(CutoverError::CheckpointOverlapMismatch("roster-epoch"));
        }
        if checkpoint.roster_digest != self.current_roster_digest() {
            return Err(CutoverError::CheckpointOverlapMismatch("roster-digest"));
        }
        if checkpoint.last_transition != self.current_transition_id() {
            return Err(CutoverError::CheckpointOverlapMismatch("last-transition"));
        }
        if self.current_cut() != Some(&checkpoint.cut) {
            return Err(CutoverError::CheckpointOverlapMismatch("cut"));
        }
        if checkpoint.quorum != *self.current_quorum() {
            return Err(CutoverError::CheckpointOverlapMismatch("quorum"));
        }
        if checkpoint.continuity_floor != self.current_continuity_floor() {
            return Err(CutoverError::CheckpointOverlapMismatch("continuity-floor"));
        }
        if checkpoint.profile != self.profile {
            return Err(CutoverError::CheckpointOverlapMismatch("profile"));
        }
        Ok(())
    }

    fn anchor_matches_checkpoint(&self, checkpoint: &TransitionCheckpoint) -> bool {
        self.anchor.roster_epoch == checkpoint.roster_epoch
            && self.anchor.roster_digest == checkpoint.roster_digest
            && self.anchor.transition_id == checkpoint.last_transition
            && self.anchor.cut.as_ref() == Some(&checkpoint.cut)
            && self.anchor.continuity_floor == checkpoint.continuity_floor
    }

    /// Re-anchors verification to an explicitly installed checkpoint while
    /// retaining the entire prior prefix. Exact retry is inert.
    #[doc(hidden)]
    pub fn reanchor(
        &mut self,
        installed: &InstalledTransitionCheckpoint,
    ) -> Result<ReanchorReceipt, CutoverError> {
        let checkpoint = installed.checkpoint();
        let already = self.links.is_empty() && self.anchor_matches_checkpoint(checkpoint);
        if already
            && self
                .retained_prefixes
                .iter()
                .any(|prefix| prefix.outcome_digest == self.current_outcome_digest())
        {
            return Ok(ReanchorReceipt {
                inert: true,
                retained_prefixes: self.retained_prefixes.len(),
            });
        }
        if already {
            return Err(CutoverError::CheckpointOverlapMismatch(
                "missing-retained-prefix",
            ));
        }
        self.check_checkpoint_matches(checkpoint)?;
        let prefix = RetainedTransitionPrefix {
            anchor: self.anchor.clone(),
            links: self.links.clone(),
            outcome_digest: self.current_outcome_digest(),
        };
        self.retained_prefixes.push(prefix);
        self.anchor = TransitionAnchor {
            scope: checkpoint.scope.clone(),
            policy: checkpoint.policy,
            roster_epoch: checkpoint.roster_epoch,
            roster_digest: checkpoint.roster_digest,
            transition_id: checkpoint.last_transition,
            cut: Some(checkpoint.cut.clone()),
            quorum: checkpoint.quorum.clone(),
            continuity_floor: checkpoint.continuity_floor,
        };
        self.links.clear();
        Ok(ReanchorReceipt {
            inert: false,
            retained_prefixes: self.retained_prefixes.len(),
        })
    }
}

trait EncodeScopeIdentity {
    fn encode_scopeless_identity(&self, out: &mut Vec<u8>);
}

impl EncodeScopeIdentity for RosterEpochScope {
    fn encode_scopeless_identity(&self, out: &mut Vec<u8>) {
        push_bytes(out, &self.authority_domain);
        push_bytes(out, &self.journal);
        push_bytes(out, &self.repository);
        push_bytes(out, &self.team);
        push_bytes(out, &self.target);
        push_bytes(out, &self.publication_log);
        push_bytes(out, &self.origin);
    }
}

trait EncodePolicyPin {
    fn encode_pin(&self, out: &mut Vec<u8>);
}

impl EncodePolicyPin for RosterPolicyPin {
    fn encode_pin(&self, out: &mut Vec<u8>) {
        push_bytes(out, &self.policy_id);
        push_bytes(out, &self.digest);
        push_u64(out, self.epoch);
    }
}

/// Exact typed checkpoint binding authority, scope, policy, roster, last
/// transition, cut, quorum and continuity floor.
#[derive(Debug, Clone, PartialEq, Eq)]
#[doc(hidden)]
pub struct TransitionCheckpoint {
    /// Stable roster lineage scope.
    pub scope: RosterEpochScope,
    /// Current authorized policy pin.
    pub policy: RosterPolicyPin,
    /// Current roster epoch.
    pub roster_epoch: u64,
    /// Digest of the exact current canonical roster.
    pub roster_digest: [u8; 48],
    /// Exact last transition ID.
    pub last_transition: [u8; 48],
    /// Inclusive predecessor cut.
    pub cut: RosterTransitionCut,
    /// Current roster quorum shape.
    pub quorum: RosterQuorumShape,
    /// Current continuity floor.
    pub continuity_floor: u64,
    /// Exact activation profile pin.
    pub profile: ProfilePin,
}

/// Supplied overlap replay and export evidence for checkpoint installation.
#[derive(Debug, Clone, PartialEq, Eq)]
#[doc(hidden)]
pub struct CheckpointOverlapProof {
    /// Outcome replayed from the previous independently trusted anchor.
    pub prior_anchor_outcome_digest: [u8; 48],
    /// Outcome replayed from the candidate checkpoint anchor.
    pub checkpoint_outcome_digest: [u8; 48],
    /// Nonzero digest of the exported old-anchor path.
    pub prior_anchor_export_digest: [u8; 48],
    /// Nonzero digest of the exported checkpoint-anchor path.
    pub checkpoint_export_digest: [u8; 48],
    /// Digest of complete retained history before re-anchoring.
    pub retained_history_digest: [u8; 48],
}

/// Independent authority validation seam for checkpoint evidence.
#[doc(hidden)]
pub trait CheckpointAuthorityVerifier {
    /// Verifies exact public authority evidence for `checkpoint`.
    fn verify_checkpoint_authority(
        &self,
        checkpoint: &TransitionCheckpoint,
        authority_evidence: &[u8],
    ) -> bool;
}

impl<F> CheckpointAuthorityVerifier for F
where
    F: Fn(&TransitionCheckpoint, &[u8]) -> bool,
{
    fn verify_checkpoint_authority(
        &self,
        checkpoint: &TransitionCheckpoint,
        authority_evidence: &[u8],
    ) -> bool {
        self(checkpoint, authority_evidence)
    }
}

/// A checkpoint explicitly installed after authority and overlap verification.
#[derive(Debug, Clone, PartialEq, Eq)]
#[doc(hidden)]
pub struct InstalledTransitionCheckpoint {
    checkpoint: TransitionCheckpoint,
    overlap: CheckpointOverlapProof,
}

impl InstalledTransitionCheckpoint {
    /// Installed checkpoint pin.
    #[doc(hidden)]
    pub const fn checkpoint(&self) -> &TransitionCheckpoint {
        &self.checkpoint
    }
}

/// Result of checkpoint re-anchoring.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[doc(hidden)]
pub struct ReanchorReceipt {
    /// Whether this was an exact inert retry.
    pub inert: bool,
    /// Number of complete retained prefixes after the operation.
    pub retained_prefixes: usize,
}

/// Half-open pinned shadow window `[start_ms, deadline_ms)`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[doc(hidden)]
pub struct ShadowWindow {
    start_ms: u64,
    deadline_ms: u64,
}

impl ShadowWindow {
    /// Constructs a finite window no longer than the M8 qualification maximum.
    #[doc(hidden)]
    pub fn new(start_ms: u64, deadline_ms: u64) -> Result<Self, CutoverError> {
        let duration = deadline_ms
            .checked_sub(start_ms)
            .ok_or(CutoverError::ShadowWindowInvalid("deadline-before-start"))?;
        if duration == 0 {
            return Err(CutoverError::ShadowWindowInvalid("empty-window"));
        }
        if duration > M8_SHADOW_WINDOW_MAX_MS {
            return Err(CutoverError::ShadowWindowInvalid("window-too-long"));
        }
        Ok(Self {
            start_ms,
            deadline_ms,
        })
    }

    /// Exclusive deadline in milliseconds.
    #[doc(hidden)]
    pub const fn deadline_ms(self) -> u64 {
        self.deadline_ms
    }

    fn validate_open(self, now_ms: u64) -> Result<(), CutoverError> {
        if now_ms < self.start_ms {
            return Err(CutoverError::ShadowWindowNotOpen);
        }
        if now_ms >= self.deadline_ms {
            return Err(CutoverError::ShadowWindowExpired);
        }
        Ok(())
    }
}

/// Pinned cutover plan selected before shadowing starts.
#[derive(Debug, Clone, PartialEq, Eq)]
#[doc(hidden)]
pub struct CutoverPlan {
    unit: CompatibilityUnitPin,
    window: ShadowWindow,
    inventory: RolloutInventory,
    minimum_writer_version: u64,
    review_digest: [u8; 48],
}

impl CutoverPlan {
    /// Validates one reviewed activation plan.
    #[doc(hidden)]
    pub fn new(
        unit: CompatibilityUnitPin,
        window: ShadowWindow,
        inventory: RolloutInventory,
        minimum_writer_version: u64,
        review_digest: [u8; 48],
    ) -> Result<Self, CutoverError> {
        if minimum_writer_version < PROTECTED_WRITER_VERSION {
            return Err(CutoverError::MalformedInput("minimum-writer-version"));
        }
        if !nonzero48(&review_digest) {
            return Err(CutoverError::MalformedInput("review-digest"));
        }
        Ok(Self {
            unit,
            window,
            inventory,
            minimum_writer_version,
            review_digest,
        })
    }

    /// Complete all-or-none compatibility unit.
    #[doc(hidden)]
    pub const fn unit(&self) -> &CompatibilityUnitPin {
        &self.unit
    }

    /// Pinned finite shadow window.
    #[doc(hidden)]
    pub const fn window(&self) -> ShadowWindow {
        self.window
    }

    /// Active rollout inventory.
    #[doc(hidden)]
    pub const fn inventory(&self) -> &RolloutInventory {
        &self.inventory
    }

    /// Minimum writer generation after activation.
    #[doc(hidden)]
    pub const fn minimum_writer_version(&self) -> u64 {
        self.minimum_writer_version
    }

    /// Digest of the reviewed window authorization.
    #[doc(hidden)]
    pub const fn review_digest(&self) -> [u8; 48] {
        self.review_digest
    }
}

/// Durable cutover phase.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[doc(hidden)]
pub enum CutoverPhase {
    /// No shadow attempt is open.
    Planned,
    /// Readers-first shadowing is open and writes to the new unit are denied.
    Shadow,
    /// New legacy writes are fenced while pending intents drain.
    Draining,
    /// Activation commit is durable and writer floor is installed.
    Activated,
    /// The pre-commit attempt stopped; the previous writer floor remains.
    Aborted,
}

/// Reason a pre-activation attempt stopped.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[doc(hidden)]
pub enum AbortReason {
    /// Operator or safety control stopped the reviewed attempt.
    ManualAbort,
    /// The pinned deadline arrived before complete readiness.
    DeadlineExceeded,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct AbortRecord {
    review_digest: [u8; 48],
    reason: AbortReason,
    generation: u64,
}

/// Evidence dependency floor required for retained public verification history.
#[derive(Debug, Clone, PartialEq, Eq)]
#[doc(hidden)]
pub struct HistoryRetentionFloor {
    /// Oldest retained policy epoch; must remain zero in this unit.
    pub oldest_policy_epoch: u64,
    /// Oldest retained roster epoch; must remain zero in this unit.
    pub oldest_roster_epoch: u64,
    /// Oldest retained receipt sequence; must remain zero in this unit.
    pub oldest_receipt_sequence: u64,
    /// Whether policy requires strict native-head evidence.
    pub strict_native_heads_required: bool,
    /// Exact retained public dependency kinds.
    pub dependency_kinds: BTreeSet<EvidenceKind>,
    /// Digest of the public export closure inventory.
    pub export_closure_digest: [u8; 48],
    /// Whether replay claims a private signing key is required.
    pub requires_private_key: bool,
}

impl HistoryRetentionFloor {
    /// Required public evidence kinds for the policy shape.
    #[doc(hidden)]
    pub fn required_dependency_kinds(strict_native_heads_required: bool) -> BTreeSet<EvidenceKind> {
        let mut kinds = BTreeSet::from([
            EvidenceKind::Anchor,
            EvidenceKind::PolicyChain,
            EvidenceKind::Transition,
            EvidenceKind::Roster,
            EvidenceKind::Request,
            EvidenceKind::Receipt,
            EvidenceKind::Checkpoint,
            EvidenceKind::ChainLink,
            EvidenceKind::GitMapping,
            EvidenceKind::LiveCheck,
        ]);
        if strict_native_heads_required {
            kinds.insert(EvidenceKind::StrictItem);
        }
        kinds
    }

    /// Validates the no-truncation, public-only retention floor.
    #[doc(hidden)]
    pub fn validate(&self) -> Result<(), CutoverError> {
        if self.oldest_policy_epoch != 0
            || self.oldest_roster_epoch != 0
            || self.oldest_receipt_sequence != 0
        {
            return Err(CutoverError::HistoryTruncated("genesis-floor"));
        }
        if self.requires_private_key {
            return Err(CutoverError::PrivateKeyRetentionRequired);
        }
        if !nonzero48(&self.export_closure_digest) {
            return Err(CutoverError::HistoryTruncated("export-closure"));
        }
        let required = Self::required_dependency_kinds(self.strict_native_heads_required);
        if self.dependency_kinds != required {
            return Err(CutoverError::HistoryTruncated("dependency-kinds"));
        }
        Ok(())
    }
}

/// One durable activation record installed by the atomic compare-and-swap.
#[derive(Debug, Clone, PartialEq, Eq)]
#[doc(hidden)]
pub struct ActivationRecord {
    /// Complete activated compatibility unit.
    pub unit: CompatibilityUnitPin,
    /// Minimum writer generation admitted after activation.
    pub minimum_writer_version: u64,
    /// Durable generation of the activation commit.
    pub activation_generation: u64,
    /// Authorized policy pointer.
    pub policy: RosterPolicyPin,
    /// Activated roster epoch.
    pub roster_epoch: u64,
    /// Digest of the activated canonical roster.
    pub roster_digest: [u8; 48],
    /// Exact active transition ID, zero only at genesis activation.
    pub transition_id: [u8; 48],
    /// Inclusive predecessor cut when activated after genesis.
    pub cut: Option<RosterTransitionCut>,
    /// Current continuity floor.
    pub continuity_floor: u64,
    /// Public verification history floor.
    pub history_floor: HistoryRetentionFloor,
}

/// One pending target intent whose disposition must be resolved before commit.
#[derive(Debug, Clone, PartialEq, Eq)]
#[doc(hidden)]
pub struct PendingIntent {
    /// Canonical request digest.
    pub request_digest: [u8; 48],
    /// Whether the intent is still unresolved.
    pub unresolved: bool,
}

impl PendingIntent {
    /// Constructs a resolved intent.
    #[doc(hidden)]
    pub fn resolved(request_digest: [u8; 48]) -> Self {
        Self {
            request_digest,
            unresolved: false,
        }
    }

    /// Constructs an unresolved intent.
    #[doc(hidden)]
    pub fn unresolved(request_digest: [u8; 48]) -> Self {
        Self {
            request_digest,
            unresolved: true,
        }
    }
}

/// Durable cutover state. All fields are modified only by reducer methods.
#[derive(Debug, Clone, PartialEq, Eq)]
#[doc(hidden)]
pub struct CutoverDurableState {
    generation: u64,
    writer_floor: u64,
    phase: CutoverPhase,
    plan: Option<CutoverPlan>,
    #[doc(hidden)]
    pub activation: Option<ActivationRecord>,
    last_abort: Option<AbortRecord>,
    finalized_reviews: BTreeSet<[u8; 48]>,
}

impl Default for CutoverDurableState {
    fn default() -> Self {
        Self::new()
    }
}

impl CutoverDurableState {
    /// Initial pre-upgrade state with only the legacy writer floor.
    #[doc(hidden)]
    pub const fn new() -> Self {
        Self {
            generation: 0,
            writer_floor: LEGACY_WRITER_VERSION,
            phase: CutoverPhase::Planned,
            plan: None,
            activation: None,
            last_abort: None,
            finalized_reviews: BTreeSet::new(),
        }
    }

    /// Durable compare-and-swap generation.
    #[doc(hidden)]
    pub const fn generation(&self) -> u64 {
        self.generation
    }

    /// Current durable minimum writer generation.
    #[doc(hidden)]
    pub const fn writer_floor(&self) -> u64 {
        self.writer_floor
    }

    /// Current phase.
    #[doc(hidden)]
    pub const fn phase(&self) -> CutoverPhase {
        self.phase
    }

    /// Durable activation record, if committed.
    #[doc(hidden)]
    pub fn activation(&self) -> Option<&ActivationRecord> {
        self.activation.as_ref()
    }

    fn next_generation(&self) -> Result<u64, CutoverError> {
        self.generation
            .checked_add(1)
            .ok_or(CutoverError::MalformedInput("generation-overflow"))
    }

    /// Opens the pinned readers-first shadow window. Exact retry is inert.
    #[doc(hidden)]
    pub fn open_shadow(
        &mut self,
        plan: CutoverPlan,
        readiness: &ShadowReadiness,
        now_ms: u64,
    ) -> Result<OpenShadowReceipt, CutoverError> {
        if self.phase == CutoverPhase::Activated {
            return Err(CutoverError::ForwardOnlyRecovery);
        }
        if matches!(self.phase, CutoverPhase::Shadow | CutoverPhase::Draining) {
            if self.plan.as_ref() == Some(&plan) {
                return Ok(OpenShadowReceipt {
                    generation: self.generation,
                    inert: true,
                });
            }
            return Err(CutoverError::ActivationNotReady("conflicting-shadow-plan"));
        }
        if self.finalized_reviews.contains(&plan.review_digest()) {
            return Err(CutoverError::ShadowAttemptFinalized);
        }
        plan.window().validate_open(now_ms)?;
        readiness.validate_shadow_admission(plan.inventory(), plan.unit())?;
        let generation = self.next_generation()?;
        self.generation = generation;
        self.phase = CutoverPhase::Shadow;
        self.plan = Some(plan);
        self.last_abort = None;
        Ok(OpenShadowReceipt {
            generation,
            inert: false,
        })
    }

    /// Aborts before activation. The same finalized attempt cannot be reopened;
    /// a distinct reviewed window receives a distinct review digest.
    #[doc(hidden)]
    pub fn abort_shadow(
        &mut self,
        reason: AbortReason,
        now_ms: u64,
    ) -> Result<AbortReceipt, CutoverError> {
        if self.phase == CutoverPhase::Activated {
            return Err(CutoverError::ForwardOnlyRecovery);
        }
        if self.phase == CutoverPhase::Aborted {
            if let (Some(plan), Some(abort)) = (self.plan.as_ref(), self.last_abort.as_ref())
                && (abort.reason, abort.review_digest) == (reason, plan.review_digest())
            {
                return Ok(AbortReceipt {
                    generation: abort.generation,
                    inert: true,
                });
            }
            return Err(CutoverError::ShadowAttemptFinalized);
        }
        if !matches!(self.phase, CutoverPhase::Shadow | CutoverPhase::Draining) {
            return Err(CutoverError::ActivationNotReady("no-open-shadow"));
        }
        let plan = self
            .plan
            .as_ref()
            .ok_or(CutoverError::ActivationNotReady("missing-plan"))?;
        if reason == AbortReason::DeadlineExceeded && now_ms < plan.window().deadline_ms() {
            return Err(CutoverError::ShadowWindowInvalid("deadline-not-reached"));
        }
        let generation = self.next_generation()?;
        let review_digest = plan.review_digest();
        self.generation = generation;
        self.phase = CutoverPhase::Aborted;
        self.last_abort = Some(AbortRecord {
            review_digest,
            reason,
            generation,
        });
        self.finalized_reviews.insert(review_digest);
        Ok(AbortReceipt {
            generation,
            inert: false,
        })
    }

    fn validate_ready_for_activation(
        &self,
        readiness: &ShadowReadiness,
        now_ms: u64,
        allow_draining: bool,
    ) -> Result<&CutoverPlan, CutoverError> {
        if self.phase != CutoverPhase::Shadow
            && !(allow_draining && self.phase == CutoverPhase::Draining)
        {
            return Err(CutoverError::ActivationNotReady("shadow-phase"));
        }
        let plan = self
            .plan
            .as_ref()
            .ok_or(CutoverError::ActivationNotReady("missing-plan"))?;
        plan.window().validate_open(now_ms)?;
        readiness.validate_activation(plan.inventory(), plan.unit())?;
        Ok(plan)
    }

    /// Purely validates complete activation readiness without changing state.
    #[doc(hidden)]
    pub fn validate_activation_readiness(
        &self,
        readiness: &ShadowReadiness,
        now_ms: u64,
    ) -> Result<(), CutoverError> {
        self.validate_ready_for_activation(readiness, now_ms, false)?;
        Ok(())
    }

    /// Installs the pre-commit target drain fence. Exact retry is inert.
    #[doc(hidden)]
    pub fn fence_target_for_activation(
        &mut self,
        readiness: &ShadowReadiness,
        now_ms: u64,
    ) -> Result<DrainFenceReceipt, CutoverError> {
        if self.phase == CutoverPhase::Draining {
            return Ok(DrainFenceReceipt {
                generation: self.generation,
                inert: true,
            });
        }
        self.validate_ready_for_activation(readiness, now_ms, false)?;
        let generation = self.next_generation()?;
        self.generation = generation;
        self.phase = CutoverPhase::Draining;
        Ok(DrainFenceReceipt {
            generation,
            inert: false,
        })
    }

    /// Atomically installs activation and the irreversible writer floor.
    ///
    /// Every validation completes before any durable field is assigned. A
    /// failed partial peer, unresolved intent, expired window or generation
    /// conflict therefore leaves the input state unchanged. Exact commit
    /// retries are resolved by authoritative reread rather than by repeating
    /// the mutation.
    #[doc(hidden)]
    pub fn commit_activation(
        &mut self,
        readiness: &ShadowReadiness,
        path: &TransitionPathState,
        history_floor: &HistoryRetentionFloor,
        pending_intents: &[PendingIntent],
        now_ms: u64,
        expected_generation: u64,
    ) -> Result<ActivationRecord, CutoverError> {
        if self.generation != expected_generation {
            return Err(CutoverError::ActivationCasConflict {
                expected: expected_generation,
                actual: self.generation,
            });
        }
        let plan = self
            .validate_ready_for_activation(readiness, now_ms, true)?
            .clone();
        if self.phase != CutoverPhase::Draining {
            return Err(CutoverError::ActivationNotReady("target-not-draining"));
        }
        if path.profile() != plan.unit().profile() {
            return Err(CutoverError::ProfileMismatch("activation-rotation-profile"));
        }
        history_floor.validate()?;
        for intent in pending_intents {
            if !nonzero48(&intent.request_digest) || intent.unresolved {
                return Err(CutoverError::PendingIntentUnresolved);
            }
        }
        let activation_generation = self.next_generation()?;
        let record = ActivationRecord {
            unit: plan.unit().clone(),
            minimum_writer_version: plan.minimum_writer_version(),
            activation_generation,
            policy: path.current_policy(),
            roster_epoch: path.current_roster_epoch(),
            roster_digest: path.current_roster_digest(),
            transition_id: path.current_transition_id(),
            cut: path.current_cut().cloned(),
            continuity_floor: path.current_continuity_floor(),
            history_floor: history_floor.clone(),
        };
        self.generation = activation_generation;
        self.writer_floor = plan.minimum_writer_version();
        self.activation = Some(record.clone());
        self.phase = CutoverPhase::Activated;
        self.plan = Some(plan);
        self.last_abort = None;
        Ok(record)
    }

    /// Admits a write under the durable pre/post-cut writer floor.
    #[doc(hidden)]
    pub fn admit_write(
        &self,
        request: &WriteRequest,
        writer_report: Option<&PeerCapabilityReport>,
    ) -> Result<WriteAdmission, CutoverError> {
        if let WriteRequest::ExactCompletedRetry = request {
            return Ok(WriteAdmission::ExactRetryReadOnly);
        }
        let WriteRequest::New {
            class,
            writer_version,
            source_generation,
        } = request
        else {
            return Err(CutoverError::MalformedInput("write-request"));
        };
        if *writer_version == 0 {
            return Err(CutoverError::MalformedInput("writer-version"));
        }
        match class {
            WriteClass::LegacyV1 => {
                if self.activation.is_some() {
                    return Err(CutoverError::WriterFloorViolation {
                        floor: self.writer_floor,
                        writer: *writer_version,
                    });
                }
                if self.phase == CutoverPhase::Draining {
                    return Err(CutoverError::TargetDrainFence);
                }
                Ok(WriteAdmission::LegacyPreCut)
            }
            WriteClass::ProtectedV2 => {
                if let Some(activation) = self.activation.as_ref() {
                    if *writer_version < activation.minimum_writer_version {
                        return Err(CutoverError::WriterFloorViolation {
                            floor: activation.minimum_writer_version,
                            writer: *writer_version,
                        });
                    }
                    if *source_generation < activation.activation_generation {
                        return Err(CutoverError::StaleWriterGeneration {
                            floor_generation: activation.activation_generation,
                            offered_generation: *source_generation,
                        });
                    }
                    let plan = self
                        .plan
                        .as_ref()
                        .ok_or(CutoverError::ActivationNotReady("missing-plan"))?;
                    let report =
                        writer_report.ok_or(CutoverError::InventoryIncomplete("writer"))?;
                    if plan.inventory().role_of(&report.instance()) != Some(PeerRole::Writer) {
                        return Err(CutoverError::InventoryIncomplete("writer"));
                    }
                    report.validate_against_unit(&activation.unit, report.instance())?;
                    Ok(WriteAdmission::ProtectedActivated)
                } else if matches!(self.phase, CutoverPhase::Shadow | CutoverPhase::Draining) {
                    Err(CutoverError::ShadowWriteDenied)
                } else {
                    Err(CutoverError::ActivationNotReady(
                        "compatibility-unit-inactive",
                    ))
                }
            }
        }
    }

    /// Admits a read. Historical v1 reads remain available indefinitely;
    /// protected candidate reads require the complete unit capability floor.
    #[doc(hidden)]
    pub fn admit_read(
        &self,
        class: ReadClass,
        reader_report: Option<&PeerCapabilityReport>,
        now_ms: u64,
    ) -> Result<ReadAdmission, CutoverError> {
        if class == ReadClass::HistoricalV1 {
            return Ok(ReadAdmission::HistoricalV1);
        }
        let (unit, inventory, shadow_only) = if let Some(activation) = self.activation.as_ref() {
            let plan = self
                .plan
                .as_ref()
                .ok_or(CutoverError::ActivationNotReady("missing-plan"))?;
            (&activation.unit, plan.inventory(), false)
        } else if matches!(self.phase, CutoverPhase::Shadow | CutoverPhase::Draining) {
            let plan = self
                .plan
                .as_ref()
                .ok_or(CutoverError::ActivationNotReady("missing-plan"))?;
            plan.window().validate_open(now_ms)?;
            (plan.unit(), plan.inventory(), true)
        } else {
            return Err(CutoverError::ActivationNotReady(
                "compatibility-unit-inactive",
            ));
        };
        let report = reader_report.ok_or(CutoverError::InventoryIncomplete("reader"))?;
        if inventory.role_of(&report.instance()) != Some(PeerRole::Reader) {
            return Err(CutoverError::InventoryIncomplete("reader"));
        }
        report.validate_against_unit(unit, report.instance())?;
        if shadow_only {
            Ok(ReadAdmission::ShadowV2)
        } else {
            Ok(ReadAdmission::ActivatedV2)
        }
    }

    /// Reports whether binary rollback is still compatible or activation has
    /// made recovery forward-only.
    #[doc(hidden)]
    pub fn rollback_decision(&self) -> RollbackDecision {
        if let Some(activation) = self.activation.as_ref() {
            RollbackDecision::ForwardOnlyRequired {
                activation_generation: activation.activation_generation,
            }
        } else {
            RollbackDecision::CompatibleBeforeCommit {
                retains_data_and_fences: true,
            }
        }
    }
}

/// Receipt for opening a shadow window.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[doc(hidden)]
pub struct OpenShadowReceipt {
    /// Durable generation after the open, or the existing generation for retry.
    pub generation: u64,
    /// Whether this was an exact inert retry.
    pub inert: bool,
}

/// Receipt for aborting a shadow attempt.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[doc(hidden)]
pub struct AbortReceipt {
    /// Durable generation of the abort record.
    pub generation: u64,
    /// Whether this was an exact inert retry.
    pub inert: bool,
}

/// Receipt for installing the target drain fence.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[doc(hidden)]
pub struct DrainFenceReceipt {
    /// Durable generation of the drain fence.
    pub generation: u64,
    /// Whether this was an exact inert retry.
    pub inert: bool,
}

/// Kind of write requested.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[doc(hidden)]
pub enum WriteClass {
    /// Historical unprotected v1 write path.
    LegacyV1,
    /// Candidate protected v2 write path.
    ProtectedV2,
}

/// One write admission request.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[doc(hidden)]
pub enum WriteRequest {
    /// A new logical write.
    New {
        /// Wire/schema class of the write.
        class: WriteClass,
        /// Writer generation offered by the caller.
        writer_version: u64,
        /// Durable state generation from which the write was derived. A value
        /// below the activation generation identifies a queued stale write.
        source_generation: u64,
    },
    /// An exact already-completed retry whose original receipt is read-only.
    ExactCompletedRetry,
}

/// Write admission result.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[doc(hidden)]
pub enum WriteAdmission {
    /// Unchanged authorized legacy path before activation.
    LegacyPreCut,
    /// Activated protected write at or above the installed floor.
    ProtectedActivated,
    /// Exact completed retry returns its original receipt without mutation.
    ExactRetryReadOnly,
}

/// Kind of read requested.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[doc(hidden)]
pub enum ReadClass {
    /// Historical offline/live v1 read.
    HistoricalV1,
    /// Candidate protected v2 read.
    ProtectedV2,
}

/// Read admission result.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[doc(hidden)]
pub enum ReadAdmission {
    /// Historical v1 evidence remains readable.
    HistoricalV1,
    /// Protected read inside the bounded pre-activation shadow.
    ShadowV2,
    /// Protected read after activation.
    ActivatedV2,
}

/// Rollback compatibility decision.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[doc(hidden)]
pub enum RollbackDecision {
    /// Activation has not committed; compatible binary rollback may retain
    /// data and fences without rolling back history.
    CompatibleBeforeCommit {
        /// Whether data and fences are retained.
        retains_data_and_fences: bool,
    },
    /// Activation committed; only forward recovery is permitted.
    ForwardOnlyRequired {
        /// Durable activation generation.
        activation_generation: u64,
    },
}

/// Resolution of an uncertain activation commit after authoritative reread.
#[derive(Debug, Clone, PartialEq, Eq)]
#[doc(hidden)]
pub enum UncertainCommitResolution {
    /// The commit is durable even if its reply was lost; recovery is forward-only.
    ActivatedForwardOnly(Box<ActivationRecord>),
    /// The commit is absent, so the pre-cut rollback rules still apply.
    NotCommittedBeforeCut,
}

/// Resolves an uncertain commit only from authoritative state.
#[doc(hidden)]
pub fn resolve_uncertain_commit(
    authoritative_reread: Option<&CutoverDurableState>,
) -> Result<UncertainCommitResolution, CutoverError> {
    let state = authoritative_reread.ok_or(CutoverError::MissingAuthoritativeReread)?;
    if let Some(activation) = state.activation() {
        Ok(UncertainCommitResolution::ActivatedForwardOnly(Box::new(
            activation.clone(),
        )))
    } else {
        Ok(UncertainCommitResolution::NotCommittedBeforeCut)
    }
}

/// Why a restored image remains quarantined.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[doc(hidden)]
pub enum RestoreQuarantine {
    /// No authoritative reread was available.
    MissingAuthoritativeReread,
    /// The restored durable generation or writer floor is stale.
    StaleWriterFloor,
    /// The restored image claims activation that authoritative state does not have.
    UnexpectedActivationRollback,
    /// The restored activation names a different unit or pointer.
    ActivationUnitMismatch,
}

/// Restore evaluation result.
#[derive(Debug, Clone, PartialEq, Eq)]
#[doc(hidden)]
pub enum RestoreDisposition {
    /// Authoritative floors were retained and recovery may proceed forward.
    ForwardRecovered(Box<CutoverDurableState>),
    /// Traffic remains disabled; the image cannot lower or bypass floors.
    Quarantined(RestoreQuarantine),
}

/// Compares a restored image with authoritative state. An activated
/// authoritative floor is never lowered even when the reply or proof stream is
/// missing; absence of reread is quarantine, never rollback.
#[doc(hidden)]
pub fn evaluate_restore(
    authoritative_reread: Option<&CutoverDurableState>,
    restored: &CutoverDurableState,
) -> RestoreDisposition {
    let Some(authoritative) = authoritative_reread else {
        return RestoreDisposition::Quarantined(RestoreQuarantine::MissingAuthoritativeReread);
    };
    match (authoritative.activation(), restored.activation()) {
        (None, Some(_)) => {
            return RestoreDisposition::Quarantined(
                RestoreQuarantine::UnexpectedActivationRollback,
            );
        }
        (Some(authoritative_activation), Some(restored_activation))
            if authoritative_activation.unit != restored_activation.unit
                || authoritative_activation.policy != restored_activation.policy
                || authoritative_activation.roster_digest != restored_activation.roster_digest
                || authoritative_activation.transition_id != restored_activation.transition_id =>
        {
            return RestoreDisposition::Quarantined(RestoreQuarantine::ActivationUnitMismatch);
        }
        (Some(_), None) => {
            return RestoreDisposition::Quarantined(RestoreQuarantine::StaleWriterFloor);
        }
        _ => {}
    }
    if restored.generation() < authoritative.generation()
        || restored.writer_floor() < authoritative.writer_floor()
    {
        return RestoreDisposition::Quarantined(RestoreQuarantine::StaleWriterFloor);
    }
    RestoreDisposition::ForwardRecovered(Box::new(authoritative.clone()))
}
