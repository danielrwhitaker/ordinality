//! Portable protected change-proof witness evidence (M7-2.4).
//!
//! This module owns the sans-I/O decoding and replay of the candidate
//! `witnessevidence/v1` descriptor carried by a `change-proof/v2` publication
//! record.  The descriptor is a complete content-addressed closure: inline
//! bytes are authoritative only when they hash to their entry content ID, and
//! external bytes are resolved by the verifier from exact SHA-384 object IDs.
//! No publisher, network, clock, filesystem or stored producer result is
//! consulted here.

use std::collections::{BTreeMap, BTreeSet};

use aws_lc_rs::digest;

use crate::hosted_witness::{HostedWitnessReceipt, HostedWitnessRequest};
use crate::rec_codec::{Reader, RecordError, RecordErrorKind};
use crate::roster_transition::{
    SignedTransitionPackage, GENESIS_TRANSITION_ID, TAG as TRANSITION_TAG,
};
use crate::signer_roster::Roster;

/// Exact candidate descriptor tag, including its terminal NUL.
pub const WITNESS_EVIDENCE_TAG: &[u8] = b"pqvcs/witnessevidence/v1\0";
/// Maximum entries in one evidence descriptor.
pub const MAX_EVIDENCE_ENTRIES: usize = 1024;
/// Maximum descriptor bytes accepted before allocation-heavy validation.
pub const MAX_EVIDENCE_DESCRIPTOR_BYTES: usize = 1_048_576;
/// Maximum bytes in one external or inline evidence object.
pub const MAX_EVIDENCE_OBJECT_BYTES: usize = 1_048_576;

const POLICY_RELEASE_TAG: &[u8] = b"pqvcs/hosted-policy-release/v2\0";

/// Evidence entry kinds in the candidate descriptor.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum EvidenceKind {
    /// Independently trusted anchor evidence.
    Anchor,
    /// One authenticated policy release.
    PolicyChain,
    /// One roster transition package.
    Transition,
    /// One canonical roster.
    Roster,
    /// Canonical hosted-witness request.
    Request,
    /// Canonical hosted-witness receipt.
    Receipt,
    /// Native signed publication checkpoint/note evidence.
    Checkpoint,
    /// Strict native-head evidence item.
    StrictItem,
    /// Exact prior receipt chain-link evidence.
    ChainLink,
    /// Exact Git publication mapping/receipt evidence.
    GitMapping,
    /// Exact live-check/publication freshness evidence.
    LiveCheck,
}

impl EvidenceKind {
    fn from_u64(value: u64) -> Option<Self> {
        match value {
            1 => Some(Self::Anchor),
            2 => Some(Self::PolicyChain),
            3 => Some(Self::Transition),
            4 => Some(Self::Roster),
            5 => Some(Self::Request),
            6 => Some(Self::Receipt),
            7 => Some(Self::Checkpoint),
            8 => Some(Self::StrictItem),
            9 => Some(Self::ChainLink),
            10 => Some(Self::GitMapping),
            11 => Some(Self::LiveCheck),
            _ => None,
        }
    }

    /// Stable numeric kind.
    pub const fn as_u64(self) -> u64 {
        match self {
            Self::Anchor => 1,
            Self::PolicyChain => 2,
            Self::Transition => 3,
            Self::Roster => 4,
            Self::Request => 5,
            Self::Receipt => 6,
            Self::Checkpoint => 7,
            Self::StrictItem => 8,
            Self::ChainLink => 9,
            Self::GitMapping => 10,
            Self::LiveCheck => 11,
        }
    }
}

/// One canonical descriptor entry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EvidenceEntry {
    /// Evidence kind.
    pub kind: EvidenceKind,
    /// Zero-based contiguous index inside its kind.
    pub index: u64,
    /// SHA-384 of the exact evidence bytes.
    pub content_id: [u8; 48],
    /// Inline exact bytes, or empty when externally content-addressed.
    pub inline: Vec<u8>,
}

/// A canonical decoded `witnessevidence/v1` descriptor.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WitnessEvidenceDescriptor {
    /// Authorized roster epoch.
    pub epoch: u64,
    /// Active roster digest.
    pub roster_digest: [u8; 48],
    /// Active authorized transition ID, zero at genesis.
    pub transition_id: [u8; 48],
    /// Active canonical policy digest.
    pub policy_digest: [u8; 48],
    /// Exact witness request digest.
    pub request_digest: [u8; 48],
    /// Exact witness receipt digest.
    pub receipt_digest: [u8; 48],
    /// Canonically ordered evidence entries.
    pub entries: Vec<EvidenceEntry>,
}

/// Why protected-evidence replay failed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProtectedEvidenceError {
    /// Descriptor bytes are malformed or non-canonical.
    MalformedDescriptor,
    /// A required external object is absent.
    MissingObject,
    /// Inline bytes or supplied object bytes contradict their content ID.
    ObjectDigestMismatch,
    /// A required evidence kind or index is absent.
    MissingEvidence,
    /// Evidence bytes are structurally malformed.
    MalformedEvidence,
    /// Evidence is well framed but contradicts another pinned fact.
    WitnessMismatch,
    /// The authenticated policy chain does not authenticate the active minimum.
    PolicyChainMismatch,
    /// The authorized roster transition chain is contradictory.
    TransitionMismatch,
    /// The replayed witness quorum does not meet the active roster.
    QuorumMismatch,
}

impl ProtectedEvidenceError {
    /// Stable diagnostic field name used in the PCC refusal projection.
    pub const fn field(self) -> &'static str {
        match self {
            Self::MalformedDescriptor => "publication.evidenceDescriptor",
            Self::MissingObject => "publication.evidenceDescriptor.object",
            Self::ObjectDigestMismatch => "publication.evidenceDescriptor.objectDigest",
            Self::MissingEvidence => "publication.evidenceDescriptor.entries",
            Self::MalformedEvidence => "publication.evidenceDescriptor.evidence",
            Self::WitnessMismatch => "publication.evidenceDescriptor.witness",
            Self::PolicyChainMismatch => "publication.evidenceDescriptor.policyChain",
            Self::TransitionMismatch => "publication.evidenceDescriptor.transitions",
            Self::QuorumMismatch => "publication.evidenceDescriptor.quorum",
        }
    }
}

fn sha384(bytes: &[u8]) -> [u8; 48] {
    let digest = digest::digest(&digest::SHA384, bytes);
    let mut out = [0u8; 48];
    out.copy_from_slice(digest.as_ref());
    out
}

struct Cursor<'a> {
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> Cursor<'a> {
    fn new(bytes: &'a [u8]) -> Self {
        Self { bytes, pos: 0 }
    }

    fn take(&mut self, len: usize) -> Result<&'a [u8], ProtectedEvidenceError> {
        let end = self
            .pos
            .checked_add(len)
            .ok_or(ProtectedEvidenceError::MalformedDescriptor)?;
        let out = self
            .bytes
            .get(self.pos..end)
            .ok_or(ProtectedEvidenceError::MalformedDescriptor)?;
        self.pos = end;
        Ok(out)
    }

    fn u32(&mut self) -> Result<u32, ProtectedEvidenceError> {
        let bytes = self.take(4)?;
        let mut array = [0u8; 4];
        array.copy_from_slice(bytes);
        Ok(u32::from_be_bytes(array))
    }

    fn u64(&mut self) -> Result<u64, ProtectedEvidenceError> {
        let bytes = self.take(8)?;
        let mut array = [0u8; 8];
        array.copy_from_slice(bytes);
        Ok(u64::from_be_bytes(array))
    }

    fn bytes_field(&mut self) -> Result<&'a [u8], ProtectedEvidenceError> {
        let len = usize::try_from(self.u32()?)
            .map_err(|_| ProtectedEvidenceError::MalformedDescriptor)?;
        if len > MAX_EVIDENCE_OBJECT_BYTES {
            return Err(ProtectedEvidenceError::MalformedDescriptor);
        }
        self.take(len)
    }

    fn k(&mut self) -> Result<[u8; 48], ProtectedEvidenceError> {
        let bytes = self.bytes_field()?;
        let mut out = [0u8; 48];
        if bytes.len() != 48 {
            return Err(ProtectedEvidenceError::MalformedDescriptor);
        }
        out.copy_from_slice(bytes);
        Ok(out)
    }

    fn finish(self) -> Result<(), ProtectedEvidenceError> {
        if self.pos == self.bytes.len() {
            Ok(())
        } else {
            Err(ProtectedEvidenceError::MalformedDescriptor)
        }
    }
}

impl WitnessEvidenceDescriptor {
    /// Decodes exactly one canonical descriptor and enforces ordering,
    /// contiguity, content-ID shape and duplicate-alias exclusion.
    pub fn decode(bytes: &[u8]) -> Result<Self, ProtectedEvidenceError> {
        if bytes.len() > MAX_EVIDENCE_DESCRIPTOR_BYTES || !bytes.starts_with(WITNESS_EVIDENCE_TAG) {
            return Err(ProtectedEvidenceError::MalformedDescriptor);
        }
        let mut cursor = Cursor::new(bytes);
        let tag = cursor.take(WITNESS_EVIDENCE_TAG.len())?;
        if tag != WITNESS_EVIDENCE_TAG {
            return Err(ProtectedEvidenceError::MalformedDescriptor);
        }
        let epoch = cursor.u64()?;
        let roster_digest = cursor.k()?;
        let transition_id = cursor.k()?;
        let policy_digest = cursor.k()?;
        let request_digest = cursor.k()?;
        let receipt_digest = cursor.k()?;
        let count = usize::try_from(cursor.u32()?)
            .map_err(|_| ProtectedEvidenceError::MalformedDescriptor)?;
        if count == 0 || count > MAX_EVIDENCE_ENTRIES {
            return Err(ProtectedEvidenceError::MalformedDescriptor);
        }
        let mut entries = Vec::with_capacity(count.min(64));
        let mut previous_key: Option<(u64, u64)> = None;
        let mut next_index = [0u64; 12];
        let mut content_ids = BTreeSet::new();
        for _ in 0..count {
            let raw_kind = cursor.u64()?;
            let kind = EvidenceKind::from_u64(raw_kind)
                .ok_or(ProtectedEvidenceError::MalformedDescriptor)?;
            let index = cursor.u64()?;
            let key = (raw_kind, index);
            if previous_key.is_some_and(|previous| key <= previous) {
                return Err(ProtectedEvidenceError::MalformedDescriptor);
            }
            previous_key = Some(key);
            let slot = usize::try_from(raw_kind)
                .map_err(|_| ProtectedEvidenceError::MalformedDescriptor)?;
            let expected = next_index
                .get_mut(slot)
                .ok_or(ProtectedEvidenceError::MalformedDescriptor)?;
            if index != *expected {
                return Err(ProtectedEvidenceError::MalformedDescriptor);
            }
            *expected = expected.saturating_add(1);
            let content_id = cursor.k()?;
            let inline = cursor.bytes_field()?.to_vec();
            if inline.len() > MAX_EVIDENCE_OBJECT_BYTES {
                return Err(ProtectedEvidenceError::MalformedDescriptor);
            }
            if !inline.is_empty() && sha384(&inline) != content_id {
                return Err(ProtectedEvidenceError::MalformedDescriptor);
            }
            if !content_ids.insert(content_id) {
                return Err(ProtectedEvidenceError::MalformedDescriptor);
            }
            entries.push(EvidenceEntry {
                kind,
                index,
                content_id,
                inline,
            });
        }
        cursor.finish()?;
        Ok(Self {
            epoch,
            roster_digest,
            transition_id,
            policy_digest,
            request_digest,
            receipt_digest,
            entries,
        })
    }

    fn entries(&self, kind: EvidenceKind) -> Vec<&EvidenceEntry> {
        self.entries
            .iter()
            .filter(|entry| entry.kind == kind)
            .collect()
    }

    /// External SHA-384 object IDs needed to make the descriptor locally complete.
    pub fn required_external_objects(&self) -> BTreeSet<Vec<u8>> {
        self.entries
            .iter()
            .filter(|entry| entry.inline.is_empty())
            .map(|entry| entry.content_id.to_vec())
            .collect()
    }

    /// Resolves exact evidence bytes from inline entries and content-addressed objects.
    pub fn resolve(
        &self,
        objects: &BTreeMap<Vec<u8>, Vec<u8>>,
    ) -> Result<BTreeMap<(u64, u64), Vec<u8>>, ProtectedEvidenceError> {
        let mut resolved = BTreeMap::new();
        for entry in &self.entries {
            let bytes = if entry.inline.is_empty() {
                let object = objects
                    .get(entry.content_id.as_slice())
                    .ok_or(ProtectedEvidenceError::MissingObject)?;
                if object.len() > MAX_EVIDENCE_OBJECT_BYTES || sha384(object) != entry.content_id {
                    return Err(ProtectedEvidenceError::ObjectDigestMismatch);
                }
                object.clone()
            } else {
                if sha384(&entry.inline) != entry.content_id {
                    return Err(ProtectedEvidenceError::ObjectDigestMismatch);
                }
                entry.inline.clone()
            };
            resolved.insert((entry.kind.as_u64(), entry.index), bytes);
        }
        Ok(resolved)
    }
}

fn record_error(error: RecordError) -> ProtectedEvidenceError {
    match error.kind {
        RecordErrorKind::Incomplete => ProtectedEvidenceError::MissingEvidence,
        _ => ProtectedEvidenceError::MalformedEvidence,
    }
}

fn required_one(
    resolved: &BTreeMap<(u64, u64), Vec<u8>>,
    kind: EvidenceKind,
    index: u64,
) -> Result<Vec<u8>, ProtectedEvidenceError> {
    resolved
        .get(&(kind.as_u64(), index))
        .cloned()
        .ok_or(ProtectedEvidenceError::MissingEvidence)
}

fn series(resolved: &BTreeMap<(u64, u64), Vec<u8>>, kind: EvidenceKind) -> Vec<Vec<u8>> {
    let mut out = Vec::new();
    for index in 0.. {
        let key = (kind.as_u64(), index);
        let Some(bytes) = resolved.get(&key) else {
            break;
        };
        out.push(bytes.clone());
    }
    out
}

/// Facts decoded from a canonical policy-release payload. Signature validity
/// is established by the owning publisher/authentication path; this replay
/// checks the exact portable chain and never treats producer claims as trust.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PolicyReleaseFacts {
    /// Canonical policy digest.
    pub policy_digest: [u8; 48],
    /// Policy epoch.
    pub epoch: u64,
    /// Policy version.
    pub version: u64,
    /// Predecessor policy digest, zero at genesis.
    pub predecessor_policy_digest: [u8; 48],
    /// Authorized transition ID, zero at genesis.
    pub transition_id: [u8; 48],
    /// Roster digest selected by this release.
    pub roster_digest: [u8; 48],
}

fn read_record_k(reader: &mut Reader<'_>) -> Result<[u8; 48], ProtectedEvidenceError> {
    reader
        .k()
        .map_err(|_| ProtectedEvidenceError::MalformedEvidence)
}

fn read_record_u64(reader: &mut Reader<'_>) -> Result<u64, ProtectedEvidenceError> {
    reader
        .u64()
        .map_err(|_| ProtectedEvidenceError::MalformedEvidence)
}

fn read_record_bytes(reader: &mut Reader<'_>) -> Result<Vec<u8>, ProtectedEvidenceError> {
    Ok(reader
        .b()
        .map_err(|_| ProtectedEvidenceError::MalformedEvidence)?
        .bytes
        .to_vec())
}

fn read_record_d(reader: &mut Reader<'_>) -> Result<[u8; 16], ProtectedEvidenceError> {
    reader
        .d()
        .map_err(|_| ProtectedEvidenceError::MalformedEvidence)
}

/// Decodes the semantic pins of a canonical policy-release package.
pub fn decode_policy_release_facts(
    package: &[u8],
) -> Result<PolicyReleaseFacts, ProtectedEvidenceError> {
    let mut outer = Reader::new(package);
    let payload = outer
        .b()
        .map_err(|_| ProtectedEvidenceError::MalformedEvidence)?
        .bytes
        .to_vec();
    let _algorithm = outer
        .b()
        .map_err(|_| ProtectedEvidenceError::MalformedEvidence)?;
    let _signature = outer
        .b()
        .map_err(|_| ProtectedEvidenceError::MalformedEvidence)?;
    outer
        .finish()
        .map_err(|_| ProtectedEvidenceError::MalformedEvidence)?;

    let mut reader = Reader::new(&payload);
    reader
        .tag(POLICY_RELEASE_TAG)
        .map_err(|_| ProtectedEvidenceError::MalformedEvidence)?;
    // SH: B(profile)||B(algorithm)||L(B(Key_ID)).
    let _profile = read_record_bytes(&mut reader)?;
    let _header_algorithm = read_record_bytes(&mut reader)?;
    let key_count = reader
        .count(52)
        .map_err(|_| ProtectedEvidenceError::MalformedEvidence)?;
    if key_count == 0 || key_count > 2 {
        return Err(ProtectedEvidenceError::MalformedEvidence);
    }
    for _ in 0..key_count {
        let _key_id = read_record_bytes(&mut reader)?;
    }
    // CTX plus team/target/policy pins.
    let _domain = read_record_d(&mut reader)?;
    let _journal = read_record_d(&mut reader)?;
    let _repository = read_record_bytes(&mut reader)?;
    let _target_log = read_record_d(&mut reader)?;
    let ctx_epoch = read_record_u64(&mut reader)?;
    let _team = read_record_d(&mut reader)?;
    let _target = read_record_bytes(&mut reader)?;
    let _policy_id = read_record_k(&mut reader)?;
    let policy_digest = read_record_k(&mut reader)?;
    let epoch = read_record_u64(&mut reader)?;
    let version = read_record_u64(&mut reader)?;
    let predecessor_policy_digest = read_record_k(&mut reader)?;
    let policy_bytes = read_record_bytes(&mut reader)?;
    let transition_id = read_record_k(&mut reader)?;
    let roster_digest = read_record_k(&mut reader)?;
    let _effective_cut = read_record_u64(&mut reader)?;
    reader
        .finish()
        .map_err(|_| ProtectedEvidenceError::MalformedEvidence)?;
    if ctx_epoch != epoch || epoch.checked_add(1) != Some(version) {
        return Err(ProtectedEvidenceError::PolicyChainMismatch);
    }
    let canonical = crate::change_proof::canonical_policy_digest(&policy_bytes);
    if canonical != policy_digest {
        return Err(ProtectedEvidenceError::PolicyChainMismatch);
    }
    Ok(PolicyReleaseFacts {
        policy_digest,
        epoch,
        version,
        predecessor_policy_digest,
        transition_id,
        roster_digest,
    })
}

struct TransitionFacts {
    payload_bytes: Vec<u8>,
    from_epoch: u64,
    to_epoch: u64,
    previous_transition: [u8; 48],
    from_roster: [u8; 48],
    to_roster: [u8; 48],
    next_roster_bytes: Vec<u8>,
    last_old_receipt: [u8; 48],
}

/// Decodes a canonical `pqvcs/rostertransition/v1` package. Uses the M7-1.4
/// `SignedTransitionPackage::decode` whenever `CTX.repo` matches the fixed
/// `B(0)`/`B(16)` `rec_codec::Reader::ctx` form, and strictly decodes the
/// M7-0.5 variable-length `CTX.repo` form (`B(repository)`) otherwise.
fn decode_transition_facts(
    package_bytes: &[u8],
) -> Result<TransitionFacts, ProtectedEvidenceError> {
    if let Ok(package) = SignedTransitionPackage::decode(package_bytes) {
        let transition = package.transition;
        if transition.ctx.policy_epoch != transition.to_epoch
            || transition.from_epoch.checked_add(1) != Some(transition.to_epoch)
        {
            return Err(ProtectedEvidenceError::TransitionMismatch);
        }
        return Ok(TransitionFacts {
            payload_bytes: package.payload_bytes,
            from_epoch: transition.from_epoch,
            to_epoch: transition.to_epoch,
            previous_transition: transition.previous_transition,
            from_roster: transition.from_roster,
            to_roster: transition.to_roster,
            next_roster_bytes: transition.next_roster_bytes,
            last_old_receipt: transition.last_old_receipt,
        });
    }
    let mut outer = Reader::new(package_bytes);
    let payload_bytes = read_record_bytes(&mut outer)?;
    let signature_algorithm = read_record_bytes(&mut outer)?;
    let signature = read_record_bytes(&mut outer)?;
    let authority_evidence = read_record_bytes(&mut outer)?;
    let policy_commit_evidence = read_record_bytes(&mut outer)?;
    outer
        .finish()
        .map_err(|_| ProtectedEvidenceError::MalformedEvidence)?;
    if signature_algorithm.is_empty()
        || signature.is_empty()
        || authority_evidence.is_empty()
        || policy_commit_evidence.is_empty()
    {
        return Err(ProtectedEvidenceError::MalformedEvidence);
    }
    let mut reader = Reader::new(&payload_bytes);
    reader
        .tag(TRANSITION_TAG)
        .map_err(|_| ProtectedEvidenceError::MalformedEvidence)?;
    let _header = reader
        .signed_header()
        .map_err(|_| ProtectedEvidenceError::MalformedEvidence)?;
    let _domain = read_record_d(&mut reader)?;
    let _journal = read_record_d(&mut reader)?;
    let repository = read_record_bytes(&mut reader)?;
    if repository.is_empty() || repository.len() > 4096 || repository.len() == 16 {
        return Err(ProtectedEvidenceError::MalformedEvidence);
    }
    let _target_log = read_record_d(&mut reader)?;
    let ctx_epoch = read_record_u64(&mut reader)?;
    let _team = read_record_d(&mut reader)?;
    let target = read_record_bytes(&mut reader)?;
    if target.is_empty() {
        return Err(ProtectedEvidenceError::MalformedEvidence);
    }
    let _publication_log = read_record_d(&mut reader)?;
    let origin = read_record_bytes(&mut reader)?;
    if origin.is_empty() {
        return Err(ProtectedEvidenceError::MalformedEvidence);
    }
    let _prior_policy_digest = read_record_k(&mut reader)?;
    let from_epoch = read_record_u64(&mut reader)?;
    let from_roster = read_record_k(&mut reader)?;
    let previous_transition = read_record_k(&mut reader)?;
    let to_epoch = read_record_u64(&mut reader)?;
    let to_roster = read_record_k(&mut reader)?;
    let next_roster_bytes = read_record_bytes(&mut reader)?;
    if next_roster_bytes.is_empty() {
        return Err(ProtectedEvidenceError::MalformedEvidence);
    }
    let _last_old_size = read_record_u64(&mut reader)?;
    let _last_old_root = reader
        .id()
        .map_err(|_| ProtectedEvidenceError::MalformedEvidence)?;
    let last_old_receipt = read_record_k(&mut reader)?;
    reader
        .finish()
        .map_err(|_| ProtectedEvidenceError::MalformedEvidence)?;
    if ctx_epoch != to_epoch || from_epoch.checked_add(1) != Some(to_epoch) {
        return Err(ProtectedEvidenceError::TransitionMismatch);
    }
    Ok(TransitionFacts {
        payload_bytes,
        from_epoch,
        to_epoch,
        previous_transition,
        from_roster,
        to_roster,
        next_roster_bytes,
        last_old_receipt,
    })
}

/// Replayed, locally complete witness evidence facts.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReplayedWitnessEvidence {
    /// Active roster epoch.
    pub epoch: u64,
    /// Required distinct operators.
    pub quorum: u64,
    /// Counted distinct operators in the receipt.
    pub counted_operators: u64,
    /// Exact active policy digest.
    pub policy_digest: [u8; 48],
    /// Exact active roster digest.
    pub roster_digest: [u8; 48],
    /// Exact transition ID.
    pub transition_id: [u8; 48],
}

/// Replays the descriptor closure against exact objects.  The verifier
/// requires one anchor/request/receipt, the complete roster/policy chain,
/// every intervening transition, native checkpoint/strict evidence, exact Git
/// mapping and live-check bytes, then reruns the roster quorum and chain-shape
/// predicates from the canonical receipt bytes.
pub fn replay_witness_evidence(
    descriptor: &WitnessEvidenceDescriptor,
    objects: &BTreeMap<Vec<u8>, Vec<u8>>,
    strict_native_heads: bool,
) -> Result<ReplayedWitnessEvidence, ProtectedEvidenceError> {
    let resolved = descriptor.resolve(objects)?;

    for (kind, minimum) in [
        (EvidenceKind::Anchor, 1usize),
        (
            EvidenceKind::PolicyChain,
            usize::try_from(descriptor.epoch.saturating_add(1)).unwrap_or(usize::MAX),
        ),
        (
            EvidenceKind::Roster,
            usize::try_from(descriptor.epoch.saturating_add(1)).unwrap_or(usize::MAX),
        ),
        (
            EvidenceKind::Transition,
            usize::try_from(descriptor.epoch).unwrap_or(usize::MAX),
        ),
        (EvidenceKind::Request, 1),
        (EvidenceKind::Receipt, 1),
        (EvidenceKind::Checkpoint, 1),
        (EvidenceKind::GitMapping, 1),
        (EvidenceKind::LiveCheck, 1),
        (
            EvidenceKind::ChainLink,
            usize::try_from(descriptor.epoch).unwrap_or(usize::MAX),
        ),
    ] {
        if descriptor.entries(kind).len() != minimum {
            return Err(ProtectedEvidenceError::MissingEvidence);
        }
    }
    if strict_native_heads && descriptor.entries(EvidenceKind::StrictItem).is_empty() {
        return Err(ProtectedEvidenceError::MissingEvidence);
    }
    for kind in [
        EvidenceKind::Checkpoint,
        EvidenceKind::StrictItem,
        EvidenceKind::GitMapping,
        EvidenceKind::LiveCheck,
        EvidenceKind::Anchor,
    ] {
        if descriptor.entries(kind).iter().any(|entry| {
            resolved
                .get(&(entry.kind.as_u64(), entry.index))
                .is_some_and(Vec::is_empty)
        }) {
            return Err(ProtectedEvidenceError::MalformedEvidence);
        }
    }

    let policy_releases = series(&resolved, EvidenceKind::PolicyChain);
    let rosters = series(&resolved, EvidenceKind::Roster);
    let transitions = series(&resolved, EvidenceKind::Transition);
    let chain_links = series(&resolved, EvidenceKind::ChainLink);

    let mut previous_policy_digest = GENESIS_TRANSITION_ID;
    for (index, package) in policy_releases.iter().enumerate() {
        let facts = decode_policy_release_facts(package)?;
        let epoch = u64::try_from(index).unwrap_or(u64::MAX);
        if facts.epoch != epoch
            || facts.epoch > descriptor.epoch
            || facts.predecessor_policy_digest != previous_policy_digest
        {
            return Err(ProtectedEvidenceError::PolicyChainMismatch);
        }
        previous_policy_digest = facts.policy_digest;
        if epoch == descriptor.epoch
            && (facts.policy_digest != descriptor.policy_digest
                || facts.roster_digest != descriptor.roster_digest
                || facts.transition_id != descriptor.transition_id)
        {
            return Err(ProtectedEvidenceError::PolicyChainMismatch);
        }
    }

    let mut decoded_rosters = Vec::new();
    for (index, bytes) in rosters.iter().enumerate() {
        let roster = Roster::decode(bytes).map_err(record_error)?;
        let encoded = roster.encode().map_err(record_error)?;
        if encoded != *bytes || roster.epoch != u64::try_from(index).unwrap_or(u64::MAX) {
            return Err(ProtectedEvidenceError::TransitionMismatch);
        }
        decoded_rosters.push(roster);
    }
    let Some(active_roster) = decoded_rosters.last() else {
        return Err(ProtectedEvidenceError::MissingEvidence);
    };
    if sha384(active_roster.encode().map_err(record_error)?.as_slice()) != descriptor.roster_digest
    {
        return Err(ProtectedEvidenceError::TransitionMismatch);
    }

    let mut previous_transition = GENESIS_TRANSITION_ID;
    for (index, package_bytes) in transitions.iter().enumerate() {
        let transition = decode_transition_facts(package_bytes)?;
        let expected_to = u64::try_from(index.saturating_add(1)).unwrap_or(u64::MAX);
        let transition_id = sha384(&transition.payload_bytes);
        let from_roster = rosters
            .get(index)
            .ok_or(ProtectedEvidenceError::MissingEvidence)?;
        let to_roster = rosters
            .get(index.saturating_add(1))
            .ok_or(ProtectedEvidenceError::MissingEvidence)?;
        let prev_receipt = chain_links
            .get(index)
            .ok_or(ProtectedEvidenceError::MissingEvidence)?;
        if transition.from_epoch != index as u64
            || transition.to_epoch != expected_to
            || transition.previous_transition != previous_transition
            || transition.from_roster != sha384(from_roster)
            || transition.to_roster != sha384(to_roster)
            || transition.next_roster_bytes != *to_roster
        {
            return Err(ProtectedEvidenceError::TransitionMismatch);
        }
        if transition.last_old_receipt != sha384(prev_receipt) {
            return Err(ProtectedEvidenceError::TransitionMismatch);
        }
        previous_transition = transition_id;
    }
    if previous_transition != descriptor.transition_id {
        return Err(ProtectedEvidenceError::TransitionMismatch);
    }

    let request_bytes = required_one(&resolved, EvidenceKind::Request, 0)?;
    let receipt_bytes = required_one(&resolved, EvidenceKind::Receipt, 0)?;
    if sha384(&request_bytes) != descriptor.request_digest
        || sha384(&receipt_bytes) != descriptor.receipt_digest
    {
        return Err(ProtectedEvidenceError::WitnessMismatch);
    }
    let request = HostedWitnessRequest::decode_vec(&request_bytes).map_err(record_error)?;
    let receipt = HostedWitnessReceipt::decode_vec(&receipt_bytes).map_err(record_error)?;
    if receipt.request_digest != descriptor.request_digest
        || request.policy.digest != descriptor.policy_digest
        || request.roster.digest != descriptor.roster_digest
        || request.roster.epoch != descriptor.epoch
        || receipt.policy != request.policy
        || receipt.roster != request.roster
        || receipt.publication != request.publication
    {
        return Err(ProtectedEvidenceError::WitnessMismatch);
    }
    if receipt.roster.q != active_roster.q
        || receipt.roster.f != active_roster.f
        || receipt.roster.operators
            != active_roster
                .operators
                .iter()
                .map(|operator| operator.id)
                .collect::<BTreeSet<_>>()
    {
        return Err(ProtectedEvidenceError::WitnessMismatch);
    }
    let counted = receipt.operators.len() as u64;
    if counted < active_roster.q
        || !receipt.operators.iter().all(|operator| {
            active_roster
                .operators
                .iter()
                .any(|pinned| pinned.id == *operator)
        })
    {
        return Err(ProtectedEvidenceError::QuorumMismatch);
    }
    let expected_immediate = chain_links.last().map(std::slice::from_ref).unwrap_or(&[]);
    if receipt.chain_link_evidence != chain_links
        && receipt.chain_link_evidence.as_slice() != expected_immediate
    {
        return Err(ProtectedEvidenceError::WitnessMismatch);
    }
    for (index, link) in chain_links.iter().enumerate() {
        let previous = HostedWitnessReceipt::decode_vec(link).map_err(record_error)?;
        let link_roster = rosters
            .get(index)
            .ok_or(ProtectedEvidenceError::MissingEvidence)?;
        if previous.roster.epoch != index as u64
            || previous.policy.epoch != index as u64
            || previous.roster.digest != sha384(link_roster)
        {
            return Err(ProtectedEvidenceError::WitnessMismatch);
        }
    }
    if strict_native_heads
        && (receipt.strict_items.is_empty() || receipt.strict_items.iter().any(Vec::is_empty))
    {
        return Err(ProtectedEvidenceError::WitnessMismatch);
    }

    Ok(ReplayedWitnessEvidence {
        epoch: descriptor.epoch,
        quorum: active_roster.q,
        counted_operators: counted,
        policy_digest: descriptor.policy_digest,
        roster_digest: descriptor.roster_digest,
        transition_id: descriptor.transition_id,
    })
}

/// Parses and replays exact descriptor bytes in one bounded operation.
pub fn verify_witness_evidence(
    descriptor_bytes: &[u8],
    objects: &BTreeMap<Vec<u8>, Vec<u8>>,
    strict_native_heads: bool,
) -> Result<ReplayedWitnessEvidence, ProtectedEvidenceError> {
    let descriptor = WitnessEvidenceDescriptor::decode(descriptor_bytes)?;
    replay_witness_evidence(&descriptor, objects, strict_native_heads)
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;
    use std::path::PathBuf;

    use serde_json::Value;

    use super::*;
    use crate::change_proof::{
        decode as decode_pcc, encode as encode_pcc, evaluate_at_with_objects,
        projected_envelope_digest, ProofVerdict, ProofVersion, RefusalCode,
    };

    fn from_hex(hex: &str) -> Vec<u8> {
        let bytes = hex.as_bytes();
        assert_eq!(bytes.len() % 2, 0, "even hex length");
        (0..bytes.len())
            .step_by(2)
            .map(|i| {
                u8::from_str_radix(std::str::from_utf8(&bytes[i..i + 2]).unwrap(), 16).unwrap()
            })
            .collect()
    }

    type Corpus = (BTreeMap<String, Vec<u8>>, BTreeMap<Vec<u8>, Vec<u8>>);

    fn load_corpus() -> Corpus {
        let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("../../docs/m7/wire-vectors/manifest.json");
        let text = std::fs::read_to_string(&path).expect("read wire vector manifest");
        let parsed: Value = serde_json::from_str(&text).expect("parse manifest json");
        let raw_objects = parsed
            .get("objects")
            .and_then(Value::as_object)
            .expect("objects map");
        let mut by_name = BTreeMap::new();
        let mut by_id = BTreeMap::new();
        for (name, entry) in raw_objects {
            let hex = entry
                .get("bytesHex")
                .and_then(Value::as_str)
                .expect("bytesHex string");
            let bytes = from_hex(hex);
            by_id.insert(sha384(&bytes).to_vec(), bytes.clone());
            by_name.insert(name.clone(), bytes);
        }
        (by_name, by_id)
    }

    fn encode_descriptor(desc: &WitnessEvidenceDescriptor) -> Vec<u8> {
        let mut out = Vec::new();
        out.extend_from_slice(WITNESS_EVIDENCE_TAG);
        out.extend_from_slice(&desc.epoch.to_be_bytes());
        for pin in [
            desc.roster_digest,
            desc.transition_id,
            desc.policy_digest,
            desc.request_digest,
            desc.receipt_digest,
        ] {
            out.extend_from_slice(&(48u32).to_be_bytes());
            out.extend_from_slice(&pin);
        }
        out.extend_from_slice(&(desc.entries.len() as u32).to_be_bytes());
        for entry in &desc.entries {
            out.extend_from_slice(&entry.kind.as_u64().to_be_bytes());
            out.extend_from_slice(&entry.index.to_be_bytes());
            out.extend_from_slice(&(48u32).to_be_bytes());
            out.extend_from_slice(&entry.content_id);
            out.extend_from_slice(&(entry.inline.len() as u32).to_be_bytes());
            out.extend_from_slice(&entry.inline);
        }
        out
    }

    fn descriptor_from_pcc(pcc_bytes: &[u8]) -> WitnessEvidenceDescriptor {
        let env = decode_pcc(pcc_bytes).expect("decode pcc v2");
        assert_eq!(env.version, ProofVersion::V2);
        let pub_rec = env
            .records
            .iter()
            .find(|r| r.kind == crate::change_proof::RecordKind::Publication)
            .expect("publication record");
        let raw = pub_rec.bytes(13).expect("evidence descriptor field 13");
        WitnessEvidenceDescriptor::decode(raw).expect("decode descriptor")
    }

    #[test]
    fn v2_external_replay_and_roundtrip_all_profiles_and_epochs() {
        let (by_name, by_id) = load_corpus();
        for profile in ["strict", "composite"] {
            for epoch in 0..=2u64 {
                let name = format!("{profile}/change-proof-v2/epoch{epoch}");
                let bytes = by_name.get(&name).expect("corpus proof");
                let env = decode_pcc(bytes).expect("decode v2");
                assert_eq!(env.version, ProofVersion::V2);
                assert_eq!(encode_pcc(&env).expect("reencode v2"), *bytes);

                let verdict = evaluate_at_with_objects(bytes, None, &by_id);
                assert!(
                    matches!(verdict, ProofVerdict::Accepted(_)),
                    "{name} expected Accepted, got {verdict:?}"
                );
            }
        }
    }

    #[test]
    fn v2_inline_replay_matches_external_replay() {
        let (by_name, by_id) = load_corpus();
        let bytes = by_name
            .get("strict/change-proof-v2/epoch2")
            .expect("strict epoch2");
        let mut desc = descriptor_from_pcc(bytes);
        for entry in &mut desc.entries {
            if entry.inline.is_empty() {
                entry.inline = by_id
                    .get(entry.content_id.as_slice())
                    .expect("external object present")
                    .clone();
            }
        }
        assert!(desc.required_external_objects().is_empty());
        let encoded = encode_descriptor(&desc);
        let empty = BTreeMap::new();
        let replayed = verify_witness_evidence(&encoded, &empty, true).expect("inline replay");
        assert_eq!(replayed.epoch, 2);
        assert_eq!(replayed.counted_operators, replayed.quorum);
    }

    #[test]
    fn v2_missing_external_object_is_incomplete() {
        let (by_name, _) = load_corpus();
        let bytes = by_name
            .get("strict/change-proof-v2/epoch1")
            .expect("strict epoch1");
        let empty = BTreeMap::new();
        let verdict = evaluate_at_with_objects(bytes, None, &empty);
        match verdict {
            ProofVerdict::Incomplete(incomplete) => {
                assert!(!incomplete.missing.is_empty());
            }
            other => panic!("expected Incomplete, got {other:?}"),
        }
    }

    #[test]
    fn v2_negative_pcc_cases_refuse_cleanly() {
        let (by_name, by_id) = load_corpus();
        let cases = [
            "negative-object/pcc/publication-field13-list-shape",
            "negative-object/pcc/publication-v1-digest-domain",
            "negative-object/pcc/required-evidence-missing",
            "negative-object/pcc/stripped-required-flag",
        ];
        for name in cases {
            let bytes = by_name.get(name).expect(name);
            let verdict = evaluate_at_with_objects(bytes, None, &by_id);
            assert!(
                matches!(verdict, ProofVerdict::Refused(_)),
                "{name} expected Refused, got {verdict:?}"
            );
        }
        let stripped = by_name
            .get("negative-object/pcc/stripped-required-flag")
            .expect("stripped flag");
        match evaluate_at_with_objects(stripped, None, &by_id) {
            ProofVerdict::Refused(err) => {
                assert_eq!(err.code, RefusalCode::PccWitnessMismatch);
                assert_eq!(err.field, "publication.witnessRequirement.required");
            }
            other => panic!("expected PccWitnessMismatch, got {other:?}"),
        }
    }

    #[test]
    fn v2_well_framed_mismatches_and_malformed_evidence_refuse() {
        let (by_name, by_id) = load_corpus();
        let bytes = by_name
            .get("strict/change-proof-v2/epoch1")
            .expect("strict epoch1");
        let base_desc = descriptor_from_pcc(bytes);

        let mut bad_policy = base_desc.clone();
        bad_policy.policy_digest[0] ^= 0xff;
        assert_eq!(
            replay_witness_evidence(&bad_policy, &by_id, true),
            Err(ProtectedEvidenceError::PolicyChainMismatch)
        );

        let mut bad_objects = by_id.clone();
        let first_ext = base_desc
            .required_external_objects()
            .into_iter()
            .next()
            .expect("external object");
        let entry = bad_objects.get_mut(&first_ext).expect("present");
        entry[0] ^= 0x01;
        assert_eq!(
            replay_witness_evidence(&base_desc, &bad_objects, true),
            Err(ProtectedEvidenceError::ObjectDigestMismatch)
        );

        let mut conflict = base_desc.clone();
        let inline_entry = conflict
            .entries
            .iter_mut()
            .find(|e| !e.inline.is_empty())
            .expect("inline entry");
        inline_entry.inline[0] ^= 0x01;
        assert_eq!(
            WitnessEvidenceDescriptor::decode(&encode_descriptor(&conflict)),
            Err(ProtectedEvidenceError::MalformedDescriptor)
        );

        assert_eq!(
            WitnessEvidenceDescriptor::decode(&encode_descriptor(&base_desc)[..10]),
            Err(ProtectedEvidenceError::MalformedDescriptor)
        );

        let mut no_strict = base_desc.clone();
        no_strict
            .entries
            .retain(|e| e.kind != EvidenceKind::StrictItem);
        assert_eq!(
            replay_witness_evidence(&no_strict, &by_id, true),
            Err(ProtectedEvidenceError::MissingEvidence)
        );
        assert!(replay_witness_evidence(&no_strict, &by_id, false).is_ok());

        // Missing pqvcs/ prefix on request/receipt/policy tags must be refused.
        let req_bytes = by_name
            .get("strict/witness-request/epoch0")
            .expect("request epoch0");
        assert!(HostedWitnessRequest::decode_vec(&req_bytes[6..]).is_err());
        let rcpt_bytes = by_name
            .get("strict/witness-receipt/epoch0")
            .expect("receipt epoch0");
        assert!(HostedWitnessReceipt::decode_vec(&rcpt_bytes[6..]).is_err());
        let pol_bytes = by_name
            .get("strict/policy-release/epoch0")
            .expect("policy epoch0");
        let mut r = Reader::new(pol_bytes);
        let payload = r.b().unwrap().bytes.to_vec();
        let alg = r.b().unwrap().bytes.to_vec();
        let sig = r.b().unwrap().bytes.to_vec();
        let stripped_payload = &payload[6..];
        let mut stripped_pol = Vec::new();
        stripped_pol.extend_from_slice(&(stripped_payload.len() as u32).to_be_bytes());
        stripped_pol.extend_from_slice(stripped_payload);
        stripped_pol.extend_from_slice(&(alg.len() as u32).to_be_bytes());
        stripped_pol.extend_from_slice(&alg);
        stripped_pol.extend_from_slice(&(sig.len() as u32).to_be_bytes());
        stripped_pol.extend_from_slice(&sig);
        assert_eq!(
            decode_policy_release_facts(&stripped_pol),
            Err(ProtectedEvidenceError::MalformedEvidence)
        );

        // Epoch 2 receipt with wrong chain link list must refuse with WitnessMismatch.
        let epoch2_bytes = by_name
            .get("strict/change-proof-v2/epoch2")
            .expect("strict epoch2");
        let mut epoch2_desc = descriptor_from_pcc(epoch2_bytes);
        let r0 = by_name
            .get("strict/witness-receipt/epoch0")
            .unwrap()
            .clone();
        let mut bad_chain_receipt =
            HostedWitnessReceipt::decode_vec(by_name.get("strict/witness-receipt/epoch2").unwrap())
                .unwrap();
        bad_chain_receipt.chain_link_evidence = vec![r0];
        let bad_rcpt_bytes = bad_chain_receipt.encode_vec().unwrap();
        let bad_rcpt_id = sha384(&bad_rcpt_bytes);
        let mut bad_objects2 = by_id.clone();
        bad_objects2.insert(bad_rcpt_id.to_vec(), bad_rcpt_bytes);
        epoch2_desc.receipt_digest = bad_rcpt_id;
        for entry in &mut epoch2_desc.entries {
            if entry.kind == EvidenceKind::Receipt {
                entry.content_id = bad_rcpt_id;
            }
        }
        assert_eq!(
            replay_witness_evidence(&epoch2_desc, &bad_objects2, true),
            Err(ProtectedEvidenceError::WitnessMismatch)
        );
    }

    #[test]
    fn v1_byte_stability_and_mixed_version_refusal() {
        let (by_name, _) = load_corpus();
        let v1_bytes = by_name.get("legacy/change-proof-v1").expect("legacy v1");
        let v1_env = decode_pcc(v1_bytes).expect("decode v1");
        assert_eq!(v1_env.version, ProofVersion::V1);
        assert_eq!(encode_pcc(&v1_env).expect("reencode v1"), *v1_bytes);
        assert_eq!(
            projected_envelope_digest(&v1_env).expect("v1 projected digest"),
            v1_env.transport_digest
        );

        let mut v1_as_v2 = b"pqvcs/change-proof/v2\0".to_vec();
        v1_as_v2.extend_from_slice(&v1_bytes[b"pqvcs/change-proof/v1\0".len()..]);
        assert!(decode_pcc(&v1_as_v2).is_err());

        let v2_bytes = by_name
            .get("strict/change-proof-v2/epoch1")
            .expect("strict epoch1");
        let mut v2_as_v1 = b"pqvcs/change-proof/v1\0".to_vec();
        v2_as_v1.extend_from_slice(&v2_bytes[b"pqvcs/change-proof/v2\0".len()..]);
        assert!(decode_pcc(&v2_as_v1).is_err());
    }
}
