//! Strict native-head assurance from capsule section 11 (task 2.26).
//!
//! Section 11 carries detached strict-witness statements in the ordinary
//! detached-signature envelope:
//!
//! ```text
//! item = B(strict-witness/v1 payload) || B(sigAlg) || B(sig)
//! ```
//!
//! The payload grammar and strict operator binding are owned by
//! [`pqvcs_server_ops::strict_witness`].  This verifier joins those decoded statements to
//! evidence that has already been validated independently: section 3/4 native
//! heads and the section-8 covering publication note.  A statement counts only
//! for the exact native head payload, tree/cut roots, origin and publication
//! position it names, and only when its detached strict signature verifies.
//! Distinct roster operators are counted independently for every required
//! head; reusing one operator, substituting a statement for another head, or
//! omitting the target never upgrades the result to strict assurance.
//!
//! The verifier is sans-I/O.  Hashing, key-ID derivation and cryptographic
//! signature verification are injected.  Malformed or conflicting evidence is
//! a hard refusal; insufficient evidence is reported through
//! [`StrictWitnessStatus`] and is never silently green.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

use crate::native_role_paths::{NativeHeadRole, VerifiedNativeHead, VerifiedNativeRolePaths};
use crate::note_time::VerifiedNoteTime;
use pqvcs_server_error::impl_positioned_error;
use pqvcs_server_foundation::config::ProfileSet;
use pqvcs_server_foundation::rec_codec::{HashAlg, RecordError, RecordErrorKind, TypedId};
use pqvcs_server_foundation::wire::{Reader, WireError, WireErrorKind, ALG_STRICT};
use pqvcs_server_identity::checkpoint_v2::CheckpointV2;
use pqvcs_server_identity::endorsement::MAX_SIG_ALG_BYTES;
use pqvcs_server_identity::identity_replay::{KeyIdDerivation, NativeDigest};
use pqvcs_server_identity::sign::MAX_SIGNATURE_BYTES;
use pqvcs_server_identity::verify::StrictWitnessStatus;
use pqvcs_server_ops::strict_witness::{self, StrictWitnessV1, UnpinnedStrictWitness, WitnessPin};
use pqvcs_wire::capsule::Capsule;

/// Capsule section carrying detached strict native-head witness statements.
pub const STRICT_HEAD_SECTION: u64 = 11;

/// Why strict-head verification was refused or remains incomplete.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum StrictHeadErrorKind {
    /// Bytes do not belong to the expected nested grammar.
    UnknownRecord,
    /// A required hash, key, signature algorithm or profile is not enabled.
    NotEnabled,
    /// Input ended inside a field.
    Truncated,
    /// Bytes remained after a complete value.
    TrailingBytes,
    /// A count, length or width was malformed or over a bound.
    Malformed,
    /// A discriminant, ordering, duplicate or structural shape was invalid.
    InvalidValue,
    /// A scope pin, exact head field, note digest or signature mismatched.
    ScopeMismatch,
    /// A required section, native head or witness target is absent.
    Incomplete,
    /// Strict evidence is present for a head outside the exact affected set.
    UnusedInput,
}

impl StrictHeadErrorKind {
    /// Stable machine-readable refusal code.
    pub const fn code(self) -> &'static str {
        match self {
            Self::UnknownRecord => "ERR_STRICT_HEAD_UNKNOWN_RECORD",
            Self::NotEnabled => "ERR_STRICT_HEAD_NOT_ENABLED",
            Self::Truncated => "ERR_STRICT_HEAD_TRUNCATED",
            Self::TrailingBytes => "ERR_STRICT_HEAD_TRAILING_BYTES",
            Self::Malformed => "ERR_STRICT_HEAD_MALFORMED",
            Self::InvalidValue => "ERR_STRICT_HEAD_INVALID_VALUE",
            Self::ScopeMismatch => "ERR_STRICT_HEAD_SCOPE_MISMATCH",
            Self::Incomplete => "ERR_STRICT_HEAD_INCOMPLETE",
            Self::UnusedInput => "ERR_STRICT_HEAD_UNUSED_INPUT",
        }
    }
}

/// A strict-head refusal. Byte offsets are item-relative for byte-backed
/// failures and zero for cross-record semantic bindings; errors never carry
/// signature or checkpoint payload bytes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StrictHeadError {
    /// Refusal label.
    pub kind: StrictHeadErrorKind,
    /// Byte offset for byte-backed failures, zero for state errors.
    pub offset: usize,
    /// Stable field or predicate name.
    pub field: &'static str,
}

impl_positioned_error!(StrictHeadError, offset, "{} in {} at byte {}");

impl StrictHeadError {
    /// Stable machine-readable refusal code.
    pub const fn code(&self) -> &'static str {
        self.kind.code()
    }

    fn new(kind: StrictHeadErrorKind, field: &'static str) -> Self {
        Self {
            kind,
            offset: 0,
            field,
        }
    }

    fn at(kind: StrictHeadErrorKind, field: &'static str, offset: usize) -> Self {
        Self {
            kind,
            offset,
            field,
        }
    }
}

fn err(kind: StrictHeadErrorKind, field: &'static str) -> StrictHeadError {
    StrictHeadError::new(kind, field)
}

fn lift_wire(error: WireError) -> StrictHeadError {
    lift_wire_at(error, 0)
}

fn lift_wire_at(error: WireError, base: usize) -> StrictHeadError {
    let kind = match error.kind {
        WireErrorKind::UnknownRecord => StrictHeadErrorKind::UnknownRecord,
        WireErrorKind::NotEnabled => StrictHeadErrorKind::NotEnabled,
        WireErrorKind::Truncated => StrictHeadErrorKind::Truncated,
        WireErrorKind::TrailingBytes => StrictHeadErrorKind::TrailingBytes,
        WireErrorKind::Malformed => StrictHeadErrorKind::Malformed,
        WireErrorKind::InvalidValue => StrictHeadErrorKind::InvalidValue,
        WireErrorKind::ScopeMismatch => StrictHeadErrorKind::ScopeMismatch,
        WireErrorKind::MonotonicityViolation | WireErrorKind::NonAdjacentSeal => {
            StrictHeadErrorKind::InvalidValue
        }
    };
    StrictHeadError::at(kind, error.field, base.saturating_add(error.offset))
}

fn lift_record(error: RecordError, field: &'static str) -> StrictHeadError {
    let kind = match error.kind {
        RecordErrorKind::UnknownRecord => StrictHeadErrorKind::UnknownRecord,
        RecordErrorKind::NotEnabled => StrictHeadErrorKind::NotEnabled,
        RecordErrorKind::Truncated => StrictHeadErrorKind::Truncated,
        RecordErrorKind::TrailingBytes => StrictHeadErrorKind::TrailingBytes,
        RecordErrorKind::Malformed => StrictHeadErrorKind::Malformed,
        RecordErrorKind::InvalidValue => StrictHeadErrorKind::InvalidValue,
        RecordErrorKind::ScopeMismatch => StrictHeadErrorKind::ScopeMismatch,
        RecordErrorKind::MonotonicityViolation => StrictHeadErrorKind::InvalidValue,
        RecordErrorKind::Incomplete => StrictHeadErrorKind::Incomplete,
    };
    StrictHeadError::at(kind, field, error.offset)
}

/// A strict native-head target selected by the caller.
///
/// The role is explicit because the head's role is semantic evidence, not a
/// field of the strict-witness statement.  The payload ID makes the target
/// exact even when historical heads share a role.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct StrictHeadNeed {
    /// Native-head role requiring independent strict assurance.
    pub role: NativeHeadRole,
    /// Native `ID` of the exact checkpoint payload.
    pub payload: TypedId,
}

impl StrictHeadNeed {
    /// Selects exactly `head` in its verified role.
    pub fn exact(head: &VerifiedNativeHead) -> Self {
        Self {
            role: head.role,
            payload: head.payload_id.clone(),
        }
    }
}

/// Pure detached strict-witness signature verification boundary.
///
/// Return `Some(true)` for a valid signature, `Some(false)` for a malformed or
/// invalid signature, and `None` when the algorithm is not enabled.  The
/// decoded statement is supplied so implementations can resolve the exact
/// roster operator key outside the sans-I/O core.
pub trait StrictWitnessSignatureVerifier: fmt::Debug {
    /// Verifies `signature` over `payload` for the decoded strict statement.
    fn verify_strict_witness_signature(
        &self,
        statement: &StrictWitnessV1,
        payload: &[u8],
        algorithm: &[u8],
        signature: &[u8],
    ) -> Option<bool>;
}

impl<F> StrictWitnessSignatureVerifier for F
where
    F: Fn(&StrictWitnessV1, &[u8], &[u8], &[u8]) -> Option<bool> + fmt::Debug,
{
    fn verify_strict_witness_signature(
        &self,
        statement: &StrictWitnessV1,
        payload: &[u8],
        algorithm: &[u8],
        signature: &[u8],
    ) -> Option<bool> {
        self(statement, payload, algorithm, signature)
    }
}

/// Inputs to strict native-head verification.
pub struct StrictHeadsInput<'a> {
    /// Decoded capsule whose section 11 is read.
    pub capsule: &'a Capsule<'a>,
    /// Profiles active in the authority domain.
    pub profiles: &'a ProfileSet,
    /// Section 3/4 heads already verified independently.
    pub heads: &'a VerifiedNativeRolePaths,
    /// Section 8 observer output containing the pinned roster and covering note.
    pub note_time: &'a VerifiedNoteTime,
    /// Key_ID derivation for strict typed public keys in the pinned roster.
    pub keys: &'a dyn KeyIdDerivation,
    /// Native digest implementation used for the unsigned publication-note body.
    pub native: &'a dyn NativeDigest,
    /// Detached strict-witness signature verifier.
    pub signatures: &'a dyn StrictWitnessSignatureVerifier,
    /// Exact native heads requiring strict assurance.
    pub required: &'a [StrictHeadNeed],
}

impl fmt::Debug for StrictHeadsInput<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("StrictHeadsInput")
            .field("required", &self.required)
            .finish_non_exhaustive()
    }
}

/// One strict witness statement bound to an exact native head.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedStrictWitness {
    /// Roster operator whose strict key signed the statement.
    pub operator: [u8; 16],
    /// Exact native checkpoint payload ID named by the statement.
    pub head_payload: TypedId,
    /// Decoded strict statement.
    pub statement: StrictWitnessV1,
    /// Exact detached `S(strict-witness/v1)` item bytes.
    pub item_bytes: Vec<u8>,
}

/// Strict evidence established for one required native head.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedStrictHead {
    /// Required role.
    pub role: NativeHeadRole,
    /// Exact checkpoint payload ID.
    pub payload: TypedId,
    /// Required distinct-operator count from the pinned roster.
    pub required_operators: u64,
    /// Verified distinct operators in canonical operator-ID order.
    pub operators: BTreeSet<[u8; 16]>,
    /// Verified strict witness statements in section order.
    pub witnesses: Vec<VerifiedStrictWitness>,
}

impl VerifiedStrictHead {
    /// Whether the pinned strict quorum is met by distinct operators.
    pub fn quorum_met(&self) -> bool {
        usize::try_from(self.required_operators)
            .is_ok_and(|required| self.operators.len() >= required)
    }
}

/// The section-11 strict-assurance assessment.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedStrictHeads {
    /// Native-hash digest binding the manifest and exact sections 3, 4 and 8
    /// whose native heads, note and roster context verified. `None` only when
    /// strict assurance was not required and verification returned before the
    /// capsule binding was computed.
    pub capsule_binding: Option<TypedId>,
    /// Orthogonal strict-witness status.
    pub status: StrictWitnessStatus,
    /// Evidence for every required head in caller-required order.
    pub heads: Vec<VerifiedStrictHead>,
    /// Required heads whose strict quorum was not established.
    pub unsatisfied: Vec<StrictHeadNeed>,
}

#[derive(Debug)]
struct SignedParts<'a> {
    payload: &'a [u8],
    payload_at: usize,
    algorithm: &'a [u8],
    algorithm_at: usize,
    signature: &'a [u8],
}

fn decode_signed_parts(bytes: &[u8]) -> Result<SignedParts<'_>, StrictHeadError> {
    let mut r = Reader::new(bytes);
    let payload = r.b("payload").map_err(lift_wire)?;
    if payload.is_empty() {
        return Err(lift_wire(r.bad(WireErrorKind::Malformed, "payload")));
    }
    let payload_at = r.last_content();
    let algorithm = r.b("sigAlg").map_err(lift_wire)?;
    if algorithm.is_empty() {
        return Err(lift_wire(r.bad(WireErrorKind::InvalidValue, "sigAlg")));
    }
    if algorithm.len() > MAX_SIG_ALG_BYTES {
        return Err(lift_wire(r.bad(WireErrorKind::Malformed, "sigAlg")));
    }
    let algorithm_at = r.last_content();
    let signature = r.b("sig").map_err(lift_wire)?;
    if signature.is_empty() {
        return Err(lift_wire(r.bad(WireErrorKind::InvalidValue, "sig")));
    }
    if signature.len() > MAX_SIGNATURE_BYTES {
        return Err(lift_wire(r.bad(WireErrorKind::Malformed, "sig")));
    }
    r.finish().map_err(lift_wire)?;
    Ok(SignedParts {
        payload,
        payload_at,
        algorithm,
        algorithm_at,
        signature,
    })
}

fn decode_item<'a>(
    bytes: &'a [u8],
    enabled: &ProfileSet,
) -> Result<(UnpinnedStrictWitness, SignedParts<'a>), StrictHeadError> {
    let parts = decode_signed_parts(bytes)?;
    let decoded = strict_witness::decode_unpinned(parts.payload, enabled)
        .map_err(|error| lift_wire_at(error, parts.payload_at))?;
    if parts.algorithm != decoded.statement.header.algorithm {
        return Err(StrictHeadError::at(
            StrictHeadErrorKind::ScopeMismatch,
            "sigAlg",
            parts.algorithm_at,
        ));
    }
    Ok((decoded, parts))
}

fn encoded_item_cmp(left: &[u8], right: &[u8]) -> std::cmp::Ordering {
    left.len().cmp(&right.len()).then_with(|| left.cmp(right))
}

fn check_canonical_items(items: &[&[u8]]) -> Result<(), StrictHeadError> {
    let mut previous: Option<&[u8]> = None;
    for item in items {
        if previous.is_some_and(|p| encoded_item_cmp(p, item) != std::cmp::Ordering::Less) {
            return Err(err(StrictHeadErrorKind::InvalidValue, "section11.order"));
        }
        previous = Some(item);
    }
    Ok(())
}

fn split_typed_pk(bytes: &[u8]) -> Result<(&[u8], &[u8]), StrictHeadError> {
    let mut r = pqvcs_server_foundation::rec_codec::Reader::new(bytes);
    let algorithm = r.b().map_err(|error| lift_record(error, "strictTypedPK"))?;
    let public = r.b().map_err(|error| lift_record(error, "strictTypedPK"))?;
    r.finish()
        .map_err(|error| lift_record(error, "strictTypedPK"))?;
    Ok((algorithm.bytes, public.bytes))
}

type StrictOperatorPins = Vec<([u8; 16], [u8; 48])>;

fn strict_operator_pins(
    input: &StrictHeadsInput<'_>,
) -> Result<StrictOperatorPins, StrictHeadError> {
    let mut operators = Vec::with_capacity(input.note_time.roster.operators.len());
    for operator in &input.note_time.roster.operators {
        let typed = operator
            .strict_pk
            .as_deref()
            .ok_or_else(|| err(StrictHeadErrorKind::NotEnabled, "strictTypedPK"))?;
        let (algorithm, public) = split_typed_pk(typed)?;
        if algorithm != ALG_STRICT {
            return Err(err(StrictHeadErrorKind::ScopeMismatch, "strictTypedPK"));
        }
        let key = input
            .keys
            .key_id(algorithm, public)
            .ok_or_else(|| err(StrictHeadErrorKind::NotEnabled, "strictKeyId"))?;
        operators.push((operator.id, key));
    }
    Ok(operators)
}

fn all_heads(heads: &VerifiedNativeRolePaths) -> Vec<&VerifiedNativeHead> {
    let mut out = Vec::new();
    out.extend(heads.prior_target.iter());
    out.push(&heads.target_cover);
    out.push(&heads.target_anchor);
    out.push(&heads.journal_cover);
    out.push(&heads.journal_anchor);
    out.extend(heads.historical_heads.iter());
    out.extend(heads.prior_journal.iter());
    out
}

struct HeadIndex<'a> {
    by_payload: BTreeMap<TypedId, Vec<&'a VerifiedNativeHead>>,
    by_role_payload: BTreeSet<(NativeHeadRole, TypedId)>,
}

impl<'a> HeadIndex<'a> {
    fn new(heads: &'a VerifiedNativeRolePaths) -> Self {
        let mut index = Self {
            by_payload: BTreeMap::new(),
            by_role_payload: BTreeSet::new(),
        };
        for head in all_heads(heads) {
            index
                .by_payload
                .entry(head.payload_id.clone())
                .or_default()
                .push(head);
            index
                .by_role_payload
                .insert((head.role, head.payload_id.clone()));
        }
        index
    }
}

fn resolve_required(
    input: &StrictHeadsInput<'_>,
    native_alg: HashAlg,
    head_index: &HeadIndex<'_>,
) -> Result<BTreeMap<(NativeHeadRole, TypedId), usize>, StrictHeadError> {
    let mut needs = BTreeMap::new();
    for (index, need) in input.required.iter().enumerate() {
        if need.payload.alg != native_alg || need.payload.digest.len() != native_alg.width() {
            return Err(err(StrictHeadErrorKind::ScopeMismatch, "required.payload"));
        }
        if !head_index
            .by_role_payload
            .contains(&(need.role, need.payload.clone()))
        {
            return Err(err(StrictHeadErrorKind::Incomplete, "strictHeadTarget"));
        }
        if needs
            .insert((need.role, need.payload.clone()), index)
            .is_some()
        {
            return Err(err(StrictHeadErrorKind::InvalidValue, "duplicateNeed"));
        }
    }
    Ok(needs)
}

fn checkpoint_kind_code(checkpoint: &CheckpointV2) -> u64 {
    match checkpoint.kind {
        pqvcs_server_identity::checkpoint_v2::CheckpointKind::Repo => 1,
        pqvcs_server_identity::checkpoint_v2::CheckpointKind::Identity => 2,
        pqvcs_server_identity::checkpoint_v2::CheckpointKind::AuthorityJournal => 3,
        pqvcs_server_identity::checkpoint_v2::CheckpointKind::Artifact => 4,
    }
}

fn statement_head_id(
    statement: &StrictWitnessV1,
    native_alg: HashAlg,
) -> Result<TypedId, StrictHeadError> {
    if statement.native_head_payload.0 != native_alg.name()
        || statement.native_head_payload.1.len() != native_alg.width()
    {
        return Err(err(StrictHeadErrorKind::ScopeMismatch, "nativeHeadPayload"));
    }
    Ok(TypedId {
        alg: native_alg,
        digest: statement.native_head_payload.1.clone(),
    })
}

fn check_statement_head(
    statement: &StrictWitnessV1,
    head: &VerifiedNativeHead,
    note_digest: &[u8],
    note_origin: &[u8],
) -> Result<(), StrictHeadError> {
    let checkpoint = &head.checkpoint;
    let mismatched = if statement.domain != checkpoint.domain {
        Some("domain")
    } else if statement.log != checkpoint.log {
        Some("log")
    } else if statement.kind != checkpoint_kind_code(checkpoint) {
        Some("kind")
    } else if statement.size != checkpoint.size {
        Some("size")
    } else if statement.native_root != checkpoint.native_root {
        Some("nativeRoot")
    } else if statement.cut_size != checkpoint.cut_size || statement.cut_root != checkpoint.cut_root
    {
        Some("cut")
    } else if statement.origin != checkpoint.origin || statement.origin != note_origin {
        Some("origin")
    } else if statement.publication_position != checkpoint.publication_position {
        Some("publicationPosition")
    } else if statement.note_body_digest != note_digest {
        Some("noteBodyDigest")
    } else {
        None
    };
    if let Some(field) = mismatched {
        return Err(err(StrictHeadErrorKind::ScopeMismatch, field));
    }
    Ok(())
}

fn native_digest_bytes(
    input: &StrictHeadsInput<'_>,
    native_alg: HashAlg,
    bytes: &[u8],
    field: &'static str,
) -> Result<Vec<u8>, StrictHeadError> {
    let digest = input
        .native
        .digest(native_alg.name(), bytes)
        .ok_or_else(|| err(StrictHeadErrorKind::NotEnabled, field))?;
    if digest.len() != native_alg.width() {
        return Err(err(StrictHeadErrorKind::ScopeMismatch, field));
    }
    Ok(digest)
}

fn native_note_digest(
    input: &StrictHeadsInput<'_>,
    native_alg: HashAlg,
) -> Result<Vec<u8>, StrictHeadError> {
    native_digest_bytes(
        input,
        native_alg,
        &input.note_time.covering_note.note.note_text,
        "nativeHash",
    )
}

fn capsule_stage_binding(
    input: &StrictHeadsInput<'_>,
    native_alg: HashAlg,
) -> Result<TypedId, StrictHeadError> {
    let preimage = pqvcs_wire::capsule::stage_binding_preimage(input.capsule)
        .map_err(|error| lift_record(error, "capsuleBinding"))?;
    let digest = native_digest_bytes(input, native_alg, &preimage, "capsuleBinding")?;
    Ok(TypedId {
        alg: native_alg,
        digest,
    })
}

/// Verifies capsule section 11 against independently validated native heads
/// and the covering publication note.
///
/// The caller selects the exact affected heads in `required`.  Every selected
/// head needs at least the roster's strict quorum of distinct operators.
/// Statements for heads outside that exact affected set are refused as unused
/// evidence rather than being allowed to substitute for a missing target.
pub fn verify_strict_heads(
    input: &StrictHeadsInput<'_>,
) -> Result<VerifiedStrictHeads, StrictHeadError> {
    let native_alg = input.heads.target_cover.payload_id.alg;
    if input.capsule.manifest.domain != input.heads.target_cover.checkpoint.domain {
        return Err(err(StrictHeadErrorKind::ScopeMismatch, "manifest.domain"));
    }
    let section = input
        .capsule
        .section(STRICT_HEAD_SECTION)
        .ok_or_else(|| err(StrictHeadErrorKind::Incomplete, "section11"))?;
    check_canonical_items(&section.items)?;
    if input.required.is_empty() && section.items.is_empty() {
        return Ok(VerifiedStrictHeads {
            capsule_binding: None,
            status: StrictWitnessStatus::NotRequired,
            heads: Vec::new(),
            unsatisfied: Vec::new(),
        });
    }
    let capsule_binding = capsule_stage_binding(input, native_alg)?;
    if input.heads.capsule_binding != capsule_binding
        || input.note_time.capsule_binding != capsule_binding
    {
        return Err(err(StrictHeadErrorKind::ScopeMismatch, "capsuleBinding"));
    }
    let head_index = HeadIndex::new(input.heads);
    let needs = resolve_required(input, native_alg, &head_index)?;
    let operators = strict_operator_pins(input)?;
    let operator_count = u64::try_from(operators.len()).unwrap_or(u64::MAX);
    if input.note_time.roster.q == 0 || input.note_time.roster.q > operator_count {
        return Err(err(StrictHeadErrorKind::InvalidValue, "rosterQuorum"));
    }
    let note_digest = native_note_digest(input, native_alg)?;
    let note_origin = input.note_time.covering_note.note.origin.as_slice();
    let roster_epoch = input.note_time.roster.epoch;

    let mut witnesses: BTreeMap<usize, Vec<VerifiedStrictWitness>> = BTreeMap::new();
    let mut witness_operators: BTreeMap<usize, BTreeSet<[u8; 16]>> = BTreeMap::new();
    for raw in &section.items {
        let (decoded, parts) = decode_item(raw, input.profiles)?;
        let statement = &decoded.statement;
        let head_payload = statement_head_id(statement, native_alg)?;
        let Some(matching_heads) = head_index.by_payload.get(&head_payload) else {
            return Err(err(StrictHeadErrorKind::ScopeMismatch, "nativeHeadPayload"));
        };
        let Some(first_head) = matching_heads.first().copied() else {
            return Err(err(StrictHeadErrorKind::ScopeMismatch, "nativeHeadPayload"));
        };
        let pin = WitnessPin {
            domain: first_head.checkpoint.domain,
            log: first_head.checkpoint.log,
            kind: checkpoint_kind_code(&first_head.checkpoint),
            native_hash: native_alg.name(),
            roster_epoch,
            operators: &operators,
        };
        strict_witness::validate_unpinned(&decoded, &pin)
            .map_err(|error| lift_wire_at(error, parts.payload_at))?;
        for head in matching_heads.iter().copied() {
            check_statement_head(statement, head, &note_digest, note_origin)?;
        }

        let Some(signature_valid) = input.signatures.verify_strict_witness_signature(
            statement,
            parts.payload,
            parts.algorithm,
            parts.signature,
        ) else {
            return Err(err(StrictHeadErrorKind::NotEnabled, "sigAlg"));
        };
        if !signature_valid {
            return Err(err(StrictHeadErrorKind::ScopeMismatch, "sig"));
        }

        let witness = VerifiedStrictWitness {
            operator: statement.operator,
            head_payload: head_payload.clone(),
            statement: statement.clone(),
            item_bytes: raw.to_vec(),
        };
        let mut used = false;
        for head in matching_heads.iter().copied() {
            if let Some(need_index) = needs.get(&(head.role, head.payload_id.clone())) {
                let operators = witness_operators.entry(*need_index).or_default();
                if !operators.insert(statement.operator) {
                    return Err(err(StrictHeadErrorKind::InvalidValue, "duplicateOperator"));
                }
                witnesses
                    .entry(*need_index)
                    .or_default()
                    .push(witness.clone());
                used = true;
            }
        }
        if !used {
            return Err(err(StrictHeadErrorKind::UnusedInput, "unusedStrictWitness"));
        }
    }

    let mut heads = Vec::with_capacity(input.required.len());
    let mut unsatisfied = Vec::new();
    let mut any_empty = false;
    for (index, need) in input.required.iter().enumerate() {
        let list = witnesses.remove(&index).unwrap_or_default();
        let operators: BTreeSet<[u8; 16]> = list.iter().map(|witness| witness.operator).collect();
        let head = VerifiedStrictHead {
            role: need.role,
            payload: need.payload.clone(),
            required_operators: input.note_time.roster.q,
            operators,
            witnesses: list,
        };
        if !head.quorum_met() {
            any_empty = any_empty || head.witnesses.is_empty();
            unsatisfied.push(need.clone());
        }
        heads.push(head);
    }

    let status = if input.required.is_empty() {
        StrictWitnessStatus::NotRequired
    } else if unsatisfied.is_empty() {
        StrictWitnessStatus::Verified
    } else if any_empty {
        StrictWitnessStatus::Missing
    } else {
        StrictWitnessStatus::Failed
    };
    Ok(VerifiedStrictHeads {
        capsule_binding: Some(capsule_binding),
        status,
        heads,
        unsatisfied,
    })
}
