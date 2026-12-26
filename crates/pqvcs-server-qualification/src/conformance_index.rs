//! Conformance index for the M4 versioned wire registry (task 1.48).
//!
//! The pre-code registry is a closed inventory of tags, variants, carriers,
//! signer roles and activation states.  This module makes that inventory
//! executable without performing I/O or decoding a record: every branch is one
//! exact [`RegistryKey`], and a manifest is compiled only when that key
//! inventory is in one-to-one correspondence with pinned independent fixture
//! rows.  A missing row, duplicate tuple, unknown fixture row, missing used
//! producer, or unused (orphan) producer is one canonical
//! [`ConformanceError::RegistryIncomplete`] value; nothing is silently
//! dropped or defaulted.
//!
//! The pinned artifact hashes below name the FD-15 independent Python corpus
//! and its vector files.  They pin the independent evidence artifact for the
//! registry branch; they are not a claim that this index closes DF-10 or the
//! signed FD-00E capability-manifest gate.  Companion, historical, reserved,
//! and inactive branches therefore remain explicit refusals rather than being
//! omitted from the manifest.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::sync::LazyLock;

use pqvcs_server_error::error::RefusalReason;

/// Schema/version identifier for this in-core index.
pub const REGISTRY_SCHEMA_VERSION: &str = "m4-conformance-index/v1";
/// Schema version of the pre-code registry inventory this index validates.
pub const PRE_CODE_REGISTRY_SCHEMA_VERSION: &str = "m4-registry-source/v1";
/// SHA-256 of the pinned pre-code registry source inventory.
pub const PRE_CODE_REGISTRY_SHA256: &str =
    "59129c3eb4c77fa54004d21785020a3c21444dc38a1a52f4b3999831aae4f77f";
/// Number of admission-relevant rows in the pinned pre-code registry: 75 tag
/// rows plus 83 role/principal/enum/proof/carrier/feature rows. Invariant,
/// calculation and test-identifier rows are evidence crosswalk metadata rather
/// than `(edition,type,variant,carrier,role,activation)` admission branches.
pub const PRE_CODE_ADMISSION_ROWS: usize = 158;
/// Number of explicit extension rows for locator syntax, operational contexts,
/// native-header era, agentrun kinds, dedicated-carrier and reference-merge
/// refusals. Extensions are rows too: they are never implicit fallbacks.
pub const CONFORMANCE_EXTENSION_ROWS: usize = 19;
/// Independent FD-15 generator identity pinned by its evidence manifest.
pub const FD15_GENERATOR_IDENTITY: &str = "python-independent/fd15-vectors";
/// Independent FD-15 generator version pinned by its evidence manifest.
pub const FD15_GENERATOR_VERSION: &str = "2.0.0";
/// SHA-256 of `encode_vectors.py` in the pinned FD-15 evidence manifest.
pub const FD15_GENERATOR_SHA256: &str =
    "7ddd6c0632ea3c5438b09eff2ac6633fcf2be3adacf9fba6ca6b06f485f35f56";
/// SHA-256 of `inputs.json` in the pinned FD-15 evidence manifest.
pub const FD15_INPUTS_SHA256: &str =
    "a07751cc225198f8c60c1847e02769a1b1422eb3ba4699aa8d1cc17eadf2391e";
/// SHA-256 of the sorted concatenated vector-file corpus.
pub const FD15_CORPUS_SHA256: &str =
    "846b735908c98415aa48a48d58ed2de81389b69229f69cc8d13735f9c1deb44f";

#[doc(hidden)]
pub const FD15_PRODUCER_ID: &str = "fd15-python-independent";

const AUTHORITY_EVENT_SHA256: &str =
    "5daa9aacb41c9fa4d71d73da6fc6e4ca0b553db7bf04d58fe70251fd4b345a10";
const BOOTSTRAP_GENESIS_SHA256: &str =
    "28e3ff946acf586c1ae1be4874e96f2a3ce2143297b65949eca9791f3d3f0e4f";
const CAPSULE_SHA256: &str = "53047d7b7cd2b8e26286b85ed0792baec5a023b5065312e02bd16968ef3bcbd6";
const ENVELOPE_ACTION_SHA256: &str =
    "f2456f7e7cdcdd8ebf3fbedc40c61ae3a08b4371ab47ace7e636a9553cfa64f7";
const HOLD_VOTE_SHA256: &str = "a511bffedc8b7ac621827f042d241d96fcc7eddef8edf375f872c186e169337c";
const IDENTITY_ORG_SUFFIX_SHA256: &str =
    "85bf17191c54fa1756e40a122530723fd6f805fc1e954a9c9b4299f681483a96";
const LAND_RECEIPT_SEAL_SHA256: &str =
    "6aae4fe4359ca070af18fc705d30814458f5770631bdff5736a1ea64b4b90bb5";
const LOCATOR_SHA256: &str = "668cec9889a9e11f481116431f41dfccc4b15d1dfb7509ea3d956916ca7da948";
const LOCATOR_ADDENDUM_SHA256: &str =
    "1302edda9b4e948be5621a62b5328ece8978d938c7e82bd1206fca2b2ef90a93";
const MERGE_TRIPLES_SHA256: &str =
    "5eddb69f645bc9188a7b80135c5670c41d346146151ef0855f661c25f8b80060";
const MONITOR_FORK_SHA256: &str =
    "d51304fba03f77a08ef31b04eb8cd80bfda3965fbfc4daf61e5f37b8ce37c1e6";
const OPERATIONAL_CONTEXTS_SHA256: &str =
    "4fc1314cdd55d6d68625309a1aaf5ff71a0396154895641cb66c109712d15595";
const ROOT_CERT_SHA256: &str = "585192fc0e8c4f6d611ac25bdc5257d136e93734ea3ea0babc58a7547baa976a";
const SEGMENT_STORAGE_SHA256: &str =
    "2d42a13aa4602dd63bbaa6c3612185d1fb089fce813b4fc2b416075fa33fadcd";
const STRUCTURAL_LAND_SHA256: &str =
    "547e26ca59ec88517aaa0ed3ed9fbd24b3af53878b76b0203babecc91d01da48";
#[doc(hidden)]
pub const TAGS_PREFIX_SHA256: &str =
    "4250452e01d9013e710cb4223be7fba68f29987b9b97d7fb107fe7236403f36e";

/// Registry edition.  Tag version and authority era are separate axes: M4 has
/// new-format `/v1` tags as well as `/v2` tags.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum RegistryEdition {
    /// The M4 registry edition introduced by the approved wire table.
    M4,
    /// Historical v1 registrations preserved for verification only.
    HistoricalV1,
    /// A name or value reservation outside executable formats.
    Reservation,
}

/// Carrier axis of the admission registry.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum RegistryCarrier {
    /// Direct or typed authority-journal admission.
    AuthorityJournal,
    /// Projected repository, identity or artifact log carrier.
    ProjectionLog,
    /// Inline field of an envelope or enclosing record.
    EnvelopeField,
    /// Certificate object plus detached package.
    CertificateObject,
    /// Signature input, never a standalone stored entry.
    SignatureInput,
    /// Checkpoint or receipt evidence object.
    EvidenceObject,
    /// Detached statement object.
    DetachedStatement,
    /// Ordinary object or object reference.
    Object,
    /// Generated projection output rather than a client-supplied record.
    GeneratedProjection,
    /// API-only authentication or export carrier.
    ApiOnly,
    /// Local derived state, never remote authority.
    LocalObject,
    /// Offline proof bundle.
    OfflineBundle,
    /// Historical v1 object, frame or entry carrier.
    HistoricalRecord,
    /// Scalar enum/feature inventory rather than a byte carrier.
    Scalar,
    /// Storage header/HWM carrier.
    StorageHeader,
    /// Exact-reference locator syntax.
    LocatorSyntax,
    /// Operational signing context rather than a persisted record.
    OperationalContext,
    /// Reserved or unallocated spelling.
    ReservedName,
}

/// Signer or producer role axis of the admission registry.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum RegistryRole {
    /// No signer, unsigned container, generated value, or non-record row.
    NotApplicable,
    /// Offline root.
    Root,
    /// Scoped log key.
    Log,
    /// Independent strict witness.
    StrictWitness,
    /// Enrolled human device.
    HumanDevice,
    /// Scoped delegated agent/workload.
    DelegatedAgent,
    /// Enrolled service runner.
    Service,
    /// Enrolled artifact signer.
    ArtifactSigner,
    /// Authorized policy/admin signer.
    Admin,
    /// Pre-enrolled independent recovery authority.
    Recovery,
    /// Deterministic server-generated output.
    Generated,
    /// Exact hash or object authorized by policy rather than a signature.
    PolicyAuthorized,
    /// Detached role 1: original subject.
    OriginalSubject,
    /// Detached role 2: proposer.
    Proposer,
    /// Detached role 3: admin approval.
    AdminApprove,
    /// Detached role 4: subject proof of possession.
    SubjectPop,
    /// Detached role 5: current recovery.
    CurrentRecovery,
    /// Detached role 6: new recovery proof of possession.
    NewRecoveryPop,
    /// Detached role 7: independent notice/release.
    IndependentNotice,
    /// Detached role 8: predecessor log.
    PredecessorLog,
    /// Detached role 9: scoped artifact promotion.
    ScopedArtifactPromotion,
    /// Detached role 11: new notice proof of possession.
    NewNoticePop,
}

/// Activation state of one exact branch.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum RegistryActivation {
    /// Enabled M4 core branch, subject to the rest of pre-state authorization.
    Core,
    /// Codec/inventory exists, but admission is off until the signed capability
    /// manifest and evidence promote the feature.
    CompanionGated,
    /// Historical verification is preserved; new authoritative writes refuse.
    HistoricalVerify,
    /// Registered reserved value with no emission/admission/execution.
    ReservedRefused,
    /// Unallocated spelling rejected by the closed registry.
    UnallocatedRefused,
    /// A named branch deliberately inactive in this edition.
    InactiveRefused,
}

impl RegistryActivation {
    /// Whether this state admits new authoritative input when all other
    /// authorization checks pass.
    pub const fn admits_new_authority(self) -> bool {
        matches!(self, Self::Core)
    }

    /// The explicit refusal for a non-admitting activation state.
    pub const fn refusal(self) -> Option<ActivationRefusal> {
        Some(match self {
            Self::Core => return None,
            Self::CompanionGated => ActivationRefusal::DisabledCapability,
            Self::HistoricalVerify => ActivationRefusal::LegacyAuthorityWrite,
            Self::ReservedRefused => ActivationRefusal::ReservedValue,
            Self::UnallocatedRefused => ActivationRefusal::UnallocatedName,
            Self::InactiveRefused => ActivationRefusal::InactiveBranch,
        })
    }

    /// Admission decision for this activation state.
    pub const fn admission(self) -> Result<(), ActivationRefusal> {
        match self.refusal() {
            None => Ok(()),
            Some(refusal) => Err(refusal),
        }
    }

    /// Evidence polarity required for this branch in a complete manifest.
    pub const fn required_evidence(self) -> EvidenceKind {
        match self {
            Self::Core | Self::HistoricalVerify => EvidenceKind::Positive,
            Self::CompanionGated
            | Self::ReservedRefused
            | Self::UnallocatedRefused
            | Self::InactiveRefused => EvidenceKind::Refusal,
        }
    }
}

/// Canonical explicit refusal class of an inactive or non-authoritative branch.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum ActivationRefusal {
    /// Capability is known but disabled pending signed activation evidence.
    DisabledCapability,
    /// Reserved value or spelling.
    ReservedValue,
    /// Name is not allocated in the closed registry.
    UnallocatedName,
    /// A named variant/branch is inactive in this edition.
    InactiveBranch,
    /// Historical v1 bytes were offered as new authority.
    LegacyAuthorityWrite,
}

impl ActivationRefusal {
    /// Stable machine-readable code.
    pub const fn code(self) -> &'static str {
        match self {
            Self::DisabledCapability => "ERR_CAPABILITY_DISABLED",
            Self::ReservedValue => "ERR_RESERVED_VALUE",
            Self::UnallocatedName => "ERR_UNALLOCATED_NAME",
            Self::InactiveBranch => "ERR_INACTIVE_BRANCH",
            Self::LegacyAuthorityWrite => "ERR_LEGACY_AUTHORITY_WRITE",
        }
    }
}

impl ActivationRefusal {
    /// Map to the core's existing canonical pre-dispatch refusal reason.
    ///
    /// The conformance index keeps the more precise branch label for evidence
    /// and diagnostics; this method is the integration point used when the
    /// refusal crosses an existing core boundary.
    pub const fn refusal_reason(self) -> RefusalReason {
        match self {
            Self::DisabledCapability | Self::ReservedValue | Self::InactiveBranch => {
                RefusalReason::CapabilityUnavailable
            }
            Self::UnallocatedName => RefusalReason::MalformedInput,
            Self::LegacyAuthorityWrite => RefusalReason::LegacyAuthorityWrite,
        }
    }
}

/// The unique manifest tuple.  All six dimensions are significant: changing
/// any one is a different branch and never a spelling-normalization hit.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct RegistryKey {
    /// Registry edition.
    pub edition: RegistryEdition,
    /// Exact registry type (normally the exact tag spelling without `pqvcs/`).
    pub record_type: &'static str,
    /// Exact variant/discriminant; `base` means the record-level branch.
    pub variant: &'static str,
    /// Carrier axis.
    pub carrier: RegistryCarrier,
    /// Signer/producer role axis.
    pub role: RegistryRole,
    /// Activation axis.
    pub activation: RegistryActivation,
}

impl RegistryKey {
    #[doc(hidden)]
    pub const fn new(
        edition: RegistryEdition,
        record_type: &'static str,
        variant: &'static str,
        carrier: RegistryCarrier,
        role: RegistryRole,
        activation: RegistryActivation,
    ) -> Self {
        Self {
            edition,
            record_type,
            variant,
            carrier,
            role,
            activation,
        }
    }
}

/// Independent evidence polarity for a branch.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum EvidenceKind {
    /// Positive recognition/verification evidence for the registry branch.
    Positive,
    /// Refusal evidence for the registry branch.
    Refusal,
}

/// Granularity of a pinned evidence artifact.
///
/// The FD-15 corpus deliberately mixes cryptographically valid complete-corpus
/// families with narrow byte-production positives and structural-only sizing
/// controls.  The index must preserve that boundary: a structural or narrow
/// artifact can pin registry coverage, but it is not represented as final
/// cryptographic signoff for every row that references it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum EvidenceScope {
    /// Complete-corpus signed or cryptographically meaningful evidence family.
    CompleteCorpus,
    /// Exact narrow byte-production evidence (for example a tag, locator,
    /// header or owning-org suffix), not a whole semantic history.
    NarrowProduction,
    /// Structural sizing/ledger controls with synthetic keys or object slots.
    StructuralOnly,
}

/// A row connecting one registry key to pinned independent fixture evidence.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct FixtureRow {
    /// Registry branch covered by the fixture.
    pub key: RegistryKey,
    /// Producer identifier in the producer inventory.
    pub producer: &'static str,
    /// Artifact or case-family path inside the producer's pinned corpus.
    pub artifact: &'static str,
    /// SHA-256 of the artifact file, lowercase hexadecimal.
    pub artifact_sha256: &'static str,
    /// Positive or refusal evidence.
    pub evidence: EvidenceKind,
    /// Granularity/validity boundary of the pinned artifact.
    pub scope: EvidenceScope,
}

/// Pinned independent fixture producer metadata.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct ProducerPin {
    /// Producer identifier used by fixture rows.
    pub id: &'static str,
    /// Implementation identity.
    pub implementation: &'static str,
    /// Implementation version or commit description.
    pub version: &'static str,
    /// Lowercase hexadecimal pin of the implementation (40 or 64 hex chars).
    pub implementation_pin: &'static str,
    /// Lowercase hexadecimal pin of the exact input manifest (40 or 64 hex chars).
    pub input_pin: &'static str,
}

/// The classified ways a registry can be incomplete.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RegistryIncomplete {
    /// Registry keys with no fixture row.
    pub missing_keys: Vec<RegistryKey>,
    /// Duplicate registry keys or duplicate fixture rows.
    pub duplicate_keys: Vec<RegistryKey>,
    /// Fixture rows whose tuple is absent from the registry.
    pub orphan_rows: Vec<RegistryKey>,
    /// Producers referenced by rows but absent from the pinned inventory.
    pub missing_producers: Vec<&'static str>,
    /// Pinned producers not used by any row.
    pub orphan_producers: Vec<&'static str>,
    /// Rows whose evidence polarity does not match activation.
    pub wrong_evidence: Vec<RegistryKey>,
    /// Rows or producers with malformed pin metadata.
    pub invalid_pins: Vec<&'static str>,
    /// Duplicate producer identifiers in the pinned inventory.
    pub duplicate_producers: Vec<&'static str>,
    /// The supplied registry schema/version is not the supported pinned version.
    pub wrong_schema_version: bool,
}

impl RegistryIncomplete {
    fn any(&self) -> bool {
        !self.missing_keys.is_empty()
            || !self.duplicate_keys.is_empty()
            || !self.orphan_rows.is_empty()
            || !self.missing_producers.is_empty()
            || !self.orphan_producers.is_empty()
            || !self.wrong_evidence.is_empty()
            || !self.invalid_pins.is_empty()
            || !self.duplicate_producers.is_empty()
            || self.wrong_schema_version
    }
}

/// Conformance-index construction failure.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ConformanceError {
    /// The registry, fixture rows and producer pins are not exactly closed.
    RegistryIncomplete(Box<RegistryIncomplete>),
}

impl fmt::Display for ConformanceError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::RegistryIncomplete(report) => write!(
                f,
                "ERR_REGISTRY_INCOMPLETE missing_keys={} duplicate_keys={} orphan_rows={} missing_producers={} orphan_producers={} wrong_evidence={} invalid_pins={} duplicate_producers={} wrong_schema_version={}",
                report.missing_keys.len(),
                report.duplicate_keys.len(),
                report.orphan_rows.len(),
                report.missing_producers.len(),
                report.orphan_producers.len(),
                report.wrong_evidence.len(),
                report.invalid_pins.len(),
                report.duplicate_producers.len(),
                report.wrong_schema_version
            ),
        }
    }
}

impl std::error::Error for ConformanceError {}

/// A compiled, deterministic conformance manifest.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConformanceManifest {
    rows: BTreeMap<RegistryKey, FixtureRow>,
    producers: BTreeMap<&'static str, ProducerPin>,
}

impl ConformanceManifest {
    /// Number of unique manifest tuples.
    pub fn len(&self) -> usize {
        self.rows.len()
    }

    /// Whether the manifest is empty. A valid built-in manifest never is.
    pub fn is_empty(&self) -> bool {
        self.rows.is_empty()
    }

    /// Exact tuple lookup; there is no normalization or fallback.
    pub fn get(&self, key: &RegistryKey) -> Option<&FixtureRow> {
        self.rows.get(key)
    }

    /// Iterate rows in deterministic tuple order.
    pub fn rows(&self) -> impl Iterator<Item = (&RegistryKey, &FixtureRow)> {
        self.rows.iter()
    }

    /// Exact producer lookup.
    pub fn producer(&self, id: &str) -> Option<&ProducerPin> {
        self.producers.get(id)
    }

    /// Iterate pinned producers in deterministic identifier order.
    pub fn producers(&self) -> impl Iterator<Item = (&'static str, &ProducerPin)> {
        self.producers.iter().map(|(id, producer)| (*id, producer))
    }

    /// Exact activation lookup and admission decision for a branch.
    pub fn admission(&self, key: &RegistryKey) -> Option<Result<(), ActivationRefusal>> {
        self.rows.get(key).map(|_| key.activation.admission())
    }
}

fn ascii_text(text: &'static str) -> bool {
    !text.is_empty() && text.bytes().all(|b| b.is_ascii() && !b.is_ascii_control())
}

fn pin_hex(text: &'static str) -> bool {
    matches!(text.len(), 40 | 64)
        && text
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

fn artifact_hex(text: &'static str) -> bool {
    text.len() == 64
        && text
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

/// Compile a closed manifest from a registry-key inventory, fixture rows and
/// producer pins.  Inputs are consumed only by reference and no state changes.
pub fn compile_manifest(
    schema_version: &str,
    registry_keys: &[RegistryKey],
    fixture_rows: &[FixtureRow],
    producer_pins: &[ProducerPin],
) -> Result<ConformanceManifest, ConformanceError> {
    let mut report = RegistryIncomplete {
        wrong_schema_version: schema_version != REGISTRY_SCHEMA_VERSION,
        ..RegistryIncomplete::default()
    };
    let mut keys = BTreeSet::new();
    for key in registry_keys {
        if !ascii_text(key.record_type) || !ascii_text(key.variant) {
            report.invalid_pins.push("registry-key-text");
        }
        if !keys.insert(*key) {
            report.duplicate_keys.push(*key);
        }
    }

    let mut producers = BTreeMap::new();
    for producer in producer_pins {
        if !ascii_text(producer.id)
            || !ascii_text(producer.implementation)
            || !ascii_text(producer.version)
            || !pin_hex(producer.implementation_pin)
            || !pin_hex(producer.input_pin)
        {
            report.invalid_pins.push(producer.id);
        }
        if producers.insert(producer.id, *producer).is_some() {
            report.duplicate_producers.push(producer.id);
        }
    }

    let mut rows = BTreeMap::new();
    let mut used = BTreeSet::new();
    for row in fixture_rows {
        if !keys.contains(&row.key) {
            report.orphan_rows.push(row.key);
        }
        if rows.insert(row.key, *row).is_some() {
            report.duplicate_keys.push(row.key);
        }
        if row.evidence != row.key.activation.required_evidence() {
            report.wrong_evidence.push(row.key);
        }
        if !ascii_text(row.producer)
            || !ascii_text(row.artifact)
            || !artifact_hex(row.artifact_sha256)
        {
            report.invalid_pins.push(row.artifact);
        }
        if producers.contains_key(row.producer) {
            used.insert(row.producer);
        } else {
            report.missing_producers.push(row.producer);
        }
    }

    for key in registry_keys {
        if !rows.contains_key(key) {
            report.missing_keys.push(*key);
        }
    }
    for producer in producer_pins {
        if !used.contains(producer.id) {
            report.orphan_producers.push(producer.id);
        }
    }

    report.missing_keys.sort();
    report.missing_keys.dedup();
    report.duplicate_keys.sort();
    report.duplicate_keys.dedup();
    report.orphan_rows.sort();
    report.orphan_rows.dedup();
    report.missing_producers.sort_unstable();
    report.missing_producers.dedup();
    report.orphan_producers.sort_unstable();
    report.orphan_producers.dedup();
    report.wrong_evidence.sort();
    report.wrong_evidence.dedup();
    report.invalid_pins.sort_unstable();
    report.invalid_pins.dedup();
    report.duplicate_producers.sort_unstable();
    report.duplicate_producers.dedup();

    if report.any() {
        Err(ConformanceError::RegistryIncomplete(Box::new(report)))
    } else {
        Ok(ConformanceManifest { rows, producers })
    }
}

fn push_type_rows(
    out: &mut Vec<RegistryKey>,
    rows: &[(
        &'static str,
        RegistryCarrier,
        RegistryRole,
        RegistryActivation,
    )],
) {
    for (record_type, carrier, role, activation) in rows {
        out.push(RegistryKey::new(
            RegistryEdition::M4,
            record_type,
            "base",
            *carrier,
            *role,
            *activation,
        ));
    }
}

fn push_variants(
    out: &mut Vec<RegistryKey>,
    record_type: &'static str,
    variants: &[(&'static str, RegistryActivation)],
    carrier: RegistryCarrier,
    role: RegistryRole,
) {
    for (variant, activation) in variants {
        out.push(RegistryKey::new(
            RegistryEdition::M4,
            record_type,
            variant,
            carrier,
            role,
            *activation,
        ));
    }
}

/// The executable M4 registry-key inventory.  This is deliberately exhaustive
/// for the wire registry axes in requirement 2.1–2.6, not just for rows whose
/// codecs happen to exist.
pub fn m4_registry_keys() -> Vec<RegistryKey> {
    use RegistryActivation as A;
    use RegistryCarrier as C;
    use RegistryRole as R;
    let mut out = Vec::new();

    push_type_rows(
        &mut out,
        &[
            (
                "authority-event/v1",
                C::AuthorityJournal,
                R::Generated,
                A::Core,
            ),
            ("envelope/v2", C::EnvelopeField, R::NotApplicable, A::Core),
            ("logkeycert/v2", C::CertificateObject, R::Root, A::Core),
            ("rootdigest/v2", C::SignatureInput, R::Root, A::Core),
            ("checkpoint/v2", C::EvidenceObject, R::Log, A::Core),
            (
                "strict-witness/v1",
                C::DetachedStatement,
                R::StrictWitness,
                A::Core,
            ),
            ("identity/v2", C::AuthorityJournal, R::HumanDevice, A::Core),
            ("approval/v2", C::AuthorityJournal, R::HumanDevice, A::Core),
            (
                "delegation/v2",
                C::AuthorityJournal,
                R::HumanDevice,
                A::Core,
            ),
            (
                "delegation-revocation/v1",
                C::AuthorityJournal,
                R::HumanDevice,
                A::Core,
            ),
            (
                "merge-record/v1",
                C::EnvelopeField,
                R::NotApplicable,
                A::Core,
            ),
            ("merge-conflict/v1", C::Object, R::NotApplicable, A::Core),
            ("merge-resolution/v1", C::Object, R::HumanDevice, A::Core),
            ("policy/v1", C::AuthorityJournal, R::Admin, A::Core),
            (
                "policyreceipt/v1",
                C::GeneratedProjection,
                R::Generated,
                A::Core,
            ),
            ("holdsubject/v1", C::Object, R::Generated, A::Core),
            (
                "holdapproval/v1",
                C::AuthorityJournal,
                R::HumanDevice,
                A::Core,
            ),
            (
                "review-verdict/v1",
                C::AuthorityJournal,
                R::HumanDevice,
                A::CompanionGated,
            ),
            ("checkstmt/v1", C::Object, R::Service, A::CompanionGated),
            (
                "evidencemanifest/v1",
                C::Object,
                R::Service,
                A::CompanionGated,
            ),
            (
                "rulemanifest/v1",
                C::Object,
                R::PolicyAuthorized,
                A::CompanionGated,
            ),
            (
                "scanevidence/v1",
                C::Object,
                R::Generated,
                A::CompanionGated,
            ),
            (
                "release-manifest/v1",
                C::Object,
                R::ArtifactSigner,
                A::CompanionGated,
            ),
            (
                "repo-binding/v1",
                C::AuthorityJournal,
                R::HumanDevice,
                A::Core,
            ),
            ("redaction/v1", C::AuthorityJournal, R::HumanDevice, A::Core),
            ("redacted/v1", C::Object, R::Log, A::Core),
            ("legalhold/v1", C::AuthorityJournal, R::Admin, A::Core),
            ("intent/v1", C::Object, R::NotApplicable, A::CompanionGated),
            ("agentrun/v1", C::Object, R::Service, A::Core),
            ("monitor-state/v1", C::LocalObject, R::Generated, A::Core),
            ("fork-evidence/v1", C::ApiOnly, R::HumanDevice, A::Core),
            ("http-request/v1", C::ApiOnly, R::HumanDevice, A::Core),
            ("action/v2", C::ProjectionLog, R::HumanDevice, A::Core),
            ("land-receipt/v1", C::EvidenceObject, R::Log, A::Core),
            ("capsule/v1", C::OfflineBundle, R::NotApplicable, A::Core),
        ],
    );

    for (index, record_type) in [
        "blob/v1",
        "chunk/v1",
        "manifest/v1",
        "action/v1",
        "envelope/v1",
        "identity/v1",
        "approval/v1",
        "delegation/v1",
        "localop/v1",
        "checkpoint/v1",
        "logkeycert/v1",
        "rootdigest/v1",
        "storedentry/v1",
        "artifactsig/v1",
        "artifactsigfile/v1",
        "secretkey/v1",
        "tree/v1",
        "change/v1",
        "view/v1",
        "conflict/v1",
        "storedrecord/v1",
        "publickey/v1",
        "wcstate/v1",
        "gitcommit/v1",
        "gitsync/v1",
        "gitlink/v1",
    ]
    .into_iter()
    .enumerate()
    {
        let _ = index;
        out.push(RegistryKey::new(
            RegistryEdition::HistoricalV1,
            record_type,
            "base",
            C::HistoricalRecord,
            R::NotApplicable,
            A::HistoricalVerify,
        ));
    }

    for (record_type, activation) in [
        ("tag/v1", A::ReservedRefused),
        ("coauthorattestation/v1", A::ReservedRefused),
        ("deppointer/v1", A::ReservedRefused),
        ("logfreeze/v1", A::ReservedRefused),
        ("segmentgenesis/v1", A::ReservedRefused),
        ("hashtranslation/v1", A::ReservedRefused),
        ("hashmigration/v1", A::ReservedRefused),
        ("workspace/v1", A::ReservedRefused),
        ("workattempt/v1", A::ReservedRefused),
        ("workcheckpoint/v1", A::ReservedRefused),
        ("localop/v2", A::ReservedRefused),
        ("review-comments", A::UnallocatedRefused),
        ("artifact-provenance-ref", A::UnallocatedRefused),
        ("namespace-event", A::UnallocatedRefused),
    ] {
        out.push(RegistryKey::new(
            RegistryEdition::Reservation,
            record_type,
            "base",
            C::ReservedName,
            R::NotApplicable,
            activation,
        ));
    }

    push_variants(
        &mut out,
        "authority-event/v1",
        &[
            ("0-authority-genesis", A::Core),
            ("1-identity-committed", A::Core),
            ("2-repo-accepted", A::Core),
            ("3-artifact-accepted", A::Core),
            ("4-policy-committed", A::Core),
            ("5-redaction-committed", A::Core),
            ("6-legal-hold-committed", A::Core),
            ("7-log-key-lifecycle", A::Core),
            ("8-repo-bound", A::Core),
            ("9-multi-repo-batch", A::InactiveRefused),
            ("10-issuance-sealed", A::Core),
            ("11-root-activated", A::Core),
            ("12-stop-disposition", A::Core),
        ],
        C::AuthorityJournal,
        R::Generated,
    );
    push_variants(
        &mut out,
        "capsule/v1",
        &[
            ("kind-2-proof", A::Core),
            ("other-kinds", A::InactiveRefused),
        ],
        C::OfflineBundle,
        R::NotApplicable,
    );
    push_variants(
        &mut out,
        "agentrun/v1",
        &[
            ("kind-3-observer-summary", A::Core),
            ("extended-terminal", A::CompanionGated),
        ],
        C::Object,
        R::Service,
    );
    push_variants(
        &mut out,
        "time-tier",
        &[
            ("0-legacy-observation", A::InactiveRefused),
            ("1-operator-bounded", A::Core),
            ("2-independent-strict", A::InactiveRefused),
        ],
        C::Scalar,
        R::NotApplicable,
    );
    push_variants(
        &mut out,
        "native-header",
        &[
            ("native-a-16-byte", A::Core),
            ("native-b-reversal-contingency", A::InactiveRefused),
        ],
        C::StorageHeader,
        R::NotApplicable,
    );
    push_variants(
        &mut out,
        "feature",
        &[
            ("strict-root", A::CompanionGated),
            ("operator-time-tier", A::CompanionGated),
            ("finite-history-domain", A::CompanionGated),
            ("review-companion", A::CompanionGated),
            ("ci-evidence", A::CompanionGated),
            ("agentrun-extended", A::CompanionGated),
            ("artifact-release", A::CompanionGated),
            ("redaction-execution", A::CompanionGated),
            ("regional-git-body", A::CompanionGated),
            ("public-locator-resolver", A::CompanionGated),
            ("independent-witness", A::CompanionGated),
            ("fips-or-cnsa-claim", A::CompanionGated),
            ("dedicated-carrier", A::InactiveRefused),
            ("reference-merge", A::InactiveRefused),
        ],
        C::Scalar,
        R::NotApplicable,
    );
    push_variants(
        &mut out,
        "principal",
        &[
            ("human", A::Core),
            ("service", A::Core),
            ("artifact-signer", A::Core),
            ("agent-never-human-approval", A::Core),
        ],
        C::Scalar,
        R::NotApplicable,
    );
    push_variants(
        &mut out,
        "action-code",
        &[
            ("1-land", A::Core),
            ("2-review-routing-label", A::Core),
            ("3-affirmative-approval-routing-label", A::Core),
            ("4-policy-permission-routing-label", A::Core),
            ("6-redaction-routing-label", A::Core),
            ("8-hold-routing-label", A::Core),
            ("9-artifact-evidence-relation", A::Core),
            ("10-identity-lifecycle", A::Core),
        ],
        C::Scalar,
        R::NotApplicable,
    );
    push_variants(
        &mut out,
        "merge-mode",
        &[
            ("1-text-utf8", A::Core),
            ("2-binary-opaque", A::Core),
            ("3-conflict-always", A::Core),
        ],
        C::Scalar,
        R::NotApplicable,
    );
    push_variants(
        &mut out,
        "assurance",
        &[
            ("1-cooperative", A::Core),
            ("2-independent-account", A::Core),
            ("3-isolated-human", A::Core),
        ],
        C::Scalar,
        R::NotApplicable,
    );
    push_variants(
        &mut out,
        "hold-trigger",
        &[
            ("1-mass-delete", A::Core),
            ("2-protected-path", A::Core),
            ("3-ci-path", A::Core),
            ("4-rewrite-backward", A::Core),
            ("5-tier-a-secret", A::Core),
            ("6-missing-required-evidence", A::Core),
        ],
        C::Scalar,
        R::NotApplicable,
    );
    push_variants(
        &mut out,
        "root-purpose",
        &[
            ("1-certificate", A::Core),
            ("2-genesis", A::Core),
            ("3-root-transition", A::Core),
            ("4-release-manifest", A::Core),
        ],
        C::SignatureInput,
        R::Root,
    );
    push_variants(
        &mut out,
        "copy-outcome",
        &[
            ("2-removed-dir-synced", A::Core),
            ("3-restore-fence-durable", A::Core),
            ("4-unknown-missing-proof", A::Core),
            ("5-copy-present", A::Core),
        ],
        C::Scalar,
        R::NotApplicable,
    );
    push_variants(
        &mut out,
        "proof-form",
        &[
            ("1-projected-entry-preimage", A::Core),
            ("2-journal-only-detached-authority", A::Core),
            ("3-required-non-cas-preimage", A::Core),
            ("4-non-target-issuance-seal", A::Core),
            ("5-pb-decision-closure-policy-payload", A::Core),
        ],
        C::OfflineBundle,
        R::NotApplicable,
    );
    push_variants(
        &mut out,
        "proof-role",
        &[
            ("1-inclusion", A::Core),
            ("3-native-head", A::Core),
            ("4-publication-head", A::Core),
            ("7-extension", A::Core),
        ],
        C::OfflineBundle,
        R::NotApplicable,
    );
    push_variants(
        &mut out,
        "proof-section",
        &[("1-through-12", A::Core)],
        C::OfflineBundle,
        R::NotApplicable,
    );

    for (variant, role, activation) in [
        ("1-original-subject", R::OriginalSubject, A::Core),
        ("2-proposer", R::Proposer, A::Core),
        ("3-managed-governance-admin", R::AdminApprove, A::Core),
        ("4-owner-new-device-pop", R::SubjectPop, A::Core),
        ("5-personal-recovery", R::CurrentRecovery, A::Core),
        ("6-replacement-recovery-notice", R::NewRecoveryPop, A::Core),
        ("7-proof-inclusion-extender", R::IndependentNotice, A::Core),
        ("8-replacement-log-key", R::PredecessorLog, A::Core),
        (
            "9-artifact-release-endorsement",
            R::ScopedArtifactPromotion,
            A::Core,
        ),
        ("10-reserved", R::NotApplicable, A::InactiveRefused),
        ("11-notice-key", R::NewNoticePop, A::Core),
    ] {
        out.push(RegistryKey::new(
            RegistryEdition::M4,
            "endorsement-role",
            variant,
            C::DetachedStatement,
            role,
            activation,
        ));
    }

    for (record_type, variant, activation) in [
        ("locator", "id-revision-sha384", A::Core),
        ("locator", "id-revision-sha512", A::Core),
        ("locator", "id-change-reverse-hex", A::Core),
        ("locator", "public-resolver", A::CompanionGated),
        ("locator", "active-new-home-resolution", A::InactiveRefused),
        ("operational-context", "ord-ticket-1", A::Core),
        ("operational-context", "ord-intake-1", A::Core),
        ("operational-context", "ord-floor-1", A::Core),
        ("operational-context", "ord-floor-read-1", A::Core),
        ("operational-context", "ord-f3-ack-1", A::Core),
        ("operational-context", "ord-copy-1", A::Core),
        ("operational-context", "ord-auth-1", A::Core),
        (
            "operational-context",
            "legacy-sor-context",
            A::InactiveRefused,
        ),
    ] {
        let carrier = if record_type == "locator" {
            C::LocatorSyntax
        } else {
            C::OperationalContext
        };
        out.push(RegistryKey::new(
            RegistryEdition::M4,
            record_type,
            variant,
            carrier,
            R::NotApplicable,
            activation,
        ));
    }

    out
}

fn scope_for_artifact(artifact: &'static str) -> EvidenceScope {
    match artifact {
        "vectors/authority-event.txt"
        | "vectors/bootstrap-genesis.txt"
        | "vectors/capsule.txt"
        | "vectors/envelope-action.txt"
        | "vectors/land-receipt-seal.txt"
        | "vectors/monitor-fork.txt"
        | "vectors/operational-contexts.txt"
        | "vectors/root-cert.txt" => EvidenceScope::CompleteCorpus,
        "vectors/hold-vote.txt" | "vectors/structural-land.txt" => EvidenceScope::StructuralOnly,
        _ => EvidenceScope::NarrowProduction,
    }
}

fn artifact_for(key: &RegistryKey) -> (&'static str, &'static str) {
    match key.record_type {
        "authority-event/v1" => ("vectors/authority-event.txt", AUTHORITY_EVENT_SHA256),
        "envelope/v2" | "action/v2" | "action/v1" | "envelope/v1" => {
            ("vectors/envelope-action.txt", ENVELOPE_ACTION_SHA256)
        }
        "logkeycert/v2" | "rootdigest/v2" | "strict-witness/v1" | "root-purpose" => {
            ("vectors/root-cert.txt", ROOT_CERT_SHA256)
        }
        "checkpoint/v2" | "land-receipt/v1" | "time-tier" => {
            ("vectors/land-receipt-seal.txt", LAND_RECEIPT_SEAL_SHA256)
        }
        "capsule/v1" | "proof-form" | "proof-role" | "proof-section" => {
            ("vectors/capsule.txt", CAPSULE_SHA256)
        }
        "identity/v2" | "approval/v2" => (
            "vectors/identity-org-suffix.txt",
            IDENTITY_ORG_SUFFIX_SHA256,
        ),
        "merge-record/v1" | "merge-conflict/v1" | "merge-resolution/v1" | "merge-mode" => {
            ("vectors/merge-triples.txt", MERGE_TRIPLES_SHA256)
        }
        "policy/v1" | "policyreceipt/v1" | "holdsubject/v1" | "holdapproval/v1"
        | "hold-trigger" => ("vectors/hold-vote.txt", HOLD_VOTE_SHA256),
        "monitor-state/v1" | "fork-evidence/v1" => {
            ("vectors/monitor-fork.txt", MONITOR_FORK_SHA256)
        }
        "locator" => {
            if key.activation == RegistryActivation::Core {
                ("vectors/locator.txt", LOCATOR_SHA256)
            } else {
                ("vectors/locator-addendum.txt", LOCATOR_ADDENDUM_SHA256)
            }
        }
        "operational-context" => (
            "vectors/operational-contexts.txt",
            OPERATIONAL_CONTEXTS_SHA256,
        ),
        "native-header" => ("vectors/segment-storage.txt", SEGMENT_STORAGE_SHA256),
        "delegation/v2" | "delegation-revocation/v1" | "http-request/v1" | "agentrun/v1" => {
            ("vectors/structural-land.txt", STRUCTURAL_LAND_SHA256)
        }
        "endorsement-role" => ("vectors/bootstrap-genesis.txt", BOOTSTRAP_GENESIS_SHA256),
        _ => ("vectors/tags-prefix.txt", TAGS_PREFIX_SHA256),
    }
}

/// Compile the fixture rows for the current registry inventory.  The rows are
/// separate compile inputs even though this convenience constructs them: callers
/// can remove or mutate rows to test exactly the failure the registry reports.
pub fn pinned_fixture_rows(registry_keys: &[RegistryKey]) -> Vec<FixtureRow> {
    registry_keys
        .iter()
        .map(|key| {
            let (artifact, artifact_sha256) = artifact_for(key);
            FixtureRow {
                key: *key,
                producer: FD15_PRODUCER_ID,
                artifact,
                artifact_sha256,
                evidence: key.activation.required_evidence(),
                scope: scope_for_artifact(artifact),
            }
        })
        .collect()
}

/// Pinned independent producers known to this index.
pub fn pinned_producers() -> Vec<ProducerPin> {
    vec![ProducerPin {
        id: FD15_PRODUCER_ID,
        implementation: FD15_GENERATOR_IDENTITY,
        version: FD15_GENERATOR_VERSION,
        implementation_pin: FD15_GENERATOR_SHA256,
        input_pin: FD15_INPUTS_SHA256,
    }]
}

static M4_CONFORMANCE_MANIFEST: LazyLock<Result<ConformanceManifest, ConformanceError>> =
    LazyLock::new(|| {
        let keys = m4_registry_keys();
        let rows = pinned_fixture_rows(&keys);
        let producers = pinned_producers();
        compile_manifest(REGISTRY_SCHEMA_VERSION, &keys, &rows, &producers)
    });

/// Borrow the canonical M4 conformance manifest from the process-wide cache
/// without cloning its internal tables.
pub fn m4_conformance_manifest_ref(
) -> Result<&'static ConformanceManifest, &'static ConformanceError> {
    M4_CONFORMANCE_MANIFEST.as_ref()
}

/// Build the canonical M4 conformance manifest from the executable registry
/// inventory and pinned independent fixture rows.
pub fn m4_conformance_manifest() -> Result<ConformanceManifest, ConformanceError> {
    M4_CONFORMANCE_MANIFEST.clone()
}
