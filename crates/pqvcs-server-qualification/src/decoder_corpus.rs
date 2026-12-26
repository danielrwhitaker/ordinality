//! Decoder corpus inventory for the M4 wire codecs (task 1.49).
//!
//! The conformance index in task 1.48 is the closed registry of *what may be
//! admitted*. This module is the complementary test inventory of *which byte
//! decoders must exist before those admissions can be tested*. It names one
//! bounded fuzz target for every executable M4 base record codec, pins the
//! allocation rule of requirement 2.2 (`8 × input_len`) and inventories the
//! independent canonical positive cases maintained beside each codec.
//! Historical v1 formats remain owned by the pre-existing kernel corpus: the
//! inventory classifies that ownership explicitly instead of silently treating
//! them as missing or duplicating their decoders here.
//!
//! The module is sans-I/O. It does not run fuzzers, allocate decoded records,
//! or infer coverage from test output. Compilation is a closed-world check:
//! a required registry row with no target is `MissingCodec`; an unknown,
//! duplicate, forbidden, badly bounded or caseless target is an inventory
//! error. Variant rows share their base record decoder, so active authority
//! event, capsule and agentrun variants must be named by independent cases in
//! the base target. The E5 summary blob is a supporting (untagged) codec used
//! by AT-C19; the dual-graph qualified-test inventory is deliberately left to
//! task 6.9.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::sync::LazyLock;

use crate::conformance_index::{
    m4_registry_keys, EvidenceKind, RegistryActivation, RegistryCarrier, RegistryEdition,
    RegistryKey,
};
use crate::validation;

/// Schema/version identifier for this inventory.
pub const CORPUS_SCHEMA_VERSION: &str = "m4-decoder-corpus/v1";
/// Required heap-allocation multiplier from requirement 2.2/rule G3.
pub const ALLOCATION_MULTIPLIER: usize = 8;
/// Maximum authority-event input: the 1 MiB frame less length and CRC (`W1`).
pub const AUTHORITY_EVENT_MAX_INPUT_BYTES: usize = 1_048_568;
/// Maximum ordinary single-record input (`W2`).
pub const RECORD_MAX_INPUT_BYTES: usize = 262_144;
/// Maximum kind-2 capsule input (`W7`, the encoded-object ceiling).
pub const CAPSULE_MAX_INPUT_BYTES: usize = 268_435_456;
/// Producer label for hand-written test encoders that do not call the production encoder.
pub const INDEPENDENT_WIRE_ENCODER: &str = "wire-table-independent-test-encoder";
/// Owner label for the historical kernel decoder corpus.
pub const KERNEL_LEGACY_CORPUS: &str = "pqvcs-kernel/m3-canonical-corpus";
/// Owner label for the historical working-copy cache decoder in the CLI.
pub const CLI_WCSTATE_CORPUS: &str = "pqvcs-cli/wcstate-cache-tests";

/// Checked allocation budget for one decoder input.
pub fn allocation_bound(input_len: usize) -> Option<usize> {
    input_len.checked_mul(ALLOCATION_MULTIPLIER)
}

/// Which crate/corpus owns execution of a target.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum TargetOwner {
    /// The M4 sans-I/O server-core codec corpus.
    ServerCore,
    /// The pre-existing historical v1 kernel corpus.
    KernelLegacy,
    /// The historical working-copy cache decoder and tests in the CLI.
    CliLegacy,
}

/// Whether a target is a registry record or a supporting untagged codec.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum TargetScope {
    /// A byte codec for one base row in the conformance registry.
    RegistryRecord,
    /// A supporting byte codec embedded in a registry record, such as an E5 blob.
    SupportingCodec,
}

/// One independently written canonical corpus case.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct CorpusCase {
    /// Stable case identifier inside the target.
    pub id: &'static str,
    /// Registry variant covered by the case; `base` is the record-level case.
    pub variant: &'static str,
    /// Positive decode/roundtrip evidence or explicit refusal evidence.
    pub polarity: EvidenceKind,
    /// Independent producer identity. This must not be the production encoder.
    pub producer: &'static str,
    /// Qualified Rust test selector that currently contains the case.
    pub test_selector: &'static str,
}

/// One bounded decoder fuzz-target inventory row.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FuzzTarget {
    /// Registry type (`base` row) or supporting codec identifier.
    pub record_type: &'static str,
    /// Target scope.
    pub scope: TargetScope,
    /// Owning corpus.
    pub owner: TargetOwner,
    /// Stable fuzz-target binary/name used by the future runner.
    pub fuzz_target: &'static str,
    /// Input ceiling enforced before codec traversal or allocation.
    pub max_input_bytes: usize,
    /// Required allocation multiplier; must be [`ALLOCATION_MULTIPLIER`].
    pub allocation_multiplier: usize,
    /// Independent canonical cases covering this target and its variants.
    pub cases: Vec<CorpusCase>,
}

impl FuzzTarget {
    /// Checked heap-allocation budget for one input to this target.
    ///
    /// Inputs above the target's pinned byte ceiling have no budget. Otherwise
    /// the budget is exactly `input_len` times the pinned multiplier, with
    /// overflow yielding `None`.
    pub fn allocation_budget(&self, input_len: usize) -> Option<usize> {
        if input_len > self.max_input_bytes {
            None
        } else {
            input_len.checked_mul(self.allocation_multiplier)
        }
    }

    /// Cases of one polarity for one registry variant.
    pub fn cases_for<'a>(
        &'a self,
        variant: &'static str,
        polarity: EvidenceKind,
    ) -> impl Iterator<Item = &'a CorpusCase> + 'a {
        self.cases
            .iter()
            .filter(move |case| case.variant == variant && case.polarity == polarity)
    }
}

/// Explicit ownership classification for a historical v1 decoder.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct ExternalCorpus {
    /// Historical registry type.
    pub record_type: &'static str,
    /// Owning corpus.
    pub owner: TargetOwner,
    /// Stable corpus identifier.
    pub corpus: &'static str,
}

/// Classified ways a decoder corpus can be incomplete or inconsistent.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct CorpusIncomplete {
    /// Required registry rows with no decoder target.
    pub missing_codecs: Vec<RegistryKey>,
    /// Historical rows with no explicit external ownership classification.
    pub missing_external_coverage: Vec<RegistryKey>,
    /// Targets naming no base registry row.
    pub orphan_targets: Vec<&'static str>,
    /// Targets for rows that must not have an executable decoder.
    pub forbidden_targets: Vec<RegistryKey>,
    /// Duplicate target record types.
    pub duplicate_targets: Vec<&'static str>,
    /// Duplicate fuzz-target names.
    pub duplicate_fuzz_targets: Vec<&'static str>,
    /// Duplicate base registry identities, including contradictory rows.
    pub duplicate_registry_keys: Vec<&'static str>,
    /// Required supporting codecs with no target.
    pub missing_supporting_codecs: Vec<&'static str>,
    /// Targets without required positive canonical evidence.
    pub missing_positive_cases: Vec<&'static str>,
    /// Companion-gated targets without explicit refusal evidence.
    pub missing_refusal_cases: Vec<&'static str>,
    /// Active registry variants not covered by a case in their base target.
    pub missing_variant_cases: Vec<RegistryKey>,
    /// Targets with malformed names, producers, selectors or duplicate cases.
    pub invalid_targets: Vec<&'static str>,
    /// Targets whose byte or allocator bound is not the pinned bound.
    pub invalid_bounds: Vec<&'static str>,
    /// External rows that duplicate or contradict one another.
    pub invalid_external_coverage: Vec<&'static str>,
    /// Supplied schema version is not this inventory schema.
    pub wrong_schema_version: bool,
}

impl CorpusIncomplete {
    fn any(&self) -> bool {
        !self.missing_codecs.is_empty()
            || !self.missing_external_coverage.is_empty()
            || !self.orphan_targets.is_empty()
            || !self.forbidden_targets.is_empty()
            || !self.duplicate_targets.is_empty()
            || !self.duplicate_fuzz_targets.is_empty()
            || !self.duplicate_registry_keys.is_empty()
            || !self.missing_supporting_codecs.is_empty()
            || !self.missing_positive_cases.is_empty()
            || !self.missing_refusal_cases.is_empty()
            || !self.missing_variant_cases.is_empty()
            || !self.invalid_targets.is_empty()
            || !self.invalid_bounds.is_empty()
            || !self.invalid_external_coverage.is_empty()
            || self.wrong_schema_version
    }
}

/// Decoder-corpus compilation failure.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CorpusError {
    /// The inventory is not a closed, bounded mapping.
    MissingCodec(Box<CorpusIncomplete>),
}

impl fmt::Display for CorpusError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::MissingCodec(report) => write!(
                f,
                "ERR_MISSING_CODEC missing_codecs={} missing_external={} orphan_targets={} forbidden_targets={} duplicate_targets={} duplicate_fuzz_targets={} duplicate_registry_keys={} missing_supporting={} missing_positive={} missing_refusal={} missing_variants={} invalid_targets={} invalid_bounds={} invalid_external={} wrong_schema={}",
                report.missing_codecs.len(),
                report.missing_external_coverage.len(),
                report.orphan_targets.len(),
                report.forbidden_targets.len(),
                report.duplicate_targets.len(),
                report.duplicate_fuzz_targets.len(),
                report.duplicate_registry_keys.len(),
                report.missing_supporting_codecs.len(),
                report.missing_positive_cases.len(),
                report.missing_refusal_cases.len(),
                report.missing_variant_cases.len(),
                report.invalid_targets.len(),
                report.invalid_bounds.len(),
                report.invalid_external_coverage.len(),
                report.wrong_schema_version
            ),
        }
    }
}

impl std::error::Error for CorpusError {}

/// A compiled deterministic decoder corpus inventory.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DecoderCorpus {
    targets: BTreeMap<&'static str, FuzzTarget>,
    supporting: BTreeMap<&'static str, FuzzTarget>,
    external: BTreeMap<&'static str, ExternalCorpus>,
}

impl DecoderCorpus {
    /// Number of registry-record fuzz targets.
    pub fn len(&self) -> usize {
        self.targets.len()
    }

    /// Whether there are no registry-record targets. A valid corpus never is empty.
    pub fn is_empty(&self) -> bool {
        self.targets.is_empty()
    }

    /// Exact registry target lookup by record type.
    pub fn get(&self, record_type: &str) -> Option<&FuzzTarget> {
        self.targets.get(record_type)
    }

    /// Exact supporting-codec lookup.
    pub fn supporting_target(&self, record_type: &str) -> Option<&FuzzTarget> {
        self.supporting.get(record_type)
    }

    /// Iterate registry targets in deterministic order.
    pub fn targets(&self) -> impl Iterator<Item = (&'static str, &FuzzTarget)> {
        self.targets.iter().map(|(id, target)| (*id, target))
    }

    /// Iterate supporting targets in deterministic order.
    pub fn supporting_targets(&self) -> impl Iterator<Item = (&'static str, &FuzzTarget)> {
        self.supporting.iter().map(|(id, target)| (*id, target))
    }

    /// Exact historical coverage lookup.
    pub fn external_coverage(&self, record_type: &str) -> Option<&ExternalCorpus> {
        self.external.get(record_type)
    }

    /// Iterate historical coverage rows in deterministic order.
    pub fn external_coverages(&self) -> impl Iterator<Item = (&'static str, &ExternalCorpus)> {
        self.external.iter().map(|(id, row)| (*id, row))
    }
}

#[doc(hidden)]
pub fn valid_fuzz_name(name: &str) -> bool {
    validation::ascii_text(name)
        && name.starts_with("fuzz_decode_")
        && name
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_')
}

fn valid_test_selector(selector: &str) -> bool {
    selector.split("::").count() >= 2 && selector.split("::").all(validation::valid_ident_segment)
}

fn byte_carrier(carrier: RegistryCarrier) -> bool {
    !matches!(
        carrier,
        RegistryCarrier::Scalar
            | RegistryCarrier::LocatorSyntax
            | RegistryCarrier::OperationalContext
            | RegistryCarrier::ReservedName
    )
}

fn requires_m4_target(key: &RegistryKey) -> bool {
    key.edition == RegistryEdition::M4
        && key.variant == "base"
        && byte_carrier(key.carrier)
        && matches!(
            key.activation,
            RegistryActivation::Core | RegistryActivation::CompanionGated
        )
}

fn requires_external_coverage(key: &RegistryKey) -> bool {
    key.edition == RegistryEdition::HistoricalV1
        && key.variant == "base"
        && byte_carrier(key.carrier)
        && key.activation == RegistryActivation::HistoricalVerify
}

fn executable_target_forbidden(key: &RegistryKey) -> bool {
    key.edition == RegistryEdition::Reservation
        || !byte_carrier(key.carrier)
        || matches!(
            key.activation,
            RegistryActivation::ReservedRefused
                | RegistryActivation::UnallocatedRefused
                | RegistryActivation::InactiveRefused
        )
}

fn base_registry_keys(
    registry_keys: &[RegistryKey],
    report: &mut CorpusIncomplete,
) -> BTreeMap<&'static str, RegistryKey> {
    let mut base = BTreeMap::new();
    for key in registry_keys.iter().filter(|key| key.variant == "base") {
        if base.insert(key.record_type, *key).is_some() {
            report.duplicate_registry_keys.push(key.record_type);
        }
    }
    base
}

const EXPECTED_SUPPORTING_CODECS: &[&str] = &["e5-summary/blob"];

#[doc(hidden)]
pub fn expected_max_input(record_type: &str) -> usize {
    match record_type {
        "authority-event/v1" => AUTHORITY_EVENT_MAX_INPUT_BYTES,
        "capsule/v1" => CAPSULE_MAX_INPUT_BYTES,
        _ => RECORD_MAX_INPUT_BYTES,
    }
}

fn sort_report(report: &mut CorpusIncomplete) {
    report.missing_codecs.sort();
    report.missing_codecs.dedup();
    report.missing_external_coverage.sort();
    report.missing_external_coverage.dedup();
    report.orphan_targets.sort_unstable();
    report.orphan_targets.dedup();
    report.forbidden_targets.sort();
    report.forbidden_targets.dedup();
    report.duplicate_targets.sort_unstable();
    report.duplicate_targets.dedup();
    report.duplicate_fuzz_targets.sort_unstable();
    report.duplicate_fuzz_targets.dedup();
    report.duplicate_registry_keys.sort_unstable();
    report.duplicate_registry_keys.dedup();
    report.missing_supporting_codecs.sort_unstable();
    report.missing_supporting_codecs.dedup();
    report.missing_positive_cases.sort_unstable();
    report.missing_positive_cases.dedup();
    report.missing_refusal_cases.sort_unstable();
    report.missing_refusal_cases.dedup();
    report.missing_variant_cases.sort();
    report.missing_variant_cases.dedup();
    report.invalid_targets.sort_unstable();
    report.invalid_targets.dedup();
    report.invalid_bounds.sort_unstable();
    report.invalid_bounds.dedup();
    report.invalid_external_coverage.sort_unstable();
    report.invalid_external_coverage.dedup();
}

fn validate_target_shape(target: &FuzzTarget, report: &mut CorpusIncomplete) {
    let mut valid =
        validation::ascii_text(target.record_type) && valid_fuzz_name(target.fuzz_target);
    let mut case_ids = BTreeSet::new();
    for case in &target.cases {
        if !validation::ascii_text(case.id)
            || !validation::ascii_text(case.variant)
            || !validation::ascii_text(case.producer)
            || !validation::ascii_text(case.test_selector)
            || !valid_test_selector(case.test_selector)
            || case.producer != INDEPENDENT_WIRE_ENCODER
        {
            valid = false;
        }
        if !case_ids.insert((case.id, case.variant, case.polarity)) {
            valid = false;
        }
    }
    if target.owner != TargetOwner::ServerCore {
        valid = false;
    }
    if !valid {
        report.invalid_targets.push(target.record_type);
    }

    if target.allocation_multiplier != ALLOCATION_MULTIPLIER
        || target.max_input_bytes != expected_max_input(target.record_type)
    {
        report.invalid_bounds.push(target.record_type);
    }
}

/// Compile a closed decoder-corpus inventory from registry keys, target rows
/// and explicit historical-corpus ownership rows. Inputs are immutable and no
/// decoder is executed here.
pub fn compile_inventory(
    schema_version: &str,
    registry_keys: &[RegistryKey],
    targets: &[FuzzTarget],
    external_coverage: &[ExternalCorpus],
) -> Result<DecoderCorpus, CorpusError> {
    let mut report = CorpusIncomplete {
        wrong_schema_version: schema_version != CORPUS_SCHEMA_VERSION,
        ..CorpusIncomplete::default()
    };
    let base_keys = base_registry_keys(registry_keys, &mut report);
    let mut compiled = BTreeMap::new();
    let mut supporting = BTreeMap::new();
    let mut fuzz_names = BTreeSet::new();

    for target in targets {
        validate_target_shape(target, &mut report);
        if !fuzz_names.insert(target.fuzz_target) {
            report.duplicate_fuzz_targets.push(target.fuzz_target);
        }
        if !target
            .cases
            .iter()
            .any(|case| case.variant == "base" && case.polarity == EvidenceKind::Positive)
        {
            report.missing_positive_cases.push(target.record_type);
        }

        if target.scope == TargetScope::SupportingCodec {
            if !EXPECTED_SUPPORTING_CODECS.contains(&target.record_type) {
                if let Some(key) = base_keys.get(target.record_type) {
                    if executable_target_forbidden(key) {
                        report.forbidden_targets.push(*key);
                    } else {
                        report.orphan_targets.push(target.record_type);
                    }
                } else {
                    report.orphan_targets.push(target.record_type);
                }
            }
            if supporting
                .insert(target.record_type, target.clone())
                .is_some()
            {
                report.duplicate_targets.push(target.record_type);
            }
            continue;
        }

        let Some(key) = base_keys.get(target.record_type).copied() else {
            report.orphan_targets.push(target.record_type);
            continue;
        };
        if executable_target_forbidden(&key) || key.edition != RegistryEdition::M4 {
            report.forbidden_targets.push(key);
        }
        if key.activation == RegistryActivation::CompanionGated
            && target
                .cases_for("base", EvidenceKind::Refusal)
                .next()
                .is_none()
        {
            report.missing_refusal_cases.push(target.record_type);
        }
        if compiled
            .insert(target.record_type, target.clone())
            .is_some()
        {
            report.duplicate_targets.push(target.record_type);
        }
    }

    for expected in EXPECTED_SUPPORTING_CODECS {
        if !supporting.contains_key(expected) {
            report.missing_supporting_codecs.push(expected);
        }
    }

    for record_type in supporting.keys() {
        if compiled.contains_key(record_type) {
            report.duplicate_targets.push(record_type);
        }
    }

    let mut external = BTreeMap::new();
    for row in external_coverage {
        let expected = base_keys.get(row.record_type);
        let valid_owner = match row.record_type {
            "wcstate/v1" => row.owner == TargetOwner::CliLegacy && row.corpus == CLI_WCSTATE_CORPUS,
            _ => row.owner == TargetOwner::KernelLegacy && row.corpus == KERNEL_LEGACY_CORPUS,
        };
        if !valid_owner
            || !validation::ascii_text(row.record_type)
            || !validation::ascii_text(row.corpus)
            || !expected.is_some_and(requires_external_coverage)
        {
            report.invalid_external_coverage.push(row.record_type);
        }
        if external.insert(row.record_type, row.clone()).is_some() {
            report.invalid_external_coverage.push(row.record_type);
        }
    }

    for key in registry_keys {
        if requires_m4_target(key) && !compiled.contains_key(key.record_type) {
            report.missing_codecs.push(*key);
        }
        if requires_external_coverage(key) && !external.contains_key(key.record_type) {
            report.missing_external_coverage.push(*key);
        }
    }
    for key in registry_keys
        .iter()
        .filter(|key| requires_external_coverage(key))
    {
        let valid_row = external
            .get(key.record_type)
            .is_some_and(|row| match key.record_type {
                "wcstate/v1" => {
                    row.owner == TargetOwner::CliLegacy && row.corpus == CLI_WCSTATE_CORPUS
                }
                _ => row.owner == TargetOwner::KernelLegacy && row.corpus == KERNEL_LEGACY_CORPUS,
            });
        if !valid_row {
            report.missing_external_coverage.push(*key);
        }
    }

    for key in registry_keys {
        if key.variant == "base" || key.edition != RegistryEdition::M4 || !byte_carrier(key.carrier)
        {
            continue;
        }
        if !base_keys.contains_key(key.record_type) {
            continue;
        }
        let Some(target) = compiled.get(key.record_type) else {
            continue;
        };
        let polarity = match key.activation {
            RegistryActivation::Core | RegistryActivation::HistoricalVerify => {
                EvidenceKind::Positive
            }
            RegistryActivation::CompanionGated
            | RegistryActivation::InactiveRefused
            | RegistryActivation::ReservedRefused
            | RegistryActivation::UnallocatedRefused => EvidenceKind::Refusal,
        };
        if target.cases_for(key.variant, polarity).next().is_none() {
            report.missing_variant_cases.push(*key);
        }
    }

    sort_report(&mut report);
    if report.any() {
        Err(CorpusError::MissingCodec(Box::new(report)))
    } else {
        Ok(DecoderCorpus {
            targets: compiled,
            supporting,
            external,
        })
    }
}

fn case(
    id: &'static str,
    variant: &'static str,
    polarity: EvidenceKind,
    test_selector: &'static str,
) -> CorpusCase {
    CorpusCase {
        id,
        variant,
        polarity,
        producer: INDEPENDENT_WIRE_ENCODER,
        test_selector,
    }
}

fn positive(selector: &'static str) -> CorpusCase {
    case(
        "canonical-positive",
        "base",
        EvidenceKind::Positive,
        selector,
    )
}

fn refusal(id: &'static str, variant: &'static str, selector: &'static str) -> CorpusCase {
    case(id, variant, EvidenceKind::Refusal, selector)
}

#[doc(hidden)]
pub fn target(
    record_type: &'static str,
    fuzz_target: &'static str,
    positive_selector: &'static str,
) -> FuzzTarget {
    FuzzTarget {
        record_type,
        scope: TargetScope::RegistryRecord,
        owner: TargetOwner::ServerCore,
        fuzz_target,
        max_input_bytes: expected_max_input(record_type),
        allocation_multiplier: ALLOCATION_MULTIPLIER,
        cases: vec![positive(positive_selector)],
    }
}

fn gated_target(
    record_type: &'static str,
    fuzz_target: &'static str,
    positive_selector: &'static str,
    refusal_selector: &'static str,
) -> FuzzTarget {
    let mut target = target(record_type, fuzz_target, positive_selector);
    target.cases.push(refusal(
        "companion-admission-refusal",
        "base",
        refusal_selector,
    ));
    target
}

fn authority_target() -> FuzzTarget {
    let mut out = target(
        "authority-event/v1",
        "fuzz_decode_authority_event_v1",
        "authority_event::tests::every_body_type_positive_decodes",
    );
    for variant in [
        "0-authority-genesis",
        "1-identity-committed",
        "2-repo-accepted",
        "3-artifact-accepted",
        "4-policy-committed",
        "5-redaction-committed",
        "6-legal-hold-committed",
        "7-log-key-lifecycle",
        "8-repo-bound",
        "10-issuance-sealed",
        "11-root-activated",
        "12-stop-disposition",
    ] {
        out.cases.push(case(
            "canonical-positive",
            variant,
            EvidenceKind::Positive,
            "authority_event::tests::every_body_type_positive_decodes",
        ));
    }
    out.cases.push(case(
        "reserved-type-refusal",
        "9-multi-repo-batch",
        EvidenceKind::Refusal,
        "authority_event::tests::type_discriminant_is_closed_and_nine_is_reserved",
    ));
    out
}

fn capsule_target() -> FuzzTarget {
    let mut out = target(
        "capsule/v1",
        "fuzz_decode_capsule_v1",
        "capsule::tests::positive_decodes_manifest_and_twelve_sections",
    );
    out.cases.push(case(
        "canonical-positive",
        "kind-2-proof",
        EvidenceKind::Positive,
        "capsule::tests::positive_decodes_manifest_and_twelve_sections",
    ));
    out.cases.push(case(
        "other-kind-refusal",
        "other-kinds",
        EvidenceKind::Refusal,
        "capsule::tests::kind_other_than_two_is_invalid_at_its_last_byte",
    ));
    out
}

fn agentrun_target() -> FuzzTarget {
    let mut out = target(
        "agentrun/v1",
        "fuzz_decode_agentrun_v1",
        "agentrun::tests::positive_cases_roundtrip_byte_for_byte",
    );
    out.cases.push(case(
        "canonical-positive",
        "kind-3-observer-summary",
        EvidenceKind::Positive,
        "agentrun::tests::positive_cases_roundtrip_byte_for_byte",
    ));
    out.cases.push(case(
        "extended-kind-refusal",
        "extended-terminal",
        EvidenceKind::Refusal,
        "agentrun::tests::single_field_negatives_assert_the_exact_error_and_offset",
    ));
    out
}

/// The built-in bounded target inventory for every executable M4 base codec.
pub fn decoder_targets() -> Vec<FuzzTarget> {
    vec![
        authority_target(),
        target("envelope/v2", "fuzz_decode_envelope_v2", "envelope_v2::tests::positive_decodes_every_field"),
        target("logkeycert/v2", "fuzz_decode_logkeycert_v2", "logkeycert_v2::tests::positives_decode_every_field"),
        target("rootdigest/v2", "fuzz_decode_rootdigest_v2", "rootdigest_v2::tests::positives_and_layout"),
        target("checkpoint/v2", "fuzz_decode_checkpoint_v2", "checkpoint_v2::tests::positives_decode_every_field"),
        target("strict-witness/v1", "fuzz_decode_strict_witness_v1", "strict_witness::tests::positive_decodes_every_field"),
        target("identity/v2", "fuzz_decode_identity_v2", "identity_v2::tests::positives_decode_every_field"),
        target("approval/v2", "fuzz_decode_approval_v2", "approval_v2::tests::positives_decode_every_field"),
        target("delegation/v2", "fuzz_decode_delegation_v2", "delegation_v2::tests::positive_vector_decodes_and_reencodes_byte_for_byte"),
        target("delegation-revocation/v1", "fuzz_decode_delegation_revocation_v1", "delegation_revocation::tests::positive_vector_decodes_and_reencodes_byte_for_byte"),
        target("merge-record/v1", "fuzz_decode_merge_record_v1", "merge_record::tests::positive_vector_decodes_and_reencodes_byte_for_byte"),
        target("merge-conflict/v1", "fuzz_decode_merge_conflict_v1", "merge_conflict::tests::positive_vector_decodes_and_reencodes_byte_for_byte"),
        target("merge-resolution/v1", "fuzz_decode_merge_resolution_v1", "merge_resolution::tests::positive_vector_decodes_and_reencodes_byte_for_byte"),
        target("policy/v1", "fuzz_decode_policy_v1", "policy::tests::positive_case_roundtrips_and_installs"),
        target("policyreceipt/v1", "fuzz_decode_policyreceipt_v1", "policy_receipt::tests::positive_cases_roundtrip"),
        target("holdsubject/v1", "fuzz_decode_holdsubject_v1", "hold_subject::tests::positive_case_matches_the_design_offsets_and_roundtrips"),
        target("holdapproval/v1", "fuzz_decode_holdapproval_v1", "hold_approval::tests::positive_case_matches_the_design_offsets_and_roundtrips"),
        gated_target("review-verdict/v1", "fuzz_decode_review_verdict_v1", "review_verdict::tests::positive_cases_roundtrip", "review_verdict::tests::admission_refuses_everything_that_is_not_an_enabled_human_in_an_active_profile"),
        gated_target("checkstmt/v1", "fuzz_decode_checkstmt_v1", "check_stmt::tests::positive_cases_roundtrip", "check_stmt::tests::admission_needs_the_capability_an_active_profile_and_the_runner_purpose"),
        gated_target("evidencemanifest/v1", "fuzz_decode_evidencemanifest_v1", "evidence_manifest::tests::positive_cases_roundtrip", "evidence_manifest::tests::admission_is_companion_gated_for_active_and_inactive_profiles"),
        gated_target("rulemanifest/v1", "fuzz_decode_rulemanifest_v1", "rule_manifest::tests::positive_cases_roundtrip", "rule_manifest::tests::companion_gated_admission_always_refuses_even_an_empty_manifest"),
        gated_target("scanevidence/v1", "fuzz_decode_scanevidence_v1", "scan_evidence::tests::positive_cases_roundtrip", "scan_evidence::tests::companion_gated_admission_refuses_even_a_clean_record"),
        gated_target("release-manifest/v1", "fuzz_decode_release_manifest_v1", "release_manifest::tests::positive_cases_roundtrip", "release_manifest::tests::admission_is_off_until_the_capability_is_enabled_and_never_for_inactive_profiles"),
        target("repo-binding/v1", "fuzz_decode_repo_binding_v1", "repo_binding::tests::positive_vector_decodes_and_reencodes_byte_for_byte"),
        target("redaction/v1", "fuzz_decode_redaction_v1", "redaction::tests::positive_cases_roundtrip"),
        target("redacted/v1", "fuzz_decode_redacted_v1", "redacted::tests::positives_match_offsets_and_roundtrip"),
        target("legalhold/v1", "fuzz_decode_legalhold_v1", "legal_hold::tests::positive_cases_roundtrip"),
        gated_target("intent/v1", "fuzz_decode_intent_v1", "intent::tests::positive_cases_roundtrip", "intent::tests::companion_gated_admission_never_authorizes_any_text"),
        agentrun_target(),
        target("monitor-state/v1", "fuzz_decode_monitor_state_v1", "monitor_state::tests::positive_cases_roundtrip_byte_for_byte"),
        target("fork-evidence/v1", "fuzz_decode_fork_evidence_v1", "fork_evidence::tests::positive_case_decodes_and_reencodes_byte_for_byte"),
        target("http-request/v1", "fuzz_decode_http_request_v1", "http_request::tests::positive_vector_decodes_and_reencodes_byte_for_byte"),
        target("action/v2", "fuzz_decode_action_v2", "action_v2::tests::positive_roundtrips_and_sh_sits_at_offset_16"),
        target("land-receipt/v1", "fuzz_decode_land_receipt_v1", "land_receipt::tests::positive_decodes_every_field_and_header_is_168_bytes"),
        capsule_target(),
    ]
}

/// Supporting non-registry codecs included in the same bounded corpus.
pub fn supporting_targets() -> Vec<FuzzTarget> {
    vec![FuzzTarget {
        record_type: "e5-summary/blob",
        scope: TargetScope::SupportingCodec,
        owner: TargetOwner::ServerCore,
        fuzz_target: "fuzz_decode_e5_summary",
        max_input_bytes: RECORD_MAX_INPUT_BYTES,
        allocation_multiplier: ALLOCATION_MULTIPLIER,
        cases: vec![
            positive("e5_attachment::tests::kinds_roundtrip"),
            refusal(
                "malformed-summary-refusal",
                "base",
                "e5_attachment::tests::decode_negatives_have_exact_positions",
            ),
        ],
    }]
}

/// Explicit historical-v1 corpus ownership rows.
///
/// These rows are classification, not a claim that this crate revalidates the
/// kernel corpus. They prevent the M4 inventory from treating old decoders as
/// missing while keeping ownership out of the server-core trust boundary.
pub fn historical_external_coverage() -> Vec<ExternalCorpus> {
    [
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
        "gitcommit/v1",
        "gitsync/v1",
        "gitlink/v1",
    ]
    .into_iter()
    .map(|record_type| ExternalCorpus {
        record_type,
        owner: TargetOwner::KernelLegacy,
        corpus: KERNEL_LEGACY_CORPUS,
    })
    .chain(std::iter::once(ExternalCorpus {
        record_type: "wcstate/v1",
        owner: TargetOwner::CliLegacy,
        corpus: CLI_WCSTATE_CORPUS,
    }))
    .collect()
}

static M4_DECODER_CORPUS: LazyLock<Result<DecoderCorpus, CorpusError>> = LazyLock::new(|| {
    let keys = m4_registry_keys();
    let mut targets = decoder_targets();
    targets.extend(supporting_targets());
    compile_inventory(
        CORPUS_SCHEMA_VERSION,
        &keys,
        &targets,
        &historical_external_coverage(),
    )
});

/// Borrow the canonical decoder corpus inventory from the process-wide cache
/// without cloning its internal tables.
pub fn m4_decoder_corpus_ref() -> Result<&'static DecoderCorpus, &'static CorpusError> {
    M4_DECODER_CORPUS.as_ref()
}

/// Compile the canonical inventory for the executable conformance registry.
pub fn m4_decoder_corpus() -> Result<DecoderCorpus, CorpusError> {
    M4_DECODER_CORPUS.clone()
}
