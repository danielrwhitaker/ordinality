//! JSON adapter for the task 7.5 independent acceptance evidence checker.
//!
//! The adapter strictly parses one immutable packet and forwards exact facts to
//! the sans-I/O checker. It never executes acceptance tests, infers evidence
//! from process success, or authorizes a public release.

use std::path::Path;

use pqvcs_server_qualification::evidence_gate::FreezeTree;
use pqvcs_server_qualification::independent_acceptance::{
    evaluate_independent_acceptance, CorpusAcceptance, DesignChangeEvidence, GuidePublication,
    HeaderCoverage, IndependentAcceptancePacket, IndependentAcceptanceVerification,
    ModelReviewImpact, NativeHeaderRole, PlatformAcceptanceRun, PrerequisiteEvidence,
    PublisherFacts, ReleaseAbstention, ReopenAction, RequirementCoverage, TestDossier,
};
use serde_json::Value;

use crate::json_util::{
    array, boolean, count, object, parse_freeze, parse_host_platform, parse_producer,
    parse_vector_family, read_json_file, require_keys, shape, text,
};
use crate::AdapterError;

fn parse_header_role(value: &Value, path: &str) -> Result<NativeHeaderRole, AdapterError> {
    match text(value, path, "role")? {
        "native-a" => Ok(NativeHeaderRole::NativeA),
        "native-b" => Ok(NativeHeaderRole::NativeB),
        other => Err(shape(
            path,
            format!("unsupported native header role {other}"),
        )),
    }
}

fn parse_reopen_action(value: &Value, path: &str) -> Result<ReopenAction, AdapterError> {
    match text(value, path, "action")? {
        "not-affected" => Ok(ReopenAction::NotAffected),
        "reopened" => Ok(ReopenAction::Reopened),
        "revalidated" => Ok(ReopenAction::Revalidated),
        other => Err(shape(path, format!("unsupported reopen action {other}"))),
    }
}

fn parse_publisher<'a>(value: &'a Value, path: &str) -> Result<PublisherFacts<'a>, AdapterError> {
    require_keys(
        value,
        path,
        &[
            "identity",
            "key_id_sha256",
            "human_verified",
            "independence_verified",
        ],
    )?;
    Ok(PublisherFacts {
        identity: text(value, path, "identity")?,
        key_id_sha256: text(value, path, "key_id_sha256")?,
        human_verified: boolean(value, path, "human_verified")?,
        independence_verified: boolean(value, path, "independence_verified")?,
    })
}

fn parse_guide<'a>(value: &'a Value, path: &str) -> Result<GuidePublication<'a>, AdapterError> {
    require_keys(
        value,
        path,
        &[
            "schema_version",
            "freeze",
            "artifact_sha256",
            "publisher",
            "audience",
            "distribution",
            "sections",
            "immutable_artifact_verified",
            "exact_scope_verified",
            "no_public_release_action_verified",
        ],
    )?;
    let freeze = object(value, path, "freeze")?;
    let publisher = object(value, path, "publisher")?;
    let sections = array(value, path, "sections")?
        .iter()
        .enumerate()
        .map(|(index, section)| {
            section.as_str().ok_or_else(|| {
                shape(
                    &format!("{path}.sections[{index}]"),
                    "expected string section identifier",
                )
            })
        })
        .collect::<Result<Vec<_>, _>>()?;
    Ok(GuidePublication {
        schema_version: text(value, path, "schema_version")?,
        freeze: parse_freeze(freeze, &format!("{path}.freeze"))?,
        artifact_sha256: text(value, path, "artifact_sha256")?,
        publisher: parse_publisher(publisher, &format!("{path}.publisher"))?,
        audience: text(value, path, "audience")?,
        distribution: text(value, path, "distribution")?,
        sections,
        immutable_artifact_verified: boolean(value, path, "immutable_artifact_verified")?,
        exact_scope_verified: boolean(value, path, "exact_scope_verified")?,
        no_public_release_action_verified: boolean(
            value,
            path,
            "no_public_release_action_verified",
        )?,
    })
}

fn parse_requirement<'a>(
    value: &'a Value,
    path: &str,
) -> Result<RequirementCoverage<'a>, AdapterError> {
    require_keys(
        value,
        path,
        &[
            "requirement",
            "positive_cases",
            "intended_mutant_cases",
            "exact_error_positions",
            "unchanged_state_checks",
            "artifact_sha256",
        ],
    )?;
    Ok(RequirementCoverage {
        requirement: text(value, path, "requirement")?,
        positive_cases: count(value, path, "positive_cases")?,
        intended_mutant_cases: count(value, path, "intended_mutant_cases")?,
        exact_error_positions: count(value, path, "exact_error_positions")?,
        unchanged_state_checks: count(value, path, "unchanged_state_checks")?,
        artifact_sha256: text(value, path, "artifact_sha256")?,
    })
}

fn parse_dossier<'a>(value: &'a Value, path: &str) -> Result<TestDossier<'a>, AdapterError> {
    require_keys(
        value,
        path,
        &[
            "schema_version",
            "freeze",
            "artifact_sha256",
            "publisher",
            "audience",
            "distribution",
            "immutable_artifact_verified",
            "exact_scope_verified",
            "requirements",
        ],
    )?;
    let freeze = object(value, path, "freeze")?;
    let publisher = object(value, path, "publisher")?;
    let mut requirements = Vec::new();
    for (index, row) in array(value, path, "requirements")?.iter().enumerate() {
        requirements.push(parse_requirement(
            row,
            &format!("{path}.requirements[{index}]"),
        )?);
    }
    Ok(TestDossier {
        schema_version: text(value, path, "schema_version")?,
        freeze: parse_freeze(freeze, &format!("{path}.freeze"))?,
        artifact_sha256: text(value, path, "artifact_sha256")?,
        publisher: parse_publisher(publisher, &format!("{path}.publisher"))?,
        audience: text(value, path, "audience")?,
        distribution: text(value, path, "distribution")?,
        immutable_artifact_verified: boolean(value, path, "immutable_artifact_verified")?,
        exact_scope_verified: boolean(value, path, "exact_scope_verified")?,
        requirements,
    })
}

fn parse_header_row<'a>(value: &'a Value, path: &str) -> Result<HeaderCoverage<'a>, AdapterError> {
    require_keys(
        value,
        path,
        &[
            "role",
            "positive_cases",
            "negative_cases",
            "cross_role_refusals",
            "crc_cases",
            "artifact_sha256",
        ],
    )?;
    Ok(HeaderCoverage {
        role: parse_header_role(value, path)?,
        positive_cases: count(value, path, "positive_cases")?,
        negative_cases: count(value, path, "negative_cases")?,
        cross_role_refusals: count(value, path, "cross_role_refusals")?,
        crc_cases: count(value, path, "crc_cases")?,
        artifact_sha256: text(value, path, "artifact_sha256")?,
    })
}

fn parse_corpus<'a>(value: &'a Value, path: &str) -> Result<CorpusAcceptance<'a>, AdapterError> {
    require_keys(
        value,
        path,
        &[
            "schema_version",
            "freeze",
            "artifact_sha256",
            "conformance_manifest_sha256",
            "registry_validation_sha256",
            "corpus_sha256",
            "mutation_manifest_sha256",
            "exact_command_sha256",
            "key_references_sha256",
            "polarity_check_sha256",
            "df09_report_sha256",
            "generator_script",
            "selected_header",
            "producer",
            "positive_cases",
            "negative_cases",
            "mutation_manifest_rows",
            "registry_rows",
            "supported_tags",
            "vector_families",
            "header_rows",
            "registry_manifest_validated",
            "mutation_manifest_complete",
            "byte_lengths_complete",
            "error_positions_complete",
            "independent_polarity_check",
            "df09_verified",
        ],
    )?;
    let freeze = object(value, path, "freeze")?;
    let producer = object(value, path, "producer")?;
    let mut vector_families = Vec::new();
    for (index, row) in array(value, path, "vector_families")?.iter().enumerate() {
        vector_families.push(parse_vector_family(
            row,
            &format!("{path}.vector_families[{index}]"),
        )?);
    }
    let mut header_rows = Vec::new();
    for (index, row) in array(value, path, "header_rows")?.iter().enumerate() {
        header_rows.push(parse_header_row(
            row,
            &format!("{path}.header_rows[{index}]"),
        )?);
    }
    Ok(CorpusAcceptance {
        schema_version: text(value, path, "schema_version")?,
        freeze: parse_freeze(freeze, &format!("{path}.freeze"))?,
        artifact_sha256: text(value, path, "artifact_sha256")?,
        conformance_manifest_sha256: text(value, path, "conformance_manifest_sha256")?,
        registry_validation_sha256: text(value, path, "registry_validation_sha256")?,
        corpus_sha256: text(value, path, "corpus_sha256")?,
        mutation_manifest_sha256: text(value, path, "mutation_manifest_sha256")?,
        exact_command_sha256: text(value, path, "exact_command_sha256")?,
        key_references_sha256: text(value, path, "key_references_sha256")?,
        polarity_check_sha256: text(value, path, "polarity_check_sha256")?,
        df09_report_sha256: text(value, path, "df09_report_sha256")?,
        generator_script: text(value, path, "generator_script")?,
        selected_header: text(value, path, "selected_header")?,
        producer: parse_producer(producer, &format!("{path}.producer"))?,
        positive_cases: count(value, path, "positive_cases")?,
        negative_cases: count(value, path, "negative_cases")?,
        mutation_manifest_rows: count(value, path, "mutation_manifest_rows")?,
        registry_rows: count(value, path, "registry_rows")?,
        supported_tags: count(value, path, "supported_tags")?,
        vector_families,
        header_rows,
        registry_manifest_validated: boolean(value, path, "registry_manifest_validated")?,
        mutation_manifest_complete: boolean(value, path, "mutation_manifest_complete")?,
        byte_lengths_complete: boolean(value, path, "byte_lengths_complete")?,
        error_positions_complete: boolean(value, path, "error_positions_complete")?,
        independent_polarity_check: boolean(value, path, "independent_polarity_check")?,
        df09_verified: boolean(value, path, "df09_verified")?,
    })
}

fn parse_prerequisite<'a>(
    value: &'a Value,
    path: &str,
) -> Result<PrerequisiteEvidence<'a>, AdapterError> {
    require_keys(
        value,
        path,
        &[
            "task",
            "freeze",
            "artifact_sha256",
            "permit_or_report_sha256",
            "positive_cases",
            "intended_mutant_cases",
            "exact_error_positions",
            "unchanged_state_verified",
        ],
    )?;
    let freeze = object(value, path, "freeze")?;
    Ok(PrerequisiteEvidence {
        task: text(value, path, "task")?,
        freeze: parse_freeze(freeze, &format!("{path}.freeze"))?,
        artifact_sha256: text(value, path, "artifact_sha256")?,
        permit_or_report_sha256: text(value, path, "permit_or_report_sha256")?,
        positive_cases: count(value, path, "positive_cases")?,
        intended_mutant_cases: count(value, path, "intended_mutant_cases")?,
        exact_error_positions: count(value, path, "exact_error_positions")?,
        unchanged_state_verified: boolean(value, path, "unchanged_state_verified")?,
    })
}

fn parse_platform_run<'a>(
    value: &'a Value,
    path: &str,
) -> Result<PlatformAcceptanceRun<'a>, AdapterError> {
    require_keys(
        value,
        path,
        &[
            "schema_version",
            "freeze",
            "platform",
            "artifact_sha256",
            "guide_sha256",
            "dossier_sha256",
            "corpus_sha256",
            "runner",
            "positive_cases",
            "intended_mutant_cases",
            "exact_error_positions",
            "unchanged_state_checks",
            "list_execute_compare_exact",
            "production_adapter_absent_verified",
        ],
    )?;
    let freeze = object(value, path, "freeze")?;
    let runner = object(value, path, "runner")?;
    Ok(PlatformAcceptanceRun {
        schema_version: text(value, path, "schema_version")?,
        freeze: parse_freeze(freeze, &format!("{path}.freeze"))?,
        platform: parse_host_platform(value, path)?,
        artifact_sha256: text(value, path, "artifact_sha256")?,
        guide_sha256: text(value, path, "guide_sha256")?,
        dossier_sha256: text(value, path, "dossier_sha256")?,
        corpus_sha256: text(value, path, "corpus_sha256")?,
        runner: parse_publisher(runner, &format!("{path}.runner"))?,
        positive_cases: count(value, path, "positive_cases")?,
        intended_mutant_cases: count(value, path, "intended_mutant_cases")?,
        exact_error_positions: count(value, path, "exact_error_positions")?,
        unchanged_state_checks: count(value, path, "unchanged_state_checks")?,
        list_execute_compare_exact: boolean(value, path, "list_execute_compare_exact")?,
        production_adapter_absent_verified: boolean(
            value,
            path,
            "production_adapter_absent_verified",
        )?,
    })
}

fn parse_impact_row<'a>(
    value: &'a Value,
    path: &str,
) -> Result<ModelReviewImpact<'a>, AdapterError> {
    require_keys(
        value,
        path,
        &[
            "artifact",
            "affected",
            "action",
            "artifact_sha256",
            "evidence_sha256",
            "reviewer",
        ],
    )?;
    let reviewer = object(value, path, "reviewer")?;
    Ok(ModelReviewImpact {
        artifact: text(value, path, "artifact")?,
        affected: boolean(value, path, "affected")?,
        action: parse_reopen_action(value, path)?,
        artifact_sha256: text(value, path, "artifact_sha256")?,
        evidence_sha256: text(value, path, "evidence_sha256")?,
        reviewer: parse_publisher(reviewer, &format!("{path}.reviewer"))?,
    })
}

fn parse_design_change<'a>(
    value: &'a Value,
    path: &str,
) -> Result<DesignChangeEvidence<'a>, AdapterError> {
    require_keys(
        value,
        path,
        &[
            "schema_version",
            "freeze",
            "approved_requirements_sha256",
            "approved_design_sha256",
            "approved_tasks_sha256",
            "current_requirements_sha256",
            "current_design_sha256",
            "current_tasks_sha256",
            "impact_assessment_sha256",
            "design_changed",
            "impact_rows",
            "unchanged_scope_verified",
            "stale_evidence_invalidated",
        ],
    )?;
    let freeze = object(value, path, "freeze")?;
    let mut impact_rows = Vec::new();
    for (index, row) in array(value, path, "impact_rows")?.iter().enumerate() {
        impact_rows.push(parse_impact_row(
            row,
            &format!("{path}.impact_rows[{index}]"),
        )?);
    }
    Ok(DesignChangeEvidence {
        schema_version: text(value, path, "schema_version")?,
        freeze: parse_freeze(freeze, &format!("{path}.freeze"))?,
        approved_requirements_sha256: text(value, path, "approved_requirements_sha256")?,
        approved_design_sha256: text(value, path, "approved_design_sha256")?,
        approved_tasks_sha256: text(value, path, "approved_tasks_sha256")?,
        current_requirements_sha256: text(value, path, "current_requirements_sha256")?,
        current_design_sha256: text(value, path, "current_design_sha256")?,
        current_tasks_sha256: text(value, path, "current_tasks_sha256")?,
        impact_assessment_sha256: text(value, path, "impact_assessment_sha256")?,
        design_changed: boolean(value, path, "design_changed")?,
        impact_rows,
        unchanged_scope_verified: boolean(value, path, "unchanged_scope_verified")?,
        stale_evidence_invalidated: boolean(value, path, "stale_evidence_invalidated")?,
    })
}

fn parse_abstention<'a>(
    value: &'a Value,
    path: &str,
) -> Result<ReleaseAbstention<'a>, AdapterError> {
    require_keys(
        value,
        path,
        &[
            "schema_version",
            "freeze",
            "artifact_sha256",
            "publication_rights",
            "distribution",
            "public_release_action",
            "public_artifact_count",
            "no_public_release_action_verified",
            "release_gate_not_invoked_verified",
        ],
    )?;
    let freeze = object(value, path, "freeze")?;
    Ok(ReleaseAbstention {
        schema_version: text(value, path, "schema_version")?,
        freeze: parse_freeze(freeze, &format!("{path}.freeze"))?,
        artifact_sha256: text(value, path, "artifact_sha256")?,
        publication_rights: text(value, path, "publication_rights")?,
        distribution: text(value, path, "distribution")?,
        public_release_action: text(value, path, "public_release_action")?,
        public_artifact_count: count(value, path, "public_artifact_count")?,
        no_public_release_action_verified: boolean(
            value,
            path,
            "no_public_release_action_verified",
        )?,
        release_gate_not_invoked_verified: boolean(
            value,
            path,
            "release_gate_not_invoked_verified",
        )?,
    })
}

fn parse_packet<'a>(value: &'a Value) -> Result<IndependentAcceptancePacket<'a>, AdapterError> {
    let path = "independent_acceptance_packet";
    require_keys(
        value,
        path,
        &[
            "schema_version",
            "freeze",
            "evidence_manifest_sha256",
            "guide",
            "dossier",
            "corpus",
            "prerequisites",
            "platforms",
            "design_change",
            "release_abstention",
        ],
    )?;
    let freeze = object(value, path, "freeze")?;
    let guide = object(value, path, "guide")?;
    let dossier = object(value, path, "dossier")?;
    let corpus = object(value, path, "corpus")?;
    let design_change = object(value, path, "design_change")?;
    let release_abstention = object(value, path, "release_abstention")?;
    let mut prerequisites = Vec::new();
    for (index, row) in array(value, path, "prerequisites")?.iter().enumerate() {
        prerequisites.push(parse_prerequisite(
            row,
            &format!("{path}.prerequisites[{index}]"),
        )?);
    }
    let mut platforms = Vec::new();
    for (index, row) in array(value, path, "platforms")?.iter().enumerate() {
        platforms.push(parse_platform_run(
            row,
            &format!("{path}.platforms[{index}]"),
        )?);
    }
    Ok(IndependentAcceptancePacket {
        schema_version: text(value, path, "schema_version")?,
        freeze: parse_freeze(freeze, &format!("{path}.freeze"))?,
        evidence_manifest_sha256: text(value, path, "evidence_manifest_sha256")?,
        guide: parse_guide(guide, &format!("{path}.guide"))?,
        dossier: parse_dossier(dossier, &format!("{path}.dossier"))?,
        corpus: parse_corpus(corpus, &format!("{path}.corpus"))?,
        prerequisites,
        platforms,
        design_change: parse_design_change(design_change, &format!("{path}.design_change"))?,
        release_abstention: parse_abstention(
            release_abstention,
            &format!("{path}.release_abstention"),
        )?,
    })
}

/// Parses and evaluates one immutable independent acceptance packet against
/// exact externally supplied freeze object IDs.
pub fn verify_independent_acceptance_packet(
    path: &Path,
    commit: &str,
    tree: &str,
) -> Result<IndependentAcceptanceVerification, AdapterError> {
    let value = read_json_file(path)?;
    let packet = parse_packet(&value)?;
    evaluate_independent_acceptance(FreezeTree { commit, tree }, &packet)
        .map_err(AdapterError::IndependentAcceptance)
}

#[cfg(test)]
mod tests {
    use super::*;
    use pqvcs_server_qualification::conformance_index::{
        m4_conformance_manifest, FD15_GENERATOR_IDENTITY, FD15_GENERATOR_SHA256,
        FD15_GENERATOR_VERSION, FD15_INPUTS_SHA256,
    };
    use pqvcs_server_qualification::contract_vector_checkpoint::{
        REQUIRED_GENERATOR_SCRIPT, REQUIRED_VECTOR_FAMILIES, SELECTED_HEADER,
    };
    use pqvcs_server_qualification::decoder_corpus::m4_decoder_corpus;
    use pqvcs_server_qualification::independent_acceptance::{
        ACCEPTANCE_PACKET_SCHEMA, CORPUS_ACCEPTANCE_SCHEMA, DESIGN_CHANGE_SCHEMA,
        GUIDE_PUBLICATION_SCHEMA, PLATFORM_RUN_SCHEMA, PRIVATE_DISTRIBUTION,
        PUBLICATION_RIGHTS_NONE_IMPLIED, PUBLIC_RELEASE_ACTION_NONE, RELEASE_ABSTENTION_SCHEMA,
        REQUIRED_AUDIENCE, REQUIRED_GUIDE_SECTIONS, REQUIRED_IMPACT_ARTIFACTS,
        REQUIRED_PREREQUISITE_TASKS, REQUIRED_REQUIREMENTS, TEST_DOSSIER_SCHEMA,
    };
    use serde_json::json;
    use std::fs;

    const A40: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    const B40: &str = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";

    fn hex64(fill: char) -> String {
        fill.to_string().repeat(64)
    }

    fn publisher(identity: &str) -> Value {
        json!({
            "identity": identity,
            "key_id_sha256": hex64('0'),
            "human_verified": true,
            "independence_verified": true
        })
    }

    fn freeze() -> Value {
        json!({"commit": A40, "tree": B40})
    }

    fn vector_families() -> Value {
        Value::Array(
            REQUIRED_VECTOR_FAMILIES
                .iter()
                .map(|family| {
                    json!({
                        "family": family,
                        "positive_cases": 2,
                        "negative_cases": 3,
                        "single_field_mutations": 2,
                        "valid_prefix_truncations": 1,
                        "artifact_sha256": hex64('1')
                    })
                })
                .collect(),
        )
    }

    fn corpus() -> Value {
        json!({
            "schema_version": CORPUS_ACCEPTANCE_SCHEMA,
            "freeze": freeze(),
            "artifact_sha256": hex64('a'),
            "conformance_manifest_sha256": hex64('b'),
            "registry_validation_sha256": hex64('c'),
            "corpus_sha256": hex64('d'),
            "mutation_manifest_sha256": hex64('e'),
            "exact_command_sha256": hex64('9'),
            "key_references_sha256": hex64('8'),
            "polarity_check_sha256": hex64('f'),
            "df09_report_sha256": hex64('0'),
            "generator_script": REQUIRED_GENERATOR_SCRIPT,
            "selected_header": SELECTED_HEADER,
            "producer": {
                "identity": FD15_GENERATOR_IDENTITY,
                "version": FD15_GENERATOR_VERSION,
                "implementation_sha256": FD15_GENERATOR_SHA256,
                "input_manifest_sha256": FD15_INPUTS_SHA256,
                "independence_verified": true,
                "no_production_parser_reuse_verified": true,
                "no_production_encoder_reuse_verified": true
            },
            "positive_cases": 24,
            "negative_cases": 36,
            "mutation_manifest_rows": 36,
            "registry_rows": m4_conformance_manifest().unwrap().rows().count(),
            "supported_tags": m4_decoder_corpus().unwrap().targets().count(),
            "vector_families": vector_families(),
            "header_rows": [
                {"role":"native-a","positive_cases":2,"negative_cases":2,"cross_role_refusals":1,"crc_cases":1,"artifact_sha256":hex64('5')},
                {"role":"native-b","positive_cases":2,"negative_cases":2,"cross_role_refusals":1,"crc_cases":1,"artifact_sha256":hex64('6')}
            ],
            "registry_manifest_validated": true,
            "mutation_manifest_complete": true,
            "byte_lengths_complete": true,
            "error_positions_complete": true,
            "independent_polarity_check": true,
            "df09_verified": true
        })
    }

    fn dossier() -> Value {
        json!({
            "schema_version": TEST_DOSSIER_SCHEMA,
            "freeze": freeze(),
            "artifact_sha256": hex64('7'),
            "publisher": publisher("independent-test-dossier-author"),
            "audience": REQUIRED_AUDIENCE,
            "distribution": PRIVATE_DISTRIBUTION,
            "immutable_artifact_verified": true,
            "exact_scope_verified": true,
            "requirements": REQUIRED_REQUIREMENTS.iter().map(|requirement| json!({
                "requirement": requirement,
                "positive_cases": 2,
                "intended_mutant_cases": 1,
                "exact_error_positions": 1,
                "unchanged_state_checks": 1,
                "artifact_sha256": hex64('8')
            })).collect::<Vec<_>>()
        })
    }

    fn platform(platform: &str, artifact: char) -> Value {
        json!({
            "schema_version": PLATFORM_RUN_SCHEMA,
            "freeze": freeze(),
            "platform": platform,
            "artifact_sha256": hex64(artifact),
            "guide_sha256": hex64('c'),
            "dossier_sha256": hex64('7'),
            "corpus_sha256": hex64('d'),
            "runner": publisher(format!("{platform}-independent-runner").as_str()),
            "positive_cases": 6,
            "intended_mutant_cases": 3,
            "exact_error_positions": 3,
            "unchanged_state_checks": 3,
            "list_execute_compare_exact": true,
            "production_adapter_absent_verified": true
        })
    }

    fn valid_packet() -> Value {
        json!({
            "schema_version": ACCEPTANCE_PACKET_SCHEMA,
            "freeze": freeze(),
            "evidence_manifest_sha256": hex64('1'),
            "guide": {
                "schema_version": GUIDE_PUBLICATION_SCHEMA,
                "freeze": freeze(),
                "artifact_sha256": hex64('c'),
                "publisher": publisher("independent-acceptance-publisher"),
                "audience": REQUIRED_AUDIENCE,
                "distribution": PRIVATE_DISTRIBUTION,
                "sections": REQUIRED_GUIDE_SECTIONS,
                "immutable_artifact_verified": true,
                "exact_scope_verified": true,
                "no_public_release_action_verified": true
            },
            "dossier": dossier(),
            "corpus": corpus(),
            "prerequisites": REQUIRED_PREREQUISITE_TASKS.iter().map(|task| json!({
                "task": task,
                "freeze": freeze(),
                "artifact_sha256": hex64('a'),
                "permit_or_report_sha256": hex64('b'),
                "positive_cases": 2,
                "intended_mutant_cases": 1,
                "exact_error_positions": 1,
                "unchanged_state_verified": true
            })).collect::<Vec<_>>(),
            "platforms": [platform("linux", '2'), platform("windows", '3')],
            "design_change": {
                "schema_version": DESIGN_CHANGE_SCHEMA,
                "freeze": freeze(),
                "approved_requirements_sha256": hex64('c'),
                "approved_design_sha256": hex64('c'),
                "approved_tasks_sha256": hex64('c'),
                "current_requirements_sha256": hex64('c'),
                "current_design_sha256": hex64('c'),
                "current_tasks_sha256": hex64('c'),
                "impact_assessment_sha256": hex64('f'),
                "design_changed": false,
                "impact_rows": REQUIRED_IMPACT_ARTIFACTS.iter().map(|artifact| json!({
                    "artifact": artifact,
                    "affected": false,
                    "action": "not-affected",
                    "artifact_sha256": hex64('c'),
                    "evidence_sha256": hex64('d'),
                    "reviewer": publisher("design-impact-reviewer")
                })).collect::<Vec<_>>(),
                "unchanged_scope_verified": true,
                "stale_evidence_invalidated": false
            },
            "release_abstention": {
                "schema_version": RELEASE_ABSTENTION_SCHEMA,
                "freeze": freeze(),
                "artifact_sha256": hex64('4'),
                "publication_rights": PUBLICATION_RIGHTS_NONE_IMPLIED,
                "distribution": PRIVATE_DISTRIBUTION,
                "public_release_action": PUBLIC_RELEASE_ACTION_NONE,
                "public_artifact_count": 0,
                "no_public_release_action_verified": true,
                "release_gate_not_invoked_verified": true
            }
        })
    }

    fn verify_json(packet: &Value) -> Result<IndependentAcceptanceVerification, AdapterError> {
        static NEXT_FILE: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
        let unique = NEXT_FILE.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!(
            "pqvcs-independent-acceptance-adapter-test-{}-{unique}.json",
            std::process::id()
        ));
        fs::write(
            &path,
            serde_json::to_vec(packet).expect("test packet serializes"),
        )
        .expect("test packet writes");
        let result = verify_independent_acceptance_packet(&path, A40, B40);
        let _ = fs::remove_file(&path);
        result
    }

    #[test]
    fn strict_packet_positive_closes_private_acceptance() {
        let report = verify_json(&valid_packet()).expect("valid strict packet");
        assert_eq!(report.requirements, 6);
        assert_eq!(report.vector_families, 12);
        assert_eq!(report.platform_runs, 2);
    }

    #[test]
    fn unknown_packet_field_is_rejected_before_gate_evaluation() {
        let mut packet = valid_packet();
        packet
            .as_object_mut()
            .expect("packet object")
            .insert("process_success".to_string(), Value::Bool(true));
        let error = verify_json(&packet).expect_err("unknown fields are not evidence");
        assert!(matches!(error, AdapterError::Shape(_)));
        assert!(error
            .to_string()
            .contains("unexpected field process_success"));
    }

    #[test]
    fn mutant_packet_surfaces_exact_core_refusal() {
        let mut packet = valid_packet();
        packet["release_abstention"]["public_release_action"] =
            Value::String("candidate-published".to_string());
        let error = verify_json(&packet).expect_err("public release action refuses");
        assert!(matches!(
            error,
            AdapterError::IndependentAcceptance(
                pqvcs_server_qualification::independent_acceptance::IndependentAcceptanceError::Incomplete(
                    _
                )
            )
        ));
        assert!(error
            .to_string()
            .contains("ERR_INDEPENDENT_ACCEPTANCE_INCOMPLETE"));
    }
}
