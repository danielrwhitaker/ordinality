#!/usr/bin/env python3
"""Canonical Draft 2020-12 JSON Schema fixture builders for artifact schema tests."""

from __future__ import annotations

from typing import Any

COMMIT = "0123456789abcdef0123456789abcdef01234567"
TREE = "89abcdef0123456789abcdef0123456789abcdef"


def sha64(ch: str) -> str:
    return ch * 64


def freeze() -> dict[str, str]:
    return {"commit": COMMIT, "tree": TREE}


def build_platform_artifact(platform: str = "linux") -> dict[str, Any]:
    lanes = [
        {
            "lane": lane_name,
            "listed": 3,
            "executed": 3,
            "passed": 3,
            "comparison": "exact-pass",
            "artifact_sha256": sha64("a"),
        }
        for lane_name in (
            "inventory",
            "default",
            "no-default-backend",
            "e5",
            "fault-injection",
            "production-refusals",
        )
    ]
    return {
        "schema_version": "m4-evidence-gate-platform/v1",
        "platform": platform,
        "freeze": freeze(),
        "lanes": lanes,
        "fault_feature_lint": {
            "command": "cargo clippy --locked -p pqvcs-cli --all-targets --features fault-injection -- -D warnings",
            "exit_code": 0,
            "artifact_sha256": sha64("a"),
        },
        "production_negative_capability": {
            "feature_refusals": 1,
            "startup_refusals": 1,
            "artifact_sha256": sha64("a"),
        },
        "fuzz_targets": [
            {
                "target": "fuzz_decode_envelope",
                "compiled": True,
                "smoke_cases": 1,
                "artifact_sha256": sha64("a"),
            }
        ],
        "mutation_archive": {
            "schema_version": "m4-mutation-outcomes/v1",
            "archive_sha256": sha64("a"),
            "outcomes": [
                {
                    "case_id": "e5/mutant-001",
                    "detected": True,
                    "artifact_sha256": sha64("a"),
                }
            ],
        },
    }


def build_producer() -> dict[str, Any]:
    return {
        "identity": "fd15-independent-generator",
        "version": "1.0.0",
        "implementation_sha256": sha64("1"),
        "input_manifest_sha256": sha64("2"),
        "independence_verified": True,
        "no_production_parser_reuse_verified": True,
        "no_production_encoder_reuse_verified": True,
    }


VECTOR_FAMILIES = (
    "hdr-a-hwm-h48-h64",
    "authority-event-v1",
    "genesis-container",
    "logkeycert-rootdigest",
    "strict-hss",
    "envelope-action",
    "merge-triples",
    "land-receipt-issuance-seal",
    "stop-floor-intake-contexts",
    "monitor-fork-evidence",
    "reserved-names-capsule",
    "locator",
)


def build_contract_vector_packet() -> dict[str, Any]:
    return {
        "schema_version": "m4-contract-vector-checkpoint/v1",
        "freeze": freeze(),
        "conformance": {
            "schema_version": "m4-contract-conformance-evidence/v1",
            "freeze": freeze(),
            "artifact_sha256": sha64("a"),
            "registry_schema_version": "m4-conformance-index/v1",
            "registry_rows": 40,
            "supported_tags": 35,
            "canonical_errors": 17,
            "feature_floors": 2,
            "positive_vector_hashes": 46,
            "negative_mutations": 90,
            "producer": build_producer(),
        },
        "corpus": {
            "schema_version": "m4-fd15-corpus-evidence/v1",
            "freeze": freeze(),
            "artifact_sha256": sha64("a"),
            "ballot": "1A",
            "header": "native-a",
            "header_hex": "50515643534c000100000000cb027352",
            "operational_contexts": [
                "ord/ticket/1\u0000",
                "ord/intake/1\u0000",
                "ord/floor/1\u0000",
                "ord/floor-read/1\u0000",
                "ord/f3-ack/1\u0000",
                "ord/copy/1\u0000",
                "ord/auth/1\u0000",
            ],
            "generator_command": "python3 encode_vectors.py",
            "output_sha256": sha64("a"),
            "corpus_sha256": sha64("a"),
            "mutation_manifest_sha256": sha64("a"),
            "polarity_check_sha256": sha64("a"),
            "generator": build_producer(),
            "key_references": 3,
            "positive_cases": 46,
            "negative_cases": 90,
            "reserved_name_refusals": 11,
            "unallocated_name_refusals": 3,
            "record_coverage": [
                {
                    "record_type": "authority-event-v1",
                    "positive_cases": 1,
                    "negative_cases": 2,
                    "single_field_mutations": 1,
                    "valid_prefix_truncations": 1,
                    "artifact_sha256": sha64("a"),
                }
            ],
            "family_coverage": [
                {
                    "family": fam,
                    "positive_cases": 1,
                    "negative_cases": 2,
                    "single_field_mutations": 1,
                    "valid_prefix_truncations": 1,
                    "artifact_sha256": sha64("a"),
                }
                for fam in VECTOR_FAMILIES
            ],
        },
        "supply_chain": {
            "schema_version": "m4-supply-chain-evidence/v1",
            "freeze": freeze(),
            "build_firewall_report_sha256": sha64("a"),
            "qualification_report_sha256": sha64("a"),
            "provenance_attestation_sha256": sha64("a"),
            "sbom_sha256": sha64("a"),
            "cargo_deny_report_sha256": sha64("a"),
            "cargo_vet_report_sha256": sha64("a"),
            "offline_source_archive_sha256": sha64("a"),
            "cargo_lock_sha256": sha64("a"),
            "approved_graph_sha256": sha64("a"),
            "registry_packages": 100,
            "workspace_packages": 10,
            "crypto_provider": "aws-lc-rs",
            "crypto_provider_version": "1.19.0",
            "crypto_sys": "aws-lc-sys",
            "crypto_sys_version": "0.47.0",
            "crypto_provider_count": 1,
            "test_signer_free_release_dag": True,
            "substitute_source_negative_detected": True,
            "comparison": "exact-pass",
        },
        "windows_repro": {
            "schema_version": "m4-windows-repro-evidence/v1",
            "freeze": freeze(),
            "platform": "windows",
            "left_environment": "runner-windows-a",
            "right_environment": "runner-windows-b",
            "left_record_sha256": sha64("a"),
            "right_record_sha256": sha64("b"),
            "report_sha256": sha64("a"),
            "artifact_count": 2,
            "comparison": "exact-pass",
            "source_date_epoch_pinned": True,
            "brepro_used": True,
            "path_remapping_used": True,
            "toolchain_inputs_match": True,
            "artifact_digests_match": True,
        },
        "error_matrix": {
            "schema_version": "m4-error-position-matrix/v1",
            "freeze": freeze(),
            "artifact_sha256": sha64("a"),
            "position_rule": "fd15-checker/3.1a",
            "rows": [
                {
                    "case_id": "negative-000",
                    "error": "Truncated",
                    "field": "tag",
                    "offset": 1,
                    "artifact_sha256": sha64("a"),
                },
                {
                    "case_id": "negative-001",
                    "error": "RunAlreadyConsumed",
                    "field": "tag",
                    "offset": None,
                    "artifact_sha256": sha64("a"),
                },
                {
                    "case_id": "negative-002",
                    "error": "Incomplete",
                    "field": "tag",
                    "offset": None,
                    "artifact_sha256": sha64("a"),
                },
            ],
        },
        "split_review": {
            "schema_version": "m4-producer-consumer-split-review/v1",
            "freeze": freeze(),
            "reviewer_identity": "human-split-reviewer",
            "reviewer_key_id": sha64("a"),
            "producer_identity": "fd15-independent-generator",
            "consumer_identity": "pqvcs-rust-consumer",
            "artifact_sha256": sha64("a"),
            "decision": "approved",
            "reviewed_cases": 136,
            "human_reviewer_verified": True,
            "exact_scope_verified": True,
            "independent_of_producer": True,
            "independent_of_consumer": True,
            "production_parser_reuse_absent": True,
            "production_encoder_reuse_absent": True,
        },
    }


def build_final_unresolved_items_packet() -> dict[str, Any]:
    prereq_tasks = ("0.5", "0.6", "6.11", "7.5", "8.1", "8.2", "8.3", "8.4")
    return {
        "schema_version": "m4-final-unresolved-items-packet/v1",
        "freeze": freeze(),
        "evidence_manifest_sha256": sha64("e"),
        "exact_hash_approval": {
            "schema_version": "m4-exact-hash-approval/v1",
            "freeze": freeze(),
            "independent_review_artifact_sha256": sha64("1"),
            "reviewer_identity": "independent-reviewer-01",
            "reviewer_key_sha256": sha64("2"),
            "reviewer_independence_verified": True,
            "review_exact_scope_verified": True,
            "review_precedes_approval_verified": True,
            "approval_artifact_sha256": sha64("3"),
            "founder_identity": "founder-01",
            "founder_key_sha256": sha64("4"),
            "founder_human_verified": True,
            "approval_exact_scope_verified": True,
            "requirements_sha256": sha64("a"),
            "design_sha256": sha64("b"),
            "tasks_sha256": sha64("c"),
            "decision_log_sha256": sha64("d"),
            "evidence_manifest_sha256": sha64("e"),
            "capability_dag_sha256": sha64("f"),
            "unresolved_decision_register_sha256": sha64("1"),
            "scope_dispositions": [
                {"scope": "research-text", "disposition": "approved"},
                {"scope": "candidate-spec-freeze", "disposition": "approved"},
                {"scope": "implementation-authorization", "disposition": "not-approved"},
                {"scope": "deployment-qualification", "disposition": "not-approved"},
            ],
            "silent_edits_invalidate_approval": True,
            "input_digest_changes_reopen_dependents": True,
        },
        "coding_authorization": {
            "schema_version": "m4-coding-authorization/v1",
            "freeze": freeze(),
            "artifact_sha256": sha64("a"),
            "authorization_sha256": sha64("b"),
            "authorizer_identity": "founder-01",
            "authorizer_key_sha256": sha64("4"),
            "human_authorizer_verified": True,
            "exact_scope_verified": True,
            "separate_from_founder_approval_verified": True,
            "after_preconditions_verified": True,
            "implementation_authorization_granted": True,
            "deployment_qualification_granted": False,
            "public_release_granted": False,
        },
        "prerequisites": [
            {
                "schema_version": "m4-final-register-prerequisite/v1",
                "task": task,
                "freeze": freeze(),
                "status": "closed",
                "artifact_sha256": sha64("a"),
                "report_sha256": sha64("c"),
                "positive_cases": 2,
                "intended_mutant_cases": 1,
                "exact_error_positions": 1,
                "unchanged_state_verified": True,
            }
            for task in prereq_tasks
        ],
        "register": {
            "schema_version": "m4-final-unresolved-items-register/v1",
            "freeze": freeze(),
            "register_sha256": sha64("9"),
            "review_artifact_sha256": sha64("d"),
            "reviewer_identity": "register-reviewer-01",
            "reviewer_key_sha256": sha64("2"),
            "reviewer_independence_verified": True,
            "exact_register_hash_reviewed": True,
            "items": [
                {
                    "id": "EV-FORMAL-RERUN",
                    "owner": "formal-lead",
                    "gate": "8.100-closure-review",
                    "evidence_sha256": sha64("a"),
                    "founder_dependency": "none",
                    "closing_evidence": "exact-hash-independent-rerun-evidence",
                    "invalidation_rule": "any input digest change invalidates dependent closure",
                    "coordinate": {
                        "kind": "immutable-object",
                        "object_sha256": sha64("a"),
                    },
                    "coordinate_provenance_independently_verified": True,
                    "status": "open",
                    "refusal": {
                        "schema_version": "m4-explicit-refusal-evidence/v1",
                        "dependent_claim": "production-deployment",
                        "artifact_sha256": sha64("c"),
                        "startup_refusal_cases": 1,
                        "profile_refusal_cases": 2,
                        "exact_error_positions": 3,
                        "unchanged_state_verified": True,
                        "explicit_refusal_verified": True,
                        "not_represented_as_qualified": True,
                    },
                }
            ],
        },
    }


def build_independent_acceptance_packet() -> dict[str, Any]:
    def publisher(identity: str) -> dict[str, Any]:
        return {
            "identity": identity,
            "key_id_sha256": sha64("0"),
            "human_verified": True,
            "independence_verified": True,
        }

    def platform_run(platform: str, artifact_ch: str) -> dict[str, Any]:
        return {
            "schema_version": "m4-independent-acceptance-run/v1",
            "freeze": freeze(),
            "platform": platform,
            "artifact_sha256": sha64(artifact_ch),
            "guide_sha256": sha64("c"),
            "dossier_sha256": sha64("7"),
            "corpus_sha256": sha64("d"),
            "runner": publisher(f"{platform}-independent-runner"),
            "positive_cases": 6,
            "intended_mutant_cases": 3,
            "exact_error_positions": 3,
            "unchanged_state_checks": 3,
            "list_execute_compare_exact": True,
            "production_adapter_absent_verified": True,
        }

    return {
        "schema_version": "m4-independent-acceptance/v1",
        "freeze": freeze(),
        "evidence_manifest_sha256": sha64("1"),
        "guide": {
            "schema_version": "m4-independent-acceptance-guide/v1",
            "freeze": freeze(),
            "artifact_sha256": sha64("c"),
            "publisher": publisher("independent-acceptance-publisher"),
            "audience": "private-acceptance-reviewers",
            "distribution": "private",
            "sections": ["scope", "verification"],
            "immutable_artifact_verified": True,
            "exact_scope_verified": True,
            "no_public_release_action_verified": True,
        },
        "dossier": {
            "schema_version": "m4-independent-acceptance-dossier/v1",
            "freeze": freeze(),
            "artifact_sha256": sha64("7"),
            "publisher": publisher("independent-test-dossier-author"),
            "audience": "private-acceptance-reviewers",
            "distribution": "private",
            "immutable_artifact_verified": True,
            "exact_scope_verified": True,
            "requirements": [
                {
                    "requirement": req,
                    "positive_cases": 2,
                    "intended_mutant_cases": 1,
                    "exact_error_positions": 1,
                    "unchanged_state_checks": 1,
                    "artifact_sha256": sha64("8"),
                }
                for req in ("14.5", "16.1", "16.2", "16.3", "16.4", "16.5")
            ],
        },
        "corpus": {
            "schema_version": "m4-independent-corpus-acceptance/v1",
            "freeze": freeze(),
            "artifact_sha256": sha64("a"),
            "conformance_manifest_sha256": sha64("b"),
            "registry_validation_sha256": sha64("c"),
            "corpus_sha256": sha64("d"),
            "mutation_manifest_sha256": sha64("e"),
            "exact_command_sha256": sha64("9"),
            "key_references_sha256": sha64("8"),
            "polarity_check_sha256": sha64("f"),
            "df09_report_sha256": sha64("0"),
            "generator_script": "docs/research/pre-m4/fd15-vectors/encode_vectors.py",
            "selected_header": "native-a",
            "producer": build_producer(),
            "positive_cases": 24,
            "negative_cases": 36,
            "mutation_manifest_rows": 36,
            "registry_rows": 40,
            "supported_tags": 35,
            "vector_families": [
                {
                    "family": fam,
                    "positive_cases": 2,
                    "negative_cases": 3,
                    "single_field_mutations": 2,
                    "valid_prefix_truncations": 1,
                    "artifact_sha256": sha64("1"),
                }
                for fam in VECTOR_FAMILIES
            ],
            "header_rows": [
                {
                    "role": "native-a",
                    "positive_cases": 2,
                    "negative_cases": 2,
                    "cross_role_refusals": 1,
                    "crc_cases": 1,
                    "artifact_sha256": sha64("5"),
                },
                {
                    "role": "native-b",
                    "positive_cases": 2,
                    "negative_cases": 2,
                    "cross_role_refusals": 1,
                    "crc_cases": 1,
                    "artifact_sha256": sha64("6"),
                },
            ],
            "registry_manifest_validated": True,
            "mutation_manifest_complete": True,
            "byte_lengths_complete": True,
            "error_positions_complete": True,
            "independent_polarity_check": True,
            "df09_verified": True,
        },
        "prerequisites": [
            {
                "task": task,
                "freeze": freeze(),
                "artifact_sha256": sha64("a"),
                "permit_or_report_sha256": sha64("b"),
                "positive_cases": 2,
                "intended_mutant_cases": 1,
                "exact_error_positions": 1,
                "unchanged_state_verified": True,
            }
            for task in ("6.11", "7.1", "7.2", "7.3", "7.4")
        ],
        "platforms": [platform_run("linux", "2"), platform_run("windows", "3")],
        "design_change": {
            "schema_version": "m4-design-change-reopen/v1",
            "freeze": freeze(),
            "approved_requirements_sha256": sha64("c"),
            "approved_design_sha256": sha64("c"),
            "approved_tasks_sha256": sha64("c"),
            "current_requirements_sha256": sha64("c"),
            "current_design_sha256": sha64("c"),
            "current_tasks_sha256": sha64("c"),
            "impact_assessment_sha256": sha64("f"),
            "design_changed": False,
            "impact_rows": [
                {
                    "artifact": art,
                    "affected": False,
                    "action": "not-affected",
                    "artifact_sha256": sha64("c"),
                    "evidence_sha256": sha64("d"),
                    "reviewer": publisher("design-impact-reviewer"),
                }
                for art in ("M-ID", "M-ORD", "M-LAND", "M-POL", "independent-review")
            ],
            "unchanged_scope_verified": True,
            "stale_evidence_invalidated": False,
        },
        "release_abstention": {
            "schema_version": "m4-independent-release-abstention/v1",
            "freeze": freeze(),
            "artifact_sha256": sha64("4"),
            "publication_rights": "none-implied",
            "distribution": "private",
            "public_release_action": "none",
            "public_artifact_count": 0,
            "no_public_release_action_verified": True,
            "release_gate_not_invoked_verified": True,
        },
    }


def build_m5_handoff_packet() -> dict[str, Any]:
    def pins(output_ch: str) -> dict[str, str]:
        return {
            "host_fingerprint_sha256": sha64("0"),
            "environment_sha256": sha64("1"),
            "input_sha256": sha64("2"),
            "executable_sha256": sha64("3"),
            "dependency_sha256": sha64("4"),
            "command_trace_sha256": sha64("5"),
            "output_artifact_sha256": sha64(output_ch),
        }

    def timing_run(workload: str, output_ch: str) -> dict[str, Any]:
        return {
            "schema_version": "m4-df07-timing-run/v1",
            "platform": "linux",
            "workload": workload,
            "measurement_label": "[MEASURED - CLEAN]",
            "measurement_scope": {
                "includes_signing": True,
                "includes_verification": True,
                "includes_fsync": True,
                "includes_network": True,
                "includes_witness_coverage": True,
            },
            "pins": pins(output_ch),
            "clean_idle_verified": True,
            "spans": [
                {
                    "span": "end_to_end",
                    "sample_count": 100,
                    "censored_count": 0,
                    "denominator": 100,
                    "min_ns": 1,
                    "median_ns": 700,
                    "p95_ns": 710,
                    "p99_ns": 720,
                    "max_ns": 730,
                    "samples_artifact_sha256": sha64("6"),
                }
            ],
            "overlapping_span_accounting": True,
            "censored_tail_accounting": True,
        }

    def timing_pair(workload: str) -> dict[str, Any]:
        return {
            "original": timing_run(workload, "e"),
            "rerun": timing_run(workload, "f"),
            "rerun_original_artifact_sha256": sha64("e"),
            "comparison_artifact_sha256": sha64("7"),
            "original_artifacts_preserved": True,
            "independent_rerun_verified": True,
        }

    def exp_measurement(algorithm: str, output_ch: str) -> dict[str, Any]:
        log_metrics = (
            None
            if algorithm == "ecdsa-p384"
            else {
                "append_time_median_ns": 100,
                "append_time_p99_ns": 120,
                "bytes_per_action_median": 2048,
                "bytes_per_action_max": 4096,
                "checkpoint_sign_time_median_ns": 50,
                "checkpoint_sign_time_p99_ns": 60,
                "full_log_verify_time_ns": 1000,
                "log_verification_passed": True,
            }
        )
        return {
            "pins": pins(output_ch),
            "sign_time_median_ns": 20,
            "sign_time_p99_ns": 30,
            "verify_time_median_ns": 40,
            "verify_time_p99_ns": 50,
            "throughput_milli_actions_per_second": 10000,
            "log_metrics": log_metrics,
        }

    def topic(ch: str) -> dict[str, Any]:
        return {
            "disposition": "accepted-for-m5",
            "owner": "m5-performance-owner",
            "review_artifact_sha256": sha64(ch),
            "positive_artifact_sha256": sha64("a"),
            "intended_mutant_artifact_sha256": sha64("b"),
            "mutant_error_position": "adapter-test intended-mutant-position",
            "unchanged_state_verified": True,
        }

    return {
        "schema_version": "m5-handoff-packet/v1",
        "freeze": freeze(),
        "evidence_manifest_sha256": sha64("c"),
        "df07_pairs": [
            timing_pair("time-to-first-saved-change"),
            timing_pair("hot-main-1000-writers"),
        ],
        "experiment1_rows": [
            {
                "algorithm": alg,
                "writers": 16,
                "change_size_bytes": 2048,
                "actions": 1000,
                "batch_size": 100,
                "original": exp_measurement(alg, "e"),
                "rerun": exp_measurement(alg, "f"),
                "rerun_original_artifact_sha256": sha64("e"),
                "comparison_artifact_sha256": sha64("7"),
                "original_artifacts_preserved": True,
                "independent_rerun_verified": True,
            }
            for alg in ("composite", "ml-dsa-87", "ecdsa-p384")
        ],
        "hot_main": {
            "writers": 1000,
            "max_in_flight": 1000,
            "pass_bar": {
                "median_land_ms_1000_writers": 800,
                "bytes_per_signed_action_cap": None,
                "signing_time_published": True,
                "verification_time_published": True,
                "tier1_additional_fetch_basis_points": 999,
                "tier2_audit_entries": 30000,
                "tier2_audit_elapsed_ms": 59999,
            },
            "df02_matrix_report_sha256": sha64("d"),
            "df07_evidence_manifest_sha256": sha64("c"),
        },
        "reviews": {
            "performance_ledger_artifact_sha256": sha64("a"),
            "branches": topic("d"),
            "workspaces": topic("e"),
            "storage_packing": {
                "review": topic("f"),
                "garbage_collection_explicitly_excluded": True,
                "object_reclamation_verified_absent": True,
                "history_rewrite_verified_absent": True,
            },
        },
    }


def build_public_release_packet() -> dict[str, Any]:
    def platform_prov(platform: str, producer: str, key_ch: str) -> dict[str, Any]:
        return {
            "schema_version": "m4-public-release-platform-provenance/v1",
            "platform": platform,
            "freeze": freeze(),
            "producer_identity": producer,
            "producer_key_id": sha64(key_ch),
            "independence_verified": True,
            "artifact_sha256": sha64("2"),
            "source_archive_sha256": sha64("a"),
            "evidence_gate": {
                "artifact_sha256": sha64("3"),
                "report_sha256": sha64("9"),
                "comparison": "exact-pass",
                "hosts": 2,
                "tests": 100,
                "mutations": 12,
            },
            "full_verifier": {
                "manifest_sha256": sha64("b"),
                "report_sha256": sha64("4"),
                "status": "verified",
                "positive_vectors": 35,
                "negative_vectors": 86,
            },
        }

    return {
        "schema_version": "m4-public-release-packet/v1",
        "publication_rights": "none-implied",
        "freeze": freeze(),
        "evidence_manifest_sha256": sha64("c"),
        "source_archive_sha256": sha64("a"),
        "platform_provenance": [
            platform_prov("linux", "linux-runner-01", "1"),
            platform_prov("windows", "windows-runner-01", "5"),
        ],
        "source_sanitization": {
            "schema_version": "m4-public-release-source-sanitization/v1",
            "freeze": freeze(),
            "source_archive_sha256": sha64("a"),
            "scanner_identity": "scanner-01",
            "scanner_key_id": sha64("7"),
            "scanner_independence_verified": True,
            "rule_manifest_sha256": sha64("8"),
            "report_sha256": sha64("b"),
            "verdict": "clean",
            "coverage": "complete",
            "scanned_bytes": 1048576,
            "skipped_bytes": 0,
            "tier1_findings": 0,
            "tier2_findings": 0,
        },
        "signoffs": [
            {
                "schema_version": "m4-public-release-signoff/v1",
                "kind": "legal-counsel",
                "freeze": freeze(),
                "evidence_manifest_sha256": sha64("c"),
                "artifact_sha256": sha64("d"),
                "decision": {
                    "status": "approved",
                    "signer_identity": "counsel-01",
                    "signer_key_id": sha64("e"),
                    "decision_sha256": sha64("1"),
                    "human_signer_verified": True,
                    "exact_scope_verified": True,
                    "independent_of_release_producers": True,
                },
            },
            {
                "schema_version": "m4-public-release-signoff/v1",
                "kind": "release-clearance",
                "freeze": freeze(),
                "evidence_manifest_sha256": sha64("c"),
                "artifact_sha256": sha64("d"),
                "decision": {
                    "status": "approved",
                    "signer_identity": "clearance-01",
                    "signer_key_id": sha64("f"),
                    "decision_sha256": sha64("2"),
                    "human_signer_verified": True,
                    "exact_scope_verified": True,
                    "independent_of_release_producers": True,
                },
            },
        ],
        "naming_hold": {
            "schema_version": "m4-public-release-naming-hold/v1",
            "freeze": freeze(),
            "evidence_manifest_sha256": sha64("c"),
            "artifact_sha256": sha64("0"),
            "state": {
                "status": "lifted",
                "decision_sha256": sha64("3"),
                "legal_counsel_decision_sha256": sha64("1"),
                "lifted_by": "naming-authority-01",
                "human_signoff_verified": True,
                "exact_scope_verified": True,
            },
        },
    }


def build_verifier_admission_packet() -> dict[str, Any]:
    return {
        "schema_version": "m4-verifier-admission-packet/v1",
        "inventory_schema_version": "m4-verifier-admission-inventory/v1",
        "freeze": freeze(),
        "cases": [
            {
                "case_id": "case-01",
                "positive": {
                    "selector": "checkpoint::positive",
                    "platform": "linux",
                    "comparison": "exact-pass",
                    "assertions": 3,
                    "artifact_sha256": sha64("a"),
                },
                "mutants": [
                    {
                        "mutant_id": "mutant-01",
                        "selector": "checkpoint::intended_mutant",
                        "platform": "linux",
                        "detected": True,
                        "expected_error": "ERR_INTENDED_MUTANT",
                        "actual_error": "ERR_INTENDED_MUTANT",
                        "expected_position": 17,
                        "actual_position": 17,
                        "durable_state_before_sha256": sha64("b"),
                        "durable_state_after_sha256": sha64("b"),
                        "artifact_sha256": sha64("c"),
                    }
                ],
                "cross_platform_comparison": {
                    "linux_artifact_sha256": sha64("a"),
                    "windows_artifact_sha256": sha64("d"),
                    "linux_output_sha256": sha64("e"),
                    "windows_output_sha256": sha64("e"),
                    "comparison": "exact-pass",
                },
            },
            {
                "case_id": "case-02",
                "positive": {
                    "selector": "checkpoint::positive-2",
                    "platform": "windows",
                    "comparison": "exact-pass",
                    "assertions": 1,
                    "artifact_sha256": sha64("a"),
                },
                "mutants": [],
            },
        ],
    }


SCHEMA_BUILDERS = {
    "artifacts/contract-vector-checkpoint/contract-vector-checkpoint.schema.json": build_contract_vector_packet,
    "artifacts/evidence-gate/platform-artifact.schema.json": build_platform_artifact,
    "artifacts/final-unresolved-items-register/final-unresolved-items-packet.schema.json": build_final_unresolved_items_packet,
    "artifacts/independent-acceptance/independent-acceptance-packet.schema.json": build_independent_acceptance_packet,
    "artifacts/m5-handoff/m5-handoff-packet.schema.json": build_m5_handoff_packet,
    "artifacts/public-release-gate/public-release-packet.schema.json": build_public_release_packet,
    "artifacts/verifier-admission-checkpoint/verifier-admission-packet.schema.json": build_verifier_admission_packet,
}

