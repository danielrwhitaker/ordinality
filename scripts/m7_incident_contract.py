#!/usr/bin/env python3
"""Independent M7-2.6 incident-control contract oracle.

This stdlib-only validator checks the frozen machine contract, Rust source
surface and operator runbook. It validates control requirements only; it does
not convert simulation into real production-adapter incident evidence.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path
from typing import Any

try:
    from scripts.qualify_common import expect_condition as _expect
except ModuleNotFoundError:
    from qualify_common import expect_condition as _expect

REPO = Path(__file__).resolve().parents[1]
CONTRACT_PATH = REPO / "docs" / "m7" / "incident-contract.json"
RUST_MODULE_PATH = REPO / "crates" / "pqvcs-server-ops" / "src" / "hosted_incident.rs"
RUST_TEST_PATH = (
    REPO / "crates" / "pqvcs-server-ops" / "tests" / "unit" / "hosted_incident" / "part_1.rs"
)
RUNBOOK_PATH = REPO / "docs" / "m7" / "incident-response-runbook.md"

CONTRACT_SCHEMA = "pqvcs/m7-incident-contract/v1"
CASE_IDS = [f"M7Q-INC-{index:03d}" for index in range(1, 9)]
ROLES = [
    "incident-commander",
    "operations-responder",
    "security-custody-owner",
    "recovery-owner",
    "communications-owner",
    "post-incident-reviewer",
]
RECOVERY_STEPS = [
    "quarantine-no-traffic",
    "verify-manifest",
    "verify-keys",
    "verify-continuity-coverage",
    "replay-journal",
    "reapply-terms-grants-tombstones",
    "rebuild-derived-indexes",
    "reconcile-pending-intents",
    "compare-acknowledged-subjects",
    "verify-sample-exports-offline",
    "fresh-witness-check",
    "independent-safety-floors",
]
REQUIRED_DRILLS = [
    "service-outage",
    "suspected-misdelivery",
    "key-compromise",
    "conflicting-witnesses",
    "failed-restore",
    "canary-abort",
    "compatible-rollback",
    "forward-recovery-after-rotation",
    "tenant-cancellation-exit",
    "lost-telemetry",
    "halt-control",
    "scoped-write-freeze",
    "dual-recovery-approval",
]
RUST_MARKERS = {
    "severity-matrix": "pub fn severity_matrix_row",
    "trigger-classification": "pub const fn classify_incident_trigger",
    "on-call": "pub struct OnCallSchedule",
    "routing": "pub fn route_incident",
    "notification": "pub fn prepare_notification",
    "evidence-access": "pub fn authorize_evidence_access",
    "write-freeze": "pub struct ScopedWriteFreeze",
    "dual-approval": "pub fn validate_dual_recovery_approvals",
    "freeze-lift": "pub fn lift_write_freeze",
    "promotion": "pub fn evaluate_promotion_control",
    "rollback": "pub fn select_recovery_strategy",
    "recovery-checklist": "pub fn evaluate_recovery_checklist",
    "incident-closure": "pub fn evaluate_incident_closure",
    "release-gate": "pub fn evaluate_release_gate",
    "test-prefix": "pub const M7_INCIDENT_TEST_PREFIX: &str = \"m7inc\"",
}
TEST_NAMES = [
    "m7inc_sev1_sev2_sev3_routing_and_acknowledgement_clocks",
    "m7inc_on_call_schedule_requires_continuous_distinct_coverage",
    "m7inc_lost_telemetry_is_sev3_and_does_not_change_verdict_controls",
    "m7inc_notification_templates_are_fixed_shape_and_simulated_only",
    "m7inc_evidence_access_rules_are_scoped_expiring_and_redacted",
    "m7inc_scoped_write_freeze_blocks_only_matching_scope_and_unsafe_reads",
    "m7inc_dual_recovery_approval_requires_two_distinct_roles_and_exact_plan",
    "m7inc_dual_recovery_approval_lifts_scoped_write_freeze_once",
    "m7inc_incident_closure_requires_timestamped_recovery_and_owner_review",
    "m7inc_incident_closure_blocks_missing_corrective_owner_retest_or_late_escalation",
    "m7inc_halt_stops_promotion_and_success_still_requires_manual_approval",
    "m7inc_missing_evidence_integrity_and_missed_target_halt_rollout",
    "m7inc_compatible_rollback_before_commit_and_forward_only_after_successor",
    "m7inc_recovery_checklist_requires_ordered_evidence_quarantine_and_dual_approval",
    "m7inc_release_gate_decision_matrix_blocks_missing_or_bad_approval",
    "m7inc_release_gate_permits_only_fully_authorized_synthetic_control",
    "m7inc_simulated_drill_matrix_covers_required_incidents",
]
RUNBOOK_MARKERS = [
    "## 1. Accountable roles and on-call schedule",
    "## 2. Severity matrix and escalation clocks",
    "## 4. Containment controls",
    "## 5. Evidence access rules",
    "## 6. Notification templates",
    "## 7. Recovery checklist and dual approval",
    "## 8. Rollout and rollback controls",
    "## 9. Incident closure and post-incident review",
    "## 10. Release gate",
    "No real notification is sent",
    "automatic promotion is prohibited",
    "forward-only",
    "not production-adapter evidence",
]


def _equal(errors: list[str], actual: Any, expected: Any, label: str) -> None:
    if actual != expected:
        errors.append(f"{label} mismatch")


def load_contract(repo: Path = REPO) -> tuple[dict[str, Any] | None, list[str]]:
    path = repo / "docs" / "m7" / "incident-contract.json"
    try:
        value = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as error:
        return None, [f"cannot load incident contract: {error.__class__.__name__}"]
    if not isinstance(value, dict):
        return None, ["incident contract is not a JSON object"]
    return value, []


def _common_errors(contract: dict[str, Any]) -> list[str]:
    errors: list[str] = []
    _equal(errors, contract.get("schema"), CONTRACT_SCHEMA, "incident schema")
    _equal(errors, contract.get("task"), "M7-2.6", "incident task")
    _equal(errors, contract.get("status"), "frozen-contract-oracle", "incident status")
    _equal(errors, contract.get("revision"), 1, "incident revision")
    _equal(errors, contract.get("acceptanceCriteria"), ["AC-01", "AC-11", "AC-13"], "incident acceptance criteria")
    _equal(errors, contract.get("verificationLabels"), ["INCIDENT", "SIGNALS", "FIREWALL"], "incident verification labels")
    implementation = contract.get("implementation", {})
    _equal(errors, implementation.get("rustModule"), "crates/pqvcs-server-ops/src/hosted_incident.rs", "incident Rust module")
    _equal(errors, implementation.get("rustPackage"), "pqvcs-server-ops", "incident Rust package")
    _equal(errors, implementation.get("testPrefix"), "m7inc", "incident test prefix")
    _equal(errors, implementation.get("sansIo"), True, "incident sans-I/O flag")
    _expect(errors, "never satisfies real incident mode" in implementation.get("realEvidenceBoundary", ""), "real evidence boundary missing")

    cases = contract.get("qualificationCases")
    _expect(errors, isinstance(cases, list), "incident qualification cases missing")
    if isinstance(cases, list):
        _equal(errors, [case.get("caseId") for case in cases if isinstance(case, dict)], CASE_IDS, "incident case inventory")
        for case in cases:
            if not isinstance(case, dict):
                errors.append("incident case is not an object")
                continue
            case_id = case.get("caseId")
            _equal(errors, case.get("suite"), "incident", f"{case_id} suite")
            _equal(errors, case.get("mode"), "real", f"{case_id} mode")
            _equal(errors, case.get("ownerTask"), "M7-2.6", f"{case_id} owner")
            _equal(errors, case.get("status"), "frozen-real-case", f"{case_id} status")
            _equal(errors, case.get("expectedOutcome"), "host-accepted", f"{case_id} expected outcome")
            _equal(errors, case.get("acceptanceCriteria"), ["AC-01", "AC-11", "AC-13"], f"{case_id} acceptance")
            assertions = case.get("assertions")
            _expect(errors, isinstance(assertions, list) and len(assertions) >= 3, f"{case_id} insufficient assertions")
            if isinstance(assertions, list):
                ids = [row.get("id") for row in assertions if isinstance(row, dict)]
                _equal(errors, len(ids), len(set(ids)), f"{case_id} assertion uniqueness")
    return errors


def _severity_errors(contract: dict[str, Any]) -> list[str]:
    errors: list[str] = []
    matrix = contract.get("severityMatrix", {})
    sev1 = matrix.get("sev1", {})
    sev2 = matrix.get("sev2", {})
    sev3 = matrix.get("sev3", {})
    _equal(errors, sev1.get("acknowledgementDrillMs"), 300_000, "sev1 acknowledgement")
    _equal(errors, sev2.get("acknowledgementDrillMs"), 900_000, "sev2 acknowledgement")
    _equal(errors, sev3.get("acknowledgementDrillMs"), 3_600_000, "sev3 acknowledgement")
    _equal(errors, sev1.get("notificationDecisionDrillMs"), 900_000, "sev1 notification clock")
    _equal(errors, sev1.get("initialPageRoles"), ["incident-commander", "security-custody-owner"], "sev1 initial roles")
    _equal(errors, sev2.get("initialPageRoles"), ["operations-responder"], "sev2 initial roles")
    _equal(errors, sev3.get("initialPageRoles"), ["operations-responder"], "sev3 initial roles")
    _equal(errors, sev1.get("writeFreezeRequired"), True, "sev1 write freeze")
    _equal(errors, sev1.get("unsafeReadFreezeRequired"), True, "sev1 unsafe read freeze")
    _equal(errors, sev2.get("promotionHaltRequired"), True, "sev2 promotion halt")
    _equal(errors, sev3.get("promotionHaltRequired"), False, "sev3 promotion halt posture")
    oncall = contract.get("onCall", {})
    _equal(errors, oncall.get("roles"), ROLES, "on-call roles")
    _equal(errors, oncall.get("weeklyMinutes"), 10_080, "weekly minutes")
    _equal(errors, oncall.get("missingOwnerBlocksRoutingAndRelease"), True, "missing owner rule")
    return errors


def _notification_evidence_errors(contract: dict[str, Any]) -> list[str]:
    errors: list[str] = []
    notification = contract.get("notificationTemplates", {})
    _equal(errors, notification.get("delivery"), "simulated-only", "notification delivery")
    _equal(errors, notification.get("realNotifications"), "prohibited", "real notification rule")
    _equal(errors, notification.get("freeText"), "prohibited", "free text rule")
    _expect(errors, len(notification.get("templates", [])) == 6, "notification template count")
    evidence = contract.get("evidenceAccess", {})
    _equal(errors, evidence.get("maxItemsPerAccess"), 64, "evidence item bound")
    _equal(errors, evidence.get("auditRequired"), True, "evidence audit requirement")
    _equal(errors, evidence.get("rawContent"), "prohibited", "raw content rule")
    capabilities = evidence.get("roleCapabilities", {})
    _equal(errors, capabilities.get("security-custody-owner"), ["read-metadata", "read-audit-checkpoint", "export-redacted-evidence", "open-preserved-evidence"], "security evidence capabilities")
    _equal(errors, capabilities.get("communications-owner"), ["read-metadata"], "communications evidence capabilities")
    return errors


def _health_containment_errors(contract: dict[str, Any]) -> list[str]:
    errors: list[str] = []
    health = contract.get("healthAuditGates", {})
    _equal(errors, health.get("activeAlertBlocksPromotionAndRelease"), True, "active alert gate")
    _equal(errors, health.get("mandatoryAuditDurabilityLossBlocksMutation"), True, "mandatory audit gate")
    _equal(errors, health.get("telemetryLossSeverity"), "sev3", "telemetry loss severity")
    _equal(errors, health.get("missingSamplesAreUnknownNeverHealthy"), True, "missing sample health rule")
    containment = contract.get("containmentControls", {})
    _equal(errors, containment.get("unrelatedScopeMayContinue"), True, "freeze scope isolation")
    _equal(errors, containment.get("liftRequiresDualRecoveryApproval"), True, "freeze lift approval")
    _equal(errors, containment.get("freezeMayBeLiftedOnce"), True, "single freeze lift")
    return errors


def _promotion_recovery_errors(contract: dict[str, Any]) -> list[str]:
    errors: list[str] = []
    promotion = contract.get("promotionControls", {})
    _equal(errors, promotion.get("stages"), ["readers", "shadow-reads", "canary", "activation"], "promotion stages")
    _equal(errors, promotion.get("automaticPromotion"), "prohibited", "automatic promotion rule")
    _equal(errors, promotion.get("successDecision"), "manual-approval-required", "manual approval decision")
    _equal(errors, promotion.get("historyRollback"), "prohibited", "history rollback rule")
    recovery = contract.get("recovery", {})
    _equal(errors, recovery.get("checklistSteps"), RECOVERY_STEPS, "recovery checklist")
    _equal(errors, recovery.get("dualApprovalRoles"), ["recovery-owner", "security-custody-owner"], "dual approval roles")
    _equal(errors, recovery.get("approversMustBeDistinct"), True, "approval distinctness")
    _equal(errors, recovery.get("automaticRoutingSwitch"), "prohibited", "automatic switch rule")
    return errors


def _release_closure_errors(contract: dict[str, Any]) -> list[str]:
    errors: list[str] = []
    release = contract.get("releaseGate", {})
    _equal(errors, release.get("requiredDrills"), REQUIRED_DRILLS, "release drill inventory")
    _equal(errors, release.get("termsApprovalRoles"), ["founder-terms", "operations-terms", "legal-terms", "tenant-acknowledgement"], "terms approval roles")
    _equal(errors, release.get("rolloutApprovalRoles"), ["release-owner", "operations-rollout", "security-rollout"], "rollout approval roles")
    _equal(errors, release.get("activeAlertBlocksRelease"), True, "release active alert block")
    _equal(errors, release.get("activeWriteFreezeBlocksRelease"), True, "release freeze block")
    _equal(errors, release.get("externalPayloadAdmission"), "prohibited-even-for-a-passing-synthetic-control", "external payload rule")
    closure = contract.get("postIncidentClosure", {})
    _equal(errors, closure.get("lateAcknowledgementRequiresEscalationEvidence"), True, "late acknowledgement rule")
    _equal(errors, closure.get("correctiveOwnerAndReviewerMustDiffer"), True, "independent reviewer rule")
    return errors


def _artifact_errors(contract: dict[str, Any], repo: Path) -> list[str]:
    errors: list[str] = []
    files = contract.get("contractFiles", {})
    expected = {
        "incidentContract": "docs/m7/incident-contract.json",
        "incidentOracle": "scripts/m7_incident_contract.py",
        "incidentTests": "docs/m7/test_m7_incident_contract.py",
        "runbook": "docs/m7/incident-response-runbook.md",
        "operationsContract": "docs/m7/operations-contract.json",
    }
    _equal(errors, files, expected, "incident artifact inventory")
    for label, relative in expected.items():
        _expect(errors, (repo / relative).is_file(), f"{label} missing")
    try:
        source = (repo / "crates/pqvcs-server-ops/src/hosted_incident.rs").read_text(encoding="utf-8")
        tests = (
            repo / "crates/pqvcs-server-ops/tests/unit/hosted_incident/part_1.rs"
        ).read_text(encoding="utf-8")
        runbook = (repo / "docs/m7/incident-response-runbook.md").read_text(encoding="utf-8")
    except OSError:
        return errors + ["incident source or runbook artifact unreadable"]
    for name, marker in RUST_MARKERS.items():
        _expect(errors, marker in source, f"Rust source missing {name} marker")
    for test_name in TEST_NAMES:
        _expect(errors, test_name in tests, f"Rust tests missing {test_name}")
    for marker in RUNBOOK_MARKERS:
        _expect(errors, marker in runbook, f"runbook missing marker {marker}")
    return errors


FOCUS_VALIDATORS = {
    "M7Q-INC-001": (_severity_errors,),
    "M7Q-INC-002": (_notification_evidence_errors, _health_containment_errors),
    "M7Q-INC-003": (_release_closure_errors,),
    "M7Q-INC-004": (_health_containment_errors, _promotion_recovery_errors),
    "M7Q-INC-005": (_promotion_recovery_errors,),
    "M7Q-INC-006": (_promotion_recovery_errors,),
    "M7Q-INC-007": (_promotion_recovery_errors,),
    "M7Q-INC-008": (_release_closure_errors,),
}


def validate_incident_contract(repo: Path = REPO) -> list[str]:
    contract, errors = load_contract(repo)
    if contract is None:
        return errors
    for validator in (
        _common_errors,
        _severity_errors,
        _notification_evidence_errors,
        _health_containment_errors,
        _promotion_recovery_errors,
        _release_closure_errors,
        lambda contract: _artifact_errors(contract, repo),
    ):
        errors.extend(validator(contract))
    return errors


def validate_incident_case(case_id: str, repo: Path = REPO) -> list[str]:
    if case_id not in CASE_IDS:
        return [f"unknown incident contract case {case_id}"]
    contract, errors = load_contract(repo)
    if contract is None:
        return errors
    errors.extend(_common_errors(contract))
    for validator in FOCUS_VALIDATORS[case_id]:
        errors.extend(validator(contract))
    if case_id == "M7Q-INC-001":
        errors.extend(_artifact_errors(contract, repo))
    return errors


def validate_all_incident_cases(repo: Path = REPO) -> dict[str, list[str]]:
    return {case_id: validate_incident_case(case_id, repo) for case_id in CASE_IDS}


def main() -> int:
    results = validate_all_incident_cases()
    failed = {case_id: errors for case_id, errors in results.items() if errors}
    print(json.dumps({"schema": "pqvcs/m7-incident-contract-result/v1", "status": "failed" if failed else "passed", "errors": failed}, sort_keys=True, separators=(",", ":")))
    return 1 if failed else 0


if __name__ == "__main__":
    raise SystemExit(main())
