#!/usr/bin/env python3
"""M8 real-lane case registry, evidence overlay, and review-packet validators.

This module is deliberately stdlib-only. It validates the M8 case registry and
case fragments without changing the immutable M7 manifest. It does not conduct
independent review, authorize external admission, or freeze the 1.0 wire unit.
"""

from __future__ import annotations

import argparse
import contextlib
import hashlib
import io
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from typing import Any

REPO = Path(__file__).resolve().parents[1]

from docs.m7 import protected_journey_evidence
from docs.m8 import independent_reader as independent
from scripts.qualify_common import (
    SECRET_VALUE_PATTERNS,
    SENSITIVE_KEY_NAMES,
    SENSITIVE_KEY_SUFFIXES,
    HarnessFailure,
    _compact_key,
    _json_object_no_duplicates,
    _key_is_sensitive,
    bind_validators,
    extract_m7_case_ids,
    fail,
    load_json_file,
    sha384_bytes,
    sha384_file,
    sha384_json,
)

REGISTRY_PATH = REPO / "docs" / "m8" / "qualification-case-registry.json"
EVIDENCE_SCHEMA_PATH = REPO / "docs" / "m8" / "qualification-evidence-schema.json"
TOPOLOGY_CONTRACT_PATH = REPO / "docs" / "m8" / "disposable-topology-contract.md"
TASKS_PATH = REPO / "docs" / "m8" / "tasks.md"
M7_MANIFEST_PATH = REPO / "docs" / "m7" / "qualification-case-manifest.json"
REPLAY_RUNNER_PATH = REPO / "scripts" / "m8_replay.py"
REPLAY_HELPER_PATH = REPO / "docs" / "m7" / "protected_journey_evidence.py"
REPLAY_TARGET_DIR = REPO / "target"

REGISTRY_SCHEMA = "pqvcs/m8-qualification-case-registry/v1"
FRAGMENT_SCHEMA = "pqvcs/m8-case-fragment/v1"
EVIDENCE_SCHEMA = "pqvcs/m8-qualification-evidence/v1"
AUDIT_SCHEMA = "pqvcs/m8-independent-audit/v1"
PACKET_SCHEMA = "pqvcs/m8-freeze-packet/v1"
DECISION_SCHEMA = "pqvcs/m8-gate-decision/v1"
RESULT_SCHEMA = "pqvcs/m8-check-result/v1"
ERROR_SCHEMA = "pqvcs/m8-check-error/v1"
REPLAY_RESULT_SCHEMA = "pqvcs/m8-replay-result/v1"
REPLAY_BOUNDARY = "synthetic local compatibility evidence only; G1 closed; no external tenant data; no 1.0 freeze claim"
REPLAY_EVALUATION_TIME_MS = 150
SECRET_SCANNER = "m8-secret-scan/v1"
M7_DISPOSABLE_ENVIRONMENT = "m7-disposable-qualification"
M8_DISPOSABLE_TOPOLOGY = "m8-disposable-local-lab"

ERR_SCHEMA = "ERR_M8_SCHEMA"
ERR_REGISTRY = "ERR_M8_REGISTRY"
ERR_FRAGMENT = "ERR_M8_FRAGMENT"
ERR_PREREQUISITE = "ERR_M8_PREREQUISITE"
ERR_MODE = "ERR_M8_MODE"
ERR_PRODUCTION_TARGET = "ERR_M8_PRODUCTION_TARGET"
ERR_SIMULATED_REAL_MODE = "ERR_M8_SIMULATED_REAL_MODE"
ERR_ZERO_CASES = "ERR_M8_ZERO_CASES"
ERR_DUPLICATE_ID = "ERR_M8_DUPLICATE_ID"
ERR_SECRET_IN_OUTPUT = "ERR_M8_SECRET_IN_OUTPUT"
ERR_EVIDENCE = "ERR_M8_EVIDENCE"
ERR_UNSUPPORTED_APPROVAL = "ERR_M8_UNSUPPORTED_APPROVAL"

SHA384_RE = re.compile(r"^sha384:[0-9a-f]{96}$")
GIT_REVISION_RE = re.compile(r"^[0-9a-f]{40}$")
CASE_ID_RE = re.compile(r"^M8Q-[A-Z0-9]+(?:-[A-Z0-9]+)*-[0-9]{3}$")
M7_CASE_ID_RE = re.compile(r"^M7Q-[A-Z0-9]+(?:-[A-Z0-9]+)*-[0-9]{3}$")
TASK_ID_RE = re.compile(r"^M8-(?:0\.[1-5]|1\.[1-8]|2\.[1-7]|3\.[1-6]|4\.[1-4]|5\.[1-2])$")
DATE_RE = re.compile(r"^20[0-9]{2}-[01][0-9]-[0-3][0-9]$")

SERVICE_OUTCOMES = [
    "host-accepted",
    "host-inert-retry",
    "host-conflict",
    "host-deny-scope",
    "host-incomplete",
    "host-indeterminate",
    "host-unavailable",
    "host-retention-expired",
]
LOCAL_OUTCOMES = ["local-accepted", "local-refused", "local-incomplete"]
OUTCOME_VOCABULARY = SERVICE_OUTCOMES + LOCAL_OUTCOMES
NEGATIVE_OUTCOMES = SERVICE_OUTCOMES + LOCAL_OUTCOMES + [
    "FAIL",
    "refused-before-effect",
    "blocked-external",
    "no-activation",
    "exit-1",
    "exit-2",
]
OBSERVATION_KINDS = {
    "independent-process",
    "network-event",
    "database-transaction",
    "custody-journal",
    "authoritative-reread",
    "state-before-after",
    "durable-effect-count",
    "offline-replay",
    "telemetry-audit",
    "native-isolation-probe",
}
ROLE_IDS = {
    "scoped-administrator",
    "policy-publisher",
    "enrolled-reader",
    "witness-submitter",
    "evidence-writer",
    "reviewer",
    "exporter",
    "auditor",
    "witness-operator",
    "backup-custodian",
    "restore-owner",
}
TEAM_IDS = {"TEAM-ALPHA", "TEAM-BETA"}
CLIENT_IDS = {"CLIENT-A1", "CLIENT-A2", "CLIENT-B1", "CLIENT-B2"}
TOPOLOGY_SERVICES = {
    "SVC-HOSTED-01": "hosted-service",
    "STORE-PG-01": "postgresql-store",
    "BACKUP-CUSTODY-01": "backup-custody",
    "WITNESS-OP-01": "witness-operator",
    "WITNESS-OP-02": "witness-operator",
    "WITNESS-OP-03": "witness-operator",
    "WITNESS-OP-04": "witness-operator",
    "TELEMETRY-01": "telemetry",
}

NON_NATIVE_SUITES: dict[str, dict[str, str]] = {
    "network": {
        "ownerTask": "M8-3.2",
        "verificationLabel": "NETWORK",
        "casePrefix": "M8Q-NET",
        "purpose": "authenticated TLS 1.3 transport, signed intake, scope mediation, framing and bounded retries",
    },
    "store": {
        "ownerTask": "M8-3.2",
        "verificationLabel": "STORE",
        "casePrefix": "M8Q-STORE",
        "purpose": "live PostgreSQL fencing, idempotency, contention, capacity, authoritative rereads and exactly-one durable effect",
    },
    "policy": {
        "ownerTask": "M8-3.2",
        "verificationLabel": "POLICY",
        "casePrefix": "M8Q-POL",
        "purpose": "two-client policy pin convergence, fresh warrants, CAS loss and restart persistence",
    },
    "review": {
        "ownerTask": "M8-3.2",
        "verificationLabel": "REVIEW",
        "casePrefix": "M8Q-REV",
        "purpose": "exception review revision continuity, grouped refusals, handoff and replacement without inherited approval",
    },
    "witness": {
        "ownerTask": "M8-3.3",
        "verificationLabel": "WITNESS",
        "casePrefix": "M8Q-WIT",
        "purpose": "independent operator epochs zero through two, HF-WIT-07, strict intersections and cut recovery",
    },
    "protected": {
        "ownerTask": "M8-3.3",
        "verificationLabel": "PROTECTED",
        "casePrefix": "M8Q-PROT",
        "purpose": "protected publication, witness closure replay, Git rereads and portable verdicts",
    },
    "lifecycle": {
        "ownerTask": "M8-3.4",
        "verificationLabel": "LIFECYCLE",
        "casePrefix": "M8Q-LIFE",
        "purpose": "retention, cancellation, revocation, purge and no-resurrection lifecycle enforcement",
    },
    "exit": {
        "ownerTask": "M8-3.4",
        "verificationLabel": "EXIT",
        "casePrefix": "M8Q-EXIT",
        "purpose": "self-contained and object-root disconnected exit replay after service shutdown",
    },
    "backup": {
        "ownerTask": "M8-3.5",
        "verificationLabel": "BACKUP",
        "casePrefix": "M8Q-BACK",
        "purpose": "encrypted snapshots, continuous journal coverage, key separation and corrupt-backup quarantine",
    },
    "restore": {
        "ownerTask": "M8-3.5",
        "verificationLabel": "RESTORE",
        "casePrefix": "M8Q-REST",
        "purpose": "timed forward restore, pending intent reconciliation, floors, tombstones and quarantined readiness",
    },
    "incident": {
        "ownerTask": "M8-3.5",
        "verificationLabel": "INCIDENT",
        "casePrefix": "M8Q-INC",
        "purpose": "SEV containment, disclosure and fork response, audit loss, telemetry uncertainty and dual approval",
    },
    "rollout": {
        "ownerTask": "M8-3.6",
        "verificationLabel": "ROLLOUT",
        "casePrefix": "M8Q-ROLL",
        "purpose": "readers-first canary, measured workload, abort on both sides of activation and forward recovery",
    },
}
NATIVE_SUITE = "native"
REAL_SUITE_ORDER = list(NON_NATIVE_SUITES) + [NATIVE_SUITE]

NATIVE_SETS: dict[str, dict[str, Any]] = {
    "linux": {
        "host": "linux",
        "backend": "linux-unshare-user-net",
        "ownerTask": "M8-4.3",
        "verificationLabel": "NATIVE",
        "registeredCaseIds": [f"M8Q-NATIVE-LINUX-{index:03d}" for index in range(1, 5)],
        "inheritedM7CaseIds": [f"M7Q-NATIVE-LINUX-{index:03d}" for index in range(1, 5)],
    },
    "windows": {
        "host": "windows",
        "backend": "windows-appcontainer",
        "ownerTask": "M8-4.4",
        "verificationLabel": "NATIVE",
        "registeredCaseIds": [f"M8Q-NATIVE-WINDOWS-{index:03d}" for index in range(1, 6)],
        "inheritedM7CaseIds": [f"M7Q-NATIVE-WINDOWS-{index:03d}" for index in range(1, 6)],
    },
}

REQUIRED_PREREQUISITES: dict[str, dict[str, Any]] = {
    "PREREQ-SYNTHETIC-BOUNDARY": {
        "appliesTo": "all-real-and-native-cases",
        "failure": "external tenant data, a production target, an open-G1/G3 claim, or a freeze/release claim appears in configuration or evidence",
        "effect": "FAIL before payload access with zero cases executed, zero durable effects, no external connection and no approval relabeling",
        "runnerCode": ERR_PRODUCTION_TARGET,
        "zeroDurableEffects": True,
    },
    "PREREQ-OPERATOR-PROFILE": {
        "appliesTo": "non-native-real-cases",
        "failure": "ORD_M7_TEST_PROFILE or --profile is absent, unreadable, malformed, secret-bearing or not operator supplied",
        "effect": "BLOCKED-EXTERNAL before name resolution or connection; zero cases execute and no provisioning, payload access or mutation occurs",
        "runnerCode": ERR_PREREQUISITE,
        "zeroDurableEffects": True,
    },
    "PREREQ-LOCAL-APPROVAL": {
        "appliesTo": "non-native-real-cases",
        "failure": "the disposable-environment authorization reference, destruction authorization, scope or exact local-lab binding is absent or stale",
        "effect": "BLOCKED-EXTERNAL before connection; the runner does not provision a replacement or infer permission",
        "runnerCode": ERR_PREREQUISITE,
        "zeroDurableEffects": True,
    },
    "PREREQ-RESOLUTION-ISOLATION": {
        "appliesTo": "non-native-real-cases",
        "failure": "an endpoint resolves outside the authorized local lab, uses a public route, carries userinfo/query/fragment data or lacks an exact identity pin",
        "effect": "BLOCKED-EXTERNAL before the first connection; no application bytes are sent and no state is allocated",
        "runnerCode": ERR_PRODUCTION_TARGET,
        "zeroDurableEffects": True,
    },
    "PREREQ-DISTINCT-CUSTODY": {
        "appliesTo": "non-native-real-cases",
        "failure": "service, database, backup and witness administration, key custody or failure domains cannot be shown to be distinct",
        "effect": "BLOCKED-EXTERNAL before execution; process IDs alone are not independence evidence",
        "runnerCode": ERR_PREREQUISITE,
        "zeroDurableEffects": True,
    },
    "PREREQ-LIVE-SERVICES": {
        "appliesTo": "non-native-real-cases",
        "failure": "any required hosted, PostgreSQL, backup, telemetry or witness process is absent, embedded, mocked or not independently observable",
        "effect": "BLOCKED-EXTERNAL before case execution; a contract oracle or simulator cannot substitute",
        "runnerCode": ERR_PREREQUISITE,
        "zeroDurableEffects": True,
    },
    "PREREQ-CASE-REGISTRATION": {
        "appliesTo": "all-real-and-native-cases",
        "failure": "the selected suite is empty, has duplicate IDs, omits assertions, or selects a case outside the immutable M8 registry",
        "effect": "FAIL closed with ERR_M8_ZERO_CASES or ERR_M8_DUPLICATE_ID before any adapter connects",
        "runnerCode": ERR_ZERO_CASES,
        "zeroDurableEffects": True,
    },
    "PREREQ-ADAPTER-RUNNER": {
        "appliesTo": "non-native-real-cases",
        "failure": "the owning production-adapter runner is absent, stale, mismatched to the candidate or not independently executable",
        "effect": "BLOCKED-EXTERNAL after profile validation but before connection; the missing runner remains a failed prerequisite",
        "runnerCode": ERR_PREREQUISITE,
        "zeroDurableEffects": True,
    },
    "PREREQ-CANDIDATE-PINS": {
        "appliesTo": "all-real-and-native-cases",
        "failure": "source, lockfile, toolchain, binary, configuration, fixture, case or fragment digests are missing, dirty, stale or inconsistent",
        "effect": "BLOCKED-EXTERNAL before execution; evidence cannot transfer silently to a changed candidate",
        "runnerCode": ERR_PREREQUISITE,
        "zeroDurableEffects": True,
    },
    "PREREQ-REAL-OBSERVABILITY": {
        "appliesTo": "non-native-real-cases",
        "failure": "process, network, database or custody sequence, before/after state, authoritative reread or durable effect observation is missing",
        "effect": "FAIL or BLOCKED-EXTERNAL without qualification credit; unobserved actions are never real results",
        "runnerCode": ERR_SIMULATED_REAL_MODE,
        "zeroDurableEffects": True,
    },
    "PREREQ-SECRET-REDACTION": {
        "appliesTo": "all-profiles-artifacts-evidence-and-output",
        "failure": "raw credentials, private keys, bearer material, embedded endpoint credentials or secret-shaped literals appear",
        "effect": "FAIL before use or printing with redacted error output; scoped credential references and digests carry no secret value",
        "runnerCode": ERR_SECRET_IN_OUTPUT,
        "zeroDurableEffects": True,
    },
    "PREREQ-NATIVE-ISOLATION": {
        "appliesTo": "native-cases-only",
        "failure": "the actual Linux network-namespace or Windows AppContainer probe, read-only input, spaced-path or exit-propagation control is unavailable",
        "effect": "BLOCKED-EXTERNAL on the affected native host only; no proxy-only, emulated or inherited host result qualifies",
        "runnerCode": ERR_PREREQUISITE,
        "zeroDurableEffects": True,
    },
}

_VALIDATORS = bind_validators(
    default_code=ERR_REGISTRY,
    error_schema=ERROR_SCHEMA,
    secret_error_code=ERR_SECRET_IN_OUTPUT,
)
require_object = _VALIDATORS["require_object"]
require_array = _VALIDATORS["require_array"]
require_string = _VALIDATORS["require_string"]
require_bool = _VALIDATORS["require_bool"]
require_int = _VALIDATORS["require_int"]
require_keys = _VALIDATORS["require_keys"]
reject_unknown_keys = _VALIDATORS["reject_unknown_keys"]
require_exact_keys = _VALIDATORS["require_exact_keys"]
require_digest = _VALIDATORS["require_digest"]
scan_for_secrets = _VALIDATORS["scan_for_secrets"]
safe_error_json = _VALIDATORS["safe_error_json"]


def require_unique_strings(values: list[Any], path: str, code: str) -> list[str]:
    result: list[str] = []
    seen: set[str] = set()
    for value in values:
        text = require_string(value, path, code)
        if text in seen:
            fail(ERR_DUPLICATE_ID, "duplicate identifier", f"{path}.{text}")
        seen.add(text)
        result.append(text)
    return result


def _validate_string_set(values: list[Any], allowed: set[str], path: str, code: str) -> list[str]:
    result = require_unique_strings(values, path, code)
    for value in result:
        if value not in allowed:
            fail(code, "identifier is outside the pinned vocabulary", f"{path}.{value}")
    return result


def validate_evidence_schema_document(schema_doc: Any) -> dict[str, Any]:
    scan_for_secrets(schema_doc, "$")
    root = require_object(schema_doc, "$", ERR_SCHEMA)
    if root.get("$schema") != "https://json-schema.org/draft/2020-12/schema":
        fail(ERR_SCHEMA, "evidence schema must use JSON Schema 2020-12", "$.$schema")
    if root.get("$id") != "https://ordinality.invalid/schemas/pqvcs/m8-qualification-evidence/v1":
        fail(ERR_SCHEMA, "evidence schema id mismatch", "$.$id")
    if root.get("type") != "object" or root.get("additionalProperties") is not False:
        fail(ERR_SCHEMA, "evidence schema root must be a closed object", "$")
    expected = {
        "schema",
        "runId",
        "suite",
        "nativeSet",
        "mode",
        "task",
        "generatedAtMs",
        "candidate",
        "topology",
        "profile",
        "fixture",
        "execution",
        "summary",
        "cases",
        "redaction",
    }
    if set(require_array(root.get("required"), "$.required", ERR_SCHEMA)) != expected:
        fail(ERR_SCHEMA, "evidence schema required-field set mismatch", "$.required")
    properties = require_object(root.get("properties"), "$.properties", ERR_SCHEMA)
    if set(properties) != expected:
        fail(ERR_SCHEMA, "evidence schema property set mismatch", "$.properties")
    if require_object(properties.get("schema"), "$.properties.schema", ERR_SCHEMA).get("const") != EVIDENCE_SCHEMA:
        fail(ERR_SCHEMA, "evidence schema const mismatch", "$.properties.schema.const")
    suite_property = require_object(properties.get("suite"), "$.properties.suite", ERR_SCHEMA)
    if suite_property.get("enum") != REAL_SUITE_ORDER:
        fail(ERR_SCHEMA, "evidence schema suite enum mismatch", "$.properties.suite.enum")
    native_set_property = require_object(properties.get("nativeSet"), "$.properties.nativeSet", ERR_SCHEMA)
    if native_set_property.get("enum") != ["linux", "windows", None]:
        fail(ERR_SCHEMA, "evidence schema nativeSet enum mismatch", "$.properties.nativeSet.enum")
    mode_property = require_object(properties.get("mode"), "$.properties.mode", ERR_SCHEMA)
    if mode_property.get("enum") != ["real"]:
        fail(ERR_SCHEMA, "evidence schema mode enum mismatch", "$.properties.mode.enum")
    cases_schema = require_object(properties.get("cases"), "$.properties.cases", ERR_SCHEMA)
    case_schema = require_object(cases_schema.get("items"), "$.properties.cases.items", ERR_SCHEMA)
    case_properties = require_object(case_schema.get("properties"), "$.properties.cases.items.properties", ERR_SCHEMA)
    case_id_schema = require_object(case_properties.get("caseId"), "$.properties.cases.items.properties.caseId", ERR_SCHEMA)
    if case_id_schema.get("pattern") != CASE_ID_RE.pattern:
        fail(ERR_SCHEMA, "evidence schema case id pattern mismatch", "$.properties.cases.items.properties.caseId.pattern")
    status_schema = require_object(case_properties.get("status"), "$.properties.cases.items.properties.status", ERR_SCHEMA)
    if status_schema.get("enum") != ["PASS", "FAIL", "BLOCKED-EXTERNAL", "PENDING-FOUNDER"]:
        fail(ERR_SCHEMA, "evidence schema status enum mismatch", "$.properties.cases.items.properties.status.enum")
    execution_schema = require_object(properties.get("execution"), "$.properties.execution", ERR_SCHEMA)
    execution_properties = require_object(execution_schema.get("properties"), "$.properties.execution.properties", ERR_SCHEMA)
    adapter_schema = require_object(execution_properties.get("adapterKind"), "$.properties.execution.properties.adapterKind", ERR_SCHEMA)
    for adapter in ("production-adapter", "native-isolation-adapter", "simulator", "mock", "in-process"):
        if adapter not in adapter_schema.get("enum", []):
            fail(ERR_SCHEMA, "evidence schema omits a required adapterKind enum", "$.properties.execution.properties.adapterKind.enum")
    redaction_schema = require_object(properties.get("redaction"), "$.properties.redaction", ERR_SCHEMA)
    redaction_properties = require_object(redaction_schema.get("properties"), "$.properties.redaction.properties", ERR_SCHEMA)
    scanner_schema = require_object(redaction_properties.get("scanner"), "$.properties.redaction.properties.scanner", ERR_SCHEMA)
    if scanner_schema.get("const") != SECRET_SCANNER:
        fail(ERR_SCHEMA, "evidence schema redaction scanner mismatch", "$.properties.redaction.properties.scanner.const")
    return root


def validate_case_registry(registry: Any, *, _m7_case_ids_out: set[str] | None = None) -> dict[str, Any]:
    scan_for_secrets(registry, "$")
    root = require_object(registry, "$", ERR_REGISTRY)
    allowed = {
        "schema",
        "task",
        "status",
        "revision",
        "acceptanceCriteria",
        "boundary",
        "contractReferences",
        "m7Baseline",
        "topology",
        "suiteRegistry",
        "nativeSets",
        "prerequisites",
        "caseFragments",
        "runnerPaths",
        "evidenceOverlay",
    }
    require_exact_keys(root, allowed, "$", ERR_REGISTRY)
    if root["schema"] != REGISTRY_SCHEMA:
        fail(ERR_REGISTRY, "case registry schema mismatch", "$.schema")
    if root["task"] != "M8-0.2":
        fail(ERR_REGISTRY, "case registry owner mismatch", "$.task")
    if root["status"] != "registered-real-lane-case-overlay":
        fail(ERR_REGISTRY, "case registry status mismatch", "$.status")
    require_int(root["revision"], "$.revision", 1, ERR_REGISTRY)
    if root["acceptanceCriteria"] != ["AC-01", "AC-03", "AC-14"]:
        fail(ERR_REGISTRY, "M8-0.2 acceptance criteria mismatch", "$.acceptanceCriteria")

    boundary = require_object(root["boundary"], "$.boundary", ERR_REGISTRY)
    boundary_keys = {
        "syntheticOnly",
        "externalTenantData",
        "externalAdmission",
        "g1",
        "g2",
        "g3",
        "freeze",
        "realResultSimulation",
        "contractResultSubstitution",
        "productionDeployment",
    }
    require_exact_keys(boundary, boundary_keys, "$.boundary", ERR_REGISTRY)
    exact_boundary = {
        "syntheticOnly": True,
        "externalTenantData": False,
        "externalAdmission": "closed-prohibited",
        "g1": "closed",
        "g2": "continue-local-engineering-only",
        "g3": "ineligible",
        "freeze": "candidate-only-no-1.0-freeze",
        "realResultSimulation": "prohibited",
        "contractResultSubstitution": "prohibited",
        "productionDeployment": "prohibited",
    }
    for key, expected in exact_boundary.items():
        if boundary.get(key) != expected:
            fail(ERR_PRODUCTION_TARGET, "synthetic/local-only boundary drifted", f"$.boundary.{key}")

    references = require_object(root["contractReferences"], "$.contractReferences", ERR_REGISTRY)
    reference_keys = {"requirements", "design", "tasks", "wireCompatibility", "m7Manifest", "m7EvidenceSchema", "m7ServiceFixtureContract"}
    require_exact_keys(references, reference_keys, "$.contractReferences", ERR_REGISTRY)
    for key in sorted(reference_keys):
        relative = require_string(references.get(key), f"$.contractReferences.{key}", ERR_REGISTRY)
        if relative.startswith("/") or ".." in Path(relative).parts or not (REPO / relative).is_file():
            fail(ERR_REGISTRY, "contract reference is missing or escapes the repository", f"$.contractReferences.{key}")

    baseline = require_object(root["m7Baseline"], "$.m7Baseline", ERR_REGISTRY)
    require_exact_keys(baseline, {"manifestPath", "manifestDigest", "suiteIds", "suiteModes"}, "$.m7Baseline", ERR_REGISTRY)
    if baseline.get("manifestPath") != "docs/m7/qualification-case-manifest.json":
        fail(ERR_REGISTRY, "M7 baseline path mismatch", "$.m7Baseline.manifestPath")
    if baseline.get("manifestDigest") != sha384_file(M7_MANIFEST_PATH):
        fail(ERR_REGISTRY, "immutable M7 manifest digest changed", "$.m7Baseline.manifestDigest")
    m7_manifest = load_json_file(M7_MANIFEST_PATH, ERR_REGISTRY)
    if _m7_case_ids_out is not None: _m7_case_ids_out.update(extract_m7_case_ids(m7_manifest, ERR_FRAGMENT))
    m7_suites = require_object(m7_manifest.get("suites"), "$.m7Baseline.suites", ERR_REGISTRY)
    if baseline.get("suiteIds") != REAL_SUITE_ORDER:
        fail(ERR_REGISTRY, "M8 overlay does not preserve the required M7 suite IDs", "$.m7Baseline.suiteIds")
    expected_modes = {suite: "real" for suite in REAL_SUITE_ORDER}
    if baseline.get("suiteModes") != expected_modes:
        fail(ERR_REGISTRY, "M8 overlay does not preserve the required M7 suite modes", "$.m7Baseline.suiteModes")
    for suite in REAL_SUITE_ORDER:
        if suite not in m7_suites or m7_suites[suite].get("mode") != "real":
            fail(ERR_REGISTRY, "M7 suite ID or mode is not preserved", f"$.m7Baseline.suiteModes.{suite}")

    topology = require_object(root["topology"], "$.topology", ERR_REGISTRY)
    topology_keys = {"environment", "overlay", "services", "teams", "clients", "operatorProfileVariable", "profileRequiredForNative"}
    require_exact_keys(topology, topology_keys, "$.topology", ERR_REGISTRY)
    if topology.get("environment") != M7_DISPOSABLE_ENVIRONMENT:
        fail(ERR_REGISTRY, "operator profile environment mismatch", "$.topology.environment")
    if topology.get("overlay") != M8_DISPOSABLE_TOPOLOGY:
        fail(ERR_REGISTRY, "M8 topology overlay marker mismatch", "$.topology.overlay")
    if topology.get("operatorProfileVariable") != "ORD_M7_TEST_PROFILE":
        fail(ERR_REGISTRY, "operator profile variable mismatch", "$.topology.operatorProfileVariable")
    if topology.get("profileRequiredForNative") is not False:
        fail(ERR_REGISTRY, "native lane must not require an operator profile", "$.topology.profileRequiredForNative")
    if topology.get("teams") != ["TEAM-ALPHA", "TEAM-BETA"] or topology.get("clients") != ["CLIENT-A1", "CLIENT-A2", "CLIENT-B1", "CLIENT-B2"]:
        fail(ERR_REGISTRY, "topology team or client set mismatch", "$.topology")
    services = require_object(topology.get("services"), "$.topology.services", ERR_REGISTRY)
    if set(services) != set(TOPOLOGY_SERVICES):
        fail(ERR_REGISTRY, "topology service identity set mismatch", "$.topology.services")
    for service_id, kind in TOPOLOGY_SERVICES.items():
        service = require_object(services.get(service_id), f"$.topology.services.{service_id}", ERR_REGISTRY)
        require_exact_keys(service, {"kind", "independence", "required"}, f"$.topology.services.{service_id}", ERR_REGISTRY)
        if service.get("kind") != kind or service.get("required") is not True:
            fail(ERR_REGISTRY, "topology service kind or requirement drifted", f"$.topology.services.{service_id}")
        require_string(service.get("independence"), f"$.topology.services.{service_id}.independence", ERR_REGISTRY)

    suites = require_object(root["suiteRegistry"], "$.suiteRegistry", ERR_REGISTRY)
    if list(suites) != REAL_SUITE_ORDER:
        fail(ERR_REGISTRY, "suite registry does not enumerate the twelve non-native suites plus native in order", "$.suiteRegistry")
    for suite in REAL_SUITE_ORDER:
        suite_obj = require_object(suites.get(suite), f"$.suiteRegistry.{suite}", ERR_REGISTRY)
        suite_keys = {"mode", "native", "ownerTasks", "verificationLabel", "command", "inheritedM7SuiteId", "inheritedM7Mode", "prerequisites", "minimumCaseCount", "purpose"}
        require_exact_keys(suite_obj, suite_keys, f"$.suiteRegistry.{suite}", ERR_REGISTRY)
        if suite_obj.get("mode") != "real" or suite_obj.get("inheritedM7SuiteId") != suite or suite_obj.get("inheritedM7Mode") != "real":
            fail(ERR_MODE, "suite mode or M7 inheritance mismatch", f"$.suiteRegistry.{suite}")
        expected_command = f"python scripts/m7-qualify.py {suite} --mode real"
        if suite_obj.get("command") != expected_command:
            fail(ERR_REGISTRY, "suite verification command mismatch", f"$.suiteRegistry.{suite}.command")
        require_string(suite_obj.get("purpose"), f"$.suiteRegistry.{suite}.purpose", ERR_REGISTRY)
        require_int(suite_obj.get("minimumCaseCount"), f"$.suiteRegistry.{suite}.minimumCaseCount", 1, ERR_REGISTRY)
        owner_tasks = require_array(suite_obj.get("ownerTasks"), f"$.suiteRegistry.{suite}.ownerTasks", ERR_REGISTRY)
        if not owner_tasks or any(not TASK_ID_RE.fullmatch(require_string(task, f"$.suiteRegistry.{suite}.ownerTasks", ERR_REGISTRY)) for task in owner_tasks):
            fail(ERR_REGISTRY, "suite owner task is outside the M8 DAG", f"$.suiteRegistry.{suite}.ownerTasks")
        prerequisites = require_array(suite_obj.get("prerequisites"), f"$.suiteRegistry.{suite}.prerequisites", ERR_REGISTRY)
        if not prerequisites:
            fail(ERR_PREREQUISITE, "suite has no pinned failed-prerequisite controls", f"$.suiteRegistry.{suite}.prerequisites")
        for prerequisite in prerequisites:
            if prerequisite not in REQUIRED_PREREQUISITES:
                fail(ERR_PREREQUISITE, "suite references an unknown prerequisite", f"$.suiteRegistry.{suite}.prerequisites.{prerequisite}")
        if suite == NATIVE_SUITE:
            if suite_obj.get("native") is not True or suite_obj.get("verificationLabel") != "NATIVE":
                fail(ERR_REGISTRY, "native suite metadata mismatch", f"$.suiteRegistry.{suite}")
            if sorted(suite_obj.get("ownerTasks")) != ["M8-4.3", "M8-4.4"]:
                fail(ERR_REGISTRY, "native suite owner tasks mismatch", f"$.suiteRegistry.{suite}.ownerTasks")
            if "PREREQ-NATIVE-ISOLATION" not in prerequisites or "PREREQ-OPERATOR-PROFILE" in prerequisites:
                fail(ERR_PREREQUISITE, "native prerequisite set mismatch", f"$.suiteRegistry.{suite}.prerequisites")
        else:
            expected = NON_NATIVE_SUITES[suite]
            if suite_obj.get("native") is not False or suite_obj.get("verificationLabel") != expected["verificationLabel"]:
                fail(ERR_REGISTRY, "non-native suite metadata mismatch", f"$.suiteRegistry.{suite}")
            if suite_obj.get("ownerTasks") != [expected["ownerTask"]]:
                fail(ERR_REGISTRY, "non-native suite owner mismatch", f"$.suiteRegistry.{suite}.ownerTasks")
            if suite_obj.get("purpose") != expected["purpose"]:
                fail(ERR_REGISTRY, "non-native suite purpose mismatch", f"$.suiteRegistry.{suite}.purpose")
            for required in ("PREREQ-SYNTHETIC-BOUNDARY", "PREREQ-OPERATOR-PROFILE", "PREREQ-ADAPTER-RUNNER", "PREREQ-CASE-REGISTRATION"):
                if required not in prerequisites:
                    fail(ERR_PREREQUISITE, "non-native suite omits a required failed prerequisite", f"$.suiteRegistry.{suite}.prerequisites.{required}")

    native_sets = require_object(root["nativeSets"], "$.nativeSets", ERR_REGISTRY)
    if set(native_sets) != {"linux", "windows"}:
        fail(ERR_REGISTRY, "both native sets are required", "$.nativeSets")
    for lane, expected in NATIVE_SETS.items():
        native_obj = require_object(native_sets.get(lane), f"$.nativeSets.{lane}", ERR_REGISTRY)
        native_keys = {"suite", "mode", "host", "backend", "ownerTask", "verificationLabel", "command", "profileRequired", "fragment", "registeredCaseIds", "inheritedM7CaseIds"}
        require_exact_keys(native_obj, native_keys, f"$.nativeSets.{lane}", ERR_REGISTRY)
        expected_values = {
            "suite": "native",
            "mode": "real",
            "host": expected["host"],
            "backend": expected["backend"],
            "ownerTask": expected["ownerTask"],
            "verificationLabel": "NATIVE",
            "command": "python scripts/m7-qualify.py native --mode real",
            "profileRequired": False,
            "fragment": f"docs/m8/case-fragments/native-{lane}.json",
            "registeredCaseIds": expected["registeredCaseIds"],
            "inheritedM7CaseIds": expected["inheritedM7CaseIds"],
        }
        for key, expected_value in expected_values.items():
            if native_obj.get(key) != expected_value:
                fail(ERR_REGISTRY, "native set metadata mismatch", f"$.nativeSets.{lane}.{key}")

    prerequisites = require_object(root["prerequisites"], "$.prerequisites", ERR_REGISTRY)
    if set(prerequisites) != set(REQUIRED_PREREQUISITES):
        fail(ERR_PREREQUISITE, "failed-prerequisite set mismatch", "$.prerequisites")
    for prerequisite_id, expected in REQUIRED_PREREQUISITES.items():
        actual = require_object(prerequisites.get(prerequisite_id), f"$.prerequisites.{prerequisite_id}", ERR_REGISTRY)
        require_exact_keys(actual, {"appliesTo", "failure", "effect", "runnerCode", "zeroDurableEffects"}, f"$.prerequisites.{prerequisite_id}", ERR_REGISTRY)
        for key, expected_value in expected.items():
            if actual.get(key) != expected_value:
                fail(ERR_PREREQUISITE, "failed prerequisite exact effect drifted", f"$.prerequisites.{prerequisite_id}.{key}")

    fragments = require_array(root["caseFragments"], "$.caseFragments", ERR_REGISTRY)
    if len(fragments) != len(NON_NATIVE_SUITES) + 2:
        fail(ERR_REGISTRY, "case fragment registry must cover twelve non-native suites and two native sets", "$.caseFragments")
    fragment_paths: set[str] = set()
    covered_suites: set[str] = set()
    covered_native_sets: set[str] = set()
    for fragment_ref in fragments:
        fragment_obj = require_object(fragment_ref, "$.caseFragments[]", ERR_REGISTRY)
        require_exact_keys(fragment_obj, {"suite", "nativeSet", "path", "digest", "caseCount", "status"}, "$.caseFragments[]", ERR_REGISTRY)
        suite = require_string(fragment_obj.get("suite"), "$.caseFragments[].suite", ERR_REGISTRY)
        path_text = require_string(fragment_obj.get("path"), "$.caseFragments[].path", ERR_REGISTRY)
        if path_text in fragment_paths:
            fail(ERR_DUPLICATE_ID, "duplicate case fragment path", f"$.caseFragments.{path_text}")
        fragment_paths.add(path_text)
        path = Path(path_text)
        if path.is_absolute() or ".." in path.parts or not path_text.startswith("docs/m8/case-fragments/"):
            fail(ERR_REGISTRY, "case fragment path escapes the M8 fragment directory", "$.caseFragments[].path")
        require_digest(fragment_obj.get("digest"), "$.caseFragments[].digest", ERR_REGISTRY)
        require_int(fragment_obj.get("caseCount"), "$.caseFragments[].caseCount", 1, ERR_REGISTRY)
        if fragment_obj.get("status") != "registered":
            fail(ERR_REGISTRY, "case fragment status mismatch", "$.caseFragments[].status")
        if suite == NATIVE_SUITE:
            native_set = require_string(fragment_obj.get("nativeSet"), "$.caseFragments[].nativeSet", ERR_REGISTRY)
            if native_set not in NATIVE_SETS:
                fail(ERR_REGISTRY, "native fragment references an unknown native set", "$.caseFragments[].nativeSet")
            covered_native_sets.add(native_set)
        else:
            if fragment_obj.get("nativeSet") is not None:
                fail(ERR_REGISTRY, "non-native fragment must have a null nativeSet", "$.caseFragments[].nativeSet")
            if suite not in NON_NATIVE_SUITES:
                fail(ERR_REGISTRY, "fragment references an unknown suite", "$.caseFragments[].suite")
            covered_suites.add(suite)
    if covered_suites != set(NON_NATIVE_SUITES) or covered_native_sets != set(NATIVE_SETS):
        fail(ERR_REGISTRY, "case fragments do not cover every suite and native set", "$.caseFragments")

    runner_paths = require_object(root["runnerPaths"], "$.runnerPaths", ERR_REGISTRY)
    expected_runner_paths = {
        "qualificationRunner": "scripts/m7-qualify.py",
        "fragmentChecker": "scripts/m8-check.py",
        "replayRunner": "scripts/m8_replay.py",
        "evidenceSchema": "docs/m8/qualification-evidence-schema.json",
        "topologyContract": "docs/m8/disposable-topology-contract.md",
        "tests": "docs/m8/test_qualification_cases.py",
    }
    require_exact_keys(runner_paths, set(expected_runner_paths), "$.runnerPaths", ERR_REGISTRY)
    for key, expected in expected_runner_paths.items():
        if runner_paths.get(key) != expected:
            fail(ERR_REGISTRY, "runner path mismatch", f"$.runnerPaths.{key}")

    overlay = require_object(root["evidenceOverlay"], "$.evidenceOverlay", ERR_REGISTRY)
    overlay_keys = {"schema", "statuses", "outcomeVocabulary", "negativeOutcomeVocabulary", "observationKinds", "evidenceBinding", "realExecutionRules"}
    require_exact_keys(overlay, overlay_keys, "$.evidenceOverlay", ERR_REGISTRY)
    if overlay.get("schema") != EVIDENCE_SCHEMA:
        fail(ERR_SCHEMA, "evidence overlay schema mismatch", "$.evidenceOverlay.schema")
    if overlay.get("statuses") != ["PASS", "FAIL", "BLOCKED-EXTERNAL", "PENDING-FOUNDER"]:
        fail(ERR_REGISTRY, "evidence status vocabulary mismatch", "$.evidenceOverlay.statuses")
    if overlay.get("outcomeVocabulary") != OUTCOME_VOCABULARY:
        fail(ERR_REGISTRY, "outcome vocabulary mismatch", "$.evidenceOverlay.outcomeVocabulary")
    if overlay.get("negativeOutcomeVocabulary") != NEGATIVE_OUTCOMES:
        fail(ERR_REGISTRY, "negative outcome vocabulary mismatch", "$.evidenceOverlay.negativeOutcomeVocabulary")
    if set(overlay.get("observationKinds", [])) != OBSERVATION_KINDS:
        fail(ERR_REGISTRY, "observation vocabulary mismatch", "$.evidenceOverlay.observationKinds")
    require_exact_keys(
        require_object(overlay.get("evidenceBinding"), "$.evidenceOverlay.evidenceBinding", ERR_REGISTRY),
        {"runDirectoryVariable", "networkLookup", "selfSigning"},
        "$.evidenceOverlay.evidenceBinding",
        ERR_REGISTRY,
    )
    binding = overlay["evidenceBinding"]
    if binding.get("runDirectoryVariable") != "ORD_M8_EVIDENCE_DIR" or binding.get("networkLookup") != "prohibited" or binding.get("selfSigning") != "prohibited":
        fail(ERR_REGISTRY, "evidence binding boundary mismatch", "$.evidenceOverlay.evidenceBinding")
    rules = require_array(overlay.get("realExecutionRules"), "$.evidenceOverlay.realExecutionRules", ERR_REGISTRY)
    for required_rule in (
        "production-adapter-only-for-non-native-real-cases",
        "native-isolation-adapter-only-for-native-cases",
        "simulated-mock-and-in-process-results-rejected",
        "contract-oracles-never-substitute-for-real-runs",
        "authoritative-fresh-reread-required-before-acknowledgement",
    ):
        if required_rule not in rules:
            fail(ERR_REGISTRY, "real execution rule missing", f"$.evidenceOverlay.realExecutionRules.{required_rule}")
    return root


def _validate_evidence_ref(value: Any, path: str, code: str = ERR_EVIDENCE) -> None:
    ref = require_object(value, path, code)
    require_exact_keys(ref, {"kind", "digest"}, path, code)
    require_string(ref.get("kind"), f"{path}.kind", code)
    require_digest(ref.get("digest"), f"{path}.digest", code)


def validate_case_fragment(fragment: Any, fragment_path: str, registry: dict[str, Any], registered_m7_case_ids: set[str] | frozenset[str] | None = None) -> dict[str, Any]:
    scan_for_secrets(fragment, "$")
    root = require_object(fragment, "$", ERR_FRAGMENT)
    allowed = {"schema", "task", "status", "suite", "nativeSet", "mode", "ownerTask", "verificationLabel", "cases"}
    require_exact_keys(root, allowed, "$", ERR_FRAGMENT)
    if root["schema"] != FRAGMENT_SCHEMA:
        fail(ERR_FRAGMENT, "case fragment schema mismatch", "$.schema")
    if root["task"] != "M8-0.2" or root["status"] != "registered-real-lane-fragment":
        fail(ERR_FRAGMENT, "case fragment owner or status mismatch", "$.task")
    suite = require_string(root.get("suite"), "$.suite", ERR_FRAGMENT)
    if suite not in REAL_SUITE_ORDER:
        fail(ERR_FRAGMENT, "case fragment suite is not registered", "$.suite")
    if root["mode"] != "real":
        fail(ERR_MODE, "case fragment mode mismatch", "$.mode")
    native_set = root.get("nativeSet")
    if suite == NATIVE_SUITE:
        if native_set not in NATIVE_SETS:
            fail(ERR_FRAGMENT, "native fragment lacks a valid nativeSet", "$.nativeSet")
        expected_owner = NATIVE_SETS[native_set]["ownerTask"]
        expected_label = "NATIVE"
    else:
        if native_set is not None:
            fail(ERR_FRAGMENT, "non-native fragment must have a null nativeSet", "$.nativeSet")
        expected_owner = NON_NATIVE_SUITES[suite]["ownerTask"]
        expected_label = NON_NATIVE_SUITES[suite]["verificationLabel"]
    if root["ownerTask"] != expected_owner or root["verificationLabel"] != expected_label:
        fail(ERR_FRAGMENT, "case fragment owner or verification label mismatch", "$.ownerTask")

    cases = require_array(root["cases"], "$.cases", ERR_FRAGMENT)
    if not cases:
        fail(ERR_ZERO_CASES, "case fragment contains zero cases", "$.cases")
    case_ids: set[str] = set()
    suite_entry = registry["suiteRegistry"][suite]
    valid_prerequisites = set(registry["prerequisites"])
    for case in cases:
        case_obj = require_object(case, "$.cases[]", ERR_FRAGMENT)
        case_keys = {
            "caseId",
            "suite",
            "mode",
            "nativeSet",
            "ownerTask",
            "status",
            "title",
            "acceptanceCriteria",
            "verificationLabel",
            "command",
            "expectedOutcome",
            "prerequisites",
            "topologyRefs",
            "scope",
            "inheritedM7Cases",
            "expectedEffect",
            "assertions",
            "evidenceRequirements",
        }
        require_exact_keys(case_obj, case_keys, "$.cases[]", ERR_FRAGMENT)
        case_id = require_string(case_obj.get("caseId"), "$.cases[].caseId", ERR_FRAGMENT)
        if not CASE_ID_RE.fullmatch(case_id):
            fail(ERR_FRAGMENT, "case id does not match the M8Q format", "$.cases[].caseId")
        if case_id in case_ids:
            fail(ERR_DUPLICATE_ID, "duplicate case id", f"$.cases.{case_id}")
        case_ids.add(case_id)
        if suite != NATIVE_SUITE and not case_id.startswith(NON_NATIVE_SUITES[suite]["casePrefix"] + "-"):
            fail(ERR_FRAGMENT, "case id does not use its suite prefix", f"$.cases.{case_id}")
        if suite == NATIVE_SUITE and case_id not in NATIVE_SETS[native_set]["registeredCaseIds"]:
            fail(ERR_FRAGMENT, "native case id is outside the pinned lane set", f"$.cases.{case_id}")
        for key, expected in (
            ("suite", suite),
            ("mode", "real"),
            ("nativeSet", native_set),
            ("ownerTask", expected_owner),
            ("status", "registered-real-case"),
            ("verificationLabel", expected_label),
            ("command", suite_entry["command"]),
        ):
            if case_obj.get(key) != expected:
                fail(ERR_FRAGMENT, "case metadata does not exactly match its registered suite", f"$.cases.{case_id}.{key}")
        require_string(case_obj.get("title"), f"$.cases.{case_id}.title", ERR_FRAGMENT)
        criteria = require_array(case_obj.get("acceptanceCriteria"), f"$.cases.{case_id}.acceptanceCriteria", ERR_FRAGMENT)
        if not criteria or any(not re.fullmatch(r"AC-(?:0[1-9]|1[0-4])", require_string(criterion, f"$.cases.{case_id}.acceptanceCriteria", ERR_FRAGMENT)) for criterion in criteria):
            fail(ERR_FRAGMENT, "case acceptance criteria are missing or outside AC-01..AC-14", f"$.cases.{case_id}.acceptanceCriteria")
        outcome = require_string(case_obj.get("expectedOutcome"), f"$.cases.{case_id}.expectedOutcome", ERR_FRAGMENT)
        if outcome not in OUTCOME_VOCABULARY:
            fail(ERR_FRAGMENT, "case expected outcome is outside the frozen vocabulary", f"$.cases.{case_id}.expectedOutcome")
        prerequisite_ids = _validate_string_set(require_array(case_obj.get("prerequisites"), f"$.cases.{case_id}.prerequisites", ERR_FRAGMENT), valid_prerequisites, f"$.cases.{case_id}.prerequisites", ERR_FRAGMENT)
        for required in ("PREREQ-SYNTHETIC-BOUNDARY", "PREREQ-CASE-REGISTRATION", "PREREQ-CANDIDATE-PINS", "PREREQ-SECRET-REDACTION"):
            if required not in prerequisite_ids:
                fail(ERR_PREREQUISITE, "case omits a mandatory failed prerequisite", f"$.cases.{case_id}.prerequisites.{required}")
        if suite == NATIVE_SUITE:
            if "PREREQ-NATIVE-ISOLATION" not in prerequisite_ids:
                fail(ERR_PREREQUISITE, "native case omits the isolation prerequisite", f"$.cases.{case_id}.prerequisites")
        else:
            for required in ("PREREQ-OPERATOR-PROFILE", "PREREQ-ADAPTER-RUNNER", "PREREQ-REAL-OBSERVABILITY"):
                if required not in prerequisite_ids:
                    fail(ERR_PREREQUISITE, "non-native case omits a mandatory real prerequisite", f"$.cases.{case_id}.prerequisites.{required}")
        topology_refs = _validate_string_set(require_array(case_obj.get("topologyRefs"), f"$.cases.{case_id}.topologyRefs", ERR_FRAGMENT), set(TOPOLOGY_SERVICES), f"$.cases.{case_id}.topologyRefs", ERR_FRAGMENT)
        if suite == NATIVE_SUITE:
            if topology_refs:
                fail(ERR_FRAGMENT, "native cases must not claim the hosted topology", f"$.cases.{case_id}.topologyRefs")
        elif not topology_refs:
            fail(ERR_FRAGMENT, "non-native case has no topology references", f"$.cases.{case_id}.topologyRefs")
        scope = require_object(case_obj.get("scope"), f"$.cases.{case_id}.scope", ERR_FRAGMENT)
        require_exact_keys(scope, {"tenants", "clients", "roles"}, f"$.cases.{case_id}.scope", ERR_FRAGMENT)
        _validate_string_set(require_array(scope.get("tenants"), f"$.cases.{case_id}.scope.tenants", ERR_FRAGMENT), TEAM_IDS, f"$.cases.{case_id}.scope.tenants", ERR_FRAGMENT)
        _validate_string_set(require_array(scope.get("clients"), f"$.cases.{case_id}.scope.clients", ERR_FRAGMENT), CLIENT_IDS, f"$.cases.{case_id}.scope.clients", ERR_FRAGMENT)
        _validate_string_set(require_array(scope.get("roles"), f"$.cases.{case_id}.scope.roles", ERR_FRAGMENT), ROLE_IDS, f"$.cases.{case_id}.scope.roles", ERR_FRAGMENT)
        inherited = require_array(case_obj.get("inheritedM7Cases"), f"$.cases.{case_id}.inheritedM7Cases", ERR_FRAGMENT)
        require_unique_strings(inherited, f"$.cases.{case_id}.inheritedM7Cases", ERR_FRAGMENT)
        if registered_m7_case_ids is None:
            registered_m7_case_ids = extract_m7_case_ids(load_json_file(M7_MANIFEST_PATH, ERR_FRAGMENT), ERR_FRAGMENT)
        for inherited_id in inherited:
            inherited_text = require_string(inherited_id, f"$.cases.{case_id}.inheritedM7Cases", ERR_FRAGMENT)
            if not M7_CASE_ID_RE.fullmatch(inherited_text):
                fail(ERR_FRAGMENT, "inherited case id does not use the M7Q format", f"$.cases.{case_id}.inheritedM7Cases")
            if inherited_text not in registered_m7_case_ids:
                fail(ERR_FRAGMENT, "inherited case id is not registered in the immutable M7 manifest", f"$.cases.{case_id}.inheritedM7Cases.{inherited_text}")
        if suite == NATIVE_SUITE:
            lane_prefix = f"M7Q-NATIVE-{str(native_set).upper()}-"
            suffix = case_id.rsplit("-", 1)[-1]
            expected_inherited = [f"{lane_prefix}{suffix}"]
            if inherited != expected_inherited or inherited[0] not in NATIVE_SETS[native_set]["inheritedM7CaseIds"]:
                fail(ERR_FRAGMENT, "native fragment does not preserve its one-to-one inherited M7 case mapping", f"$.cases.{case_id}.inheritedM7Cases")

        effect = require_object(case_obj.get("expectedEffect"), f"$.cases.{case_id}.expectedEffect", ERR_FRAGMENT)
        require_exact_keys(effect, {"positive", "negativeControls", "requiredObservations", "effectAccounting"}, f"$.cases.{case_id}.expectedEffect", ERR_FRAGMENT)
        positive = require_string(effect.get("positive"), f"$.cases.{case_id}.expectedEffect.positive", ERR_FRAGMENT)
        if len(positive) < 40 or "exact" not in positive.lower():
            fail(ERR_FRAGMENT, "positive effect is not an exact observable statement", f"$.cases.{case_id}.expectedEffect.positive")
        negative_controls = require_array(effect.get("negativeControls"), f"$.cases.{case_id}.expectedEffect.negativeControls", ERR_FRAGMENT)
        if not negative_controls:
            fail(ERR_FRAGMENT, "case must enumerate at least one negative control", f"$.cases.{case_id}.expectedEffect.negativeControls")
        negative_ids: set[str] = set()
        for control in negative_controls:
            control_obj = require_object(control, f"$.cases.{case_id}.expectedEffect.negativeControls[]", ERR_FRAGMENT)
            require_exact_keys(control_obj, {"id", "effect", "expectedOutcome", "zeroDurableEffect"}, f"$.cases.{case_id}.expectedEffect.negativeControls[]", ERR_FRAGMENT)
            control_id = require_string(control_obj.get("id"), f"$.cases.{case_id}.expectedEffect.negativeControls[].id", ERR_FRAGMENT)
            if control_id in negative_ids:
                fail(ERR_DUPLICATE_ID, "duplicate negative control id", f"$.cases.{case_id}.expectedEffect.negativeControls.{control_id}")
            negative_ids.add(control_id)
            require_string(control_obj.get("effect"), f"$.cases.{case_id}.expectedEffect.negativeControls.{control_id}.effect", ERR_FRAGMENT)
            if control_obj.get("expectedOutcome") not in NEGATIVE_OUTCOMES:
                fail(ERR_FRAGMENT, "negative control outcome is outside the pinned vocabulary", f"$.cases.{case_id}.expectedEffect.negativeControls.{control_id}.expectedOutcome")
            if require_bool(control_obj.get("zeroDurableEffect"), f"$.cases.{case_id}.expectedEffect.negativeControls.{control_id}.zeroDurableEffect", ERR_FRAGMENT) is not True:
                fail(ERR_FRAGMENT, "negative control must produce zero durable effects", f"$.cases.{case_id}.expectedEffect.negativeControls.{control_id}.zeroDurableEffect")
        observations = _validate_string_set(require_array(effect.get("requiredObservations"), f"$.cases.{case_id}.expectedEffect.requiredObservations", ERR_FRAGMENT), OBSERVATION_KINDS, f"$.cases.{case_id}.expectedEffect.requiredObservations", ERR_FRAGMENT)
        if len(observations) < 2:
            fail(ERR_FRAGMENT, "case requires at least two independent observation kinds", f"$.cases.{case_id}.expectedEffect.requiredObservations")
        if suite == NATIVE_SUITE:
            if "native-isolation-probe" not in observations:
                fail(ERR_FRAGMENT, "native case omits the isolation observation", f"$.cases.{case_id}.expectedEffect.requiredObservations")
        elif "authoritative-reread" not in observations or "durable-effect-count" not in observations:
            fail(ERR_FRAGMENT, "non-native case omits authoritative reread or effect accounting", f"$.cases.{case_id}.expectedEffect.requiredObservations")
        accounting = require_object(effect.get("effectAccounting"), f"$.cases.{case_id}.expectedEffect.effectAccounting", ERR_FRAGMENT)
        require_exact_keys(accounting, {"positive", "negative", "retryDelta", "uncertain"}, f"$.cases.{case_id}.expectedEffect.effectAccounting", ERR_FRAGMENT)
        if accounting.get("negative") != "zero-new-durable-effects":
            fail(ERR_FRAGMENT, "negative effect accounting must be exactly zero", f"$.cases.{case_id}.expectedEffect.effectAccounting.negative")
        if accounting.get("retryDelta") != "zero-additional-durable-effects":
            fail(ERR_FRAGMENT, "retry effect accounting must be exactly zero", f"$.cases.{case_id}.expectedEffect.effectAccounting.retryDelta")
        require_string(accounting.get("positive"), f"$.cases.{case_id}.expectedEffect.effectAccounting.positive", ERR_FRAGMENT)
        if accounting.get("uncertain") != "authoritative-reread-before-any-repeat":
            fail(ERR_FRAGMENT, "uncertain effect accounting mismatch", f"$.cases.{case_id}.expectedEffect.effectAccounting.uncertain")

        assertions = require_array(case_obj.get("assertions"), f"$.cases.{case_id}.assertions", ERR_FRAGMENT)
        if len(assertions) < 3:
            fail(ERR_FRAGMENT, "case must pin at least three assertions", f"$.cases.{case_id}.assertions")
        assertion_ids: set[str] = set()
        for assertion in assertions:
            assertion_obj = require_object(assertion, f"$.cases.{case_id}.assertions[]", ERR_FRAGMENT)
            require_exact_keys(assertion_obj, {"id", "expect"}, f"$.cases.{case_id}.assertions[]", ERR_FRAGMENT)
            assertion_id = require_string(assertion_obj.get("id"), f"$.cases.{case_id}.assertions[].id", ERR_FRAGMENT)
            if assertion_id in assertion_ids:
                fail(ERR_DUPLICATE_ID, "duplicate assertion id", f"$.cases.{case_id}.assertions.{assertion_id}")
            assertion_ids.add(assertion_id)
            require_string(assertion_obj.get("expect"), f"$.cases.{case_id}.assertions.{assertion_id}.expect", ERR_FRAGMENT)
        requirements = require_array(case_obj.get("evidenceRequirements"), f"$.cases.{case_id}.evidenceRequirements", ERR_FRAGMENT)
        if len(requirements) < 2 or any(not isinstance(item, str) or not item for item in requirements):
            fail(ERR_FRAGMENT, "case must pin at least two non-empty evidence requirements", f"$.cases.{case_id}.evidenceRequirements")
    return root


def load_registry_bundle(registry_path: Path = REGISTRY_PATH) -> dict[str, Any]:
    registered_m7_case_ids: set[str] = set()
    registry = validate_case_registry(load_json_file(registry_path, ERR_REGISTRY), _m7_case_ids_out=registered_m7_case_ids)
    validate_evidence_schema_document(load_json_file(EVIDENCE_SCHEMA_PATH, ERR_SCHEMA))
    for artifact in (TOPOLOGY_CONTRACT_PATH, TASKS_PATH, REPO / "docs" / "m8" / "test_qualification_cases.py"):
        if not artifact.is_file():
            fail(ERR_PREREQUISITE, "required M8-0.2 artifact is missing", artifact.relative_to(REPO).as_posix())
    fragments: dict[str, dict[str, Any]] = {}
    cases: list[dict[str, Any]] = []
    global_case_ids: set[str] = set()
    for fragment_ref in registry["caseFragments"]:
        relative = fragment_ref["path"]
        path = REPO / relative
        if not path.is_file():
            fail(ERR_FRAGMENT, "registered case fragment is missing", relative)
        if sha384_file(path) != fragment_ref["digest"]:
            fail(ERR_FRAGMENT, "case fragment digest does not match the registry pin", relative)
        fragment = validate_case_fragment(load_json_file(path, ERR_FRAGMENT), relative, registry, registered_m7_case_ids=registered_m7_case_ids)
        if fragment["suite"] != fragment_ref["suite"] or fragment.get("nativeSet") != fragment_ref["nativeSet"]:
            fail(ERR_FRAGMENT, "case fragment identity does not match the registry entry", relative)
        if len(fragment["cases"]) != fragment_ref["caseCount"]:
            fail(ERR_ZERO_CASES, "case fragment count does not match the registry entry", relative)
        for case in fragment["cases"]:
            if case["caseId"] in global_case_ids:
                fail(ERR_DUPLICATE_ID, "duplicate case id across fragments", case["caseId"])
            global_case_ids.add(case["caseId"])
            cases.append(case)
        fragments[relative] = fragment
    suite_counts = {suite: 0 for suite in REAL_SUITE_ORDER}
    for case in cases:
        suite_counts[case["suite"]] += 1
    for suite, count in suite_counts.items():
        minimum = registry["suiteRegistry"][suite]["minimumCaseCount"]
        if count < minimum:
            fail(ERR_ZERO_CASES, "suite case count is below the registered minimum", f"$.suiteRegistry.{suite}.minimumCaseCount")
    return {"registry": registry, "fragments": fragments, "cases": cases, "suiteCounts": suite_counts}


def validate_run_evidence(
    evidence: Any,
    *,
    expected_suite: str | None = None,
    expected_case_ids: set[str] | None = None,
    bundle: dict[str, Any] | None = None,
) -> dict[str, Any]:
    scan_for_secrets(evidence, "$")
    root = require_object(evidence, "$", ERR_EVIDENCE)
    expected_keys = {
        "schema",
        "runId",
        "suite",
        "nativeSet",
        "mode",
        "task",
        "generatedAtMs",
        "candidate",
        "topology",
        "profile",
        "fixture",
        "execution",
        "summary",
        "cases",
        "redaction",
    }
    require_exact_keys(root, expected_keys, "$", ERR_EVIDENCE)
    if root["schema"] != EVIDENCE_SCHEMA:
        fail(ERR_SCHEMA, "run evidence schema mismatch", "$.schema")
    suite = require_string(root.get("suite"), "$.suite", ERR_EVIDENCE)
    if suite not in REAL_SUITE_ORDER:
        fail(ERR_EVIDENCE, "run evidence suite is not registered", "$.suite")
    if expected_suite is not None and suite != expected_suite:
        fail(ERR_MODE, "run evidence suite does not match the requested lane", "$.suite")
    native_set = root.get("nativeSet")
    if suite == NATIVE_SUITE:
        if native_set not in NATIVE_SETS:
            fail(ERR_EVIDENCE, "native run evidence must identify the linux or windows nativeSet", "$.nativeSet")
        expected_task = NATIVE_SETS[native_set]["ownerTask"]
    else:
        if native_set is not None:
            fail(ERR_EVIDENCE, "non-native run evidence must have a null nativeSet", "$.nativeSet")
        expected_task = NON_NATIVE_SUITES[suite]["ownerTask"]
    if root["mode"] != "real":
        fail(ERR_MODE, "M8 qualification evidence must use real mode", "$.mode")
    task_id = require_string(root.get("task"), "$.task", ERR_EVIDENCE)
    if not TASK_ID_RE.fullmatch(task_id):
        fail(ERR_EVIDENCE, "evidence task is outside the M8 DAG", "$.task")
    if task_id != expected_task:
        fail(ERR_EVIDENCE, "evidence task does not own the selected real lane", "$.task")
    require_string(root.get("runId"), "$.runId", ERR_EVIDENCE)
    require_int(root.get("generatedAtMs"), "$.generatedAtMs", 0, ERR_EVIDENCE)

    candidate = require_object(root["candidate"], "$.candidate", ERR_EVIDENCE)
    candidate_keys = {"sourceRevision", "sourceDirty", "inputDigest", "configurationDigest", "lockfileDigest", "toolchainDigest", "caseRegistryDigest", "binaryDigests"}
    require_exact_keys(candidate, candidate_keys, "$.candidate", ERR_EVIDENCE)
    if not GIT_REVISION_RE.fullmatch(require_string(candidate.get("sourceRevision"), "$.candidate.sourceRevision", ERR_EVIDENCE)):
        fail(ERR_EVIDENCE, "candidate source revision must be a full lowercase hex commit", "$.candidate.sourceRevision")
    if candidate.get("sourceDirty") is not False:
        fail(ERR_EVIDENCE, "qualification evidence cannot come from a dirty source tree", "$.candidate.sourceDirty")
    for key in ("inputDigest", "configurationDigest", "lockfileDigest", "toolchainDigest", "caseRegistryDigest"):
        require_digest(candidate.get(key), f"$.candidate.{key}", ERR_EVIDENCE)
    registry_digest = sha384_file(REGISTRY_PATH)
    if bundle is not None and candidate.get("caseRegistryDigest") != registry_digest:
        fail(ERR_EVIDENCE, "candidate does not bind the exact M8 case registry digest", "$.candidate.caseRegistryDigest")
    binary_digests = require_object(candidate.get("binaryDigests"), "$.candidate.binaryDigests", ERR_EVIDENCE)
    if not binary_digests:
        fail(ERR_EVIDENCE, "candidate must pin at least one binary digest", "$.candidate.binaryDigests")
    for name, digest in binary_digests.items():
        require_string(name, "$.candidate.binaryDigests", ERR_EVIDENCE)
        require_digest(digest, f"$.candidate.binaryDigests.{name}", ERR_EVIDENCE)

    topology = require_object(root["topology"], "$.topology", ERR_EVIDENCE)
    topology_keys = {"overlay", "environment", "authorizationRef", "externalTenantData", "g1", "g3", "endpointPins"}
    require_exact_keys(topology, topology_keys, "$.topology", ERR_EVIDENCE)
    if topology.get("overlay") != M8_DISPOSABLE_TOPOLOGY or topology.get("environment") != M7_DISPOSABLE_ENVIRONMENT:
        fail(ERR_PRODUCTION_TARGET, "evidence is not bound to the authorized disposable topology", "$.topology")
    require_string(topology.get("authorizationRef"), "$.topology.authorizationRef", ERR_EVIDENCE)
    if topology.get("externalTenantData") is not False or topology.get("g1") != "closed" or topology.get("g3") != "ineligible":
        fail(ERR_PRODUCTION_TARGET, "evidence crosses the external-admission boundary", "$.topology")
    pins = require_array(topology.get("endpointPins"), "$.topology.endpointPins", ERR_EVIDENCE)
    topology_pin_map: dict[str, dict[str, Any]] = {}
    for index, pin in enumerate(pins):
        pin_obj = require_object(pin, f"$.topology.endpointPins[{index}]", ERR_EVIDENCE)
        require_exact_keys(pin_obj, {"service", "logicalId", "identityDigest", "hostClass"}, f"$.topology.endpointPins[{index}]", ERR_EVIDENCE)
        require_string(pin_obj.get("service"), f"$.topology.endpointPins[{index}].service", ERR_EVIDENCE)
        logical_id = pin_obj.get("logicalId")
        if logical_id not in TOPOLOGY_SERVICES:
            fail(ERR_EVIDENCE, "endpoint pin references an unknown topology service", f"$.topology.endpointPins[{index}].logicalId")
        if logical_id in topology_pin_map:
            fail(ERR_DUPLICATE_ID, "duplicate endpoint pin logical identity", f"$.topology.endpointPins[{index}].logicalId")
        require_digest(pin_obj.get("identityDigest"), f"$.topology.endpointPins[{index}].identityDigest", ERR_EVIDENCE)
        if pin_obj.get("hostClass") not in {"loopback", "private-ip", "synthetic-dns"}:
            fail(ERR_PRODUCTION_TARGET, "endpoint pin is outside disposable host classes", f"$.topology.endpointPins[{index}].hostClass")
        topology_pin_map[logical_id] = pin_obj

    profile = root["profile"]
    if suite == NATIVE_SUITE:
        if profile is not None:
            fail(ERR_EVIDENCE, "native evidence must not require or smuggle an operator profile", "$.profile")
    else:
        profile_obj = require_object(profile, "$.profile", ERR_EVIDENCE)
        require_exact_keys(profile_obj, {"profileDigest", "environment", "endpointPins"}, "$.profile", ERR_EVIDENCE)
        require_digest(profile_obj.get("profileDigest"), "$.profile.profileDigest", ERR_EVIDENCE)
        if profile_obj.get("environment") != M7_DISPOSABLE_ENVIRONMENT:
            fail(ERR_PRODUCTION_TARGET, "profile environment mismatch", "$.profile.environment")
        profile_pins = require_array(profile_obj.get("endpointPins"), "$.profile.endpointPins", ERR_EVIDENCE)
        if not profile_pins:
            fail(ERR_PREREQUISITE, "non-native real evidence has no endpoint identity pins", "$.profile.endpointPins")
        if not pins:
            fail(ERR_PREREQUISITE, "non-native topology has no endpoint identity pins", "$.topology.endpointPins")
        profile_pin_map: dict[str, dict[str, Any]] = {}
        for index, pin in enumerate(profile_pins):
            pin_obj = require_object(pin, f"$.profile.endpointPins[{index}]", ERR_EVIDENCE)
            require_exact_keys(pin_obj, {"service", "logicalId", "identityDigest", "hostClass"}, f"$.profile.endpointPins[{index}]", ERR_EVIDENCE)
            require_string(pin_obj.get("service"), f"$.profile.endpointPins[{index}].service", ERR_EVIDENCE)
            logical_id = pin_obj.get("logicalId")
            if logical_id not in TOPOLOGY_SERVICES:
                fail(ERR_EVIDENCE, "profile endpoint pin references an unknown topology service", f"$.profile.endpointPins[{index}].logicalId")
            if logical_id in profile_pin_map:
                fail(ERR_DUPLICATE_ID, "duplicate profile endpoint pin logical identity", f"$.profile.endpointPins[{index}].logicalId")
            require_digest(pin_obj.get("identityDigest"), f"$.profile.endpointPins[{index}].identityDigest", ERR_EVIDENCE)
            if pin_obj.get("hostClass") not in {"loopback", "private-ip", "synthetic-dns"}:
                fail(ERR_PRODUCTION_TARGET, "profile endpoint pin is outside disposable host classes", f"$.profile.endpointPins[{index}].hostClass")
            profile_pin_map[logical_id] = pin_obj
        if profile_pin_map != topology_pin_map:
            fail(ERR_EVIDENCE, "profile and observed topology endpoint pins do not exactly agree", "$.profile.endpointPins")

    fixture = require_object(root["fixture"], "$.fixture", ERR_EVIDENCE)
    fixture_keys = {"registryDigest", "fragmentDigests", "tenants", "clients"}
    require_exact_keys(fixture, fixture_keys, "$.fixture", ERR_EVIDENCE)
    require_digest(fixture.get("registryDigest"), "$.fixture.registryDigest", ERR_EVIDENCE)
    fragment_digests = require_object(fixture.get("fragmentDigests"), "$.fixture.fragmentDigests", ERR_EVIDENCE)
    if not fragment_digests:
        fail(ERR_EVIDENCE, "fixture must pin at least one fragment digest", "$.fixture.fragmentDigests")
    for fragment_path, digest in fragment_digests.items():
        if not str(fragment_path).startswith("docs/m8/case-fragments/"):
            fail(ERR_EVIDENCE, "fragment digest key is outside the fragment directory", "$.fixture.fragmentDigests")
        require_digest(digest, f"$.fixture.fragmentDigests.{fragment_path}", ERR_EVIDENCE)
    if bundle is not None:
        if fixture.get("registryDigest") != registry_digest:
            fail(ERR_EVIDENCE, "fixture does not bind the exact M8 case registry digest", "$.fixture.registryDigest")
        fragment_ref = next(
            (
                item
                for item in bundle["registry"]["caseFragments"]
                if item["suite"] == suite and item.get("nativeSet") == (native_set if suite == NATIVE_SUITE else None)
            ),
            None,
        )
        if fragment_ref is None:
            fail(ERR_EVIDENCE, "selected lane has no immutable case fragment", "$.suite")
        expected_fragment_digests = {fragment_ref["path"]: fragment_ref["digest"]}
        if fragment_digests != expected_fragment_digests:
            fail(ERR_EVIDENCE, "fixture fragment digests do not exactly match the immutable lane fragment", "$.fixture.fragmentDigests")
    _validate_string_set(require_array(fixture.get("tenants"), "$.fixture.tenants", ERR_EVIDENCE), TEAM_IDS, "$.fixture.tenants", ERR_EVIDENCE)
    _validate_string_set(require_array(fixture.get("clients"), "$.fixture.clients", ERR_EVIDENCE), CLIENT_IDS, "$.fixture.clients", ERR_EVIDENCE)

    execution = require_object(root["execution"], "$.execution", ERR_EVIDENCE)
    execution_keys = {"adapterKind", "independentProcesses", "actualNetwork", "serviceInstances", "networkEvents", "authoritativeRereads", "databaseSequences", "custodySequences", "stateBeforeAfter", "faultsInjected"}
    require_exact_keys(execution, execution_keys, "$.execution", ERR_EVIDENCE)
    adapter = execution.get("adapterKind")
    if adapter in {"simulator", "mock", "in-process", "contract-oracle", "evidence-review"}:
        fail(ERR_SIMULATED_REAL_MODE, "simulated or contract adapter is not real-mode evidence", "$.execution.adapterKind")
    expected_adapter = "native-isolation-adapter" if suite == NATIVE_SUITE else "production-adapter"
    if adapter != expected_adapter:
        fail(ERR_SIMULATED_REAL_MODE, "real evidence used the wrong adapter kind", "$.execution.adapterKind")
    if execution.get("independentProcesses") is not True or execution.get("actualNetwork") is not True:
        fail(ERR_SIMULATED_REAL_MODE, "real evidence lacks independent process or actual network evidence", "$.execution")
    service_instances = require_array(execution.get("serviceInstances"), "$.execution.serviceInstances", ERR_EVIDENCE)
    if not service_instances:
        fail(ERR_SIMULATED_REAL_MODE, "real evidence has no independently evidenced service instance", "$.execution.serviceInstances")
    service_instance_ids: set[str] = set()
    for index, instance in enumerate(service_instances):
        instance_obj = require_object(instance, f"$.execution.serviceInstances[{index}]", ERR_EVIDENCE)
        require_exact_keys(instance_obj, {"service", "processCount", "independent", "simulated"}, f"$.execution.serviceInstances[{index}]", ERR_EVIDENCE)
        service_id = require_string(instance_obj.get("service"), f"$.execution.serviceInstances[{index}].service", ERR_EVIDENCE)
        if suite != NATIVE_SUITE and service_id not in TOPOLOGY_SERVICES:
            fail(ERR_EVIDENCE, "service instance references an unknown topology service", f"$.execution.serviceInstances[{index}].service")
        if service_id in service_instance_ids:
            fail(ERR_DUPLICATE_ID, "duplicate service instance identity", f"$.execution.serviceInstances[{index}].service")
        service_instance_ids.add(service_id)
        require_int(instance_obj.get("processCount"), f"$.execution.serviceInstances[{index}].processCount", 1, ERR_EVIDENCE)
        if instance_obj.get("independent") is not True or instance_obj.get("simulated") is not False:
            fail(ERR_SIMULATED_REAL_MODE, "service instance is simulated or not independently evidenced", f"$.execution.serviceInstances[{index}]")
    network_events = require_array(execution.get("networkEvents"), "$.execution.networkEvents", ERR_EVIDENCE)
    if not network_events:
        fail(ERR_SIMULATED_REAL_MODE, "real evidence lacks actual network or isolation events", "$.execution.networkEvents")
    for index, event in enumerate(network_events):
        event_obj = require_object(event, f"$.execution.networkEvents[{index}]", ERR_EVIDENCE)
        require_exact_keys(event_obj, {"kind", "digest"}, f"$.execution.networkEvents[{index}]", ERR_EVIDENCE)
        require_string(event_obj.get("kind"), f"$.execution.networkEvents[{index}].kind", ERR_EVIDENCE)
        require_digest(event_obj.get("digest"), f"$.execution.networkEvents[{index}].digest", ERR_EVIDENCE)
    rereads = require_array(execution.get("authoritativeRereads"), "$.execution.authoritativeRereads", ERR_EVIDENCE)
    if suite != NATIVE_SUITE and not rereads:
        fail(ERR_SIMULATED_REAL_MODE, "non-native real evidence lacks authoritative rereads", "$.execution.authoritativeRereads")
    for index, reread in enumerate(rereads):
        reread_obj = require_object(reread, f"$.execution.authoritativeRereads[{index}]", ERR_EVIDENCE)
        require_exact_keys(reread_obj, {"subjectDigest", "freshConnection"}, f"$.execution.authoritativeRereads[{index}]", ERR_EVIDENCE)
        require_digest(reread_obj.get("subjectDigest"), f"$.execution.authoritativeRereads[{index}].subjectDigest", ERR_EVIDENCE)
        if reread_obj.get("freshConnection") is not True:
            fail(ERR_SIMULATED_REAL_MODE, "authoritative reread did not use a fresh connection", f"$.execution.authoritativeRereads[{index}].freshConnection")
    for list_key in ("databaseSequences", "custodySequences", "stateBeforeAfter", "faultsInjected"):
        require_array(execution.get(list_key), f"$.execution.{list_key}", ERR_EVIDENCE)

    cases = require_array(root["cases"], "$.cases", ERR_EVIDENCE)
    if not cases:
        fail(ERR_ZERO_CASES, "run evidence contains zero cases", "$.cases")
    seen_case_ids: set[str] = set()
    registered_cases: dict[str, dict[str, Any]] = {}
    if bundle is not None:
        selected_registered = [
            case
            for case in bundle["cases"]
            if case["suite"] == suite and case.get("nativeSet") == (native_set if suite == NATIVE_SUITE else None)
        ]
        registered_cases = {case["caseId"]: case for case in selected_registered}
        if expected_case_ids is None:
            expected_case_ids = {case["caseId"] for case in selected_registered}
        required_topology_refs = {ref for case in selected_registered for ref in case["topologyRefs"]}
        if suite != NATIVE_SUITE:
            if set(topology_pin_map) != required_topology_refs:
                fail(ERR_EVIDENCE, "topology endpoint pins do not exactly cover the selected case services", "$.topology.endpointPins")
            if service_instance_ids != required_topology_refs:
                fail(ERR_SIMULATED_REAL_MODE, "service instance evidence does not exactly cover the selected case services", "$.execution.serviceInstances")
    for case in cases:
        case_obj = require_object(case, "$.cases[]", ERR_EVIDENCE)
        case_keys = {"caseId", "expectedOutcome", "actualOutcome", "status", "assertions", "beforeStateDigest", "afterStateDigest", "durableEffectCount", "faults", "evidenceRefs", "observations"}
        require_exact_keys(case_obj, case_keys, "$.cases[]", ERR_EVIDENCE)
        case_id = require_string(case_obj.get("caseId"), "$.cases[].caseId", ERR_EVIDENCE)
        if not CASE_ID_RE.fullmatch(case_id):
            fail(ERR_EVIDENCE, "evidence case id does not match the M8Q format", "$.cases[].caseId")
        if case_id in seen_case_ids:
            fail(ERR_DUPLICATE_ID, "duplicate case id in run evidence", f"$.cases.{case_id}")
        seen_case_ids.add(case_id)
        if expected_case_ids is not None and case_id not in expected_case_ids:
            fail(ERR_EVIDENCE, "run evidence case is outside the immutable selected set", f"$.cases.{case_id}")
        registered = registered_cases.get(case_id)
        if bundle is not None and registered is None:
            fail(ERR_EVIDENCE, "run evidence case is outside the immutable M8 case registry", f"$.cases.{case_id}")
        if registered is not None:
            if case_obj.get("expectedOutcome") != registered["expectedOutcome"]:
                fail(ERR_EVIDENCE, "run evidence redefines the registered expected outcome", f"$.cases.{case_id}.expectedOutcome")
            registered_assertions = [assertion["id"] for assertion in registered["assertions"]]
        else:
            registered_assertions = []
        require_string(case_obj.get("expectedOutcome"), f"$.cases.{case_id}.expectedOutcome", ERR_EVIDENCE)
        require_string(case_obj.get("actualOutcome"), f"$.cases.{case_id}.actualOutcome", ERR_EVIDENCE)
        status = case_obj.get("status")
        if status not in {"PASS", "FAIL", "BLOCKED-EXTERNAL", "PENDING-FOUNDER"}:
            fail(ERR_EVIDENCE, "case status is outside the M8 evidence vocabulary", f"$.cases.{case_id}.status")
        assertions = require_array(case_obj.get("assertions"), f"$.cases.{case_id}.assertions", ERR_EVIDENCE)
        if not assertions:
            fail(ERR_EVIDENCE, "evidence case contains zero assertions", f"$.cases.{case_id}.assertions")
        assertion_ids: list[str] = []
        for assertion in assertions:
            assertion_obj = require_object(assertion, f"$.cases.{case_id}.assertions[]", ERR_EVIDENCE)
            require_exact_keys(assertion_obj, {"id", "result", "detailDigest"}, f"$.cases.{case_id}.assertions[]", ERR_EVIDENCE)
            assertion_id = require_string(assertion_obj.get("id"), f"$.cases.{case_id}.assertions[].id", ERR_EVIDENCE)
            if assertion_id in assertion_ids:
                fail(ERR_DUPLICATE_ID, "duplicate assertion id in case evidence", f"$.cases.{case_id}.assertions.{assertion_id}")
            assertion_ids.append(assertion_id)
            if assertion_obj.get("result") not in {"passed", "failed", "not-evaluated"}:
                fail(ERR_EVIDENCE, "assertion result is outside the evidence vocabulary", f"$.cases.{case_id}.assertions.{assertion_id}.result")
            require_digest(assertion_obj.get("detailDigest"), f"$.cases.{case_id}.assertions.{assertion_id}.detailDigest", ERR_EVIDENCE)
        if registered_assertions and assertion_ids != registered_assertions:
            fail(ERR_EVIDENCE, "evidence assertions do not exactly match the registered case assertions", f"$.cases.{case_id}.assertions")
        if status == "PASS":
            if case_obj.get("actualOutcome") != case_obj.get("expectedOutcome"):
                fail(ERR_EVIDENCE, "passing case actual outcome differs from expected outcome", f"$.cases.{case_id}.actualOutcome")
            if any(assertion.get("result") != "passed" for assertion in assertions):
                fail(ERR_EVIDENCE, "passing case has a non-passing assertion", f"$.cases.{case_id}.assertions")
        require_digest(case_obj.get("beforeStateDigest"), f"$.cases.{case_id}.beforeStateDigest", ERR_EVIDENCE)
        require_digest(case_obj.get("afterStateDigest"), f"$.cases.{case_id}.afterStateDigest", ERR_EVIDENCE)
        require_int(case_obj.get("durableEffectCount"), f"$.cases.{case_id}.durableEffectCount", 0, ERR_EVIDENCE)
        require_unique_strings(require_array(case_obj.get("faults"), f"$.cases.{case_id}.faults", ERR_EVIDENCE), f"$.cases.{case_id}.faults", ERR_EVIDENCE)
        evidence_refs = require_array(case_obj.get("evidenceRefs"), f"$.cases.{case_id}.evidenceRefs", ERR_EVIDENCE)
        if not evidence_refs:
            fail(ERR_EVIDENCE, "real evidence case has no durable evidence reference", f"$.cases.{case_id}.evidenceRefs")
        for ref in evidence_refs:
            _validate_evidence_ref(ref, f"$.cases.{case_id}.evidenceRefs[]", ERR_EVIDENCE)
        observations = _validate_string_set(require_array(case_obj.get("observations"), f"$.cases.{case_id}.observations", ERR_EVIDENCE), OBSERVATION_KINDS, f"$.cases.{case_id}.observations", ERR_EVIDENCE)
        if registered is not None:
            missing_observations = set(registered["expectedEffect"]["requiredObservations"]) - set(observations)
            if missing_observations:
                fail(ERR_SIMULATED_REAL_MODE, "evidence omits a required real observation", f"$.cases.{case_id}.observations")
    if expected_case_ids is not None and seen_case_ids != expected_case_ids:
        fail(ERR_ZERO_CASES, "run evidence case set does not exactly match the immutable selection", "$.cases")

    summary = require_object(root["summary"], "$.summary", ERR_EVIDENCE)
    summary_keys = {"caseCount", "PASS", "FAIL", "BLOCKED-EXTERNAL", "PENDING-FOUNDER", "unexpectedCount"}
    require_exact_keys(summary, summary_keys, "$.summary", ERR_EVIDENCE)
    if summary.get("caseCount") != len(cases) or summary.get("caseCount", 0) < 1:
        fail(ERR_ZERO_CASES, "summary case count is zero or does not match evidence cases", "$.summary.caseCount")
    for status in ("PASS", "FAIL", "BLOCKED-EXTERNAL", "PENDING-FOUNDER"):
        actual = sum(1 for case in cases if case["status"] == status)
        if summary.get(status) != actual:
            fail(ERR_EVIDENCE, "summary status count does not match evidence cases", f"$.summary.{status}")
    if summary.get("unexpectedCount") != 0:
        fail(ERR_EVIDENCE, "qualification evidence contains unexpected results", "$.summary.unexpectedCount")

    redaction = require_object(root["redaction"], "$.redaction", ERR_EVIDENCE)
    require_exact_keys(redaction, {"scanner", "secretsFound", "omittedFields"}, "$.redaction", ERR_EVIDENCE)
    if redaction.get("scanner") != SECRET_SCANNER or redaction.get("secretsFound") is not False:
        fail(ERR_SECRET_IN_OUTPUT, "evidence redaction scan did not complete cleanly", "$.redaction")
    require_unique_strings(require_array(redaction.get("omittedFields"), "$.redaction.omittedFields", ERR_EVIDENCE), "$.redaction.omittedFields", ERR_EVIDENCE)
    scan_for_secrets(root, "$")
    return root


def _validate_common_candidate(candidate: Any, path: str, *, require_lockfile: bool = True, exact_keys: bool = True) -> None:
    keys = {"sourceRevision", "sourceDirty", "inputDigest", "configurationDigest"}
    if require_lockfile:
        keys.add("lockfileDigest")
    candidate_obj = require_object(candidate, path, ERR_EVIDENCE)
    if exact_keys:
        require_exact_keys(candidate_obj, keys, path, ERR_EVIDENCE)
    if not GIT_REVISION_RE.fullmatch(require_string(candidate_obj.get("sourceRevision"), f"{path}.sourceRevision", ERR_EVIDENCE)):
        fail(ERR_EVIDENCE, "candidate source revision must be a full lowercase hex commit", f"{path}.sourceRevision")
    if candidate_obj.get("sourceDirty") is not False:
        fail(ERR_EVIDENCE, "candidate evidence cannot come from a dirty source tree", f"{path}.sourceDirty")
    for key in sorted(keys - {"sourceRevision", "sourceDirty"}):
        require_digest(candidate_obj.get(key), f"{path}.{key}", ERR_EVIDENCE)


def _validate_redaction(redaction: Any, path: str) -> None:
    redaction_obj = require_object(redaction, path, ERR_EVIDENCE)
    require_exact_keys(redaction_obj, {"scanner", "secretsFound", "omittedFields"}, path, ERR_EVIDENCE)
    if redaction_obj.get("scanner") != SECRET_SCANNER or redaction_obj.get("secretsFound") is not False:
        fail(ERR_SECRET_IN_OUTPUT, "redaction scan did not complete cleanly", path)
    require_unique_strings(require_array(redaction_obj.get("omittedFields"), f"{path}.omittedFields", ERR_EVIDENCE), f"{path}.omittedFields", ERR_EVIDENCE)


def validate_audit_evidence(audit: Any, audit_kind: str) -> dict[str, Any]:
    scan_for_secrets(audit, "$")
    root = require_object(audit, "$", ERR_EVIDENCE)
    require_exact_keys(root, {"schema", "auditKind", "auditId", "status", "generatedAtMs", "candidate", "reviewer", "coverage", "findings", "claims", "redaction"}, "$", ERR_EVIDENCE)
    if root["schema"] != AUDIT_SCHEMA:
        fail(ERR_SCHEMA, "independent audit schema mismatch", "$.schema")
    if root["auditKind"] != audit_kind or audit_kind not in {"wire", "service"}:
        fail(ERR_MODE, "audit kind does not match the requested validator", "$.auditKind")
    require_string(root.get("auditId"), "$.auditId", ERR_EVIDENCE)
    if root.get("status") != "complete":
        fail(ERR_EVIDENCE, "audit evidence is not complete", "$.status")
    require_int(root.get("generatedAtMs"), "$.generatedAtMs", 0, ERR_EVIDENCE)
    _validate_common_candidate(root["candidate"], "$.candidate")
    reviewer = require_object(root["reviewer"], "$.reviewer", ERR_EVIDENCE)
    require_exact_keys(reviewer, {"identity", "independent", "authorOfCandidate", "independenceEvidence", "attestationRef"}, "$.reviewer", ERR_EVIDENCE)
    require_string(reviewer.get("identity"), "$.reviewer.identity", ERR_EVIDENCE)
    if reviewer.get("independent") is not True or reviewer.get("authorOfCandidate") is not False:
        fail(ERR_UNSUPPORTED_APPROVAL, "audit reviewer independence is not established", "$.reviewer")
    independence_evidence = require_array(reviewer.get("independenceEvidence"), "$.reviewer.independenceEvidence", ERR_EVIDENCE)
    if not independence_evidence:
        fail(ERR_UNSUPPORTED_APPROVAL, "audit reviewer has no independence evidence", "$.reviewer.independenceEvidence")
    for ref in independence_evidence:
        _validate_evidence_ref(ref, "$.reviewer.independenceEvidence[]", ERR_EVIDENCE)
    _validate_evidence_ref(reviewer.get("attestationRef"), "$.reviewer.attestationRef", ERR_EVIDENCE)

    required_areas = {
        "wire": {"inventory", "legacy-corpus", "independent-reader", "matrix", "migration", "cli-replay", "evidence-pins"},
        "service": {"admission", "transport", "store", "custody", "operations", "recovery", "native", "real-lanes", "privacy-redaction"},
    }[audit_kind]
    coverage = require_array(root["coverage"], "$.coverage", ERR_EVIDENCE)
    if not coverage:
        fail(ERR_EVIDENCE, "audit has zero coverage entries", "$.coverage")
    seen_areas: set[str] = set()
    for entry in coverage:
        entry_obj = require_object(entry, "$.coverage[]", ERR_EVIDENCE)
        require_exact_keys(entry_obj, {"area", "result", "evidenceRefs", "postFixRechecks"}, "$.coverage[]", ERR_EVIDENCE)
        area = require_string(entry_obj.get("area"), "$.coverage[].area", ERR_EVIDENCE)
        if area in seen_areas:
            fail(ERR_DUPLICATE_ID, "duplicate audit coverage area", f"$.coverage.{area}")
        seen_areas.add(area)
        if entry_obj.get("result") not in {"pass", "fail", "blocked"}:
            fail(ERR_EVIDENCE, "audit coverage result is outside the evidence vocabulary", f"$.coverage.{area}.result")
        refs = require_array(entry_obj.get("evidenceRefs"), f"$.coverage.{area}.evidenceRefs", ERR_EVIDENCE)
        if not refs:
            fail(ERR_EVIDENCE, "audit coverage entry has no evidence reference", f"$.coverage.{area}.evidenceRefs")
        for ref in refs:
            _validate_evidence_ref(ref, f"$.coverage.{area}.evidenceRefs[]", ERR_EVIDENCE)
        rechecks = require_array(entry_obj.get("postFixRechecks"), f"$.coverage.{area}.postFixRechecks", ERR_EVIDENCE)
        if not rechecks:
            fail(ERR_EVIDENCE, "audit coverage entry has no independent post-fix recheck", f"$.coverage.{area}.postFixRechecks")
        for recheck in rechecks:
            recheck_obj = require_object(recheck, f"$.coverage.{area}.postFixRechecks[]", ERR_EVIDENCE)
            require_exact_keys(recheck_obj, {"check", "result", "evidenceRef"}, f"$.coverage.{area}.postFixRechecks[]", ERR_EVIDENCE)
            require_string(recheck_obj.get("check"), f"$.coverage.{area}.postFixRechecks[].check", ERR_EVIDENCE)
            if recheck_obj.get("result") not in {"pass", "fail", "blocked"}:
                fail(ERR_EVIDENCE, "post-fix recheck result is outside the evidence vocabulary", f"$.coverage.{area}.postFixRechecks")
            _validate_evidence_ref(recheck_obj.get("evidenceRef"), f"$.coverage.{area}.postFixRechecks[].evidenceRef", ERR_EVIDENCE)
    missing_areas = sorted(required_areas - seen_areas)
    if missing_areas:
        fail(ERR_EVIDENCE, "audit omits required coverage areas: " + ", ".join(missing_areas), "$.coverage")

    findings = require_array(root["findings"], "$.findings", ERR_EVIDENCE)
    for finding in findings:
        finding_obj = require_object(finding, "$.findings[]", ERR_EVIDENCE)
        require_exact_keys(finding_obj, {"id", "severity", "status", "evidenceRefs"}, "$.findings[]", ERR_EVIDENCE)
        require_string(finding_obj.get("id"), "$.findings[].id", ERR_EVIDENCE)
        if finding_obj.get("severity") not in {"informational", "minor", "major", "critical"}:
            fail(ERR_EVIDENCE, "finding severity is outside the evidence vocabulary", "$.findings[].severity")
        if finding_obj.get("status") in {"open", "untriaged"}:
            fail(ERR_EVIDENCE, "audit contains an open finding", "$.findings[].status")
        if finding_obj.get("status") not in {"fixed", "verified-closed", "rejected-with-evidence"}:
            fail(ERR_EVIDENCE, "finding disposition is outside the evidence vocabulary", "$.findings[].status")
        refs = require_array(finding_obj.get("evidenceRefs"), "$.findings[].evidenceRefs", ERR_EVIDENCE)
        if not refs:
            fail(ERR_EVIDENCE, "finding disposition has no evidence reference", "$.findings[].evidenceRefs")
        for ref in refs:
            _validate_evidence_ref(ref, "$.findings[].evidenceRefs[]", ERR_EVIDENCE)

    claims = require_object(root["claims"], "$.claims", ERR_EVIDENCE)
    require_exact_keys(claims, {"externalAdmission", "g3", "simulatedRealResults", "contractResultsSubstituted", "freezeApproval"}, "$.claims", ERR_EVIDENCE)
    if claims.get("externalAdmission") != "closed" or claims.get("g3") != "ineligible":
        fail(ERR_PRODUCTION_TARGET, "audit evidence crosses the external-admission boundary", "$.claims")
    if claims.get("simulatedRealResults") is not False or claims.get("contractResultsSubstituted") is not False:
        fail(ERR_SIMULATED_REAL_MODE, "audit accepted simulated or contract-substituted real results", "$.claims")
    if claims.get("freezeApproval") != "not-claimed":
        fail(ERR_UNSUPPORTED_APPROVAL, "audit cannot approve the freeze", "$.claims.freezeApproval")
    _validate_redaction(root["redaction"], "$.redaction")
    return root


def _recursive_key_present(value: Any, forbidden: set[str]) -> str | None:
    if isinstance(value, dict):
        for key, child in value.items():
            if key in forbidden:
                return str(key)
            found = _recursive_key_present(child, forbidden)
            if found is not None:
                return found
    elif isinstance(value, list):
        for child in value:
            found = _recursive_key_present(child, forbidden)
            if found is not None:
                return found
    return None


def validate_freeze_packet(packet: Any) -> dict[str, Any]:
    scan_for_secrets(packet, "$")
    root = require_object(packet, "$", ERR_EVIDENCE)
    require_exact_keys(root, {"schema", "packetId", "status", "generatedAtMs", "candidate", "sections", "reviews", "gatePositions", "changeControl", "redaction"}, "$", ERR_EVIDENCE)
    if root["schema"] != PACKET_SCHEMA:
        fail(ERR_SCHEMA, "freeze packet schema mismatch", "$.schema")
    require_string(root.get("packetId"), "$.packetId", ERR_EVIDENCE)
    if root.get("status") != "candidate-complete":
        fail(ERR_UNSUPPORTED_APPROVAL, "freeze packet is not a complete candidate record", "$.status")
    if _recursive_key_present(root, {"packetDigest", "selfDigest"}) is not None:
        fail(ERR_EVIDENCE, "freeze packet contains a circular self digest", "$")
    require_int(root.get("generatedAtMs"), "$.generatedAtMs", 0, ERR_EVIDENCE)
    candidate = require_object(root["candidate"], "$.candidate", ERR_EVIDENCE)
    require_exact_keys(candidate, {"sourceRevision", "sourceDirty", "inputDigest", "configurationDigest", "lockfileDigest", "toolchainDigest", "caseRegistryDigest", "binaryDigests"}, "$.candidate", ERR_EVIDENCE)
    _validate_common_candidate(candidate, "$.candidate", exact_keys=False)
    require_digest(candidate.get("toolchainDigest"), "$.candidate.toolchainDigest", ERR_EVIDENCE)
    require_digest(candidate.get("caseRegistryDigest"), "$.candidate.caseRegistryDigest", ERR_EVIDENCE)
    binary_digests = require_object(candidate.get("binaryDigests"), "$.candidate.binaryDigests", ERR_EVIDENCE)
    if not binary_digests:
        fail(ERR_EVIDENCE, "freeze packet omits binary digests", "$.candidate.binaryDigests")
    for name, digest in binary_digests.items():
        require_string(name, "$.candidate.binaryDigests", ERR_EVIDENCE)
        require_digest(digest, f"$.candidate.binaryDigests.{name}", ERR_EVIDENCE)

    sections = require_object(root["sections"], "$.sections", ERR_EVIDENCE)
    required_sections = {"inventory", "questions", "preimages", "matrixResults", "realLaneEvidence", "nativeEvidence", "drills", "securityStatuses", "findingLedger", "reviewIndex"}
    require_exact_keys(sections, required_sections, "$.sections", ERR_EVIDENCE)
    for section in sorted(required_sections):
        refs = require_array(sections.get(section), f"$.sections.{section}", ERR_EVIDENCE)
        if not refs:
            fail(ERR_EVIDENCE, "freeze packet section is empty", f"$.sections.{section}")
        for ref in refs:
            _validate_evidence_ref(ref, f"$.sections.{section}[]", ERR_EVIDENCE)

    reviews = require_object(root["reviews"], "$.reviews", ERR_EVIDENCE)
    require_exact_keys(reviews, {"auditWire", "auditService"}, "$.reviews", ERR_EVIDENCE)
    for review_key in ("auditWire", "auditService"):
        review = require_object(reviews.get(review_key), f"$.reviews.{review_key}", ERR_EVIDENCE)
        require_exact_keys(review, {"evidenceRef", "reviewerIndependent", "attestationRef"}, f"$.reviews.{review_key}", ERR_EVIDENCE)
        _validate_evidence_ref(review.get("evidenceRef"), f"$.reviews.{review_key}.evidenceRef", ERR_EVIDENCE)
        if review.get("reviewerIndependent") is not True:
            fail(ERR_UNSUPPORTED_APPROVAL, "reviewer independence is not established", f"$.reviews.{review_key}.reviewerIndependent")
        _validate_evidence_ref(review.get("attestationRef"), f"$.reviews.{review_key}.attestationRef", ERR_EVIDENCE)

    gates = require_object(root["gatePositions"], "$.gatePositions", ERR_EVIDENCE)
    require_exact_keys(gates, {"g1", "g2", "g3", "freeze"}, "$.gatePositions", ERR_EVIDENCE)
    if gates.get("g1") != "closed" or gates.get("g3") != "ineligible":
        fail(ERR_PRODUCTION_TARGET, "freeze packet crosses the external-admission boundary", "$.gatePositions")
    if gates.get("g2") != "continue" or gates.get("freeze") != "pending":
        fail(ERR_UNSUPPORTED_APPROVAL, "freeze packet cannot assert founder freeze approval", "$.gatePositions.freeze")

    change_control = require_object(root["changeControl"], "$.changeControl", ERR_EVIDENCE)
    require_exact_keys(change_control, {"founderOverridableProposals", "acceptedChanges"}, "$.changeControl", ERR_EVIDENCE)
    proposals = require_array(change_control.get("founderOverridableProposals"), "$.changeControl.founderOverridableProposals", ERR_EVIDENCE)
    if not proposals:
        fail(ERR_EVIDENCE, "freeze packet omits founder-overridable proposals", "$.changeControl.founderOverridableProposals")
    for proposal in proposals:
        proposal_obj = require_object(proposal, "$.changeControl.founderOverridableProposals[]", ERR_EVIDENCE)
        require_exact_keys(proposal_obj, {"id", "rationaleRef"}, "$.changeControl.founderOverridableProposals[]", ERR_EVIDENCE)
        require_string(proposal_obj.get("id"), "$.changeControl.founderOverridableProposals[].id", ERR_EVIDENCE)
        _validate_evidence_ref(proposal_obj.get("rationaleRef"), "$.changeControl.founderOverridableProposals[].rationaleRef", ERR_EVIDENCE)
    accepted = require_array(change_control.get("acceptedChanges"), "$.changeControl.acceptedChanges", ERR_EVIDENCE)
    for change in accepted:
        change_obj = require_object(change, "$.changeControl.acceptedChanges[]", ERR_EVIDENCE)
        require_exact_keys(change_obj, {"id", "evidenceRef"}, "$.changeControl.acceptedChanges[]", ERR_EVIDENCE)
        require_string(change_obj.get("id"), "$.changeControl.acceptedChanges[].id", ERR_EVIDENCE)
        _validate_evidence_ref(change_obj.get("evidenceRef"), "$.changeControl.acceptedChanges[].evidenceRef", ERR_EVIDENCE)
    _validate_redaction(root["redaction"], "$.redaction")
    return root


def validate_gate_decision(decision: Any, packet_path: Path | None = None) -> dict[str, Any]:
    scan_for_secrets(decision, "$")
    root = require_object(decision, "$", ERR_EVIDENCE)
    require_exact_keys(root, {"schema", "decisionId", "decisionDate", "decisionMaker", "packetDigest", "status", "dispositions", "approval", "evidenceRefs", "redaction"}, "$", ERR_EVIDENCE)
    if root["schema"] != DECISION_SCHEMA:
        fail(ERR_SCHEMA, "gate decision schema mismatch", "$.schema")
    require_string(root.get("decisionId"), "$.decisionId", ERR_EVIDENCE)
    if not DATE_RE.fullmatch(require_string(root.get("decisionDate"), "$.decisionDate", ERR_EVIDENCE)):
        fail(ERR_EVIDENCE, "decision date must be ISO calendar date text", "$.decisionDate")
    require_string(root.get("decisionMaker"), "$.decisionMaker", ERR_EVIDENCE)
    packet_digest = require_digest(root.get("packetDigest"), "$.packetDigest", ERR_EVIDENCE)
    if packet_path is not None and sha384_file(packet_path) != packet_digest:
        fail(ERR_EVIDENCE, "decision does not name the exact submitted packet digest", "$.packetDigest")
    if root.get("status") not in {"pending", "approved", "revise", "rejected"}:
        fail(ERR_EVIDENCE, "decision status is outside the evidence vocabulary", "$.status")
    dispositions = require_object(root["dispositions"], "$.dispositions", ERR_EVIDENCE)
    require_exact_keys(dispositions, {"engineering", "format", "g1", "g2", "g3", "freeze"}, "$.dispositions", ERR_EVIDENCE)
    for key in ("engineering", "format"):
        if dispositions.get(key) not in {"pass", "fail", "blocked", "pending"}:
            fail(ERR_EVIDENCE, "decision disposition is outside the evidence vocabulary", f"$.dispositions.{key}")
    if dispositions.get("g1") != "closed" or dispositions.get("g3") != "ineligible":
        fail(ERR_PRODUCTION_TARGET, "decision crosses the external-admission boundary", "$.dispositions")
    if dispositions.get("g2") != "continue":
        fail(ERR_EVIDENCE, "current G2 disposition must be represented exactly", "$.dispositions.g2")
    if dispositions.get("freeze") not in {"pending", "approved", "revise", "rejected"}:
        fail(ERR_EVIDENCE, "freeze disposition is outside the evidence vocabulary", "$.dispositions.freeze")
    approval = root["approval"]
    if dispositions.get("freeze") == "approved" or root.get("status") == "approved":
        if dispositions.get("freeze") != "approved" or root.get("status") != "approved":
            fail(ERR_UNSUPPORTED_APPROVAL, "freeze approval fields disagree", "$.dispositions.freeze")
        approval_obj = require_object(approval, "$.approval", ERR_UNSUPPORTED_APPROVAL)
        require_exact_keys(approval_obj, {"date", "scope", "exactPacketDigest", "decisionEvidenceRef", "humanReviewRefs", "statement"}, "$.approval", ERR_UNSUPPORTED_APPROVAL)
        if not DATE_RE.fullmatch(require_string(approval_obj.get("date"), "$.approval.date", ERR_UNSUPPORTED_APPROVAL)):
            fail(ERR_UNSUPPORTED_APPROVAL, "approval date is missing or malformed", "$.approval.date")
        require_string(approval_obj.get("scope"), "$.approval.scope", ERR_UNSUPPORTED_APPROVAL)
        if approval_obj.get("exactPacketDigest") != packet_digest:
            fail(ERR_UNSUPPORTED_APPROVAL, "approval does not name the exact packet digest", "$.approval.exactPacketDigest")
        _validate_evidence_ref(approval_obj.get("decisionEvidenceRef"), "$.approval.decisionEvidenceRef", ERR_UNSUPPORTED_APPROVAL)
        human_reviews = require_array(approval_obj.get("humanReviewRefs"), "$.approval.humanReviewRefs", ERR_UNSUPPORTED_APPROVAL)
        if not human_reviews:
            fail(ERR_UNSUPPORTED_APPROVAL, "approval lacks human-review evidence", "$.approval.humanReviewRefs")
        for ref in human_reviews:
            _validate_evidence_ref(ref, "$.approval.humanReviewRefs[]", ERR_UNSUPPORTED_APPROVAL)
        require_string(approval_obj.get("statement"), "$.approval.statement", ERR_UNSUPPORTED_APPROVAL)
    elif approval is not None:
        fail(ERR_UNSUPPORTED_APPROVAL, "non-approved decision carries approval evidence", "$.approval")
    refs = require_array(root["evidenceRefs"], "$.evidenceRefs", ERR_EVIDENCE)
    if not refs:
        fail(ERR_EVIDENCE, "decision has no packet or review evidence references", "$.evidenceRefs")
    for ref in refs:
        _validate_evidence_ref(ref, "$.evidenceRefs[]", ERR_EVIDENCE)
    _validate_redaction(root["redaction"], "$.redaction")
    return root


def _run_replay_process(argv: list[Any], cwd: Path, description: str, timeout: int = 60, env: dict[str, str] | None = None) -> subprocess.CompletedProcess[bytes]:
    command = [str(item) for item in argv]
    try:
        completed = subprocess.run(command, cwd=cwd, env=env, stdout=subprocess.PIPE, stderr=subprocess.PIPE, check=False, timeout=timeout)
    except (OSError, subprocess.TimeoutExpired) as exc:
        fail(ERR_PREREQUISITE, f"{description} could not execute ({type(exc).__name__})", "$.commands.replay")
    if completed.returncode != 0:
        detail = completed.stderr.decode("utf-8", "replace").strip()[-500:] or completed.stdout.decode("utf-8", "replace").strip()[-500:]
        suffix = f": {detail}" if detail else ""
        fail(ERR_PREREQUISITE, f"{description} failed{suffix}", "$.commands.replay")
    return completed


def _isolated_replay_env(case: Path) -> dict[str, str]:
    env: dict[str, str] = {}
    for key in ("PATH", "SYSTEMROOT", "WINDIR", "COMSPEC", "PATHEXT", "TMP", "TEMP", "TMPDIR"):
        if key in os.environ:
            env[key] = os.environ[key]
    env.update(
        {
            "PQVCS_KEY_DIR": str(case / "device-keys"),
            "PQVCS_SIGN_KEY_DIR": str(case / "sign-keys"),
            "HOME": str(case),
            "USERPROFILE": str(case),
            "XDG_CONFIG_HOME": str(case / ".config"),
            "GIT_CONFIG_NOSYSTEM": "1",
            "GIT_ATTR_NOSYSTEM": "1",
            "LC_ALL": "C",
            "GIT_AUTHOR_NAME": "M8 Replay",
            "GIT_AUTHOR_EMAIL": "m8-replay@ord.invalid",
            "GIT_COMMITTER_NAME": "M8 Replay",
            "GIT_COMMITTER_EMAIL": "m8-replay@ord.invalid",
        }
    )
    return env


def _read_frame_bytes(data: bytes, offset: int, field: str) -> tuple[bytes, int]:
    if offset + 4 > len(data):
        raise ValueError(f"truncated {field} length")
    size = int.from_bytes(data[offset:offset + 4], "big")
    offset += 4
    end = offset + size
    if end > len(data):
        raise ValueError(f"truncated {field}")
    return data[offset:end], end


def _read_frame_u64(data: bytes, offset: int, field: str) -> tuple[int, int]:
    if offset + 8 > len(data):
        raise ValueError(f"truncated {field}")
    return int.from_bytes(data[offset:offset + 8], "big"), offset + 8


def _read_frame_count(data: bytes, offset: int, field: str) -> tuple[int, int]:
    if offset + 4 > len(data):
        raise ValueError(f"truncated {field}")
    return int.from_bytes(data[offset:offset + 4], "big"), offset + 4


def _read_manifest_object_id(data: bytes, offset: int) -> tuple[tuple[bytes, bytes], int]:
    algorithm, offset = _read_frame_bytes(data, offset, "manifest.object.algorithm")
    digest, offset = _read_frame_bytes(data, offset, "manifest.object.digest")
    return (algorithm, digest), offset


def _decode_object_id_list(payload: bytes) -> list[bytes]:
    item_count, offset = _read_frame_count(payload, 0, "object.count")
    items = []
    for _ in range(item_count):
        item, offset = _read_frame_bytes(payload, offset, "object.id")
        items.append(item)
    if offset != len(payload):
        raise ValueError("trailing object list bytes")
    return items


def _capsule_manifest_object_ids(capsule: bytes) -> list[tuple[bytes, bytes]]:
    tag = b"pqvcs/capsule/v1\0"
    if not capsule.startswith(tag):
        raise ValueError("capsule tag mismatch")
    offset = len(tag)
    kind, offset = _read_frame_u64(capsule, offset, "capsule.kind")
    if kind != 2:
        raise ValueError("capsule kind mismatch")
    manifest, offset = _read_frame_bytes(capsule, offset, "capsule.manifest")
    manifest_offset = 0
    _, manifest_offset = _read_frame_u64(manifest, manifest_offset, "manifest.subjectKind")
    _, manifest_offset = _read_frame_bytes(manifest, manifest_offset, "manifest.domain")
    _, manifest_offset = _read_frame_bytes(manifest, manifest_offset, "manifest.repository")
    _, manifest_offset = _read_manifest_object_id(manifest, manifest_offset)
    _, manifest_offset = _read_manifest_object_id(manifest, manifest_offset)
    _, manifest_offset = _read_frame_u64(manifest, manifest_offset, "manifest.sequence")
    _, manifest_offset = _read_frame_u64(manifest, manifest_offset, "manifest.index")
    object_count, manifest_offset = _read_frame_count(manifest, manifest_offset, "manifest.objectCount")
    objects = []
    for _ in range(object_count):
        object_id, manifest_offset = _read_manifest_object_id(manifest, manifest_offset)
        objects.append(object_id)
    statement_count, manifest_offset = _read_frame_count(manifest, manifest_offset, "manifest.statementCount")
    for _ in range(statement_count):
        _, manifest_offset = _read_manifest_object_id(manifest, manifest_offset)
    if manifest_offset != len(manifest):
        raise ValueError("trailing manifest bytes")
    return objects


def _object_closure_roots(proof_bytes: bytes) -> set[bytes]:
    parsed = independent.parse_pcc(proof_bytes, expected_version=2)
    records = parsed["records"]
    roots: set[bytes] = set()
    proposal = independent.record_by_kind(records, 3)
    for field_id in (4, 5):
        for object_id in _decode_object_id_list(independent.bytes_field(proposal, field_id)):
            if len(object_id) == 48:
                roots.add(object_id)
    policy_object = independent.bytes_field(independent.record_by_kind(records, 4), 5)
    if len(policy_object) == 48:
        roots.add(policy_object)
    capsule = independent.bytes_field(independent.record_by_kind(records, 10), 4)
    for algorithm, digest in _capsule_manifest_object_ids(capsule):
        if algorithm == b"sha384" and len(digest) == 48:
            roots.add(digest)
    descriptor_bytes = independent.bytes_field(independent.record_by_kind(records, 9), 13)
    if descriptor_bytes:
        descriptor = independent.parse_evidence_descriptor(descriptor_bytes)
        for entry in descriptor["entries"]:
            if not entry["inline"]:
                roots.add(bytes(entry["contentID"]))
    return roots


def _publication_receipt(proof: Path) -> bytes:
    parsed = independent.parse_pcc(proof.read_bytes(), expected_version=1)
    receipt = independent.bytes_field(independent.record_by_kind(parsed["records"], 9), 8)
    if not receipt:
        raise ValueError("empty publication receipt")
    return receipt


def _build_replay_ord() -> tuple[Path, str]:
    configured = os.environ.get("CARGO_TARGET_DIR", "").strip()
    target_dir = (Path(configured) if Path(configured).is_absolute() else REPO / configured) if configured else REPLAY_TARGET_DIR
    _run_replay_process(["cargo", "build", "--locked", "-p", "pqvcs-cli", "--bin", "ord", "--target-dir", target_dir], REPO, "replay ord build", timeout=900)
    binary = target_dir / "debug" / ("ord.exe" if os.name == "nt" else "ord")
    if not binary.is_file() or (os.name != "nt" and not os.access(binary, os.X_OK)):
        fail(ERR_PREREQUISITE, "replay ord build did not produce an executable binary", "$.commands.replay.ord")
    return binary, sha384_file(binary)


def _resolve_replay_ord(ord_bin: str | None = None) -> tuple[Path, str]:
    selected = ord_bin or os.environ.get("ORD_M8_REPLAY_BIN", "")
    if not selected:
        return _build_replay_ord()
    binary = Path(selected)
    if not binary.is_file() or (os.name != "nt" and not os.access(binary, os.X_OK)):
        fail(
            ERR_PREREQUISITE,
            f"replay ord binary override is missing, not a file, or not executable: {selected}",
            "$.commands.replay.ord",
        )
    return binary, sha384_file(binary)


def _run_replay_helper(argv: list[str]) -> None:
    if not REPLAY_HELPER_PATH.is_file():
        fail(ERR_PREREQUISITE, "replay protected-evidence helper could not be loaded", "$.commands.replay")
    out, err = io.StringIO(), io.StringIO()
    try:
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            rc = protected_journey_evidence.main(argv)
    except SystemExit as exc:
        rc = exc.code if isinstance(exc.code, int) else 1
    if rc != 0:
        detail = err.getvalue().strip()[-500:] or out.getvalue().strip()[-500:]
        fail(ERR_PREREQUISITE, f"replay protected-evidence generation failed{f': {detail}' if detail else ''}", "$.commands.replay")


def _prepare_replay_export(parent: Path, name: str, self_contained: bool, binary: Path) -> Path:
    case = parent / f"{name}-work"
    export = parent / name
    for subdirectory in ("device-keys", "sign-keys", "work"):
        (case / subdirectory).mkdir(parents=True)
    if os.name != "nt":
        (case / "device-keys").chmod(0o700)
        (case / "sign-keys").chmod(0o700)
    work = case / "work"
    env = _isolated_replay_env(case)
    _run_replay_process(["git", "init", "--quiet", "--template="], work, "replay git initialization", env=env)
    _run_replay_process(["git", "config", "--local", "core.autocrlf", "true"], work, "replay git configuration", env=env)
    _run_replay_process([binary, "init", "--git"], work, "replay repository initialization", env=env)
    (work / "human.txt").write_text(f"m8 replay {name} evidence\n", encoding="utf-8")
    created = json.loads(_run_replay_process([binary, "proof", "create", "--json"], work, "replay source proof creation", timeout=120, env=env).stdout)
    proof_text = (created.get("data") if isinstance(created, dict) and isinstance(created.get("data"), dict) else created).get("proof_path") if isinstance(created, dict) else None
    if not isinstance(proof_text, str) or not proof_text or Path(proof_text).is_absolute() or ".." in Path(proof_text).parts:
        fail(ERR_PREREQUISITE, "replay source proof path is missing or unsafe", "$.commands.replay.sourceProof")
    source_proof = work / proof_text
    if not source_proof.is_file():
        fail(ERR_PREREQUISITE, "replay source proof was not written", "$.commands.replay.sourceProof")
    git_evidence = case / "git-evidence.bin"
    git_evidence.write_bytes(_publication_receipt(source_proof))
    artifact = case / "artifact"
    _run_replay_helper([
        "--v1-proof", str(source_proof), "--git-evidence", str(git_evidence), "--output-dir", str(artifact),
        "--epoch", "0", "--tree-size", "1", "--evaluation-time", str(REPLAY_EVALUATION_TIME_MS),
        *(["--self-contained"] if self_contained else ["--object-source", str(work / ".ord" / "objects" / "sha384")]),
    ])
    trust_anchors = artifact / "trust-anchors.bin"
    if not trust_anchors.is_file():
        fail(ERR_PREREQUISITE, "replay protected evidence lacks trust-anchors.bin", "$.commands.replay.exports.trustAnchors")
    protected = case / "protected.ocp"
    protect_command = [
        binary, "proof", "protect", source_proof,
        "--descriptor", artifact / "descriptor.bin", "--reconciliation", artifact / "reconciliation.bin",
        "--repo", work, "--witness-trust-anchors", trust_anchors,
        "--evaluation-time", str(REPLAY_EVALUATION_TIME_MS), "--output", protected,
        *([] if self_contained else ["--object-root", artifact / "objects"]),
    ]
    _run_replay_process(protect_command, case, "replay protected proof composition", timeout=120, env=env)
    export.mkdir()
    shutil.copy2(protected, export / "change.ocp")
    shutil.copytree(work / ".ord" / "signers", export / "signers")
    shutil.copy2(trust_anchors, export / "trust-anchors.bin")
    if not self_contained:
        object_target = export / "objects"
        object_target.mkdir()
        roots = _object_closure_roots(protected.read_bytes())
        if not roots:
            fail(ERR_PREREQUISITE, "external replay export has an empty object closure", "$.commands.replay.exports.objects")
        for object_id in sorted(roots):
            source = artifact / "objects" / object_id.hex()
            if not source.is_file():
                fail(ERR_PREREQUISITE, "external replay export lacks a required closure object", "$.commands.replay.exports.objects")
            shutil.copy2(source, object_target / object_id.hex())
    (export / "replay.json").write_text(json.dumps({"evaluationTimeMs": REPLAY_EVALUATION_TIME_MS}, sort_keys=True, separators=(",", ":")) + "\n", encoding="utf-8")
    return export


def _validate_replay_runner_result(result: Any, ord_sha384: str) -> dict[str, Any]:
    def invalid() -> None:
        fail(ERR_PREREQUISITE, "replay runner emitted an incomplete result", "$.commands.replay")

    if not isinstance(result, dict):
        invalid()
    if result.get("schema") != REPLAY_RESULT_SCHEMA or result.get("status") != "passed":
        invalid()
    if result.get("host") != "stopped" or result.get("boundary") != REPLAY_BOUNDARY:
        invalid()
    ord_info = result.get("ord")
    if not isinstance(ord_info, dict) or ord_info.get("sha384") != ord_sha384:
        invalid()
    runs = result.get("runs")
    if not isinstance(runs, list) or len(runs) != 2:
        invalid()
    expected_variants = [
        ["self-contained-command", "object-root-command", "missing-dependency", "altered-inventory-entry"],
        ["self-contained-command"],
    ]
    for index, expected in enumerate(expected_variants):
        run = runs[index]
        if not isinstance(run, dict) or run.get("evaluationTimeMs") != REPLAY_EVALUATION_TIME_MS:
            invalid()
        rows = run.get("rows")
        if not isinstance(rows, list) or [row.get("variant") if isinstance(row, dict) else None for row in rows] != expected:
            invalid()
        for row in rows:
            if row.get("unchangedFiles") is not True:
                invalid()
        if index == 0:
            if rows[0].get("exitCode") != 3 or rows[1].get("exitCode") != 0 or rows[2].get("exitCode") != 3 or rows[3].get("exitCode") == 0:
                invalid()
        elif rows[0].get("exitCode") != 0:
            invalid()
    return result


def _execute_registered_replay(ord_bin: str | None = None) -> dict[str, Any]:
    registry = load_registry_bundle()["registry"]
    if registry["runnerPaths"].get("replayRunner") != "scripts/m8_replay.py":
        fail(ERR_REGISTRY, "replay runner path mismatch", "$.runnerPaths.replayRunner")
    if not REPLAY_RUNNER_PATH.is_file() or not REPLAY_HELPER_PATH.is_file():
        fail(ERR_PREREQUISITE, "registered replay runner or evidence helper is missing", "$.commands.replay")
    binary, ord_sha384 = _resolve_replay_ord(ord_bin)
    with tempfile.TemporaryDirectory(prefix="m8-check-replay-") as temporary:
        staging = Path(temporary)
        try:
            exports = [
                _prepare_replay_export(staging, "external-export", False, binary),
                _prepare_replay_export(staging, "inline-export", True, binary),
            ]
        except HarnessFailure:
            raise
        except Exception as exc:
            fail(ERR_PREREQUISITE, f"replay staging failed before runner execution ({type(exc).__name__})", "$.commands.replay")
        command = [sys.executable, str(REPLAY_RUNNER_PATH), "--ord-binary", str(binary), "--ord-sha384", ord_sha384]
        for export in exports:
            command += ["--export", str(export)]
        try:
            env = dict(os.environ)
            existing_pp = env.get("PYTHONPATH")
            env["PYTHONPATH"] = f"{REPO}{os.pathsep}{existing_pp}" if existing_pp else str(REPO)
            completed = subprocess.run(command, cwd=REPO, env=env, stdout=subprocess.PIPE, stderr=subprocess.PIPE, check=False, timeout=240)
        except (OSError, subprocess.TimeoutExpired) as exc:
            fail(ERR_PREREQUISITE, f"replay runner could not execute ({type(exc).__name__})", "$.commands.replay")
        if completed.returncode != 0:
            try:
                runner_error = json.loads(completed.stderr.decode("utf-8"))
                code = str(runner_error["code"])
                message = str(runner_error["message"])
                path = str(runner_error.get("path", "$"))
            except Exception:
                code = ERR_PREREQUISITE
                message = "replay runner failed without machine-readable error output"
                path = "$.commands.replay"
            fail(code, message, path)
        try:
            result = json.loads(completed.stdout.decode("utf-8"))
        except json.JSONDecodeError:
            fail(ERR_PREREQUISITE, "replay runner did not emit machine-readable result JSON", "$.commands.replay")
        return _validate_replay_runner_result(result, ord_sha384)


def _load_input(path_text: str | None, env_var: str, description: str, evidence_filename: str) -> tuple[Path, Any]:
    selected = path_text or os.environ.get(env_var, "")
    if not selected and os.environ.get("ORD_M8_EVIDENCE_DIR"):
        selected = str(Path(os.environ["ORD_M8_EVIDENCE_DIR"]) / evidence_filename)
    if not selected:
        fail(ERR_PREREQUISITE, f"{description} requires --evidence, {env_var}, or ORD_M8_EVIDENCE_DIR", "$.evidence")
    path = Path(selected)
    return path, load_json_file(path, ERR_EVIDENCE)


def execute(args: argparse.Namespace) -> dict[str, Any]:
    command = args.command
    if command == "registry":
        bundle = load_registry_bundle()
        assertion_count = sum(len(case["assertions"]) for case in bundle["cases"])
        result = {
            "schema": RESULT_SCHEMA,
            "command": command,
            "status": "passed",
            "suiteCount": len(REAL_SUITE_ORDER),
            "nonNativeSuiteCount": len(NON_NATIVE_SUITES),
            "nativeSetCount": len(NATIVE_SETS),
            "caseCount": len(bundle["cases"]),
            "assertionCount": assertion_count,
            "suiteCounts": bundle["suiteCounts"],
            "registryDigest": sha384_file(REGISTRY_PATH),
            "evidenceSchemaDigest": sha384_file(EVIDENCE_SCHEMA_PATH),
            "m7ManifestDigest": sha384_file(M7_MANIFEST_PATH),
            "boundary": "synthetic-local-only; G1 closed; G3 ineligible; no 1.0 freeze approval",
            "generatedAtMs": int(time.time() * 1000),
        }
    elif command == "matrix":
        env = dict(os.environ)
        existing_pp = env.get("PYTHONPATH")
        env["PYTHONPATH"] = f"{REPO}{os.pathsep}{existing_pp}" if existing_pp else str(REPO)
        completed = subprocess.run(
            [sys.executable, str(REPO / "scripts" / "m8_matrix.py")],
            cwd=REPO,
            env=env,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            check=False,
            timeout=1800,
        )
        if completed.returncode != 0:
            try:
                runner_error = json.loads(completed.stderr.decode("utf-8"))
                code = str(runner_error["code"])
                message = str(runner_error["message"])
                path = str(runner_error.get("path", "$"))
            except Exception:
                code = ERR_PREREQUISITE
                message = "matrix runner failed without machine-readable error output"
                path = "$.commands.matrix"
            fail(code, message, path)
        try:
            result = json.loads(completed.stdout.decode("utf-8"))
        except json.JSONDecodeError:
            fail(ERR_PREREQUISITE, "matrix runner did not emit machine-readable result JSON", "$.commands.matrix")
    elif command == "replay":
        result = _execute_registered_replay(getattr(args, "ord_bin", None))
    elif command in {"audit-wire", "audit-service"}:
        kind = command.removeprefix("audit-")
        env_var = "ORD_M8_AUDIT_WIRE" if kind == "wire" else "ORD_M8_AUDIT_SERVICE"
        path, audit = _load_input(args.evidence, env_var, f"{command} validation", f"audit-{kind}.json")
        validate_audit_evidence(audit, kind)
        result = {
            "schema": RESULT_SCHEMA,
            "command": command,
            "status": "validated",
            "evidenceDigest": sha384_file(path),
            "boundary": "validation of submitted evidence only; not independent review or freeze approval",
            "generatedAtMs": int(time.time() * 1000),
        }
    elif command == "packet":
        path, packet = _load_input(args.evidence, "ORD_M8_PACKET", "packet validation", "freeze-packet.json")
        validate_freeze_packet(packet)
        result = {
            "schema": RESULT_SCHEMA,
            "command": command,
            "status": "validated",
            "evidenceDigest": sha384_file(path),
            "boundary": "candidate completeness only; G1 closed, G3 ineligible and freeze remains pending",
            "generatedAtMs": int(time.time() * 1000),
        }
    elif command == "decision":
        path, decision = _load_input(args.evidence, "ORD_M8_DECISION", "decision validation", "gate-decision.json")
        packet_path = Path(args.packet) if args.packet else None
        validate_gate_decision(decision, packet_path)
        result = {
            "schema": RESULT_SCHEMA,
            "command": command,
            "status": "validated",
            "evidenceDigest": sha384_file(path),
            "boundary": "truthful pending decisions are valid; unsupported approvals remain rejected",
            "generatedAtMs": int(time.time() * 1000),
        }
    else:
        fail(ERR_MODE, "unknown m8-check command", "$.command")
    scan_for_secrets(result, "$")
    return result


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Validate M8 case, evidence, audit, packet and decision overlays.")
    parser.add_argument("command", choices=["registry", "matrix", "replay", "audit-wire", "audit-service", "packet", "decision"], help="validator subcommand")
    parser.add_argument("--evidence", help="submitted audit, packet or decision JSON")
    parser.add_argument("--packet", help="submitted packet JSON used to cross-check a decision digest")
    parser.add_argument("--ord-bin", help="existing candidate ord binary to reuse for replay instead of building into CARGO_TARGET_DIR (default: target/)")
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        result = execute(args)
    except HarnessFailure as error:
        print(json.dumps(safe_error_json(error), sort_keys=True, separators=(",", ":")), file=sys.stderr)
        return 1
    print(json.dumps(result, sort_keys=True, separators=(",", ":")))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
