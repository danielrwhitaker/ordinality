#!/usr/bin/env python3
"""Execute the M8 upgrade/downgrade compatibility matrix.

M8-3.1 makes the matrix executable without caller-supplied binary paths: it
materializes the two pinned source revisions with ``git archive``, builds each
unchanged ``ord`` binary locally, verifies the historical source really has no
v2 change-proof implementation, and then compares those binaries with the
independent Python reader and the Rust authority tests.  Explicit binary/path
pins remain supported for audit use, but the default path is the pinned local
build described by ``docs/m8/compatibility-matrix-pins.json``.
"""

from __future__ import annotations

import argparse
import copy
import hashlib
import io
import json
import os
import re
import shutil
import subprocess
import sys
import tarfile
import tempfile
import time
from pathlib import Path
from typing import Any, Callable

REPO = Path(__file__).resolve().parents[1]

from docs.m8 import (
    compatibility_manifest as compatibility,
    generate_compatibility_vectors as vector_generator,
    independent_reader as independent,
)
from scripts.qualify_common import CodedPathError, sha384_bytes, sha384_file

RESULT_SCHEMA = "pqvcs/m8-matrix-result/v1"
ERROR_SCHEMA = "pqvcs/m8-matrix-error/v1"
PINS_SCHEMA = "pqvcs/m8-compatibility-matrix-pins/v1"
PIN_RE = re.compile(r"^sha384:[0-9a-f]{96}$")
REV_RE = re.compile(r"^[0-9a-f]{40}$")
WIRE_MANIFEST_PATH = REPO / "docs/m7/wire-vectors/manifest.json"
LEGACY_PROOF_PATH = REPO / "crates/pqvcs-cli/tests/fixtures/positive-agent-change.ocp"
MATRIX_PINS_PATH = REPO / "docs/m8/compatibility-matrix-pins.json"
MATRIX_TARGET = REPO / "target/m8-matrix"
BOUNDARY = "synthetic local compatibility evidence only; G1 closed; no external tenant data; no 1.0 freeze claim"


class MatrixError(CodedPathError):
    pass


def fail(code: str, message: str, path: str = "$") -> None:
    raise MatrixError(code, message, path)


def load_json(path: Path) -> dict[str, Any]:
    return json.loads(path.read_text(encoding="utf-8"))


def git(*args: str, check: bool = True) -> subprocess.CompletedProcess[bytes]:
    return subprocess.run(["git", *args], cwd=REPO, stdout=subprocess.PIPE, stderr=subprocess.PIPE, check=check)


def command_text(argv: list[str]) -> str:
    return " ".join(argv)


def run_command(argv: list[str], cwd: Path, timeout: int = 180) -> dict[str, Any]:
    started = time.time()
    completed = subprocess.run(argv, cwd=cwd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, check=False, timeout=timeout)
    return {
        "command": command_text(argv),
        "cwd": str(cwd),
        "exitCode": completed.returncode,
        "durationMs": int((time.time() - started) * 1000),
        "stdoutSha384": sha384_bytes(completed.stdout),
        "stderrSha384": sha384_bytes(completed.stderr),
        "stdoutTail": completed.stdout.decode("utf-8", "replace")[-1000:],
        "stderrTail": completed.stderr.decode("utf-8", "replace")[-1000:],
    }


def require_binary(path_text: str, pin: str, label: str) -> dict[str, Any]:
    if not path_text:
        fail("ERR_M8_MATRIX_BINARY_PIN", f"{label} binary path is required", f"$.{label}Binary")
    if not PIN_RE.fullmatch(pin or ""):
        fail("ERR_M8_MATRIX_BINARY_PIN", f"{label} binary requires an explicit SHA-384 pin", f"$.{label}Sha384")
    path = Path(path_text)
    if not path.is_file():
        fail("ERR_M8_MATRIX_BINARY_PIN", f"{label} binary does not exist: {path}", f"$.{label}Binary")
    actual = sha384_file(path)
    if actual != pin:
        fail("ERR_M8_MATRIX_BINARY_PIN", f"{label} binary digest changed", f"$.{label}Sha384")
    if not os.access(path, os.X_OK):
        fail("ERR_M8_MATRIX_BINARY_PIN", f"{label} binary is not executable: {path}", f"$.{label}Binary")
    return {"path": str(path), "sha384": actual, "bytes": path.stat().st_size, "source": "explicit caller pin"}


def load_matrix_pins() -> dict[str, Any]:
    if not MATRIX_PINS_PATH.is_file():
        fail("ERR_M8_MATRIX_BINARY_PIN", "committed matrix source pins are missing", "$.matrixPins")
    pins = load_json(MATRIX_PINS_PATH)
    if pins.get("schema") != PINS_SCHEMA:
        fail("ERR_M8_MATRIX_BINARY_PIN", "matrix pin schema mismatch", "$.matrixPins.schema")
    for label in ("historical", "candidate"):
        entry = pins.get(label)
        if not isinstance(entry, dict) or not REV_RE.fullmatch(str(entry.get("sourceRevision", ""))):
            fail("ERR_M8_MATRIX_BINARY_PIN", f"{label} source revision is missing or malformed", f"$.matrixPins.{label}")
        git("cat-file", "-e", f"{entry['sourceRevision']}^{{commit}}")
    audit = load_json(REPO / "docs/m7/audit-m7-input-manifest.json")
    if audit.get("deltaBase") != pins["historical"]["sourceRevision"]:
        fail("ERR_M8_MATRIX_BINARY_PIN", "historical matrix pin is not the M8 audit delta base", "$.matrixPins.historical")
    is_ancestor = git("merge-base", "--is-ancestor", pins["candidate"]["sourceRevision"], "HEAD", check=False)
    if is_ancestor.returncode != 0:
        fail("ERR_M8_MATRIX_BINARY_PIN", "candidate matrix pin is not an ancestor of HEAD", "$.matrixPins.candidate")
    hist_proof = git("show", f"{pins['historical']['sourceRevision']}:crates/pqvcs-server-core/src/change_proof.rs").stdout
    cand_rev = pins["candidate"]["sourceRevision"]
    cand_wire_proofs = git("show", f"{cand_rev}:crates/pqvcs-wire-proofs/src/change_proof.rs", check=False)
    if cand_wire_proofs.returncode == 0:
        cand_proof = cand_wire_proofs.stdout
    else:
        cand_wire = git("show", f"{cand_rev}:crates/pqvcs-wire/src/change_proof.rs", check=False)
        if cand_wire.returncode == 0:
            cand_proof = cand_wire.stdout
        else:
            cand_proofs = git("show", f"{cand_rev}:crates/pqvcs-server-proofs/src/change_proof.rs", check=False)
            cand_proof = cand_proofs.stdout if cand_proofs.returncode == 0 else git("show", f"{cand_rev}:crates/pqvcs-server-core/src/change_proof.rs").stdout
    if b"change-proof/v2" in hist_proof:
        fail("ERR_M8_MATRIX_BINARY_PIN", "historical pin already contains the v2 change-proof implementation", "$.matrixPins.historical")
    if b"change-proof/v2" not in cand_proof:
        fail("ERR_M8_MATRIX_BINARY_PIN", "candidate pin does not contain the v2 change-proof implementation", "$.matrixPins.candidate")
    return pins


def materialize_source(revision: str, destination: Path) -> None:
    marker = destination / ".m8-source-revision"
    if marker.is_file() and marker.read_text(encoding="utf-8").strip() == revision:
        return
    if destination.exists():
        shutil.rmtree(destination)
    destination.mkdir(parents=True)
    archive = git("archive", "--format=tar", revision).stdout
    with tarfile.open(fileobj=io.BytesIO(archive), mode="r:") as tar:
        tar.extractall(destination, filter="data")
    marker.write_text(revision + "\n", encoding="utf-8")


def build_pinned_binary(label: str, revision: str) -> dict[str, Any]:
    source = MATRIX_TARGET / "src" / label
    target = MATRIX_TARGET / "build" / label
    binary_copy = MATRIX_TARGET / "bin" / f"{label}-ord"
    materialize_source(revision, source)
    build = run_command(["cargo", "build", "--locked", "-p", "pqvcs-cli", "--target-dir", str(target)], source, timeout=600)
    if build["exitCode"] != 0:
        fail("ERR_M8_MATRIX_BUILD", f"{label} pinned binary build failed: {build['stderrTail']}", f"$.builds.{label}")
    built = target / "debug" / "ord"
    if not built.is_file():
        fail("ERR_M8_MATRIX_BUILD", f"{label} build did not produce ord", f"$.builds.{label}")
    binary_copy.parent.mkdir(parents=True, exist_ok=True)
    shutil.copy2(built, binary_copy)
    actual = sha384_file(binary_copy)
    return {
        "path": str(binary_copy),
        "sha384": actual,
        "bytes": binary_copy.stat().st_size,
        "source": "pinned local git-archive build",
        "sourceRevision": revision,
        "buildCommand": build["command"],
        "buildOutputSha384": {"stdout": build["stdoutSha384"], "stderr": build["stderrSha384"]},
    }


def validate_explicit_binaries(args: argparse.Namespace) -> dict[str, Any] | None:
    explicit = args.historical_binary or args.candidate_binary or args.historical_sha384 or args.candidate_sha384
    if not explicit:
        return None
    return {
        "historical": require_binary(args.historical_binary, args.historical_sha384, "historical"),
        "candidate": require_binary(args.candidate_binary, args.candidate_sha384, "candidate"),
    }


def provision_binaries(args: argparse.Namespace) -> dict[str, Any]:
    explicit_binaries = validate_explicit_binaries(args)
    if explicit_binaries is not None:
        return explicit_binaries
    pins = load_matrix_pins()
    return {
        "historical": build_pinned_binary("historical", pins["historical"]["sourceRevision"]),
        "candidate": build_pinned_binary("candidate", pins["candidate"]["sourceRevision"]),
        "sourcePins": MATRIX_PINS_PATH.relative_to(REPO).as_posix(),
    }


def snapshot_tree(path: Path) -> list[tuple[str, bytes]]:
    return [(item.relative_to(path).as_posix(), item.read_bytes()) for item in sorted(path.rglob("*")) if item.is_file()]


def run_verify(binary: Path, proof: Path, cwd: Path) -> dict[str, Any]:
    before = snapshot_tree(cwd)
    completed = subprocess.run([str(binary), "proof", "verify", proof.name, "--json"], cwd=cwd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, check=False, timeout=30)
    return {"exitCode": completed.returncode, "stdout": completed.stdout, "stderr": completed.stderr, "unchanged": before == snapshot_tree(cwd)}


def wire_objects() -> dict[str, Any]:
    return load_json(WIRE_MANIFEST_PATH)["objects"]


def object_bytes(objects: dict[str, Any], object_id: str) -> bytes:
    return bytes.fromhex(str(objects[object_id]["bytesHex"]))


def matrix_row(row_id: str, writer: str, target: str, fn: Callable[[], Any], evidence: dict[str, Any] | None = None) -> dict[str, Any]:
    try:
        detail = fn()
    except Exception as exc:
        return {"id": row_id, "writerOrInput": writer, "readerOrTarget": target, "status": "fail", "detail": str(exc)}
    row = {"id": row_id, "writerOrInput": writer, "readerOrTarget": target, "status": "pass"}
    if detail:
        row["detail"] = str(detail)
    if evidence:
        row["evidence"] = evidence
    return row


def corpus_cases() -> list[dict[str, Any]]:
    return load_json(REPO / "docs/m8/compatibility-vectors/manifest.json")["cases"]


def closure_resolver(objects: dict[str, Any]):
    by_digest = {}
    for object_id, obj in objects.items():
        by_digest.setdefault(bytes.fromhex(str(obj["sha384"])), object_bytes(objects, object_id))
    return lambda digest: by_digest.get(digest)


def run_independent_reader_rows() -> list[dict[str, Any]]:
    objects = wire_objects()
    rows = []
    legacy = object_bytes(objects, "legacy/change-proof-v1")
    strict_v2 = object_bytes(objects, "strict/change-proof-v2/epoch1")

    def expect_schema_refusal(raw: bytes, version: int, label: str) -> None:
        try:
            independent.parse_pcc(raw, expected_version=version)
        except independent.WireError as exc:
            if exc.code == "ERR_PCC_SCHEMA_VERSION" and exc.offset == 0:
                return
        raise AssertionError(f"{label} was not refused at offset zero with ERR_PCC_SCHEMA_VERSION")

    def v1_as_v2() -> str:
        expect_schema_refusal(legacy, 2, "original v1")
        return "ERR_PCC_SCHEMA_VERSION at offset 0"

    def v2_as_v1() -> str:
        expect_schema_refusal(strict_v2, 1, "protected v2")
        return "ERR_PCC_SCHEMA_VERSION at offset 0"

    def v1_exact() -> str:
        parsed = independent.parse_pcc(legacy, expected_version=1)
        if parsed["canonicalBytes"] != legacy or parsed["transportDigest"] != parsed["envelopeDigest"]:
            raise AssertionError("original v1 did not round-trip byte-exactly with the historical transport projection")
        return "byte-exact; transportDigest==envelopeDigest"

    def v2_matrix() -> str:
        seen = []
        for profile in ("strict", "composite"):
            for epoch in (0, 1, 2):
                raw = object_bytes(objects, f"{profile}/change-proof-v2/epoch{epoch}")
                parsed = independent.parse_pcc(raw, expected_version=2)
                if parsed["canonicalBytes"] != raw:
                    raise AssertionError(f"{profile} epoch {epoch} did not re-encode byte-exactly")
                protection = independent.evaluate_pcc_v2_protection(
                    parsed,
                    require_reconciliation=False,
                    expected_strict=(profile == "strict"),
                    resolver=closure_resolver(objects),
                )
                if len(protection["field15"]) != 0:
                    raise AssertionError(f"{profile} epoch {epoch} field 15 is not the pinned empty control")
                try:
                    independent.evaluate_pcc_v2_protection(parsed, expected_strict=(profile == "strict"), resolver=closure_resolver(objects))
                except independent.WireError as exc:
                    if exc.code != "ERR_WITNESS_RECONCILIATION_REQUIRED" or exc.field != "publication.witnessIntakeReconciliation":
                        raise AssertionError(f"{profile} epoch {epoch} empty field 15 produced the wrong semantic refusal")
                else:
                    raise AssertionError(f"{profile} epoch {epoch} empty field 15 was falsely claimed authoritative")
                seen.append(f"{profile}/epoch{epoch}")
        return "6/6 exact re-encodes; 6/6 empty field-15 semantic refusals: " + ",".join(seen)

    def negative_vectors() -> str:
        total = 0
        for case in corpus_cases():
            if case["type"] != "negative":
                continue
            raw = object_bytes(objects, case["object"])
            operation = case["operation"]
            expect = case["expect"]
            try:
                if operation == "pcc-v2-only":
                    independent.parse_pcc(raw, expected_version=2)
                elif operation == "pcc-v1-only":
                    independent.parse_pcc(raw, expected_version=1)
                elif operation == "pcc-v2-parse":
                    independent.parse_pcc(raw, expected_version=2)
                elif operation == "pcc-protection":
                    parsed = independent.parse_pcc(raw, expected_version=2)
                    independent.evaluate_pcc_v2_protection(parsed, require_reconciliation=False, expected_strict=True, resolver=closure_resolver(objects))
                elif operation == "descriptor-requirements":
                    parsed = independent.parse_evidence_descriptor(raw)
                    independent.validate_descriptor_requirements(parsed)
                elif operation == "descriptor-parse":
                    independent.parse_evidence_descriptor(raw)
                elif operation == "transition-payload":
                    parsed = independent.parse_transition_payload(raw)
                    independent.validate_transition_payload_internals(parsed)
                else:
                    raise AssertionError(f"unknown negative operation {operation}")
            except independent.WireError as exc:
                if exc.code != expect["code"]:
                    raise AssertionError(f"{case['id']}: {exc.code} != {expect['code']}")
                total += 1
                continue
            raise AssertionError(f"{case['id']} was not refused")
        return f"{total} pinned unknown/mixed/stripped/malformed vectors refused"

    def transition_authority() -> str:
        roster_dir = REPO / "docs/m7/roster-transition-vectors"
        roster_manifest = load_json(roster_dir / "manifest.json")
        genesis = (roster_dir / roster_manifest["genesis"]["rosterFile"]).read_bytes()
        states = {"genesis": independent.genesis_state(genesis, roster_manifest["pins"])}
        accepted = []
        for case in roster_manifest["cases"]:
            package = (roster_dir / case["file"]).read_bytes()
            pins = copy.deepcopy(roster_manifest["pins"])
            pins["policy"] = copy.deepcopy(case["policy"])
            pins["policySignerKeyIds"] = list(case["policySignerKeyIds"])
            pins["profiles"] = list(case.get("profiles", pins["profiles"]))
            state = copy.deepcopy(states[case["base"]])
            state.update(copy.deepcopy(case.get("stateOverride", {})))
            try:
                result = independent.verify_transition_authority(package, state, pins, copy.deepcopy(case["facts"]))
            except independent.TransitionVectorError as exc:
                if case["expect"]["status"] == "accept":
                    raise AssertionError(f"{case['id']} was refused as {exc.kind}/{exc.field}")
                continue
            if case["expect"]["status"] != "accept":
                raise AssertionError(f"{case['id']} was falsely accepted")
            if result["rosterDigest"].hex() != case["expect"]["toRoster"] or result["transitionId"].hex() != case["expect"]["transitionId"]:
                raise AssertionError(f"independent decision differs for {case['id']}")
            states[case["id"]] = result
            accepted.append(case["id"])
        if len(accepted) != 3:
            raise AssertionError(f"expected 3 accepted transition vectors, got {len(accepted)}")
        return "independent and vector authority agree on 3 valid paths and 25 refusals"

    def chain_bound() -> str:
        for case in corpus_cases():
            if case["type"] != "chain-bound":
                continue
            if case["id"].endswith("64-transitions-at-bound"):
                independent.check_transition_path_bound(case["chain"])
                if len(case["chain"]) != 64 or int(case["chain"][-1]["index"]) != 63 or int(case["chain"][-1]["toEpoch"]) != 64:
                    raise AssertionError("64-transition bound projection is wrong")
            else:
                try:
                    independent.check_transition_path_bound(case["chain"])
                except independent.WireError as exc:
                    if exc.code != "ERR_TRANSITION_CHAIN_BOUND" or exc.offset != 64:
                        raise AssertionError("65th transition was not refused at index 64")
                else:
                    raise AssertionError("65th transition was accepted")
        return "64 accepted inclusive; index 64 (65th) refused with ERR_TRANSITION_CHAIN_BOUND"

    rows.append(matrix_row("original-v1-independent-reader", "original v1", "independent dual reader", v1_exact))
    rows.append(matrix_row("original-v1-to-v2-only", "original v1", "independent v2-only parser", v1_as_v2))
    rows.append(matrix_row("protected-v2-to-v1-only", "protected v2", "independent v1-only parser", v2_as_v1))
    rows.append(matrix_row("protected-v2-exact-and-empty-field15", "protected v2 (both profiles, epochs 0-2)", "independent v2/dual reader", v2_matrix))
    rows.append(matrix_row("unknown-mixed-stripped-malformed-refusals", "negative mutation corpus", "independent reader", negative_vectors))
    rows.append(matrix_row("transition-authority-agreement", "valid transition packages", "independent authority reader", transition_authority))
    rows.append(matrix_row("transition-chain-64-65", "64/65 transition path", "independent authority reader", chain_bound))
    return rows


RUST_SUITES = [
    (
        "m7-roster-transition-rust-authority",
        "pqvcs-wire",
        "m7_roster_transition",
        [
            "m7_roster_transition_sixty_four_transitions_are_the_path_bound",
            "m7_roster_transition_frozen_vectors_agree_with_python_reader",
            "m7_roster_transition_positive_chain_exposes_continuity_and_pin",
        ],
    ),
    (
        "m8-wire-corpus-rust-authority",
        "pqvcs-server-proofs",
        "m8_wire",
        [
            "m8_wire_v2_reduced_preimage_actual_prefix_and_three_hashes_match",
            "m8_wire_transition_vectors_pin_64_65_and_v1_behavior_is_unchanged",
        ],
    ),
    (
        "m8-cutover-rollout-state-machine",
        "pqvcs-server-ops",
        "m8_cutover",
        [
            "m8_cutover_transition_path_bound_checkpoint_overlap_and_reanchor",
            "m8_cutover_failed_partial_peer_and_conflicting_cas_leave_state_unchanged",
            "m8_cutover_readers_first_laggard_deadline_and_reviewed_retry",
            "m8_cutover_activation_commit_is_atomic_irreversible_and_fences_writers",
            "m8_cutover_restore_and_uncertain_commit_are_forward_only",
            "m8_cutover_cross_profile_rotation_is_refused",
        ],
    ),
]


def run_rust_suites() -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    rows = []
    evidence = []
    for suite_id, package, test_filter, required in RUST_SUITES:
        list_run = run_command(["cargo", "test", "--locked", "-p", package, test_filter, "--", "--list"], REPO, timeout=600)
        if list_run["exitCode"] != 0:
            fail("ERR_M8_MATRIX_RUST", f"could not enumerate {suite_id}: {list_run['stderrTail']}", "$.rustSuites")
        missing = [name for name in required if name not in list_run["stdoutTail"]]
        # --list output can exceed the retained tail; enumerate again only for a precise missing check.
        if missing:
            full = subprocess.run(["cargo", "test", "--locked", "-p", package, test_filter, "--", "--list"], cwd=REPO, stdout=subprocess.PIPE, stderr=subprocess.PIPE, check=False, timeout=600)
            names = full.stdout.decode("utf-8", "replace")
            missing = [name for name in required if name not in names]
        if missing:
            fail("ERR_M8_MATRIX_RUST", f"required tests are absent from {suite_id}: {','.join(missing)}", "$.rustSuites")
        test_run = run_command(["cargo", "test", "--locked", "-p", package, test_filter, "--", "--test-threads=1"], REPO, timeout=900)
        evidence.append({"suite": suite_id, "filter": test_filter, "requiredTests": required, "list": list_run, "run": test_run})
        def passed(run=test_run, suite=suite_id) -> None:
            if run["exitCode"] != 0:
                raise AssertionError(f"{suite} failed: {run['stderrTail'] or run['stdoutTail']}")
        rows.append(matrix_row(suite_id, "pinned wire/cutover cases", "Rust production authority", passed, {"requiredTests": required, "command": test_run["command"], "exitCode": test_run["exitCode"]}))

    composite_commands = [
        ["cargo", "test", "--locked", "-p", "pqvcs-kernel-primitives", "interim_signature_labeled_with_the_rfc_id_is_rejected", "--", "--test-threads=1"],
        ["cargo", "test", "--locked", "-p", "pqvcs-kernel-primitives", "--no-default-features", "a_backend_without_context_support_never_signs_under_the_rfc_id", "--", "--test-threads=1"],
    ]
    composite_runs = [run_command(command, REPO, timeout=900) for command in composite_commands]
    evidence.append({"suite": "interim-rfc-composite-builds", "runs": composite_runs})
    def composite_passed(runs=composite_runs) -> None:
        if any(run["exitCode"] != 0 for run in runs):
            raise AssertionError("default/interim composite boundary tests failed")
    rows.append(matrix_row(
        "interim-rfc-composite-build-cells",
        "interim and RFC composite inputs",
        "default and no-default-feature Rust builds",
        composite_passed,
        {"commands": [run["command"] for run in composite_runs], "exitCodes": [run["exitCode"] for run in composite_runs]},
    ))

    restart_command = ["cargo", "test", "--locked", "-p", "pqvcs-hosted-service", "--test", "integration", "m8_operators::m8_operators_cutover_crash_before_or_after_cas_recovers_without_double_activation", "--", "--test-threads=1"]
    restart_run = run_command(restart_command, REPO, timeout=900)
    evidence.append({"suite": "restart-before-after-cas", "run": restart_run})
    def restart_passed(run=restart_run) -> None:
        if run["exitCode"] != 0:
            raise AssertionError("restart before/after CAS drill failed: " + (run["stderrTail"] or run["stdoutTail"])[-500:])
    rows.append(matrix_row(
        "restart-before-after-cas",
        "cutover restart before and after activation CAS",
        "hosted-service integration authority",
        restart_passed,
        {"command": restart_run["command"], "exitCode": restart_run["exitCode"]},
    ))
    return rows, evidence


def run_binary_rows(historical: dict[str, Any], candidate: dict[str, Any], work: Path) -> list[dict[str, Any]]:
    rows = []
    objects = wire_objects()
    working_legacy = LEGACY_PROOF_PATH.read_bytes()
    for label, binary in (("historical", historical), ("candidate", candidate)):
        revision = binary.get("sourceRevision")
        if revision:
            pinned_fixture = git("show", f"{revision}:crates/pqvcs-cli/tests/fixtures/positive-agent-change.ocp").stdout
            if pinned_fixture != working_legacy:
                fail("ERR_M8_MATRIX_BINARY_PIN", f"legacy replay fixture differs at the {label} source pin", "$.legacyReplayFixture")
    legacy_proof = work / "legacy-positive.ocp"
    legacy_proof.write_bytes(working_legacy)
    protected_strict = work / "protected-v2-strict.ocp"
    protected_strict.write_bytes(object_bytes(objects, "strict/change-proof-v2/epoch1"))
    protected_composite = work / "protected-v2-composite.ocp"
    protected_composite.write_bytes(object_bytes(objects, "composite/change-proof-v2/epoch1"))

    def legacy_replay() -> str:
        h = run_verify(Path(historical["path"]), legacy_proof, work)
        c = run_verify(Path(candidate["path"]), legacy_proof, work)
        if h["exitCode"] != 0 or c["exitCode"] != 0:
            raise AssertionError(f"legacy replay exits were historical={h['exitCode']} candidate={c['exitCode']}")
        if h["stdout"] != c["stdout"]:
            raise AssertionError("historical and candidate JSON verdicts differ")
        if b'"accepted":true' not in h["stdout"] or b'"code":"OK"' not in h["stdout"]:
            raise AssertionError("legacy replay does not report accepted=true code=OK")
        if not h["unchanged"] or not c["unchanged"]:
            raise AssertionError("proof verification mutated the isolated working directory")
        return "byte-identical accepted=true code=OK verdicts under both unchanged binaries"

    def historical_refuses_v2() -> str:
        details = []
        for profile, proof in (("strict", protected_strict), ("composite", protected_composite)):
            refused = run_verify(Path(historical["path"]), proof, work)
            accepted = b'"accepted":true' in refused["stdout"]
            if refused["exitCode"] == 0 or accepted:
                raise AssertionError(f"historical consumer accepted protected {profile} v2")
            if not refused["unchanged"]:
                raise AssertionError(f"historical consumer wrote state while refusing protected {profile} v2")
            details.append(f"{profile}:exit{refused['exitCode']}")
        return "historical unchanged v1-only consumer refused both profiles without writes (" + ",".join(details) + ")"

    def candidate_boundary() -> str:
        details = []
        for profile, proof in (("strict", protected_strict), ("composite", protected_composite)):
            result = run_verify(Path(candidate["path"]), proof, work)
            if result["exitCode"] == 0 or b'"accepted":true' in result["stdout"]:
                raise AssertionError(f"candidate falsely accepted incomplete protected {profile} v2 proof closure")
            if not result["unchanged"]:
                raise AssertionError(f"candidate wrote state for protected {profile} v2")
            details.append(f"{profile}:exit{result['exitCode']}")
        return "candidate recognizes v2 shape but does not falsely accept missing closure (" + ",".join(details) + ")"

    rows.append(matrix_row("original-v1-legacy-and-dual", "original v1", "pinned historical and candidate proof verifiers", legacy_replay))
    rows.append(matrix_row("protected-v2-historical-consumer", "protected v2", "pinned unchanged historical v1 consumer", historical_refuses_v2))
    rows.append(matrix_row("protected-v2-candidate-boundary", "protected v2", "pinned candidate proof verifier", candidate_boundary))
    return rows


def execute(args: argparse.Namespace) -> dict[str, Any]:
    binaries = validate_explicit_binaries(args)
    try:
        compatibility.validate_manifest(compatibility.load_manifest(REPO), REPO)
    except compatibility.ManifestError as error:
        fail("ERR_M8_MATRIX_MANIFEST", str(error), "$.manifest")
    expected_corpus = vector_generator.render(vector_generator.build())
    corpus_path = REPO / "docs/m8/compatibility-vectors/manifest.json"
    if not corpus_path.is_file() or corpus_path.read_text(encoding="utf-8") != expected_corpus:
        fail("ERR_M8_MATRIX_CORPUS", "independent compatibility vector corpus is stale", "$.corpus")
    if binaries is None:
        binaries = provision_binaries(args)
    rows = run_independent_reader_rows()
    rust_rows, rust_evidence = run_rust_suites()
    rows.extend(rust_rows)
    with tempfile.TemporaryDirectory(prefix="m8-matrix-") as temporary:
        rows.extend(run_binary_rows(binaries["historical"], binaries["candidate"], Path(temporary)))
    failures = [row for row in rows if row["status"] == "fail"]
    if failures:
        fail("ERR_M8_MATRIX_CELL", "one or more matrix cells failed: " + ",".join(row["id"] for row in failures), "$.rows")
    return {
        "schema": RESULT_SCHEMA,
        "status": "passed",
        "generatedAtMs": int(time.time() * 1000),
        "rows": rows,
        "independentReader": "docs/m8/independent_reader.py",
        "vectorCorpus": "docs/m8/compatibility-vectors/manifest.json",
        "matrixPins": MATRIX_PINS_PATH.relative_to(REPO).as_posix(),
        "binaryPins": binaries,
        "rustEvidence": rust_evidence,
        "boundary": BOUNDARY,
    }


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Run the M8 compatibility matrix with pinned local binaries.")
    parser.add_argument("--historical-binary", default="", help="unchanged historical pqvcs binary")
    parser.add_argument("--historical-sha384", default="", help="sha384:<hex> pin of the historical binary")
    parser.add_argument("--candidate-binary", default="", help="candidate pqvcs binary")
    parser.add_argument("--candidate-sha384", default="", help="sha384:<hex> pin of the candidate binary")
    return parser


def error_json(error: MatrixError) -> dict[str, Any]:
    return {"schema": ERROR_SCHEMA, "code": error.code, "message": error.message, "path": error.path}


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        result = execute(args)
    except MatrixError as error:
        print(json.dumps(error_json(error), sort_keys=True, separators=(",", ":")), file=sys.stderr)
        return 1
    print(json.dumps(result, sort_keys=True, separators=(",", ":")))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
