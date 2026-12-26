#!/usr/bin/env python3
"""Run the M7-3.5 native offline journey rehearsal for the host lane.

The rehearsal is synthetic and local-only.  Linux evidence is collected through
the ``linux-unshare-user-net`` isolation lane; Windows evidence is collected
through the native AppContainer lane.  The harness refuses to relabel evidence
across those lanes: a Linux result is not Windows evidence and a Windows result
is not Linux evidence.  Hosted control planes in the journey tests remain
disposable in-process fixtures; no G1 external tenant data is used and no G2
approval is claimed.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import platform as platform_module
import shlex
import subprocess
import sys
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
REPO = ROOT
SCHEMA = "pqvcs/m7-native-rehearsal/v1"
SUMMARY_SCHEMA = SCHEMA
ERR_USAGE = "ERR_M7_NATIVE_REHEARSAL_USAGE"
ERR_PLATFORM = "ERR_M7_NATIVE_REHEARSAL_PLATFORM"
ERR_PREREQUISITE = "ERR_M7_NATIVE_REHEARSAL_PREREQUISITE"
ERR_CASE = "ERR_M7_NATIVE_REHEARSAL_CASE"


@dataclass(frozen=True)
class Step:
    step_id: str
    argv: tuple[str, ...]
    timeout_seconds: int
    validator: str | None = None


@dataclass(frozen=True)
class Case:
    case_id: str
    title: str
    assertions: tuple[str, ...]
    steps: tuple[Step, ...]


class RehearsalFailure(RuntimeError):
    def __init__(self, step: str, detail: str):
        super().__init__(f"{step}: {detail}")
        self.step = step
        self.detail = detail


def sha384_bytes(data: bytes) -> str:
    return "sha384:" + hashlib.sha384(data).hexdigest()


def sha384_file(path: Path) -> str:
    return sha384_bytes(path.read_bytes())


def sha384_json(value: Any) -> str:
    return sha384_bytes(json.dumps(value, sort_keys=True, separators=(",", ":")).encode("utf-8"))


def git_bytes(arguments: list[str]) -> bytes:
    try:
        completed = subprocess.run(
            ["git", *arguments],
            cwd=ROOT,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            check=False,
            timeout=10,
        )
    except (OSError, subprocess.TimeoutExpired) as error:
        raise RehearsalFailure("source-provenance", f"cannot execute git {' '.join(arguments)}: {error}") from error
    if completed.returncode != 0:
        detail = completed.stderr.decode("utf-8", "replace").strip()[-400:]
        raise RehearsalFailure("source-provenance", f"git {' '.join(arguments)} failed: {detail}")
    return completed.stdout


def git_text(arguments: list[str]) -> str:
    return git_bytes(arguments).decode("utf-8", "replace").strip()


def source_provenance() -> dict[str, Any]:
    """Record the exact git source and harness inputs for this rehearsal run."""
    branch = git_text(["rev-parse", "--abbrev-ref", "HEAD"])
    status = git_bytes(["status", "--porcelain=v1", "--untracked-files=all"])
    status_entries = [line for line in status.splitlines() if line.strip()]
    return {
        "capturedAtMs": int(time.time() * 1000),
        "gitRevision": git_text(["rev-parse", "HEAD"]),
        "gitTree": git_text(["rev-parse", "HEAD^{tree}"]),
        "gitBranch": None if branch == "HEAD" else branch,
        "gitDetachedHead": branch == "HEAD",
        "gitDirty": bool(status_entries),
        "gitStatusEntryCount": len(status_entries),
        "gitStatusSha384": sha384_bytes(status),
        "cargoLockSha384": sha384_file(ROOT / "Cargo.lock"),
        "rustToolchainTomlSha384": sha384_file(ROOT / "rust-toolchain.toml"),
        "nativeRehearsalSha384": sha384_file(ROOT / "scripts" / "m7-native-rehearsal.py"),
        "offlineRunnerSha384": sha384_file(ROOT / "scripts" / "m7-offline.py"),
    }


def command_prefix(parts: list[str]) -> str:
    if os.name == "nt":
        return subprocess.list2cmdline(parts)
    return shlex.join(parts)


def ord_default() -> Path:
    suffix = "ord.exe" if os.name == "nt" else "ord"
    return ROOT / "target" / "debug" / suffix


def host_lane() -> str | None:
    if os.name == "nt":
        return "windows"
    if sys.platform.startswith("linux"):
        return "linux"
    return None


def require(condition: bool, step: str, detail: str) -> None:
    if not condition:
        raise RehearsalFailure(step, detail)


def load_json(path: Path, step: str) -> Any:
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError, UnicodeDecodeError) as error:
        raise RehearsalFailure(step, f"cannot read JSON artifact {path}: {error}") from error


def cargo_step(
    step_id: str,
    package: str,
    test_target: str,
    filter_text: str | None,
    timeout_seconds: int = 900,
    skip_filters: tuple[str, ...] = (),
) -> Step:
    argv = ["cargo", "test", "--locked", "-p", package, "--test", test_target]
    if filter_text:
        argv.append(filter_text)
    argv.append("--")
    for skip_filter in skip_filters:
        argv.extend(["--skip", skip_filter])
    argv.append("--test-threads=1")
    return Step(step_id, tuple(argv), timeout_seconds, "cargo-test")


def rehearsal_cases(lane: str, runner: str, archive_root: Path, ord_path: Path | None = None) -> list[Case]:
    """Return the frozen lane-specific case matrix.

    The first two arguments in earlier Linux-only revisions were ``runner`` and
    ``archive_root``; the explicit lane now prevents accidental relabeling of
    platform evidence.  Titles and assertion identifiers intentionally match
    the lane-specific entries in the qualification-case manifest.
    """
    ord_binary = str((ord_path or ord_default()).resolve())
    build = Step("cargo-build-cli", ("cargo", "build", "--locked", "-p", "pqvcs-cli"), 900)
    probe = Step(
        "m7-offline-probe" if lane == "linux" else "offline-probe",
        (sys.executable, str(ROOT / "scripts" / "m7-offline.py"), "probe"),
        180,
        "offline-probe",
    )
    demo = Step(
        "m5-demo-contract" if lane == "linux" else "m5-demo",
        (
            sys.executable,
            str(ROOT / "docs" / "m5" / "demo_contract.py"),
            "--mode",
            "implementation",
            "--ord",
            ord_binary,
            "--offline-runner",
            runner,
            "--json",
            "--archive-dir",
            str(archive_root / "m5-demo"),
        ),
        360,
        "m5-demo",
    )
    baseline = Step(
        "m6-local-baseline" if lane == "linux" else "m6-baseline",
        (
            sys.executable,
            str(ROOT / "docs" / "m6" / "local_baseline.py"),
            "--ord",
            ord_binary,
            "--offline-runner",
            runner,
            "--json",
            "--archive-dir",
            str(archive_root / "m6-baseline"),
        ),
        420,
        "m6-baseline",
    )

    if lane == "linux":
        return [
            Case(
                "M7Q-NATIVE-LINUX-001",
                "native Linux isolation probe, M5 implementation demo, and M6 local baseline",
                ("linux-isolation-probe", "m5-demo-contract", "m6-local-baseline"),
                (build, probe, demo, baseline),
            ),
            Case(
                "M7Q-NATIVE-LINUX-002",
                "unenrolled, disabled, outage, cancellation, M6 journey, and pilot comparison",
                ("unenrolled-disabled-comparison", "outage-cancelled-comparison", "journey-pilot-replay"),
                (
                    cargo_step(
                        "hosted-disabled-unenrolled-cli",
                        "pqvcs-cli",
                        "cli_core_integration",
                        "hosted_disable_sync_preserves_local_cli_and_offline_proof_verification",
                    ),
                    cargo_step(
                        "m6-complete-exit-journey",
                        "pqvcs-server-sim",
                        "integration",
                        "m6_journey_complete_exit_path_rehearsal",
                    ),
                    cargo_step(
                        "m6-pilot-walkthrough",
                        "pqvcs-server-sim",
                        "integration",
                        "m6_pilot_internal_synthetic_walkthrough_records_g2_evidence",
                        900,
                    ),
                ),
            ),
            Case(
                "M7Q-NATIVE-LINUX-003",
                "M7 protected service journey, roster rotations, stale witness denial, restart, and portable exit drill",
                ("protected-service-journey", "roster-rotation-stale-denial", "exit-restart-cutoff"),
                (
                    cargo_step(
                        "m7-protected-service-journey",
                        "pqvcs-hosted-service",
                        "integration",
                        "m7_protected_journey::protected_agent_journey_across_two_roster_rotation_cuts",
                    ),
                    cargo_step(
                        "m7-exit-cutoff-restart-drill",
                        "pqvcs-hosted-service",
                        "integration",
                        "exit_drill::m7exit_cutoff_before_expiry_exit_drill",
                    ),
                ),
            ),
            Case(
                "M7Q-NATIVE-LINUX-004",
                "self-contained and object-root frozen export replay is write-free, identical, and tamper-refusing",
                ("write-free-identical-replay", "object-root-and-self-contained-parity", "tamper-and-missing-object-rejection"),
                (cargo_step("m6-export-replay-matrix", "pqvcs-server-sim", "integration", "m6_export_"),),
            ),
        ]

    if lane == "windows":
        return [
            Case(
                "M7Q-NATIVE-WINDOWS-001",
                "native offline isolation probe proves zero-network execution and fail-closed process semantics",
                ("zero-network-backend", "filesystem-boundary", "process-fidelity", "fail-closed"),
                (build, probe),
            ),
            Case(
                "M7Q-NATIVE-WINDOWS-002",
                "native M5 demo and M6 baseline replay copied proofs through real offline isolation",
                ("m5-demo-production-evidence", "m6-four-local-baselines", "copied-proof-identical", "prompts-unchanged"),
                (demo, baseline),
            ),
            Case(
                "M7Q-NATIVE-WINDOWS-003",
                "native journey compares unenrolled disabled outage and cancelled local paths",
                ("unenrolled-local-path", "disabled-preserves-pin", "outage-trace-identical", "cancelled-cutoff-exact"),
                (
                    cargo_step("m6-journey", "pqvcs-server-sim", "integration", "m6_journey_complete_exit_path_rehearsal", 600),
                    cargo_step(
                        "m6-pilot",
                        "pqvcs-server-sim",
                        "integration",
                        "m6_pilot_internal_synthetic_walkthrough_records_g2_evidence",
                        600,
                    ),
                    cargo_step(
                        "m6-disabled-comparison",
                        "pqvcs-server-sim",
                        "integration",
                        "m6_scope_sync_disable_preserves_policy_pin_and_stops_client_transfers",
                        300,
                    ),
                    cargo_step(
                        "hosted-disabled-unenrolled-cli",
                        "pqvcs-cli",
                        "cli_core_integration",
                        "hosted_disable_sync_preserves_local_cli_and_offline_proof_verification",
                        300,
                    ),
                ),
            ),
            Case(
                "M7Q-NATIVE-WINDOWS-004",
                "native protected service journey lifecycle and exit rehearsals pass on the host platform",
                ("protected-journey", "lifecycle-recovery", "exit-drills", "local-synthetic-boundary"),
                (
                    cargo_step(
                        "m7-protected-journey",
                        "pqvcs-hosted-service",
                        "integration",
                        "m7_protected_journey::protected_agent_journey_across_two_roster_rotation_cuts",
                        900,
                    ),
                    cargo_step(
                        "hosted-lifecycle",
                        "pqvcs-hosted-service",
                        "integration",
                        "lifecycle::",
                        900,
                        skip_filters=("m8_lifecycle::",),
                    ),
                    cargo_step("hosted-exit", "pqvcs-hosted-service", "integration", "exit_drill::", 900),
                ),
            ),
            Case(
                "M7Q-NATIVE-WINDOWS-005",
                "clean isolated export replay is zero-write byte-identical and tamper-evident with the host stopped",
                ("self-contained-replay", "object-root-replay", "zero-writes-unchanged-prompts", "missing-and-altered-rejected"),
                (cargo_step("m6-export-replay-matrix", "pqvcs-server-sim", "integration", "m6_export_", 900),),
            ),
        ]

    raise ValueError(f"unknown native rehearsal lane: {lane}")


def failure_payload(code: str, message: str, **extra: Any) -> dict[str, Any]:
    payload: dict[str, Any] = {
        "schema": SCHEMA,
        "ok": False,
        "status": "failed",
        "syntheticOnly": True,
        "externalTenantData": False,
        "g2ApprovalClaimed": False,
        "hostFirewallModified": False,
        "error": {"code": code, "message": message},
    }
    payload.update(extra)
    return payload


def write_text_lf(path: Path, text: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8", newline="\n")


def write_json(path: Path, value: Any) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(value, sort_keys=True, separators=(",", ":")) + "\n", encoding="utf-8")


def run_step(step: Step, case_dir: Path, env: dict[str, str]) -> dict[str, Any]:
    started = time.monotonic()
    stdout_path = case_dir / f"{step.step_id}.stdout"
    stderr_path = case_dir / f"{step.step_id}.stderr"
    transcript_path = case_dir / f"{step.step_id}.transcript.txt"
    try:
        proc = subprocess.run(
            list(step.argv),
            cwd=ROOT,
            env=env,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            timeout=step.timeout_seconds,
            check=False,
        )
        timed_out = False
        returncode: int | None = proc.returncode
        stdout = proc.stdout
        stderr = proc.stderr
    except subprocess.TimeoutExpired as error:
        timed_out = True
        returncode = None
        stdout = error.stdout or b""
        stderr = (error.stderr or b"") + f"\nTIMEOUT after {step.timeout_seconds}s\n".encode("utf-8")
    duration_ms = int((time.monotonic() - started) * 1000)
    stdout_path.write_bytes(stdout)
    stderr_path.write_bytes(stderr)
    command_json = json.dumps(step.argv, ensure_ascii=False)
    transcript = (
        f"command = {command_json}\n"
        f"timeout_seconds = {step.timeout_seconds}\n"
        f"timed_out = {str(timed_out).lower()}\n"
        f"returncode = {returncode}\n"
        "--- stdout ---\n"
        + stdout.decode("utf-8", "replace")
        + "\n--- stderr ---\n"
        + stderr.decode("utf-8", "replace")
    )
    write_text_lf(transcript_path, transcript)
    return {
        "stepId": step.step_id,
        "command": list(step.argv),
        "argv": list(step.argv),
        "returncode": returncode,
        "exitCode": returncode,
        "timedOut": timed_out,
        "durationMs": duration_ms,
        "elapsedSeconds": round(duration_ms / 1000, 3),
        "transcriptDigest": sha384_bytes(transcript.encode("utf-8")),
        "stdoutDigest": sha384_bytes(stdout),
        "stderrDigest": sha384_bytes(stderr),
        "stdoutSha384": sha384_bytes(stdout),
        "stderrSha384": sha384_bytes(stderr),
        "stdoutBytes": len(stdout),
        "stderrBytes": len(stderr),
        "passed": returncode == 0 and not timed_out,
    }


def parse_step_json(case_dir: Path, step: Step) -> dict[str, Any]:
    path = case_dir / f"{step.step_id}.stdout"
    value = load_json(path, step.step_id)
    if not isinstance(value, dict):
        raise RehearsalFailure(step.step_id, "stdout JSON is not an object")
    return value


def validate_demo(summary: dict[str, Any]) -> dict[str, Any]:
    step = "m5-demo"
    require(summary.get("passed") is True, step, "M5 implementation demo did not pass")
    require(summary.get("production_evidence") is True, step, "M5 demo is not production evidence")
    require(summary.get("negative_code") == "ERR_ACW_SCOPE", step, "M5 refusal code drifted")
    require(summary.get("offline_identical") is True, step, "M5 offline copied proof differed")
    require(summary.get("offline_isolation") == "m7-offline-runner", step, "M5 demo did not use the M7 offline runner")
    zero = {"durable_acceptance": [], "git_publication": []}
    require(summary.get("zero_mutations") == zero, step, "M5 refusal was not zero-mutation")
    return {
        "passed": True,
        "productionEvidence": True,
        "negativeCode": summary["negative_code"],
        "offlineIsolation": summary["offline_isolation"],
        "offlineIdentical": True,
        "zeroMutations": zero,
        "elapsedSeconds": summary.get("elapsed_seconds"),
    }


def validate_baseline(summary: dict[str, Any]) -> dict[str, Any]:
    step = "m6-baseline"
    require(summary.get("passed") is True, step, "M6 baseline did not pass")
    require(summary.get("production_evidence") is True, step, "M6 baseline is not production evidence")
    require(summary.get("hosted_configuration") == "none", step, "hosted configuration was present")
    require(summary.get("offline_identical") is True, step, "M6 offline copied proof differed")
    require(summary.get("offline_isolation") == "m7-offline-runner", step, "M6 baseline did not use the M7 offline runner")
    scenarios = summary.get("scenarios")
    require(isinstance(scenarios, list) and len(scenarios) == 4, step, "baseline scenario count drifted")
    require(summary.get("same_run_scope_refusal", {}).get("code") == "ERR_ACW_SCOPE", step, "baseline refusal code drifted")
    return {
        "passed": True,
        "productionEvidence": True,
        "hostedConfiguration": "none",
        "scenarioCount": len(scenarios),
        "offlineIsolation": summary["offline_isolation"],
        "offlineIdentical": True,
        "refusalCode": "ERR_ACW_SCOPE",
        "elapsedSeconds": summary.get("elapsed_seconds"),
    }


def validate_pilot_evidence(run_dir: Path, step_id: str) -> dict[str, Any]:
    source = ROOT / "target" / "m6-pilot-evidence.json"
    if not source.is_file():
        raise RehearsalFailure(step_id, "m6 pilot evidence artifact is missing")
    copied = run_dir / f"{step_id}-evidence.json"
    copied.write_bytes(source.read_bytes())
    evidence = load_json(copied, step_id)
    replay = evidence.get("cancellation_export_offline_replay")
    require(isinstance(replay, dict), step_id, "pilot replay evidence is missing")
    require(replay.get("zero_writes") is True, step_id, "positive replay was not zero-write")
    require(replay.get("json_matches_original") is True, step_id, "object-root JSON differed from the original verifier output")
    for key in ("self_contained", "object_root"):
        item = replay.get(key)
        require(isinstance(item, dict), step_id, f"{key} replay evidence is missing")
        require(item.get("exit_code") == 0, step_id, f"{key} replay was not accepted")
        require(item.get("network_isolation") == "m7-offline-runner", step_id, f"{key} did not use the M7 offline runner")
    tamper = replay.get("tamper_rejection")
    require(isinstance(tamper, dict), step_id, "tamper rejection matrix is missing")
    for key in ("missing_proof", "missing_object", "altered_object"):
        item = tamper.get(key)
        require(isinstance(item, dict), step_id, f"{key} negative replay evidence is missing")
        require(item.get("exit_code") not in (0, None), step_id, f"{key} unexpectedly verified")
        require(item.get("network_isolation") == "m7-offline-runner", step_id, f"{key} did not use the M7 offline runner")
        require(item.get("zero_writes") is True, step_id, f"{key} negative replay wrote bytes")
    metrics = evidence.get("metrics", {})
    require(metrics.get("extra_local_prompts") == 0, step_id, "hosted/offline path added local prompts")
    require(evidence.get("status") == "pending-founder-g2-decision", step_id, "pilot evidence overclaims G2 status")
    require(evidence.get("data_classes") == ["internal-synthetic"], step_id, "pilot evidence is not internal-synthetic only")
    return {
        "schema": evidence.get("schema"),
        "status": evidence.get("status"),
        "dataClasses": evidence.get("data_classes"),
        "zeroWrites": True,
        "jsonMatchesOriginal": True,
        "unchangedPrompts": True,
        "hostRequiredForVerification": False,
        "selfContainedExitCode": 0,
        "objectRootExitCode": 0,
        "missingProofRejected": True,
        "missingObjectRejected": True,
        "alteredObjectRejected": True,
        "artifactSha384": sha384_file(copied),
    }


def validate_step(step: Step, result: dict[str, Any], case_dir: Path, lane: str) -> dict[str, Any] | None:
    if not result["passed"] or step.validator is None:
        return None
    if step.validator == "cargo-test":
        stdout = (case_dir / f"{step.step_id}.stdout").read_text(encoding="utf-8", errors="replace")
        require("test result: ok" in stdout, step.step_id, "cargo test output did not report test result: ok")
        validation: dict[str, Any] = {"passed": True, "kind": "cargo-test"}
        if step.step_id in {"m6-pilot-walkthrough", "m6-pilot"}:
            validation["pilotEvidence"] = validate_pilot_evidence(case_dir, step.step_id)
        return validation
    if step.validator == "offline-probe":
        probe = parse_step_json(case_dir, step)
        require(probe.get("ok") is True, step.step_id, "offline probe did not pass")
        require(all(probe.get("checks", {}).values()), step.step_id, "offline probe has a false check")
        expected_backend = "linux-unshare-user-net" if lane == "linux" else "windows-appcontainer"
        require(probe.get("backend") == expected_backend, step.step_id, f"probe used {probe.get('backend')!r}, not {expected_backend}")
        return {"passed": True, "backend": probe.get("backend"), "checks": probe.get("checks")}
    if step.validator == "m5-demo":
        return validate_demo(parse_step_json(case_dir, step))
    if step.validator == "m6-baseline":
        return validate_baseline(parse_step_json(case_dir, step))
    return None


def execute(
    archive_root: Path,
    lane: str,
    selected: set[str] | None = None,
    ord_path: Path | None = None,
    backend: str | None = None,
) -> dict[str, Any]:
    actual_lane = host_lane()
    if actual_lane is None:
        return failure_payload(ERR_PLATFORM, "M7-3.5 native rehearsal evidence requires native Linux or native Windows")
    if lane != actual_lane:
        return failure_payload(
            ERR_PLATFORM,
            f"cannot collect {lane} rehearsal evidence on the {actual_lane} host lane",
            lane=lane,
            hostLane=actual_lane,
        )

    try:
        source = source_provenance()
    except RehearsalFailure as error:
        return failure_payload(
            ERR_PREREQUISITE,
            f"cannot establish exact source provenance: {error.detail}",
            lane=lane,
            hostLane=actual_lane,
        )

    runner = command_prefix([sys.executable, str(ROOT / "scripts" / "m7-offline.py"), "run"])
    env = dict(os.environ)
    env["ORD_M6_OFFLINE_RUNNER"] = runner
    env["ORD_M5_OFFLINE_RUNNER"] = runner
    env["ORD_M7_OFFLINE_BACKEND"] = backend or ("appcontainer" if lane == "windows" else "auto")

    ord_binary = (ord_path or ord_default()).resolve()
    cases = rehearsal_cases(lane, runner, archive_root, ord_binary)
    if selected is not None:
        unknown = sorted(selected - {case.case_id for case in cases})
        if unknown:
            return failure_payload(ERR_USAGE, "unknown native rehearsal case id", unknownCases=unknown)
        cases = [case for case in cases if case.case_id in selected]

    archive_root.mkdir(parents=True, exist_ok=False)
    run_started = int(time.time() * 1000)
    case_results: list[dict[str, Any]] = []
    all_steps: list[dict[str, Any]] = []
    backend_seen: str | None = None
    validation_summaries: dict[str, Any] = {}

    for case in cases:
        case_dir = archive_root / case.case_id
        case_dir.mkdir(parents=True, exist_ok=False)
        step_results = []
        for step in case.steps:
            result = run_step(step, case_dir, env)
            try:
                validation = validate_step(step, result, case_dir, lane)
            except RehearsalFailure as error:
                validation = {"passed": False, "step": error.step, "error": error.detail[-1600:]}
            if validation is not None:
                result["validation"] = validation
                validation_summaries[step.step_id] = validation
                if validation.get("passed") is not True:
                    result["passed"] = False
                if step.validator == "offline-probe" and validation.get("passed") is True:
                    backend_seen = validation.get("backend")
            step_results.append(result)
            all_steps.append({"caseId": case.case_id, **result})
        passed = all(step["passed"] for step in step_results)
        assertions = [
            {
                "id": assertion,
                "result": "passed" if passed else "failed",
                "detailDigest": sha384_json({"case": case.case_id, "assertion": assertion, "steps": step_results}),
            }
            for assertion in case.assertions
        ]
        case_results.append(
            {
                "caseId": case.case_id,
                "title": case.title,
                "status": "passed" if passed else "failed",
                "assertions": assertions,
                "steps": step_results,
            }
        )

    ok = bool(case_results) and all(case["status"] == "passed" for case in case_results)
    platform_record = {
        "system": lane,
        "sysPlatform": sys.platform,
        "osName": os.name,
        "machine": platform_module.machine(),
        "release": platform_module.release(),
        "nativeLinuxOnly": lane == "linux",
        "nativeWindowsOnly": lane == "windows",
    }
    result: dict[str, Any] = {
        "schema": SCHEMA,
        "ok": ok,
        "status": "passed" if ok else "failed",
        "runId": archive_root.name,
        "lane": lane,
        "hostLane": actual_lane,
        "backend": backend_seen or env["ORD_M7_OFFLINE_BACKEND"],
        "platform": platform_record,
        "nativePlatformOnly": True,
        "syntheticOnly": True,
        "externalTenantData": False,
        "g2ApprovalClaimed": False,
        "hostFirewallModified": False,
        "boundary": "synthetic local fixtures only; no G1 external tenant data and no G2 approval claim",
        "generatedAtMs": run_started,
        "source": source,
        "offlineRunner": runner,
        "runner": runner,
        "ordSha384": sha384_file(ord_binary) if ord_binary.is_file() else None,
        "cases": case_results,
        "steps": all_steps,
        "commands": all_steps,
        "validations": validation_summaries,
        "runDirectory": str(archive_root),
        "summary": {
            "caseCount": len(case_results),
            "passed": sum(1 for case in case_results if case["status"] == "passed"),
            "failed": sum(1 for case in case_results if case["status"] != "passed"),
            "stepCount": len(all_steps),
        },
    }
    if not ok:
        result["error"] = {"code": ERR_CASE, "message": f"one or more native {lane} rehearsal cases failed"}
    write_json(archive_root / "native-summary.json", result)
    write_text_lf(archive_root / "m7-native-rehearsal.json", json.dumps(result, indent=2, sort_keys=True) + "\n")
    return result


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="run the native M7-3.5 offline rehearsal matrix for the host lane")
    parser.add_argument("--json", action="store_true", help="write the stable JSON result envelope to stdout")
    parser.add_argument("--archive-dir", help="write command transcripts and native-summary.json to a fresh directory")
    parser.add_argument("--output-dir", default=str(ROOT / "target" / "m7-native-rehearsal"), help="parent directory for rehearsal artifacts")
    parser.add_argument("--run-id", help="unique run identifier under the output directory")
    parser.add_argument("--ord", default=str(ord_default()), help="ord binary to rehearse")
    parser.add_argument("--backend", choices=["auto", "sandbox", "appcontainer", "unavailable"], help="offline backend override")
    parser.add_argument("--lane", choices=["linux", "windows"], help=argparse.SUPPRESS)
    parser.add_argument("--case-id", action="append", help=argparse.SUPPRESS)
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    lane = args.lane or host_lane()
    if lane is None:
        payload = failure_payload(ERR_PLATFORM, "M7-3.5 native rehearsal evidence requires native Linux or native Windows")
        print(json.dumps(payload, sort_keys=True), file=sys.stderr)
        return 1

    if args.archive_dir:
        archive_root = Path(args.archive_dir).resolve()
        if archive_root.exists():
            print(json.dumps(failure_payload(ERR_USAGE, "archive directory already exists"), sort_keys=True), file=sys.stderr)
            return 2
    else:
        run_id = args.run_id or time.strftime("run-%Y%m%dT%H%M%SZ", time.gmtime()) + f"-{os.getpid()}"
        archive_root = Path(args.output_dir).resolve() / run_id
        if archive_root.exists():
            print(json.dumps(failure_payload(ERR_USAGE, "run directory already exists"), sort_keys=True), file=sys.stderr)
            return 2

    selected = set(args.case_id) if args.case_id else None
    try:
        result = execute(archive_root, lane, selected, Path(args.ord), args.backend)
    except FileExistsError:
        print(json.dumps(failure_payload(ERR_USAGE, "archive directory already exists"), sort_keys=True), file=sys.stderr)
        return 2

    if args.json:
        print(json.dumps(result, sort_keys=True, separators=(",", ":")))
    else:
        print(json.dumps(result, indent=2, sort_keys=True))
    return 0 if result.get("ok") is True else 1


if __name__ == "__main__":
    raise SystemExit(main())
