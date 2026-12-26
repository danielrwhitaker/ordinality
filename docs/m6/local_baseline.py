#!/usr/bin/env python3
"""Executable M6-0.1 local proof baseline.

The harness creates four fresh local repositories (standalone/colocated x
human/agent), records and verifies a proof in each, verifies copied proof
bundles with network access removed, and runs the frozen M5 same-run refusal
contract. It uses only the selected ``ord`` binary, temporary repositories and
a disposable PQVCS_KEY_DIR. There is no enrollment or hosted configuration.
"""

from __future__ import annotations

import argparse
import concurrent.futures
import json
import os
import re
import shutil
import stat
import sys
import tempfile
import threading
import time
from pathlib import Path
from typing import Any

from docs import harness_common
from docs.harness_common import (
    CommandResult,
    HarnessFailure,
    canonical_json,
    fail,
    prefixed_sha384_text,
    sha384_hex,
    split_windows_command_line,
)

CONTRACT_SCHEMA = "pqvcs/m6-local-baseline-contract/v1"
RESULT_SCHEMA = "pqvcs/m6-local-baseline-result/v1"
ARCHIVE_DIGESTS_SCHEMA = "pqvcs/m6-local-baseline-archive-digests/v1"
CREATE_SCHEMA = "pqvcs/proof-create-result/v1"
VERIFY_SCHEMA = "pqvcs/proof-verify-result/v1"
M5_RESULT_SCHEMA = "pqvcs/m5-demo-contract-result/v1"
TIME_BUDGET_SECONDS = 300

EVIDENCE_CATEGORIES = (
    "repository",
    "proposal",
    "policy",
    "warrant",
    "authorization",
    "integration",
    "durability",
    "publication",
)

SCENARIOS = (
    {
        "name": "standalone-human",
        "repository": "standalone",
        "actor": "human",
        "path": "baseline/standalone-human.txt",
    },
    {
        "name": "standalone-agent",
        "repository": "standalone",
        "actor": "agent",
        "path": "baseline/standalone-agent.txt",
    },
    {
        "name": "colocated-human",
        "repository": "colocated",
        "actor": "human",
        "path": "baseline/colocated-human.txt",
    },
    {
        "name": "colocated-agent",
        "repository": "colocated",
        "actor": "agent",
        "path": "baseline/colocated-agent.txt",
    },
)

SUMMARY_FILE = "m6-local-baseline-summary.json"
TRANSCRIPT_FILE = "m6-local-baseline-transcript.txt"
DIGESTS_FILE = "m6-local-baseline-digests.json"
COPIED_PROOF_FILE = "m6-copied-proof.json"
REFUSAL_SUMMARY_FILE = "m6-refusal-summary.json"
REFUSAL_TRANSCRIPT_FILE = "m6-refusal-transcript.txt"
REFUSAL_DIGESTS_FILE = "m6-refusal-digests.json"

M5_RUNNER = Path(__file__).resolve().parents[1] / "m5" / "demo_contract.py"
M5_SUMMARY_FILE = "m5-demo-summary.json"
M5_TRANSCRIPT_FILE = "m5-demo-transcript.txt"
M5_DIGESTS_FILE = "m5-demo-digests.json"

AGENT_HELPER = r'''import os
import pathlib
import subprocess
import sys

ord_bin, capture, relative = sys.argv[1:4]
target = pathlib.Path(relative)
target.parent.mkdir(parents=True, exist_ok=True)
target.write_text("M6-0.1 local baseline change: " + relative + "\n", encoding="utf-8", newline="\n")
issued_warrant = pathlib.Path(capture).parent / "issued-baseline.acw"
human_env = dict(os.environ)
run_id = human_env.pop("ORD_AGENT_RUN")
human_env.pop("ORD_AGENT_KEY", None)
issue = subprocess.run(
    [ord_bin, "proof", "warrant", "--run", run_id, "--output", str(issued_warrant)],
    env=human_env,
    stdout=subprocess.PIPE,
    stderr=subprocess.PIPE,
)
if issue.returncode != 0:
    pathlib.Path(capture).write_bytes(issue.stdout)
    sys.stderr.buffer.write(issue.stderr)
    sys.exit(issue.returncode)
created = subprocess.run(
    [ord_bin, "proof", "create", "--json", "--warrant", str(issued_warrant)],
    stdout=subprocess.PIPE,
    stderr=subprocess.PIPE,
)
pathlib.Path(capture).write_bytes(created.stdout)
sys.stderr.buffer.write(created.stderr)
sys.exit(created.returncode)
'''

HOSTED_WORDS = ("hosted", "enroll", "enrollment", "account", "subscription", "tenant")
HOSTED_ENV = re.compile(r"^(?:ORD|PQVCS)_.*(?:HOSTED|ENROLL|ACCOUNT|SUBSCRIPTION|TENANT)")


def parse_json_document(text: str, field: str) -> dict[str, Any]:
    return harness_common.parse_json_document(
        text,
        field,
        invalid_json_code="ERR_M6_OUTPUT_SHAPE",
        invalid_shape_code="ERR_M6_OUTPUT_SHAPE",
        invalid_json_prefix="invalid JSON",
        use_error_msg=False,
        invalid_shape_detail="JSON output must be an object",
    )


def run_process(
    argv: list[str],
    cwd: Path,
    env: dict[str, str],
    timeout: float = 120,
) -> CommandResult:
    return harness_common.run_process(
        argv,
        cwd,
        env,
        timeout=timeout,
        missing_code="ERR_M6_COMMAND_MISSING",
        timeout_code="ERR_M6_COMMAND_TIMEOUT",
        error_field=None,
        include_timeout_seconds=True,
    )


def require_success(result: CommandResult, field: str) -> CommandResult:
    return harness_common.require_success(
        result,
        field,
        failed_code="ERR_M6_COMMAND_FAILED",
        include_argv=False,
        max_detail_chars=1200,
    )


def base_env(root: Path) -> dict[str, str]:
    return harness_common.build_base_env(
        root,
        git_author_name="Ordinality M6 Baseline",
        git_author_email="m6-baseline@ord.invalid",
        hosted_env_pattern=HOSTED_ENV,
        hosted_env_code="ERR_M6_HOSTED_CONFIGURATION",
        create_key_dir=True,
    )


def resolve_ord(ord_bin: str) -> str:
    return harness_common.resolve_ord(ord_bin, missing_code="ERR_M6_COMMAND_MISSING")


def split_command_prefix(command_line: str) -> list[str]:
    return harness_common.split_command_prefix(
        command_line,
        invalid_syntax_code="ERR_M6_OFFLINE_RUNNER",
        error_field="offline.runner",
    )


def validate_digest(value: Any, field: str) -> None:
    harness_common.validate_sha384_digest(
        value,
        field,
        error_code="ERR_M6_OUTPUT_SHAPE",
        detail="expected sha384:<96 lowercase hex>",
    )


def validate_create(value: dict[str, Any], scenario: dict[str, str], field: str) -> None:
    if value.get("schema") != CREATE_SCHEMA:
        fail("ERR_M6_OUTPUT_SHAPE", f"{field}.schema", f"expected {CREATE_SCHEMA}")
    if value.get("accepted") is not True or value.get("code") != "OK":
        fail("ERR_M6_POSITIVE_REFUSED", f"{field}.accepted", f"positive change was not accepted: {value.get('code')!r}")
    for key in ("warrant_id", "warrant_path", "proof_path", "proof_digest", "capsule_digest", "durable_receipt", "git_mapping", "evidence"):
        if key not in value:
            fail("ERR_M6_OUTPUT_SHAPE", f"{field}.{key}", "required proof-create output field is missing")
    validate_digest(value["proof_digest"], f"{field}.proof_digest")
    validate_digest(value["capsule_digest"], f"{field}.capsule_digest")
    evidence = value.get("evidence")
    if not isinstance(evidence, dict) or tuple(evidence.keys()) != EVIDENCE_CATEGORIES:
        fail("ERR_M6_EVIDENCE_CATEGORIES", f"{field}.evidence", f"expected categories {list(EVIDENCE_CATEGORIES)}")
    for category in EVIDENCE_CATEGORIES:
        if not isinstance(evidence[category], dict) or evidence[category].get("status") != "verified":
            fail(
                "ERR_M6_EVIDENCE_STATUS",
                f"{field}.evidence.{category}",
                f"expected verified, got {evidence[category].get('status')!r}",
            )
    if scenario["actor"] == "human":
        warrant_evidence = evidence["warrant"]
        if warrant_evidence.get("present") is not False or warrant_evidence.get("absence") != "explicit_human_device":
            fail(
                "ERR_M6_EVIDENCE_STATUS",
                f"{field}.evidence.warrant",
                "human warrant evidence must record explicit human/device absence",
            )
        if value["warrant_id"] is not None or value["warrant_path"] is not None:
            fail("ERR_M6_OUTPUT_SHAPE", f"{field}.warrant", "a human proof must not carry an agent warrant")
    elif not isinstance(value["warrant_id"], str) or not isinstance(value["warrant_path"], str):
        fail("ERR_M6_OUTPUT_SHAPE", f"{field}.warrant", "an agent proof must carry its warrant id and path")
    mapping = value.get("git_mapping")
    expected_git = scenario["repository"] == "colocated"
    if not isinstance(mapping, dict) or mapping.get("present") is not expected_git:
        fail("ERR_M6_GIT_MAPPING", f"{field}.git_mapping", f"git_mapping.present must be {str(expected_git).lower()}")


def validate_verify(value: dict[str, Any], field: str) -> None:
    if value.get("schema") != VERIFY_SCHEMA:
        fail("ERR_M6_OUTPUT_SHAPE", f"{field}.schema", f"expected {VERIFY_SCHEMA}")
    if value.get("accepted") is not True or value.get("code") != "OK":
        fail("ERR_M6_VERIFY_REFUSED", f"{field}.accepted", f"copied proof was not accepted: {value.get('code')!r}")
    evidence = value.get("evidence")
    if not isinstance(evidence, dict) or tuple(evidence.keys()) != EVIDENCE_CATEGORIES:
        fail("ERR_M6_EVIDENCE_CATEGORIES", f"{field}.evidence", f"expected categories {list(EVIDENCE_CATEGORIES)}")
    for category in EVIDENCE_CATEGORIES:
        if evidence[category].get("status") != "verified":
            fail(
                "ERR_M6_EVIDENCE_STATUS",
                f"{field}.evidence.{category}",
                f"expected verified, got {evidence[category].get('status')!r}",
            )
    validate_digest(value.get("proof_digest"), f"{field}.proof_digest")
    validate_digest(value.get("capsule_digest"), f"{field}.capsule_digest")


def relative_output_path(repo: Path, raw: Any, field: str) -> Path:
    if not isinstance(raw, str) or not raw or raw.startswith(("/", "\\")) or re.match(r"^[A-Za-z]:", raw):
        fail("ERR_M6_OUTPUT_SHAPE", field, "path output must be repository-relative")
    parts = Path(raw).parts
    if any(part in ("", ".", "..") for part in parts):
        fail("ERR_M6_OUTPUT_SHAPE", field, "path output must not contain empty, current, or parent components")
    path = repo / raw
    if not path.is_file():
        fail("ERR_M6_PROOF_MISSING", field, "proof file does not exist in the fresh repository")
    return path


def file_sha384(path: Path) -> str:
    return "sha384:" + sha384_hex(path.read_bytes())


def assert_no_hosted_configuration(repo: Path) -> dict[str, Any]:
    ord_dir = repo / ".ord"
    files = []
    for relative in (Path("config"), Path("git") / "config"):
        path = ord_dir / relative
        if path.is_file():
            text = path.read_text(encoding="utf-8", errors="replace").lower()
            for word in HOSTED_WORDS:
                if word in text:
                    fail(
                        "ERR_M6_HOSTED_CONFIGURATION",
                        f"{repo.name}/.ord/{relative.as_posix()}",
                        f"hosted-configuration marker {word!r} is present",
                    )
            files.append({"path": f".ord/{relative.as_posix()}", "digest": file_sha384(path)})
    for path in sorted(ord_dir.iterdir() if ord_dir.is_dir() else []):
        lowered = path.name.lower()
        if any(word in lowered for word in HOSTED_WORDS):
            fail(
                "ERR_M6_HOSTED_CONFIGURATION",
                f"{repo.name}/.ord/{path.name}",
                "hosted-configuration state is present in the local repository",
            )
    return {"state": "none", "configuration_files": files}


class BaselineDriver:
    def __init__(self, root: Path, ord_bin: str, env: dict[str, str], offline_runner: str):
        self.root = root
        self.ord_bin = ord_bin
        self.env = env
        self.offline_runner = offline_runner
        self.offline_isolation = "unavailable"
        self._offline_lock = threading.Lock()
        self._offline_prefix: list[str] | None = None

    def scenario_env(self, scenario_name: str) -> dict[str, str]:
        env = dict(self.env)
        keys = self.root / scenario_name / "keys"
        keys.mkdir(parents=True, exist_ok=True)
        if os.name != "nt":
            keys.chmod(stat.S_IRWXU)
        env["PQVCS_KEY_DIR"] = str(keys)
        return env

    def run_ord(self, args: list[str], cwd: Path, env: dict[str, str] | None = None) -> CommandResult:
        return harness_common.run_ord(self.ord_bin, args, cwd, self.env if env is None else env, run=run_process)

    def run_git(self, args: list[str], cwd: Path, env: dict[str, str] | None = None) -> CommandResult:
        return harness_common.run_git(args, cwd, self.env if env is None else env, run=run_process)

    def setup_repo(self, scenario: dict[str, str], env: dict[str, str]) -> tuple[Path, Path, str]:
        base = self.root / scenario["name"]
        repo = base / "repo"
        work = base / "work"
        repo.mkdir(parents=True)
        work.mkdir(parents=True)
        if scenario["repository"] == "colocated":
            require_success(self.run_git(["init", "--quiet", "--template=", "-b", "main"], repo, env), f"{scenario['name']}.git.init")
            require_success(self.run_git(["config", "user.name", "Ordinality M6 Baseline"], repo, env), f"{scenario['name']}.git.config")
            require_success(self.run_git(["config", "user.email", "m6-baseline@ord.invalid"], repo, env), f"{scenario['name']}.git.config")
            init_args = ["init", "--git"]
        else:
            init_args = ["init", "--no-git"]
        require_success(self.run_ord(init_args, repo, env), f"{scenario['name']}.ord.init")
        config = (repo / ".ord" / "config").read_text(encoding="utf-8")
        match = re.search(r"^repository\s*=\s*([0-9a-f]{32})\s*$", config, re.MULTILINE)
        if not match:
            fail("ERR_M6_REPOSITORY_ID", f"{scenario['name']}.repository", "could not read the fresh repository ID")
        return repo, work, match.group(1)

    def positive_create(self, scenario: dict[str, str], repo: Path, work: Path, env: dict[str, str]) -> dict[str, Any]:
        relative = scenario["path"]
        field = f"{scenario['name']}.create"
        if scenario["actor"] == "human":
            target = repo / relative
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_text(f"M6-0.1 local baseline change: {relative}\n", encoding="utf-8", newline="\n")
            result = require_success(self.run_ord(["proof", "create", "--json"], repo, env), field)
            return parse_json_document(result.stdout, field)

        helper = work / "agent_action.py"
        capture = (work / "proof-create.json").resolve()
        helper.write_text(AGENT_HELPER, encoding="utf-8", newline="\n")
        argv = [
            self.ord_bin,
            "agent",
            "--name",
            "m6-baseline",
            "--",
            sys.executable,
            str(helper),
            self.ord_bin,
            str(capture),
            relative,
        ]
        result = run_process(argv, repo, env, timeout=150)
        require_success(result, f"{scenario['name']}.agent")
        if not capture.is_file():
            fail("ERR_M6_OUTPUT_MISSING", field, "agent proof-create output file is missing")
        return parse_json_document(capture.read_text(encoding="utf-8"), field)

    def offline_command(self, command: list[str]) -> list[str]:
        with self._offline_lock:
            if self._offline_prefix is None:
                resolved, isolation = harness_common.resolve_offline_command(
                    command,
                    offline_runner=self.offline_runner,
                    probe_cwd=self.root,
                    env=self.env,
                    split_prefix=split_command_prefix,
                    run_probe=lambda argv, cwd, env: run_process(argv, cwd, env, timeout=10),
                    empty_code="ERR_M6_OFFLINE_RUNNER_EMPTY",
                    empty_detail="offline runner did not contain an executable command",
                    unavailable_code="ERR_M6_OFFLINE_ISOLATION_UNAVAILABLE",
                )
                self._offline_prefix = resolved[: len(resolved) - len(command)]
                self.offline_isolation = isolation
                return resolved
            return [*self._offline_prefix, *command]

    def verify_proof(
        self,
        proof: Path,
        cwd: Path,
        offline: bool,
        env: dict[str, str] | None = None,
        *,
        trust_anchors: Path | None = None,
        evaluation_time: int | None = None,
    ) -> dict[str, Any]:
        return harness_common.verify_proof_command(
            self.ord_bin,
            proof,
            cwd,
            self.env if env is None else env,
            offline,
            offline_command=self.offline_command,
            run=run_process,
            require_ok=require_success,
            parse_json=parse_json_document,
            validate=validate_verify,
            trust_anchors=trust_anchors,
            evaluation_time=evaluation_time,
        )

    def run_scenario(self, scenario: dict[str, str]) -> dict[str, Any]:
        env = self.scenario_env(scenario["name"])
        repo, work, repository_id = self.setup_repo(scenario, env)
        assert_no_hosted_configuration(repo)
        create = self.positive_create(scenario, repo, work, env)
        validate_create(create, scenario, f"{scenario['name']}.create")
        hosted = assert_no_hosted_configuration(repo)
        if create["evidence"]["repository"]["repository_id"] != repository_id:
            fail(
                "ERR_M6_REPOSITORY_MISMATCH",
                f"{scenario['name']}.repository",
                "proof evidence does not match the fresh repository ID recorded at initialization",
            )
        proof = relative_output_path(repo, create["proof_path"], f"{scenario['name']}.proof_path")
        eval_time = int(time.time() * 1000) if scenario["actor"] == "agent" else None
        online = self.verify_proof(
            proof,
            repo.parent / "verify-fresh",
            offline=False,
            env=env,
            trust_anchors=repo / ".ord" / "signers",
            evaluation_time=eval_time,
        )
        verifier_only = repo.parent / "verifier-only"
        verifier_only.mkdir(parents=True, exist_ok=True)
        copied = verifier_only / "copied-proof.ocp"
        shutil.copyfile(proof, copied)
        copied_signers = verifier_only / "signers"
        shutil.copytree(repo / ".ord" / "signers", copied_signers, dirs_exist_ok=True)
        copied_verify = self.verify_proof(
            copied,
            verifier_only,
            offline=True,
            env=env,
            trust_anchors=copied_signers,
            evaluation_time=eval_time,
        )
        if online != copied_verify:
            fail(
                "ERR_M6_OFFLINE_RESULT_DIFFERS",
                f"{scenario['name']}.offline.verify",
                "copied-proof offline verification differed from the first verification",
            )
        source = repo / scenario["path"]
        return {
            "name": scenario["name"],
            "repository": scenario["repository"],
            "actor": scenario["actor"],
            "hosted_configuration": hosted,
            "input_pin": {
                "path": scenario["path"],
                "content_digest": file_sha384(source),
            },
            "repository_id": repository_id,
            "create_exit_code": 0,
            "verify_exit_code": 0,
            "copied_verify_exit_code": 0,
            "proof_digest": create["proof_digest"],
            "capsule_digest": create["capsule_digest"],
            "proof_file_digest": file_sha384(proof),
            "warrant": "absent-human" if scenario["actor"] == "human" else "present-agent",
            "git_mapping_present": scenario["repository"] == "colocated",
            "copied_json_identical": True,
            "create_output": create,
            "copied_proof_json": copied_verify,
        }


def validate_refusal_summary(summary: dict[str, Any]) -> dict[str, Any]:
    if summary.get("schema") != M5_RESULT_SCHEMA or summary.get("production_evidence") is not True:
        fail("ERR_M6_REFUSAL_EVIDENCE", "refusal.schema", "M5 refusal evidence is missing or is not production evidence")
    if summary.get("passed") is not True:
        fail("ERR_M6_REFUSAL_EVIDENCE", "refusal.passed", "M5 refusal contract did not pass")
    if summary.get("negative_code") != "ERR_ACW_SCOPE":
        fail("ERR_M6_REFUSAL_EVIDENCE", "refusal.negative_code", f"expected ERR_ACW_SCOPE, got {summary.get('negative_code')!r}")
    zero = summary.get("zero_mutations")
    if zero != {"durable_acceptance": [], "git_publication": []}:
        fail("ERR_M6_REFUSAL_EVIDENCE", "refusal.zero_mutations", "same-run refusal did not preserve zero mutations")
    if summary.get("offline_identical") is not True:
        fail("ERR_M6_REFUSAL_EVIDENCE", "refusal.offline_identical", "M5 copied-proof verification was not identical")
    validate_digest(summary.get("proof_digest"), "refusal.proof_digest")
    validate_digest(summary.get("capsule_digest"), "refusal.capsule_digest")
    return {
        "schema": summary["schema"],
        "code": "ERR_ACW_SCOPE",
        "same_run": True,
        "zero_mutations": zero,
        "offline_identical": True,
        "proof_digest": summary["proof_digest"],
        "capsule_digest": summary["capsule_digest"],
        "offline_isolation": summary.get("offline_isolation"),
    }


def run_refusal_contract(root: Path, ord_bin: str, env: dict[str, str], offline_runner: str) -> tuple[dict[str, Any], dict[str, str]]:
    archive = root / "same-run-refusal-archive"
    argv = [
        sys.executable,
        str(M5_RUNNER),
        "--mode",
        "implementation",
        "--ord",
        ord_bin,
        "--json",
        "--archive-dir",
        str(archive),
    ]
    if offline_runner:
        argv.extend(["--offline-runner", offline_runner])
    result = run_process(argv, root, env, timeout=180)
    require_success(result, "refusal.m5-demo-contract")
    summary = parse_json_document(result.stdout, "refusal.summary")
    refusal = validate_refusal_summary(summary)
    artifacts = {}
    for source_name, target_name in (
        (M5_SUMMARY_FILE, REFUSAL_SUMMARY_FILE),
        (M5_TRANSCRIPT_FILE, REFUSAL_TRANSCRIPT_FILE),
        (M5_DIGESTS_FILE, REFUSAL_DIGESTS_FILE),
    ):
        path = archive / source_name
        if not path.is_file():
            fail("ERR_M6_REFUSAL_EVIDENCE", f"refusal.{source_name}", "the M5 refusal archive is incomplete")
        artifacts[target_name] = path.read_text(encoding="utf-8")
    return refusal, artifacts


def render_transcript(summary: dict[str, Any]) -> str:
    lines = [
        "Ordinality M6-0.1 local proof baseline transcript",
        "Result: passed",
        "Evidence mode: implementation mode; production evidence",
        "Hosted configuration: none",
        "",
    ]
    for index, scenario in enumerate(summary["scenarios"], 1):
        lines.extend(
            [
                f"{index}. {scenario['name']}: passed",
                f"   Repository mode: {scenario['repository']}; actor: {scenario['actor']}",
                f"   Changed input: {scenario['input_pin']['path']} ({scenario['input_pin']['content_digest']})",
                f"   Proof fingerprint: {scenario['proof_digest']}",
                f"   Copied-proof JSON identical offline: {str(scenario['copied_json_identical']).lower()}",
                "",
            ]
        )
    refusal = summary["same_run_scope_refusal"]
    lines.extend(
        [
            "5. Same-run scope refusal: passed",
            "   Refusal: ERR_ACW_SCOPE",
            "   Durable acceptance mutations: none",
            "   Git publication mutations: none",
            "6. Copied-proof JSON: passed",
            "   Network isolation: " + str(summary["offline_isolation"]),
            "   Canonical copied verifier output: m6-copied-proof.json",
            "",
            f"Elapsed: {summary['elapsed_seconds']}s of {summary['time_budget_seconds']}s",
            "Production evidence: true",
        ]
    )
    return "\n".join(lines) + "\n"


def write_archive(archive_dir: Path, summary: dict[str, Any], transcript: str, refusal_artifacts: dict[str, str]) -> None:
    try:
        archive_dir.mkdir(parents=True, exist_ok=True)
    except OSError as error:
        fail("ERR_M6_ARCHIVE_WRITE", "archive.dir", f"could not create archive directory {archive_dir}: {error}")
    if not archive_dir.is_dir():
        fail("ERR_M6_ARCHIVE_WRITE", "archive.dir", f"archive path is not a directory: {archive_dir}")
    copied_text = canonical_json(summary["copied_proof_json"]).decode("utf-8")
    summary_text = canonical_json(summary).decode("utf-8")
    digests = {
        "schema": ARCHIVE_DIGESTS_SCHEMA,
        "contract": CONTRACT_SCHEMA,
        "passed": True,
        "production_evidence": True,
        "scenario_count": len(summary["scenarios"]),
        "scenario_digests": {
            scenario["name"]: {
                "proof_digest": scenario["proof_digest"],
                "capsule_digest": scenario["capsule_digest"],
                "proof_file_digest": scenario["proof_file_digest"],
            }
            for scenario in summary["scenarios"]
        },
        "negative_code": summary["same_run_scope_refusal"]["code"],
        "zero_mutations": summary["same_run_scope_refusal"]["zero_mutations"],
        "offline_identical": True,
        "offline_isolation": summary["offline_isolation"],
        "elapsed_seconds": summary["elapsed_seconds"],
        "time_budget_seconds": summary["time_budget_seconds"],
        "summary_file": SUMMARY_FILE,
        "summary_digest": prefixed_sha384_text(summary_text),
        "transcript_file": TRANSCRIPT_FILE,
        "transcript_digest": prefixed_sha384_text(transcript),
        "copied_proof_file": COPIED_PROOF_FILE,
        "copied_proof_digest": prefixed_sha384_text(copied_text),
    }
    for name, text in refusal_artifacts.items():
        digests[name] = prefixed_sha384_text(text)
    digests_text = canonical_json(digests).decode("utf-8")
    files = {
        SUMMARY_FILE: summary_text,
        TRANSCRIPT_FILE: transcript,
        DIGESTS_FILE: digests_text,
        COPIED_PROOF_FILE: copied_text,
        **refusal_artifacts,
    }
    existing = sorted(name for name in files if (archive_dir / name).exists())
    if existing:
        fail(
            "ERR_M6_ARCHIVE_EXISTS",
            "archive.dir",
            "archive files already exist: " + ", ".join(existing),
            "pass a fresh archive directory so baseline evidence cannot be overwritten",
        )
    for name, payload in files.items():
        target = archive_dir / name
        try:
            with target.open("x", encoding="utf-8", newline="\n") as handle:
                handle.write(payload)
        except OSError as error:
            fail("ERR_M6_ARCHIVE_WRITE", f"archive.{name}", f"could not write archive file {target}: {error}")


def run_baseline(
    ord_bin: str,
    offline_runner: str,
    ord_sha384: str | None = None,
) -> tuple[dict[str, Any], str, dict[str, str]]:
    started = time.monotonic()
    ord_path = resolve_ord(ord_bin)
    if ord_sha384 is not None:
        if not isinstance(ord_sha384, str) or not re.fullmatch(r"[0-9a-f]{96}", ord_sha384):
            fail("ERR_M6_INVALID_ARGUMENT", "ord_sha384", "expected 96 lowercase hex digits")
        ord_digest = f"sha384:{ord_sha384}"
    else:
        ord_digest = file_sha384(Path(ord_path))
    with tempfile.TemporaryDirectory(prefix="ord-m6-baseline-") as temp_name:
        root = Path(temp_name)
        env = base_env(root)
        probe = run_process([ord_path, "proof", "create", "--help"], root, env, timeout=20)
        if probe.exit_code != 0:
            fail(
                "ERR_M6_CAPABILITY_MISSING",
                "ord.proof",
                "the selected ord binary does not expose the M5/M6 proof create contract",
            )
        driver = BaselineDriver(root, ord_path, env, offline_runner)
        with concurrent.futures.ThreadPoolExecutor(max_workers=len(SCENARIOS) + 1) as executor:
            scenario_futures = [executor.submit(driver.run_scenario, dict(scenario)) for scenario in SCENARIOS]
            refusal_future = executor.submit(run_refusal_contract, root, ord_path, env, offline_runner)
            scenarios = [future.result() for future in scenario_futures]
            refusal, refusal_artifacts = refusal_future.result()
        copied = next(scenario["copied_proof_json"] for scenario in scenarios if scenario["name"] == "colocated-agent")
        elapsed = time.monotonic() - started
        if elapsed > TIME_BUDGET_SECONDS:
            fail(
                "ERR_M6_TIME_BUDGET",
                "elapsed_seconds",
                f"baseline took {elapsed:.3f}s, above the {TIME_BUDGET_SECONDS}s budget",
            )
        summary = {
            "schema": RESULT_SCHEMA,
            "contract": CONTRACT_SCHEMA,
            "task": "M6-0.1",
            "mode": "implementation",
            "production_evidence": True,
            "passed": True,
            "hosted_configuration": "none",
            "platform": sys.platform,
            "input_pins": {
                "ord_binary_digest": ord_digest,
                "scenario_count": len(SCENARIOS),
                "key_store": "disposable temporary PQVCS_KEY_DIR",
            },
            "scenarios": scenarios,
            "same_run_scope_refusal": refusal,
            "copied_proof_json": copied,
            "offline_identical": all(scenario["copied_json_identical"] for scenario in scenarios),
            "offline_isolation": driver.offline_isolation,
            "elapsed_seconds": round(elapsed, 3),
            "time_budget_seconds": TIME_BUDGET_SECONDS,
        }
        return summary, render_transcript(summary), refusal_artifacts


def render_human(summary: dict[str, Any], transcript: str) -> str:
    return transcript


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="run the frozen M6-0.1 local proof baseline")
    parser.add_argument("--ord", default=os.environ.get("ORD_BIN", "target/debug/ord"), help="ord binary for implementation mode")
    parser.add_argument(
        "--ord-sha384",
        default=None,
        help="precomputed 96-character lowercase hex SHA-384 digest of the selected ord binary",
    )
    parser.add_argument(
        "--offline-runner",
        default=os.environ.get("ORD_M6_OFFLINE_RUNNER", os.environ.get("ORD_M5_OFFLINE_RUNNER", "")),
        help="command prefix that runs the verifier with network access removed",
    )
    parser.add_argument("--json", action="store_true", help="write the stable JSON result envelope")
    parser.add_argument(
        "--archive-dir",
        "--archive",
        dest="archive_dir",
        type=Path,
        help="write the M6 baseline evidence archive to a fresh directory",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        summary, transcript, refusal_artifacts = run_baseline(
            args.ord,
            args.offline_runner,
            ord_sha384=args.ord_sha384,
        )
        if args.archive_dir is not None:
            write_archive(args.archive_dir, summary, transcript, refusal_artifacts)
    except HarnessFailure as error:
        envelope = {
            "schema": RESULT_SCHEMA,
            "contract": CONTRACT_SCHEMA,
            "passed": False,
            "code": error.code,
            "field": error.field,
            "detail": error.detail,
            "next_action": error.next_action,
        }
        if args.json:
            sys.stderr.write(json.dumps(envelope, sort_keys=True, separators=(",", ":")) + "\n")
        else:
            sys.stderr.write(f"{error.code}: {error.field}: {error.detail}\n")
            if error.next_action:
                sys.stderr.write(f"next action: {error.next_action}\n")
        return 1
    if args.json:
        sys.stdout.write(json.dumps(summary, sort_keys=True, separators=(",", ":")) + "\n")
    else:
        sys.stdout.write(render_human(summary, transcript))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
