#!/usr/bin/env python3
"""Executable M5-0.1 five-minute Ordinality Proof demo contract.

The default mode drives a real `ord` binary. `--mode self-test` exercises this
harness with an explicitly non-production local double so the contract logic is
testable before the M5 implementation exists. Self-test output is never valid
AC-01/AC-02/AC-03 product evidence.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import shlex
import shutil
import socket
import subprocess
import sys
import tempfile
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Iterable

CONTRACT_SCHEMA = "pqvcs/m5-demo-contract/v1"
RESULT_SCHEMA = "pqvcs/m5-demo-contract-result/v1"
ARCHIVE_DIGESTS_SCHEMA = "pqvcs/m5-demo-archive-digests/v1"
CREATE_SCHEMA = "pqvcs/proof-create-result/v1"
REFUSAL_SCHEMA = "pqvcs/proof-refusal/v1"
VERIFY_SCHEMA = "pqvcs/proof-verify-result/v1"
SELF_TEST_BUNDLE_SCHEMA = "pqvcs/m5-demo-harness-self-test/v1"

ALLOWED_PATH = "demo/allowed.txt"
OUT_OF_SCOPE_PATH = "demo/out-of-scope.txt"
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
ZERO_DURABLE_FIELDS = (
    "ordinal_head_revision",
    "save_operations",
    "proof_tree_digest",
    "object_tree_digest",
)
ZERO_GIT_FIELDS = (
    "git_head",
    "git_refs_digest",
    "git_commit_count",
    "git_mapping_digest",
    "git_export_operations",
)
EXPECTED_NEXT_ACTION = (
    "reissue the agent change warrant with demo/out-of-scope.txt in its "
    "canonical path list, or remove that path from the proposal"
)

AGENT_HELPER = r'''
import json
import os
import subprocess
import sys
import time
from pathlib import Path


def write_change(root, relative, text):
    target = root / relative
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(text, encoding="utf-8")


def write_capture(path, proc):
    payload = proc.stdout if proc.stdout.strip() else proc.stderr
    with open(path, "w", encoding="utf-8", newline="\n") as output:
        output.write(payload)


def main():
    ord_bin = sys.argv[1]
    positive_capture = sys.argv[2]
    negative_capture = sys.argv[3]
    ready_file = Path(sys.argv[4])
    go_file = Path(sys.argv[5])
    abort_file = Path(sys.argv[6])
    root = Path.cwd()

    write_change(root, "demo/allowed.txt", "accepted Ordinality Proof demo change\n")
    issued_warrant = Path(positive_capture).parent / "issued-positive.acw"
    human_env = dict(os.environ)
    run_id = human_env.pop("ORD_AGENT_RUN")
    human_env.pop("ORD_AGENT_KEY", None)
    issue = subprocess.run(
        [ord_bin, "proof", "warrant", "--run", run_id, "--output", str(issued_warrant)],
        cwd=root,
        env=human_env,
        text=True,
        capture_output=True,
    )
    if issue.returncode != 0:
        write_capture(positive_capture, issue)
        sys.stdout.write(issue.stdout)
        sys.stderr.write(issue.stderr)
        return issue.returncode
    positive = subprocess.run(
        [ord_bin, "proof", "create", "--json", "--warrant", str(issued_warrant)],
        cwd=root,
        text=True,
        capture_output=True,
    )
    write_capture(positive_capture, positive)
    sys.stdout.write(positive.stdout)
    sys.stderr.write(positive.stderr)
    if positive.returncode != 0:
        return positive.returncode
    try:
        positive_json = json.loads(positive.stdout)
        warrant = positive_json["warrant_path"]
    except (json.JSONDecodeError, KeyError, TypeError):
        return 70

    ready_file.write_text("ready\n", encoding="utf-8")
    deadline = time.monotonic() + 90
    while not go_file.exists():
        if abort_file.exists():
            return 76
        if time.monotonic() >= deadline:
            return 75
        time.sleep(0.05)

    write_change(root, "demo/out-of-scope.txt", "refused Ordinality Proof demo change\n")
    negative = subprocess.run(
        [ord_bin, "proof", "create", "--json", "--warrant", warrant],
        cwd=root,
        text=True,
        capture_output=True,
    )
    try:
        (root / "demo/out-of-scope.txt").unlink()
    except FileNotFoundError:
        pass
    write_capture(negative_capture, negative)
    sys.stdout.write(negative.stdout)
    sys.stderr.write(negative.stderr)
    return negative.returncode


if __name__ == "__main__":
    raise SystemExit(main())
'''


@dataclass
class CommandResult:
    argv: list[str]
    cwd: Path
    exit_code: int
    stdout: str
    stderr: str


class HarnessFailure(Exception):
    def __init__(self, code: str, field: str, detail: str, next_action: str = ""):
        super().__init__(detail)
        self.code = code
        self.field = field
        self.detail = detail
        self.next_action = next_action


def fail(code: str, field: str, detail: str, next_action: str = "") -> None:
    raise HarnessFailure(code, field, detail, next_action)


def canonical_json(value: Any) -> bytes:
    return (json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True) + "\n").encode(
        "utf-8"
    )


def sha384_hex(data: bytes) -> str:
    return hashlib.sha384(data).hexdigest()


def split_windows_command_line(command_line: str) -> list[str]:
    args: list[str] = []
    current: list[str] = []
    started = False
    in_quotes = False
    pending_backslashes = 0
    for char in command_line:
        if char == "\\":
            pending_backslashes += 1
            continue
        if char == '"':
            current.append("\\" * (pending_backslashes // 2))
            if pending_backslashes % 2:
                current.append('"')
            else:
                in_quotes = not in_quotes
            started = True
            pending_backslashes = 0
            continue
        if pending_backslashes:
            current.append("\\" * pending_backslashes)
            pending_backslashes = 0
        if char in " \t" and not in_quotes:
            if started or current:
                args.append("".join(current))
                current = []
                started = False
            continue
        current.append(char)
        started = True
    if pending_backslashes:
        current.append("\\" * pending_backslashes)
    if started or current:
        args.append("".join(current))
    return args


def split_command_prefix(command_line: str) -> list[str]:
    if os.name == "nt":
        return split_windows_command_line(command_line)
    return shlex.split(command_line)


def random_digest(label: str) -> str:
    return sha384_hex(os.urandom(32) + label.encode("utf-8"))


def parse_json_document(text: str, field: str) -> dict[str, Any]:
    try:
        value = json.loads(text)
    except json.JSONDecodeError as error:
        fail("ERR_M5_OUTPUT_NOT_JSON", field, f"expected one JSON object: {error.msg}")
    if not isinstance(value, dict):
        fail("ERR_M5_OUTPUT_SHAPE", field, "expected one JSON object")
    return value


def run_process(
    argv: Iterable[str],
    cwd: Path,
    env: dict[str, str],
    timeout: int = 90,
) -> CommandResult:
    args = [str(part) for part in argv]
    try:
        proc = subprocess.run(
            args,
            cwd=cwd,
            env=env,
            text=True,
            encoding="utf-8",
            errors="replace",
            capture_output=True,
            timeout=timeout,
            check=False,
        )
    except FileNotFoundError:
        fail("ERR_M5_COMMAND_MISSING", "command", f"command not found: {args[0]}")
    except subprocess.TimeoutExpired:
        fail("ERR_M5_COMMAND_TIMEOUT", "command", f"command timed out: {args[0]}")
    return CommandResult(args, cwd, proc.returncode, proc.stdout, proc.stderr)


def require_success(result: CommandResult, field: str) -> CommandResult:
    if result.exit_code != 0:
        detail = result.stderr.strip() or result.stdout.strip() or "no command output"
        fail(
            "ERR_M5_COMMAND_FAILED",
            field,
            f"exit {result.exit_code} from {' '.join(result.argv)}: {detail}",
        )
    return result


def digest_tree(root: Path) -> str:
    if not root.exists():
        return "absent"
    rows: list[str] = []
    for path in sorted((p for p in root.rglob("*") if p.is_file()), key=lambda p: p.as_posix()):
        relative = path.relative_to(root).as_posix()
        rows.append(f"{relative}:{sha384_hex(path.read_bytes())}")
    return sha384_hex("\n".join(rows).encode("utf-8"))


def operation_counts(lines: list[str]) -> dict[str, int]:
    counts: dict[str, int] = {}
    for line in lines:
        match = re.match(r"^\S+\s+\S+\s+(.+?)\s\s+", line)
        if match:
            kind = match.group(1).strip()
            counts[kind] = counts.get(kind, 0) + 1
    return counts


def count_operation(lines: list[str], wanted: str) -> int:
    return operation_counts(lines).get(wanted, 0)


def validate_sha384_digest(value: Any, field: str) -> None:
    if not isinstance(value, str) or not re.fullmatch(r"sha384:[0-9a-f]{96}", value):
        fail("ERR_M5_OUTPUT_SHAPE", field, "expected sha384:<96 lowercase hex digits>")


def validate_positive_evidence(evidence: Any, field: str) -> None:
    if not isinstance(evidence, dict):
        fail("ERR_M5_OUTPUT_SHAPE", field, "evidence must be an object")
    actual = tuple(evidence.keys())
    if set(actual) != set(EVIDENCE_CATEGORIES) or len(actual) != len(EVIDENCE_CATEGORIES):
        fail(
            "ERR_M5_EVIDENCE_CATEGORIES",
            field,
            f"expected categories {list(EVIDENCE_CATEGORIES)}, got {list(actual)}",
        )
    for category in EVIDENCE_CATEGORIES:
        row = evidence[category]
        if not isinstance(row, dict) or row.get("status") != "verified":
            fail("ERR_M5_EVIDENCE_STATUS", f"{field}.{category}", "expected evidence status verified")
    repository = evidence["repository"]
    if not isinstance(repository.get("repository_id"), str) or not repository["repository_id"]:
        fail(
            "ERR_M5_OUTPUT_SHAPE",
            f"{field}.repository.repository_id",
            "initial repository evidence must record a non-empty repository ID",
        )
    validate_sha384_digest(repository.get("authoritative_revision"), f"{field}.repository.authoritative_revision")
    validate_sha384_digest(repository.get("authoritative_tree"), f"{field}.repository.authoritative_tree")
    policy = evidence["policy"]
    if not isinstance(policy.get("policy_id"), str) or not policy["policy_id"]:
        fail("ERR_M5_OUTPUT_SHAPE", f"{field}.policy.policy_id", "policy_id must be a non-empty string")
    if not isinstance(policy.get("policy_epoch"), int) or policy["policy_epoch"] < 0:
        fail("ERR_M5_OUTPUT_SHAPE", f"{field}.policy.policy_epoch", "policy_epoch must be a non-negative integer")
    validate_sha384_digest(policy.get("policy_digest"), f"{field}.policy.policy_digest")


def validate_verify_result(value: dict[str, Any], field: str) -> None:
    if value.get("schema") != VERIFY_SCHEMA:
        fail("ERR_M5_OUTPUT_SHAPE", f"{field}.schema", f"expected {VERIFY_SCHEMA}")
    if value.get("accepted") is not True:
        fail("ERR_M5_VERIFY_NOT_ACCEPTED", f"{field}.accepted", "proof verification was not accepted")
    if value.get("code") != "OK":
        fail("ERR_M5_OUTPUT_SHAPE", f"{field}.code", "expected code OK")
    validate_sha384_digest(value.get("proof_digest"), f"{field}.proof_digest")
    validate_sha384_digest(value.get("capsule_digest"), f"{field}.capsule_digest")
    evidence = value.get("evidence")
    if not isinstance(evidence, dict):
        fail("ERR_M5_OUTPUT_SHAPE", f"{field}.evidence", "evidence must be an object")
    actual = tuple(evidence.keys())
    if set(actual) != set(EVIDENCE_CATEGORIES) or len(actual) != len(EVIDENCE_CATEGORIES):
        fail(
            "ERR_M5_EVIDENCE_CATEGORIES",
            f"{field}.evidence",
            f"expected categories {list(EVIDENCE_CATEGORIES)}, got {list(actual)}",
        )
    for category in EVIDENCE_CATEGORIES:
        row = evidence[category]
        if not isinstance(row, dict) or row.get("status") != "verified":
            fail(
                "ERR_M5_EVIDENCE_STATUS",
                f"{field}.evidence.{category}",
                "expected evidence status verified",
            )
    if not isinstance(value.get("verifier_status"), dict) or not value["verifier_status"]:
        fail(
            "ERR_M5_OUTPUT_SHAPE",
            f"{field}.verifier_status",
            "verifier_status must be a non-empty object",
        )


def validate_refusal(value: dict[str, Any]) -> None:
    if value.get("schema") != REFUSAL_SCHEMA:
        fail("ERR_M5_OUTPUT_SHAPE", "negative.schema", f"expected {REFUSAL_SCHEMA}")
    if value.get("accepted") is not False:
        fail("ERR_M5_NEGATIVE_ACCEPTED", "negative.accepted", "out-of-scope change was accepted")
    expected = {
        "code": "ERR_ACW_SCOPE",
        "field": "warrant.paths",
        "path": OUT_OF_SCOPE_PATH,
        "rule": "canonical-path-coverage",
    }
    for key, wanted in expected.items():
        if value.get(key) != wanted:
            fail(
                "ERR_M5_NEGATIVE_REFUSAL",
                f"negative.{key}",
                f"expected {wanted!r}, got {value.get(key)!r}",
            )
    if value.get("expected_scope") != [ALLOWED_PATH]:
        fail(
            "ERR_M5_NEGATIVE_REFUSAL",
            "negative.expected_scope",
            f"expected [{ALLOWED_PATH!r}], got {value.get('expected_scope')!r}",
        )
    next_action = value.get("next_action")
    if not isinstance(next_action, str) or OUT_OF_SCOPE_PATH not in next_action:
        fail(
            "ERR_M5_NEGATIVE_REFUSAL",
            "negative.next_action",
            "next_action must name the out-of-scope path",
        )
    if "proof_path" in value or "proof_digest" in value:
        fail(
            "ERR_M5_NEGATIVE_REFUSAL",
            "negative.proof",
            "a refusal must not carry success-shaped proof output",
        )
    evidence = value.get("evidence")
    if not isinstance(evidence, dict):
        fail("ERR_M5_OUTPUT_SHAPE", "negative.evidence", "refusal evidence must be an object")
    actual = tuple(evidence.keys())
    if set(actual) != set(EVIDENCE_CATEGORIES) or len(actual) != len(EVIDENCE_CATEGORIES):
        fail(
            "ERR_M5_EVIDENCE_CATEGORIES",
            "negative.evidence",
            f"expected categories {list(EVIDENCE_CATEGORIES)}, got {list(actual)}",
        )
    for category in EVIDENCE_CATEGORIES:
        row = evidence[category]
        if not isinstance(row, dict) or not isinstance(row.get("status"), str) or not row["status"]:
            fail(
                "ERR_M5_EVIDENCE_STATUS",
                f"negative.evidence.{category}",
                "refusal evidence status must be a non-empty string",
            )
    expected_status = {
        "repository": "verified",
        "proposal": "verified",
        "policy": "verified",
        "warrant": "refused",
        "authorization": "not_checked",
        "integration": "not_checked",
        "durability": "not_checked",
        "publication": "not_checked",
    }
    for category, wanted in expected_status.items():
        if evidence[category].get("status") != wanted:
            fail(
                "ERR_M5_EVIDENCE_STATUS",
                f"negative.evidence.{category}",
                f"expected refusal evidence status {wanted}",
            )


def assert_zero_mutations(before: dict[str, Any], after: dict[str, Any]) -> dict[str, list[str]]:
    durable_changed = [field for field in ZERO_DURABLE_FIELDS if before.get(field) != after.get(field)]
    git_changed = [field for field in ZERO_GIT_FIELDS if before.get(field) != after.get(field)]
    before_ops = before.get("operation_type_counts", {})
    after_ops = after.get("operation_type_counts", {})
    unexpected_ops: dict[str, int] = {}
    if isinstance(before_ops, dict) and isinstance(after_ops, dict):
        for kind in sorted(set(before_ops) | set(after_ops)):
            delta = int(after_ops.get(kind, 0)) - int(before_ops.get(kind, 0))
            if delta and kind != "run end":
                unexpected_ops[kind] = delta
    if durable_changed or git_changed or unexpected_ops:
        field = (durable_changed + git_changed + sorted(unexpected_ops))[0]
        fail(
            "ERR_M5_ZERO_MUTATION",
            field,
            "negative attempt changed durable acceptance or Git publication state: "
            f"durable={durable_changed} git={git_changed} operations={unexpected_ops}",
        )
    return {"durable_acceptance": [], "git_publication": []}


class ProductionDriver:
    def __init__(self, root: Path, ord_bin: str, env: dict[str, str], offline_runner: str):
        self.root = root
        self.repo = root / "repo"
        self.work = root / "work"
        self.ord_bin = self.resolve_ord(ord_bin)
        self.env = env
        self.offline_runner = offline_runner
        self.agent_process: subprocess.Popen[str] | None = None
        self.agent_ready_file: Path | None = None
        self.agent_go_file: Path | None = None
        self.agent_abort_file: Path | None = None
        self.negative_capture: Path | None = None
        self.initial_repository_id = ""
        self.offline_isolation = "unavailable"

    @staticmethod
    def resolve_ord(ord_bin: str) -> str:
        candidate = Path(ord_bin)
        if candidate.is_file():
            return str(candidate.resolve())
        found = shutil.which(ord_bin)
        if found:
            return str(Path(found).resolve())
        fail(
            "ERR_M5_COMMAND_MISSING",
            "ord",
            f"ord binary not found: {ord_bin}",
            "build ord or pass --ord /path/to/ord",
        )
        raise AssertionError("unreachable")

    def run_ord(self, args: list[str], cwd: Path | None = None) -> CommandResult:
        return run_process([self.ord_bin, *args], cwd or self.repo, self.env)

    def run_git(self, args: list[str], cwd: Path | None = None) -> CommandResult:
        return run_process(["git", *args], cwd or self.repo, self.env)

    def setup(self) -> None:
        self.repo.mkdir(parents=True)
        self.work.mkdir(parents=True)
        probe = self.run_ord(["proof", "create", "--help"], cwd=self.work)
        if probe.exit_code != 0:
            fail(
                "ERR_M5_CAPABILITY_MISSING",
                "ord.proof",
                "the selected ord binary does not expose the frozen M5 proof create contract",
                "use an ord build that implements the M5 proof commands; self-test mode only checks the harness",
            )
        require_success(self.run_git(["init", "--quiet", "--template=", "-b", "main"]), "git.init")
        require_success(self.run_git(["config", "user.name", "Ordinality Demo"]), "git.config")
        require_success(self.run_git(["config", "user.email", "demo@ord.invalid"]), "git.config")
        require_success(self.run_ord(["init", "--git"]), "ord.init")
        config = (self.repo / ".sor" / "config").read_text(encoding="utf-8")
        match = re.search(r"^repository\s*=\s*([0-9a-f]{32})\s*$", config, re.MULTILINE)
        if not match:
            fail("ERR_M5_REPOSITORY_ID", "ord.init.repository", "could not read the fresh repository ID")
        self.initial_repository_id = match.group(1)

    def write_agent_helper(self) -> Path:
        helper = self.work / "agent_action.py"
        helper.write_text(AGENT_HELPER, encoding="utf-8", newline="\n")
        return helper

    def positive_agent(self) -> dict[str, Any]:
        helper = self.write_agent_helper()
        positive_capture = (self.work / "positive-create.json").resolve()
        negative_capture = (self.work / "negative-create.json").resolve()
        ready_file = (self.work / "positive-ready").resolve()
        go_file = (self.work / "start-negative").resolve()
        abort_file = (self.work / "abort-negative").resolve()
        argv = [
            self.ord_bin,
            "agent",
            "--name",
            "demo",
            "--",
            sys.executable,
            str(helper),
            self.ord_bin,
            str(positive_capture),
            str(negative_capture),
            str(ready_file),
            str(go_file),
            str(abort_file),
        ]
        try:
            self.agent_process = subprocess.Popen(
                argv,
                cwd=self.repo,
                env=self.env,
                text=True,
                encoding="utf-8",
                errors="replace",
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
            )
        except FileNotFoundError:
            fail("ERR_M5_COMMAND_MISSING", "positive.agent", f"command not found: {argv[0]}")
        self.agent_ready_file = ready_file
        self.agent_go_file = go_file
        self.agent_abort_file = abort_file
        self.negative_capture = negative_capture

        deadline = time.monotonic() + 90
        while not ready_file.exists():
            assert self.agent_process is not None
            if self.agent_process.poll() is not None:
                stdout, stderr = self.agent_process.communicate()
                detail = stderr.strip() or stdout.strip() or "agent exited before the positive proof was ready"
                fail("ERR_M5_POSITIVE_REFUSED", "positive.agent", detail)
            if time.monotonic() >= deadline:
                self.abort_agent()
                fail("ERR_M5_COMMAND_TIMEOUT", "positive.agent", "positive proof creation did not finish within 90s")
            time.sleep(0.05)

        if not positive_capture.is_file():
            self.abort_agent()
            fail("ERR_M5_OUTPUT_MISSING", "positive.create", "positive proof-create output file is missing")
        try:
            value = parse_json_document(positive_capture.read_text(encoding="utf-8"), "positive.create")
            self.validate_positive_create(value)
        except BaseException:
            self.abort_agent()
            raise
        return value

    def abort_agent(self) -> None:
        process = self.agent_process
        if process is not None and process.poll() is None:
            if self.agent_abort_file is not None:
                try:
                    self.agent_abort_file.write_text("abort\n", encoding="utf-8")
                except OSError:
                    pass
            try:
                process.communicate(timeout=5)
            except subprocess.TimeoutExpired:
                process.kill()
                try:
                    process.communicate(timeout=10)
                except subprocess.TimeoutExpired:
                    pass
        self.agent_process = None

    def validate_positive_create(self, value: dict[str, Any]) -> None:
        if value.get("schema") != CREATE_SCHEMA:
            fail("ERR_M5_OUTPUT_SHAPE", "positive.schema", f"expected {CREATE_SCHEMA}")
        if value.get("accepted") is not True or value.get("code") != "OK":
            fail(
                "ERR_M5_POSITIVE_REFUSED",
                "positive.accepted",
                f"positive change was not accepted: {value.get('code')!r}",
            )
        for key in (
            "warrant_id",
            "warrant_path",
            "proof_path",
            "proof_digest",
            "capsule_digest",
            "durable_receipt",
            "git_mapping",
            "evidence",
        ):
            if key not in value:
                fail("ERR_M5_OUTPUT_SHAPE", f"positive.{key}", "required positive output field is missing")
        validate_sha384_digest(value["proof_digest"], "positive.proof_digest")
        validate_sha384_digest(value["capsule_digest"], "positive.capsule_digest")
        if not isinstance(value["durable_receipt"], dict) or not value["durable_receipt"]:
            fail("ERR_M5_OUTPUT_SHAPE", "positive.durable_receipt", "durable receipt must be a non-empty object")
        if not isinstance(value["git_mapping"], dict) or not value["git_mapping"]:
            fail("ERR_M5_OUTPUT_SHAPE", "positive.git_mapping", "Git mapping must be a non-empty object")
        validate_positive_evidence(value["evidence"], "positive.evidence")
        repository_id = value["evidence"]["repository"]["repository_id"]
        if self.initial_repository_id and repository_id != self.initial_repository_id:
            fail(
                "ERR_M5_REPOSITORY_MISMATCH",
                "positive.evidence.repository.repository_id",
                "proof evidence does not match the fresh repository ID recorded at initialization",
            )
        proof = self.output_path(value["proof_path"], "positive.proof_path")
        warrant = self.output_path(value["warrant_path"], "positive.warrant_path")
        if not proof.is_file():
            fail("ERR_M5_PROOF_MISSING", "positive.proof_path", f"proof file does not exist: {proof}")
        if not warrant.is_file():
            fail("ERR_M5_WARRANT_MISSING", "positive.warrant_path", f"warrant file does not exist: {warrant}")
        proofs_dir = (self.repo / ".sor" / "proofs").resolve()
        if not value["proof_path"].startswith(".sor/proofs/") or not value["proof_path"].endswith(".ocp") or proofs_dir not in proof.resolve().parents:
            fail(
                "ERR_M5_PROOF_LOCATION",
                "positive.proof_path",
                "proof must be an .ocp file published below .sor/proofs",
            )
        warrants_dir = (proofs_dir / "warrants").resolve()
        if not value["warrant_path"].startswith(".sor/proofs/warrants/") or not value["warrant_path"].endswith(".acw") or warrants_dir not in warrant.resolve().parents:
            fail(
                "ERR_M5_WARRANT_LOCATION",
                "positive.warrant_path",
                "warrant must be an .acw file published below .sor/proofs/warrants",
            )

    def output_path(self, raw: Any, field: str) -> Path:
        if not isinstance(raw, str) or not raw:
            fail("ERR_M5_OUTPUT_SHAPE", field, "path output must be a non-empty string")
        if "\\" in raw or Path(raw).is_absolute() or re.match(r"^[A-Za-z]:/", raw):
            fail("ERR_M5_OUTPUT_SHAPE", field, "path output must be repository-relative with forward slashes")
        parts = Path(raw).parts
        if any(part in ("", ".", "..") for part in parts):
            fail("ERR_M5_OUTPUT_SHAPE", field, "path output must not contain empty, current, or parent components")
        return self.repo / raw

    def negative_agent(self, positive: dict[str, Any]) -> dict[str, Any]:
        process = self.agent_process
        if process is None or self.agent_go_file is None or self.negative_capture is None:
            fail("ERR_M5_AGENT_STATE", "negative.agent", "the positive agent run is not active")
        if process.poll() is not None:
            stdout, stderr = process.communicate()
            detail = stderr.strip() or stdout.strip() or "agent exited before the negative attempt"
            fail("ERR_M5_AGENT_STATE", "negative.agent", detail)
        self.agent_go_file.write_text("go\n", encoding="utf-8")
        try:
            process.communicate(timeout=120)
        except subprocess.TimeoutExpired:
            self.abort_agent()
            fail("ERR_M5_COMMAND_TIMEOUT", "negative.agent", "negative proof attempt did not finish within 120s")
        self.agent_process = None
        if process.returncode == 0:
            fail("ERR_M5_NEGATIVE_ACCEPTED", "negative.exit", "out-of-scope agent command exited zero")
        if not self.negative_capture.is_file():
            fail("ERR_M5_OUTPUT_MISSING", "negative.refusal", "negative refusal output file is missing")
        value = parse_json_document(self.negative_capture.read_text(encoding="utf-8"), "negative.refusal")
        validate_refusal(value)
        return value

    def verify_proof(self, proof: Path, cwd: Path, offline: bool) -> dict[str, Any]:
        cwd.mkdir(parents=True, exist_ok=True)
        command = [self.ord_bin, "proof", "verify", str(proof), "--json"]
        if offline:
            command = self.offline_command(command)
        result = run_process(command, cwd, self.env)
        require_success(result, "proof.verify.offline" if offline else "proof.verify")
        value = parse_json_document(result.stdout, "proof.verify")
        validate_verify_result(value, "proof.verify")
        return value

    def offline_command(self, command: list[str]) -> list[str]:
        if self.offline_runner:
            prefix = split_command_prefix(self.offline_runner)
            if not prefix:
                fail(
                    "ERR_M5_OFFLINE_RUNNER_EMPTY",
                    "offline.runner",
                    "the caller-supplied offline runner did not contain an executable command",
                )
            is_m7_runner = any(
                part.replace("\\", "/").rstrip("/").rsplit("/", 1)[-1].lower() == "m7-offline.py"
                for part in prefix
            )
            self.offline_isolation = "m7-offline-runner" if is_m7_runner else "caller-supplied"
            return [*prefix, *command]
        if sys.platform.startswith("linux"):
            unshare = shutil.which("unshare", path=self.env.get("PATH"))
            if unshare:
                candidates = [
                    ("linux-unshare-user-net", [unshare, "--user", "--map-root-user", "--net"]),
                    ("linux-unshare-net", [unshare, "--net"]),
                ]
                for label, prefix in candidates:
                    probe = run_process(
                        [*prefix, sys.executable, "-c", "pass"],
                        self.work,
                        self.env,
                        timeout=10,
                    )
                    if probe.exit_code == 0:
                        self.offline_isolation = label
                        return [*prefix, *command]
        fail(
            "ERR_M5_OFFLINE_ISOLATION_UNAVAILABLE",
            "offline.runner",
            "no strong network-isolation runner is available",
            "pass --offline-runner with a command prefix that executes the verifier with network access removed",
        )
        raise AssertionError("unreachable")

    def probe(self) -> dict[str, Any]:
        ops_text = require_success(self.run_ord(["log", "--ops"]), "probe.ops").stdout
        revision_text = require_success(self.run_ord(["log", "-n", "2"]), "probe.revisions").stdout
        mapping_text = require_success(self.run_ord(["git", "mapping", "--json"]), "probe.git_mapping").stdout
        head_result = self.run_git(["rev-parse", "--verify", "HEAD"])
        git_head = head_result.stdout.strip() if head_result.exit_code == 0 else "unborn"
        refs_text = require_success(self.run_git(["for-each-ref", "--format=%(refname) %(objectname)"]), "probe.refs").stdout
        count_result = self.run_git(["rev-list", "--count", "--all"])
        commit_count = int(count_result.stdout.strip() or "0") if count_result.exit_code == 0 else 0
        lines = ops_text.splitlines()
        return {
            "ordinal_head_revision": self.head_revision(revision_text),
            "save_operations": count_operation(lines, "save"),
            "git_export_operations": count_operation(lines, "git export"),
            "proof_tree_digest": digest_tree(self.repo / ".sor" / "proofs"),
            "object_tree_digest": digest_tree(self.repo / ".sor" / "objects"),
            "git_head": git_head,
            "git_refs_digest": sha384_hex(refs_text.encode("utf-8")),
            "git_commit_count": commit_count,
            "git_mapping_digest": sha384_hex(mapping_text.encode("utf-8")),
            "operation_type_counts": operation_counts(lines),
            "telemetry_run_operations": count_operation(lines, "run start") + count_operation(lines, "run end"),
        }

    @staticmethod
    def head_revision(text: str) -> str:
        lines = [line for line in text.splitlines() if line.strip()]
        if len(lines) < 2:
            return ""
        return lines[1]


class SelfTestDriver:
    def __init__(self, root: Path, env: dict[str, str]):
        self.root = root
        self.repo = root / "repo"
        self.work = root / "work"
        self.env = env
        self.telemetry_run_operations = 0
        self.save_operations = 0
        self.git_export_operations = 0
        self.repo_id = random_digest("repository")[:32]
        self.ordinal_head = random_digest("genesis")
        self.git_head = random_digest("git-genesis")
        self.git_refs = {"refs/heads/main": self.git_head}
        self.git_commits = 1
        self.mapping_entries: list[dict[str, str]] = []
        self.operation_type_counts: dict[str, int] = {}
        self.offline_isolation = "self-test-socket-denied"

    def setup(self) -> None:
        (self.repo / ".sor" / "proofs" / "warrants").mkdir(parents=True)
        (self.repo / ".git").mkdir(parents=True)
        self.work.mkdir(parents=True)

    def positive_agent(self) -> dict[str, Any]:
        allowed = self.repo / ALLOWED_PATH
        allowed.parent.mkdir(parents=True, exist_ok=True)
        allowed.write_text("accepted Ordinality Proof demo change\n", encoding="utf-8")
        warrant_id = random_digest("warrant")
        warrant_path = self.repo / ".sor" / "proofs" / "warrants" / f"{warrant_id}.acw"
        warrant_body = {
            "schema": "pqvcs/m5-demo-harness-self-test-warrant/v1",
            "not_production_evidence": True,
            "warrant_id": warrant_id,
            "paths": [ALLOWED_PATH],
        }
        warrant_path.write_bytes(canonical_json(warrant_body))
        payload = {
            "schema": SELF_TEST_BUNDLE_SCHEMA,
            "not_production_evidence": True,
            "repository": self.repo_id,
            "positive_path": ALLOWED_PATH,
            "warrant_id": warrant_id,
            "evidence_categories": list(EVIDENCE_CATEGORIES),
        }
        proof_bytes = canonical_json(payload)
        proof_digest = sha384_hex(proof_bytes)
        proof_path = self.repo / ".sor" / "proofs" / f"{proof_digest}.ocp"
        proof_path.write_bytes(proof_bytes)
        capsule_digest = sha384_hex(
            canonical_json({"self_test_capsule_placeholder": True, "proof_digest": proof_digest})
        )
        self.save_operations += 1
        self.git_export_operations += 1
        self.operation_type_counts["save"] = self.operation_type_counts.get("save", 0) + 1
        self.operation_type_counts["git export"] = self.operation_type_counts.get("git export", 0) + 1
        self.ordinal_head = random_digest("accepted-revision")
        self.git_head = random_digest("git-accepted")
        self.git_refs["refs/heads/main"] = self.git_head
        self.git_commits += 1
        self.mapping_entries.append({"git": self.git_head, "revision": self.ordinal_head})
        authoritative_revision = sha384_hex(canonical_json({"self_test_initial_revision": True, "repository": self.repo_id}))
        authoritative_tree = sha384_hex(canonical_json({"self_test_initial_tree": True, "repository": self.repo_id}))
        policy_digest = sha384_hex(canonical_json({"self_test_policy": True, "epoch": 0}))
        result = {
            "schema": CREATE_SCHEMA,
            "accepted": True,
            "code": "OK",
            "warrant_id": warrant_id,
            "warrant_path": warrant_path.relative_to(self.repo).as_posix(),
            "proof_path": proof_path.relative_to(self.repo).as_posix(),
            "proof_digest": f"sha384:{proof_digest}",
            "capsule_digest": f"sha384:{capsule_digest}",
            "durable_receipt": {"self_test": True, "objects": 1},
            "git_mapping": {"self_test": True, "ref": "refs/heads/main"},
            "evidence": {
                "repository": {
                    "status": "verified",
                    "repository_id": self.repo_id,
                    "authoritative_revision": f"sha384:{authoritative_revision}",
                    "authoritative_tree": f"sha384:{authoritative_tree}",
                },
                "proposal": {"status": "verified"},
                "policy": {
                    "status": "verified",
                    "policy_id": "self-test-policy",
                    "policy_epoch": 0,
                    "policy_digest": f"sha384:{policy_digest}",
                },
                "warrant": {"status": "verified"},
                "authorization": {"status": "verified"},
                "integration": {"status": "verified"},
                "durability": {"status": "verified"},
                "publication": {"status": "verified"},
            },
        }
        validate_positive_evidence(result["evidence"], "positive.evidence.self_test")
        return result

    def output_path(self, raw: Any, field: str) -> Path:
        if not isinstance(raw, str) or not raw:
            fail("ERR_M5_OUTPUT_SHAPE", field, "path output must be a non-empty string")
        return self.repo / raw

    def negative_agent(self, positive: dict[str, Any]) -> dict[str, Any]:
        outside = self.repo / OUT_OF_SCOPE_PATH
        outside.parent.mkdir(parents=True, exist_ok=True)
        outside.write_text("refused Ordinality Proof demo change\n", encoding="utf-8")
        self.telemetry_run_operations += 2
        self.operation_type_counts["run end"] = self.operation_type_counts.get("run end", 0) + 1
        value = {
            "schema": REFUSAL_SCHEMA,
            "accepted": False,
            "code": "ERR_ACW_SCOPE",
            "field": "warrant.paths",
            "path": OUT_OF_SCOPE_PATH,
            "rule": "canonical-path-coverage",
            "expected_scope": [ALLOWED_PATH],
            "next_action": EXPECTED_NEXT_ACTION,
            "evidence": {
                "repository": {"status": "verified"},
                "proposal": {"status": "verified"},
                "policy": {"status": "verified"},
                "warrant": {"status": "refused"},
                "authorization": {"status": "not_checked"},
                "integration": {"status": "not_checked"},
                "durability": {"status": "not_checked"},
                "publication": {"status": "not_checked"},
            },
        }
        validate_refusal(value)
        return value

    def verify_proof(self, proof: Path, cwd: Path, offline: bool) -> dict[str, Any]:
        cwd.mkdir(parents=True, exist_ok=True)
        command = [sys.executable, str(Path(__file__).resolve()), "--self-test-verify-bundle", str(proof)]
        result = run_process(command, cwd, self.env)
        require_success(result, "proof.verify.self_test")
        value = parse_json_document(result.stdout, "proof.verify.self_test")
        validate_verify_result(value, "proof.verify.self_test")
        return value

    def probe(self) -> dict[str, Any]:
        refs_text = "".join(f"{name} {self.git_refs[name]}\n" for name in sorted(self.git_refs))
        mapping_text = canonical_json({"entries": self.mapping_entries}).decode("utf-8")
        return {
            "ordinal_head_revision": self.ordinal_head,
            "save_operations": self.save_operations,
            "git_export_operations": self.git_export_operations,
            "proof_tree_digest": digest_tree(self.repo / ".sor" / "proofs"),
            "object_tree_digest": digest_tree(self.repo / ".sor" / "objects"),
            "git_head": self.git_head,
            "git_refs_digest": sha384_hex(refs_text.encode("utf-8")),
            "git_commit_count": self.git_commits,
            "git_mapping_digest": sha384_hex(mapping_text.encode("utf-8")),
            "operation_type_counts": dict(self.operation_type_counts),
            "telemetry_run_operations": self.telemetry_run_operations,
        }


def deny_network_for_self_test() -> None:
    class DeniedSocket(socket.socket):
        def connect(self, address):  # type: ignore[no-untyped-def]
            raise OSError("network unavailable in M5 self-test verifier")

        def connect_ex(self, address):  # type: ignore[no-untyped-def]
            raise OSError("network unavailable in M5 self-test verifier")

    def denied(*args, **kwargs):  # type: ignore[no-untyped-def]
        raise OSError("network unavailable in M5 self-test verifier")

    socket.socket = DeniedSocket  # type: ignore[assignment]
    socket.create_connection = denied  # type: ignore[assignment]


def self_test_verify_bundle(path: Path) -> int:
    deny_network_for_self_test()
    data = path.read_bytes()
    try:
        payload = json.loads(data.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError):
        print("invalid self-test bundle", file=sys.stderr)
        return 1
    if not isinstance(payload, dict) or payload.get("schema") != SELF_TEST_BUNDLE_SCHEMA:
        print("not an M5 demo harness self-test bundle", file=sys.stderr)
        return 1
    proof_digest = sha384_hex(data)
    capsule_digest = sha384_hex(
        canonical_json({"self_test_capsule_placeholder": True, "proof_digest": proof_digest})
    )
    result = {
        "schema": VERIFY_SCHEMA,
        "accepted": True,
        "code": "OK",
        "proof_digest": f"sha384:{proof_digest}",
        "capsule_digest": f"sha384:{capsule_digest}",
        "evidence": {category: {"status": "verified"} for category in EVIDENCE_CATEGORIES},
        "verifier_status": {
            "integrity": "Passed",
            "order": "Ordered",
            "authorization": "Authorized",
            "witness_quorum": "NotRequired",
            "strict_witness": "NotRequired",
            "freshness": "NotEvaluated",
            "time_tier": "Unknown",
        },
    }
    sys.stdout.write(json.dumps(result, sort_keys=True, separators=(",", ":")) + "\n")
    return 0


def base_env(root: Path) -> dict[str, str]:
    env: dict[str, str] = {}
    for key in (
        "PATH",
        "PATHEXT",
        "COMSPEC",
        "SystemDrive",
        "SYSTEMDRIVE",
        "SystemRoot",
        "SYSTEMROOT",
        "WINDIR",
        "HOME",
        "USERPROFILE",
        "LOCALAPPDATA",
        "XDG_DATA_HOME",
        "TEMP",
        "TMP",
        "TMPDIR",
        "LANG",
        "LC_ALL",
        "ORD_M7_OFFLINE_BACKEND",
        "ORD_M7_OFFLINE_SUDO",
        "GITHUB_ACTIONS",
    ):
        value = os.environ.get(key)
        if value is not None:
            env[key] = value
    env["PQVCS_KEY_DIR"] = str(root / "keys")
    empty_gitconfig = root / "empty-gitconfig"
    empty_gitconfig.write_text("", encoding="utf-8")
    env["GIT_CONFIG_NOSYSTEM"] = "1"
    env["GIT_CONFIG_GLOBAL"] = str(empty_gitconfig)
    env["GIT_TERMINAL_PROMPT"] = "0"
    env["GIT_AUTHOR_NAME"] = "Ordinality Demo"
    env["GIT_AUTHOR_EMAIL"] = "demo@ord.invalid"
    env["GIT_COMMITTER_NAME"] = "Ordinality Demo"
    env["GIT_COMMITTER_EMAIL"] = "demo@ord.invalid"
    return env


@dataclass
class ContractRun:
    summary: dict[str, Any]
    transcript: str


def render_demand_transcript(
    summary: dict[str, Any], positive: dict[str, Any], negative: dict[str, Any]
) -> str:
    evidence_mode = (
        "implementation mode; production evidence"
        if summary["production_evidence"]
        else "harness self-test rehearsal; not production evidence"
    )
    categories = ", ".join(EVIDENCE_CATEGORIES)
    lines = [
        "Ordinality Proof five-minute demand-test transcript",
        "Result: passed",
        f"Evidence mode: {evidence_mode}",
        "",
        "1. Fresh repository and disposable key store: passed",
        "   Created a fresh Git-colocated repository with disposable keys.",
        f"   Repository ID: {summary['initial_state']['repository_id']}",
        f"   Starting authoritative revision: {summary['initial_state']['authoritative_revision']}",
        f"   Starting authoritative tree: {summary['initial_state']['authoritative_tree']}",
        f"   Policy fingerprint: {summary['initial_state']['policy_digest']}",
        "",
        "2. Positive in-scope agent change: passed",
        "   Ran: ord agent --name demo -- <agent action>",
        f"   The agent wrote exactly {ALLOWED_PATH} inside its approved lane.",
        "",
        "3. Proof-producing save/sync flow: passed",
        "   Inside the same agent run: ord proof create --json",
        f"   Warrant: {positive['warrant_path']}",
        f"   Proof bundle: {positive['proof_path']}",
        f"   Proof fingerprint (SHA-384 digest): {summary['proof_digest']}",
        f"   Evidence package fingerprint (SHA-384 digest): {summary['capsule_digest']}",
        "   Durable receipt: present",
        "   Git mapping: present",
        "",
        "4. Fresh-process proof verification: passed",
        "   Ran in a new process: ord proof verify <proof bundle> --json",
        "   Accepted: true",
        f"   Evidence categories verified: {categories}",
        "",
        "5. Out-of-scope refusal with zero mutations: passed",
        "   Inside the same active agent run: ord proof create --json --warrant <positive warrant>",
        f"   Refusal: {negative['code']} at {negative['path']}",
        "   Durable acceptance mutations: none",
        "   Git publication mutations: none",
        "",
        "6. Copied-bundle verification with network unavailable: passed",
        "   Copied only the proof bundle to verifier-only/copied-proof.ocp.",
        "   Ran in a fresh network-isolated process: ord proof verify verifier-only/copied-proof.ocp --json",
        f"   Network isolation: {summary['offline_isolation']}",
        f"   Offline result identical to step 4: {str(summary['offline_identical']).lower()}",
        "",
        f"Elapsed: {summary['elapsed_seconds']}s of {summary['time_budget_seconds']}s",
        f"Production evidence: {str(summary['production_evidence']).lower()}",
    ]
    return "\n".join(lines) + "\n"


def run_contract_detailed(mode: str, ord_bin: str, offline_runner: str) -> ContractRun:
    started = time.monotonic()
    events: list[dict[str, Any]] = []
    with tempfile.TemporaryDirectory(prefix="ord-m5-demo-") as temp_name:
        root = Path(temp_name)
        env = base_env(root)
        if mode == "self-test":
            driver: Any = SelfTestDriver(root, env)
        else:
            driver = ProductionDriver(root, ord_bin, env, offline_runner)
        driver.setup()
        events.append({"step": 1, "name": "fresh repository and disposable key store", "status": "passed"})

        positive = driver.positive_agent()
        try:
            proof = driver.output_path(positive["proof_path"], "positive.proof_path")
            events.append({"step": 2, "name": "positive in-scope agent change", "status": "passed"})
            events.append({"step": 3, "name": "proof-producing save/sync flow", "status": "passed"})

            online_verify = driver.verify_proof(proof, root / "verify-fresh", offline=False)
            events.append({"step": 4, "name": "fresh-process proof verification", "status": "passed"})

            before = driver.probe()
            negative = driver.negative_agent(positive)
            after = driver.probe()
            zero = assert_zero_mutations(before, after)
            events.append({"step": 5, "name": "out-of-scope refusal with zero mutations", "status": "passed"})

            verifier_only = root / "verifier-only"
            verifier_only.mkdir(parents=True)
            copied = verifier_only / "copied-proof.ocp"
            shutil.copyfile(proof, copied)
            offline_verify = driver.verify_proof(copied, verifier_only, offline=True)
            if online_verify != offline_verify:
                fail(
                    "ERR_M5_OFFLINE_RESULT_DIFFERS",
                    "offline.verify",
                    "copied-bundle offline verification differed from the first verification",
                )
            events.append({"step": 6, "name": "copied-bundle verification with network unavailable", "status": "passed"})

        finally:
            abort = getattr(driver, "abort_agent", None)
            if abort is not None:
                abort()

        elapsed = time.monotonic() - started
        if elapsed > TIME_BUDGET_SECONDS:
            fail(
                "ERR_M5_TIME_BUDGET",
                "elapsed_seconds",
                f"demo took {elapsed:.3f}s, above the {TIME_BUDGET_SECONDS}s budget",
            )
        summary = {
            "schema": RESULT_SCHEMA,
            "contract": CONTRACT_SCHEMA,
            "mode": mode,
            "production_evidence": mode == "implementation",
            "passed": True,
            "initial_state": {
                "repository_id": positive["evidence"]["repository"]["repository_id"],
                "authoritative_revision": positive["evidence"]["repository"]["authoritative_revision"],
                "authoritative_tree": positive["evidence"]["repository"]["authoritative_tree"],
                "policy_digest": positive["evidence"]["policy"]["policy_digest"],
            },
            "proof_digest": online_verify["proof_digest"],
            "capsule_digest": online_verify["capsule_digest"],
            "negative_code": negative["code"],
            "zero_mutations": zero,
            "offline_identical": True,
            "offline_isolation": getattr(driver, "offline_isolation", "unknown"),
            "elapsed_seconds": round(elapsed, 3),
            "time_budget_seconds": TIME_BUDGET_SECONDS,
            "steps": events,
        }
        return ContractRun(summary, render_demand_transcript(summary, positive, negative))


ARCHIVE_SUMMARY_FILE = "m5-demo-summary.json"
ARCHIVE_TRANSCRIPT_FILE = "m5-demo-transcript.txt"
ARCHIVE_DIGESTS_FILE = "m5-demo-digests.json"


def prefixed_sha384_text(text: str) -> str:
    return f"sha384:{sha384_hex(text.encode('utf-8'))}"


def write_archive(archive_dir: Path, run: ContractRun) -> None:
    try:
        archive_dir.mkdir(parents=True, exist_ok=True)
    except OSError as error:
        fail(
            "ERR_M5_ARCHIVE_WRITE",
            "archive.dir",
            f"could not create archive directory {archive_dir}: {error}",
        )
    if not archive_dir.is_dir():
        fail(
            "ERR_M5_ARCHIVE_WRITE",
            "archive.dir",
            f"archive path is not a directory: {archive_dir}",
        )

    summary_text = canonical_json(run.summary).decode("utf-8")
    transcript_text = run.transcript
    digests = {
        "schema": ARCHIVE_DIGESTS_SCHEMA,
        "contract": CONTRACT_SCHEMA,
        "mode": run.summary["mode"],
        "passed": run.summary["passed"],
        "production_evidence": run.summary["production_evidence"],
        "repository_id": run.summary["initial_state"]["repository_id"],
        "authoritative_revision": run.summary["initial_state"]["authoritative_revision"],
        "authoritative_tree": run.summary["initial_state"]["authoritative_tree"],
        "policy_digest": run.summary["initial_state"]["policy_digest"],
        "proof_digest": run.summary["proof_digest"],
        "capsule_digest": run.summary["capsule_digest"],
        "negative_code": run.summary["negative_code"],
        "zero_mutations": run.summary["zero_mutations"],
        "offline_identical": run.summary["offline_identical"],
        "offline_isolation": run.summary["offline_isolation"],
        "elapsed_seconds": run.summary["elapsed_seconds"],
        "time_budget_seconds": run.summary["time_budget_seconds"],
        "summary_file": ARCHIVE_SUMMARY_FILE,
        "summary_digest": prefixed_sha384_text(summary_text),
        "transcript_file": ARCHIVE_TRANSCRIPT_FILE,
        "transcript_digest": prefixed_sha384_text(transcript_text),
    }
    digests_text = canonical_json(digests).decode("utf-8")
    files = {
        ARCHIVE_SUMMARY_FILE: summary_text,
        ARCHIVE_TRANSCRIPT_FILE: transcript_text,
        ARCHIVE_DIGESTS_FILE: digests_text,
    }
    existing = sorted(name for name in files if (archive_dir / name).exists())
    if existing:
        fail(
            "ERR_M5_ARCHIVE_EXISTS",
            "archive.dir",
            "archive files already exist: " + ", ".join(existing),
            "pass a fresh archive directory so demo evidence cannot be overwritten",
        )
    for name, payload in files.items():
        target = archive_dir / name
        try:
            with target.open("x", encoding="utf-8", newline="\n") as handle:
                handle.write(payload)
        except OSError as error:
            fail(
                "ERR_M5_ARCHIVE_WRITE",
                f"archive.{name}",
                f"could not write archive file {target}: {error}",
            )


def run_contract(mode: str, ord_bin: str, offline_runner: str) -> dict[str, Any]:
    return run_contract_detailed(mode, ord_bin, offline_runner).summary


def render_human(summary: dict[str, Any], transcript: str | None = None) -> str:
    if transcript is not None:
        return transcript
    evidence_note = "production evidence" if summary["production_evidence"] else "harness self-test only; not production evidence"
    lines = [
        f"Ordinality Proof five-minute demand-test passed ({evidence_note})",
        f"proof fingerprint (SHA-384 digest): {summary['proof_digest']}",
        f"negative refusal: {summary['negative_code']}",
        "zero durable acceptance mutations: yes",
        "zero Git publication mutations: yes",
        f"offline copied-bundle verification identical: {str(summary['offline_identical']).lower()}",
    ]
    lines.extend(f"{step['step']}. {step['name']}: {step['status']}" for step in summary["steps"])
    lines.append(f"elapsed: {summary['elapsed_seconds']}s of {summary['time_budget_seconds']}s")
    return "\n".join(lines) + "\n"


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="run the frozen M5-0.1 five-minute demo contract")
    parser.add_argument("--ord", default=os.environ.get("ORD_BIN", "target/debug/ord"), help="ord binary for implementation mode")
    parser.add_argument("--mode", choices=("implementation", "self-test"), default="implementation")
    parser.add_argument(
        "--offline-runner",
        default=os.environ.get("ORD_M5_OFFLINE_RUNNER", ""),
        help="command prefix that runs the verifier with network access removed",
    )
    parser.add_argument("--json", action="store_true", help="write the stable JSON result envelope")
    parser.add_argument(
        "--archive-dir",
        "--archive",
        dest="archive_dir",
        type=Path,
        help="write m5-demo-summary.json, m5-demo-transcript.txt, and m5-demo-digests.json to a fresh archive directory",
    )
    parser.add_argument("--self-test-verify-bundle", type=Path, help=argparse.SUPPRESS)
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    if args.self_test_verify_bundle is not None:
        return self_test_verify_bundle(args.self_test_verify_bundle)
    try:
        run = run_contract_detailed(args.mode, args.ord, args.offline_runner)
        if args.archive_dir is not None:
            write_archive(args.archive_dir, run)
        summary = run.summary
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
        sys.stdout.write(render_human(summary, run.transcript))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
