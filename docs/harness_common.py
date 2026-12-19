"""Shared stdlib-only helpers for Ordinality contract harnesses."""

from __future__ import annotations

import hashlib
import json
import os
import re
import shlex
import shutil
import stat
import subprocess
import sys
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable, Iterable

BASE_ENV_ALLOWLIST = (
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
    "ORD_M7_OFFLINE_PROBE_RECEIPT",
    "ORD_M7_OFFLINE_PROBE_NONCE",
    "GITHUB_ACTIONS",
)


@dataclass
class CommandResult:
    argv: list[str]
    cwd: Path
    exit_code: int
    stdout: str
    stderr: str
    elapsed_seconds: float = 0.0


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


def prefixed_sha384_text(text: str) -> str:
    return f"sha384:{sha384_hex(text.encode('utf-8'))}"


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


def split_command_prefix(
    command_line: str,
    *,
    invalid_syntax_code: str | None = None,
    error_field: str = "offline.runner",
) -> list[str]:
    if os.name == "nt":
        return split_windows_command_line(command_line)
    if invalid_syntax_code is None:
        return shlex.split(command_line)
    try:
        return shlex.split(command_line)
    except ValueError as error:
        fail(invalid_syntax_code, error_field, str(error))
    raise AssertionError("unreachable")


def parse_json_document(
    text: str,
    field: str,
    *,
    invalid_json_code: str,
    invalid_shape_code: str,
    invalid_json_prefix: str = "expected one JSON object",
    use_error_msg: bool = True,
    invalid_shape_detail: str = "expected one JSON object",
) -> dict[str, Any]:
    try:
        value = json.loads(text)
    except json.JSONDecodeError as error:
        detail = error.msg if use_error_msg else str(error)
        fail(invalid_json_code, field, f"{invalid_json_prefix}: {detail}")
    if not isinstance(value, dict):
        fail(invalid_shape_code, field, invalid_shape_detail)
    return value


def run_process(
    argv: Iterable[str],
    cwd: Path,
    env: dict[str, str],
    timeout: float = 90,
    *,
    missing_code: str,
    timeout_code: str,
    error_field: str | None = "command",
    include_timeout_seconds: bool = False,
) -> CommandResult:
    args = [str(part) for part in argv]
    started = time.monotonic()
    resolved_field = error_field if error_field is not None else (args[1] if len(args) > 1 else args[0])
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
        fail(missing_code, resolved_field, f"command not found: {args[0]}")
    except subprocess.TimeoutExpired:
        detail = f"command timed out after {timeout}s" if include_timeout_seconds else f"command timed out: {args[0]}"
        fail(timeout_code, resolved_field, detail)
    return CommandResult(
        argv=args,
        cwd=cwd,
        exit_code=proc.returncode,
        stdout=proc.stdout,
        stderr=proc.stderr,
        elapsed_seconds=round(time.monotonic() - started, 3),
    )


def require_success(
    result: CommandResult,
    field: str,
    *,
    failed_code: str,
    include_argv: bool = True,
    max_detail_chars: int | None = None,
) -> CommandResult:
    if result.exit_code != 0:
        if include_argv:
            detail = result.stderr.strip() or result.stdout.strip() or "no command output"
            message = f"exit {result.exit_code} from {' '.join(result.argv)}: {detail}"
        else:
            detail = result.stderr.strip() or result.stdout.strip() or f"exit code {result.exit_code}"
            message = detail[-max_detail_chars:] if max_detail_chars is not None else detail
        fail(failed_code, field, message)
    return result


def validate_sha384_digest(
    value: Any,
    field: str,
    *,
    error_code: str,
    detail: str = "expected sha384:<96 lowercase hex digits>",
) -> None:
    if not isinstance(value, str) or not re.fullmatch(r"sha384:[0-9a-f]{96}", value):
        fail(error_code, field, detail)


def build_base_env(
    root: Path,
    *,
    git_author_name: str,
    git_author_email: str,
    hosted_env_pattern: re.Pattern[str] | None = None,
    hosted_env_code: str = "",
    create_key_dir: bool = False,
) -> dict[str, str]:
    env: dict[str, str] = {}
    for key in BASE_ENV_ALLOWLIST:
        value = os.environ.get(key)
        if value is not None:
            env[key] = value
    if hosted_env_pattern is not None:
        for key in os.environ:
            if hosted_env_pattern.fullmatch(key):
                fail(hosted_env_code, key, "a hosted Ordinality environment variable is present")
    keys = root / "keys"
    if create_key_dir:
        keys.mkdir(parents=True, exist_ok=True)
        if os.name != "nt":
            keys.chmod(stat.S_IRWXU)
    env["PQVCS_KEY_DIR"] = str(keys)
    empty_gitconfig = root / "empty-gitconfig"
    empty_gitconfig.write_text("", encoding="utf-8")
    env["GIT_CONFIG_NOSYSTEM"] = "1"
    env["GIT_CONFIG_GLOBAL"] = str(empty_gitconfig)
    env["GIT_TERMINAL_PROMPT"] = "0"
    env["GIT_AUTHOR_NAME"] = git_author_name
    env["GIT_AUTHOR_EMAIL"] = git_author_email
    env["GIT_COMMITTER_NAME"] = git_author_name
    env["GIT_COMMITTER_EMAIL"] = git_author_email
    return env


def resolve_ord(ord_bin: str, *, missing_code: str) -> str:
    candidate = Path(ord_bin)
    if candidate.is_file():
        return str(candidate.resolve())
    found = shutil.which(ord_bin)
    if found:
        return str(Path(found).resolve())
    fail(
        missing_code,
        "ord",
        f"ord binary not found: {ord_bin}",
        "build ord or pass --ord /path/to/ord",
    )
    raise AssertionError("unreachable")


def run_ord(
    ord_bin: str,
    args: list[str],
    cwd: Path,
    env: dict[str, str],
    *,
    run: Callable[[list[str], Path, dict[str, str]], CommandResult],
) -> CommandResult:
    return run([ord_bin, *args], cwd, env)


def run_git(
    args: list[str],
    cwd: Path,
    env: dict[str, str],
    *,
    run: Callable[[list[str], Path, dict[str, str]], CommandResult],
) -> CommandResult:
    return run(["git", *args], cwd, env)


def resolve_offline_command(
    command: list[str],
    *,
    offline_runner: str,
    probe_cwd: Path,
    env: dict[str, str],
    split_prefix: Callable[[str], list[str]],
    run_probe: Callable[[list[str], Path, dict[str, str]], CommandResult],
    empty_code: str,
    empty_detail: str,
    unavailable_code: str,
) -> tuple[list[str], str]:
    if offline_runner:
        prefix = split_prefix(offline_runner)
        if not prefix:
            fail(empty_code, "offline.runner", empty_detail)
        is_m7_runner = any(
            part.replace("\\", "/").rstrip("/").rsplit("/", 1)[-1].lower() == "m7-offline.py"
            for part in prefix
        )
        isolation = "m7-offline-runner" if is_m7_runner else "caller-supplied"
        return [*prefix, *command], isolation
    if sys.platform.startswith("linux"):
        unshare = shutil.which("unshare", path=env.get("PATH"))
        if unshare:
            candidates = [
                ("linux-unshare-user-net", [unshare, "--user", "--map-root-user", "--net"]),
                ("linux-unshare-net", [unshare, "--net"]),
            ]
            for label, prefix in candidates:
                probe = run_probe([*prefix, sys.executable, "-c", "pass"], probe_cwd, env)
                if probe.exit_code == 0:
                    return [*prefix, *command], label
    fail(
        unavailable_code,
        "offline.runner",
        "no strong network-isolation runner is available",
        "pass --offline-runner with a command prefix that executes the verifier with network access removed",
    )
    raise AssertionError("unreachable")


def verify_proof_command(
    ord_bin: str,
    proof: Path,
    cwd: Path,
    env: dict[str, str],
    offline: bool,
    *,
    offline_command: Callable[[list[str]], list[str]],
    run: Callable[[list[str], Path, dict[str, str]], CommandResult],
    require_ok: Callable[[CommandResult, str], CommandResult],
    parse_json: Callable[[str, str], dict[str, Any]],
    validate: Callable[[dict[str, Any], str], None],
) -> dict[str, Any]:
    cwd.mkdir(parents=True, exist_ok=True)
    command = [ord_bin, "proof", "verify", str(proof), "--json"]
    if offline:
        command = offline_command(command)
    result = run(command, cwd, env)
    require_ok(result, "proof.verify.offline" if offline else "proof.verify")
    value = parse_json(result.stdout, "proof.verify")
    validate(value, "proof.verify")
    return value
