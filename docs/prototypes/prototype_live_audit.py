#!/usr/bin/env python3
"""Isolated live execution audit for `docs/prototypes/TryIt.html` CLI and installer snippets."""

from __future__ import annotations

import os
from pathlib import Path
import re
import shlex
import subprocess
import tempfile

PROTOTYPE_DIR = Path(__file__).resolve().parent
REPO_ROOT = PROTOTYPE_DIR.parent.parent

_JS_STRING_ENTRY_RE = re.compile(
    r"""(?m)^\s*([A-Za-z_][A-Za-z0-9_]*)\s*:\s*(?:'((?:[^'\\\n]|\\.)*)'|"((?:[^"\\\n]|\\.)*)"|`((?:[^`\\]|\\.)*)`)"""
)
_INSTALL_ORD_RE = re.compile(r"scripts/install-ord\.sh[^\n<\"']+")
_SKIP_COMMAND_PREFIXES = (
    "git clone ",
    "cargo build ",
    "rustup ",
    "brew ",
    "docker ",
)
_RUN_PREFIX_RE = re.compile(r"^([0-9a-fA-F]{4,})\b")
_TARGET_ORD_RE = re.compile(r"(?:\./)?target/release/ord\b")


def _unescape_js_literal(raw: str) -> str:
    out: list[str] = []
    idx = 0
    length = len(raw)
    while idx < length:
        ch = raw[idx]
        if ch == "\\" and idx + 1 < length:
            nxt = raw[idx + 1]
            if nxt == "n":
                out.append("\n")
            elif nxt == "r":
                out.append("\r")
            elif nxt == "t":
                out.append("\t")
            elif nxt in ("'", '"', "`", "\\"):
                out.append(nxt)
            else:
                out.append("\\")
                out.append(nxt)
            idx += 2
        else:
            out.append(ch)
            idx += 1
    return "".join(out)


def _extract_js_object_body(text: str, var_name: str) -> tuple[int, str] | None:
    match = re.search(rf"\b(?:var|let|const)\s+{re.escape(var_name)}\s*=\s*\{{", text)
    if not match:
        return None
    start_brace = match.end() - 1
    depth = 0
    in_quote: str | None = None
    escaped = False
    for idx in range(start_brace, len(text)):
        ch = text[idx]
        if in_quote is not None:
            if escaped:
                escaped = False
            elif ch == "\\":
                escaped = True
            elif ch == in_quote:
                in_quote = None
            continue
        if ch in ("'", '"', "`"):
            in_quote = ch
        elif ch == "{":
            depth += 1
        elif ch == "}":
            depth -= 1
            if depth == 0:
                base_line = text.count("\n", 0, start_brace) + 1
                return base_line, text[start_brace + 1 : idx]
    return None


def extract_tryit_quickstart_sequences(tryit_path: Path) -> list[dict[str, object]]:
    """Extract named quickstart shell sequences from `var qsRaw = { ... }` in TryIt.html."""
    if not tryit_path.exists():
        return []
    text = tryit_path.read_text(encoding="utf-8")
    obj = _extract_js_object_body(text, "qsRaw")
    if obj is None:
        return []
    base_line, body = obj
    sequences: list[dict[str, object]] = []
    for m in _JS_STRING_ENTRY_RE.finditer(body):
        tab_name = m.group(1)
        raw_val = m.group(2) if m.group(2) is not None else (m.group(3) if m.group(3) is not None else m.group(4))
        if raw_val is None:
            continue
        line_no = base_line + body.count("\n", 0, m.start())
        decoded = _unescape_js_literal(raw_val)
        commands = [ln.strip() for ln in decoded.splitlines() if ln.strip() and not ln.strip().startswith("#")]
        sequences.append({"name": tab_name, "line": line_no, "commands": commands})
    return sequences


def extract_tryit_installer_invocations(tryit_path: Path) -> list[dict[str, object]]:
    """Extract `scripts/install-ord.sh ...` invocations and source line numbers from TryIt.html."""
    if not tryit_path.exists():
        return []
    text = tryit_path.read_text(encoding="utf-8")
    invocations: list[dict[str, object]] = []
    seen: set[tuple[int, str]] = set()
    for m in _INSTALL_ORD_RE.finditer(text):
        line_no = text.count("\n", 0, m.start()) + 1
        cmd = m.group(0).strip()
        cmd = cmd.replace("&amp;", "&").replace("&lt;", "<").replace("&gt;", ">").replace("&quot;", '"')
        cmd = cmd.rstrip(".,;:)")
        key = (line_no, cmd)
        if key not in seen:
            seen.add(key)
            invocations.append({"line": line_no, "command": cmd})
    return invocations


def _should_skip_command(cmd: str) -> bool:
    stripped = cmd.strip()
    return any(stripped.startswith(prefix) for prefix in _SKIP_COMMAND_PREFIXES)


def _resolve_agent_run_prefix(ord_bin: Path, work_dir: Path, env: dict[str, str]) -> str | None:
    proc = subprocess.run(
        [str(ord_bin), "agent", "list"],
        cwd=work_dir,
        env=env,
        capture_output=True,
        text=True,
        timeout=30,
        check=False,
    )
    if proc.returncode != 0:
        return None
    for line in proc.stdout.splitlines():
        match = _RUN_PREFIX_RE.match(line.strip())
        if match:
            return match.group(1)
    return None


def _summarize_output(proc: subprocess.CompletedProcess[str]) -> str:
    combined = (proc.stderr or "").strip() or (proc.stdout or "").strip()
    if not combined:
        return "(no output)"
    first_lines = " | ".join(line.strip() for line in combined.splitlines()[:3] if line.strip())
    return first_lines[:300]


def audit_live_prototype_execution(
    ord_bin: Path,
    prototype_dir: Path = PROTOTYPE_DIR,
    repo_root: Path = REPO_ROOT,
) -> dict[str, object]:
    """Run extracted TryIt.html quickstart sequences and installer commands in isolated temp dirs."""
    resolved_bin = ord_bin.resolve()
    errors: list[dict[str, object]] = []
    executed_count = 0

    if not resolved_bin.is_file() or not os.access(resolved_bin, os.X_OK):
        errors.append(
            {
                "file": "TryIt.html",
                "line": 1,
                "command": str(ord_bin),
                "error": f"compiled `ord` binary not found or not executable: {resolved_bin}",
            }
        )
        return {
            "passed": False,
            "ord_bin": str(resolved_bin),
            "executed_step_count": 0,
            "error_count": len(errors),
            "errors": errors,
        }

    tryit_path = prototype_dir / "TryIt.html"
    if not tryit_path.exists():
        errors.append(
            {
                "file": "TryIt.html",
                "line": 1,
                "command": "TryIt.html",
                "error": f"missing prototype file for live execution: {tryit_path}",
            }
        )
        return {
            "passed": False,
            "ord_bin": str(resolved_bin),
            "executed_step_count": 0,
            "error_count": len(errors),
            "errors": errors,
        }

    sequences = extract_tryit_quickstart_sequences(tryit_path)
    installers = extract_tryit_installer_invocations(tryit_path)
    base_path = os.environ.get("PATH", "")
    quoted_bin = shlex.quote(str(resolved_bin))

    with tempfile.TemporaryDirectory(prefix="ord-proto-live-") as tmpdir:
        tmp_root = Path(tmpdir)
        shim_bin = tmp_root / "bin"
        shim_bin.mkdir()
        (shim_bin / "ord").symlink_to(resolved_bin)

        for seq in sequences:
            tab_name = str(seq["name"])
            tab_line = int(seq["line"])
            commands = list(seq["commands"])  # type: ignore[arg-type]

            work_dir = tmp_root / f"tab-{tab_name}"
            home_dir = tmp_root / f"home-{tab_name}"
            work_dir.mkdir()
            home_dir.mkdir()

            env = dict(os.environ)
            env["HOME"] = str(home_dir)
            env["PATH"] = f"{shim_bin}:{base_path}"
            env["LC_ALL"] = "C"

            if tab_name == "git" or any("ord git" in cmd for cmd in commands):
                git_init = subprocess.run(
                    ["git", "init", "-q"],
                    cwd=work_dir,
                    env=env,
                    capture_output=True,
                    text=True,
                    timeout=30,
                    check=False,
                )
                if git_init.returncode == 0:
                    subprocess.run(
                        ["git", "config", "user.name", "Ordinality Audit"],
                        cwd=work_dir,
                        env=env,
                        capture_output=True,
                        text=True,
                        timeout=30,
                        check=False,
                    )
                    subprocess.run(
                        ["git", "config", "user.email", "audit@ordinality.local"],
                        cwd=work_dir,
                        env=env,
                        capture_output=True,
                        text=True,
                        timeout=30,
                        check=False,
                    )

            for raw_cmd in commands:
                if _should_skip_command(raw_cmd):
                    continue
                cmd_to_run = _TARGET_ORD_RE.sub(lambda _: quoted_bin, raw_cmd)
                if "<run-prefix>" in cmd_to_run:
                    run_prefix = _resolve_agent_run_prefix(resolved_bin, work_dir, env)
                    if not run_prefix:
                        errors.append(
                            {
                                "file": "TryIt.html",
                                "line": tab_line,
                                "command": raw_cmd,
                                "error": f"live execution failed in tab `{tab_name}`: unable to resolve `<run-prefix>` from `ord agent list`",
                            }
                        )
                        break
                    cmd_to_run = cmd_to_run.replace("<run-prefix>", shlex.quote(run_prefix))

                executed_count += 1
                proc = subprocess.run(
                    ["bash", "-c", cmd_to_run],
                    cwd=work_dir,
                    env=env,
                    capture_output=True,
                    text=True,
                    timeout=60,
                    check=False,
                )
                if proc.returncode != 0:
                    errors.append(
                        {
                            "file": "TryIt.html",
                            "line": tab_line,
                            "command": raw_cmd,
                            "error": (
                                f"live execution failed (exit {proc.returncode}) in tab `{tab_name}`: "
                                f"{_summarize_output(proc)}"
                            ),
                        }
                    )
                    break

        installer_script = repo_root / "scripts" / "install-ord.sh"
        quoted_installer = shlex.quote(str(installer_script))
        for idx, inv in enumerate(installers):
            line_no = int(inv["line"])
            raw_cmd = str(inv["command"])
            prefix_dir = tmp_root / f"install-prefix-{idx}"
            inst_home = tmp_root / f"install-home-{idx}"
            prefix_dir.mkdir()
            inst_home.mkdir()

            cmd_to_run = _TARGET_ORD_RE.sub(lambda _: quoted_bin, raw_cmd)
            prefix_flag = "" if "--prefix" in cmd_to_run else f" --prefix {shlex.quote(str(prefix_dir))}"
            cmd_to_run = cmd_to_run.replace(
                "scripts/install-ord.sh",
                f"{quoted_installer}{prefix_flag}",
                1,
            )

            env = dict(os.environ)
            env["HOME"] = str(inst_home)
            env["PATH"] = f"{prefix_dir}:{base_path}"
            env["LC_ALL"] = "C"
            env["ORD_RELEASE_BASE_URL"] = "http://127.0.0.1:1"

            executed_count += 1
            proc = subprocess.run(
                ["bash", "-c", cmd_to_run],
                cwd=repo_root,
                env=env,
                capture_output=True,
                text=True,
                timeout=60,
                check=False,
            )
            if proc.returncode != 0:
                errors.append(
                    {
                        "file": "TryIt.html",
                        "line": line_no,
                        "command": raw_cmd,
                        "error": (
                            f"live installer execution failed (exit {proc.returncode}): "
                            f"{_summarize_output(proc)}"
                        ),
                    }
                )

    return {
        "passed": len(errors) == 0,
        "ord_bin": str(resolved_bin),
        "executed_step_count": executed_count,
        "error_count": len(errors),
        "errors": errors,
    }
