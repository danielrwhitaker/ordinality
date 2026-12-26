#!/usr/bin/env python3
"""Build and validate draft `ordinality.stitch.snapshot.v1` context snapshots
and detect `docs/agent-context/` drift.

Both `ordinality.stitch.snapshot.v1` and `ordinality.cli.v1` are draft preview
schemas and are not frozen wire formats.

Subcommands:
    check          Run offline repository invariant, doc-drift, and schema checks
                   (safe for CI; performs no network calls).
    workspace-map  Emit workspace member names, crate paths, and local path
                   dependencies as JSON offline without invoking cargo/rustup.
    build          Assemble a snapshot payload from the local checkout, `ord` CLI
                   JSON output, and a supplied SpannerCG status JSON document.
                   Fails fast if the working tree is dirty or `spannercg` data is
                   missing unless explicitly relaxed for local debugging.
    validate       Validate an existing snapshot JSON file.

Credentials and API tokens are never read from the repository, stored in
snapshots, or logged by this script.
"""

from __future__ import annotations

import argparse
import datetime
import fnmatch
import hashlib
import json
import math
import re
import shutil
import subprocess
import sys
from pathlib import Path
from typing import Any

try:
    import tomllib
except ModuleNotFoundError:  # pragma: no cover - Python < 3.11 fallback
    tomllib = None  # type: ignore[assignment]

try:
    from scripts.automation import stitch_workspace_map
except ModuleNotFoundError:
    import stitch_workspace_map

WORKSPACE_MAP_SCHEMA = stitch_workspace_map.WORKSPACE_MAP_SCHEMA

SNAPSHOT_SCHEMA = "ordinality.stitch.snapshot.v1"
CLI_SCHEMA = "ordinality.cli.v1"
DEFAULT_REPO_NAME = "ordinality"
DEFAULT_RECENT_COMMITS = 20
COMPACT_RECENT_COMMITS = 5
SNAPSHOT_INDEX_DIRS: tuple[tuple[str, str], ...] = (
    ("docsIndex", "docs"), ("artifactsIndex", "artifacts"),
    ("workflowsIndex", ".github/workflows"), ("scriptsIndex", "scripts"),
)
CANONICAL_SPANNERCG_REPO = "Ordinality-Labs/ordinality"
RETIRED_SPANNERCG_REPOS = frozenset({"danielrwhitaker/ordinality"})
PULUMI_ESC_DEV_REL_PATH = Path("infra/pulumi/esc/ordinality-dev.yaml")
SPANNERCG_REPO_ID_RE = re.compile(r"^\s*SPANNERCG_REPO_ID\s*:\s*(.*?)\s*$")

ARCH_CRATE_RE = re.compile(r"^\s*-\s+`crates/([A-Za-z0-9_-]+)/`")
MD_LINK_RE = re.compile(r"\[[^\]]*\]\(([^)]+)\)")
INLINE_CODE_RE = re.compile(r"(?<!`)`([^`\n]+)`(?!`)")
BRACE_GROUP_RE = re.compile(r"\{([^{}]+,[^{}]+)\}")
CRATE_TOKEN_RE = re.compile(r"^pqvcs-[A-Za-z0-9_*?-]+/?$")
AT_INCLUDE_RE = re.compile(
    r"(?<![A-Za-z0-9_./-])@(\.?[A-Za-z0-9_.-]+(?:/[A-Za-z0-9_.-]+)*\.[A-Za-z0-9]+)"
)
REPO_PATH_ROOTS = frozenset({
    "crates", "docs", "scripts", "infra", "artifacts", "actions", "examples",
    "sidecars", "supply-chain", "src", ".github", ".githooks", ".cargo", ".config",
})
FORBIDDEN_SPANNERCG_KEYS = frozenset(
    {"token", "api_key", "apikey", "secret", "password", "authorization", "credentials"}
)
UNHEALTHY_SPANNERCG_STATUSES = frozenset({"error", "failed", "missing", "unavailable"})
TOP_DOC_CANDIDATES = (
    "README.md", "AGENTS.md", "CLAUDE.md", "SECURITY.md", "M8_AUTONOMOUS_EXECUTION_PLAN.md",
)
REQUIRED_STATUS_DATA_KEYS = (
    "working_copy", "changes", "conflicts", "rescues", "portability_warnings",
)


def default_repo_root() -> Path:
    return Path(__file__).resolve().parents[2]


def parse_workspace_crates(repo_root: Path) -> list[str]:
    """Parse all workspace member crate names from root `Cargo.toml`."""
    cargo_toml = repo_root / "Cargo.toml"
    raw = cargo_toml.read_text(encoding="utf-8")
    members: list[str]
    if tomllib is not None:
        parsed = tomllib.loads(raw)
        workspace = parsed.get("workspace")
        if not isinstance(workspace, dict) or not isinstance(workspace.get("members"), list):
            raise ValueError("Cargo.toml missing [workspace].members array")
        members = [str(m) for m in workspace["members"]]
    else:  # pragma: no cover - Python < 3.11 fallback
        match = re.search(r"members\s*=\s*\[(.*?)\]", raw, re.DOTALL)
        if not match:
            raise ValueError("Cargo.toml missing [workspace].members array")
        members = re.findall(r'"([^"]+)"', match.group(1))

    crates = sorted(Path(member).name for member in members if member.strip())
    if not crates:
        raise ValueError("Cargo.toml declared zero workspace members")
    return crates


def parse_architecture_doc_crates(arch_doc: Path) -> list[str]:
    """Extract crate names listed under `## Crates` in `docs/agent-context/architecture.md`."""
    lines = arch_doc.read_text(encoding="utf-8").splitlines()
    in_crates = False
    crates: list[str] = []
    for line in lines:
        stripped = line.strip()
        if stripped.startswith("## "):
            if in_crates:
                break
            in_crates = stripped == "## Crates"
            continue
        if not in_crates:
            continue
        match = ARCH_CRATE_RE.match(line)
        if match:
            crates.append(match.group(1))
    return sorted(crates)


def collect_doc_hashes(repo_root: Path) -> dict[str, dict[str, Any]]:
    """Compute byte sizes and SHA-256 digests for `AGENTS.md` and `docs/agent-context/*`."""
    tracked: list[Path] = []
    agents_md = repo_root / "AGENTS.md"
    if agents_md.is_file():
        tracked.append(agents_md)
    context_dir = repo_root / "docs" / "agent-context"
    if context_dir.is_dir():
        tracked.extend(sorted(p for p in context_dir.rglob("*") if p.is_file()))

    hashes: dict[str, dict[str, Any]] = {}
    for path in tracked:
        rel = path.relative_to(repo_root).as_posix()
        raw = path.read_bytes()
        hashes[rel] = {
            "bytes": len(raw),
            "sha256": hashlib.sha256(raw).hexdigest(),
        }
    return hashes


def _expand_braces(pattern: str, *, max_results: int = 256) -> list[str]:
    """Expand shell-style `{a,b}` brace expressions in a repository path."""
    match = BRACE_GROUP_RE.search(pattern)
    if not match:
        return [pattern]
    prefix = pattern[: match.start()]
    suffix = pattern[match.end() :]
    expanded: list[str] = []
    for option in match.group(1).split(","):
        for item in _expand_braces(f"{prefix}{option}{suffix}", max_results=max_results):
            expanded.append(item)
            if len(expanded) >= max_results:
                return expanded
    return expanded


def _is_repo_path_token(token: str, repo_root: Path) -> bool:
    if not token or any(ch.isspace() for ch in token):
        return False
    if any(ch in token for ch in ("<", ">", ":", "=")):
        return False
    if token.startswith(("http://", "https://", "mailto:", "/", "-", "~", "#")):
        return False
    normalized = token[2:] if token.startswith("./") else token
    if "/" not in normalized:
        return False
    first_segment = normalized.split("/", 1)[0]
    if not first_segment or first_segment in (".", ".."):
        return False
    return first_segment in REPO_PATH_ROOTS or (repo_root / first_segment).is_dir()


def _check_context_doc_paths(
    repo_root: Path,
    workspace_crates: list[str] | None = None,
) -> list[str]:
    """Check relative Markdown links, backticked repo paths, and crate tokens in `docs/agent-context/*.md`."""
    errors: list[str] = []
    context_dir = repo_root / "docs" / "agent-context"
    if not context_dir.is_dir():
        return errors

    crates = workspace_crates if workspace_crates is not None else parse_workspace_crates(repo_root)
    crate_set = set(crates)

    for md_path in sorted(context_dir.glob("*.md")):
        rel_md = md_path.relative_to(repo_root).as_posix()
        in_fence = False
        for line_no, line in enumerate(md_path.read_text(encoding="utf-8").splitlines(), start=1):
            stripped = line.lstrip()
            if stripped.startswith("```"):
                in_fence = not in_fence
                continue
            if in_fence:
                continue

            for match in MD_LINK_RE.finditer(line):
                raw_target = match.group(1).strip()
                if not raw_target:
                    continue
                target = raw_target.split()[0].strip("<>")
                if target.startswith(("http://", "https://", "mailto:", "#")):
                    continue
                target_path = target.split("#", 1)[0].split("?", 1)[0]
                if not target_path:
                    continue
                resolved = (md_path.parent / target_path).resolve()
                if not resolved.exists():
                    errors.append(
                        f"{rel_md}:{line_no}: broken relative link '{raw_target}' "
                        f"(target does not exist)"
                    )

            for match in INLINE_CODE_RE.finditer(line):
                token = match.group(1).strip()
                if _is_repo_path_token(token, repo_root):
                    normalized = token[2:] if token.startswith("./") else token
                    for candidate in _expand_braces(normalized):
                        if "*" in candidate or "?" in candidate:
                            if not any(repo_root.glob(candidate)):
                                errors.append(
                                    f"{rel_md}:{line_no}: broken path pattern '{candidate}' "
                                    f"(no matching files or directories)"
                                )
                        else:
                            target = repo_root / candidate.rstrip("/")
                            exists = target.is_dir() if candidate.endswith("/") else target.exists()
                            if not exists:
                                errors.append(
                                    f"{rel_md}:{line_no}: missing repository path '{candidate}'"
                                )
                    continue

                if CRATE_TOKEN_RE.match(token):
                    candidate = token.rstrip("/")
                    if "*" in candidate or "?" in candidate:
                        if not any(fnmatch.fnmatchcase(crate, candidate) for crate in crates):
                            errors.append(
                                f"{rel_md}:{line_no}: unknown workspace crate pattern '{candidate}' "
                                f"(matches no workspace crates)"
                            )
                    elif candidate not in crate_set:
                        errors.append(
                            f"{rel_md}:{line_no}: unknown workspace crate '{candidate}'"
                        )
    return errors


def _extract_at_includes(path: Path) -> list[tuple[int, str]]:
    """Extract normalized `@`-include targets outside fenced and inline code."""
    includes: list[tuple[int, str]] = []
    in_fence = False
    for line_no, line in enumerate(path.read_text(encoding="utf-8").splitlines(), start=1):
        stripped = line.lstrip()
        if stripped.startswith("```"):
            in_fence = not in_fence
            continue
        if in_fence:
            continue
        cleaned = INLINE_CODE_RE.sub("", line)
        for match in AT_INCLUDE_RE.finditer(cleaned):
            raw_target = match.group(1)
            normalized = raw_target[2:] if raw_target.startswith("./") else raw_target
            includes.append((line_no, normalized))
    return includes


def _check_duplicate_agent_includes(repo_root: Path) -> list[str]:
    """Detect duplicate `@`-includes within or across `CLAUDE.md` and `AGENTS.md`."""
    errors: list[str] = []
    seen_by_file: dict[str, dict[str, int]] = {}
    for rel_name in ("CLAUDE.md", "AGENTS.md"):
        doc_path = repo_root / rel_name
        if not doc_path.is_file():
            continue
        seen: dict[str, int] = {}
        for line_no, target in _extract_at_includes(doc_path):
            if target in seen:
                errors.append(
                    f"duplicate @-include '{target}' in {rel_name}:{line_no} "
                    f"(already included at {rel_name}:{seen[target]})"
                )
            else:
                seen[target] = line_no
        seen_by_file[rel_name] = seen

    claude_includes = seen_by_file.get("CLAUDE.md", {})
    agents_includes = seen_by_file.get("AGENTS.md", {})
    for target in sorted(set(claude_includes) & set(agents_includes)):
        errors.append(
            f"duplicate @-include '{target}' across CLAUDE.md:{claude_includes[target]} "
            f"and AGENTS.md:{agents_includes[target]}"
        )
    return errors


def check_context_doc_drift(
    repo_root: Path,
    expected_hashes: dict[str, dict[str, Any]] | None = None,
    *,
    workspace_crates: list[str] | None = None,
    actual_hashes: dict[str, dict[str, Any]] | None = None,
) -> list[str]:
    """Verify `docs/agent-context/architecture.md` crate coverage, doc links/paths, and hashes."""
    errors: list[str] = []
    if workspace_crates is None:
        workspace_crates = parse_workspace_crates(repo_root)
    arch_doc = repo_root / "docs" / "agent-context" / "architecture.md"
    if not arch_doc.is_file():
        errors.append("missing docs/agent-context/architecture.md")
    else:
        doc_crates = parse_architecture_doc_crates(arch_doc)
        missing = sorted(set(workspace_crates) - set(doc_crates))
        extra = sorted(set(doc_crates) - set(workspace_crates))
        if missing:
            errors.append(
                "docs/agent-context/architecture.md is missing workspace crates: "
                + ", ".join(missing)
            )
        if extra:
            errors.append(
                "docs/agent-context/architecture.md lists unknown crates not in Cargo.toml: "
                + ", ".join(extra)
            )

    errors.extend(_check_context_doc_paths(repo_root, workspace_crates=workspace_crates))
    errors.extend(_check_duplicate_agent_includes(repo_root))

    if actual_hashes is None:
        actual_hashes = collect_doc_hashes(repo_root)
    if "AGENTS.md" not in actual_hashes:
        errors.append("missing AGENTS.md")
    if not any(path.startswith("docs/agent-context/") for path in actual_hashes):
        errors.append("missing docs/agent-context/ files")

    if expected_hashes is not None:
        if not isinstance(expected_hashes, dict):
            errors.append("docHashes must be an object mapping relative paths to byte/sha256")
            return errors
        expected_paths = set(expected_hashes.keys())
        actual_paths = set(actual_hashes.keys())
        for missing_path in sorted(expected_paths - actual_paths):
            errors.append(f"context doc drift: expected {missing_path} is missing from checkout")
        for added_path in sorted(actual_paths - expected_paths):
            errors.append(f"context doc drift: {added_path} is missing from snapshot docHashes")
        for rel in sorted(expected_paths & actual_paths):
            exp = expected_hashes[rel]
            act = actual_hashes[rel]
            if not isinstance(exp, dict):
                errors.append(f"context doc drift: invalid hash entry for {rel}")
                continue
            if exp.get("bytes") != act["bytes"] or exp.get("sha256") != act["sha256"]:
                errors.append(
                    f"context doc drift in {rel}: snapshot has bytes={exp.get('bytes')} "
                    f"sha256={exp.get('sha256')}, checkout has bytes={act['bytes']} "
                    f"sha256={act['sha256']}"
                )
    return errors


def validate_spannercg_block(spannercg: Any) -> list[str]:
    """Validate the `spannercg` status block in a snapshot payload."""
    errors: list[str] = []
    if not isinstance(spannercg, dict) or not spannercg:
        return ["spannercg block is missing or empty"]

    for key in spannercg:
        if str(key).lower() in FORBIDDEN_SPANNERCG_KEYS:
            errors.append(f"spannercg block must not contain credential field '{key}'")

    for field in ("repo", "project", "status"):
        value = spannercg.get(field)
        if not isinstance(value, str) or not value.strip():
            errors.append(f"spannercg.{field} must be a non-empty string")

    repo = spannercg.get("repo")
    if isinstance(repo, str) and repo.strip().lower() in RETIRED_SPANNERCG_REPOS:
        errors.append(
            f"spannercg.repo uses retired repository slug {repo.strip()!r}; "
            f"use {CANONICAL_SPANNERCG_REPO!r}"
        )

    status = spannercg.get("status")
    if isinstance(status, str) and status.strip().lower() in UNHEALTHY_SPANNERCG_STATUSES:
        errors.append(f"spannercg.status reports unhealthy state: {status!r}")

    stats = spannercg.get("stats")
    has_metric = False
    for metric_key in ("files", "nodes", "edges"):
        metric_val = spannercg.get(metric_key)
        if isinstance(metric_val, int) and not isinstance(metric_val, bool) and metric_val > 0:
            has_metric = True
            break
    if not has_metric:
        if isinstance(stats, dict):
            for metric_key in ("files", "nodes", "edges"):
                metric_val = stats.get(metric_key)
                if (
                    isinstance(metric_val, int)
                    and not isinstance(metric_val, bool)
                    and metric_val > 0
                ):
                    has_metric = True
                    break
    if not has_metric:
        errors.append(
            "spannercg block must include at least one positive integer graph count "
            "(files, nodes, or edges)"
        )

    if "references_resolved_pct" in spannercg and spannercg["references_resolved_pct"] is not None:
        ref_pct = spannercg["references_resolved_pct"]
    elif isinstance(stats, dict) and "references_resolved_pct" in stats:
        ref_pct = stats.get("references_resolved_pct")
    else:
        ref_pct = None

    valid_ref_pct = (
        isinstance(ref_pct, (int, float))
        and not isinstance(ref_pct, bool)
        and math.isfinite(ref_pct)
        and 0 < ref_pct <= 100
    )
    if not valid_ref_pct:
        errors.append(
            "spannercg.references_resolved_pct must be a number greater than 0 and at most 100"
        )
    return errors


def parse_cli_envelope(raw: Any) -> tuple[dict[str, Any] | None, str | None]:
    if isinstance(raw, dict):
        return raw, None
    if isinstance(raw, str):
        text = raw.strip()
        if not text:
            return None, "empty CLI JSON string"
        try:
            parsed = json.loads(text)
        except json.JSONDecodeError as exc:
            return None, f"invalid CLI JSON: {exc.msg}"
        if not isinstance(parsed, dict):
            return None, "CLI JSON envelope must be a JSON object"
        return parsed, None
    return None, f"expected JSON object or string, got {type(raw).__name__}"


def validate_ord_cli_envelope(
    raw: Any,
    expected_command: str,
    *,
    allow_no_repo_error: bool = False,
) -> list[str]:
    """Validate an `ordinality.cli.v1` envelope from `ord <cmd> --json`."""
    parsed, parse_err = parse_cli_envelope(raw)
    if parse_err is not None or parsed is None:
        return [f"ordCli.{expected_command}: {parse_err}"]

    errors: list[str] = []
    if parsed.get("schema") != CLI_SCHEMA:
        errors.append(
            f"ordCli.{expected_command}: expected schema {CLI_SCHEMA!r}, got {parsed.get('schema')!r}"
        )
    if parsed.get("command") != expected_command:
        errors.append(
            f"ordCli.{expected_command}: expected command {expected_command!r}, "
            f"got {parsed.get('command')!r}"
        )
    ok = parsed.get("ok")
    if not isinstance(ok, bool):
        errors.append(f"ordCli.{expected_command}: 'ok' must be a boolean")
        return errors

    if ok:
        data = parsed.get("data")
        if not isinstance(data, dict):
            errors.append(f"ordCli.{expected_command}: 'data' must be an object when ok=true")
        elif expected_command == "status":
            for key in REQUIRED_STATUS_DATA_KEYS:
                if key not in data:
                    errors.append(f"ordCli.status: data missing required field '{key}'")
    else:
        err = parsed.get("error")
        if not isinstance(err, dict):
            errors.append(f"ordCli.{expected_command}: 'error' must be an object when ok=false")
        else:
            kind = err.get("kind")
            if not allow_no_repo_error or kind != "no_repository":
                errors.append(
                    f"ordCli.{expected_command}: command failed with kind={kind!r}: "
                    f"{err.get('message')!r}"
                )
    return errors


def _git(repo_root: Path, *args: str) -> str:
    proc = subprocess.run(
        ["git", *args],
        cwd=str(repo_root),
        check=True,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    return proc.stdout


def _format_porcelain_v2_entry(line: str) -> str:
    """Convert a `git status --porcelain=v2` entry line to porcelain v1 format."""
    if line.startswith("1 "):
        parts = line.split(" ", 8)
        if len(parts) == 9:
            return f"{parts[1].replace('.', ' ')} {parts[8]}"
    elif line.startswith("2 "):
        parts = line.split(" ", 9)
        if len(parts) == 10:
            xy = parts[1].replace(".", " ")
            if "\t" in parts[9]:
                new_path, orig_path = parts[9].split("\t", 1)
                return f"{xy} {orig_path} -> {new_path}"
            return f"{xy} {parts[9]}"
    elif line.startswith("u "):
        parts = line.split(" ", 10)
        if len(parts) == 11:
            return f"{parts[1].replace('.', ' ')} {parts[10]}"
    elif line.startswith("? "):
        return f"?? {line[2:]}"
    return line


def collect_git_state(repo_root: Path, *, recent_commits: int = DEFAULT_RECENT_COMMITS) -> dict[str, Any]:
    if recent_commits < 0:
        raise ValueError("recent_commits must be a non-negative integer")
    branch, head_full, porcelain = "", "", []
    for line in _git(repo_root, "status", "--porcelain=v2", "--branch").splitlines():
        if not line:
            continue
        if line.startswith("# branch.oid "):
            oid = line[13:].strip()
            if oid != "(initial)":
                head_full = oid
        elif line.startswith("# branch.head "):
            head_name = line[14:].strip()
            branch = "HEAD" if head_name == "(detached)" else head_name
        elif not line.startswith("# ") and line.strip():
            porcelain.append(_format_porcelain_v2_entry(line))

    recent = (
        [line for line in _git(repo_root, "log", "-n", str(recent_commits), "--oneline").splitlines() if line.strip()]
        if recent_commits > 0 and head_full
        else []
    )
    return {
        "branch": branch,
        "head": head_full[:8],
        "head_full": head_full,
        "dirty_count": len(porcelain),
        "dirty_sample": porcelain[:40],
        "recent_commits": recent,
    }


def _build_dir_index(files: list[str], *, limit: int, include_sample: bool) -> dict[str, Any]:
    return {"count": len(files), "sample": files[:limit]} if include_sample else {"count": len(files)}


def _index_directory(
    repo_root: Path, rel_dir: str, limit: int = 20, *, include_sample: bool = True
) -> dict[str, Any]:
    target = repo_root / rel_dir
    if not target.is_dir():
        return _build_dir_index([], limit=limit, include_sample=include_sample)
    files = sorted(p.relative_to(repo_root).as_posix() for p in target.rglob("*") if p.is_file())
    return _build_dir_index(files, limit=limit, include_sample=include_sample)


def _index_directories(
    repo_root: Path, rel_dirs: tuple[str, ...], limit: int = 20, *, include_sample: bool = True
) -> dict[str, dict[str, Any]]:
    """Index multiple repository directories using one batched `git ls-files` call when available."""
    if (repo_root / ".git").exists():
        try:
            raw = _git(repo_root, "ls-files", "-z", "--", *rel_dirs)
        except (subprocess.CalledProcessError, OSError):
            raw = None
        if raw is not None:
            buckets: dict[str, list[str]] = {rel_dir: [] for rel_dir in rel_dirs}
            prefixes = tuple((rel_dir, rel_dir.rstrip("/") + "/") for rel_dir in rel_dirs)
            for path in raw.split("\0"):
                if not path:
                    continue
                for rel_dir, prefix in prefixes:
                    if path.startswith(prefix):
                        buckets[rel_dir].append(path)
                        break
            return {
                rel_dir: _build_dir_index(sorted(buckets[rel_dir]), limit=limit, include_sample=include_sample)
                for rel_dir in rel_dirs
            }
    return {
        rel_dir: _index_directory(repo_root, rel_dir, limit=limit, include_sample=include_sample)
        for rel_dir in rel_dirs
    }


def _collect_top_docs(repo_root: Path) -> list[dict[str, Any]]:
    docs: list[dict[str, Any]] = []
    for name in TOP_DOC_CANDIDATES:
        path = repo_root / name
        if path.is_file():
            docs.append({"path": name, "bytes": path.stat().st_size})
    return docs


def resolve_ord_binary(repo_root: Path, ord_bin: str | None = None) -> str | None:
    if ord_bin:
        return ord_bin
    for rel in ("target/debug/ord", "target/debug/ord.exe", "target/release/ord", "target/release/ord.exe"):
        candidate = repo_root / rel
        if candidate.is_file():
            return str(candidate)
    return shutil.which("ord")


def _run_ord_json(binary: str, repo_root: Path, subcommand: str) -> dict[str, Any]:
    proc = subprocess.run(
        [binary, subcommand, "--json"], cwd=str(repo_root), check=False,
        stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
    )
    raw = proc.stdout.strip() if proc.returncode == 0 else proc.stderr.strip()
    parsed, parse_err = parse_cli_envelope(raw)
    if parse_err is not None or parsed is None:
        raise ValueError(
            f"`ord {subcommand} --json` exited {proc.returncode} with non-envelope output: "
            f"{(proc.stderr or proc.stdout).strip()!r}"
        )
    return parsed


def collect_ord_cli(repo_root: Path, ord_bin: str | None = None) -> dict[str, Any]:
    binary = resolve_ord_binary(repo_root, ord_bin)
    if binary is None:
        return {"available": False, "binary": None, "version": None, "status": None}
    version_env = _run_ord_json(binary, repo_root, "version")
    status_env = _run_ord_json(binary, repo_root, "status")
    try:
        rel_binary = Path(binary).resolve().relative_to(repo_root.resolve()).as_posix()
    except ValueError:
        rel_binary = Path(binary).name
    return {"available": True, "binary": rel_binary, "version": version_env, "status": status_env}


def validate_snapshot(
    payload: Any,
    repo_root: Path | None = None,
    *,
    require_clean: bool = True,
    require_spannercg: bool = True,
    allow_no_repo_status: bool = True,
    workspace_crates: list[str] | None = None,
    doc_hashes: dict[str, dict[str, Any]] | None = None,
) -> list[str]:
    """Validate an `ordinality.stitch.snapshot.v1` payload."""
    if not isinstance(payload, dict):
        return ["snapshot payload must be a JSON object"]

    errors: list[str] = []
    if payload.get("schema") != SNAPSHOT_SCHEMA:
        errors.append(
            f"snapshot schema must be {SNAPSHOT_SCHEMA!r}, got {payload.get('schema')!r}"
        )
    for field in ("collectedAt", "repo"):
        value = payload.get(field)
        if not isinstance(value, str) or not value.strip():
            errors.append(f"snapshot.{field} must be a non-empty string")

    git = payload.get("git")
    if not isinstance(git, dict):
        errors.append("snapshot.git must be an object")
    else:
        for field in ("branch", "head"):
            if not isinstance(git.get(field), str) or not str(git.get(field)).strip():
                errors.append(f"snapshot.git.{field} must be a non-empty string")
        dirty_count = git.get("dirty_count")
        if not isinstance(dirty_count, int) or isinstance(dirty_count, bool) or dirty_count < 0:
            errors.append("snapshot.git.dirty_count must be a non-negative integer")
        elif require_clean and dirty_count != 0:
            sample = git.get("dirty_sample") or []
            preview = ", ".join(str(item) for item in sample[:5])
            errors.append(
                f"working tree is dirty ({dirty_count} modified/untracked files"
                + (f": {preview})" if preview else ")")
            )

    resolved_crates = workspace_crates
    crates = payload.get("crates")
    if not isinstance(crates, list) or not all(isinstance(c, str) and c for c in crates):
        errors.append("snapshot.crates must be a non-empty list of crate names")
    elif repo_root is not None:
        if resolved_crates is None:
            resolved_crates = parse_workspace_crates(repo_root)
        if sorted(crates) != resolved_crates:
            missing = sorted(set(resolved_crates) - set(crates))
            extra = sorted(set(crates) - set(resolved_crates))
            errors.append(
                f"snapshot.crates does not match Cargo.toml (missing={missing}, extra={extra})"
            )

    if require_spannercg or "spannercg" in payload:
        if require_spannercg or payload.get("spannercg") is not None:
            errors.extend(validate_spannercg_block(payload.get("spannercg")))

    ord_cli = payload.get("ordCli")
    if not isinstance(ord_cli, dict):
        errors.append("snapshot.ordCli must be an object")
    elif ord_cli.get("available") is True:
        errors.extend(validate_ord_cli_envelope(ord_cli.get("version"), "version"))
        errors.extend(
            validate_ord_cli_envelope(
                ord_cli.get("status"),
                "status",
                allow_no_repo_error=allow_no_repo_status,
            )
        )

    if repo_root is not None:
        expected_doc_hashes = payload.get("docHashes")
        errors.extend(
            check_context_doc_drift(
                repo_root,
                expected_hashes=expected_doc_hashes,
                workspace_crates=resolved_crates,
                actual_hashes=doc_hashes,
            )
        )

    return errors


def build_snapshot(
    repo_root: Path,
    *,
    spannercg: dict[str, Any] | None = None,
    ord_bin: str | None = None,
    require_clean: bool = True,
    require_spannercg: bool = True,
    allow_no_repo_status: bool = True,
    compact: bool = False,
    recent_commits: int | None = None,
) -> dict[str, Any]:
    """Assemble and validate an `ordinality.stitch.snapshot.v1` payload."""
    if recent_commits is None:
        commit_limit = COMPACT_RECENT_COMMITS if compact else DEFAULT_RECENT_COMMITS
    elif recent_commits < 0:
        raise ValueError("recent_commits must be a non-negative integer")
    else:
        commit_limit = recent_commits

    crates = parse_workspace_crates(repo_root)
    git = collect_git_state(repo_root, recent_commits=commit_limit)
    if isinstance(git, dict) and isinstance(git.get("recent_commits"), list) and len(git["recent_commits"]) > commit_limit:
        git = {**git, "recent_commits": git["recent_commits"][:commit_limit]}

    doc_hashes = collect_doc_hashes(repo_root)
    ord_cli = collect_ord_cli(repo_root, ord_bin=ord_bin)
    dir_indexes = _index_directories(
        repo_root, tuple(rel_dir for _, rel_dir in SNAPSHOT_INDEX_DIRS), include_sample=not compact
    )
    payload: dict[str, Any] = {
        "schema": SNAPSHOT_SCHEMA,
        "collectedAt": datetime.datetime.now(datetime.timezone.utc).isoformat(),
        "repo": DEFAULT_REPO_NAME,
        "git": git,
        "crates": crates,
        "topDocs": _collect_top_docs(repo_root),
        "docsIndex": dir_indexes["docs"],
        "artifactsIndex": dir_indexes["artifacts"],
        "workflowsIndex": dir_indexes[".github/workflows"],
        "scriptsIndex": dir_indexes["scripts"],
        "docHashes": doc_hashes,
        "ordCli": ord_cli,
        "spannercg": spannercg,
    }
    errors = validate_snapshot(
        payload,
        repo_root=repo_root,
        require_clean=require_clean,
        require_spannercg=require_spannercg,
        allow_no_repo_status=allow_no_repo_status,
        workspace_crates=crates,
        doc_hashes=doc_hashes,
    )
    if errors:
        raise ValueError("snapshot validation failed:\n- " + "\n- ".join(errors))
    return payload


def _parse_yaml_scalar(raw: str) -> str:
    value = raw.strip()
    if value and value[0] in ('"', "'"):
        quote = value[0]
        end = value.find(quote, 1)
        if end != -1:
            return value[1:end].strip()
    if "#" in value:
        value = value.split("#", 1)[0].strip()
    return value


def check_pulumi_esc_spannercg_repo(repo_root: Path) -> list[str]:
    """Validate `SPANNERCG_REPO_ID` in `infra/pulumi/esc/ordinality-dev.yaml` when present."""
    esc_path = repo_root / PULUMI_ESC_DEV_REL_PATH
    if not esc_path.is_file():
        return []

    rel = PULUMI_ESC_DEV_REL_PATH.as_posix()
    repo_id: str | None = None
    for line in esc_path.read_text(encoding="utf-8").splitlines():
        stripped = line.lstrip()
        if not stripped or stripped.startswith("#"):
            continue
        match = SPANNERCG_REPO_ID_RE.match(line)
        if match:
            repo_id = _parse_yaml_scalar(match.group(1))
            break

    if not repo_id:
        return [f"{rel}: missing or empty SPANNERCG_REPO_ID"]
    if repo_id.lower() in RETIRED_SPANNERCG_REPOS:
        return [
            f"{rel}: SPANNERCG_REPO_ID uses retired repository slug {repo_id!r}; "
            f"use {CANONICAL_SPANNERCG_REPO!r}"
        ]
    if repo_id != CANONICAL_SPANNERCG_REPO:
        return [
            f"{rel}: SPANNERCG_REPO_ID must be {CANONICAL_SPANNERCG_REPO!r}, got {repo_id!r}"
        ]
    return []


def run_offline_check(repo_root: Path) -> list[str]:
    """Run offline context-doc drift and snapshot contract checks (no network calls)."""
    errors = check_pulumi_esc_spannercg_repo(repo_root)
    crates = parse_workspace_crates(repo_root)
    doc_hashes = collect_doc_hashes(repo_root)
    fixture_payload = {
        "schema": SNAPSHOT_SCHEMA,
        "collectedAt": "2026-12-21T00:00:00+00:00",
        "repo": DEFAULT_REPO_NAME,
        "git": {
            "branch": "main", "head": "00000000", "head_full": "0" * 40,
            "dirty_count": 0, "dirty_sample": [], "recent_commits": [],
        },
        "crates": crates,
        "docHashes": doc_hashes,
        "ordCli": {
            "available": True,
            "binary": "ord",
            "version": {
                "schema": CLI_SCHEMA, "command": "version", "ok": True,
                "data": {"product": "Ordinality", "binary": "ord", "version": "0.1.0", "package": "pqvcs-cli"},
            },
            "status": {
                "schema": CLI_SCHEMA, "command": "status", "ok": True,
                "data": {
                    "working_copy": "ord-change:0000000000000000", "working_copy_prefix": "ord-chan",
                    "parent": None, "parent_prefix": None, "changes": [], "conflicts": [],
                    "unmaterialized_paths": [], "pending_paths": [], "too_large": [],
                    "rescues": [], "portability_warnings": [], "git": None, "warnings": [],
                },
            },
        },
        "spannercg": {
            "repo": CANONICAL_SPANNERCG_REPO, "project": "ordinality-spannercg",
            "instance": "spannercg-free", "status": "ready",
            "files": 741, "nodes": 39700, "edges": 195000, "references_resolved_pct": 99.2,
        },
    }
    errors.extend(validate_snapshot(fixture_payload, repo_root=repo_root, workspace_crates=crates, doc_hashes=doc_hashes))
    return errors


def build_workspace_map(repo_root: Path) -> dict[str, Any]:
    """Emit workspace member names, crate paths, and local path dependencies offline."""
    return stitch_workspace_map.build_workspace_map(repo_root, parse_crates_fn=parse_workspace_crates)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Build and validate Ordinality Stitch context snapshots and check doc drift.")
    subparsers = parser.add_subparsers(dest="command", required=True)

    check_cmd = subparsers.add_parser("check", help="Run offline context-doc drift and snapshot contract checks.")
    check_cmd.add_argument("--repo-root", type=Path, default=default_repo_root())

    ws_map_cmd = subparsers.add_parser("workspace-map", help="Emit workspace member names, crate paths, and local path dependencies as JSON offline.")
    ws_map_cmd.add_argument("--repo-root", type=Path, default=default_repo_root())
    ws_map_cmd.add_argument("--compact", action="store_true", help="Emit compact single-line JSON with no extra whitespace.")

    build_cmd = subparsers.add_parser("build", help="Build and validate an ordinality.stitch.snapshot.v1 JSON payload.")
    build_cmd.add_argument("--repo-root", type=Path, default=default_repo_root())
    build_cmd.add_argument("--spannercg-json", type=Path, default=None, help="Path to a JSON file containing the spannercg status block.")
    build_cmd.add_argument("--ord-bin", type=str, default=None, help="Path to the ord binary to invoke for version/status JSON.")
    build_cmd.add_argument("--allow-dirty", action="store_true", help="Allow building a snapshot from a dirty working tree.")
    build_cmd.add_argument("--allow-missing-spannercg", action="store_true", help="Allow omitting the spannercg status block (for local debugging only).")
    build_cmd.add_argument(
        "--compact", action="store_true",
        help="Emit compact single-line JSON with no extra whitespace, cap git.recent_commits to 5 entries, and omit directory index sample lists.",
    )
    build_cmd.add_argument(
        "--recent-commits", type=int, default=None,
        help="Maximum number of recent commits to include in git.recent_commits (default: 5 with --compact, 20 otherwise).",
    )
    build_cmd.add_argument("--output", type=Path, default=None, help="Write JSON output to this path instead of stdout.")

    validate_cmd = subparsers.add_parser("validate", help="Validate an existing ordinality.stitch.snapshot.v1 JSON file.")
    validate_cmd.add_argument("snapshot", type=Path)
    validate_cmd.add_argument("--repo-root", type=Path, default=None)
    validate_cmd.add_argument("--allow-dirty", action="store_true")
    validate_cmd.add_argument("--allow-missing-spannercg", action="store_true")

    args = parser.parse_args(argv)

    if args.command == "check":
        errors = run_offline_check(args.repo_root.resolve())
        if errors:
            for err in errors:
                print(f"error: {err}", file=sys.stderr)
            return 1
        print("OK: workspace crates, context docs, and snapshot schema checks passed.")
        return 0

    if args.command == "workspace-map":
        try:
            payload = build_workspace_map(args.repo_root.resolve())
        except ValueError as exc:
            print(f"error: {exc}", file=sys.stderr)
            return 1
        rendered = (
            json.dumps(payload, separators=(",", ":"))
            if args.compact
            else json.dumps(payload, indent=2)
        ) + "\n"
        sys.stdout.write(rendered)
        return 0

    if args.command == "build":
        spannercg_data = json.loads(args.spannercg_json.read_text(encoding="utf-8")) if args.spannercg_json is not None else None
        try:
            payload = build_snapshot(
                args.repo_root.resolve(), spannercg=spannercg_data, ord_bin=args.ord_bin,
                require_clean=not args.allow_dirty, require_spannercg=not args.allow_missing_spannercg,
                compact=args.compact, recent_commits=args.recent_commits,
            )
        except ValueError as exc:
            print(f"error: {exc}", file=sys.stderr)
            return 1
        rendered = (json.dumps(payload, separators=(",", ":")) if args.compact else json.dumps(payload, indent=2)) + "\n"
        if args.output is not None:
            args.output.write_text(rendered, encoding="utf-8")
        else:
            sys.stdout.write(rendered)
        return 0

    if args.command == "validate":
        payload = json.loads(args.snapshot.read_text(encoding="utf-8"))
        repo_root = args.repo_root.resolve() if args.repo_root is not None else None
        errors = validate_snapshot(
            payload, repo_root=repo_root,
            require_clean=not args.allow_dirty, require_spannercg=not args.allow_missing_spannercg,
        )
        if errors:
            for err in errors:
                print(f"error: {err}", file=sys.stderr)
            return 1
        print("OK: snapshot payload is valid.")
        return 0

    return 2


if __name__ == "__main__":
    raise SystemExit(main())
