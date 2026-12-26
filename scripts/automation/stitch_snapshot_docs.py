"""Context documentation drift and crate-coverage checks for `stitch_snapshot`."""

from __future__ import annotations

import hashlib
from pathlib import Path
from typing import TYPE_CHECKING, Any

if TYPE_CHECKING:
    from collections.abc import Callable


def parse_architecture_doc_crates(arch_doc: Path, *, rx: Callable[[str], Any]) -> list[str]:
    """Extract crate names listed under `## Crates` in `docs/agent-context/architecture.md`."""
    arch_crate_re = rx("arch_crate")
    in_crates = False
    crates: list[str] = []
    for line in arch_doc.read_text(encoding="utf-8").splitlines():
        stripped = line.strip()
        if stripped.startswith("## "):
            if in_crates:
                break
            in_crates = stripped == "## Crates"
            continue
        if in_crates:
            match = arch_crate_re.match(line)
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
        hashes[rel] = {"bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest()}
    return hashes


def _expand_braces(pattern: str, *, rx: Callable[[str], Any], max_results: int = 256) -> list[str]:
    """Expand shell-style `{a,b}` brace expressions in a repository path."""
    match = rx("brace_group").search(pattern)
    if not match:
        return [pattern]
    prefix, suffix = pattern[: match.start()], pattern[match.end() :]
    expanded: list[str] = []
    for option in match.group(1).split(","):
        for item in _expand_braces(f"{prefix}{option}{suffix}", rx=rx, max_results=max_results):
            expanded.append(item)
            if len(expanded) >= max_results:
                return expanded
    return expanded


def _is_repo_path_token(token: str, repo_root: Path, repo_path_roots: frozenset[str]) -> bool:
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
    return first_segment in repo_path_roots or (repo_root / first_segment).is_dir()


def _check_context_doc_paths(
    repo_root: Path,
    workspace_crates: list[str] | None,
    *,
    parse_crates_fn: Callable[[Path], list[str]],
    rx: Callable[[str], Any],
    repo_path_roots: frozenset[str],
) -> list[str]:
    """Check relative Markdown links, backticked repo paths, and crate tokens in `docs/agent-context/*.md`."""
    errors: list[str] = []
    context_dir = repo_root / "docs" / "agent-context"
    if not context_dir.is_dir():
        return errors

    crates = workspace_crates if workspace_crates is not None else parse_crates_fn(repo_root)
    crate_set = set(crates)
    md_link_re, inline_code_re, crate_token_re = rx("md_link"), rx("inline_code"), rx("crate_token")

    for md_path in sorted(context_dir.glob("*.md")):
        rel_md = md_path.relative_to(repo_root).as_posix()
        in_fence = False
        for line_no, line in enumerate(md_path.read_text(encoding="utf-8").splitlines(), start=1):
            if line.lstrip().startswith("```"):
                in_fence = not in_fence
                continue
            if in_fence:
                continue
            for match in md_link_re.finditer(line):
                raw_target = match.group(1).strip()
                if not raw_target:
                    continue
                target = raw_target.split()[0].strip("<>")
                if target.startswith(("http://", "https://", "mailto:", "#")):
                    continue
                target_path = target.split("#", 1)[0].split("?", 1)[0]
                if target_path and not (md_path.parent / target_path).resolve().exists():
                    errors.append(f"{rel_md}:{line_no}: broken relative link '{raw_target}' (target does not exist)")
            for match in inline_code_re.finditer(line):
                token = match.group(1).strip()
                if _is_repo_path_token(token, repo_root, repo_path_roots):
                    normalized = token[2:] if token.startswith("./") else token
                    for candidate in _expand_braces(normalized, rx=rx):
                        if "*" in candidate or "?" in candidate:
                            if not any(repo_root.glob(candidate)):
                                errors.append(f"{rel_md}:{line_no}: broken path pattern '{candidate}' (no matching files or directories)")
                        else:
                            target = repo_root / candidate.rstrip("/")
                            if not (target.is_dir() if candidate.endswith("/") else target.exists()):
                                errors.append(f"{rel_md}:{line_no}: missing repository path '{candidate}'")
                    continue
                if crate_token_re.match(token):
                    candidate = token.rstrip("/")
                    if "*" in candidate or "?" in candidate:
                        import fnmatch

                        if not any(fnmatch.fnmatchcase(crate, candidate) for crate in crates):
                            errors.append(f"{rel_md}:{line_no}: unknown workspace crate pattern '{candidate}' (matches no workspace crates)")
                    elif candidate not in crate_set:
                        errors.append(f"{rel_md}:{line_no}: unknown workspace crate '{candidate}'")
    return errors


def _extract_at_includes(path: Path, *, rx: Callable[[str], Any]) -> list[tuple[int, str]]:
    """Extract normalized `@`-include targets outside fenced and inline code."""
    inline_code_re, at_include_re = rx("inline_code"), rx("at_include")
    includes: list[tuple[int, str]] = []
    in_fence = False
    for line_no, line in enumerate(path.read_text(encoding="utf-8").splitlines(), start=1):
        if line.lstrip().startswith("```"):
            in_fence = not in_fence
            continue
        if in_fence:
            continue
        for match in at_include_re.finditer(inline_code_re.sub("", line)):
            raw_target = match.group(1)
            includes.append((line_no, raw_target[2:] if raw_target.startswith("./") else raw_target))
    return includes


def _check_duplicate_agent_includes(repo_root: Path, *, rx: Callable[[str], Any]) -> list[str]:
    """Detect duplicate `@`-includes within or across `CLAUDE.md` and `AGENTS.md`."""
    errors: list[str] = []
    seen_by_file: dict[str, dict[str, int]] = {}
    for rel_name in ("CLAUDE.md", "AGENTS.md"):
        doc_path = repo_root / rel_name
        if not doc_path.is_file():
            continue
        seen: dict[str, int] = {}
        for line_no, target in _extract_at_includes(doc_path, rx=rx):
            if target in seen:
                errors.append(f"duplicate @-include '{target}' in {rel_name}:{line_no} (already included at {rel_name}:{seen[target]})")
            else:
                seen[target] = line_no
        seen_by_file[rel_name] = seen
    claude_includes, agents_includes = seen_by_file.get("CLAUDE.md", {}), seen_by_file.get("AGENTS.md", {})
    for target in sorted(set(claude_includes) & set(agents_includes)):
        errors.append(f"duplicate @-include '{target}' across CLAUDE.md:{claude_includes[target]} and AGENTS.md:{agents_includes[target]}")
    return errors


def check_context_doc_drift(
    repo_root: Path,
    expected_hashes: dict[str, dict[str, Any]] | None = None,
    *,
    workspace_crates: list[str] | None = None,
    actual_hashes: dict[str, dict[str, Any]] | None = None,
    parse_crates_fn: Callable[[Path], list[str]],
    rx: Callable[[str], Any],
    repo_path_roots: frozenset[str],
) -> list[str]:
    """Verify `docs/agent-context/architecture.md` crate coverage, doc links/paths, and hashes."""
    errors: list[str] = []
    if workspace_crates is None:
        workspace_crates = parse_crates_fn(repo_root)
    arch_doc = repo_root / "docs" / "agent-context" / "architecture.md"
    if not arch_doc.is_file():
        errors.append("missing docs/agent-context/architecture.md")
    else:
        doc_crates = parse_architecture_doc_crates(arch_doc, rx=rx)
        missing = sorted(set(workspace_crates) - set(doc_crates))
        extra = sorted(set(doc_crates) - set(workspace_crates))
        if missing:
            errors.append("docs/agent-context/architecture.md is missing workspace crates: " + ", ".join(missing))
        if extra:
            errors.append("docs/agent-context/architecture.md lists unknown crates not in Cargo.toml: " + ", ".join(extra))
    errors.extend(
        _check_context_doc_paths(
            repo_root,
            workspace_crates=workspace_crates,
            parse_crates_fn=parse_crates_fn,
            rx=rx,
            repo_path_roots=repo_path_roots,
        )
    )
    errors.extend(_check_duplicate_agent_includes(repo_root, rx=rx))
    if actual_hashes is None:
        actual_hashes = collect_doc_hashes(repo_root)
    if "AGENTS.md" not in actual_hashes:
        errors.append("missing AGENTS.md")
    if not any(path.startswith("docs/agent-context/") for path in actual_hashes):
        errors.append("missing docs/agent-context/ files")
    if expected_hashes is not None:
        if not isinstance(expected_hashes, dict):
            return [*errors, "docHashes must be an object mapping relative paths to byte/sha256"]
        expected_paths, actual_paths = set(expected_hashes), set(actual_hashes)
        errors.extend(f"context doc drift: expected {p} is missing from checkout" for p in sorted(expected_paths - actual_paths))
        errors.extend(f"context doc drift: {p} is missing from snapshot docHashes" for p in sorted(actual_paths - expected_paths))
        for rel in sorted(expected_paths & actual_paths):
            exp, act = expected_hashes[rel], actual_hashes[rel]
            if not isinstance(exp, dict):
                errors.append(f"context doc drift: invalid hash entry for {rel}")
            elif exp.get("bytes") != act["bytes"] or exp.get("sha256") != act["sha256"]:
                errors.append(
                    f"context doc drift in {rel}: snapshot has bytes={exp.get('bytes')} "
                    f"sha256={exp.get('sha256')}, checkout has bytes={act['bytes']} sha256={act['sha256']}"
                )
    return errors
