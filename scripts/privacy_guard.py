#!/usr/bin/env python3
"""Scan repository paths, file contents, and Git commit author emails for
privacy and hygiene violations.

Modes:
    python3 scripts/privacy-guard.py
        Default local mode: scans tracked files in HEAD and local commits in
        `origin/main..HEAD` (falling back to `HEAD` when `origin/main` does not
        exist).

    python3 scripts/privacy-guard.py --staged
        Staged mode (for `.githooks/pre-commit`): scans staged paths, staged
        blob contents from the active Git index (preserving `GIT_INDEX_FILE`),
        and the effective local Git author email.

    python3 scripts/privacy-guard.py [--diff-only] --rev-range <range> [--rev-range <range> ...]
        Commit-range mode (for `.githooks/pre-push` and CI): scans tracked
        files in HEAD (or only files changed in explicit `--rev-range`
        arguments when `--diff-only` is passed, falling back to all tracked
        files if no explicit range is provided or any range fails to resolve)
        and every commit author email in the specified range(s).
        When `--rev-range` is omitted, `GITHUB_BASE_REF` (`origin/<base>..HEAD`)
        and `GITHUB_EVENT_BEFORE` (`<before>..HEAD` when valid ancestor, else
        `HEAD`) are honored automatically.
"""

from __future__ import annotations

import argparse
import os
import posixpath
import re
import sys
from pathlib import Path
from typing import Mapping

try:
    from scripts.guard_git import (
        git_run,
        list_staged_files,
        read_staged_blob,
        resolve_repo_root,
    )
except ModuleNotFoundError:
    from guard_git import (
        git_run,
        list_staged_files,
        read_staged_blob,
        resolve_repo_root,
    )

SELF_PATH = "scripts/privacy-guard.py"
SELF_PATHS = frozenset({SELF_PATH, "scripts/privacy_guard.py"})
FORBIDDEN_PREFIXES = (".kiro/", "docs/research/pre-m4/")
ALLOWED_ENV_BASENAMES = frozenset({".env.example", ".env.template"})
HOME_RE = re.compile(r"(?:/home/|/Users/|[A-Za-z]:\\Users\\)([A-Za-z0-9._-]+)")
GMAIL_RE = re.compile(r"[A-Za-z0-9._%+-]+@gmail\.com", re.IGNORECASE)
SAFE_USERS = frozenset(
    {
        "runner",
        "user",
        "alice",
        "bob",
        "example",
        "test",
        "ubuntu",
        "nobody",
        "root",
        "admin",
        "dev",
        "alex",
        "u",
        "jos",
    }
)
EMAIL_IN_IDENT_RE = re.compile(r"<([^>]*)>")
MAX_REPORTED_ERRORS = 50


def is_zero_oid(oid: str) -> bool:
    return bool(oid) and set(oid) == {"0"}


def is_allowed_author_email(email: str) -> bool:
    normalized = email.strip().lower()
    if not normalized:
        return False
    return (
        normalized.endswith("@users.noreply.github.com")
        or normalized.endswith("@github.com")
        or "mergify" in normalized
        or "[bot]" in normalized
    )


def check_path(rel_path: str) -> list[str]:
    errors: list[str] = []
    if rel_path.startswith(FORBIDDEN_PREFIXES):
        errors.append(f"forbidden internal path: {rel_path}")
    base = posixpath.basename(rel_path)
    if (base == ".env" or base.startswith(".env.")) and base not in ALLOWED_ENV_BASENAMES:
        errors.append(f"forbidden env file: {rel_path}")
    return errors


def check_content(rel_path: str, raw: bytes) -> list[str]:
    if rel_path in SELF_PATHS:
        return []
    if b"\x00" in raw[:8192]:
        return []
    has_home = b"/home/" in raw or b"/Users/" in raw or b":\\Users\\" in raw
    has_gmail = b"@" in raw and b"@gmail.com" in raw.lower()
    if not has_home and not has_gmail:
        return []
    text = raw.decode("utf-8", errors="ignore")
    errors: list[str] = []
    if has_home:
        for match in HOME_RE.finditer(text):
            if match.group(1).lower() not in SAFE_USERS:
                errors.append(f"local home path in {rel_path}: {match.group(0)}")
    if has_gmail:
        for match in GMAIL_RE.finditer(text):
            errors.append(f"personal gmail in {rel_path}: {match.group(0)}")
    return errors


def resolve_staged_author_email(
    repo_root: Path,
    env: Mapping[str, str] | None = None,
) -> str:
    active_env = os.environ if env is None else env
    ident_proc = git_run(["var", "GIT_AUTHOR_IDENT"], cwd=repo_root, check=False)
    if ident_proc.returncode == 0:
        ident = ident_proc.stdout.decode("utf-8", errors="replace").strip()
        match = EMAIL_IN_IDENT_RE.search(ident)
        if match and match.group(1).strip():
            return match.group(1).strip()

    env_email = active_env.get("GIT_AUTHOR_EMAIL", "").strip()
    if env_email:
        return env_email

    cfg_proc = git_run(["config", "user.email"], cwd=repo_root, check=False)
    if cfg_proc.returncode == 0:
        return cfg_proc.stdout.decode("utf-8", errors="replace").strip()
    return ""


def list_tracked_files(repo_root: Path) -> list[str]:
    proc = git_run(
        ["ls-tree", "-r", "-z", "--name-only", "HEAD"],
        cwd=repo_root,
        check=False,
    )
    if proc.returncode != 0:
        return []
    raw = proc.stdout.decode("utf-8", errors="surrogateescape")
    return [entry for entry in raw.split("\x00") if entry]


def resolve_range_tip(repo_root: Path, rev_range: str) -> str | None:
    if not rev_range or rev_range.startswith("-"):
        return None
    if "..." in rev_range:
        left, right = rev_range.split("...", 1)
    elif ".." in rev_range:
        left, right = rev_range.split("..", 1)
    else:
        return None
    if not left.strip():
        return None
    tip = right.strip() or "HEAD"
    proc = git_run(
        ["rev-parse", "--verify", "--quiet", f"{tip}^{{commit}}"],
        cwd=repo_root,
        check=False,
    )
    if proc.returncode != 0:
        return None
    resolved = proc.stdout.decode("utf-8", errors="replace").strip()
    return resolved or None


def collect_diff_targets(
    repo_root: Path,
    explicit_ranges: list[str],
) -> list[tuple[str, str]] | None:
    if not explicit_ranges:
        return None
    targets: list[tuple[str, str]] = []
    seen: set[tuple[str, str]] = set()
    for rev_range in explicit_ranges:
        tip_sha = resolve_range_tip(repo_root, rev_range)
        if tip_sha is None:
            return None
        proc = git_run(
            ["diff", "--name-only", "-z", "--diff-filter=ACMR", rev_range, "--"],
            cwd=repo_root,
            check=False,
        )
        if proc.returncode != 0:
            return None
        raw = proc.stdout.decode("utf-8", errors="surrogateescape")
        for rel_path in raw.split("\x00"):
            if not rel_path:
                continue
            key = (tip_sha, rel_path)
            if key not in seen:
                seen.add(key)
                targets.append(key)
    return targets


def read_commit_blob(repo_root: Path, rev: str, rel_path: str) -> bytes | None:
    proc = git_run(["show", f"{rev}:{rel_path}"], cwd=repo_root, check=False)
    if proc.returncode != 0:
        return None
    return proc.stdout


def is_valid_before_ancestor(repo_root: Path, before: str) -> bool:
    if not before or is_zero_oid(before):
        return False
    if git_run(["cat-file", "-e", f"{before}^{{commit}}"], cwd=repo_root, check=False).returncode != 0:
        return False
    if git_run(["merge-base", "--is-ancestor", before, "HEAD"], cwd=repo_root, check=False).returncode != 0:
        return False
    before_sha = git_run(["rev-parse", before], cwd=repo_root, check=False)
    head_sha = git_run(["rev-parse", "HEAD"], cwd=repo_root, check=False)
    if before_sha.returncode != 0 or head_sha.returncode != 0:
        return False
    return before_sha.stdout.strip() != head_sha.stdout.strip()


def resolve_commit_ranges(
    repo_root: Path,
    explicit_ranges: list[str],
    env: Mapping[str, str] | None = None,
) -> list[str | None]:
    if explicit_ranges:
        return list(explicit_ranges)

    active_env = os.environ if env is None else env
    base_ref = active_env.get("GITHUB_BASE_REF", "").strip()
    if base_ref:
        return [f"origin/{base_ref}..HEAD"]

    event_before = active_env.get("GITHUB_EVENT_BEFORE", "").strip()
    if event_before:
        if is_valid_before_ancestor(repo_root, event_before):
            return [f"{event_before}..HEAD"]
        return [None]

    origin_main = git_run(
        ["rev-parse", "--verify", "--quiet", "origin/main"],
        cwd=repo_root,
        check=False,
    )
    if origin_main.returncode == 0:
        return ["origin/main..HEAD"]
    return [None]


def collect_commit_authors(
    repo_root: Path,
    rev_range: str | None,
) -> list[tuple[str, str]]:
    if rev_range is None:
        proc = git_run(
            ["log", "-n", "1", "HEAD", "--format=%h %ae"],
            cwd=repo_root,
            check=False,
        )
    else:
        proc = git_run(
            ["log", rev_range, "--format=%h %ae"],
            cwd=repo_root,
            check=False,
        )
        if proc.returncode != 0:
            proc = git_run(
                ["log", "-n", "1", "HEAD", "--format=%h %ae"],
                cwd=repo_root,
                check=False,
            )

    if proc.returncode != 0:
        return []

    authors: list[tuple[str, str]] = []
    for line in proc.stdout.decode("utf-8", errors="replace").splitlines():
        parts = line.split(" ", 1)
        if len(parts) == 2:
            authors.append((parts[0], parts[1]))
    return authors


def run_staged(
    repo_root: Path,
    env: Mapping[str, str] | None = None,
) -> tuple[int, list[str]]:
    errors: list[str] = []
    files = list_staged_files(repo_root)
    for rel_path in files:
        errors.extend(check_path(rel_path))
    for rel_path in files:
        if rel_path in SELF_PATHS:
            continue
        raw = read_staged_blob(repo_root, rel_path)
        if raw is None:
            continue
        errors.extend(check_content(rel_path, raw))

    author_email = resolve_staged_author_email(repo_root, env=env)
    if not is_allowed_author_email(author_email):
        display_email = author_email.lower() if author_email else "<unset>"
        errors.append(f"non-noreply git author email: {display_email}")

    return len(files), errors


def run_tracked(
    repo_root: Path,
    explicit_ranges: list[str],
    env: Mapping[str, str] | None = None,
    diff_only: bool = False,
) -> tuple[int, list[str]]:
    errors: list[str] = []
    diff_targets = collect_diff_targets(repo_root, explicit_ranges) if diff_only else None
    if diff_targets is not None:
        checked_paths: set[str] = set()
        for _, rel_path in diff_targets:
            if rel_path in checked_paths:
                continue
            checked_paths.add(rel_path)
            errors.extend(check_path(rel_path))
        for tip_sha, rel_path in diff_targets:
            if rel_path in SELF_PATHS:
                continue
            raw = read_commit_blob(repo_root, tip_sha, rel_path)
            if raw is None:
                continue
            errors.extend(check_content(rel_path, raw))
        checked_count = len(diff_targets)
    else:
        files = list_tracked_files(repo_root)
        for rel_path in files:
            errors.extend(check_path(rel_path))
        for rel_path in files:
            if rel_path in SELF_PATHS:
                continue
            try:
                raw = (repo_root / rel_path).read_bytes()
            except OSError:
                continue
            errors.extend(check_content(rel_path, raw))
        checked_count = len(files)

    seen_commits: set[str] = set()
    for rev_range in resolve_commit_ranges(repo_root, explicit_ranges, env=env):
        for sha, email in collect_commit_authors(repo_root, rev_range):
            if sha in seen_commits:
                continue
            seen_commits.add(sha)
            normalized = email.lower()
            if not is_allowed_author_email(normalized):
                errors.append(f"non-noreply commit author on {sha}: {normalized}")

    return checked_count, errors


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Check tracked or staged files and commit author emails for privacy/hygiene violations."
    )
    parser.add_argument(
        "--staged",
        action="store_true",
        help="Inspect staged index paths, staged blob contents, and effective local Git author email.",
    )
    parser.add_argument(
        "--rev-range",
        action="append",
        default=[],
        metavar="RANGE",
        help="Git revision range to check commit author emails (may be specified multiple times).",
    )
    parser.add_argument(
        "--diff-only",
        action="store_true",
        help="Scan only files changed in explicit --rev-range arguments (falls back to all tracked files if no range is given or any range fails to resolve).",
    )
    args = parser.parse_args(argv)
    if args.staged and args.rev_range:
        parser.error("--staged cannot be combined with --rev-range")
    if args.staged and args.diff_only:
        parser.error("--staged cannot be combined with --diff-only")
    return args


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv)
    repo_root = resolve_repo_root()

    if args.staged:
        checked_count, errors = run_staged(repo_root)
        scope_label = "staged"
    else:
        checked_count, errors = run_tracked(
            repo_root,
            args.rev_range,
            diff_only=args.diff_only,
        )
        scope_label = "tracked"

    if errors:
        for err in errors[:MAX_REPORTED_ERRORS]:
            print(f"ERROR: {err}", file=sys.stderr)
        return 1

    print(f"Privacy guard passed ({checked_count} {scope_label} files checked).")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
