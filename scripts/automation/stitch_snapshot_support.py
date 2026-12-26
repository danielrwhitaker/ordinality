"""Support helpers for `scripts/automation/stitch_snapshot.py`."""

from __future__ import annotations

import argparse
from pathlib import Path
from typing import Any, Callable


def parse_yaml_scalar(raw: str) -> str:
    value = raw.strip()
    if value and value[0] in ('"', "'"):
        quote = value[0]
        end = value.find(quote, 1)
        if end != -1:
            return value[1:end].strip()
    if "#" in value:
        value = value.split("#", 1)[0].strip()
    return value


def check_pulumi_esc_spannercg_repo(
    repo_root: Path,
    *,
    esc_rel_path: Path,
    spannercg_re: Any,
    canonical_repo: str,
    retired_repos: frozenset[str],
) -> list[str]:
    """Validate `SPANNERCG_REPO_ID` in `infra/pulumi/esc/ordinality-dev.yaml` when present."""
    esc_path = repo_root / esc_rel_path
    if not esc_path.is_file():
        return []
    rel, repo_id = esc_rel_path.as_posix(), None
    for line in esc_path.read_text(encoding="utf-8").splitlines():
        stripped = line.lstrip()
        if stripped and not stripped.startswith("#"):
            match = spannercg_re.match(line)
            if match:
                repo_id = parse_yaml_scalar(match.group(1))
                break
    if not repo_id:
        return [f"{rel}: missing or empty SPANNERCG_REPO_ID"]
    if repo_id.lower() in retired_repos:
        return [
            f"{rel}: SPANNERCG_REPO_ID uses retired repository slug {repo_id!r}; use {canonical_repo!r}"
        ]
    if repo_id != canonical_repo:
        return [f"{rel}: SPANNERCG_REPO_ID must be {canonical_repo!r}, got {repo_id!r}"]
    return []


def parse_args_argparse(
    argv: list[str] | None, *, default_repo_root: Callable[[], Path]
) -> Any:
    parser = argparse.ArgumentParser(
        description="Build and validate Ordinality Stitch context snapshots and check doc drift."
    )
    subparsers = parser.add_subparsers(dest="command", required=True)
    check_cmd = subparsers.add_parser(
        "check", help="Run offline context-doc drift and snapshot contract checks."
    )
    check_cmd.add_argument("--repo-root", type=Path, default=default_repo_root())
    ws_map_cmd = subparsers.add_parser(
        "workspace-map",
        help="Emit workspace member names, crate paths, and local path dependencies as JSON offline.",
    )
    ws_map_cmd.add_argument("--repo-root", type=Path, default=default_repo_root())
    ws_map_cmd.add_argument(
        "--compact",
        action="store_true",
        help="Emit compact single-line JSON with no extra whitespace.",
    )
    build_cmd = subparsers.add_parser(
        "build", help="Build and validate an ordinality.stitch.snapshot.v1 JSON payload."
    )
    build_cmd.add_argument("--repo-root", type=Path, default=default_repo_root())
    build_cmd.add_argument(
        "--spannercg-json",
        type=Path,
        default=None,
        help="Path to a JSON file containing the spannercg status block.",
    )
    build_cmd.add_argument(
        "--ord-bin",
        type=str,
        default=None,
        help="Path to the ord binary to invoke for version/status JSON.",
    )
    build_cmd.add_argument(
        "--allow-dirty",
        action="store_true",
        help="Allow building a snapshot from a dirty working tree.",
    )
    build_cmd.add_argument(
        "--allow-missing-spannercg",
        action="store_true",
        help="Allow omitting the spannercg status block (for local debugging only).",
    )
    build_cmd.add_argument(
        "--compact",
        action="store_true",
        help="Emit compact single-line JSON with no extra whitespace, cap git.recent_commits to 5 entries, and omit directory index sample lists.",
    )
    build_cmd.add_argument(
        "--recent-commits",
        type=int,
        default=None,
        help="Maximum number of recent commits to include in git.recent_commits (default: 5 with --compact, 20 otherwise).",
    )
    build_cmd.add_argument(
        "--output",
        type=Path,
        default=None,
        help="Write JSON output to this path instead of stdout.",
    )
    validate_cmd = subparsers.add_parser(
        "validate", help="Validate an existing ordinality.stitch.snapshot.v1 JSON file."
    )
    validate_cmd.add_argument("snapshot", type=Path)
    validate_cmd.add_argument("--repo-root", type=Path, default=None)
    validate_cmd.add_argument("--allow-dirty", action="store_true")
    validate_cmd.add_argument("--allow-missing-spannercg", action="store_true")
    return parser.parse_args(argv)
