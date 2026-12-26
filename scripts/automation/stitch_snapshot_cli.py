"""Cold-path CLI argparse fallback and offline check fixture helpers for stitch_snapshot."""

from __future__ import annotations

import argparse
from pathlib import Path
from typing import Any, Callable


def build_offline_check_fixture(
    crates: list[str],
    doc_hashes: dict[str, dict[str, Any]],
    *,
    snapshot_schema: str,
    default_repo_name: str,
    cli_schema: str,
    canonical_spannercg_repo: str,
) -> dict[str, Any]:
    """Build the synthetic snapshot payload used by `run_offline_check`."""
    return {
        "schema": snapshot_schema,
        "collectedAt": "2026-12-21T00:00:00+00:00",
        "repo": default_repo_name,
        "git": {
            "branch": "main",
            "head": "00000000",
            "head_full": "0" * 40,
            "dirty_count": 0,
            "dirty_sample": [],
            "recent_commits": [],
        },
        "crates": crates,
        "docHashes": doc_hashes,
        "ordCli": {
            "available": True,
            "binary": "ord",
            "version": {
                "schema": cli_schema,
                "command": "version",
                "ok": True,
                "data": {
                    "product": "Ordinality",
                    "binary": "ord",
                    "version": "0.1.0",
                    "package": "pqvcs-cli",
                },
            },
            "status": {
                "schema": cli_schema,
                "command": "status",
                "ok": True,
                "data": {
                    "working_copy": "ord-change:0000000000000000",
                    "working_copy_prefix": "ord-chan",
                    "parent": None,
                    "parent_prefix": None,
                    "changes": [],
                    "conflicts": [],
                    "unmaterialized_paths": [],
                    "pending_paths": [],
                    "too_large": [],
                    "rescues": [],
                    "portability_warnings": [],
                    "git": None,
                    "warnings": [],
                },
            },
        },
        "spannercg": {
            "repo": canonical_spannercg_repo,
            "project": "ordinality-spannercg",
            "instance": "spannercg-free",
            "status": "ready",
            "files": 741,
            "nodes": 39700,
            "edges": 195000,
            "references_resolved_pct": 99.2,
        },
    }


def parse_args_argparse(
    argv: list[str] | None,
    *,
    default_repo_root_fn: Callable[[], Path],
) -> Any:
    """Fallback argparse CLI parser for help output and edge-case invocations."""
    parser = argparse.ArgumentParser(
        description="Build and validate Ordinality Stitch context snapshots and check doc drift."
    )
    subparsers = parser.add_subparsers(dest="command", required=True)
    check_cmd = subparsers.add_parser(
        "check", help="Run offline context-doc drift and snapshot contract checks."
    )
    check_cmd.add_argument("--repo-root", type=Path, default=default_repo_root_fn())
    ws_map_cmd = subparsers.add_parser(
        "workspace-map",
        help="Emit workspace member names, crate paths, and local path dependencies as JSON offline.",
    )
    ws_map_cmd.add_argument("--repo-root", type=Path, default=default_repo_root_fn())
    ws_map_cmd.add_argument(
        "--compact",
        action="store_true",
        help="Emit compact single-line JSON with no extra whitespace.",
    )
    build_cmd = subparsers.add_parser(
        "build", help="Build and validate an ordinality.stitch.snapshot.v1 JSON payload."
    )
    build_cmd.add_argument("--repo-root", type=Path, default=default_repo_root_fn())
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
