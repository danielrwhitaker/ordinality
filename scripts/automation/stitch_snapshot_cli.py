"""CLI argument parsing helpers for `scripts/automation/stitch_snapshot.py`.

Kept in a dedicated submodule so `stitch_snapshot.py` stays under the
repository's 1000-line file-size ratchet while deferring `argparse` and
`typing` imports on the fast path.
"""

from __future__ import annotations

from pathlib import Path

TYPE_CHECKING = False
if TYPE_CHECKING:
    from typing import Any


class _ParsedArgs:
    def __init__(self, **kwargs: Any) -> None:
        self.__dict__.update(kwargs)


def fast_parse_args(argv: list[str], default_root: Path) -> _ParsedArgs | None:
    if not argv or any(tok in ("-h", "--help", "--") for tok in argv):
        return None
    cmd, rest = argv[0], argv[1:]
    specs: dict[str, tuple[dict[str, Any], dict[str, tuple[str, Any]], dict[str, str], str | None]] = {
        "check": ({"command": "check", "repo_root": default_root}, {"--repo-root": ("repo_root", Path)}, {}, None),
        "workspace-map": ({"command": "workspace-map", "repo_root": default_root, "compact": False}, {"--repo-root": ("repo_root", Path)}, {"--compact": "compact"}, None),
        "build": (
            {"command": "build", "repo_root": default_root, "spannercg_json": None, "ord_bin": None,
             "allow_dirty": False, "allow_missing_spannercg": False, "compact": False, "recent_commits": None, "output": None},
            {"--repo-root": ("repo_root", Path), "--spannercg-json": ("spannercg_json", Path),
             "--ord-bin": ("ord_bin", str), "--recent-commits": ("recent_commits", int), "--output": ("output", Path)},
            {"--allow-dirty": "allow_dirty", "--allow-missing-spannercg": "allow_missing_spannercg", "--compact": "compact"},
            None,
        ),
        "validate": (
            {"command": "validate", "snapshot": None, "repo_root": None, "allow_dirty": False, "allow_missing_spannercg": False},
            {"--repo-root": ("repo_root", Path)},
            {"--allow-dirty": "allow_dirty", "--allow-missing-spannercg": "allow_missing_spannercg"},
            "snapshot",
        ),
    }
    if cmd not in specs:
        return None
    ns, val_flags, bool_flags, pos_key = specs[cmd]
    idx = 0
    while idx < len(rest):
        tok = rest[idx]
        if tok in bool_flags:
            ns[bool_flags[tok]] = True
            idx += 1
        elif "=" in tok and tok.startswith("--"):
            flag, raw_val = tok.split("=", 1)
            if flag not in val_flags:
                return None
            dest, conv = val_flags[flag]
            try:
                ns[dest] = conv(raw_val)
            except ValueError:
                return None
            idx += 1
        elif tok in val_flags:
            if idx + 1 >= len(rest):
                return None
            dest, conv = val_flags[tok]
            try:
                ns[dest] = conv(rest[idx + 1])
            except ValueError:
                return None
            idx += 2
        elif not tok.startswith("-") and pos_key is not None and ns[pos_key] is None:
            ns[pos_key] = Path(tok)
            idx += 1
        else:
            return None
    return None if pos_key is not None and ns[pos_key] is None else _ParsedArgs(**ns)


def parse_args_argparse(argv: list[str] | None, default_root: Path) -> Any:
    import argparse

    parser = argparse.ArgumentParser(description="Build and validate Ordinality Stitch context snapshots and check doc drift.")
    subparsers = parser.add_subparsers(dest="command", required=True)
    check_cmd = subparsers.add_parser("check", help="Run offline context-doc drift and snapshot contract checks.")
    check_cmd.add_argument("--repo-root", type=Path, default=default_root)
    ws_map_cmd = subparsers.add_parser("workspace-map", help="Emit workspace member names, crate paths, and local path dependencies as JSON offline.")
    ws_map_cmd.add_argument("--repo-root", type=Path, default=default_root)
    ws_map_cmd.add_argument("--compact", action="store_true", help="Emit compact single-line JSON with no extra whitespace.")
    build_cmd = subparsers.add_parser("build", help="Build and validate an ordinality.stitch.snapshot.v1 JSON payload.")
    build_cmd.add_argument("--repo-root", type=Path, default=default_root)
    build_cmd.add_argument("--spannercg-json", type=Path, default=None, help="Path to a JSON file containing the spannercg status block.")
    build_cmd.add_argument("--ord-bin", type=str, default=None, help="Path to the ord binary to invoke for version/status JSON.")
    build_cmd.add_argument("--allow-dirty", action="store_true", help="Allow building a snapshot from a dirty working tree.")
    build_cmd.add_argument("--allow-missing-spannercg", action="store_true", help="Allow omitting the spannercg status block (for local debugging only).")
    build_cmd.add_argument("--compact", action="store_true", help="Emit compact single-line JSON with no extra whitespace, cap git.recent_commits to 5 entries, and omit directory index sample lists.")
    build_cmd.add_argument("--recent-commits", type=int, default=None, help="Maximum number of recent commits to include in git.recent_commits (default: 5 with --compact, 20 otherwise).")
    build_cmd.add_argument("--output", type=Path, default=None, help="Write JSON output to this path instead of stdout.")
    validate_cmd = subparsers.add_parser("validate", help="Validate an existing ordinality.stitch.snapshot.v1 JSON file.")
    validate_cmd.add_argument("snapshot", type=Path)
    validate_cmd.add_argument("--repo-root", type=Path, default=None)
    validate_cmd.add_argument("--allow-dirty", action="store_true")
    validate_cmd.add_argument("--allow-missing-spannercg", action="store_true")
    return parser.parse_args(argv)
