"""Offline Cargo workspace-map generator for zero-download orientation.

Parses root `Cargo.toml` and member `crates/*/Cargo.toml` manifests using Python
stdlib `tomllib` (no `cargo` or `rustup` subprocess calls) and fails closed if
workspace members or local path dependencies live outside `crates/`.
"""

from __future__ import annotations

from collections.abc import Callable
from pathlib import Path
from typing import Any

try:
    import tomllib
except ModuleNotFoundError:  # pragma: no cover - Python < 3.11 fallback
    tomllib = None  # type: ignore[assignment]

WORKSPACE_MAP_SCHEMA = "ordinality.workspace-map.v1"
_GLOB_CHARS = frozenset({"*", "?", "[", "]"})
_DEP_TABLE_KEYS: tuple[tuple[str, str], ...] = (
    ("dependencies", "dependencies"),
    ("dev-dependencies", "devDependencies"),
    ("build-dependencies", "buildDependencies"),
)


def _load_toml(path: Path) -> dict[str, Any]:
    if tomllib is None:  # pragma: no cover - Python < 3.11 fallback
        raise ValueError("Python 3.11+ tomllib is required for workspace-map")
    if not path.is_file():
        raise ValueError(f"missing Cargo manifest: {path}")
    try:
        parsed = tomllib.loads(path.read_text(encoding="utf-8"))
    except tomllib.TOMLDecodeError as exc:
        raise ValueError(f"invalid TOML in {path}: {exc}") from exc
    if not isinstance(parsed, dict):
        raise ValueError(f"expected TOML table in {path}")
    return parsed


def _normalize_crates_member(raw_member: Any, repo_root: Path) -> str:
    if not isinstance(raw_member, str) or not raw_member.strip():
        raise ValueError(f"invalid workspace member entry: {raw_member!r}")
    normalized = raw_member.strip().replace("\\", "/")
    while normalized.startswith("./"):
        normalized = normalized[2:]
    normalized = normalized.rstrip("/")
    if not normalized or normalized.startswith("/") or any(ch in normalized for ch in _GLOB_CHARS):
        raise ValueError(
            f"workspace member {raw_member!r} must be an explicit path under 'crates/'"
        )
    parts = normalized.split("/")
    if len(parts) != 2 or parts[0] != "crates" or parts[1] in ("", ".", ".."):
        raise ValueError(
            f"workspace member {raw_member!r} is outside 'crates/' (expected 'crates/<name>')"
        )
    resolved_crates = (repo_root / "crates").resolve()
    resolved_member = (repo_root / normalized).resolve()
    try:
        rel_inside_crates = resolved_member.relative_to(resolved_crates)
    except ValueError as exc:
        raise ValueError(
            f"workspace member {raw_member!r} resolves outside 'crates/'"
        ) from exc
    if len(rel_inside_crates.parts) != 1:
        raise ValueError(
            f"workspace member {raw_member!r} resolves outside direct 'crates/<name>' layout"
        )
    return normalized


def _resolve_local_dep(
    raw_path: Any,
    base_dir: Path,
    resolved_root: Path,
    member_dir_to_pkg: dict[str, str],
    *,
    context: str,
    dep_key: str,
    expected_pkg: str | None = None,
) -> str:
    if not isinstance(raw_path, str) or not raw_path.strip():
        raise ValueError(f"{context}: dependency {dep_key!r} has invalid empty path {raw_path!r}")
    resolved_target = (base_dir / raw_path).resolve()
    try:
        rel_posix = resolved_target.relative_to(resolved_root).as_posix()
    except ValueError as exc:
        raise ValueError(
            f"{context}: local path dependency {dep_key!r} ({raw_path!r}) "
            f"resolves outside repository 'crates/' workspace members"
        ) from exc
    pkg_name = member_dir_to_pkg.get(rel_posix)
    if pkg_name is None:
        raise ValueError(
            f"{context}: local path dependency {dep_key!r} ({raw_path!r} -> {rel_posix!r}) "
            f"is outside workspace 'crates/' members"
        )
    if expected_pkg is not None and expected_pkg != pkg_name:
        raise ValueError(
            f"{context}: local path dependency {dep_key!r} declares package {expected_pkg!r}, "
            f"but {rel_posix!r} is {pkg_name!r}"
        )
    return pkg_name


def _collect_dep_tables(manifest: dict[str, Any], table_key: str) -> list[dict[str, Any]]:
    tables: list[dict[str, Any]] = []
    top = manifest.get(table_key)
    if isinstance(top, dict):
        tables.append(top)
    target_section = manifest.get("target")
    if isinstance(target_section, dict):
        for target_cfg in target_section.values():
            if isinstance(target_cfg, dict):
                target_tbl = target_cfg.get(table_key)
                if isinstance(target_tbl, dict):
                    tables.append(target_tbl)
    return tables


def build_workspace_map(
    repo_root: Path,
    *,
    parse_crates_fn: Callable[[Path], list[str]],
) -> dict[str, Any]:
    """Build an offline JSON-serializable map of workspace crates and local path dependencies."""
    resolved_root = repo_root.resolve()
    root_manifest = _load_toml(resolved_root / "Cargo.toml")
    workspace = root_manifest.get("workspace")
    if not isinstance(workspace, dict):
        raise ValueError("Cargo.toml missing [workspace] table")
    raw_members = workspace.get("members")
    if not isinstance(raw_members, list) or not raw_members:
        raise ValueError("Cargo.toml missing or empty [workspace].members array")
    ws_deps = workspace.get("dependencies", {})
    if not isinstance(ws_deps, dict):
        raise ValueError("Cargo.toml [workspace].dependencies must be a table")

    member_dir_to_pkg: dict[str, str] = {}
    pkg_to_member_dir: dict[str, str] = {}
    manifests: dict[str, tuple[str, Path, dict[str, Any]]] = {}

    for raw_member in raw_members:
        member_rel = _normalize_crates_member(raw_member, resolved_root)
        if member_rel in member_dir_to_pkg:
            raise ValueError(f"duplicate workspace member {member_rel!r} in Cargo.toml")
        member_dir = resolved_root / member_rel
        manifest = _load_toml(member_dir / "Cargo.toml")
        pkg_table = manifest.get("package")
        if not isinstance(pkg_table, dict) or not isinstance(pkg_table.get("name"), str):
            raise ValueError(f"missing [package].name in {member_rel}/Cargo.toml")
        pkg_name = pkg_table["name"].strip()
        if not pkg_name:
            raise ValueError(f"empty [package].name in {member_rel}/Cargo.toml")
        if pkg_name in pkg_to_member_dir:
            raise ValueError(f"duplicate workspace crate name {pkg_name!r}")
        member_dir_to_pkg[member_rel] = pkg_name
        pkg_to_member_dir[pkg_name] = member_rel
        manifests[pkg_name] = (member_rel, member_dir, manifest)

    expected_crates = parse_crates_fn(resolved_root)
    actual_crates = sorted(pkg_to_member_dir)
    if actual_crates != expected_crates:
        raise ValueError(
            "workspace-map crate names diverged from parse_workspace_crates: "
            f"missing={sorted(set(expected_crates) - set(actual_crates))}, "
            f"extra={sorted(set(actual_crates) - set(expected_crates))}"
        )

    ws_path_deps: dict[str, str] = {}
    for dep_key, dep_spec in ws_deps.items():
        if isinstance(dep_spec, dict) and "path" in dep_spec:
            expected_pkg = dep_spec.get("package")
            if expected_pkg is not None and not isinstance(expected_pkg, str):
                raise ValueError(
                    f"Cargo.toml [workspace.dependencies]: {dep_key!r} has non-string package"
                )
            ws_path_deps[dep_key] = _resolve_local_dep(
                dep_spec["path"],
                resolved_root,
                resolved_root,
                member_dir_to_pkg,
                context="Cargo.toml [workspace.dependencies]",
                dep_key=dep_key,
                expected_pkg=expected_pkg,
            )

    crate_entries: list[dict[str, Any]] = []
    for pkg_name in actual_crates:
        member_rel, member_dir, manifest = manifests[pkg_name]
        deps_out: dict[str, list[str]] = {}
        for toml_key, json_key in _DEP_TABLE_KEYS:
            found: set[str] = set()
            for tbl in _collect_dep_tables(manifest, toml_key):
                for dep_key, dep_spec in tbl.items():
                    if not isinstance(dep_spec, dict):
                        continue
                    if dep_spec.get("workspace") is True:
                        if dep_key in ws_path_deps:
                            found.add(ws_path_deps[dep_key])
                    elif "path" in dep_spec:
                        expected_pkg = dep_spec.get("package")
                        if expected_pkg is not None and not isinstance(expected_pkg, str):
                            raise ValueError(
                                f"{member_rel}/Cargo.toml: {dep_key!r} has non-string package"
                            )
                        found.add(
                            _resolve_local_dep(
                                dep_spec["path"],
                                member_dir,
                                resolved_root,
                                member_dir_to_pkg,
                                context=f"{member_rel}/Cargo.toml",
                                dep_key=dep_key,
                                expected_pkg=expected_pkg,
                            )
                        )
            deps_out[json_key] = sorted(found)

        crate_entries.append(
            {
                "name": pkg_name,
                "path": member_rel,
                "dependencies": deps_out["dependencies"],
                "devDependencies": deps_out["devDependencies"],
                "buildDependencies": deps_out["buildDependencies"],
            }
        )

    return {
        "schema": WORKSPACE_MAP_SCHEMA,
        "crateCount": len(crate_entries),
        "crates": crate_entries,
    }


def run_workspace_map_cli(
    repo_root: Path,
    *,
    compact: bool = False,
    parse_crates_fn: Callable[[Path], list[str]] | None = None,
) -> int:
    import json
    import sys

    try:
        payload = build_workspace_map(repo_root, parse_crates_fn=parse_crates_fn)
    except ValueError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1
    rendered = (
        json.dumps(payload, separators=(",", ":"))
        if compact
        else json.dumps(payload, indent=2)
    ) + "\n"
    sys.stdout.write(rendered)
    return 0
