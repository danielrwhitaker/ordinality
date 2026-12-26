#!/usr/bin/env python3
"""Compute secondary CI lane scope from Cargo workspace manifests.

Reads newline-delimited changed repo-relative paths from stdin and emits:
  fault=<true|false>
  no_default=<true|false>
  e5=<true|false>
  doctest=<true|false>

With --worker-plan, also emits worker scoping entries:
  FAIL_CLOSED=<0|1>
  CRATE=<crate>        (when FAIL_CLOSED=0)
  EXISTING=<path>      (when FAIL_CLOSED=0)
  WILDCARD=<path>      (when FAIL_CLOSED=0)

Exits non-zero on any manifest or workspace graph error so scripts/ci-scope.sh
fails closed (enabling all secondary lanes).
"""

from __future__ import annotations

import argparse
import fnmatch
import hashlib
import sys
import tomllib
from collections.abc import Iterable
from pathlib import Path
from typing import NamedTuple

FAULT_ROOTS = frozenset(
    {
        "pqvcs-cli",
        "pqvcs-cli-wc",
        "pqvcs-cli-git",
        "pqvcs-cli-engine",
        "pqvcs-cli-proof",
        "pqvcs-cli-rehearse",
        "pqvcs-cli-agent",
        "pqvcs-cli-inspect",
        "pqvcs-cli-mutate",
    }
)
NO_DEFAULT_ROOTS = frozenset(
    {
        "pqvcs-kernel",
        "pqvcs-sign",
        "pqvcs-cli-core",
        "pqvcs-cli-runtime",
        "pqvcs-cli-hosted",
        "pqvcs-cli-wc",
        "pqvcs-cli-git",
        "pqvcs-cli-engine",
        "pqvcs-cli-proof",
        "pqvcs-cli-rehearse",
        "pqvcs-cli-agent",
        "pqvcs-cli-inspect",
        "pqvcs-cli-mutate",
        "pqvcs-cli",
        "pqvcs-keystore",
    }
)
# Crates that actually gate on `mldsa-context` and are linted by Pass 3 Clippy.
NO_DEFAULT_CLIPPY_ROOTS = frozenset(
    {
        "pqvcs-kernel",
        "pqvcs-sign",
        "pqvcs-keystore",
    }
)
E5_STATIC_ROOTS = frozenset(
    {
        "pqvcs-e5-test-adapter",
        "pqvcs-server-admission",
        "pqvcs-server-concealment",
        "pqvcs-server-foundation",
        "pqvcs-server-governance",
        "pqvcs-server-hosted",
        "pqvcs-server-identity",
        "pqvcs-server-ops",
        "pqvcs-server-proofs",
        "pqvcs-server-qualification",
    }
)

# Paths that always fail closed and enable all secondary lanes when Rust checks run.
FAIL_CLOSED_PATTERNS = (
    "Cargo.toml",
    "Cargo.lock",
    "rust-toolchain.toml",
    ".cargo/*",
    "deny.toml",
    "supply-chain/*",
    "scripts/check.sh",
    "scripts/check.ps1",
    "scripts/ci-scope.sh",
    "scripts/ci-scope-graph.py",
    "scripts/ci_scope_graph.py",
    ".github/workflows/check.yml",
)

# Non-crate fixture paths consumed exclusively by a single crate's tests/.
SINGLE_CRATE_FIXTURE_PATTERNS: tuple[tuple[str, str], ...] = (
    ("docs/onramp/format.md", "pqvcs-sign"),
    ("artifacts/*/*.schema.json", "pqvcs-evidence-gate-adapter"),
)

# Binary replay inputs exercised by the E5 lane (docs/m8/test_qualification_cases.py).
E5_BINARY_REPLAY_PATTERNS = (
    "docs/m8/test_qualification_cases.py",
    "docs/m7/protected_journey_evidence.py",
    "scripts/m8-check.py",
    "scripts/m8_check.py",
    "scripts/m8_replay.py",
)

# Non-Rust documentation/automation paths that do not trigger fail-closed
# secondary-lane expansion when paired with a scoped crate change.
NON_RUST_ALLOWLIST_PATTERNS = (
    ".github/workflows/*",
    "docs/*",
    "*.md",
    ".kiro/*",
    ".agents/*",
    ".claude/*",
    ".codex/*",
    ".cursor/*",
    ".factory/*",
    ".opencode/*",
    ".pi/*",
    ".entire/*",
    "scripts/automation/*",
    "scripts/ci-runner/*",
    "scripts/ci_runner_staleness.py",
    "scripts/m8_lab/*",
    "LICENSE*",
    "NOTICE",
    ".gitignore",
    ".ignore",
    ".spannercgignore",
    ".mergify.yml",
    ".githooks/*",
    "scripts/guard_git.py",
    "scripts/privacy-guard.py",
    "scripts/privacy_guard.py",
    "scripts/naming-guard.py",
    "scripts/naming_guard.py",
    "scripts/naming-guard-baseline.json",
    "scripts/check-action-pins.py",
    "scripts/check_action_pins.py",
    "scripts/diff-pe-summary.py",
    "scripts/diff_pe_summary.py",
    "scripts/install-hooks.*",
    "scripts/install-ord.sh",
    "scripts/prune-gha-target-caches.py",
    "scripts/prune_gha_target_caches.py",
    "scripts/stitch_loop_sync.py",
    "scripts/update-windows-shard-weights.py",
    "scripts/update_windows_shard_weights.py",
    "scripts/m5-*",
    "scripts/m6-*",
    "scripts/m7-*",
    "scripts/m7_*",
    "scripts/m8-*",
    "scripts/m8_*",
    "scripts/qualify_common.py",
    "scripts/experiment-2*",
    "scripts/evidence-gate.*",
    "scripts/final-unresolved-items-register.*",
    "scripts/independent-acceptance.*",
    "scripts/public-release-gate.*",
    "scripts/repro-record.ps1",
    "scripts/update-third-party-notice.py",
    "scripts/update_third_party_notice.py",
    "scripts/verifier-admission-checkpoint.*",
    ".github/codeql/*",
    ".github/dependabot.yml",
    ".github/hooks/*",
    ".github/ISSUE_TEMPLATE/*",
    ".github/badges/*",
    ".gitleaks.toml",
    "infra/pulumi/*",
    "scripts/install-ord.ps1",
    "Dockerfile",
    ".dockerignore",
    ".devcontainer/*",
    "scripts/check_fmt.py",
    "scripts/test_check_fmt.py",
    "scripts/naming-guard.py",
    "scripts/naming_guard.py",
    "scripts/naming-guard-baseline.json",
    "scripts/check-no-path-attrs.py",
    "scripts/check_no_path_attrs.py",
    "scripts/check-wildcard-reexports.py",
    "scripts/check_wildcard_reexports.py",
    "scripts/test_check_wildcard_reexports.py",
    "scripts/check-python-imports.py",
    "scripts/check_python_imports.py",
    "scripts/test_check_python_imports.py",
    "scripts/check-cli-mldsa-cfg.py",
    "scripts/check_cli_mldsa_cfg.py",
    "scripts/check-archive-bin-allowlist.py",
    "scripts/check-file-size-ratchet.py",
    "scripts/check_file_size_ratchet.py",
    "scripts/file-size-ratchet-baseline.json",
    "scripts/check-visibility-ratchet.py",
    "scripts/check_visibility_ratchet.py",
    "scripts/visibility-ratchet-baseline.json",
    "scripts/check-cli-docs-coverage.py",
    "scripts/check_cli_docs_coverage.py",
    "scripts/prune-target-cache.py",
    "scripts/prune_target_cache.py",
    "scripts/prune_target_cache_units.py",
    "scripts/test_artifact_schemas.py",
    "scripts/test_artifact_schemas_batch.py",
    "scripts/validate_artifact_schemas.py",
    "scripts/test_doc_honesty.py",
    "examples/ci/*",
    "actions/compare-repro-records/*",
    "actions/fetch-preview-binary.sh",
    "actions/sign/*",
    "actions/verify-proof/*",
    "deploy/appliance/*",
    "packaging/homebrew/*",
    "pyproject.toml",
    "scripts/__init__.py",
    "scripts/render-homebrew-formula.py",
    "scripts/render_homebrew_formula.py",
    "scripts/fetch-release-binary.sh",
    "scripts/test_preview_release.py",
    "scripts/test_release_distribution.py",
    "sidecars/sentry-telemetry/*",
)

# Dependency-only subtrees that Cargo never compiles when a crate is only used
# as a dependency of another crate.
NON_LIB_DEP_PREFIXES = ("tests/", "benches/", "examples/")

# Canonical lane-name aliases accepted by `--lane-cache-hash`.
LANE_ALIASES: dict[str, str] = {
    "fault": "fault",
    "FaultInjection": "fault",
    "FaultTests": "fault",
    "no_default": "no_default",
    "NoDefaultBackend": "no_default",
    "NoDefaultTests": "no_default",
    "e5": "e5",
    "E5": "e5",
}


def _matches_any(path: str, patterns: tuple[str, ...]) -> bool:
    return any(fnmatch.fnmatchcase(path, pat) for pat in patterns)


def _match_single_crate_fixture(path: str) -> str | None:
    for pat, crate_name in SINGLE_CRATE_FIXTURE_PATTERNS:
        if fnmatch.fnmatchcase(path, pat):
            return crate_name
    return None


def _load_toml(path: Path) -> dict:
    with path.open("rb") as handle:
        data = tomllib.load(handle)
    if not isinstance(data, dict):
        raise ValueError(f"Expected TOML table in {path}")
    return data


def _has_doctests(member_path: Path, manifest: dict) -> bool:
    pkg = manifest.get("package", {})
    lib = manifest.get("lib")
    if isinstance(lib, dict):
        if lib.get("doctest") is False:
            return False
        crate_types = lib.get("crate-type")
        if isinstance(crate_types, list) and not any(
            ct in ("lib", "rlib", "proc-macro") for ct in crate_types
        ):
            return False
        if "path" in lib:
            return (member_path / str(lib["path"])).is_file()
        return (member_path / "src" / "lib.rs").is_file()

    if isinstance(pkg, dict) and pkg.get("autolib") is False:
        return False
    return (member_path / "src" / "lib.rs").is_file()


def _extract_workspace_deps(
    manifest: dict,
    member_dir: Path,
    repo_root: Path,
    ws_deps: dict,
    member_dir_to_pkg: dict[str, str],
    pkg_to_member_dir: dict[str, str],
    *,
    include_dev: bool,
) -> set[str]:
    dep_table_keys = ["dependencies", "build-dependencies"]
    if include_dev:
        dep_table_keys.append("dev-dependencies")

    tables: list[dict] = []
    for key in dep_table_keys:
        tbl = manifest.get(key)
        if isinstance(tbl, dict):
            tables.append(tbl)

    target_section = manifest.get("target")
    if isinstance(target_section, dict):
        for target_cfg in target_section.values():
            if not isinstance(target_cfg, dict):
                continue
            for key in dep_table_keys:
                tbl = target_cfg.get(key)
                if isinstance(tbl, dict):
                    tables.append(tbl)

    resolved: set[str] = set()
    for tbl in tables:
        for dep_key, dep_spec in tbl.items():
            if not isinstance(dep_spec, dict):
                continue
            pkg_name: str | None = None
            dep_path_str: str | None = None
            path_base: Path = member_dir

            if dep_spec.get("workspace") is True:
                ws_spec = ws_deps.get(dep_key)
                if isinstance(ws_spec, dict) and "path" in ws_spec:
                    dep_path_str = str(ws_spec["path"])
                    path_base = repo_root
                    pkg_name = str(ws_spec.get("package") or dep_key)
                else:
                    continue
            elif "path" in dep_spec:
                dep_path_str = str(dep_spec["path"])
                path_base = member_dir
                pkg_name = str(dep_spec.get("package") or dep_key)
            else:
                continue

            if pkg_name in pkg_to_member_dir:
                resolved.add(pkg_name)
                continue

            if dep_path_str is not None:
                try:
                    rel_member = (path_base / dep_path_str).resolve().relative_to(
                        repo_root.resolve()
                    ).as_posix()
                except ValueError:
                    rel_member = ""
                if rel_member in member_dir_to_pkg:
                    resolved.add(member_dir_to_pkg[rel_member])

    return resolved


def load_workspace_closures(
    repo_root: Path,
    *,
    roots: Iterable[str] | None = None,
    include_root_dev: bool = True,
) -> tuple[dict[str, str], dict[str, tuple[frozenset[str], frozenset[str]]]]:
    root_manifest = _load_toml(repo_root / "Cargo.toml")
    workspace = root_manifest.get("workspace")
    if not isinstance(workspace, dict):
        raise ValueError("Missing [workspace] table in root Cargo.toml")

    raw_members = workspace.get("members")
    if not isinstance(raw_members, list) or not raw_members:
        raise ValueError("Missing or empty workspace.members in root Cargo.toml")

    ws_deps = workspace.get("dependencies", {})
    if not isinstance(ws_deps, dict):
        raise ValueError("Invalid workspace.dependencies in root Cargo.toml")

    member_dir_to_pkg: dict[str, str] = {}
    pkg_to_member_dir: dict[str, str] = {}
    manifests: dict[str, tuple[Path, dict]] = {}
    doctest_crates: set[str] = set()

    for raw_member in raw_members:
        if not isinstance(raw_member, str) or not raw_member.strip():
            raise ValueError(f"Invalid workspace member entry: {raw_member!r}")
        member_rel = Path(raw_member).as_posix().strip("/")
        member_path = repo_root / member_rel
        manifest = _load_toml(member_path / "Cargo.toml")
        pkg_table = manifest.get("package")
        if not isinstance(pkg_table, dict) or not isinstance(pkg_table.get("name"), str):
            raise ValueError(f"Missing package.name in {member_path / 'Cargo.toml'}")
        pkg_name = pkg_table["name"]
        member_dir_to_pkg[member_rel] = pkg_name
        pkg_to_member_dir[pkg_name] = member_rel
        manifests[pkg_name] = (member_path, manifest)
        if _has_doctests(member_path, manifest):
            doctest_crates.add(pkg_name)

    custom_roots = frozenset(roots) if roots is not None else None
    required_roots = (
        custom_roots
        if custom_roots is not None
        else (FAULT_ROOTS | NO_DEFAULT_ROOTS | E5_STATIC_ROOTS)
    )
    missing_roots = sorted(required_roots - set(pkg_to_member_dir))
    if missing_roots:
        raise ValueError(f"Missing expected workspace crates: {', '.join(missing_roots)}")

    direct_deps_no_dev: dict[str, set[str]] = {}
    direct_deps_with_dev: dict[str, set[str]] = {}
    for pkg_name, (member_path, manifest) in manifests.items():
        direct_deps_no_dev[pkg_name] = _extract_workspace_deps(
            manifest,
            member_path,
            repo_root,
            ws_deps,
            member_dir_to_pkg,
            pkg_to_member_dir,
            include_dev=False,
        )
        direct_deps_with_dev[pkg_name] = _extract_workspace_deps(
            manifest,
            member_path,
            repo_root,
            ws_deps,
            member_dir_to_pkg,
            pkg_to_member_dir,
            include_dev=True,
        )

    def compute_closure(
        closure_roots: frozenset[str],
        *,
        with_root_dev: bool = True,
    ) -> tuple[frozenset[str], frozenset[str]]:
        seen: set[str] = set(closure_roots)
        stack: list[str] = []
        root_dep_map = direct_deps_with_dev if with_root_dev else direct_deps_no_dev
        for root_pkg in sorted(closure_roots):
            for dep in sorted(root_dep_map[root_pkg]):
                if dep not in seen:
                    seen.add(dep)
                    stack.append(dep)
        while stack:
            cur = stack.pop()
            for dep in sorted(direct_deps_no_dev[cur]):
                if dep not in seen:
                    seen.add(dep)
                    stack.append(dep)
        return closure_roots, frozenset(seen - closure_roots)

    if custom_roots is not None:
        return member_dir_to_pkg, {
            "custom": compute_closure(custom_roots, with_root_dev=include_root_dev),
        }

    doctest_roots = frozenset(doctest_crates)
    closures = {
        "fault": compute_closure(FAULT_ROOTS),
        "no_default": compute_closure(NO_DEFAULT_ROOTS),
        "no_default_clippy": compute_closure(NO_DEFAULT_CLIPPY_ROOTS),
        "e5": compute_closure(E5_STATIC_ROOTS),
        "doctest": compute_closure(doctest_roots),
    }
    return member_dir_to_pkg, closures


class WorkspaceGraph(NamedTuple):
    member_dir_to_pkg: dict[str, str]
    closures: dict[str, tuple[frozenset[str], frozenset[str]]]


def load_workspace_graph(repo_root: Path) -> WorkspaceGraph:
    member_dir_to_pkg, closures = load_workspace_closures(repo_root)
    return WorkspaceGraph(member_dir_to_pkg=member_dir_to_pkg, closures=closures)


def _classify_lanes_for_graph(
    graph: WorkspaceGraph,
    paths: list[str],
    lane_keys: tuple[str, ...],
) -> dict[str, bool]:
    member_dir_to_pkg = graph.member_dir_to_pkg
    closures = graph.closures

    cleaned: list[str] = []
    for raw in paths:
        norm = raw.strip().replace("\\", "/")
        while norm.startswith("./"):
            norm = norm[2:]
        if norm:
            cleaned.append(norm)

    if not cleaned:
        return {key: True for key in lane_keys}

    lanes = {key: False for key in lane_keys}

    for path in cleaned:
        if _matches_any(path, FAIL_CLOSED_PATTERNS):
            return {key: True for key in lane_keys}

        if _matches_any(path, E5_BINARY_REPLAY_PATTERNS):
            if "e5" in lanes:
                lanes["e5"] = True
            continue

        fixture_crate = _match_single_crate_fixture(path)
        if fixture_crate is not None:
            pkg = member_dir_to_pkg.get(f"crates/{fixture_crate}")
            if pkg is None:
                return {key: True for key in lane_keys}
            for lane_name in lane_keys:
                roots, _non_root_deps = closures[lane_name]
                if pkg in roots:
                    lanes[lane_name] = True
            continue

        if _matches_any(path, NON_RUST_ALLOWLIST_PATTERNS):
            continue

        parts = path.split("/")
        if len(parts) >= 3 and parts[0] == "crates":
            member_dir = f"crates/{parts[1]}"
            pkg = member_dir_to_pkg.get(member_dir)
            if pkg is None:
                return {key: True for key in lane_keys}
            rel_path = "/".join(parts[2:])
            is_dep_non_lib = rel_path.startswith(NON_LIB_DEP_PREFIXES)
            for lane_name in lane_keys:
                roots, non_root_deps = closures[lane_name]
                if pkg in roots:
                    lanes[lane_name] = True
                elif pkg in non_root_deps and not is_dep_non_lib:
                    lanes[lane_name] = True
            continue

        # Any unknown or global path outside crates/<member>/** and the non-Rust
        # allowlist fails closed.
        return {key: True for key in lane_keys}

    return lanes


def classify_secondary_lanes_for_graph(
    graph: WorkspaceGraph, paths: list[str]
) -> dict[str, bool]:
    return _classify_lanes_for_graph(
        graph, paths, ("fault", "no_default", "e5", "doctest")
    )


def classify_secondary_lanes(
    repo_root: Path,
    paths: list[str],
    *,
    graph: WorkspaceGraph | None = None,
) -> dict[str, bool]:
    resolved_graph = load_workspace_graph(repo_root) if graph is None else graph
    return classify_secondary_lanes_for_graph(resolved_graph, paths)


def classify_no_default_clippy(
    repo_root: Path,
    paths: list[str],
    *,
    graph: WorkspaceGraph | None = None,
) -> bool:
    resolved_graph = load_workspace_graph(repo_root) if graph is None else graph
    return _classify_lanes_for_graph(resolved_graph, paths, ("no_default_clippy",))[
        "no_default_clippy"
    ]


def resolve_lane_name(lane: str) -> str:
    canonical = LANE_ALIASES.get(lane.strip())
    if canonical is None:
        valid = ", ".join(sorted(LANE_ALIASES))
        raise ValueError(f"Unknown secondary lane {lane!r} (expected one of: {valid})")
    return canonical


def collect_lane_cache_inputs(repo_root: Path, lane: str) -> list[Path]:
    """Return sorted repo-relative Cargo/Rust input files in `lane`'s transitive closure."""
    canonical = resolve_lane_name(lane)
    member_dir_to_pkg, closures = load_workspace_closures(repo_root)
    pkg_to_member_dir = {pkg: member_dir for member_dir, pkg in member_dir_to_pkg.items()}
    roots, non_root_deps = closures[canonical]

    inputs: set[Path] = set()
    for global_rel in ("Cargo.toml", ".cargo/config.toml"):
        candidate = repo_root / global_rel
        if candidate.is_file():
            inputs.add(Path(global_rel))

    def add_crate_inputs(pkg: str, *, include_non_lib: bool) -> None:
        member_rel = Path(pkg_to_member_dir[pkg])
        member_abs = repo_root / member_rel
        manifest_abs = member_abs / "Cargo.toml"
        if manifest_abs.is_file():
            inputs.add(member_rel / "Cargo.toml")
        for rs_abs in sorted(member_abs.rglob("*.rs")):
            if not rs_abs.is_file():
                continue
            rel_inside = rs_abs.relative_to(member_abs).as_posix()
            if not include_non_lib and rel_inside.startswith(NON_LIB_DEP_PREFIXES):
                continue
            inputs.add(member_rel / rel_inside)

    for pkg in sorted(roots):
        add_crate_inputs(pkg, include_non_lib=True)
    for pkg in sorted(non_root_deps):
        add_crate_inputs(pkg, include_non_lib=False)

    return sorted(inputs, key=lambda p: p.as_posix())


def compute_lane_cache_hash(repo_root: Path, lane: str) -> str:
    """Compute a deterministic SHA-256 content hash over `lane`'s crate dependency closure."""
    digest = hashlib.sha256()
    for rel_path in collect_lane_cache_inputs(repo_root, lane):
        posix_rel = rel_path.as_posix()
        data = (repo_root / rel_path).read_bytes()
        file_hash = hashlib.sha256(data).hexdigest()
        digest.update(f"{posix_rel}\0{file_hash}\n".encode("utf-8"))
    return digest.hexdigest()


class WorkerPlan(NamedTuple):
    fail_closed: bool
    crates: tuple[str, ...]
    existing_files: tuple[str, ...]
    wildcard_files: tuple[str, ...]


def _normalize_unique_paths(paths: Iterable[str]) -> list[str]:
    cleaned: list[str] = []
    seen: set[str] = set()
    for raw in paths:
        norm = raw.strip().replace("\\", "/")
        while norm.startswith("./"):
            norm = norm[2:]
        if norm and norm not in seen:
            seen.add(norm)
            cleaned.append(norm)
    return cleaned


def compute_worker_plan(repo_root: Path, paths: Iterable[str]) -> WorkerPlan:
    resolved_root = repo_root.resolve()
    cleaned = _normalize_unique_paths(paths)
    if not cleaned:
        return WorkerPlan(
            fail_closed=True,
            crates=(),
            existing_files=(),
            wildcard_files=(),
        )

    fail_closed = False
    changed_crates: set[str] = set()
    existing_files: list[str] = []
    wildcard_files: list[str] = []

    for path in cleaned:
        if _matches_any(path, FAIL_CLOSED_PATTERNS):
            fail_closed = True
            break
        fixture_crate = _match_single_crate_fixture(path)
        if fixture_crate is not None:
            if (resolved_root / "crates" / fixture_crate / "Cargo.toml").is_file():
                changed_crates.add(fixture_crate)
            else:
                fail_closed = True
                break
        elif _matches_any(path, NON_RUST_ALLOWLIST_PATTERNS):
            pass
        else:
            parts = path.split("/")
            if (
                len(parts) >= 3
                and parts[0] == "crates"
                and (resolved_root / "crates" / parts[1] / "Cargo.toml").is_file()
            ):
                changed_crates.add(parts[1])
            else:
                fail_closed = True
                break

        candidate = resolved_root / path
        if candidate.is_file():
            existing_files.append(path)
            parts = path.split("/")
            if len(parts) >= 3 and parts[0] == "crates" and parts[-1].endswith(".rs"):
                wildcard_files.append(path)

    if fail_closed:
        return WorkerPlan(
            fail_closed=True,
            crates=(),
            existing_files=(),
            wildcard_files=(),
        )

    return WorkerPlan(
        fail_closed=False,
        crates=tuple(sorted(changed_crates)),
        existing_files=tuple(sorted(existing_files)),
        wildcard_files=tuple(sorted(wildcard_files)),
    )


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Classify secondary CI lanes from Cargo workspace dependency closures."
    )
    parser.add_argument(
        "--repo-root",
        default=".",
        help="Path to the repository root containing Cargo.toml (default: .)",
    )
    parser.add_argument(
        "--lane-cache-hash",
        default="",
        help=(
            "Print a SHA-256 content hash over only the specified secondary lane's "
            "transitive crate dependency closure (e.g. NoDefaultBackend, FaultInjection, E5, "
            "NoDefaultTests, FaultTests)."
        ),
    )
    parser.add_argument(
        "--worker-plan",
        action="store_true",
        help="Also emit worker scoping plan entries (FAIL_CLOSED, CLIPPY_NO_DEFAULT, CRATE, EXISTING, WILDCARD).",
    )
    args = parser.parse_args(argv)

    repo_root = Path(args.repo_root)
    if args.lane_cache_hash:
        print(compute_lane_cache_hash(repo_root, args.lane_cache_hash))
        return 0
    raw_paths = sys.stdin.read().splitlines()
    graph = load_workspace_graph(repo_root)
    lanes = classify_secondary_lanes_for_graph(graph, raw_paths)
    for key in ("fault", "no_default", "e5", "doctest"):
        print(f"{key}={'true' if lanes[key] else 'false'}")
    if args.worker_plan:
        plan = compute_worker_plan(repo_root, raw_paths)
        print(f"FAIL_CLOSED={'1' if plan.fail_closed else '0'}")
        if not plan.fail_closed:
            clippy_no_default = classify_no_default_clippy(
                repo_root, raw_paths, graph=graph
            )
            print(f"CLIPPY_NO_DEFAULT={'1' if clippy_no_default else '0'}")
            for crate in plan.crates:
                print(f"CRATE={crate}")
            for item in plan.existing_files:
                print(f"EXISTING={item}")
            for item in plan.wildcard_files:
                print(f"WILDCARD={item}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
