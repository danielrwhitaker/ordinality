#!/usr/bin/env python3
"""Zero-dependency stdlib parallel, path-aware unittest runner for scripts/automation.

Discovers unittest cases and executes balanced batches across worker processes
using concurrent.futures.ProcessPoolExecutor. Only plain picklable values
(strings, lists, dicts) cross process boundaries so both POSIX `fork` and
cross-platform `spawn` start methods work identically.

Supports `--paths-stdin` to run only the automation test modules owning a set
of changed repo-relative paths (failing open to all discovered modules on
unknown automation paths, `scripts/automation/run_tests.py`, or empty input).

Usage:
    python3 scripts/automation/run_tests.py [-j N] [-s DIR] [-p PATTERN] [--paths-stdin] [-v]
"""

from __future__ import annotations

import argparse
import concurrent.futures
import math
import multiprocessing
import os
import sys
import time
import traceback
import unittest
from collections import defaultdict
from pathlib import Path
from typing import Any, Iterable, Sequence

AUTOMATION_DIR = Path(__file__).resolve().parent

CI_SCOPE_MODULES: tuple[str, ...] = (
    "test_ci_scope",
    "test_ci_scope_automation_runner",
    "test_ci_scope_gha_events",
    "test_ci_scope_secondary_lanes",
    "test_ci_scope_treeless_fallback",
    "test_ci_scope_workflow_contracts",
    "test_ci_scope_workflows",
)

GITHOOKS_MODULES: tuple[str, ...] = (
    "test_githooks_guards",
    "test_githooks_launcher_env",
    "test_githooks_pre_commit",
    "test_githooks_pre_push",
    "test_githooks_worker",
)

EXACT_PATH_MODULES: dict[str, tuple[str, ...]] = {
    ".mergify.yml": ("test_required_checks",),
    ".github/hooks/entire.json": ("test_agent_navigation_hygiene",),
    ".agents/hooks.json": ("test_agent_navigation_hygiene",),
    ".claude/settings.json": ("test_agent_navigation_hygiene",),
    ".factory/settings.json": ("test_agent_navigation_hygiene",),
    ".cursor/hooks.json": ("test_agent_navigation_hygiene",),
    ".ignore": ("test_agent_navigation_hygiene",),
    ".spannercgignore": ("test_agent_navigation_hygiene",),
    "infra/pulumi/esc/ordinality-dev.yaml": (
        "test_agent_navigation_hygiene",
        "test_stitch_loop_sync",
        "test_stitch_snapshot",
    ),
    "CLAUDE.md": ("test_agent_navigation_hygiene",),
    ".entire/stream-guide.md": ("test_agent_navigation_hygiene",),
    ".entire/agent-guide.md": ("test_agent_navigation_hygiene",),
    ".github/workflows/gitleaks.yml": (
        "test_required_checks",
        "test_workflow_concurrency",
    ),
    ".github/workflows/privacy-guard.yml": (
        "test_required_checks",
        "test_workflow_concurrency",
    ),
    ".github/workflows/ruleset-drift.yml": ("test_required_checks",),
    ".github/workflows/stitch-loop-sync.yml": (
        "test_stitch_loop_sync",
        "test_workflow_concurrency",
    ),
    ".github/workflows/storefront-drift.yml": ("test_storefront_audit",),
    ".github/workflows/refresh-windows-shard-weights.yml": (
        "test_check_action_pins",
        "test_windows_shard_weights",
        "test_workflow_concurrency",
        "test_workflow_permissions",
    ),
    ".github/workflows/repro.yml": (
        "test_aws_lc_prefix",
        "test_repro_paths",
        "test_required_checks",
        "test_storefront_audit",
        "test_workflow_cache_keys",
        "test_workflow_concurrency",
    ),
    ".github/workflows/bencher.yml": (
        "test_ci_scope",
        "test_ci_scope_workflow_contracts",
        "test_required_checks",
        "test_workflow_cache_keys",
        "test_workflow_concurrency",
    ),
    ".github/workflows/nightly.yml": ("test_workflow_cache_keys",),
    "scripts/automation/ruleset_sync.py": ("test_required_checks",),
    ".github/workflows/codeql.yml": ("test_ci_scope_workflows", "test_workflow_cache_keys"),
    ".github/codeql/codeql-config.yml": ("test_ci_scope_workflows",),
    ".github/workflows/check.yml": (
        "test_aws_lc_prefix",
        "test_ci_scope_push_doctest",
        "test_ci_scope_secondary_lanes",
        "test_ci_scope_workflow_contracts",
        "test_ci_scope_workflows",
        "test_configure_windows_lld_link",
        "test_docs_static_scope",
        "test_gha_sccache_and_scoped_caches",
        "test_required_checks",
        "test_windows_secondary_sharding",
        "test_workflow_cache_keys",
        "test_workflow_concurrency",
    ),
    ".githooks/pre-commit": (
        "test_githooks_guards",
        "test_githooks_launcher_env",
        "test_githooks_pre_commit",
    ),
    ".githooks/pre-push": (
        "test_docs_static_scope",
        "test_githooks_guards",
        "test_githooks_launcher_env",
        "test_githooks_pre_push",
        "test_githooks_worker",
        "test_githooks_zero_diff",
        "test_naming_guard",
        "test_worker_overlap",
    ),
    "scripts/ci-scope.sh": (
        *CI_SCOPE_MODULES,
        "test_ci_scope_push_doctest",
        "test_docs_static_scope",
        "test_githooks_guards",
        "test_naming_guard",
        "test_windows_secondary_sharding",
    ),
    "scripts/ci-scope-graph.py": (*CI_SCOPE_MODULES, "test_gha_sccache_and_scoped_caches", "test_repro_paths"),
    "scripts/ci_scope_graph.py": (*CI_SCOPE_MODULES, "test_gha_sccache_and_scoped_caches", "test_repro_paths"),
    "scripts/ci_runner_staleness.py": ("test_ci_runner",),
    "scripts/sccache-probe.sh": ("test_ci_runner", "test_gha_sccache_and_scoped_caches"),
    "scripts/sccache-probe.ps1": ("test_ci_runner", "test_gha_sccache_and_scoped_caches"),
    "scripts/aws-lc-prefix.py": ("test_aws_lc_prefix",),
    "scripts/aws_lc_prefix.py": ("test_aws_lc_prefix",),
    "Dockerfile": ("test_ci_runner",),
    "scripts/cargo-env.sh": ("test_cargo_env_windows_linker", "test_githooks_launcher_env"),
    "scripts/check.sh": (
        "test_check_archive_bin_allowlist",
        "test_check_debuginfo",
        "test_check_static_workers",
        "test_ci_scope_push_doctest",
        "test_generate_firewall_graph",
        "test_gha_sccache_and_scoped_caches",
        "test_githooks_worker",
        "test_sparse_registry_config",
        "test_worker_overlap",
    ),
    "scripts/check.ps1": (
        "test_check_archive_bin_allowlist",
        "test_check_debuginfo",
        "test_check_ps1",
        "test_check_static_workers",
        "test_generate_firewall_graph",
        "test_sparse_registry_config",
        "test_windows_secondary_sharding",
    ),
    "scripts/generate-firewall-graph.py": ("test_generate_firewall_graph",),
    "scripts/generate_firewall_graph.py": ("test_generate_firewall_graph",),
    ".config/linux-shard-weights.json": ("test_ci_scope",),
    ".config/windows-shard-weights.json": ("test_check_ps1", "test_windows_shard_weights"),
    ".config/nextest-archive-bins.txt": (
        "test_check_archive_bin_allowlist",
        "test_check_debuginfo",
        "test_check_static_workers",
    ),
    "scripts/update-windows-shard-weights.py": ("test_windows_shard_weights",),
    "scripts/update_windows_shard_weights.py": ("test_windows_shard_weights",),
    "scripts/check-action-pins.py": ("test_check_action_pins", "test_githooks_guards"),
    "scripts/check_action_pins.py": ("test_check_action_pins", "test_githooks_guards"),
    "scripts/check-cli-docs-coverage.py": ("test_cli_docs_coverage",),
    "scripts/check_cli_docs_coverage.py": ("test_cli_docs_coverage",),
    "scripts/check-cli-mldsa-cfg.py": ("test_check_cli_mldsa_cfg",),
    "scripts/check_cli_mldsa_cfg.py": ("test_check_cli_mldsa_cfg",),
    "scripts/check-archive-bin-allowlist.py": ("test_check_archive_bin_allowlist",),
    "scripts/check-file-size-ratchet.py": ("test_file_size_ratchet",),
    "scripts/check_file_size_ratchet.py": ("test_file_size_ratchet",),
    "scripts/file-size-ratchet-baseline.json": ("test_file_size_ratchet",),
    "scripts/check-visibility-ratchet.py": ("test_visibility_ratchet",),
    "scripts/check_visibility_ratchet.py": ("test_visibility_ratchet",),
    "scripts/visibility-ratchet-baseline.json": ("test_visibility_ratchet",),
    "scripts/check-no-path-attrs.py": (
        "test_check_no_path_attrs",
        "test_check_rust_static_guards",
    ),
    "scripts/check_no_path_attrs.py": (
        "test_check_no_path_attrs",
        "test_check_rust_static_guards",
    ),
    "scripts/check-wildcard-reexports.py": ("test_check_rust_static_guards",),
    "scripts/check_wildcard_reexports.py": ("test_check_rust_static_guards",),
    "scripts/guard_git.py": ("test_naming_guard", "test_privacy_guard", "test_githooks_guards"),
    "scripts/privacy-guard.py": ("test_privacy_guard", "test_githooks_guards"),
    "scripts/privacy_guard.py": ("test_privacy_guard", "test_githooks_guards"),
    "scripts/naming-guard.py": ("test_naming_guard", "test_githooks_guards"),
    "scripts/naming_guard.py": ("test_naming_guard", "test_githooks_guards"),
    "scripts/naming-guard-baseline.json": ("test_naming_guard",),
    "scripts/prune-target-cache.py": ("test_check_ps1", "test_prune_target_cache"),
    "scripts/prune_target_cache.py": ("test_check_ps1", "test_prune_target_cache"),
    "scripts/prune_target_cache_units.py": ("test_check_ps1", "test_prune_target_cache"),
    "scripts/prune-gha-target-caches.py": (
        "test_gha_sccache_and_scoped_caches",
        "test_prune_gha_target_caches",
    ),
    "scripts/prune_gha_target_caches.py": (
        "test_gha_sccache_and_scoped_caches",
        "test_prune_gha_target_caches",
    ),
    "scripts/diff-pe-summary.py": ("test_diff_pe_summary",),
    "scripts/diff_pe_summary.py": ("test_diff_pe_summary",),
    "scripts/install-ord.sh": ("test_install_ord",),
    "scripts/install-ord.ps1": ("test_install_ord",),
    "actions/setup-rust-toolchain/action.yml": ("test_ci_scope_workflow_contracts", "test_workflow_cache_keys"),
    "actions/cargo-registry-cache/action.yml": ("test_ci_scope_workflow_contracts", "test_workflow_cache_keys"),
    "actions/configure-windows-lld-link/action.yml": ("test_configure_windows_lld_link",),
    "actions/compare-repro-records/action.yml": ("test_workflow_cache_keys",),
    "actions/sign/action.yml": ("test_workflow_cache_keys",),
    "actions/verify-proof/action.yml": ("test_workflow_cache_keys",),
    ".cargo/config.toml": ("test_githooks_launcher_env",),
    "Cargo.toml": (
        "test_ci_scope_workflow_contracts",
        "test_repro_paths",
        "test_stitch_snapshot",
        "test_windows_secondary_sharding",
    ),
    "AGENTS.md": ("test_agent_navigation_hygiene", "test_stitch_snapshot"),
    "CODE_OF_CONDUCT.md": ("test_storefront_audit",),
    "scripts/automation/__init__.py": (*CI_SCOPE_MODULES, "test_required_checks", "test_stitch_snapshot"),
    "scripts/automation/agent_navigation_hygiene_support.py": ("test_agent_navigation_hygiene",),
    "scripts/automation/ci_scope_test_support.py": CI_SCOPE_MODULES,
    "scripts/automation/pr_brief.py": ("test_preflight",),
    "scripts/automation/pr_status.py": ("test_pr_status",),
    "scripts/automation/review_check.py": ("test_preflight",),
    "scripts/automation/repair_worker.py": ("test_repair_worker",),
    "scripts/automation/installed_tool.py": ("test_repair_worker",),
    "scripts/automation/resolve_registry.py": ("test_resolve_registry",),
    "scripts/automation/stitch_snapshot.py": ("test_stitch_snapshot",),
    "scripts/automation/stitch_snapshot_support.py": ("test_stitch_snapshot",),
    "scripts/automation/stitch_workspace_map.py": ("test_stitch_snapshot",),
    "scripts/automation/stitch_workspace_map_test.py": ("test_stitch_snapshot",),
    "scripts/automation/ci_scope_conformance_test.py": ("test_ci_scope",),
    "scripts/automation/ci_scope_pulumi_test.py": ("test_ci_scope",),
    "scripts/stitch_loop_sync.py": ("test_stitch_loop_sync",),
    "scripts/automation/storefront_audit.py": ("test_storefront_audit",),
    "scripts/automation/agent_hook_hygiene_test.py": ("test_agent_navigation_hygiene",),
    "scripts/automation/check_ps1_fault_workers_test.py": ("test_check_ps1",),
    "scripts/automation/check_ps1_partitioner_test.py": ("test_check_ps1",),
    "scripts/automation/prune_target_cache_clippy_test.py": ("test_prune_target_cache",),
    "scripts/automation/prune_target_cache_macos_test.py": ("test_prune_target_cache",),
    "scripts/automation/check_ps1_worker_mode_test.py": ("test_check_ps1",),
    "scripts/automation/check_static_workers_contract_test.py": ("test_check_static_workers",),
    "scripts/automation/ci_scope_worker_plan_test.py": ("test_ci_scope",),
    "scripts/automation/ci_scope_workflow_actions_test.py": ("test_ci_scope_workflow_contracts",),
    "scripts/automation/githooks_binary_replay_test.py": (
        "test_githooks_pre_commit",
        "test_githooks_pre_push",
    ),
    "scripts/automation/githooks_parallel_test.py": (
        "test_githooks_pre_commit",
        "test_githooks_pre_push",
    ),
    "scripts/automation/githooks_rustfmt_test.py": ("test_githooks_pre_commit",),
    "scripts/automation/githooks_test_support.py": (
        *GITHOOKS_MODULES,
        "test_githooks_zero_diff",
        "test_docs_static_scope",
        "test_run_tests",
        "test_worker_overlap",
    ),
    "scripts/automation/workflow_cache_keys_support.py": (
        "test_ci_scope_workflow_contracts",
        "test_workflow_cache_keys",
    ),
    "scripts/automation/harness_helpers.py": (
        "test_check_action_pins",
        "test_check_debuginfo",
        "test_check_ps1",
        "test_check_static_workers",
        "test_ci_runner",
        *CI_SCOPE_MODULES,
        "test_generate_firewall_graph",
        *GITHOOKS_MODULES,
        "test_naming_guard",
        "test_privacy_guard",
        "test_prune_gha_target_caches",
        "test_required_checks",
        "test_worker_overlap",
        "test_workflow_concurrency",
    ),
}

PREFIX_PATH_MODULES: tuple[tuple[str, tuple[str, ...]], ...] = (
    (".githooks/", (*GITHOOKS_MODULES, "test_githooks_zero_diff")),
    ("actions/export-gha-cache-env/", ("test_gha_sccache_and_scoped_caches", "test_workflow_cache_keys")),
    ("docs/agent-context/", ("test_stitch_snapshot",)),
    ("scripts/ci-runner/", ("test_ci_runner",)),
)


def normalize_repo_path(raw: str) -> str:
    path = raw.strip().replace("\\", "/")
    while path.startswith("./"):
        path = path[2:]
    return path


def discover_test_modules(automation_dir: Path = AUTOMATION_DIR) -> list[str]:
    return sorted(
        path.stem
        for path in automation_dir.glob("test_*.py")
        if path.is_file()
    )


def select_modules_for_paths(
    paths: Iterable[str],
    discovered: Sequence[str] | None = None,
) -> list[str]:
    all_modules = sorted(discovered) if discovered is not None else discover_test_modules()
    discovered_set = set(all_modules)
    selected: set[str] = set()
    saw_path = False

    for raw in paths:
        path = normalize_repo_path(raw)
        if not path:
            continue
        saw_path = True

        mapped: tuple[str, ...] | None = EXACT_PATH_MODULES.get(path)
        if mapped is None:
            for prefix, modules in PREFIX_PATH_MODULES:
                if path.startswith(prefix):
                    mapped = modules
                    break

        if mapped is None and path.startswith("crates/") and path.endswith("/Cargo.toml"):
            mapped = ("test_ci_scope", "test_repro_paths")

        if mapped is None and path.startswith("scripts/automation/"):
            rel = path[len("scripts/automation/") :]
            if rel.endswith(".md"):
                continue
            if "/" not in rel and rel.startswith("test_") and rel.endswith(".py"):
                stem = rel[:-3]
                if stem in discovered_set:
                    mapped = (stem,)
                else:
                    return all_modules
            else:
                # Unknown automation file (including scripts/automation/run_tests.py):
                # fail open to the full suite.
                return all_modules

        if mapped is not None:
            for module in mapped:
                if module not in discovered_set:
                    return all_modules
                selected.add(module)

    if not saw_path or not selected:
        return all_modules
    return sorted(selected)


class _BatchResult(unittest.TestResult):
    """Collects test outcomes as plain picklable tuples."""

    def __init__(self) -> None:
        super().__init__()
        self.passed: list[str] = []

    def addSuccess(self, test: unittest.TestCase) -> None:
        super().addSuccess(test)
        self.passed.append(test.id())

    def to_payload(self) -> dict[str, Any]:
        return {
            "tests_run": self.testsRun,
            "passed": list(self.passed),
            "failures": [(str(test), tb) for test, tb in self.failures],
            "errors": [(str(test), tb) for test, tb in self.errors],
            "skipped": [(str(test), reason) for test, reason in self.skipped],
            "expected_failures": [(str(test), tb) for test, tb in self.expectedFailures],
            "unexpected_successes": [str(test) for test in self.unexpectedSuccesses],
        }


def _iter_test_cases(suite: unittest.TestSuite | unittest.TestCase):
    if isinstance(suite, unittest.TestSuite):
        for item in suite:
            yield from _iter_test_cases(item)
    else:
        yield suite


def _is_failed_discovery_test(case: unittest.TestCase) -> bool:
    return case.__class__.__name__ == "_FailedTest"


def _run_batch(start_dir: str, test_ids: list[str]) -> dict[str, Any]:
    _ = start_dir
    loader = unittest.TestLoader()
    suite = loader.loadTestsFromNames(test_ids)
    result = _BatchResult()
    suite.run(result)
    return result.to_payload()


_DEFAULT_TEST_WEIGHT: float = 1.0
_CARGO_TEST_WEIGHT: float = 25.0
_MAX_BATCH_CHUNK: int = 4
_MAX_FAST_BATCH_CHUNK: int = 16

_MODULE_TEST_WEIGHTS: dict[str, float] = {
    "test_check_cli_mldsa_cfg": 16.0,
    "test_check_static_workers": 12.0,
    "test_cli_docs_coverage": 12.0,
    "test_githooks_guards": 10.0,
    "test_githooks_launcher_env": 10.0,
    "test_githooks_pre_commit": 10.0,
    "test_githooks_pre_push": 10.0,
    "test_githooks_worker": 10.0,
    "test_githooks_zero_diff": 10.0,
    "test_gha_sccache_and_scoped_caches": 8.0,
    "test_naming_guard": 7.0,
    "test_ci_runner": 6.0,
    "test_ci_scope": 5.0,
}

_SLOW_METHOD_WEIGHTS: dict[str, float] = {
    "test_check_sh_worker_scopes_static_firewall_and_clippy_for_changed_crates": 260.0,
    "test_check_sh_worker_fail_closed_on_root_manifest": 100.0,
    "test_check_sh_worker_handles_deleted_and_mixed_changed_files": 95.0,
    "test_check_sh_worker_fail_closed_on_unreadable_manifest": 90.0,
    "test_check_sh_worker_fail_closed_on_empty_manifest": 88.0,
    "test_check_sh_worker_fail_closed_on_absent_manifest": 85.0,
    "test_repo_passes_with_full_coverage": 83.0,
    "test_clean_workspace_passes": 82.0,
    "test_pre_push_fast_paths_zero_diff_empty_commit_multi_ref_and_fail_open": 44.0,
    "test_pre_push_scopes_naming_guard_to_rev_range_and_falls_back_when_required": 34.0,
}


def _test_weight(test_id: str) -> float:
    module_name = test_id.split(".", 1)[0]
    method_name = test_id.rsplit(".", 1)[-1]
    weight = _MODULE_TEST_WEIGHTS.get(module_name, _DEFAULT_TEST_WEIGHT)
    slow_override = _SLOW_METHOD_WEIGHTS.get(method_name)
    if slow_override is not None and slow_override > weight:
        weight = slow_override
    if "cargo" in test_id.lower() and _CARGO_TEST_WEIGHT > weight:
        weight = _CARGO_TEST_WEIGHT
    return weight


def _is_singleton_test(test_id: str) -> bool:
    method_name = test_id.rsplit(".", 1)[-1]
    return "cargo" in test_id.lower() or method_name in _SLOW_METHOD_WEIGHTS


def _batch_weight(batch: Sequence[str]) -> float:
    return sum(_test_weight(test_id) for test_id in batch)


def _batch_priority(batch: list[str]) -> tuple[float, int, str]:
    return (-_batch_weight(batch), -len(batch), batch[0])


def _build_batches(test_ids: list[str], workers: int) -> list[list[str]]:
    by_class: dict[str, list[str]] = defaultdict(list)
    singleton_batches: list[list[str]] = []

    for test_id in sorted(test_ids):
        if _is_singleton_test(test_id):
            singleton_batches.append([test_id])
            continue
        class_key = test_id.rsplit(".", 1)[0]
        by_class[class_key].append(test_id)

    batches: list[list[str]] = list(singleton_batches)
    for class_key in sorted(by_class):
        ids = by_class[class_key]
        if len(ids) <= 1 or workers <= 1:
            batches.append(ids)
            continue
        module_name = class_key.split(".", 1)[0]
        if module_name in _MODULE_TEST_WEIGHTS:
            chunk_size = max(1, min(_MAX_BATCH_CHUNK, math.ceil(len(ids) / workers)))
        else:
            chunk_size = _MAX_FAST_BATCH_CHUNK
        for idx in range(0, len(ids), chunk_size):
            batches.append(ids[idx : idx + chunk_size])

    batches.sort(key=_batch_priority)
    return batches


def main(argv: list[str] | None = None) -> int:
    default_start = AUTOMATION_DIR
    default_jobs = max(1, min(os.cpu_count() or 1, 8))

    parser = argparse.ArgumentParser(
        description="Run automation unittest suite in parallel using Python stdlib."
    )
    parser.add_argument(
        "-s",
        "--start-directory",
        type=Path,
        default=default_start,
        help=f"Directory to start discovery (default: {default_start}).",
    )
    parser.add_argument(
        "-p",
        "--pattern",
        default="test_*.py",
        help="Pattern to match test files (default: test_*.py).",
    )
    parser.add_argument(
        "--paths-stdin",
        action="store_true",
        help=(
            "Read newline-delimited repo-relative paths from stdin and run only "
            "owning automation test modules (fails open on unknown/empty input)."
        ),
    )
    parser.add_argument(
        "-j",
        "--jobs",
        type=int,
        default=default_jobs,
        help=f"Number of parallel worker processes (default: {default_jobs}).",
    )
    parser.add_argument(
        "-v",
        "--verbose",
        action="store_true",
        help="Print each executed test ID.",
    )
    parser.add_argument(
        "--start-method",
        choices=("fork", "spawn", "forkserver"),
        default=None,
        help="Optional multiprocessing start method override.",
    )
    args = parser.parse_args(argv)

    start_dir = args.start_directory.resolve()
    start_dir_str = str(start_dir)
    repo_root = AUTOMATION_DIR.parents[1]
    use_repo_top_level = (
        start_dir == AUTOMATION_DIR.resolve()
        and (repo_root / "scripts" / "__init__.py").is_file()
    )
    top_level_dir = str(repo_root) if use_repo_top_level else None

    # Prevent temporary test Git repositories from spawning detached
    # fsmonitor--daemon background processes when a developer enables
    # core.fsmonitor globally (e.g. on Windows).
    if "GIT_CONFIG_COUNT" not in os.environ:
        os.environ["GIT_CONFIG_COUNT"] = "1"
        os.environ["GIT_CONFIG_KEY_0"] = "core.fsmonitor"
        os.environ["GIT_CONFIG_VALUE_0"] = "false"

    workers = max(1, args.jobs)
    t0 = time.monotonic()

    loader = unittest.TestLoader()
    total_run = 0
    passed: list[str] = []
    failures: list[tuple[str, str]] = []
    errors: list[tuple[str, str]] = []
    skipped: list[tuple[str, str]] = []
    expected_failures: list[tuple[str, str]] = []
    unexpected_successes: list[str] = []

    if args.paths_stdin:
        discovered_modules = discover_test_modules(start_dir)
        try:
            raw_stdin = sys.stdin.read()
        except OSError:
            selected_modules = discovered_modules
        else:
            selected_modules = select_modules_for_paths(
                raw_stdin.splitlines(), discovered_modules
            )
        discovered = unittest.TestSuite()
        for mod_name in selected_modules:
            try:
                if top_level_dir is not None:
                    discovered.addTest(
                        loader.discover(
                            start_dir=start_dir_str,
                            pattern=f"{mod_name}.py",
                            top_level_dir=top_level_dir,
                        )
                    )
                else:
                    discovered.addTest(loader.loadTestsFromName(mod_name))
            except BaseException:
                total_run += 1
                errors.append((mod_name, traceback.format_exc()))
    else:
        discovered = loader.discover(
            start_dir=start_dir_str,
            pattern=args.pattern,
            top_level_dir=top_level_dir,
        )

    test_ids: list[str] = []
    discovery_failures: list[unittest.TestCase] = []
    for case in _iter_test_cases(discovered):
        if _is_failed_discovery_test(case):
            discovery_failures.append(case)
        else:
            test_ids.append(case.id())

    if discovery_failures:
        res = _BatchResult()
        unittest.TestSuite(discovery_failures).run(res)
        payload = res.to_payload()
        total_run += payload["tests_run"]
        errors.extend(payload["errors"])
        failures.extend(payload["failures"])

    batches = _build_batches(test_ids, workers)
    effective_workers = min(workers, len(batches)) if batches else 1

    if effective_workers <= 1:
        for batch in batches:
            payload = _run_batch(start_dir_str, batch)
            total_run += payload["tests_run"]
            passed.extend(payload["passed"])
            failures.extend(payload["failures"])
            errors.extend(payload["errors"])
            skipped.extend(payload["skipped"])
            expected_failures.extend(payload["expected_failures"])
            unexpected_successes.extend(payload["unexpected_successes"])
    else:
        mp_ctx = (
            multiprocessing.get_context(args.start_method)
            if args.start_method is not None
            else multiprocessing.get_context()
        )
        with concurrent.futures.ProcessPoolExecutor(
            max_workers=effective_workers,
            mp_context=mp_ctx,
        ) as executor:
            futures = [
                executor.submit(_run_batch, start_dir_str, batch) for batch in batches
            ]
            for future in concurrent.futures.as_completed(futures):
                payload = future.result()
                total_run += payload["tests_run"]
                passed.extend(payload["passed"])
                failures.extend(payload["failures"])
                errors.extend(payload["errors"])
                skipped.extend(payload["skipped"])
                expected_failures.extend(payload["expected_failures"])
                unexpected_successes.extend(payload["unexpected_successes"])

    elapsed = time.monotonic() - t0

    failures.sort(key=lambda item: item[0])
    errors.sort(key=lambda item: item[0])
    skipped.sort(key=lambda item: item[0])
    expected_failures.sort(key=lambda item: item[0])
    unexpected_successes.sort()

    out = sys.stderr
    if args.verbose:
        for test_id in sorted(passed):
            out.write(f"{test_id} ... ok\n")
        for test_id, reason in skipped:
            out.write(f"{test_id} ... skipped {reason!r}\n")
        for test_id, _ in failures:
            out.write(f"{test_id} ... FAIL\n")
        for test_id, _ in errors:
            out.write(f"{test_id} ... ERROR\n")
        for test_id in unexpected_successes:
            out.write(f"{test_id} ... unexpected success\n")
    else:
        dots = (
            "." * len(passed)
            + "s" * len(skipped)
            + "x" * len(expected_failures)
            + "u" * len(unexpected_successes)
            + "F" * len(failures)
            + "E" * len(errors)
        )
        out.write(dots + "\n")

    for label, tb in errors:
        out.write("=" * 70 + "\n")
        out.write(f"ERROR: {label}\n")
        out.write("-" * 70 + "\n")
        out.write(tb)
        if not tb.endswith("\n"):
            out.write("\n")

    for label, tb in failures:
        out.write("=" * 70 + "\n")
        out.write(f"FAIL: {label}\n")
        out.write("-" * 70 + "\n")
        out.write(tb)
        if not tb.endswith("\n"):
            out.write("\n")

    for label in unexpected_successes:
        out.write("=" * 70 + "\n")
        out.write(f"UNEXPECTED SUCCESS: {label}\n")

    out.write("-" * 70 + "\n")
    out.write(
        f"Ran {total_run} {'test' if total_run == 1 else 'tests'} in {elapsed:.3f}s "
        f"({effective_workers} {'worker' if effective_workers == 1 else 'workers'})\n\n"
    )

    was_successful = (
        len(failures) == 0
        and len(errors) == 0
        and len(unexpected_successes) == 0
        and total_run > 0
    )

    infos: list[str] = []
    if failures:
        infos.append(f"failures={len(failures)}")
    if errors:
        infos.append(f"errors={len(errors)}")
    if skipped:
        infos.append(f"skipped={len(skipped)}")
    if expected_failures:
        infos.append(f"expected failures={len(expected_failures)}")
    if unexpected_successes:
        infos.append(f"unexpected successes={len(unexpected_successes)}")
    suffix = f" ({', '.join(infos)})" if infos else ""

    if was_successful:
        out.write(f"OK{suffix}\n")
        return 0
    if total_run == 0 and not infos:
        out.write("FAILED (no tests discovered)\n")
        return 1
    out.write(f"FAILED{suffix}\n")
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
