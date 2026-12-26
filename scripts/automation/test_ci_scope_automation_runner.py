import ast
import re
import shutil
import subprocess
import sys
import unittest
from pathlib import Path

from ci_scope_test_support import (
    CiScopeTestBase,
    ROOT,
    SCRIPT,
)


class CiScopeAutomationRunnerTest(CiScopeTestBase):
    def test_classify_stdin_newly_classified_automation_paths(self) -> None:
        cases = (
            (
                "scripts/diff-pe-summary.py",
                {
                    "rust": "false",
                    "linux_rust": "false",
                    "windows_rust": "false",
                    "deps": "false",
                    "actions": "false",
                    "action_pins": "false",
                    "automation": "true",
                    "m8_lab": "false",
                    "cache_pruning": "false",
                    "sign_action": "false",
                },
                {
                    "rust": "false",
                    "linux_rust": "false",
                    "windows_rust": "false",
                    "deps": "false",
                    "actions": "false",
                    "action_pins": "false",
                    "automation": "true",
                    "m8_lab": "false",
                    "cache_pruning": "false",
                    "sign_action": "false",
                },
            ),
            (
                ".mergify.yml",
                {
                    "rust": "false",
                    "linux_rust": "false",
                    "windows_rust": "false",
                    "deps": "false",
                    "actions": "false",
                    "action_pins": "false",
                    "automation": "true",
                    "m8_lab": "false",
                    "cache_pruning": "false",
                    "sign_action": "false",
                },
                {
                    "rust": "false",
                    "linux_rust": "false",
                    "windows_rust": "false",
                    "deps": "false",
                    "actions": "false",
                    "action_pins": "false",
                    "automation": "true",
                    "m8_lab": "false",
                    "cache_pruning": "false",
                    "sign_action": "false",
                },
            ),
            (
                ".github/workflows/check.yml",
                {
                    "rust": "true",
                    "linux_rust": "true",
                    "windows_rust": "true",
                    "deps": "true",
                    "actions": "true",
                    "action_pins": "true",
                    "automation": "true",
                    "m8_lab": "false",
                    "cache_pruning": "true",
                    "sign_action": "false",
                },
                {
                    "rust": "false",
                    "linux_rust": "false",
                    "windows_rust": "false",
                    "deps": "true",
                    "actions": "true",
                    "action_pins": "true",
                    "automation": "true",
                    "m8_lab": "false",
                    "cache_pruning": "true",
                    "sign_action": "false",
                },
            ),
            (
                ".github/workflows/gitleaks.yml",
                {
                    "rust": "false",
                    "linux_rust": "false",
                    "windows_rust": "false",
                    "deps": "false",
                    "actions": "true",
                    "action_pins": "true",
                    "automation": "true",
                    "m8_lab": "false",
                    "cache_pruning": "false",
                    "sign_action": "false",
                },
                {
                    "rust": "false",
                    "linux_rust": "false",
                    "windows_rust": "false",
                    "deps": "false",
                    "actions": "true",
                    "action_pins": "true",
                    "automation": "true",
                    "m8_lab": "false",
                    "cache_pruning": "false",
                    "sign_action": "false",
                },
            ),
            (
                ".github/workflows/privacy-guard.yml",
                {
                    "rust": "false",
                    "linux_rust": "false",
                    "windows_rust": "false",
                    "deps": "false",
                    "actions": "true",
                    "action_pins": "true",
                    "automation": "true",
                    "m8_lab": "false",
                    "cache_pruning": "false",
                    "sign_action": "false",
                },
                {
                    "rust": "false",
                    "linux_rust": "false",
                    "windows_rust": "false",
                    "deps": "false",
                    "actions": "true",
                    "action_pins": "true",
                    "automation": "true",
                    "m8_lab": "false",
                    "cache_pruning": "false",
                    "sign_action": "false",
                },
            ),
            (
                ".github/workflows/codeql.yml",
                {
                    "rust": "false",
                    "linux_rust": "false",
                    "windows_rust": "false",
                    "deps": "false",
                    "actions": "true",
                    "action_pins": "true",
                    "automation": "true",
                    "m8_lab": "false",
                    "cache_pruning": "false",
                    "sign_action": "false",
                },
                {
                    "rust": "true",
                    "linux_rust": "true",
                    "windows_rust": "true",
                    "deps": "false",
                    "actions": "true",
                    "action_pins": "true",
                    "automation": "true",
                    "m8_lab": "false",
                    "cache_pruning": "false",
                    "sign_action": "false",
                },
            ),
            (
                "scripts/cargo-env.sh",
                {
                    "rust": "true",
                    "linux_rust": "true",
                    "windows_rust": "false",
                    "deps": "false",
                    "actions": "false",
                    "action_pins": "false",
                    "automation": "true",
                    "m8_lab": "false",
                    "cache_pruning": "false",
                    "sign_action": "false",
                },
                {
                    "rust": "false",
                    "linux_rust": "false",
                    "windows_rust": "false",
                    "deps": "false",
                    "actions": "false",
                    "action_pins": "false",
                    "automation": "true",
                    "m8_lab": "false",
                    "cache_pruning": "false",
                    "sign_action": "false",
                },
            ),
            (
                "scripts/check-action-pins.py",
                {
                    "rust": "false",
                    "linux_rust": "false",
                    "windows_rust": "false",
                    "deps": "false",
                    "actions": "false",
                    "action_pins": "true",
                    "automation": "true",
                    "m8_lab": "false",
                    "cache_pruning": "false",
                    "sign_action": "false",
                },
                {
                    "rust": "false",
                    "linux_rust": "false",
                    "windows_rust": "false",
                    "deps": "false",
                    "actions": "false",
                    "action_pins": "true",
                    "automation": "true",
                    "m8_lab": "false",
                    "cache_pruning": "false",
                    "sign_action": "false",
                },
            ),
            (
                "scripts/naming-guard.py",
                {
                    "rust": "false",
                    "linux_rust": "false",
                    "windows_rust": "false",
                    "deps": "false",
                    "actions": "false",
                    "action_pins": "false",
                    "automation": "true",
                    "m8_lab": "false",
                    "cache_pruning": "false",
                    "sign_action": "false",
                },
                {
                    "rust": "false",
                    "linux_rust": "false",
                    "windows_rust": "false",
                    "deps": "false",
                    "actions": "false",
                    "action_pins": "false",
                    "automation": "true",
                    "m8_lab": "false",
                    "cache_pruning": "false",
                    "sign_action": "false",
                },
            ),
            (
                "scripts/naming-guard-baseline.json",
                {
                    "rust": "false",
                    "linux_rust": "false",
                    "windows_rust": "false",
                    "deps": "false",
                    "actions": "false",
                    "action_pins": "false",
                    "automation": "true",
                    "m8_lab": "false",
                    "cache_pruning": "false",
                    "sign_action": "false",
                },
                {
                    "rust": "false",
                    "linux_rust": "false",
                    "windows_rust": "false",
                    "deps": "false",
                    "actions": "false",
                    "action_pins": "false",
                    "automation": "true",
                    "m8_lab": "false",
                    "cache_pruning": "false",
                    "sign_action": "false",
                },
            ),
            (
                ".github/workflows/ruleset-drift.yml",
                {
                    "rust": "false",
                    "linux_rust": "false",
                    "windows_rust": "false",
                    "deps": "false",
                    "actions": "true",
                    "action_pins": "true",
                    "automation": "true",
                    "m8_lab": "false",
                    "cache_pruning": "false",
                    "sign_action": "false",
                },
                {
                    "rust": "false",
                    "linux_rust": "false",
                    "windows_rust": "false",
                    "deps": "false",
                    "actions": "true",
                    "action_pins": "true",
                    "automation": "true",
                    "m8_lab": "false",
                    "cache_pruning": "false",
                    "sign_action": "false",
                },
            ),
            (
                ".github/codeql/codeql-config.yml",
                {
                    "rust": "false",
                    "linux_rust": "false",
                    "windows_rust": "false",
                    "deps": "false",
                    "actions": "false",
                    "action_pins": "false",
                    "automation": "true",
                    "m8_lab": "false",
                    "cache_pruning": "false",
                    "sign_action": "false",
                },
                {
                    "rust": "true",
                    "linux_rust": "true",
                    "windows_rust": "true",
                    "deps": "false",
                    "actions": "false",
                    "action_pins": "false",
                    "automation": "true",
                    "m8_lab": "false",
                    "cache_pruning": "false",
                    "sign_action": "false",
                },
            ),
        )

        for path, expected_check, expected_codeql in cases:
            with self.subTest(path=path, mode="check"):
                self.assertEqual(
                    self.run_classify_stdin(f"{path}\n", mode="check"),
                    expected_check,
                )
            with self.subTest(path=path, mode="codeql"):
                self.assertEqual(
                    self.run_classify_stdin(f"{path}\n", mode="codeql"),
                    expected_codeql,
                )

        # Unrelated workflows must remain outside the automation allowlist.
        self.assertEqual(
            self.run_classify_stdin(".github/workflows/sample.yml\n", mode="check"),
            {
                "rust": "false",
                "linux_rust": "false",
                "windows_rust": "false",
                "deps": "false",
                "actions": "true",
                "action_pins": "true",
                "automation": "false",
                "m8_lab": "false",
                "cache_pruning": "false",
                "sign_action": "false",
            },
        )

    def _extract_referenced_repo_paths(self, test_file: Path) -> set[str]:
        cached = self._referenced_repo_paths_cache.get(test_file)
        if cached is not None:
            return set(cached)
        tree = ast.parse(test_file.read_text(encoding="utf-8"), filename=str(test_file))
        root_names: set[str] = {"ROOT"}
        for node in ast.walk(tree):
            if (
                isinstance(node, ast.Assign)
                and len(node.targets) == 1
                and isinstance(node.targets[0], ast.Name)
                and isinstance(node.value, ast.Subscript)
                and "Path(__file__).resolve().parents[2]" in ast.unparse(node.value)
            ):
                root_names.add(node.targets[0].id)

        def eval_root_div(
            node: ast.AST,
            loop_vars: dict[str, list[str]],
        ) -> list[str] | None:
            if isinstance(node, ast.Name) and node.id in root_names:
                return [""]
            if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Div):
                left = eval_root_div(node.left, loop_vars)
                if left is None:
                    return None
                if isinstance(node.right, ast.Constant) and isinstance(node.right.value, str):
                    rights = [node.right.value]
                elif isinstance(node.right, ast.Name) and node.right.id in loop_vars:
                    rights = loop_vars[node.right.id]
                else:
                    return None
                return [
                    f"{prefix}/{part}" if prefix else part
                    for prefix in left
                    for part in rights
                ]
            return None

        discovered: set[str] = set()

        def visit(node: ast.AST, loop_vars: dict[str, list[str]]) -> None:
            if isinstance(node, ast.For) and isinstance(node.target, ast.Name):
                if isinstance(node.iter, (ast.Tuple, ast.List, ast.Set)) and all(
                    isinstance(elt, ast.Constant) and isinstance(elt.value, str)
                    for elt in node.iter.elts
                ):
                    next_vars = dict(loop_vars)
                    next_vars[node.target.id] = [
                        elt.value
                        for elt in node.iter.elts
                        if isinstance(elt, ast.Constant) and isinstance(elt.value, str)
                    ]
                    for child in node.body:
                        visit(child, next_vars)
                    for child in node.orelse:
                        visit(child, loop_vars)
                    return

            if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Div):
                paths = eval_root_div(node, loop_vars)
                if paths is not None:
                    for rel in paths:
                        normalized = rel.strip("/")
                        if normalized:
                            discovered.add(normalized)
                    return

            for child in ast.iter_child_nodes(node):
                visit(child, loop_vars)

        visit(tree, {})
        self._referenced_repo_paths_cache[test_file] = frozenset(discovered)
        return discovered

    def test_automation_suite_referenced_non_rust_paths_classify_as_automation(self) -> None:
        automation_dir = ROOT / "scripts" / "automation"
        referenced: set[str] = set()
        for test_file in sorted(automation_dir.glob("test_*.py")):
            for rel_path in self._extract_referenced_repo_paths(test_file):
                if rel_path.startswith("crates/") or rel_path.endswith(".rs"):
                    continue
                if (ROOT / rel_path).is_file():
                    referenced.add(rel_path)

        self.assertTrue(referenced, "expected scripts/automation tests to reference repo files")
        for rel_path in sorted(referenced):
            with self.subTest(referenced_path=rel_path):
                out = self.run_classify_stdin(f"{rel_path}\n", mode="check")
                self.assertEqual(
                    out["automation"],
                    "true",
                    f"{rel_path} is referenced by scripts/automation tests but classified automation=false",
                )

    def test_automation_runner_maps_every_test_module_referenced_repo_path(self) -> None:
        automation_dir = ROOT / "scripts" / "automation"
        try:
            from scripts.automation import run_tests
        except ModuleNotFoundError:
            import run_tests

        discovered = run_tests.discover_test_modules(automation_dir)
        checked_pairs = 0
        for test_file in sorted(automation_dir.glob("test_*.py")):
            module_name = test_file.stem
            for rel_path in sorted(self._extract_referenced_repo_paths(test_file)):
                if rel_path.startswith("crates/") or rel_path.endswith(".rs"):
                    continue
                if not (ROOT / rel_path).is_file():
                    continue
                checked_pairs += 1
                with self.subTest(module=module_name, referenced_path=rel_path):
                    selected = run_tests.select_modules_for_paths([rel_path], discovered)
                    self.assertIn(
                        module_name,
                        selected,
                        f"{rel_path} is referenced by {test_file.name} but not mapped to {module_name} in run_tests.py",
                    )

        self.assertGreater(checked_pairs, 0, "expected AST scan to verify at least one referenced path")

    def test_automation_runner_path_selection_and_fail_open(self) -> None:
        automation_dir = ROOT / "scripts" / "automation"
        try:
            from scripts.automation import run_tests
        except ModuleNotFoundError:
            import run_tests

        discovered = run_tests.discover_test_modules(automation_dir)
        expected_discovered = sorted(
            path.stem for path in automation_dir.glob("test_*.py") if path.is_file()
        )
        self.assertEqual(discovered, expected_discovered)
        self.assertGreaterEqual(len(discovered), 15)

        targeted_cases = (
            (
                [".github/workflows/privacy-guard.yml"],
                ["test_required_checks", "test_workflow_concurrency"],
            ),
            ([".mergify.yml"], ["test_required_checks"]),
            (["scripts/automation/ruleset_sync.py"], ["test_required_checks"]),
            ([".github/workflows/codeql.yml"], ["test_ci_scope_workflows", "test_workflow_cache_keys"]),
            ([".github/codeql/codeql-config.yml"], ["test_ci_scope_workflows"]),
            (
                [".github/workflows/check.yml"],
                [
                    "test_aws_lc_prefix",
                    "test_ci_scope_push_doctest",
                    "test_ci_scope_secondary_lanes",
                    "test_ci_scope_workflow_contracts",
                    "test_ci_scope_workflows",
                    "test_configure_windows_lld_link",
                    "test_docs_static_scope",
                    "test_gha_sccache_and_scoped_caches",
                    "test_required_checks",
                    "test_windows_pr_core_sharding",
                    "test_windows_secondary_sharding",
                    "test_workflow_cache_keys",
                    "test_workflow_concurrency",
                ],
            ),
            (
                [".github/workflows/repro.yml"],
                [
                    "test_aws_lc_prefix",
                    "test_repro_paths",
                    "test_required_checks",
                    "test_storefront_audit",
                    "test_workflow_cache_keys",
                    "test_workflow_concurrency",
                ],
            ),
            (
                [".github/workflows/bencher.yml"],
                [
                    "test_ci_scope",
                    "test_ci_scope_workflow_contracts",
                    "test_required_checks",
                    "test_workflow_cache_keys",
                    "test_workflow_concurrency",
                ],
            ),
            ([".github/workflows/nightly.yml"], ["test_workflow_cache_keys"]),
            (["scripts/ci-runner/runner_staleness.py"], ["test_ci_runner"]),
            (
                ["scripts/ci-scope.sh"],
                [
                    "test_ci_scope",
                    "test_ci_scope_automation_runner",
                    "test_ci_scope_gha_events",
                    "test_ci_scope_push_doctest",
                    "test_ci_scope_secondary_lanes",
                    "test_ci_scope_treeless_fallback",
                    "test_ci_scope_workflow_contracts",
                    "test_ci_scope_workflows",
                    "test_docs_static_scope",
                    "test_githooks_guards",
                    "test_naming_guard",
                    "test_windows_secondary_sharding",
                ],
            ),
            (
                [".githooks/pre-commit"],
                [
                    "test_githooks_guards",
                    "test_githooks_launcher_env",
                    "test_githooks_pre_commit",
                ],
            ),
            (
                [".githooks/pre-push"],
                [
                    "test_docs_static_scope",
                    "test_githooks_guards",
                    "test_githooks_launcher_env",
                    "test_githooks_pre_push",
                    "test_githooks_worker",
                    "test_githooks_zero_diff",
                    "test_naming_guard",
                    "test_worker_overlap",
                ],
            ),
            (["scripts/cargo-env.sh"], ["test_cargo_env_windows_linker", "test_githooks_launcher_env"]),
            (
                ["scripts/check.sh"],
                [
                    "test_check_archive_bin_allowlist",
                    "test_check_clippy_wrapper",
                    "test_check_debuginfo",
                    "test_check_static_workers",
                    "test_ci_scope_push_doctest",
                    "test_generate_firewall_graph",
                    "test_gha_sccache_and_scoped_caches",
                    "test_githooks_worker",
                    "test_sparse_registry_config",
                    "test_worker_overlap",
                ],
            ),
            (
                ["scripts/check.ps1"],
                [
                    "test_check_archive_bin_allowlist",
                    "test_check_clippy_wrapper",
                    "test_check_debuginfo",
                    "test_check_ps1",
                    "test_check_static_workers",
                    "test_generate_firewall_graph",
                    "test_sparse_registry_config",
                    "test_windows_pr_core_sharding",
                    "test_windows_secondary_sharding",
                ],
            ),
            (["scripts/check-action-pins.py"], ["test_check_action_pins", "test_githooks_guards"]),
            (["scripts/check-cli-docs-coverage.py"], ["test_cli_docs_coverage"]),
            (["scripts/check-file-size-ratchet.py"], ["test_file_size_ratchet"]),
            (["scripts/file-size-ratchet-baseline.json"], ["test_file_size_ratchet"]),
            (
                ["scripts/guard_git.py"],
                ["test_githooks_guards", "test_naming_guard", "test_privacy_guard"],
            ),
            (["scripts/privacy-guard.py"], ["test_githooks_guards", "test_privacy_guard"]),
            (["scripts/naming-guard.py"], ["test_githooks_guards", "test_naming_guard"]),
            (["scripts/prune-target-cache.py"], ["test_check_ps1", "test_prune_target_cache"]),
            (["scripts/prune_target_cache_units.py"], ["test_check_ps1", "test_prune_target_cache"]),
            (["scripts/prune-gha-target-caches.py"], ["test_gha_sccache_and_scoped_caches", "test_prune_gha_target_caches"]),
            (["scripts/diff-pe-summary.py"], ["test_diff_pe_summary"]),
            (["scripts/automation/pr_brief.py"], ["test_preflight"]),
            (["scripts/automation/review_check.py"], ["test_preflight"]),
            (["scripts/automation/repair_worker.py"], ["test_repair_worker"]),
            (["scripts/automation/installed_tool.py"], ["test_repair_worker"]),
            (["scripts/automation/resolve_registry.py"], ["test_resolve_registry"]),
            (["scripts/automation/stitch_snapshot.py"], ["test_stitch_snapshot"]),
            (["scripts/automation/test_diff_pe_summary.py"], ["test_diff_pe_summary"]),
            (["scripts/sccache-probe.sh"], ["test_ci_runner", "test_gha_sccache_and_scoped_caches"]),
            (
                ["actions/setup-rust-toolchain/action.yml"],
                ["test_ci_scope_workflow_contracts", "test_workflow_cache_keys"],
            ),
            (
                ["actions/cargo-registry-cache/action.yml"],
                ["test_ci_scope_workflow_contracts", "test_workflow_cache_keys"],
            ),
            (["actions/configure-windows-lld-link/action.yml"], ["test_configure_windows_lld_link"]),
            (["actions/compare-repro-records/action.yml"], ["test_workflow_cache_keys"]),
            (["AGENTS.md"], ["test_agent_navigation_hygiene", "test_stitch_snapshot"]),
            (["docs/agent-context/README.md"], ["test_stitch_snapshot"]),
            ([".cargo/config.toml"], ["test_githooks_launcher_env"]),
            (
                ["Cargo.toml"],
                [
                    "test_ci_scope_workflow_contracts",
                    "test_repro_paths",
                    "test_stitch_snapshot",
                    "test_windows_secondary_sharding",
                ],
            ),
            (["README.md", "AGENTS.md"], ["test_agent_navigation_hygiene", "test_stitch_snapshot"]),
            (
                ["README.md", ".github/workflows/privacy-guard.yml"],
                ["test_required_checks", "test_workflow_concurrency"],
            ),
            (
                ["scripts/automation/README.md", "scripts/check-action-pins.py"],
                ["test_check_action_pins", "test_githooks_guards"],
            ),
        )
        for paths, expected in targeted_cases:
            with self.subTest(paths=paths):
                self.assertEqual(
                    run_tests.select_modules_for_paths(paths, discovered),
                    expected,
                )

        fail_open_cases = (
            [],
            [""],
            ["scripts/automation/run_tests.py"],
            ["scripts/automation/unmapped_helper.py"],
            ["scripts/automation/test_deleted_module.py"],
            ["README.md"],
        )
        for paths in fail_open_cases:
            with self.subTest(fail_open_paths=paths):
                self.assertEqual(
                    run_tests.select_modules_for_paths(paths, discovered),
                    discovered,
                )

    def test_automation_runner_maps_all_ci_scope_automation_patterns_and_scripts(self) -> None:
        automation_dir = ROOT / "scripts" / "automation"
        try:
            from scripts.automation import run_tests
        except ModuleNotFoundError:
            import run_tests

        discovered = run_tests.discover_test_modules(automation_dir)
        discovered_set = set(discovered)
        prefix_map = dict(run_tests.PREFIX_PATH_MODULES)

        ci_scope_text = SCRIPT.read_text(encoding="utf-8")
        case_blocks = re.findall(
            r'case "\$path" in\s*\n(.*?)^\s*esac',
            ci_scope_text,
            flags=re.MULTILINE | re.DOTALL,
        )
        automation_patterns: list[str] = []
        for block in case_blocks:
            if not re.search(r"(?m)^\s*automation=true\s*$", block):
                continue
            for match in re.finditer(
                r"^\s*([^\n#]+?)\)\s*\n(.*?)(?=^\s*;;)",
                block,
                flags=re.MULTILINE | re.DOTALL,
            ):
                pattern_group, body = match.group(1), match.group(2)
                if not re.search(r"(?m)^\s*automation=true\s*$", body):
                    continue
                for raw_pattern in pattern_group.split("|"):
                    pattern = raw_pattern.strip()
                    if pattern:
                        automation_patterns.append(pattern)

        self.assertTrue(
            automation_patterns,
            "expected to extract automation=true case patterns from scripts/ci-scope.sh",
        )

        for pattern in automation_patterns:
            if pattern == "scripts/automation/*":
                continue
            with self.subTest(ci_scope_pattern=pattern):
                if pattern.endswith("/*") and not any(
                    ch in pattern[:-2] for ch in "*?["
                ):
                    prefix = pattern[:-1]
                    self.assertIn(
                        prefix,
                        prefix_map,
                        f"{pattern} sets automation=true in scripts/ci-scope.sh but {prefix!r} "
                        "is missing from PREFIX_PATH_MODULES in scripts/automation/run_tests.py",
                    )
                    mapped = sorted(prefix_map[prefix])
                    self.assertTrue(mapped)
                    self.assertTrue(set(mapped).issubset(discovered_set))
                    self.assertEqual(
                        run_tests.select_modules_for_paths([f"{prefix}sample.txt"], discovered),
                        mapped,
                    )
                elif not any(ch in pattern for ch in "*?["):
                    self.assertIn(
                        pattern,
                        run_tests.EXACT_PATH_MODULES,
                        f"{pattern} sets automation=true in scripts/ci-scope.sh but is missing "
                        "from EXACT_PATH_MODULES in scripts/automation/run_tests.py",
                    )
                    mapped = sorted(run_tests.EXACT_PATH_MODULES[pattern])
                    self.assertTrue(mapped)
                    self.assertTrue(set(mapped).issubset(discovered_set))
                    self.assertEqual(
                        run_tests.select_modules_for_paths([pattern], discovered),
                        mapped,
                    )
                else:
                    self.fail(
                        f"Unsupported wildcard automation pattern {pattern!r} in scripts/ci-scope.sh; "
                        "update scripts/automation/run_tests.py and this parity test."
                    )

        non_test_scripts = sorted(
            path.relative_to(ROOT).as_posix()
            for path in automation_dir.rglob("*.py")
            if "__pycache__" not in path.parts
            and not path.name.startswith("test_")
            and path.name != "run_tests.py"
        )
        self.assertTrue(
            non_test_scripts,
            "expected at least one non-test Python script under scripts/automation/",
        )
        for rel_path in non_test_scripts:
            with self.subTest(automation_script=rel_path):
                self.assertIn(
                    rel_path,
                    run_tests.EXACT_PATH_MODULES,
                    f"{rel_path} is missing from EXACT_PATH_MODULES in scripts/automation/run_tests.py",
                )
                mapped = sorted(run_tests.EXACT_PATH_MODULES[rel_path])
                self.assertTrue(mapped)
                self.assertTrue(set(mapped).issubset(discovered_set))
                self.assertEqual(
                    run_tests.select_modules_for_paths([rel_path], discovered),
                    mapped,
                )

    def test_automation_runner_parallel_execution_and_failure_exit(self) -> None:
        temp_suite = self.tmp_root / "runner_suite"
        temp_suite.mkdir()
        shutil.copy2(ROOT / "scripts" / "automation" / "run_tests.py", temp_suite / "run_tests.py")
        (temp_suite / "test_alpha.py").write_text(
            "import unittest\n\n\nclass AlphaTest(unittest.TestCase):\n    def test_ok(self):\n        self.assertEqual(1 + 1, 2)\n",
            encoding="utf-8",
        )
        (temp_suite / "test_beta.py").write_text(
            "import unittest\n\n\nclass BetaTest(unittest.TestCase):\n    def test_ok(self):\n        self.assertTrue(True)\n",
            encoding="utf-8",
        )

        ok_proc = subprocess.run(
            [sys.executable, str(temp_suite / "run_tests.py"), "-j", "2"],
            capture_output=True,
            text=True,
        )
        self.assertEqual(ok_proc.returncode, 0, ok_proc.stdout + ok_proc.stderr)
        self.assertRegex(ok_proc.stderr, r"Ran 2 tests in [\d.]+s \(\d+ workers?\)")
        self.assertIn("OK", ok_proc.stderr)

        # Targeted --paths-stdin runs only the requested test module.
        targeted_proc = subprocess.run(
            [sys.executable, str(temp_suite / "run_tests.py"), "--paths-stdin", "-j", "2"],
            input="scripts/automation/test_alpha.py\n",
            capture_output=True,
            text=True,
        )
        self.assertEqual(targeted_proc.returncode, 0, targeted_proc.stdout + targeted_proc.stderr)
        self.assertRegex(targeted_proc.stderr, r"Ran 1 test in [\d.]+s \(1 worker\)")
        self.assertIn("OK", targeted_proc.stderr)

        # Failing test module exits non-zero.
        (temp_suite / "test_beta.py").write_text(
            "import unittest\n\n\nclass BetaTest(unittest.TestCase):\n    def test_boom(self):\n        self.assertEqual(1, 2)\n",
            encoding="utf-8",
        )
        fail_proc = subprocess.run(
            [sys.executable, str(temp_suite / "run_tests.py"), "-j", "2"],
            capture_output=True,
            text=True,
        )
        self.assertNotEqual(fail_proc.returncode, 0)
        self.assertIn("FAIL: test_boom", fail_proc.stderr)
        self.assertIn("AssertionError", fail_proc.stderr)
        self.assertIn("FAILED (failures=1)", fail_proc.stderr)

        # Import error module exits non-zero.
        (temp_suite / "test_beta.py").write_text(
            "import nonexistent_module_for_runner_test\n",
            encoding="utf-8",
        )
        import_err_proc = subprocess.run(
            [sys.executable, str(temp_suite / "run_tests.py"), "-j", "2"],
            capture_output=True,
            text=True,
        )
        self.assertNotEqual(import_err_proc.returncode, 0)
        self.assertIn("ERROR:", import_err_proc.stderr)
        self.assertIn("nonexistent_module_for_runner_test", import_err_proc.stderr)


if __name__ == "__main__":
    unittest.main()
