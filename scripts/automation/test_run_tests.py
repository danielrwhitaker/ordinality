"""Unit tests for weighted LPT batch scheduling and worker template caching."""

from __future__ import annotations

import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

AUTOMATION_DIR = Path(__file__).resolve().parent

try:
    from scripts.automation import githooks_test_support, run_tests
except ModuleNotFoundError:
    import githooks_test_support
    import run_tests


class WeightedLptBatchingTest(unittest.TestCase):
    def test_build_batches_schedules_heavy_modules_and_singletons_first(self) -> None:
        test_ids = [
            "test_fast_alpha.FastAlphaTest.test_a",
            "test_fast_alpha.FastAlphaTest.test_b",
            "test_fast_alpha.FastAlphaTest.test_c",
            "test_fast_alpha.FastAlphaTest.test_d",
            "test_unknown_future_module.FutureTest.test_new",
            "test_githooks_worker.CheckShWorkerHooksTest.test_check_sh_worker_scopes_static_firewall_and_clippy_for_changed_crates",
            "test_githooks_worker.CheckShWorkerHooksTest.test_check_sh_worker_fail_closed_on_root_manifest",
            "test_githooks_worker.CheckShWorkerHooksTest.test_check_sh_worker_handles_deleted_and_mixed_changed_files",
            "test_githooks_worker.CheckShWorkerHooksTest.test_check_sh_worker_fail_closed_on_unreadable_manifest",
            "test_githooks_worker.CheckShWorkerHooksTest.test_check_sh_worker_fail_closed_on_empty_manifest",
            "test_githooks_worker.CheckShWorkerHooksTest.test_check_sh_worker_fail_closed_on_absent_manifest",
            "test_cli_docs_coverage.CliDocsCoverageTests.test_repo_passes_with_full_coverage",
            "test_cli_docs_coverage.CliDocsCoverageTests.test_a",
            "test_check_cli_mldsa_cfg.CheckCliMldsaCfgTest.test_clean_workspace_passes",
            "test_check_cli_mldsa_cfg.CheckCliMldsaCfgTest.test_a",
            "test_githooks_zero_diff.PrePushZeroDiffTest.test_pre_push_fast_paths_zero_diff_empty_commit_multi_ref_and_fail_open",
            "test_githooks_zero_diff.PrePushZeroDiffTest.test_a",
            "test_naming_guard.PrePushNamingGuardHookTest.test_pre_push_scopes_naming_guard_to_rev_range_and_falls_back_when_required",
            "test_gha_sccache_and_scoped_caches.GhaSccacheTest.test_a",
            "test_gha_sccache_and_scoped_caches.GhaSccacheTest.test_b",
            "test_ci_runner.CiRunnerTest.test_idle_container_stops_for_refresh_while_busy_container_finishes",
            "test_ci_runner.CiRunnerTest.test_a",
            "test_ci_runner.CiRunnerTest.test_b",
            "test_ci_runner.CiRunnerTest.test_c",
            "test_ci_runner.CiRunnerTest.test_d",
            "test_ci_scope.CiScopeTest.test_non_rust_paths_and_static_scripts_scope_and_allowlist",
            "test_ci_scope.CiScopeTest.test_a",
            "test_ci_scope.CiScopeTest.test_b",
            "test_ci_scope.CiScopeTest.test_c",
            "test_ci_scope.CiScopeTest.test_d",
            "test_githooks_pre_commit.PreCommitHooksTest.test_a",
            "test_githooks_pre_commit.PreCommitHooksTest.test_b",
            "test_githooks_pre_commit.PreCommitHooksTest.test_c",
            "test_githooks_pre_commit.PreCommitHooksTest.test_d",
            "test_githooks_worker.CheckShWorkerHooksTest.test_a",
            "test_githooks_worker.CheckShWorkerHooksTest.test_b",
            "test_naming_guard.NamingTest.test_a",
            "test_naming_guard.NamingTest.test_b",
            "test_naming_guard.NamingTest.test_c",
            "test_naming_guard.NamingTest.test_d",
            "test_check_static_workers.StaticWorkersTest.test_a",
            "test_check_static_workers.StaticWorkersTest.test_b",
            "test_cargo_env_windows_linker.CargoEnvTest.test_cargo_linker",
        ]

        batches = run_tests._build_batches(test_ids, workers=4)

        # Every discovered test ID is preserved exactly once.
        flattened = [tid for batch in batches for tid in batch]
        self.assertEqual(len(flattened), len(test_ids))
        self.assertEqual(set(flattened), set(test_ids))

        # Slow methods and cargo tests are isolated as singletons at the front.
        expected_front_singletons = [
            ["test_githooks_worker.CheckShWorkerHooksTest.test_check_sh_worker_scopes_static_firewall_and_clippy_for_changed_crates"],
            ["test_githooks_worker.CheckShWorkerHooksTest.test_check_sh_worker_fail_closed_on_root_manifest"],
            ["test_githooks_worker.CheckShWorkerHooksTest.test_check_sh_worker_handles_deleted_and_mixed_changed_files"],
            ["test_githooks_worker.CheckShWorkerHooksTest.test_check_sh_worker_fail_closed_on_unreadable_manifest"],
            ["test_githooks_worker.CheckShWorkerHooksTest.test_check_sh_worker_fail_closed_on_empty_manifest"],
            ["test_githooks_worker.CheckShWorkerHooksTest.test_check_sh_worker_fail_closed_on_absent_manifest"],
            ["test_cli_docs_coverage.CliDocsCoverageTests.test_repo_passes_with_full_coverage"],
            ["test_check_cli_mldsa_cfg.CheckCliMldsaCfgTest.test_clean_workspace_passes"],
            ["test_githooks_zero_diff.PrePushZeroDiffTest.test_pre_push_fast_paths_zero_diff_empty_commit_multi_ref_and_fail_open"],
            ["test_naming_guard.PrePushNamingGuardHookTest.test_pre_push_scopes_naming_guard_to_rev_range_and_falls_back_when_required"],
            ["test_cargo_env_windows_linker.CargoEnvTest.test_cargo_linker"],
        ]
        self.assertEqual(batches[: len(expected_front_singletons)], expected_front_singletons)

        # Legacy fast-now methods are no longer treated as slow singletons.
        self.assertFalse(
            run_tests._is_singleton_test(
                "test_ci_runner.CiRunnerTest.test_idle_container_stops_for_refresh_while_busy_container_finishes"
            )
        )
        self.assertFalse(
            run_tests._is_singleton_test(
                "test_ci_scope.CiScopeTest.test_non_rust_paths_and_static_scripts_scope_and_allowlist"
            )
        )

        # Batches are ordered by (-weight, -len, first_id).
        priorities = [run_tests._batch_priority(batch) for batch in batches]
        self.assertEqual(priorities, sorted(priorities))

        # Every heavy module batch precedes fast and unknown modules.
        heavy_modules = set(run_tests._MODULE_TEST_WEIGHTS) | {
            "test_cargo_env_windows_linker",
        }
        fast_indices = [
            idx
            for idx, batch in enumerate(batches)
            if batch[0].split(".", 1)[0] not in heavy_modules
        ]
        heavy_indices = [
            idx
            for idx, batch in enumerate(batches)
            if batch[0].split(".", 1)[0] in heavy_modules
        ]
        self.assertTrue(fast_indices and heavy_indices)
        self.assertLess(max(heavy_indices), min(fast_indices))

    def test_unknown_module_uses_default_weight(self) -> None:
        tid = "test_brand_new_module.BrandNewTest.test_something"
        self.assertEqual(run_tests._test_weight(tid), run_tests._DEFAULT_TEST_WEIGHT)
        batches = run_tests._build_batches([tid], workers=4)
        self.assertEqual(batches, [[tid]])

    def test_githooks_uses_balanced_chunks_instead_of_two_test_microbatches(self) -> None:
        githooks_ids = [
            f"test_githooks_pre_commit.PreCommitHooksTest.test_case_{idx:02d}" for idx in range(44)
        ]
        batches = run_tests._build_batches(githooks_ids, workers=4)

        self.assertEqual(len(batches), 11)
        self.assertTrue(all(len(batch) == 4 for batch in batches))
        flattened = [tid for batch in batches for tid in batch]
        self.assertEqual(flattened, sorted(githooks_ids))

    def test_slow_hook_and_worker_tests_run_as_high_priority_singletons(self) -> None:
        slow_ids = [
            "test_check_cli_mldsa_cfg.CheckCliMldsaCfgTest.test_rejects_mldsa_context_cfg_gates_in_all_cli_crates",
            "test_naming_guard.PrePushNamingGuardHookTest.test_pre_push_scopes_naming_guard_to_rev_range_and_falls_back_when_required",
            "test_check_static_workers.CheckShCiStaticBehaviorTest.test_check_sh_active_units_capture_for_ci_build_static_and_lanes",
            "test_githooks_worker.CheckShWorkerHooksTest.test_check_sh_worker_scopes_static_firewall_and_clippy_for_changed_crates",
            "test_githooks_worker.CheckShWorkerHooksTest.test_check_sh_worker_handles_deleted_and_mixed_changed_files",
        ]
        regular_githooks = [
            f"test_githooks_worker.CheckShWorkerHooksTest.test_regular_{idx:02d}" for idx in range(8)
        ]
        batches = run_tests._build_batches(slow_ids + regular_githooks, workers=4)

        for tid in slow_ids:
            self.assertIn([tid], batches, f"{tid} must be scheduled as a singleton")

        slow_indices = [batches.index([tid]) for tid in slow_ids]
        regular_indices = [
            idx for idx, batch in enumerate(batches) if batch[0] in regular_githooks
        ]
        self.assertTrue(regular_indices)
        self.assertLess(max(slow_indices), min(regular_indices))

    def test_fast_modules_use_larger_chunks_to_reduce_batch_loading_overhead(self) -> None:
        fast_ids = [
            f"test_fast_suite.FastSuiteTest.test_case_{idx:02d}" for idx in range(36)
        ]
        batches = run_tests._build_batches(fast_ids, workers=4)

        self.assertEqual([len(batch) for batch in batches], [16, 16, 4])
        flattened = [tid for batch in batches for tid in batch]
        self.assertEqual(flattened, sorted(fast_ids))

        small_fast_ids = [
            f"test_fast_small.FastSmallTest.test_case_{idx:02d}" for idx in range(12)
        ]
        small_batches = run_tests._build_batches(small_fast_ids, workers=8)
        self.assertEqual(small_batches, [sorted(small_fast_ids)])

    def test_single_worker_preserves_all_ids(self) -> None:
        test_ids = [
            "test_githooks_worker.CheckShWorkerHooksTest.test_check_sh_worker_scopes_static_firewall_and_clippy_for_changed_crates",
            "test_githooks_worker.CheckShWorkerHooksTest.test_fast",
            "test_alpha.AlphaTest.test_1",
            "test_alpha.AlphaTest.test_2",
        ]
        batches = run_tests._build_batches(test_ids, workers=1)
        flattened = [tid for batch in batches for tid in batch]
        self.assertEqual(set(flattened), set(test_ids))
        self.assertEqual(len(flattened), len(test_ids))

    def test_runner_cli_paths_stdin_and_failure_reporting_intact(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            suite_dir = Path(tmp)
            shutil.copy2(AUTOMATION_DIR / "run_tests.py", suite_dir / "run_tests.py")
            (suite_dir / "test_one.py").write_text(
                "import unittest\n\n\nclass OneTest(unittest.TestCase):\n    def test_ok(self):\n        self.assertTrue(True)\n",
                encoding="utf-8",
            )
            (suite_dir / "test_two.py").write_text(
                "import unittest\n\n\nclass TwoTest(unittest.TestCase):\n    def test_fail(self):\n        self.assertEqual(1, 2)\n",
                encoding="utf-8",
            )

            targeted = subprocess.run(
                [sys.executable, str(suite_dir / "run_tests.py"), "--paths-stdin", "-j", "2"],
                input="scripts/automation/test_one.py\n",
                capture_output=True,
                text=True,
            )
            self.assertEqual(targeted.returncode, 0, targeted.stdout + targeted.stderr)
            self.assertIn("OK", targeted.stderr)
            self.assertIn("Ran 1 test", targeted.stderr)

            failing = subprocess.run(
                [sys.executable, str(suite_dir / "run_tests.py"), "--start-method", "spawn", "-j", "2"],
                capture_output=True,
                text=True,
            )
            self.assertNotEqual(failing.returncode, 0)
            self.assertIn("FAIL: test_fail", failing.stderr)
            self.assertIn("FAILED (failures=1)", failing.stderr)


@unittest.skipUnless(
    shutil.which("git") and shutil.which("sh") and shutil.which("bash"),
    "hook template cache tests need git, sh, and bash",
)
class GitHooksTemplateCacheTest(unittest.TestCase):
    def test_template_cache_reused_across_setupclass_and_remains_unmodified(self) -> None:
        githooks_test_support.GitHooksTestBase.setUpClass()
        first_rename = githooks_test_support.GitHooksTestBase._template_rename_repo
        first_hook = githooks_test_support.GitHooksTestBase._template_hook_repo
        self.assertTrue(first_rename.is_dir())
        self.assertTrue(first_hook.is_dir())

        # Second setUpClass in the same worker process reuses the exact same template dirs.
        githooks_test_support.GitHooksTestBase.tearDownClass()
        githooks_test_support.GitHooksTestBase.setUpClass()
        self.assertEqual(githooks_test_support.GitHooksTestBase._template_rename_repo, first_rename)
        self.assertEqual(githooks_test_support.GitHooksTestBase._template_hook_repo, first_hook)

        # Copying into a per-test directory and mutating it never touches the template repos.
        case = githooks_test_support.GitHooksTestBase("setUp")
        case.setUp()
        try:
            case.init_rename_repo()
            (case.repo / "mutated.txt").write_text("mutation\n", encoding="utf-8")
            self.assertFalse((first_rename / "mutated.txt").exists())
            case.init_hook_repo()
            (case.repo / "hook_mutated.txt").write_text("mutation\n", encoding="utf-8")
            self.assertFalse((first_hook / "hook_mutated.txt").exists())
        finally:
            case.doCleanups()

    def test_cleanup_template_cache_tolerates_missing_directory(self) -> None:
        fixture = githooks_test_support.get_default_template_fixture()
        tmp_dir = Path(fixture[0].name)
        self.assertTrue(tmp_dir.exists())

        # Simulate directory already removed before atexit cleanup runs.
        shutil.rmtree(tmp_dir)
        self.assertFalse(tmp_dir.exists())
        githooks_test_support.cleanup_template_cache()
        self.assertIsNone(githooks_test_support._TEMPLATE_CACHE)

        # Subsequent call re-initializes cleanly.
        rebuilt = githooks_test_support.get_default_template_fixture()
        self.assertTrue(rebuilt[1].exists())
        self.assertTrue(rebuilt[3].exists())


if __name__ == "__main__":
    unittest.main()
