import json
import os
import re
import subprocess
import sys
import unittest

from ci_scope_test_support import (
    BASH,
    CHECK_WORKFLOW,
    CiScopeTestBase,
    GRAPH_HELPER,
    ROOT,
    expected_check_outputs,
    git,
    parse_kv,
)


class CiScopeWorkflowContractsTest(CiScopeTestBase):
    def test_classify_stdin_cache_pruning_scope(self) -> None:
        trigger_paths = (
            ".github/workflows/check.yml",
            "scripts/check.ps1",
            "scripts/check.sh",
            "scripts/prune-target-cache.py",
            "scripts/prune_target_cache_units.py",
            "scripts/prune-gha-target-caches.py",
        )
        for path in trigger_paths:
            with self.subTest(trigger_path=path):
                out = self.run_classify_stdin(f"{path}\n", mode="check")
                self.assertEqual(out["cache_pruning"], "true")

        non_trigger_paths = (
            "crates/pqvcs-kernel/src/lib.rs",
            "crates/pqvcs-cli/src/main.rs",
            "docs/architecture.md",
            "scripts/ci-scope.sh",
            "scripts/restore-git-mtime.py",
            ".github/workflows/codeql.yml",
        )
        for path in non_trigger_paths:
            with self.subTest(non_trigger_path=path):
                out = self.run_classify_stdin(f"{path}\n", mode="check")
                self.assertEqual(out["cache_pruning"], "false")

        # Empty input fails open to cache_pruning=true.
        self.assertEqual(self.run_classify_stdin("", mode="check")["cache_pruning"], "true")

    def test_check_workflow_scoped_cache_pruning_dry_run_contract(self) -> None:
        workflow_text = CHECK_WORKFLOW.read_text(encoding="utf-8")

        # Scope job must expose cache_pruning.
        scope_body = self._extract_check_workflow_job_body(workflow_text, "scope")
        self.assertIn(
            "cache_pruning: ${{ steps.scope.outputs.cache_pruning }}",
            scope_body,
            "scope must expose cache_pruning output",
        )

        # All compile jobs must run Prepare & Prune with active-units,
        # while keeping Save target cache strictly main-push-only.
        for job_name in (
            "linux_build",
            "linux_static",
            "linux_secondary",
            "windows_build",
            "windows_static",
            "windows_e5",
            "windows_secondary_build",
            "macos_build",
            "macos_clippy",
            "macos_secondary",
        ):
            with self.subTest(compile_job=job_name):
                body = self._extract_check_workflow_job_body(workflow_text, job_name)
                pr_clause = (
                    "(github.event_name == 'pull_request' && "
                    "needs.scope.outputs.cache_pruning == 'true')"
                )

                prep_match = re.search(
                    r"^      - name: Prepare target cache pruning\n(.*?)(?=^      - |\Z)",
                    body,
                    flags=re.MULTILINE | re.DOTALL,
                )
                self.assertIsNotNone(prep_match, f"{job_name} missing Prepare target cache pruning")
                assert prep_match is not None
                self.assertIn(pr_clause, prep_match.group(1))
                self.assertIn("--prepare", prep_match.group(1))
                self.assertIn("CARGO_ACTIVE_UNITS_FILE=", prep_match.group(1))
                if not job_name.startswith("windows_"):
                    self.assertIn("--skip-atime-rewind", prep_match.group(1))
                if job_name.startswith("linux_"):
                    self.assertIn('--active-units-file "${CARGO_ACTIVE_UNITS_FILE:-}"', body)
                if job_name.startswith("macos_"):
                    self.assertIn("--message-format=json-render-diagnostics", body)

                prune_match = re.search(
                    r"^      - name: Prune stale target artifacts\n(.*?)(?=^      - |\Z)",
                    body,
                    flags=re.MULTILINE | re.DOTALL,
                )
                self.assertIsNotNone(prune_match, f"{job_name} missing Prune stale target artifacts")
                assert prune_match is not None
                self.assertIn(pr_clause, prune_match.group(1))
                self.assertIn("--active-units", prune_match.group(1))
                self.assertIn("--dry-run", prune_match.group(1))

                save_match = re.search(
                    r"^      - name: Save target cache\n(.*?)(?=^      - |\Z)",
                    body,
                    flags=re.MULTILINE | re.DOTALL,
                )
                self.assertIsNotNone(save_match, f"{job_name} missing Save target cache")
                assert save_match is not None
                save_if = next(
                    (
                        line.strip()
                        for line in save_match.group(1).splitlines()
                        if line.strip().startswith("if:")
                    ),
                    "",
                )
                expected_save_if = (
                    "if: runner.environment == 'github-hosted' && github.event_name == 'push' && github.ref == 'refs/heads/main' && steps.target_cache.outputs.cache-hit != 'true'"
                )
                if job_name == "windows_build":
                    expected_save_if += " && steps.prune_target_cache.outputs.should_save == 'true'"
                self.assertEqual(save_if, expected_save_if)

        bencher_text = (ROOT / ".github" / "workflows" / "bencher.yml").read_text(encoding="utf-8")
        for needle in ("--prepare --skip-atime-rewind", "CARGO_ACTIVE_UNITS_FILE=", "--message-format=json-render-diagnostics", "--active-units"):
            self.assertIn(needle, bencher_text)

        # Read-only PR dry-run cache pruning job must not request actions: write.
        dry_run_body = self._extract_check_workflow_job_body(
            workflow_text, "prune_target_caches_dry_run"
        )
        self.assertIn(
            "if: github.event_name == 'pull_request' && needs.scope.outputs.skip != 'true' && needs.scope.outputs.cache_pruning == 'true'",
            dry_run_body,
        )
        perm_match = re.search(
            r"^    permissions:\n(.*?)(?=^    [A-Za-z0-9_-]+:|\Z)",
            dry_run_body,
            flags=re.MULTILINE | re.DOTALL,
        )
        self.assertIsNotNone(perm_match)
        assert perm_match is not None
        perm_lines = {
            line.strip() for line in perm_match.group(1).splitlines() if line.strip()
        }
        self.assertEqual(
            perm_lines,
            {"actions: read", "contents: read", "pull-requests: read"},
        )
        self.assertNotIn("actions: write", dry_run_body)
        self.assertIn(
            "python3 scripts/prune-gha-target-caches.py --ref refs/heads/main --keep 1 --dry-run",
            dry_run_body,
        )

        # Live prune_target_caches job must remain push-to-main only.
        live_prune_body = self._extract_check_workflow_job_body(
            workflow_text, "prune_target_caches"
        )
        self.assertIn(
            "if: always() && github.event_name == 'push' && github.ref == 'refs/heads/main'",
            live_prune_body,
        )

        # Linux aggregator must depend on and enforce prune_target_caches_dry_run.
        linux_body = self._extract_check_workflow_job_body(workflow_text, "linux")
        self.assertIn("prune_target_caches_dry_run", linux_body)

    def test_check_mode_pr_secondary_lane_closures_against_real_workspace(self) -> None:
        cases = (
            ("sim_tests_only", ["crates/pqvcs-server-sim/tests/pr545.rs"], False, False, False, False),
            ("bench_crate_only", ["crates/pqvcs-bench/src/lib.rs"], False, False, False, False),
            ("hosted_service_no_doctest", ["crates/pqvcs-hosted-service/src/lib.rs"], False, False, False, False),
            ("hosted_store_no_doctest", ["crates/pqvcs-hosted-store/src/lib.rs"], False, False, False, False),
            ("sim_lib_no_doctest_dep", ["crates/pqvcs-server-sim/src/lib.rs"], False, False, False, False),
            ("concealment_doctest", ["crates/pqvcs-server-concealment/src/lib.rs"], False, False, True, True),
            ("server_ops_e5", ["crates/pqvcs-server-ops/src/lib.rs"], False, False, True, False),
            ("wire_test_support_dev_dep_of_e5_root", ["crates/pqvcs-wire-test-support/src/lib.rs"], False, False, True, False),
            ("sign_no_default_only", ["crates/pqvcs-sign/src/lib.rs"], False, True, False, False),
            ("cli_fault_and_no_default", ["crates/pqvcs-cli/src/main.rs"], True, True, False, False),
            ("kernel_fault_and_no_default_decoupled_from_e5", ["crates/pqvcs-kernel/src/lib.rs"], True, True, False, False),
            ("wire_all_closures", ["crates/pqvcs-wire/src/lib.rs"], True, True, True, True),
            ("sim_tests_plus_readme", ["crates/pqvcs-server-sim/tests/pr545.rs", "README.md"], False, False, False, False),
            ("bench_plus_sidecar_manifest", ["crates/pqvcs-bench/src/lib.rs", "sidecars/sentry-telemetry/Cargo.toml"], False, False, False, False),
            ("bench_plus_sidecar_lock", ["crates/pqvcs-bench/src/lib.rs", "sidecars/sentry-telemetry/Cargo.lock"], False, False, False, False),
            ("bench_plus_sidecar_src", ["crates/pqvcs-bench/src/lib.rs", "sidecars/sentry-telemetry/src/main.rs"], False, False, False, False),
            ("sim_tests_plus_ci_scope_fails_closed", ["crates/pqvcs-server-sim/tests/pr545.rs", "scripts/ci-scope.sh"], True, True, True, True),
        )
        for label, rel_paths, exp_fault, exp_no_default, exp_e5, exp_doctest in cases:
            expected = expected_check_outputs(
                True,
                False,
                sign_action=any(p.startswith("crates/pqvcs-sign/") for p in rel_paths),
                fault=exp_fault,
                no_default=exp_no_default,
                e5=exp_e5,
                doctest=exp_doctest,
            )
            with self.subTest(case=label):
                self.assertEqual(self.evaluate_check_pr_in_process(rel_paths), expected)
                if label in self._workspace_pr_shas:
                    out = self.run_gha_mode(
                        self._workspace_template_repo,
                        {
                            "EVENT_NAME": "pull_request",
                            "BASE_SHA": self._workspace_base_sha,
                            "HEAD_SHA": self._workspace_pr_shas[label],
                        },
                        mode="check",
                    )
                    self.assertEqual(out, expected)

    def test_check_mode_pr_doctest_enabled_crate_and_dev_dep_trigger_doctest_without_e5(self) -> None:
        repo, _ = self.init_workspace_repo()
        hosted_manifest = repo / "crates" / "pqvcs-hosted-service" / "Cargo.toml"
        hosted_manifest.write_text(
            hosted_manifest.read_text(encoding="utf-8").replace("doctest = false\n", ""),
            encoding="utf-8",
        )
        mutated_graph = self._ci_scope_graph.load_workspace_graph(repo)

        cases = (
            ("hosted_service_doctest", "crates/pqvcs-hosted-service/src/lib.rs"),
            ("sim_lib_dev_dep_of_doctest", "crates/pqvcs-server-sim/src/lib.rs"),
        )
        for label, rel_path in cases:
            with self.subTest(case=label):
                lanes = self._ci_scope_graph.classify_secondary_lanes_for_graph(
                    mutated_graph, [rel_path]
                )
                self.assertEqual(lanes, {"fault": False, "no_default": False, "e5": False, "doctest": True})

        # Verify end-to-end GHA check mode on the mutated workspace repo.
        git(repo, "add", "crates/pqvcs-hosted-service/Cargo.toml")
        git(repo, "commit", "-m", "enable doctests on pqvcs-hosted-service")
        base = git(repo, "rev-parse", "HEAD")
        target = repo / "crates/pqvcs-server-sim/src/lib.rs"
        target.write_text("// change sim_lib_dev_dep_of_doctest\n", encoding="utf-8")
        git(repo, "add", "crates/pqvcs-server-sim/src/lib.rs")
        git(repo, "commit", "-m", "sim_lib_dev_dep_of_doctest")
        head = git(repo, "rev-parse", "HEAD")

        out = self.run_gha_mode(
            repo,
            {
                "EVENT_NAME": "pull_request",
                "BASE_SHA": base,
                "HEAD_SHA": head,
            },
            mode="check",
        )
        self.assertEqual(
            out,
            expected_check_outputs(
                True,
                False,
                sign_action=False,
                fault=False,
                no_default=False,
                e5=False,
                doctest=True,
            ),
        )

    def test_check_mode_pr_fail_closed_triggers_and_graph_errors(self) -> None:
        fail_closed_cases = (
            ("root_cargo_toml", "Cargo.toml", False, True, True, False),
            ("cargo_lock", "Cargo.lock", False, True, True, False),
            ("rust_toolchain", "rust-toolchain.toml", False, True, True, False),
            ("cargo_config", ".cargo/config.toml", False, True, True, False),
            ("deny_toml", "deny.toml", False, True, True, False),
            ("supply_chain", "supply-chain/approved-graph.toml", False, True, True, False),
            ("check_sh", "scripts/check.sh", False, True, False, True),
            ("check_ps1", "scripts/check.ps1", False, False, True, True),
            ("check_workflow", ".github/workflows/check.yml", True, True, True, True),
            ("sidecar_other", "sidecars/other/src/main.rs", False, True, True, False),
            ("sidecar_other_manifest", "sidecars/other/Cargo.toml", False, True, True, False),
            ("unknown_crate_dir", "crates/pqvcs-unknown/src/lib.rs", False, True, True, False),
            ("unknown_top_level", "new-top-level/file.txt", False, True, True, False),
        )
        for label, rel_path, exp_actions, exp_linux_rust, exp_windows_rust, exp_cache_pruning in fail_closed_cases:
            expected = expected_check_outputs(
                True,
                exp_actions,
                linux_rust=exp_linux_rust,
                windows_rust=exp_windows_rust,
                cache_pruning=exp_cache_pruning,
                sign_action=rel_path in {
                    "Cargo.toml",
                    "Cargo.lock",
                    "rust-toolchain.toml",
                },
                fault=True,
                no_default=True,
                e5=True,
            )
            with self.subTest(case=label):
                self.assertEqual(self.evaluate_check_pr_in_process([rel_path]), expected)
                if label in self._workspace_pr_shas:
                    out = self.run_gha_mode(
                        self._workspace_template_repo,
                        {
                            "EVENT_NAME": "pull_request",
                            "BASE_SHA": self._workspace_base_sha,
                            "HEAD_SHA": self._workspace_pr_shas[label],
                        },
                        mode="check",
                    )
                    self.assertEqual(out, expected)

        # Explicit subprocess CLI contract checks for scripts/ci-scope-graph.py:
        # valid invocation stdout format and non-zero exit on invalid CLI / missing manifest.
        with self.subTest(case="graph_cli_valid"):
            graph_ok = subprocess.run(
                [sys.executable, str(GRAPH_HELPER), "--repo-root", str(ROOT)],
                input="crates/pqvcs-bench/src/lib.rs\nREADME.md\n",
                capture_output=True,
                text=True,
                check=True,
            )
            self.assertEqual(
                parse_kv(graph_ok.stdout),
                {"fault": "false", "no_default": "false", "e5": "false", "doctest": "false"},
            )

        with self.subTest(case="graph_cli_invalid_repo_root"):
            graph_err = subprocess.run(
                [sys.executable, str(GRAPH_HELPER), "--repo-root", str(self.tmp_root / "missing")],
                input="crates/pqvcs-bench/src/lib.rs\n",
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertNotEqual(graph_err.returncode, 0)

        # Malformed root Cargo.toml on an isolated crate PR must fail closed.
        # Copy the read-only workspace fixture so mutation stays isolated.
        repo, base = self.init_workspace_repo()
        (repo / "Cargo.toml").write_text("[workspace\nbroken toml\n", encoding="utf-8")

        out = self.run_gha_mode(
            repo,
            {
                "EVENT_NAME": "pull_request",
                "BASE_SHA": base,
                "HEAD_SHA": self._workspace_pr_shas["sim_tests_only"],
            },
            mode="check",
        )
        self.assertEqual(out, expected_check_outputs(True, False, fault=True, no_default=True, e5=True))

    def test_check_mode_push_scoping_and_fail_closed_events(self) -> None:
        repo = self._workspace_template_repo
        base = self._workspace_base_sha
        head = self._workspace_pr_shas["sim_tests_only"]

        # Linear push to main with an isolated crate change scopes secondary lanes via ci-scope-graph.py.
        bin_dir, config_path, _ = self.install_gh_json_stub()
        config_path.write_text(
            json.dumps(
                {
                    "repos/danielrwhitaker/ordinality/actions/workflows/check.yml/runs": {
                        "json": {
                            "workflow_runs": [
                                {
                                    "id": 900,
                                    "event": "push",
                                    "conclusion": "success",
                                    "head_sha": base,
                                }
                            ]
                        }
                    }
                }
            ),
            encoding="utf-8",
        )
        push_out = self.run_gha_mode(
            repo,
            {
                "PATH": str(bin_dir) + os.pathsep + os.environ.get("PATH", ""),
                "GH_API_CONFIG": str(config_path),
                "EVENT_NAME": "push",
                "EVENT_FORCED": "false",
                "BASE_SHA": base,
                "HEAD_SHA": head,
                "GH_REPO": "danielrwhitaker/ordinality",
                "WORKFLOW_FILE": "check.yml",
                "REF_NAME": "main",
                "CURRENT_RUN_ID": "901",
            },
            mode="check",
        )
        self.assertEqual(push_out, expected_check_outputs(True, False, fault=False, no_default=False, e5=False, doctest=False))

        # workflow_dispatch and schedule always fail closed with all secondary lanes and doctests enabled.
        for event in ("workflow_dispatch", "schedule"):
            with self.subTest(event=event):
                out = self.run_gha_mode(
                    repo,
                    {"EVENT_NAME": event, "BASE_SHA": head, "HEAD_SHA": head},
                    mode="check",
                )
                self.assertEqual(
                    out,
                    expected_check_outputs(True, True, cache_pruning=True, fault=True, no_default=True, e5=True, doctest=True),
                )

    def test_static_jobs_check_preinstalled_cargo_deny_before_cache(self) -> None:
        workflow_text = CHECK_WORKFLOW.read_text(encoding="utf-8")
        linux_body = self._extract_check_workflow_job_body(workflow_text, "linux_static")
        preinstalled_pos = linux_body.find("- name: Check preinstalled cargo-deny")
        cache_pos = linux_body.find("- name: Cache cargo-deny")
        install_pos = linux_body.find("- name: Install cargo-deny")
        self.assertGreater(preinstalled_pos, -1)
        self.assertGreater(cache_pos, preinstalled_pos)
        self.assertGreater(install_pos, cache_pos)
        cache_step = re.search(r"^      - name: Cache cargo-deny\n(.*?)(?=^      - |\Z)", linux_body, flags=re.MULTILINE | re.DOTALL)
        self.assertIsNotNone(cache_step)
        assert cache_step is not None
        cache_lines = {line.strip() for line in cache_step.group(1).splitlines()}
        self.assertIn("id: cargo_deny_cache", cache_lines)
        self.assertIn("if: runner.environment == 'github-hosted' && steps.preinstalled.outputs.deny != 'true'", cache_lines)
        install_step = re.search(r"^      - name: Install cargo-deny\n(.*?)(?=^      - |\Z)", linux_body, flags=re.MULTILINE | re.DOTALL)
        self.assertIsNotNone(install_step)
        assert install_step is not None
        install_lines = {line.strip() for line in install_step.group(1).splitlines()}
        self.assertIn("if: steps.preinstalled.outputs.deny != 'true' && steps.cargo_deny_cache.outputs.cache-hit != 'true'", install_lines)
        windows_body = self._extract_check_workflow_job_body(workflow_text, "windows_static")
        self.assertNotIn("cargo-deny", windows_body)

    def test_static_jobs_cache_cargo_deny_advisory_db(self) -> None:
        workflow_text = CHECK_WORKFLOW.read_text(encoding="utf-8")
        linux_body = self._extract_check_workflow_job_body(workflow_text, "linux_static")
        restore_pos = linux_body.find("- name: Restore cargo-deny advisory-db cache")
        run_pos = linux_body.find("- name: Run Linux static checks")
        save_pos = linux_body.find("- name: Save cargo-deny advisory-db cache")
        self.assertGreater(restore_pos, -1)
        self.assertGreater(run_pos, restore_pos)
        self.assertGreater(save_pos, run_pos)
        restore_step = re.search(r"^      - name: Restore cargo-deny advisory-db cache\n(.*?)(?=^      - |\Z)", linux_body, flags=re.MULTILINE | re.DOTALL)
        assert restore_step is not None
        restore_lines = {line.strip() for line in restore_step.group(1).splitlines()}
        self.assertIn("id: cargo_deny_advisory_db_cache", restore_lines)
        self.assertIn("if: runner.environment == 'github-hosted'", restore_lines)
        self.assertIn("path: ~/.cargo/advisory-dbs", restore_lines)
        self.assertIn("key: cargo-deny-advisory-db-${{ runner.os }}-${{ runner.arch }}-${{ needs.scope.outputs.cache_bucket }}", restore_lines)
        self.assertIn("cargo-deny-advisory-db-${{ runner.os }}-${{ runner.arch }}-", restore_lines)
        save_step = re.search(r"^      - name: Save cargo-deny advisory-db cache\n(.*?)(?=^      - |\Z)", linux_body, flags=re.MULTILINE | re.DOTALL)
        assert save_step is not None
        save_lines = {line.strip() for line in save_step.group(1).splitlines()}
        self.assertIn("if: runner.environment == 'github-hosted' && github.event_name == 'push' && github.ref == 'refs/heads/main' && steps.cargo_deny_advisory_db_cache.outputs.cache-hit != 'true'", save_lines)
        self.assertIn("path: ~/.cargo/advisory-dbs", save_lines)
        self.assertIn("key: ${{ steps.cargo_deny_advisory_db_cache.outputs.cache-primary-key }}", save_lines)
        windows_body = self._extract_check_workflow_job_body(workflow_text, "windows_static")
        self.assertNotIn("advisory-db", windows_body)

    def test_non_rust_paths_and_static_scripts_scope_and_allowlist(self) -> None:
        non_rust_paths = (
            "infra/pulumi/.gitignore",
            "infra/pulumi/Pulumi.dev.yaml",
            "infra/pulumi/Pulumi.yaml",
            "infra/pulumi/esc/ordinality-dev.yaml",
            "infra/pulumi/index.ts",
            "infra/pulumi/package-lock.json",
            "infra/pulumi/package.json",
            "infra/pulumi/policy/PulumiPolicy.yaml",
            "infra/pulumi/policy/index.ts",
            "infra/pulumi/policy/package.json",
            "infra/pulumi/policy/tsconfig.json",
            "infra/pulumi/tsconfig.json",
            "scripts/install-ord.ps1",
            ".github/ISSUE_TEMPLATE/bug_report.yml",
            ".github/ISSUE_TEMPLATE/config.yml",
            ".github/ISSUE_TEMPLATE/feature_request.yml",
            ".github/badges/license-apache-2.0.svg",
            "Dockerfile",
            ".dockerignore",
            ".devcontainer/devcontainer.json",
            "examples/ci/sign-release.yml",
            "examples/ci/verify-proofs.yml",
            "actions/compare-repro-records/action.yml",
            "actions/verify-proof/action.yml",
            "actions/verify-proof/run.sh",
        )
        static_script_paths = (
            "scripts/check_fmt.py",
            "scripts/test_check_fmt.py",
            "scripts/naming-guard.py", "scripts/naming-guard-baseline.json",
            "scripts/check-no-path-attrs.py",
            "scripts/check-wildcard-reexports.py",
            "scripts/test_check_wildcard_reexports.py",
            "scripts/check-python-imports.py",
            "scripts/test_check_python_imports.py",
            "scripts/check-cli-mldsa-cfg.py",
            "scripts/check-file-size-ratchet.py",
            "scripts/file-size-ratchet-baseline.json",
            "scripts/check-cli-docs-coverage.py",
            "scripts/prune-target-cache.py",
            "scripts/prune_target_cache_units.py",
            "scripts/test_artifact_schemas.py",
            "scripts/test_artifact_schemas_batch.py",
            "scripts/validate_artifact_schemas.py",
            "scripts/test_doc_honesty.py",
        )

        # Empty diff must fail open to static_scripts=true, conformance_static=true, docs_static=true, and binary_replay=true as well.
        for mode in ("check", "codeql"):
            empty_out = self.run_classify_stdin("", mode=mode, include_metadata=True)
            self.assertEqual({k: empty_out[k] for k in ("static_scripts", "conformance_static", "docs_static", "binary_replay", "rust")}, {"static_scripts": "true", "conformance_static": "true", "docs_static": "true", "binary_replay": "true", "rust": "true"})

        for path in non_rust_paths:
            for mode in ("check", "codeql"):
                with self.subTest(non_rust_path=path, mode=mode):
                    out = self.run_classify_stdin(f"{path}\n", mode=mode, include_metadata=True)
                    self.assertEqual({k: out[k] for k in ("rust", "linux_rust", "windows_rust", "static_scripts", "deps")}, {"rust": "false", "linux_rust": "false", "windows_rust": "false", "static_scripts": "false", "deps": "false"})

        for path in static_script_paths:
            with self.subTest(static_script_path=path):
                out_check = self.run_classify_stdin(f"{path}\n", mode="check", include_metadata=True)
                self.assertEqual({k: out_check[k] for k in ("static_scripts", "rust", "linux_rust", "windows_rust", "deps", "tier")}, {"static_scripts": "true", "rust": "false", "linux_rust": "false", "windows_rust": "false", "deps": "false", "tier": "automation"})
                out_codeql = self.run_classify_stdin(f"{path}\n", mode="codeql", include_metadata=True)
                self.assertEqual((out_codeql["static_scripts"], out_codeql["rust"]), ("true", "false"))

        # All 20 non-Rust paths and 13 static scripts must remain allowlisted in ci-scope-graph.py
        # when paired with a crate-local change that needs no secondary lanes.
        for path in (*non_rust_paths, *static_script_paths):
            with self.subTest(graph_allowlist_path=path):
                self.assertEqual(self.classify_graph_in_process(["crates/pqvcs-bench/src/lib.rs", path]), {"fault": "false", "no_default": "false", "e5": "false", "doctest": "false"})

        # Preserve existing Rust coverage for artifacts/* and scope standalone sidecars/sentry-telemetry/Cargo.{toml,lock}.
        artifact_out = self.run_classify_stdin("artifacts/m5-handoff/m5-handoff-packet.schema.json\n", mode="check", include_metadata=True)
        self.assertEqual({k: artifact_out[k] for k in ("rust", "linux_rust", "windows_rust", "static_scripts")}, {"rust": "true", "linux_rust": "true", "windows_rust": "true", "static_scripts": "false"})

        for sidecar_manifest in ("sidecars/sentry-telemetry/Cargo.toml", "sidecars/sentry-telemetry/Cargo.lock"):
            with self.subTest(sidecar_manifest=sidecar_manifest):
                out = self.run_classify_stdin(f"{sidecar_manifest}\n", mode="check", include_metadata=True)
                self.assertEqual(
                    {k: out[k] for k in ("sentry_sidecar", "docs_static", "deps", "rust", "linux_rust", "windows_rust", "macos_rust", "tier")},
                    {"sentry_sidecar": "true", "docs_static": "true", "deps": "false", "rust": "false", "linux_rust": "false", "windows_rust": "false", "macos_rust": "false", "tier": "docs"},
                )
                self.assertEqual(
                    self.classify_graph_in_process(["crates/pqvcs-bench/src/lib.rs", sidecar_manifest]),
                    {"fault": "false", "no_default": "false", "e5": "false", "doctest": "false"},
                )

        # Verify GHA check mode emits static_scripts=true on static-script-only and mixed PR diffs.
        repo, base = self._workspace_template_repo, self._workspace_base_sha
        for pr_key, expected in (
            ("static_only", {"static_scripts": "true", "rust": "false", "linux_rust": "false", "windows_rust": "false", "tier": "automation", "fault": "false", "no_default": "false", "e5": "false"}),
            ("static_plus_crate", {"static_scripts": "true", "rust": "true", "linux_rust": "true", "windows_rust": "true", "tier": "crate-local", "fault": "false", "no_default": "false", "e5": "false"}),
            ("sidecar_cargo", {"sentry_sidecar": "true", "docs_static": "true", "rust": "false", "linux_rust": "false", "windows_rust": "false", "macos_rust": "false", "fault": "false", "no_default": "false", "e5": "false", "doctest": "false"}),
        ):
            with self.subTest(gha_pr=pr_key):
                gha = self.run_gha_mode(
                    repo,
                    {"EVENT_NAME": "pull_request", "BASE_SHA": base, "HEAD_SHA": self._workspace_pr_shas[pr_key]},
                    mode="check",
                    include_metadata=True,
                )
                self.assertEqual({k: gha[k] for k in expected}, expected)

    def test_tracked_non_crate_files_allowlist_parity(self) -> None:
        graph = self._ci_scope_graph
        tracked = [p for p in git(ROOT, "ls-files").splitlines() if p and not p.startswith("crates/")]
        self.assertGreater(len(tracked), 0)

        missing_from_allowlist: list[str] = []
        fail_closed_leaks: list[str] = []
        unexpected_allowlisted: list[str] = []
        for path in tracked:
            scoped = self.run_classify_stdin(f"{path}\n", mode="check", include_metadata=True)
            is_non_rust = scoped["rust"] == "false" and scoped["deps"] == "false" and scoped["binary_replay"] == "false"
            in_fail_closed = graph._matches_any(path, graph.FAIL_CLOSED_PATTERNS)
            in_allowlist = graph._matches_any(path, graph.NON_RUST_ALLOWLIST_PATTERNS)
            in_replay = graph._matches_any(path, graph.E5_BINARY_REPLAY_PATTERNS)
            in_fixture = graph._match_single_crate_fixture(path) is not None
            if is_non_rust:
                if in_fail_closed:
                    if self.classify_graph_in_process(["crates/pqvcs-bench/src/lib.rs", path]) != {"fault": "true", "no_default": "true", "e5": "true", "doctest": "true"}:
                        fail_closed_leaks.append(path)
                elif not in_allowlist or self.classify_graph_in_process(["crates/pqvcs-bench/src/lib.rs", path]) != {"fault": "false", "no_default": "false", "e5": "false", "doctest": "false"}:
                    missing_from_allowlist.append(path)
            elif in_allowlist and not in_fail_closed and not in_replay and not in_fixture:
                unexpected_allowlisted.append(path)

        self.assertEqual(missing_from_allowlist, [], "Non-Rust tracked files missing from NON_RUST_ALLOWLIST_PATTERNS in scripts/ci-scope-graph.py")
        self.assertEqual(fail_closed_leaks, [], "FAIL_CLOSED_PATTERNS files did not fail closed in scripts/ci-scope-graph.py")
        self.assertEqual(unexpected_allowlisted, [], "Rust/deps/replay tracked files matched NON_RUST_ALLOWLIST_PATTERNS")

        self.assertEqual(
            self.classify_graph_in_process(["docs/onramp/format.md"]),
            {"fault": "false", "no_default": "true", "e5": "false", "doctest": "false"},
        )
        self.assertEqual(
            self.classify_graph_in_process(["artifacts/m5-handoff/m5-handoff-packet.schema.json"]),
            {"fault": "false", "no_default": "false", "e5": "false", "doctest": "false"},
        )

        for synced_script in (
            "scripts/naming-guard.py",
            "scripts/naming-guard-baseline.json",
            "scripts/diff-pe-summary.py",
            "scripts/prune-gha-target-caches.py",
            "scripts/stitch_loop_sync.py",
            "scripts/update-windows-shard-weights.py",
        ):
            with self.subTest(synced_script=synced_script):
                self.assertEqual(
                    self.classify_graph_in_process(["crates/pqvcs-bench/src/lib.rs", synced_script]),
                    {"fault": "false", "no_default": "false", "e5": "false", "doctest": "false"},
                )

        self.assertEqual(
            self.classify_graph_in_process(["crates/pqvcs-server-ops/src/lib.rs", "scripts/naming-guard-baseline.json"]),
            {"fault": "false", "no_default": "false", "e5": "true", "doctest": "false"},
        )

    def test_macos_rust_scope_and_workflow_contract(self) -> None:
        cases = (
            ("crates/pqvcs-cli/src/main.rs\n", "true"),
            ("Cargo.toml\n", "true"),
            ("Cargo.lock\n", "true"),
            ("scripts/check.sh\n", "false"),
            ("scripts/cargo-env.sh\n", "false"),
            ("scripts/onramp-action-test.sh\n", "true"),
            (".github/workflows/check.yml\n", "true"),
            ("actions/setup-rust-toolchain/action.yml\n", "true"),
            ("actions/cargo-registry-cache/action.yml\n", "true"),
            ("scripts/check.ps1\n", "false"),
            ("scripts/sccache-probe.sh\n", "false"),
            ("README.md\n", "false"),
            ("docs/onramp/README.md\n", "false"),
            ("", "true"),
        )
        for paths, expected_macos_rust in cases:
            with self.subTest(paths=paths.strip() or "<empty>"):
                out = self.run_classify_stdin(paths, mode="check", include_metadata=True)
                self.assertEqual(out["macos_rust"], expected_macos_rust)

        # In GHA check mode, deps=true (e.g. deny.toml) promotes macos_rust=true.
        repo, base_sha = self.init_repo()
        (repo / "deny.toml").write_text("# test\n", encoding="utf-8")
        git(repo, "add", "deny.toml")
        git(repo, "commit", "-m", "touch deny.toml")
        head_sha = git(repo, "rev-parse", "HEAD")
        gha_out = self.run_gha_mode(
            repo,
            {
                "EVENT_NAME": "pull_request",
                "BASE_SHA": base_sha,
                "HEAD_SHA": head_sha,
            },
            mode="check",
            include_metadata=True,
        )
        self.assertEqual(gha_out["macos_rust"], "true")
        self.assertEqual(
            gha_out["macos_secondary_lanes"],
            '["NoDefaultBackend","FaultInjection"]',
        )

        workflow_text = CHECK_WORKFLOW.read_text(encoding="utf-8")
        scope_body = self._extract_check_workflow_job_body(workflow_text, "scope")
        self.assertIn(
            "macos_rust: ${{ steps.scope.outputs.macos_rust }}",
            scope_body,
        )
        self.assertIn(
            "macos_secondary_lanes: ${{ steps.scope.outputs.macos_secondary_lanes }}",
            scope_body,
        )
        self.assertIn(
            "macos_specific: ${{ steps.scope.outputs.macos_specific }}",
            scope_body,
        )

        for path, exp_specific in (
            ("scripts/check.sh\n", "false"),
            ("scripts/cargo-env.sh\n", "false"),
            ("scripts/onramp-action-test.sh\n", "true"),
            ("crates/pqvcs-cli/src/main.rs\n", "false"),
            ("README.md\n", "false"),
            ("", "true"),
        ):
            with self.subTest(macos_specific_path=path.strip() or "<empty>"):
                out = self.run_classify_stdin(path, mode="check", include_metadata=True)
                self.assertEqual(out["macos_specific"], exp_specific)

        macos_build_body = self._extract_check_workflow_job_body(
            workflow_text, "macos_build"
        )
        macos_clippy_body = self._extract_check_workflow_job_body(
            workflow_text, "macos_clippy"
        )
        macos_secondary_body = self._extract_check_workflow_job_body(
            workflow_text, "macos_secondary"
        )
        macos_shard_body = self._extract_check_workflow_job_body(
            workflow_text, "macos_shard"
        )
        macos_body = self._extract_check_workflow_job_body(workflow_text, "macos")

        for macos_runner_body in (
            macos_build_body,
            macos_clippy_body,
            macos_secondary_body,
            macos_shard_body,
        ):
            self.assertIn("runs-on: macos-15", macos_runner_body)
            self.assertNotIn("mold", macos_runner_body)

        self.assertIn(
            "if: needs.scope.outputs.skip != 'true' && needs.scope.outputs.macos_rust == 'true' && (github.event_name != 'pull_request' || contains(github.event.pull_request.labels.*.name, 'full-ci') || needs.scope.outputs.cache_pruning == 'true' || needs.scope.outputs.macos_specific == 'true')",
            macos_build_body,
        )
        self.assertIn("cargo build --locked --workspace --all-targets", macos_build_body)
        self.assertIn("cargo nextest archive", macos_build_body)
        self.assertIn("compression-level: 0", macos_build_body)
        self.assertIn("rust-target-macosbuild-", macos_build_body)
        for crate in (
            "pqvcs-kernel",
            "pqvcs-keystore",
            "pqvcs-sign",
            "pqvcs-cli-core",
            "pqvcs-cli-wc",
            "pqvcs-cli-git",
            "pqvcs-cli",
            "pqvcs-wire",
            "pqvcs-wire-proofs",
            "pqvcs-proof-verifier",
            "pqvcs-hosted-client",
            "pqvcs-test-git-shim",
        ):
            self.assertIn(f"-p {crate}", macos_build_body)
        self.assertIn("./actions/verify-proof/run.sh", macos_build_body)
        self.assertIn("pqvcs/proof-verify-result/v1", macos_build_body)
        self.assertIn("pqvcs/proof-refusal/v1", macos_build_body)
        self.assertIn("Extract AWS-LC static prefix", macos_build_body)
        self.assertIn("Save AWS-LC static prefix cache", macos_build_body)
        self.assertIn("Save target cache", macos_build_body)

        self.assertIn("needs: [scope]", macos_clippy_body)
        self.assertIn("rust-target-macosclippy-", macos_clippy_body)
        self.assertIn("cargo clippy --locked --workspace --all-targets", macos_clippy_body)
        self.assertIn("-- -D warnings", macos_clippy_body)

        self.assertIn("needs: [scope]", macos_secondary_body)
        self.assertIn(
            "lane: ${{ fromJSON(needs.scope.outputs.macos_secondary_lanes || '[]') }}",
            macos_secondary_body,
        )
        self.assertIn("rust-target-macos${{ matrix.lane }}-", macos_secondary_body)
        self.assertIn("--no-default-features", macos_secondary_body)
        self.assertIn("--features fault-injection", macos_secondary_body)

        self.assertIn("needs: [scope, macos_build]", macos_shard_body)
        self.assertIn("shard: [1, 2, 3, 4]", macos_shard_body)
        self.assertIn("fail-fast: false", macos_shard_body)
        self.assertIn("cargo-nextest nextest run", macos_shard_body)
        self.assertNotIn("cargo nextest run", macos_shard_body)
        self.assertIn("--archive-file", macos_shard_body)
        self.assertIn("--profile ci", macos_shard_body)
        self.assertIn('--partition "hash:${{ matrix.shard }}/4"', macos_shard_body)
        self.assertNotIn("rust-target-", macos_shard_body)
        self.assertNotIn("./actions/setup-rust-toolchain", macos_shard_body)

        self.assertIn("name: check (macos apple silicon)", macos_body)
        self.assertIn("runs-on: ubuntu-latest", macos_body)
        self.assertIn(
            "needs: [scope, macos_build, macos_clippy, macos_shard, macos_secondary]",
            macos_body,
        )
        self.assertIn("if: always()", macos_body)

        prune_body = self._extract_check_workflow_job_body(
            workflow_text, "prune_target_caches"
        )
        for dep in ("macos_build", "macos_clippy", "macos_secondary"):
            self.assertIn(dep, prune_body)
        self.assertNotIn(", macos]", prune_body)

        gate_match = re.search(
            r"^      - name: Require macOS checks to pass\n.*?^        run: \|\n(.*?)(?=^      - |\Z)",
            macos_body,
            flags=re.MULTILINE | re.DOTALL,
        )
        self.assertIsNotNone(gate_match, "missing Require macOS checks to pass script")
        assert gate_match is not None
        gate_script = "\n".join(
            line[10:] if line.startswith(" " * 10) else line
            for line in gate_match.group(1).splitlines()
        )
        base_macos_env = {
            "SCOPE_RESULT": "success",
            "SCOPE_SKIP": "false",
            "SCOPE_MACOS_RUST": "true",
            "SCOPE_MACOS_SPECIFIC": "false",
            "SCOPE_CACHE_PRUNING": "false",
            "SCOPE_FAULT": "true",
            "SCOPE_NO_DEFAULT": "true",
            "MACOS_SECONDARY_LANES": '["NoDefaultBackend","FaultInjection"]',
            "EVENT_NAME": "push",
            "FULL_CI": "false",
            "MACOS_BUILD_RESULT": "success",
            "MACOS_CLIPPY_RESULT": "success",
            "MACOS_SHARD_RESULT": "success",
            "MACOS_SECONDARY_RESULT": "success",
        }
        for case_name, overrides, expected_rc in (
            ("all_pass", {}, 0),
            ("secondary_disabled_and_skipped", {"SCOPE_FAULT": "false", "SCOPE_NO_DEFAULT": "false", "MACOS_SECONDARY_LANES": "[]", "MACOS_SECONDARY_RESULT": "skipped"}, 0),
            ("secondary_required_but_skipped_fails", {"MACOS_SECONDARY_RESULT": "skipped"}, 1),
            ("shard_failed_fails", {"MACOS_SHARD_RESULT": "failure"}, 1),
            ("clippy_failed_fails", {"MACOS_CLIPPY_RESULT": "failure"}, 1),
            ("non_rust_skipped_passes", {"SCOPE_MACOS_RUST": "false", "MACOS_BUILD_RESULT": "skipped", "MACOS_CLIPPY_RESULT": "skipped", "MACOS_SHARD_RESULT": "skipped", "MACOS_SECONDARY_RESULT": "skipped"}, 0),
            ("draft_skip_passes", {"EVENT_NAME": "pull_request", "SCOPE_SKIP": "true", "MACOS_BUILD_RESULT": "skipped", "MACOS_CLIPPY_RESULT": "skipped", "MACOS_SHARD_RESULT": "skipped", "MACOS_SECONDARY_RESULT": "skipped"}, 0),
            ("missing_flags_fail_closed", {"SCOPE_FAULT": "", "SCOPE_NO_DEFAULT": ""}, 1),
            ("pr_routine_skip", {"EVENT_NAME": "pull_request", "MACOS_BUILD_RESULT": "skipped", "MACOS_CLIPPY_RESULT": "skipped", "MACOS_SHARD_RESULT": "skipped", "MACOS_SECONDARY_RESULT": "skipped"}, 0),
            ("pr_cache_pruning_pass", {"EVENT_NAME": "pull_request", "SCOPE_CACHE_PRUNING": "true", "MACOS_CLIPPY_RESULT": "skipped", "MACOS_SHARD_RESULT": "skipped", "MACOS_SECONDARY_RESULT": "skipped"}, 0),
            ("pr_cache_pruning_fail", {"EVENT_NAME": "pull_request", "SCOPE_CACHE_PRUNING": "true", "MACOS_BUILD_RESULT": "failure", "MACOS_CLIPPY_RESULT": "skipped", "MACOS_SHARD_RESULT": "skipped", "MACOS_SECONDARY_RESULT": "skipped"}, 1),
            ("pr_full_ci_pass", {"EVENT_NAME": "pull_request", "FULL_CI": "true"}, 0),
            ("pr_full_ci_skipped_fails", {"EVENT_NAME": "pull_request", "FULL_CI": "true", "MACOS_SHARD_RESULT": "skipped"}, 1),
            ("pr_macos_specific_pass", {"EVENT_NAME": "pull_request", "SCOPE_MACOS_SPECIFIC": "true"}, 0),
        ):
            with self.subTest(macos_gate=case_name):
                res = subprocess.run(
                    [BASH, "-euo", "pipefail", "-c", gate_script],
                    env={**os.environ, **base_macos_env, **overrides},
                    capture_output=True,
                    text=True,
                )
                self.assertEqual(res.returncode, expected_rc, res.stdout + res.stderr)

        pr_core_match = re.search(
            r"^  windows_pr_core:\n(.*?)(?=^  [A-Za-z0-9_-]+:\n|\Z)",
            workflow_text,
            flags=re.MULTILINE | re.DOTALL,
        )
        self.assertIsNotNone(pr_core_match, "missing windows_pr_core job in check.yml")
        assert pr_core_match is not None
        pr_core_body = pr_core_match.group(1)
        self.assertIn("runs-on: windows-latest", pr_core_body)
        self.assertIn(
            "if: needs.scope.outputs.skip != 'true' && needs.scope.outputs.windows_rust == 'true' && github.event_name == 'pull_request' && !contains(github.event.pull_request.labels.*.name, 'full-ci')",
            pr_core_body,
        )
        self.assertIn("PROPTEST_CASES: 32", pr_core_body)
        self.assertIn("./scripts/check.ps1 -CiPrCore", pr_core_body)

        toolchain_action = (
            ROOT / "actions" / "setup-rust-toolchain" / "action.yml"
        ).read_text(encoding="utf-8")
        self.assertIn("aarch64-apple-darwin", toolchain_action)
        self.assertIn("x86_64-apple-darwin", toolchain_action)

    def test_compile_jobs_disable_debuginfo(self) -> None:
        workflow_text = CHECK_WORKFLOW.read_text(encoding="utf-8")
        compile_jobs = (
            "linux_build",
            "linux_static",
            "linux_secondary",
            "linux_sentry_sidecar",
            "windows_build",
            "windows_static",
            "windows_e5",
            "windows_pr_core",
            "windows_secondary_build",
            "windows_sentry_sidecar",
            "macos_build",
            "macos_clippy",
            "macos_secondary",
        )
        for job_name in compile_jobs:
            with self.subTest(job=job_name):
                job_match = re.search(
                    rf"^  {re.escape(job_name)}:\n(.*?)(?=^  [A-Za-z0-9_-]+:\n|\Z)",
                    workflow_text,
                    flags=re.MULTILINE | re.DOTALL,
                )
                self.assertIsNotNone(job_match, f"missing job {job_name} in check.yml")
                assert job_match is not None
                job_body = job_match.group(1)

                env_match = re.search(
                    r"^    env:\n((?:      [^\n]*\n)*)",
                    job_body,
                    flags=re.MULTILINE,
                )
                self.assertIsNotNone(env_match, f"missing env block in job {job_name}")
                assert env_match is not None
                env_lines = {line.strip() for line in env_match.group(1).splitlines()}
                self.assertIn("CARGO_PROFILE_DEV_DEBUG: 0", env_lines)
                self.assertIn("CARGO_PROFILE_TEST_DEBUG: 0", env_lines)

    def test_prebuilt_shards_skip_toolchain_and_probe_cargo_nextest_directly(self) -> None:
        workflow_text = CHECK_WORKFLOW.read_text(encoding="utf-8")
        for job_name in ("linux_shard", "linux_refusals", "windows_shard", "macos_shard"):
            with self.subTest(job=job_name):
                job_match = re.search(
                    rf"^  {re.escape(job_name)}:\n(.*?)(?=^  [A-Za-z0-9_-]+:\n|\Z)",
                    workflow_text,
                    flags=re.MULTILINE | re.DOTALL,
                )
                self.assertIsNotNone(job_match, f"missing job {job_name} in check.yml")
                assert job_match is not None
                job_body = job_match.group(1)
                self.assertNotIn("uses: ./actions/setup-rust-toolchain", job_body)
                self.assertNotIn("Swatinem/rust-cache", job_body)
                self.assertIn(
                    'if [[ "$(cargo-nextest nextest --version 2>/dev/null)" == "cargo-nextest ',
                    job_body,
                )
                self.assertNotIn("cargo nextest --version", job_body)

    def test_secondary_jobs_restore_cargo_nextest_cache_before_probing(self) -> None:
        import test_workflow_cache_keys  # noqa: E402
        test_workflow_cache_keys.assert_secondary_jobs_restore_cargo_nextest_cache(self)

    def test_setup_rust_toolchain_action_unified_bash_contract(self) -> None:
        action_text = (ROOT / "actions" / "setup-rust-toolchain" / "action.yml").read_text(encoding="utf-8")
        self.assertNotIn("shell: pwsh", action_text)

        steps = re.split(r"(?=^    - name: )", action_text, flags=re.MULTILINE)
        steps_by_name = {block.splitlines()[0].split("- name: ", 1)[1].strip(): block for block in steps[1:]}
        self.assertEqual(
            list(steps_by_name.keys()),
            [
                "Resolve pinned Rust toolchain cache path",
                "Restore pinned Rust toolchain cache",
                "Install pinned Rust toolchain",
                "Save pinned Rust toolchain cache",
            ],
        )

        resolve_step = steps_by_name["Resolve pinned Rust toolchain cache path"]
        self.assertNotIn("runner.os", resolve_step)
        for token in (
            "id: rust_toolchain", "if: runner.environment == 'github-hosted'", "shell: bash",
            "RUSTUP_HOME", "USERPROFILE", "settings.toml", "default_host_triple", "RUNNER_OS", "RUNNER_ARCH",
            "x86_64-pc-windows-msvc", "aarch64-pc-windows-msvc", "aarch64-apple-darwin", "x86_64-apple-darwin",
            "aarch64-unknown-linux-gnu", "x86_64-unknown-linux-gnu",
            "RUNNER_TEMP", "rustc -vV", "cygpath -w", "GITHUB_OUTPUT",
        ):
            self.assertIn(token, resolve_step)
        self.assertLess(resolve_step.index("default_host_triple"), resolve_step.index("x86_64-pc-windows-msvc"))
        self.assertLess(resolve_step.index("x86_64-pc-windows-msvc"), resolve_step.index("rustc -vV"))

        cache_expr = "steps.rust_toolchain.outputs.toolchain_dir"
        restore_step = steps_by_name["Restore pinned Rust toolchain cache"]
        self.assertIn(f"{cache_expr} != ''", restore_step)
        self.assertIn(f"path: ${{{{ {cache_expr} }}}}", restore_step)
        self.assertIn("key: rust-toolchain-${{ runner.os }}-${{ runner.arch }}-${{ hashFiles('rust-toolchain.toml') }}", restore_step)

        save_step = steps_by_name["Save pinned Rust toolchain cache"]
        self.assertIn(f"{cache_expr} != ''", save_step)
        self.assertIn(f"path: ${{{{ {cache_expr} }}}}", save_step)

        install_step = steps_by_name["Install pinned Rust toolchain"]
        for forbidden in ("if:", "runner.os", "runner.environment"):
            self.assertNotIn(forbidden, install_step)
        for token in ("shell: bash", 'rustc_version="$(rustc --version 2>/dev/null)"', "else", "rustup toolchain install", "cargo --version"):
            self.assertIn(token, install_step)
        self.assertLess(install_step.index('rustc_version="$(rustc --version 2>/dev/null)"'), install_step.index("else"))
        self.assertLess(install_step.index("else"), install_step.index("rustup toolchain install"))

    def test_cargo_registry_cache_action_and_consumer_contract(self) -> None:
        self.assertTrue((ROOT / "actions" / "cargo-registry-cache" / "action.yml").is_file())
        try:
            from scripts.automation import test_workflow_cache_keys
        except ModuleNotFoundError:
            import test_workflow_cache_keys
        test_workflow_cache_keys.assert_cargo_registry_cache_contract(self)

    def test_ignore_and_spannercgignore_route_to_navigation_hygiene_without_rust(self) -> None:
        try:
            from scripts.automation import run_tests
        except ModuleNotFoundError:
            import run_tests

        for path in (".ignore", ".spannercgignore"):
            with self.subTest(path=path):
                for mode in ("check", "codeql"):
                    parsed = self.run_classify_stdin(
                        f"{path}\n", mode=mode, include_metadata=True
                    )
                    self.assertEqual(parsed["rust"], "false")
                    self.assertEqual(parsed["linux_rust"], "false")
                    self.assertEqual(parsed["windows_rust"], "false")
                    self.assertEqual(parsed["deps"], "false")
                    self.assertEqual(parsed["automation"], "true")
                    self.assertEqual(parsed["tier"], "automation")

                selected = run_tests.select_modules_for_paths([path])
                self.assertEqual(selected, ["test_agent_navigation_hygiene"])

                graph_proc = subprocess.run(
                    [sys.executable, str(GRAPH_HELPER), "--repo-root", str(ROOT)],
                    input=f"{path}\n",
                    capture_output=True,
                    text=True,
                    check=True,
                )
                self.assertEqual(
                    parse_kv(graph_proc.stdout),
                    {"fault": "false", "no_default": "false", "e5": "false", "doctest": "false"},
                )


if __name__ == "__main__":
    unittest.main()
