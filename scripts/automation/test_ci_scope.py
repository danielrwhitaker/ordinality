import subprocess
import sys
import unittest

from ci_scope_test_support import (
    BASH,
    CiScopeConformanceMixin,
    CiScopeTestBase,
    CiScopeWorkerPlanMixin,
    GRAPH_HELPER,
    PulumiCiScopeMixin,
    ROOT,
    SCRIPT,
    git,
    parse_kv,
)


class CiScopeTest(CiScopeConformanceMixin, CiScopeWorkerPlanMixin, PulumiCiScopeMixin, CiScopeTestBase):
    def test_classify_stdin_emits_tier_and_affected_crates(self) -> None:
        scoped_crate = self.run_classify_stdin(
            "crates/pqvcs-cli/src/main.rs\n",
            mode="check",
            include_metadata=True,
            use_subprocess=True,
        )
        self.assertEqual(scoped_crate["tier"], "crate-local")
        self.assertEqual(scoped_crate["affected_crates"], "pqvcs-cli")

        # Explicit CLI contract check: invalid --mode exits 2 with usage on stderr.
        invalid_mode = subprocess.run(
            [BASH, SCRIPT.as_posix(), "--mode", "invalid", "--classify-stdin"],
            input="README.md\n",
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(invalid_mode.returncode, 2)
        self.assertIn("Usage:", invalid_mode.stderr)

        high_risk_crate = self.run_classify_stdin(
            "crates/pqvcs-kernel/src/lib.rs\n", mode="check", include_metadata=True
        )
        self.assertEqual(high_risk_crate["tier"], "high-risk-core")
        self.assertEqual(high_risk_crate["affected_crates"], "pqvcs-kernel")

        docs = self.run_classify_stdin(
            "README.md\n", mode="check", include_metadata=True
        )
        self.assertEqual(docs["tier"], "docs")
        self.assertEqual(docs["affected_crates"], "")

        onramp_fixture = self.run_classify_stdin(
            "docs/onramp/format.md\n", mode="check", include_metadata=True
        )
        self.assertEqual(onramp_fixture["rust"], "true")
        self.assertEqual(onramp_fixture["affected_crates"], "pqvcs-sign")

        artifact_fixture = self.run_classify_stdin(
            "artifacts/m5-handoff/m5-handoff-packet.schema.json\n",
            mode="check",
            include_metadata=True,
        )
        self.assertEqual(artifact_fixture["rust"], "true")
        self.assertEqual(
            artifact_fixture["affected_crates"], "pqvcs-evidence-gate-adapter"
        )

    def test_classify_stdin_empty_diff_fails_open(self) -> None:
        expected = {
            "rust": "true",
            "linux_rust": "true",
            "windows_rust": "true",
            "deps": "true",
            "actions": "true",
            "action_pins": "true",
            "automation": "true",
            "m8_lab": "true",
            "cache_pruning": "true",
            "sign_action": "true",
        }
        for mode in ("check", "codeql"):
            with self.subTest(mode=mode):
                self.assertEqual(
                    self.run_classify_stdin("", mode=mode, use_subprocess=(mode == "check")),
                    expected,
                )
                self.assertEqual(self.run_classify_stdin("\n  \n", mode=mode), expected)

    def test_classify_stdin_codeql_workflow_edit_fails_open(self) -> None:
        self.assertEqual(
            self.run_classify_stdin(".github/workflows/codeql.yml\n", mode="codeql"),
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
        )

    def test_classify_stdin_codeql_config_triggers_rust(self) -> None:
        self.assertEqual(
            self.run_classify_stdin(".github/codeql/codeql-config.yml\n", mode="codeql"),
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
        )

    def test_classify_stdin_scripts_in_codeql_and_check_modes(self) -> None:
        for path, expected_check_rust, expected_linux, expected_windows, expected_automation, expected_cache_pruning in (
            ("scripts/check.ps1", "true", "false", "true", "true", "true"),
            ("scripts/check.sh", "true", "true", "false", "true", "true"),
            ("scripts/ci-scope.sh", "false", "false", "false", "true", "false"),
        ):
            with self.subTest(path=path):
                self.assertEqual(
                    self.run_classify_stdin(f"{path}\n", mode="codeql"),
                    {
                        "rust": "false",
                        "linux_rust": "false",
                        "windows_rust": "false",
                        "deps": "false",
                        "actions": "false",
                        "action_pins": "false",
                        "automation": expected_automation,
                        "m8_lab": "false",
                        "cache_pruning": expected_cache_pruning,
                        "sign_action": "false",
                    },
                )
                self.assertEqual(
                    self.run_classify_stdin(f"{path}\n", mode="check"),
                    {
                        "rust": expected_check_rust,
                        "linux_rust": expected_linux,
                        "windows_rust": expected_windows,
                        "deps": "false",
                        "actions": "false",
                        "action_pins": "false",
                        "automation": expected_automation,
                        "m8_lab": "false",
                        "cache_pruning": expected_cache_pruning,
                        "sign_action": "false",
                    },
                )

        for rust_script_path in (
            "scripts/helper.rs",
            "scripts/nested/tool.rs",
        ):
            with self.subTest(path=rust_script_path):
                self.assertEqual(
                    self.run_classify_stdin(f"{rust_script_path}\n", mode="codeql"),
                    {
                        "rust": "true",
                        "linux_rust": "true",
                        "windows_rust": "true",
                        "deps": "false",
                        "actions": "false",
                        "action_pins": "false",
                        "automation": "false",
                        "m8_lab": "false",
                        "cache_pruning": "false",
                        "sign_action": "false",
                    },
                )

    def test_classify_stdin_non_rust_workflow_and_docs(self) -> None:
        self.assertEqual(
            self.run_classify_stdin(".github/workflows/check.yml\n", mode="codeql"),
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
        )
        self.assertEqual(
            self.run_classify_stdin(".github/workflows/check.yml\n", mode="check"),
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
        )
        self.assertEqual(
            self.run_classify_stdin("actions/sign/action.yml\n", mode="codeql"),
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
                "sign_action": "true",
            },
        )
        self.assertEqual(
            self.run_classify_stdin("docs/architecture.md\nREADME.md\n", mode="codeql"),
            {
                "rust": "false",
                "linux_rust": "false",
                "windows_rust": "false",
                "deps": "false",
                "actions": "false",
                "action_pins": "false",
                "automation": "false",
                "m8_lab": "false",
                "cache_pruning": "false",
                "sign_action": "false",
            },
        )
        self.assertEqual(
            self.run_classify_stdin("docs/architecture.md\nREADME.md\n", mode="check"),
            {
                "rust": "false",
                "linux_rust": "false",
                "windows_rust": "false",
                "deps": "false",
                "actions": "false",
                "action_pins": "false",
                "automation": "false",
                "m8_lab": "false",
                "cache_pruning": "false",
                "sign_action": "false",
            },
        )
        for conformance_path in (
            "docs/m4/README.md",
            "docs/m4/wire_table_data.py",
            "docs/m5/test_proof_fixtures.py",
            "docs/m6/test_local_baseline.py",
            "docs/m7/wire-tables.json",
            "docs/m7/wire-vectors/manifest.json",
            "docs/m8/tasks.md",
            "docs/m8/qualification-case-registry.json",
            "docs/m8/compatibility-manifest.json",
        ):
            with self.subTest(path=conformance_path):
                out_check = self.run_classify_stdin(
                    f"{conformance_path}\n", mode="check", include_metadata=True
                )
                self.assertEqual(out_check["conformance_static"], "true")
                self.assertEqual(
                    self.run_classify_stdin(f"{conformance_path}\n", mode="check"),
                    {
                        "rust": "false",
                        "linux_rust": "false",
                        "windows_rust": "false",
                        "deps": "false",
                        "actions": "false",
                        "action_pins": "false",
                        "automation": "false",
                        "m8_lab": "false",
                        "cache_pruning": "false",
                        "sign_action": "false",
                    },
                )
                self.assertEqual(
                    self.run_classify_stdin(f"{conformance_path}\n", mode="codeql"),
                    {
                        "rust": "false",
                        "linux_rust": "false",
                        "windows_rust": "false",
                        "deps": "false",
                        "actions": "false",
                        "action_pins": "false",
                        "automation": "false",
                        "m8_lab": "false",
                        "cache_pruning": "false",
                        "sign_action": "false",
                    },
                )

        repo, base = self.init_workspace_repo()
        for idx, binary_replay_path in enumerate(
            (
                "docs/m8/test_qualification_cases.py",
                "docs/m7/protected_journey_evidence.py",
                "scripts/m8-check.py",
                "scripts/m8_replay.py",
            )
        ):
            with self.subTest(binary_replay_path=binary_replay_path):
                out_check = self.run_classify_stdin(
                    f"{binary_replay_path}\n", mode="check", include_metadata=True
                )
                self.assertEqual(out_check["binary_replay"], "true")
                self.assertEqual(out_check["conformance_static"], "false")
                self.assertEqual(out_check["tier"], "milestone-python")
                self.assertEqual(
                    self.run_classify_stdin(f"{binary_replay_path}\n", mode="check"),
                    {
                        "rust": "false",
                        "linux_rust": "false",
                        "windows_rust": "false",
                        "deps": "false",
                        "actions": "false",
                        "action_pins": "false",
                        "automation": "false",
                        "m8_lab": "false",
                        "cache_pruning": "false",
                        "sign_action": "false",
                    },
                )
                out_codeql = self.run_classify_stdin(
                    f"{binary_replay_path}\n", mode="codeql", include_metadata=True
                )
                self.assertEqual(out_codeql["binary_replay"], "false")
                self.assertEqual(
                    self.run_classify_stdin(f"{binary_replay_path}\n", mode="codeql"),
                    {
                        "rust": "false",
                        "linux_rust": "false",
                        "windows_rust": "false",
                        "deps": "false",
                        "actions": "false",
                        "action_pins": "false",
                        "automation": "false",
                        "m8_lab": "false",
                        "cache_pruning": "false",
                        "sign_action": "false",
                    },
                )
                self.assertEqual(
                    self.classify_graph_in_process([binary_replay_path]),
                    {"fault": "false", "no_default": "false", "e5": "true", "doctest": "false"},
                )

                git(repo, "checkout", "-B", f"binary-replay-{idx}", base)
                target = repo / binary_replay_path
                target.parent.mkdir(parents=True, exist_ok=True)
                target.write_text("# binary replay edit\n", encoding="utf-8")
                git(repo, "add", binary_replay_path)
                git(repo, "commit", "-m", f"edit {binary_replay_path}")
                head = git(repo, "rev-parse", "HEAD")

                gha_out = self.run_gha_mode(
                    repo,
                    {
                        "EVENT_NAME": "pull_request",
                        "BASE_SHA": base,
                        "HEAD_SHA": head,
                    },
                    mode="check",
                    include_metadata=True,
                )
                self.assertEqual(gha_out["rust"], "true")
                self.assertEqual(gha_out["linux_rust"], "true")
                self.assertEqual(gha_out["windows_rust"], "true")
                self.assertEqual(gha_out["macos_rust"], "false")
                self.assertEqual(gha_out["conformance_static"], "false")
                self.assertEqual(gha_out["tier"], "milestone-python")
                self.assertEqual(gha_out["e5"], "true")
                self.assertEqual(gha_out["fault"], "false")
                self.assertEqual(gha_out["no_default"], "false")
                self.assertEqual(gha_out["linux_secondary_lanes"], "[]")
                self.assertEqual(gha_out["windows_secondary_lanes"], "[]")

                codeql_gha_out = self.run_gha_mode(
                    repo,
                    {
                        "EVENT_NAME": "pull_request",
                        "BASE_SHA": base,
                        "HEAD_SHA": head,
                    },
                    mode="codeql",
                    include_metadata=True,
                )
                self.assertEqual(codeql_gha_out["rust"], "false")
                self.assertEqual(codeql_gha_out["linux_rust"], "false")
                self.assertEqual(codeql_gha_out["windows_rust"], "false")
                self.assertEqual(codeql_gha_out["macos_rust"], "false")

    def test_classify_stdin_action_pins_and_automation_paths(self) -> None:
        for path, expected_automation in (
            (".github/workflows/privacy-guard.yml", "true"),
            (".github/actions/demo/action.yml", "false"),
            ("actions/compare-repro-records/action.yml", "false"),
            ("actions/sign/action.yml", "false"),
            ("actions/verify-proof/action.yml", "false"),
            ("actions/custom/action.yaml", "false"),
            ("scripts/check-action-pins.py", "true"),
        ):
            with self.subTest(action_pin_path=path):
                out = self.run_classify_stdin(f"{path}\n", mode="check")
                self.assertEqual(out["action_pins"], "true")
                self.assertEqual(out["automation"], expected_automation)
                self.assertEqual(out["m8_lab"], "false")

        for path, exp_pins in (("actions/compare-repro-records/action.yml", "true"), ("actions/verify-proof/action.yml", "true"), ("actions/verify-proof/run.sh", "false")):
            with self.subTest(non_rust_action_path=path):
                out = self.run_classify_stdin(f"{path}\n", mode="check", include_metadata=True)
                self.assertEqual((out["rust"], out["linux_rust"], out["windows_rust"], out["macos_rust"], out["actions"], out["action_pins"], out["sign_action"]), ("false", "false", "false", "false", "true", exp_pins, "false"))

        for path in (
            "scripts/automation/test_githooks_pre_commit.py",
            ".githooks/pre-commit",
            ".githooks/pre-push",
            "scripts/ci-scope.sh",
        ):
            with self.subTest(automation_path=path):
                out = self.run_classify_stdin(f"{path}\n", mode="check")
                self.assertEqual(out["action_pins"], "false")
                self.assertEqual(out["automation"], "true")
                self.assertEqual(out["m8_lab"], "false")

        automation_md = self.run_classify_stdin(
            "scripts/automation/README.md\n", mode="check", include_metadata=True
        )
        self.assertEqual(automation_md["automation"], "false")
        self.assertEqual(automation_md["docs_static"], "true")
        self.assertEqual(automation_md["tier"], "docs")
        self.assertEqual(automation_md["rust"], "false")

        for path, expected_check_rust, expected_linux_rust, expected_static_scripts, expected_cache_pruning in (
            ("scripts/prune-gha-target-caches.py", "false", "false", "false", "true"),
            ("scripts/prune-target-cache.py", "true", "true", "true", "true"),
            ("scripts/prune_target_cache_units.py", "true", "true", "true", "true"),
        ):
            with self.subTest(cache_or_mtime_script=path):
                out_check = self.run_classify_stdin(
                    f"{path}\n", mode="check", include_metadata=True
                )
                self.assertEqual(out_check["static_scripts"], expected_static_scripts)
                self.assertEqual(
                    self.run_classify_stdin(f"{path}\n", mode="check"),
                    {
                        "rust": expected_check_rust,
                        "linux_rust": expected_linux_rust,
                        "windows_rust": "false",
                        "deps": "false",
                        "actions": "false",
                        "action_pins": "false",
                        "automation": "true",
                        "m8_lab": "false",
                        "cache_pruning": expected_cache_pruning,
                        "sign_action": "false",
                    },
                )
                self.assertEqual(
                    self.run_classify_stdin(f"{path}\n", mode="codeql"),
                    {
                        "rust": "false",
                        "linux_rust": "false",
                        "windows_rust": "false",
                        "deps": "false",
                        "actions": "false",
                        "action_pins": "false",
                        "automation": "true",
                        "m8_lab": "false",
                        "cache_pruning": expected_cache_pruning,
                        "sign_action": "false",
                    },
                )

        prune_mixed = self.run_classify_stdin(
            "scripts/prune-target-cache.py\nREADME.md\n",
            mode="check",
            include_metadata=True,
        )
        self.assertEqual(prune_mixed["static_scripts"], "true")
        self.assertEqual(prune_mixed["tier"], "automation")
        self.assertEqual(
            self.run_classify_stdin(
                "scripts/prune-target-cache.py\nREADME.md\n", mode="check"
            ),
            {
                "rust": "true",
                "linux_rust": "true",
                "windows_rust": "false",
                "deps": "false",
                "actions": "false",
                "action_pins": "false",
                "automation": "true",
                "m8_lab": "false",
                "cache_pruning": "true",
                "sign_action": "false",
            },
        )

        workflow_only = self.run_classify_stdin(
            ".github/workflows/privacy-guard.yml\n", mode="check"
        )
        self.assertEqual(workflow_only["rust"], "false")
        self.assertEqual(workflow_only["linux_rust"], "false")
        self.assertEqual(workflow_only["windows_rust"], "false")
        self.assertEqual(workflow_only["deps"], "false")
        self.assertEqual(workflow_only["m8_lab"], "false")

        automation_only = self.run_classify_stdin(
            "scripts/automation/test_githooks_pre_commit.py\n", mode="check"
        )
        self.assertEqual(automation_only["rust"], "false")
        self.assertEqual(automation_only["linux_rust"], "false")
        self.assertEqual(automation_only["windows_rust"], "false")
        self.assertEqual(automation_only["deps"], "false")
        self.assertEqual(automation_only["m8_lab"], "false")

        for path in (
            "scripts/m8-lab/m8_lab.py",
            "scripts/m8-lab/test_m8_lab.py",
        ):
            for mode in ("check", "codeql"):
                with self.subTest(m8_lab_path=path, mode=mode):
                    self.assertEqual(
                        self.run_classify_stdin(f"{path}\n", mode=mode),
                        {
                            "rust": "false",
                            "linux_rust": "false",
                            "windows_rust": "false",
                            "deps": "false",
                            "actions": "false",
                            "action_pins": "false",
                            "automation": "false",
                            "m8_lab": "true",
                            "cache_pruning": "false",
                            "sign_action": "false",
                        },
                    )

        for path in (
            "scripts/ci-runner/Containerfile",
            "scripts/ci-runner/entrypoint.sh",
            "scripts/ci-runner/run.sh",
            "scripts/ci-runner/runner_staleness.py",
            "scripts/ci-runner/warm-cache.sh",
        ):
            for mode in ("check", "codeql"):
                with self.subTest(ci_runner_path=path, mode=mode):
                    self.assertEqual(
                        self.run_classify_stdin(f"{path}\n", mode=mode),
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
                    )

    def test_classify_stdin_excluded_non_rust_paths_in_check_mode(self) -> None:
        excluded_cases = (
            (".githooks/pre-commit", "false", "false", "true", "false"),
            (".githooks/pre-push", "false", "false", "true", "false"),
            (".github/dependabot.yml", "false", "false", "false", "false"),
            (".github/hooks/example.sh", "false", "false", "false", "false"),
            (".github/codeql/codeql-config.yml", "false", "false", "true", "false"),
            (".gitleaks.toml", "false", "false", "false", "false"),
            ("sidecars/sentry-telemetry/src/main.rs", "false", "false", "false", "false"),
            ("sidecars/sentry-telemetry/Cargo.toml", "false", "false", "false", "false"),
            ("sidecars/sentry-telemetry/Cargo.lock", "false", "false", "false", "false"),
            ("scripts/check-action-pins.py", "false", "true", "true", "false"),
            ("scripts/diff-pe-summary.py", "false", "false", "true", "false"),
            ("scripts/install-hooks.ps1", "false", "false", "false", "false"),
            ("scripts/install-hooks.sh", "false", "false", "false", "false"),
            ("scripts/guard_git.py", "false", "false", "true", "false"),
            ("scripts/privacy-guard.py", "false", "false", "true", "false"),
            ("scripts/prune-gha-target-caches.py", "false", "false", "true", "true"),
            ("scripts/update-third-party-notice.py", "false", "false", "false", "false"),
        )
        for path, expected_deps, expected_pins, expected_automation, expected_cache_pruning in excluded_cases:
            with self.subTest(path=path):
                self.assertEqual(
                    self.run_classify_stdin(f"{path}\n", mode="check"),
                    {
                        "rust": "false",
                        "linux_rust": "false",
                        "windows_rust": "false",
                        "deps": expected_deps,
                        "actions": "false",
                        "action_pins": expected_pins,
                        "automation": expected_automation,
                        "m8_lab": "false",
                        "cache_pruning": expected_cache_pruning,
                        "sign_action": "false",
                    },
                )

        # CodeQL mode must continue analyzing sidecar and CodeQL config paths.
        for path in (
            "sidecars/sentry-telemetry/src/main.rs",
            "sidecars/sentry-telemetry/Cargo.toml",
            "sidecars/sentry-telemetry/Cargo.lock",
            ".github/codeql/codeql-config.yml",
        ):
            with self.subTest(codeql_path=path):
                out = self.run_classify_stdin(f"{path}\n", mode="codeql")
                self.assertEqual(out["rust"], "true")
                self.assertEqual(out["linux_rust"], "true")
                self.assertEqual(out["windows_rust"], "true")

    def test_classify_stdin_os_scoped_scripts_and_mixed_diffs(self) -> None:
        linux_only_paths = (
            ("scripts/check.sh", "true", "true"),
            ("scripts/cargo-env.sh", "true", "false"),
        )
        for path, expected_automation, expected_cache_pruning in linux_only_paths:
            with self.subTest(linux_only=path):
                meta = self.run_classify_stdin(f"{path}\n", mode="check", include_metadata=True)
                self.assertEqual(meta["macos_rust"], "false")
                self.assertEqual(
                    self.run_classify_stdin(f"{path}\n", mode="check"),
                    {
                        "rust": "true",
                        "linux_rust": "true",
                        "windows_rust": "false",
                        "deps": "false",
                        "actions": "false",
                        "action_pins": "false",
                        "automation": expected_automation,
                        "m8_lab": "false",
                        "cache_pruning": expected_cache_pruning,
                        "sign_action": "false",
                    },
                )

        for unix_path, expected_automation in (
            ("scripts/onramp-action-test.sh", "false"),
            ("scripts/sccache-probe.sh", "true"),
        ):
            with self.subTest(linux_and_macos=unix_path):
                unix_out = self.run_classify_stdin(f"{unix_path}\n", mode="check", include_metadata=True)
                self.assertEqual(unix_out["rust"], "true")
                self.assertEqual(unix_out["linux_rust"], "true")
                self.assertEqual(unix_out["windows_rust"], "false")
                self.assertEqual(unix_out["macos_rust"], "true")
                self.assertEqual(unix_out["macos_specific"], "true")
                self.assertEqual(unix_out["automation"], expected_automation)
                self.assertEqual(unix_out["cache_pruning"], "false")

        self.assertEqual(
            self.run_classify_stdin("scripts/check.ps1\n", mode="check"),
            {
                "rust": "true",
                "linux_rust": "false",
                "windows_rust": "true",
                "deps": "false",
                "actions": "false",
                "action_pins": "false",
                "automation": "true",
                "m8_lab": "false",
                "cache_pruning": "true",
                "sign_action": "false",
            },
        )

        # Mixed Linux + Windows diff sets both OS flags and rust=true.
        self.assertEqual(
            self.run_classify_stdin(
                "scripts/check.sh\nscripts/check.ps1\n", mode="check"
            ),
            {
                "rust": "true",
                "linux_rust": "true",
                "windows_rust": "true",
                "deps": "false",
                "actions": "false",
                "action_pins": "false",
                "automation": "true",
                "m8_lab": "false",
                "cache_pruning": "true",
                "sign_action": "false",
            },
        )

        # Unknown files fail open to both OSes.
        self.assertEqual(
            self.run_classify_stdin("scripts/unclassified-new-helper.sh\n", mode="check"),
            {
                "rust": "true",
                "linux_rust": "true",
                "windows_rust": "true",
                "deps": "false",
                "actions": "false",
                "action_pins": "false",
                "automation": "false",
                "m8_lab": "false",
                "cache_pruning": "false",
                "sign_action": "false",
            },
        )

    def test_classify_stdin_check_mode_tightened_exclusions_and_policy_scope(self) -> None:
        excluded_automation_paths = (
            ".githooks/pre-commit",
            ".githooks/pre-push",
            "scripts/ci-scope.sh",
            "scripts/guard_git.py",
            "scripts/privacy-guard.py",
            "scripts/check-action-pins.py",
            ".github/codeql/codeql-config.yml",
        )
        for path in excluded_automation_paths:
            with self.subTest(excluded_automation_path=path):
                out = self.run_classify_stdin(f"{path}\n", mode="check")
                self.assertEqual(out["rust"], "false")
                self.assertEqual(out["linux_rust"], "false")
                self.assertEqual(out["windows_rust"], "false")
                self.assertEqual(out["deps"], "false")
                self.assertEqual(out["automation"], "true")

        excluded_non_rust_paths = (
            "scripts/install-hooks.sh", "scripts/install-hooks.ps1", "scripts/install-ord.sh",
            "scripts/m5-demo-contract.sh", "scripts/m5-handoff.ps1", "scripts/m6-local-baseline.sh",
            "scripts/m7-qualify.py", "scripts/m7_incident_contract.py", "scripts/m8_matrix.py",
            "scripts/qualify_common.py", "scripts/experiment-2.sh", "scripts/experiment-2/selftest.sh",
            "scripts/evidence-gate.sh", "scripts/final-unresolved-items-register.ps1",
            "scripts/independent-acceptance.sh",
            "scripts/public-release-gate.sh", "scripts/repro-record.ps1",
            "scripts/update-third-party-notice.py", "scripts/verifier-admission-checkpoint.sh",
            ".github/dependabot.yml", ".github/hooks/entire.json", ".gitleaks.toml",
            "examples/ci/sign-release.yml", "examples/ci/verify-proofs.yml",
            "actions/compare-repro-records/action.yml", "actions/sign/action.yml", "actions/sign/run.sh",
            "actions/verify-proof/action.yml", "actions/verify-proof/run.sh",
            "actions/fetch-preview-binary.sh",
            "deploy/appliance/.env.example", "deploy/appliance/Dockerfile",
            "deploy/appliance/README.md", "deploy/appliance/docker-compose.yml",
            "packaging/homebrew/ordinality.rb.tmpl",
            "pyproject.toml",
            "scripts/__init__.py", "scripts/render-homebrew-formula.py",
            "scripts/fetch-release-binary.sh", "scripts/test_preview_release.py",
            "scripts/test_release_distribution.py",
        )
        for path in excluded_non_rust_paths:
            with self.subTest(excluded_non_rust_path=path):
                out = self.run_classify_stdin(f"{path}\n", mode="check", include_metadata=True)
                self.assertEqual((out["rust"], out["linux_rust"], out["windows_rust"], out["macos_rust"], out["deps"]), ("false", "false", "false", "false", "false"))

        for policy_path in ("deny.toml", "supply-chain/approved-graph.toml"):
            with self.subTest(policy_path=policy_path):
                self.assertEqual(
                    self.run_classify_stdin(f"{policy_path}\n", mode="check"),
                    {
                        "rust": "false",
                        "linux_rust": "false",
                        "windows_rust": "false",
                        "deps": "true",
                        "actions": "false",
                        "action_pins": "false",
                        "automation": "false",
                        "m8_lab": "false",
                        "cache_pruning": "false",
                        "sign_action": "false",
                    },
                )

        required_rust_paths = (
            "scripts/check.sh",
            "scripts/check.ps1",
            "scripts/cargo-env.sh",
            "scripts/sccache-probe.sh",
            ".github/workflows/check.yml",
            "actions/setup-rust-toolchain/action.yml",
            "actions/cargo-registry-cache/action.yml",
            ".cargo/config.toml",
            ".config/nextest.toml",
            ".gitattributes",
            "Cargo.toml",
            "Cargo.lock",
            "rust-toolchain.toml",
            "artifacts/m5-handoff/m5-handoff-packet.schema.json",
            "examples/demo.rs",
            "crates/pqvcs-kernel/src/lib.rs",
            "new-top-level/file.txt",
        )
        for path in required_rust_paths:
            with self.subTest(required_rust_path=path):
                out = self.run_classify_stdin(f"{path}\n", mode="check")
                self.assertEqual(out["rust"], "true")

    def test_classify_stdin_rust_and_sidecar_paths(self) -> None:
        for path in (
            "crates/pqvcs-kernel/src/lib.rs",
            "Cargo.toml",
            "Cargo.lock",
            "rust-toolchain.toml",
            "sidecars/sentry-telemetry/src/main.rs",
            "sidecars/sentry-telemetry/Cargo.lock",
        ):
            with self.subTest(path=path):
                out = self.run_classify_stdin(f"{path}\n", mode="codeql")
                self.assertEqual(out["rust"], "true")
                self.assertEqual(out["actions"], "false")

    def test_classify_stdin_codeql_ignored_paths_skip_rust_but_keep_check_mode(self) -> None:
        ignored_paths = (
            "crates/pqvcs-cli/tests/integration.rs",
            "crates/pqvcs-kernel/tests/nested/case.rs",
            "crates/pqvcs-server-sim/src/lib.rs",
            "crates/pqvcs-bench/benches/perf.rs",
            "crates/pqvcs-e5-test-adapter/src/main.rs",
            "crates/pqvcs-feature-qualification-adapter/src/main.rs",
            "crates/pqvcs-nextest-adapter-common/src/lib.rs",
            "crates/pqvcs-evidence-gate-adapter/src/main.rs",
        )
        for path in ignored_paths:
            with self.subTest(path=path):
                codeql_out = self.run_classify_stdin(f"{path}\n", mode="codeql")
                self.assertEqual(codeql_out["rust"], "false")
                self.assertEqual(codeql_out["actions"], "false")

                check_out = self.run_classify_stdin(f"{path}\n", mode="check")
                self.assertEqual(check_out["rust"], "true")
                self.assertEqual(check_out["actions"], "false")

        for path in (
            "deploy/appliance/.env.example",
            "deploy/appliance/Dockerfile",
            "deploy/appliance/docker-compose.yml",
            "packaging/homebrew/ordinality.rb.tmpl",
            "pyproject.toml",
        ):
            with self.subTest(codeql_non_rust_path=path):
                codeql_out = self.run_classify_stdin(f"{path}\n", mode="codeql")
                self.assertEqual(codeql_out["rust"], "false")
                self.assertEqual(codeql_out["actions"], "false")

    def test_classify_stdin_codeql_nested_src_tests_and_mixed_diffs_trigger_rust(self) -> None:
        for paths in (
            "crates/pqvcs-cli/src/tests/example.rs\n",
            "crates/pqvcs-cli/tests/integration.rs\ncrates/pqvcs-kernel/src/lib.rs\n",
            "crates/pqvcs-evidence-gate-adapter/src/main.rs\nsidecars/sentry-telemetry/src/main.rs\n",
            "crates/pqvcs-nextest-adapter-common/src/lib.rs\ncrates/pqvcs-cli/src/tests/example.rs\n",
        ):
            with self.subTest(paths=paths):
                out = self.run_classify_stdin(paths, mode="codeql")
                self.assertEqual(out["rust"], "true")
                self.assertEqual(out["actions"], "false")

    def test_classify_stdin_sign_action_paths(self) -> None:
        cases = (
            ("actions/sign/action.yml", "true", "true", "false"),
            ("actions/sign/run.sh", "true", "true", "false"),
            ("actions/sign/README.md", "true", "true", "false"),
            ("actions/fetch-preview-binary.sh", "true", "true", "true"),
            ("crates/pqvcs-sign/src/main.rs", "false", "true", "false"),
            ("crates/pqvcs-sign/Cargo.toml", "false", "true", "false"),
            ("actions/verify-proof/action.yml", "true", "false", "true"),
            ("actions/verify-proof/run.sh", "true", "false", "true"),
            ("crates/pqvcs-cli/src/main.rs", "false", "false", "true"),
            ("crates/pqvcs-cli/src/tests/example.rs", "false", "false", "true"),
            ("crates/pqvcs-cli/Cargo.toml", "false", "false", "true"),
            ("crates/pqvcs-cli/build.rs", "false", "false", "true"),
            ("crates/pqvcs-cli/tests/integration/m8_protected.rs", "false", "false", "false"),
            ("crates/pqvcs-cli/tests/smoke.rs", "false", "false", "false"),
            ("crates/pqvcs-cli/benches/bench.rs", "false", "false", "false"),
            ("crates/pqvcs-cli/examples/demo.rs", "false", "false", "false"),
            ("actions/setup-rust-toolchain/action.yml", "true", "true", "true"),
            ("Cargo.toml", "false", "true", "true"),
            ("Cargo.lock", "false", "true", "true"),
            ("rust-toolchain.toml", "false", "true", "true"),
            (".github/workflows/check.yml", "true", "false", "false"),
            (".github/workflows/gitleaks.yml", "true", "false", "false"),
            (".github/workflows/privacy-guard.yml", "true", "false", "false"),
            (".github/workflows/sample.yml", "true", "false", "false"),
            ("README.md", "false", "false", "false"),
            ("docs/onramp/README.md", "false", "false", "false"),
            ("crates/pqvcs-kernel/src/lib.rs", "false", "false", "false"),
            ("scripts/ci-scope.sh", "false", "false", "false"),
        )
        for path, exp_actions, exp_sign, exp_verify in cases:
            with self.subTest(action_smoke_path=path):
                out = self.run_classify_stdin(f"{path}\n", mode="check", include_metadata=True)
                self.assertEqual((out["actions"], out["sign_action"], out["verify_proof_action"]), (exp_actions, exp_sign, exp_verify))
        empty = self.run_classify_stdin("", mode="check", include_metadata=True, use_subprocess=True)
        self.assertEqual((empty["actions"], empty["sign_action"], empty["verify_proof_action"]), ("true", "true", "true"))


if __name__ == "__main__":
    unittest.main()
