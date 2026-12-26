"""Mixin for macOS CI scope and workflow contract tests."""

from __future__ import annotations

import os
import re
import subprocess

try:
    from scripts.automation.ci_scope_test_support import (
        BASH,
        CHECK_WORKFLOW,
        ROOT,
        git,
    )
except ModuleNotFoundError:
    from ci_scope_test_support import (
        BASH,
        CHECK_WORKFLOW,
        ROOT,
        git,
    )


class CiScopeMacosContractMixin:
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
