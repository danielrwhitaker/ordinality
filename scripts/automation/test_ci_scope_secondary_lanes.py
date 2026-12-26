import os
import re
import subprocess
import tempfile
import unittest
from pathlib import Path

from ci_scope_test_support import (
    BASE_LINUX_GATE_ENV,
    BASH,
    CHECK_WORKFLOW,
    CiScopeTestBase,
    LINUX_GATE_BASE_ENV,
    assert_docs_static_workflow_contract,
    docs_static_linux_gate_cases,
)


class CiScopeSecondaryLanesTest(CiScopeTestBase):
    def test_check_workflow_secondary_lane_gating_and_gate_contracts(self) -> None:
        workflow_text = CHECK_WORKFLOW.read_text(encoding="utf-8")

        scope_body = self._extract_check_workflow_job_body(workflow_text, "scope")
        for expected in (
            "fault: ${{ steps.scope.outputs.fault }}",
            "no_default: ${{ steps.scope.outputs.no_default }}",
            "e5: ${{ steps.scope.outputs.e5 }}",
            "doctest: ${{ steps.scope.outputs.doctest }}",
            "linux_secondary_lanes: ${{ steps.scope.outputs.linux_secondary_lanes }}",
            "windows_secondary_lanes: ${{ steps.scope.outputs.windows_secondary_lanes }}",
        ):
            self.assertIn(expected, scope_body)
        for removed_output in ("windows_secondary_build_lanes:", "windows_secondary_shards:"):
            self.assertNotIn(removed_output, scope_body)

        linux_secondary = self._extract_check_workflow_job_body(workflow_text, "linux_secondary")
        self.assertIn("if: needs.scope.outputs.skip != 'true' && needs.scope.outputs.linux_rust == 'true' && (needs.scope.outputs.fault == 'true' || needs.scope.outputs.no_default == 'true')", linux_secondary)
        self.assertIn("lane: ${{ fromJSON(needs.scope.outputs.linux_secondary_lanes || '[]') }}", linux_secondary)

        linux_e5 = self._extract_check_workflow_job_body(workflow_text, "linux_e5")
        for expected in ("needs: [scope, linux_build]", "if: needs.scope.outputs.skip != 'true' && needs.scope.outputs.linux_rust == 'true' && needs.scope.outputs.e5 == 'true'", "name: linux-nextest-archive", "name: linux-e5-test-adapter", 'scripts/check.sh --ci-lane E5 --archive-file "${RUNNER_TEMP}/linux-nextest-archive.tar.zst"'):
            self.assertIn(expected, linux_e5)
        for forbidden in ("rust-target-", "uses: ./actions/setup-rust-toolchain"):
            self.assertNotIn(forbidden, linux_e5)

        self.assertIn(
            "  pull_request:\n    types: [opened, synchronize, reopened, ready_for_review, labeled]\n",
            workflow_text,
        )

        windows_build = self._extract_check_workflow_job_body(workflow_text, "windows_build")
        self.assertIn(
            "if: needs.scope.outputs.skip != 'true' && needs.scope.outputs.windows_rust == 'true' && (github.event_name != 'pull_request' || contains(github.event.pull_request.labels.*.name, 'full-ci'))",
            windows_build,
        )
        self.assertNotIn("needs.scope.outputs.cache_pruning == 'true'\n", windows_build)
        upload_archive_match = re.search(
            r"^      - name: Upload Windows nextest archive\n(.*?)(?=^      - |\Z)",
            windows_build,
            flags=re.MULTILINE | re.DOTALL,
        )
        self.assertIsNotNone(
            upload_archive_match,
            "missing Upload Windows nextest archive step in windows_build",
        )
        assert upload_archive_match is not None
        self.assertIn(
            "if: github.event_name != 'pull_request' || contains(github.event.pull_request.labels.*.name, 'full-ci')",
            upload_archive_match.group(1),
        )

        for job_name, expected_if, expected_needs in (
            (
                "windows_secondary_fault_build",
                "if: needs.scope.outputs.skip != 'true' && needs.scope.outputs.windows_rust == 'true' && needs.scope.outputs.fault == 'true' && (github.event_name != 'pull_request' || contains(github.event.pull_request.labels.*.name, 'full-ci') || needs.scope.outputs.cache_pruning == 'true')",
                "needs: [scope]",
            ),
            (
                "windows_secondary_fault_shard",
                "if: needs.scope.outputs.skip != 'true' && needs.scope.outputs.windows_rust == 'true' && needs.scope.outputs.fault == 'true' && (github.event_name != 'pull_request' || contains(github.event.pull_request.labels.*.name, 'full-ci'))",
                "needs: [scope, windows_secondary_fault_build]",
            ),
            (
                "windows_secondary_no_default_build",
                "if: needs.scope.outputs.skip != 'true' && needs.scope.outputs.windows_rust == 'true' && needs.scope.outputs.no_default == 'true' && (github.event_name != 'pull_request' || contains(github.event.pull_request.labels.*.name, 'full-ci') || needs.scope.outputs.cache_pruning == 'true')",
                "needs: [scope]",
            ),
            (
                "windows_secondary_no_default_shard",
                "if: needs.scope.outputs.skip != 'true' && needs.scope.outputs.windows_rust == 'true' && needs.scope.outputs.no_default == 'true' && (github.event_name != 'pull_request' || contains(github.event.pull_request.labels.*.name, 'full-ci'))",
                "needs: [scope, windows_secondary_no_default_build]",
            ),
        ):
            job_body = self._extract_check_workflow_job_body(workflow_text, job_name)
            self.assertIn(expected_if, job_body)
            self.assertIn(expected_needs, job_body)
        for job_name, lane in (
            ("windows_secondary_fault_build", "FaultTests"),
            ("windows_secondary_no_default_build", "NoDefaultTests"),
        ):
            build_body = self._extract_check_workflow_job_body(workflow_text, job_name)
            upload_match = re.search(
                rf"^      - name: Upload Windows {lane} nextest archive\n(.*?)(?=^      - |\Z)",
                build_body,
                flags=re.MULTILINE | re.DOTALL,
            )
            self.assertIsNotNone(upload_match, f"missing archive upload step in {job_name}")
            assert upload_match is not None
            self.assertIn(
                "if: github.event_name != 'pull_request' || contains(github.event.pull_request.labels.*.name, 'full-ci')",
                upload_match.group(1),
            )
        windows_static = self._extract_check_workflow_job_body(
            workflow_text, "windows_static"
        )
        self.assertIn(
            "if: needs.scope.outputs.skip != 'true' && needs.scope.outputs.windows_rust == 'true' && (github.event_name != 'pull_request' || contains(github.event.pull_request.labels.*.name, 'full-ci') || needs.scope.outputs.cache_pruning == 'true')",
            windows_static,
        )
        self.assertNotIn("-CiLane E5", windows_static)
        self.assertNotIn("cargo-nextest", windows_static)
        windows_e5 = self._extract_check_workflow_job_body(
            workflow_text, "windows_e5"
        )
        for expected in (
            "name: check (windows E5)",
            "needs: [scope]",
            "if: needs.scope.outputs.skip != 'true' && needs.scope.outputs.windows_rust == 'true' && needs.scope.outputs.e5 == 'true'",
            "python scripts/ci-scope-graph.py --repo-root . --lane-cache-hash E5",
            "key: rust-target-E5-${{ runner.os }}-${{ runner.arch }}-",
            "      - name: Run Windows E5 checks\n"
            "        shell: pwsh\n"
            '        run: ./scripts/check.ps1 -CiLane E5 -ActiveUnitsFile "$env:CARGO_ACTIVE_UNITS_FILE"',
        ):
            self.assertIn(expected, windows_e5)
        for removed_job in (
            "windows_fault_build",
            "windows_fault",
            "windows_secondary",
            "windows_secondary_build",
            "windows_secondary_shard",
        ):
            self.assertNotIn(f"\n  {removed_job}:\n", workflow_text)

        # Exercise check (linux) gate script with per-lane combinations.
        linux_gate_match = re.search(
            r"^      - name: Require Linux checks to pass\n.*?^        run: \|\n(.*?)(?=^      - |\Z)",
            self._extract_check_workflow_job_body(workflow_text, "linux"),
            flags=re.MULTILINE | re.DOTALL,
        )
        self.assertIsNotNone(linux_gate_match)
        assert linux_gate_match is not None
        linux_gate_script = "\n".join(
            line[10:] if line.startswith(" " * 10) else line
            for line in linux_gate_match.group(1).splitlines()
        )

        base_linux_env = {
            "SCOPE_RESULT": "success",
            "SCOPE_SKIP": "false",
            "SCOPE_LINUX_RUST": "true",
            "SCOPE_ACTIONS": "false",
            "SCOPE_SIGN_ACTION": "false",
            "SCOPE_FAULT": "false",
            "SCOPE_NO_DEFAULT": "false",
            "SCOPE_E5": "false",
            "LINUX_SECONDARY_LANES": "[]",
            "LINUX_AUTOMATION_RESULT": "success",
            "LINUX_BUILD_RESULT": "success",
            "LINUX_STATIC_RESULT": "success",
            "LINUX_SECONDARY_RESULT": "skipped",
            "LINUX_SHARD_RESULT": "success",
            "LINUX_REFUSALS_RESULT": "success",
            "LINUX_SIGN_ACTION_RESULT": "skipped",
            "LINUX_VERIFY_PROOF_ACTION_RESULT": "skipped",
        }
        linux_cases = (
            (
                "all_secondary_disabled_and_skipped_passes_without_verify",
                dict(base_linux_env),
                0,
                "verify=false",
            ),
            (
                "e5_only_succeeds_without_four_lane_verify",
                {**base_linux_env, "SCOPE_E5": "true", "LINUX_E5_RESULT": "success"},
                0,
                "verify=false",
            ),
            (
                "e5_enabled_but_linux_e5_skipped_fails",
                {**base_linux_env, "SCOPE_E5": "true", "LINUX_E5_RESULT": "skipped"},
                1,
                None,
            ),
            (
                "fault_and_no_default_enabled_verifies_evidence",
                {
                    **base_linux_env,
                    "SCOPE_FAULT": "true",
                    "SCOPE_NO_DEFAULT": "true",
                    "LINUX_SECONDARY_LANES": '["NoDefaultBackend","FaultInjection"]',
                    "LINUX_SECONDARY_RESULT": "success",
                },
                0,
                "verify=true",
            ),
            (
                "missing_scope_flags_fail_closed",
                {
                    "SCOPE_RESULT": "success",
                    "SCOPE_SKIP": "false",
                    "SCOPE_LINUX_RUST": "true",
                    "SCOPE_ACTIONS": "false",
                    "SCOPE_SIGN_ACTION": "false",
                    "SCOPE_FAULT": "",
                    "SCOPE_NO_DEFAULT": "",
                    "SCOPE_E5": "",
                    "SCOPE_DOCTEST": "",
                    "LINUX_SECONDARY_LANES": "",
                    "LINUX_AUTOMATION_RESULT": "success",
                    "LINUX_BUILD_RESULT": "success",
                    "LINUX_STATIC_RESULT": "success",
                    "LINUX_SECONDARY_RESULT": "skipped",
                    "LINUX_SHARD_RESULT": "success",
                    "LINUX_REFUSALS_RESULT": "success",
                    "LINUX_SIGN_ACTION_RESULT": "skipped",
                    "LINUX_VERIFY_PROOF_ACTION_RESULT": "skipped",
                },
                1,
                None,
            ),
            (
                "static_scripts_only_with_linux_static_success_passes",
                {
                    "SCOPE_RESULT": "success",
                    "SCOPE_SKIP": "false",
                    "SCOPE_LINUX_RUST": "false",
                    "SCOPE_STATIC_SCRIPTS": "true",
                    "SCOPE_ACTIONS": "false",
                    "SCOPE_SIGN_ACTION": "false",
                    "SCOPE_FAULT": "false",
                    "SCOPE_NO_DEFAULT": "false",
                    "SCOPE_E5": "false",
                    "LINUX_SECONDARY_LANES": "[]",
                    "LINUX_AUTOMATION_RESULT": "success",
                    "LINUX_BUILD_RESULT": "skipped",
                    "LINUX_STATIC_RESULT": "success",
                    "LINUX_SECONDARY_RESULT": "skipped",
                    "LINUX_SHARD_RESULT": "skipped",
                    "LINUX_REFUSALS_RESULT": "skipped",
                    "LINUX_SIGN_ACTION_RESULT": "skipped",
                    "LINUX_VERIFY_PROOF_ACTION_RESULT": "skipped",
                },
                0,
                "verify=false",
            ),
            (
                "static_scripts_only_with_linux_static_skipped_fails",
                {
                    "SCOPE_RESULT": "success",
                    "SCOPE_SKIP": "false",
                    "SCOPE_LINUX_RUST": "false",
                    "SCOPE_STATIC_SCRIPTS": "true",
                    "SCOPE_ACTIONS": "false",
                    "SCOPE_SIGN_ACTION": "false",
                    "SCOPE_FAULT": "false",
                    "SCOPE_NO_DEFAULT": "false",
                    "SCOPE_E5": "false",
                    "LINUX_SECONDARY_LANES": "[]",
                    "LINUX_AUTOMATION_RESULT": "success",
                    "LINUX_BUILD_RESULT": "skipped",
                    "LINUX_STATIC_RESULT": "skipped",
                    "LINUX_SECONDARY_RESULT": "skipped",
                    "LINUX_SHARD_RESULT": "skipped",
                    "LINUX_REFUSALS_RESULT": "skipped",
                    "LINUX_SIGN_ACTION_RESULT": "skipped",
                    "LINUX_VERIFY_PROOF_ACTION_RESULT": "skipped",
                },
                1,
                None,
            ),
            (
                "static_scripts_only_with_linux_static_failure_fails",
                {
                    "SCOPE_RESULT": "success",
                    "SCOPE_SKIP": "false",
                    "SCOPE_LINUX_RUST": "false",
                    "SCOPE_STATIC_SCRIPTS": "true",
                    "SCOPE_ACTIONS": "false",
                    "SCOPE_SIGN_ACTION": "false",
                    "SCOPE_FAULT": "false",
                    "SCOPE_NO_DEFAULT": "false",
                    "SCOPE_E5": "false",
                    "LINUX_SECONDARY_LANES": "[]",
                    "LINUX_AUTOMATION_RESULT": "success",
                    "LINUX_BUILD_RESULT": "skipped",
                    "LINUX_STATIC_RESULT": "failure",
                    "LINUX_SECONDARY_RESULT": "skipped",
                    "LINUX_SHARD_RESULT": "skipped",
                    "LINUX_REFUSALS_RESULT": "skipped",
                    "LINUX_SIGN_ACTION_RESULT": "skipped",
                    "LINUX_VERIFY_PROOF_ACTION_RESULT": "skipped",
                },
                1,
                None,
            ),
            (
                "conformance_static_only_with_job_success_passes",
                {
                    "SCOPE_RESULT": "success",
                    "SCOPE_SKIP": "false",
                    "SCOPE_LINUX_RUST": "false",
                    "SCOPE_STATIC_SCRIPTS": "false",
                    "SCOPE_CONFORMANCE_STATIC": "true",
                    "SCOPE_ACTIONS": "false",
                    "SCOPE_SIGN_ACTION": "false",
                    "SCOPE_FAULT": "false",
                    "SCOPE_NO_DEFAULT": "false",
                    "SCOPE_E5": "false",
                    "LINUX_SECONDARY_LANES": "[]",
                    "LINUX_AUTOMATION_RESULT": "success",
                    "LINUX_CONFORMANCE_STATIC_RESULT": "success",
                    "LINUX_BUILD_RESULT": "skipped",
                    "LINUX_STATIC_RESULT": "skipped",
                    "LINUX_SECONDARY_RESULT": "skipped",
                    "LINUX_SHARD_RESULT": "skipped",
                    "LINUX_REFUSALS_RESULT": "skipped",
                    "LINUX_SIGN_ACTION_RESULT": "skipped",
                    "LINUX_VERIFY_PROOF_ACTION_RESULT": "skipped",
                },
                0,
                "verify=false",
            ),
            (
                "conformance_static_only_with_job_skipped_fails",
                {
                    "SCOPE_RESULT": "success",
                    "SCOPE_SKIP": "false",
                    "SCOPE_LINUX_RUST": "false",
                    "SCOPE_STATIC_SCRIPTS": "false",
                    "SCOPE_CONFORMANCE_STATIC": "true",
                    "SCOPE_ACTIONS": "false",
                    "SCOPE_SIGN_ACTION": "false",
                    "SCOPE_FAULT": "false",
                    "SCOPE_NO_DEFAULT": "false",
                    "SCOPE_E5": "false",
                    "LINUX_SECONDARY_LANES": "[]",
                    "LINUX_AUTOMATION_RESULT": "success",
                    "LINUX_CONFORMANCE_STATIC_RESULT": "skipped",
                    "LINUX_BUILD_RESULT": "skipped",
                    "LINUX_STATIC_RESULT": "skipped",
                    "LINUX_SECONDARY_RESULT": "skipped",
                    "LINUX_SHARD_RESULT": "skipped",
                    "LINUX_REFUSALS_RESULT": "skipped",
                    "LINUX_SIGN_ACTION_RESULT": "skipped",
                    "LINUX_VERIFY_PROOF_ACTION_RESULT": "skipped",
                },
                1,
                None,
            ),
            (
                "conformance_static_only_with_job_failure_fails",
                {
                    "SCOPE_RESULT": "success",
                    "SCOPE_SKIP": "false",
                    "SCOPE_LINUX_RUST": "false",
                    "SCOPE_STATIC_SCRIPTS": "false",
                    "SCOPE_CONFORMANCE_STATIC": "true",
                    "SCOPE_ACTIONS": "false",
                    "SCOPE_SIGN_ACTION": "false",
                    "SCOPE_FAULT": "false",
                    "SCOPE_NO_DEFAULT": "false",
                    "SCOPE_E5": "false",
                    "LINUX_SECONDARY_LANES": "[]",
                    "LINUX_AUTOMATION_RESULT": "success",
                    "LINUX_CONFORMANCE_STATIC_RESULT": "failure",
                    "LINUX_BUILD_RESULT": "skipped",
                    "LINUX_STATIC_RESULT": "skipped",
                    "LINUX_SECONDARY_RESULT": "skipped",
                    "LINUX_SHARD_RESULT": "skipped",
                    "LINUX_REFUSALS_RESULT": "skipped",
                    "LINUX_SIGN_ACTION_RESULT": "skipped",
                    "LINUX_VERIFY_PROOF_ACTION_RESULT": "skipped",
                },
                1,
                None,
            ),
            *docs_static_linux_gate_cases(),
        )

        self.run_gate_script_cases(
            linux_gate_script, list(linux_cases),
            base_env={**BASE_LINUX_GATE_ENV, **LINUX_GATE_BASE_ENV, "SCOPE_DOCTEST": "false"},
            use_github_output=True, subtest_key="linux_gate_case",
        )

        # Exercise check (windows) gate script with per-lane combinations.
        windows_gate_body = self._extract_check_workflow_job_body(workflow_text, "windows")
        self.assertIn(
            "SCOPE_CACHE_PRUNING: ${{ needs.scope.outputs.cache_pruning }}",
            windows_gate_body,
        )
        windows_gate_match = re.search(
            r"^      - name: Require Windows checks to pass\n.*?^        run: \|\n(.*?)(?=^      - |\Z)",
            windows_gate_body,
            flags=re.MULTILINE | re.DOTALL,
        )
        self.assertIsNotNone(windows_gate_match)
        assert windows_gate_match is not None
        windows_gate_script = "\n".join(
            line[10:] if line.startswith(" " * 10) else line
            for line in windows_gate_match.group(1).splitlines()
        )

        base_windows_pr_env = {
            "SCOPE_RESULT": "success",
            "SCOPE_SKIP": "false",
            "SCOPE_WINDOWS_RUST": "true",
            "SCOPE_FAULT": "false",
            "SCOPE_NO_DEFAULT": "false",
            "SCOPE_E5": "false",
            "WINDOWS_SECONDARY_LANES": "[]",
            "EVENT_NAME": "pull_request",
            "FULL_CI": "false",
            "SCOPE_CACHE_PRUNING": "false",
            "WINDOWS_BUILD_RESULT": "skipped", "WINDOWS_STATIC_RESULT": "skipped",
            "WINDOWS_PR_CORE_BUILD_RESULT": "success", "WINDOWS_PR_CORE_SHARD_RESULT": "success",
            "WINDOWS_SECONDARY_FAULT_BUILD_RESULT": "skipped", "WINDOWS_SECONDARY_FAULT_SHARD_RESULT": "skipped",
            "WINDOWS_SECONDARY_NO_DEFAULT_BUILD_RESULT": "skipped", "WINDOWS_SECONDARY_NO_DEFAULT_SHARD_RESULT": "skipped",
            "WINDOWS_SHARD_RESULT": "skipped",
        }
        windows_cases = (
            (
                "all_secondary_disabled_and_skipped_passes",
                {
                    "SCOPE_RESULT": "success",
                    "SCOPE_SKIP": "false",
                    "SCOPE_WINDOWS_RUST": "true",
                    "SCOPE_FAULT": "false",
                    "SCOPE_NO_DEFAULT": "false",
                    "SCOPE_E5": "false",
                    "WINDOWS_SECONDARY_LANES": "[]",
                    "WINDOWS_BUILD_RESULT": "success",
                    "WINDOWS_STATIC_RESULT": "success",
                    "WINDOWS_SECONDARY_RESULT": "skipped",
                    "WINDOWS_SHARD_RESULT": "success",
                },
                0,
            ),
            (
                "e5_only_with_windows_e5_succeeded_and_windows_secondary_skipped_passes",
                {
                    "SCOPE_RESULT": "success",
                    "SCOPE_SKIP": "false",
                    "SCOPE_WINDOWS_RUST": "true",
                    "SCOPE_FAULT": "false",
                    "SCOPE_NO_DEFAULT": "false",
                    "SCOPE_E5": "true",
                    "WINDOWS_SECONDARY_LANES": "[]",
                    "WINDOWS_BUILD_RESULT": "success",
                    "WINDOWS_STATIC_RESULT": "success",
                    "WINDOWS_E5_RESULT": "success",
                    "WINDOWS_SECONDARY_RESULT": "skipped",
                    "WINDOWS_SHARD_RESULT": "success",
                },
                0,
            ),
            (
                "e5_enabled_but_windows_e5_skipped_fails",
                {
                    "SCOPE_RESULT": "success",
                    "SCOPE_SKIP": "false",
                    "SCOPE_WINDOWS_RUST": "true",
                    "SCOPE_FAULT": "false",
                    "SCOPE_NO_DEFAULT": "false",
                    "SCOPE_E5": "true",
                    "WINDOWS_SECONDARY_LANES": "[]",
                    "WINDOWS_BUILD_RESULT": "success",
                    "WINDOWS_STATIC_RESULT": "success",
                    "WINDOWS_E5_RESULT": "skipped",
                    "WINDOWS_SECONDARY_RESULT": "skipped",
                    "WINDOWS_SHARD_RESULT": "success",
                },
                1,
            ),
            (
                "e5_enabled_but_windows_e5_failed_fails",
                {
                    "SCOPE_RESULT": "success",
                    "SCOPE_SKIP": "false",
                    "SCOPE_WINDOWS_RUST": "true",
                    "SCOPE_FAULT": "false",
                    "SCOPE_NO_DEFAULT": "false",
                    "SCOPE_E5": "true",
                    "WINDOWS_SECONDARY_LANES": "[]",
                    "WINDOWS_BUILD_RESULT": "success",
                    "WINDOWS_STATIC_RESULT": "success",
                    "WINDOWS_E5_RESULT": "failure",
                    "WINDOWS_SECONDARY_RESULT": "skipped",
                    "WINDOWS_SHARD_RESULT": "success",
                },
                1,
            ),
            (
                "e5_disabled_but_windows_e5_failed_fails",
                {
                    "SCOPE_RESULT": "success",
                    "SCOPE_SKIP": "false",
                    "SCOPE_WINDOWS_RUST": "true",
                    "SCOPE_FAULT": "false",
                    "SCOPE_NO_DEFAULT": "false",
                    "SCOPE_E5": "false",
                    "WINDOWS_SECONDARY_LANES": "[]",
                    "WINDOWS_BUILD_RESULT": "success",
                    "WINDOWS_STATIC_RESULT": "success",
                    "WINDOWS_E5_RESULT": "failure",
                    "WINDOWS_SECONDARY_RESULT": "skipped",
                    "WINDOWS_SHARD_RESULT": "success",
                },
                1,
            ),
            (
                "fault_only_enabled_and_build_and_shard_succeeded_passes",
                {
                    "SCOPE_RESULT": "success",
                    "SCOPE_SKIP": "false",
                    "SCOPE_WINDOWS_RUST": "true",
                    "SCOPE_FAULT": "true",
                    "SCOPE_NO_DEFAULT": "false",
                    "SCOPE_E5": "false",
                    "WINDOWS_SECONDARY_LANES": '["FaultTests"]',
                    "WINDOWS_BUILD_RESULT": "success",
                    "WINDOWS_STATIC_RESULT": "success",
                    "WINDOWS_SECONDARY_FAULT_BUILD_RESULT": "success",
                    "WINDOWS_SECONDARY_FAULT_SHARD_RESULT": "success",
                    "WINDOWS_SHARD_RESULT": "success",
                },
                0,
            ),
            (
                "fault_only_enabled_but_build_skipped_fails",
                {
                    "SCOPE_RESULT": "success",
                    "SCOPE_SKIP": "false",
                    "SCOPE_WINDOWS_RUST": "true",
                    "SCOPE_FAULT": "true",
                    "SCOPE_NO_DEFAULT": "false",
                    "SCOPE_E5": "false",
                    "WINDOWS_SECONDARY_LANES": '["FaultTests"]',
                    "WINDOWS_BUILD_RESULT": "success",
                    "WINDOWS_STATIC_RESULT": "success",
                    "WINDOWS_SHARD_RESULT": "success",
                },
                1,
            ),
            (
                "all_secondary_disabled_but_windows_secondary_failed_fails",
                {
                    "SCOPE_RESULT": "success",
                    "SCOPE_SKIP": "false",
                    "SCOPE_WINDOWS_RUST": "true",
                    "SCOPE_FAULT": "false",
                    "SCOPE_NO_DEFAULT": "false",
                    "SCOPE_E5": "false",
                    "WINDOWS_SECONDARY_LANES": "[]",
                    "WINDOWS_BUILD_RESULT": "success",
                    "WINDOWS_STATIC_RESULT": "success",
                    "WINDOWS_SECONDARY_FAULT_BUILD_RESULT": "failure",
                    "WINDOWS_SHARD_RESULT": "success",
                },
                1,
            ),
            (
                "pr_without_full_ci_allows_skipped_windows_shard",
                {
                    "SCOPE_RESULT": "success",
                    "SCOPE_SKIP": "false",
                    "SCOPE_WINDOWS_RUST": "true",
                    "SCOPE_FAULT": "false",
                    "SCOPE_NO_DEFAULT": "false",
                    "SCOPE_E5": "false",
                    "WINDOWS_SECONDARY_LANES": "[]",
                    "EVENT_NAME": "pull_request",
                    "FULL_CI": "false",
                    "SCOPE_CACHE_PRUNING": "false",
                    "WINDOWS_BUILD_RESULT": "success",
                    "WINDOWS_STATIC_RESULT": "success",
                    "WINDOWS_PR_CORE_BUILD_RESULT": "success",
                    "WINDOWS_PR_CORE_SHARD_RESULT": "success",
                    "WINDOWS_SECONDARY_RESULT": "skipped",
                    "WINDOWS_SHARD_RESULT": "skipped",
                },
                0,
            ),
            (
                "pr_without_full_ci_or_cache_pruning_allows_skipped_windows_build",
                {
                    "SCOPE_RESULT": "success",
                    "SCOPE_SKIP": "false",
                    "SCOPE_WINDOWS_RUST": "true",
                    "SCOPE_FAULT": "false",
                    "SCOPE_NO_DEFAULT": "false",
                    "SCOPE_E5": "false",
                    "WINDOWS_SECONDARY_LANES": "[]",
                    "EVENT_NAME": "pull_request",
                    "FULL_CI": "false",
                    "SCOPE_CACHE_PRUNING": "false",
                    "WINDOWS_BUILD_RESULT": "skipped",
                    "WINDOWS_STATIC_RESULT": "success",
                    "WINDOWS_PR_CORE_BUILD_RESULT": "success",
                    "WINDOWS_PR_CORE_SHARD_RESULT": "success",
                    "WINDOWS_SECONDARY_RESULT": "skipped",
                    "WINDOWS_SHARD_RESULT": "skipped",
                },
                0,
            ),
            (
                "pr_without_full_ci_with_skipped_windows_pr_core_build_fails",
                {
                    "SCOPE_RESULT": "success",
                    "SCOPE_SKIP": "false",
                    "SCOPE_WINDOWS_RUST": "true",
                    "SCOPE_FAULT": "false",
                    "SCOPE_NO_DEFAULT": "false",
                    "SCOPE_E5": "false",
                    "WINDOWS_SECONDARY_LANES": "[]",
                    "EVENT_NAME": "pull_request",
                    "FULL_CI": "false",
                    "SCOPE_CACHE_PRUNING": "false",
                    "WINDOWS_BUILD_RESULT": "skipped",
                    "WINDOWS_STATIC_RESULT": "success",
                    "WINDOWS_PR_CORE_BUILD_RESULT": "skipped",
                    "WINDOWS_PR_CORE_SHARD_RESULT": "success",
                    "WINDOWS_SECONDARY_RESULT": "skipped",
                    "WINDOWS_SHARD_RESULT": "skipped",
                },
                1,
            ),
            (
                "pr_without_full_ci_with_failed_windows_pr_core_build_fails",
                {
                    "SCOPE_RESULT": "success",
                    "SCOPE_SKIP": "false",
                    "SCOPE_WINDOWS_RUST": "true",
                    "SCOPE_FAULT": "false",
                    "SCOPE_NO_DEFAULT": "false",
                    "SCOPE_E5": "false",
                    "WINDOWS_SECONDARY_LANES": "[]",
                    "EVENT_NAME": "pull_request",
                    "FULL_CI": "false",
                    "SCOPE_CACHE_PRUNING": "false",
                    "WINDOWS_BUILD_RESULT": "skipped",
                    "WINDOWS_STATIC_RESULT": "success",
                    "WINDOWS_PR_CORE_BUILD_RESULT": "failure",
                    "WINDOWS_PR_CORE_SHARD_RESULT": "skipped",
                    "WINDOWS_SECONDARY_RESULT": "skipped",
                    "WINDOWS_SHARD_RESULT": "skipped",
                },
                1,
            ),
            (
                "pr_without_full_ci_with_skipped_windows_pr_core_shard_fails",
                {
                    "SCOPE_RESULT": "success",
                    "SCOPE_SKIP": "false",
                    "SCOPE_WINDOWS_RUST": "true",
                    "SCOPE_FAULT": "false",
                    "SCOPE_NO_DEFAULT": "false",
                    "SCOPE_E5": "false",
                    "WINDOWS_SECONDARY_LANES": "[]",
                    "EVENT_NAME": "pull_request",
                    "FULL_CI": "false",
                    "SCOPE_CACHE_PRUNING": "false",
                    "WINDOWS_BUILD_RESULT": "skipped",
                    "WINDOWS_STATIC_RESULT": "success",
                    "WINDOWS_PR_CORE_BUILD_RESULT": "success",
                    "WINDOWS_PR_CORE_SHARD_RESULT": "skipped",
                    "WINDOWS_SECONDARY_RESULT": "skipped",
                    "WINDOWS_SHARD_RESULT": "skipped",
                },
                1,
            ),
            (
                "pr_without_full_ci_with_failed_windows_pr_core_shard_fails",
                {
                    "SCOPE_RESULT": "success",
                    "SCOPE_SKIP": "false",
                    "SCOPE_WINDOWS_RUST": "true",
                    "SCOPE_FAULT": "false",
                    "SCOPE_NO_DEFAULT": "false",
                    "SCOPE_E5": "false",
                    "WINDOWS_SECONDARY_LANES": "[]",
                    "EVENT_NAME": "pull_request",
                    "FULL_CI": "false",
                    "SCOPE_CACHE_PRUNING": "false",
                    "WINDOWS_BUILD_RESULT": "skipped",
                    "WINDOWS_STATIC_RESULT": "success",
                    "WINDOWS_PR_CORE_BUILD_RESULT": "success",
                    "WINDOWS_PR_CORE_SHARD_RESULT": "failure",
                    "WINDOWS_SECONDARY_RESULT": "skipped",
                    "WINDOWS_SHARD_RESULT": "skipped",
                },
                1,
            ),
            (
                "full_ci_pr_with_skipped_windows_pr_core_and_succeeded_shard_passes",
                {
                    "SCOPE_RESULT": "success",
                    "SCOPE_SKIP": "false",
                    "SCOPE_WINDOWS_RUST": "true",
                    "SCOPE_FAULT": "false",
                    "SCOPE_NO_DEFAULT": "false",
                    "SCOPE_E5": "false",
                    "WINDOWS_SECONDARY_LANES": "[]",
                    "EVENT_NAME": "pull_request",
                    "FULL_CI": "true",
                    "SCOPE_CACHE_PRUNING": "false",
                    "WINDOWS_BUILD_RESULT": "success",
                    "WINDOWS_STATIC_RESULT": "success",
                    "WINDOWS_PR_CORE_BUILD_RESULT": "skipped",
                    "WINDOWS_PR_CORE_SHARD_RESULT": "skipped",
                    "WINDOWS_SECONDARY_RESULT": "skipped",
                    "WINDOWS_SHARD_RESULT": "success",
                },
                0,
            ),
            (
                "pr_without_full_ci_with_failed_windows_build_fails",
                {
                    "SCOPE_RESULT": "success",
                    "SCOPE_SKIP": "false",
                    "SCOPE_WINDOWS_RUST": "true",
                    "SCOPE_FAULT": "false",
                    "SCOPE_NO_DEFAULT": "false",
                    "SCOPE_E5": "false",
                    "WINDOWS_SECONDARY_LANES": "[]",
                    "EVENT_NAME": "pull_request",
                    "FULL_CI": "false",
                    "SCOPE_CACHE_PRUNING": "false",
                    "WINDOWS_BUILD_RESULT": "failure",
                    "WINDOWS_STATIC_RESULT": "success",
                    "WINDOWS_SECONDARY_RESULT": "skipped",
                    "WINDOWS_SHARD_RESULT": "skipped",
                },
                1,
            ),
            (
                "push_with_skipped_windows_build_fails",
                {
                    "SCOPE_RESULT": "success",
                    "SCOPE_SKIP": "false",
                    "SCOPE_WINDOWS_RUST": "true",
                    "SCOPE_FAULT": "false",
                    "SCOPE_NO_DEFAULT": "false",
                    "SCOPE_E5": "false",
                    "WINDOWS_SECONDARY_LANES": "[]",
                    "EVENT_NAME": "push",
                    "FULL_CI": "false",
                    "SCOPE_CACHE_PRUNING": "false",
                    "WINDOWS_BUILD_RESULT": "skipped",
                    "WINDOWS_STATIC_RESULT": "success",
                    "WINDOWS_SECONDARY_RESULT": "skipped",
                    "WINDOWS_SHARD_RESULT": "success",
                },
                1,
            ),
            (
                "full_ci_pr_with_skipped_windows_build_fails",
                {
                    "SCOPE_RESULT": "success",
                    "SCOPE_SKIP": "false",
                    "SCOPE_WINDOWS_RUST": "true",
                    "SCOPE_FAULT": "false",
                    "SCOPE_NO_DEFAULT": "false",
                    "SCOPE_E5": "false",
                    "WINDOWS_SECONDARY_LANES": "[]",
                    "EVENT_NAME": "pull_request",
                    "FULL_CI": "true",
                    "SCOPE_CACHE_PRUNING": "false",
                    "WINDOWS_BUILD_RESULT": "skipped",
                    "WINDOWS_STATIC_RESULT": "success",
                    "WINDOWS_SECONDARY_RESULT": "skipped",
                    "WINDOWS_SHARD_RESULT": "success",
                },
                1,
            ),
            (
                "cache_pruning_pr_without_full_ci_allows_skipped_windows_build",
                {
                    "SCOPE_RESULT": "success",
                    "SCOPE_SKIP": "false",
                    "SCOPE_WINDOWS_RUST": "true",
                    "SCOPE_FAULT": "false",
                    "SCOPE_NO_DEFAULT": "false",
                    "SCOPE_E5": "false",
                    "WINDOWS_SECONDARY_LANES": "[]",
                    "EVENT_NAME": "pull_request",
                    "FULL_CI": "false",
                    "SCOPE_CACHE_PRUNING": "true",
                    "WINDOWS_BUILD_RESULT": "skipped",
                    "WINDOWS_STATIC_RESULT": "success",
                    "WINDOWS_PR_CORE_BUILD_RESULT": "success", "WINDOWS_PR_CORE_SHARD_RESULT": "success",
                    "WINDOWS_SECONDARY_RESULT": "skipped",
                    "WINDOWS_SHARD_RESULT": "skipped",
                },
                0,
            ),
            (
                "cache_pruning_pr_with_failed_windows_build_fails",
                {
                    "SCOPE_RESULT": "success",
                    "SCOPE_SKIP": "false",
                    "SCOPE_WINDOWS_RUST": "true",
                    "SCOPE_FAULT": "false",
                    "SCOPE_NO_DEFAULT": "false",
                    "SCOPE_E5": "false",
                    "WINDOWS_SECONDARY_LANES": "[]",
                    "EVENT_NAME": "pull_request",
                    "FULL_CI": "false",
                    "SCOPE_CACHE_PRUNING": "true",
                    "WINDOWS_BUILD_RESULT": "failure",
                    "WINDOWS_STATIC_RESULT": "success",
                    "WINDOWS_PR_CORE_BUILD_RESULT": "success", "WINDOWS_PR_CORE_SHARD_RESULT": "success",
                    "WINDOWS_SECONDARY_RESULT": "skipped",
                    "WINDOWS_SHARD_RESULT": "skipped",
                },
                1,
            ),
            (
                "cache_pruning_pr_with_succeeded_windows_build_and_skipped_shard_passes",
                {
                    "SCOPE_RESULT": "success",
                    "SCOPE_SKIP": "false",
                    "SCOPE_WINDOWS_RUST": "true",
                    "SCOPE_FAULT": "false",
                    "SCOPE_NO_DEFAULT": "false",
                    "SCOPE_E5": "false",
                    "WINDOWS_SECONDARY_LANES": "[]",
                    "EVENT_NAME": "pull_request",
                    "FULL_CI": "false",
                    "SCOPE_CACHE_PRUNING": "true",
                    "WINDOWS_BUILD_RESULT": "success",
                    "WINDOWS_STATIC_RESULT": "success",
                    "WINDOWS_PR_CORE_BUILD_RESULT": "success",
                    "WINDOWS_PR_CORE_SHARD_RESULT": "success",
                    "WINDOWS_SECONDARY_RESULT": "skipped",
                    "WINDOWS_SHARD_RESULT": "skipped",
                },
                0,
            ),
            (
                "pr_without_full_ci_or_cache_pruning_allows_skipped_windows_build_static_and_secondary",
                {
                    **base_windows_pr_env,
                    "SCOPE_FAULT": "true",
                    "SCOPE_NO_DEFAULT": "true",
                    "WINDOWS_SECONDARY_LANES": '["NoDefaultTests","FaultTests"]',
                },
                0,
            ),
            (
                "pr_without_full_ci_fails_closed_when_windows_static_failed",
                {**base_windows_pr_env, "SCOPE_FAULT": "true", "WINDOWS_STATIC_RESULT": "failure"},
                1,
            ),
            (
                "pr_without_full_ci_fails_closed_when_windows_secondary_build_cancelled",
                {**base_windows_pr_env, "SCOPE_FAULT": "true", "WINDOWS_SECONDARY_FAULT_BUILD_RESULT": "cancelled"},
                1,
            ),
            (
                "pr_without_full_ci_fails_closed_when_windows_secondary_shard_failed",
                {**base_windows_pr_env, "SCOPE_FAULT": "true", "WINDOWS_SECONDARY_FAULT_SHARD_RESULT": "failure"},
                1,
            ),
            (
                "cache_pruning_pr_with_skipped_windows_static_fails",
                {
                    **base_windows_pr_env,
                    "SCOPE_FAULT": "true",
                    "SCOPE_CACHE_PRUNING": "true",
                    "WINDOWS_BUILD_RESULT": "success",
                    "WINDOWS_SECONDARY_FAULT_BUILD_RESULT": "success",
                },
                1,
            ),
            (
                "cache_pruning_pr_with_skipped_windows_secondary_build_fails",
                {
                    **base_windows_pr_env,
                    "SCOPE_FAULT": "true",
                    "SCOPE_CACHE_PRUNING": "true",
                    "WINDOWS_BUILD_RESULT": "success",
                    "WINDOWS_STATIC_RESULT": "success",
                },
                1,
            ),
            (
                "cache_pruning_pr_with_succeeded_compile_jobs_and_skipped_shards_passes",
                {
                    **base_windows_pr_env,
                    "SCOPE_FAULT": "true",
                    "SCOPE_NO_DEFAULT": "true",
                    "SCOPE_CACHE_PRUNING": "true",
                    "WINDOWS_BUILD_RESULT": "success",
                    "WINDOWS_STATIC_RESULT": "success",
                    "WINDOWS_SECONDARY_FAULT_BUILD_RESULT": "success",
                    "WINDOWS_SECONDARY_NO_DEFAULT_BUILD_RESULT": "success",
                },
                0,
            ),
            (
                "full_ci_pr_with_skipped_windows_static_fails",
                {
                    **base_windows_pr_env, "FULL_CI": "true",
                    "WINDOWS_BUILD_RESULT": "success", "WINDOWS_SHARD_RESULT": "success",
                    "WINDOWS_PR_CORE_BUILD_RESULT": "skipped", "WINDOWS_PR_CORE_SHARD_RESULT": "skipped",
                },
                1,
            ),
            (
                "full_ci_pr_with_skipped_windows_secondary_shard_fails",
                {
                    **base_windows_pr_env, "SCOPE_FAULT": "true", "FULL_CI": "true",
                    "WINDOWS_BUILD_RESULT": "success", "WINDOWS_STATIC_RESULT": "success",
                    "WINDOWS_PR_CORE_BUILD_RESULT": "skipped", "WINDOWS_PR_CORE_SHARD_RESULT": "skipped",
                    "WINDOWS_SECONDARY_FAULT_BUILD_RESULT": "success", "WINDOWS_SHARD_RESULT": "success",
                },
                1,
            ),
            (
                "push_with_skipped_windows_static_fails",
                {
                    **base_windows_pr_env, "EVENT_NAME": "push",
                    "WINDOWS_BUILD_RESULT": "success", "WINDOWS_SHARD_RESULT": "success",
                    "WINDOWS_PR_CORE_BUILD_RESULT": "skipped", "WINDOWS_PR_CORE_SHARD_RESULT": "skipped",
                },
                1,
            ),
            (
                "push_with_skipped_windows_shard_fails",
                {
                    "SCOPE_RESULT": "success", "SCOPE_SKIP": "false", "SCOPE_WINDOWS_RUST": "true",
                    "SCOPE_FAULT": "false", "SCOPE_NO_DEFAULT": "false", "SCOPE_E5": "false",
                    "WINDOWS_SECONDARY_LANES": "[]", "EVENT_NAME": "push", "FULL_CI": "false",
                    "WINDOWS_BUILD_RESULT": "success", "WINDOWS_STATIC_RESULT": "success",
                    "WINDOWS_SECONDARY_RESULT": "skipped", "WINDOWS_SHARD_RESULT": "skipped",
                },
                1,
            ),
            (
                "missing_scope_flags_fail_closed",
                {
                    "SCOPE_RESULT": "success", "SCOPE_SKIP": "false", "SCOPE_WINDOWS_RUST": "true",
                    "SCOPE_FAULT": "", "SCOPE_NO_DEFAULT": "", "SCOPE_E5": "", "SCOPE_DOCTEST": "",
                    "WINDOWS_SECONDARY_LANES": "", "WINDOWS_BUILD_RESULT": "success",
                    "WINDOWS_STATIC_RESULT": "success", "WINDOWS_SECONDARY_RESULT": "skipped",
                    "WINDOWS_SHARD_RESULT": "success",
                },
                1,
            ),
            *[
                (
                    f"static_scripts_only_with_windows_static_{label}",
                    {
                        "SCOPE_RESULT": "success", "SCOPE_SKIP": "false", "SCOPE_WINDOWS_RUST": "false",
                        "SCOPE_STATIC_SCRIPTS": "true", "SCOPE_FAULT": "false", "SCOPE_NO_DEFAULT": "false",
                        "SCOPE_E5": "false", "WINDOWS_SECONDARY_LANES": "[]", "WINDOWS_BUILD_RESULT": "skipped",
                        "WINDOWS_STATIC_RESULT": static_res, "WINDOWS_SECONDARY_RESULT": "skipped",
                        "WINDOWS_SHARD_RESULT": "skipped",
                    },
                    rc,
                )
                for label, static_res, rc in (
                    ("success_passes", "success", 0),
                    ("skipped_passes", "skipped", 0),
                    ("failure_fails", "failure", 1),
                )
            ],
        )

        self.run_gate_script_cases(
            windows_gate_script,
            [(label, env_overrides, expected_rc, None) for label, env_overrides, expected_rc in windows_cases],
            base_env={"SCOPE_DOCTEST": "false", "WINDOWS_E5_RESULT": "skipped", "WINDOWS_PR_CORE_BUILD_RESULT": "skipped", "WINDOWS_PR_CORE_SHARD_RESULT": "skipped", "WINDOWS_SECONDARY_FAULT_BUILD_RESULT": "skipped", "WINDOWS_SECONDARY_FAULT_SHARD_RESULT": "skipped", "WINDOWS_SECONDARY_NO_DEFAULT_BUILD_RESULT": "skipped", "WINDOWS_SECONDARY_NO_DEFAULT_SHARD_RESULT": "skipped", "SCOPE_SENTRY_SIDECAR": "false", "WINDOWS_SENTRY_SIDECAR_RESULT": "skipped"},
            use_github_output=False,
            subtest_key="windows_gate_case",
        )


if __name__ == "__main__":
    unittest.main()
