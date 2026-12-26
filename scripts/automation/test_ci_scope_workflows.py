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
    CODEQL_CONFIG,
    CODEQL_WORKFLOW,
    LINUX_GATE_BASE_ENV,
    ZERO_OID,
    CiScopeTestBase,
    assert_docs_static_workflow_contract,
    git,
)


class CiScopeWorkflowsTest(CiScopeTestBase):
    def test_windows_check_ps1_passes_active_units_file_as_named_parameter(self) -> None:
        workflow_text = CHECK_WORKFLOW.read_text(encoding="utf-8")
        self.assertNotIn("@extraArgs", workflow_text)
        self.assertNotIn('"-ActiveUnitsFile"', workflow_text)

        invocations = re.findall(
            r"run: \./scripts/check\.ps1 .+$",
            workflow_text,
            flags=re.MULTILINE,
        )
        self.assertGreaterEqual(len(invocations), 4, invocations)

        named = [line.strip() for line in invocations if "-ActiveUnitsFile" in line]
        self.assertEqual(
            len(named),
            6,
            f"expected six Windows check.ps1 invocations across five compile jobs to pass -ActiveUnitsFile (including doctests in windows_static, E5 in windows_e5, and split secondary builds), got: {invocations}",
        )
        for line in named:
            self.assertIn(
                '-ActiveUnitsFile "$env:CARGO_ACTIVE_UNITS_FILE"',
                line,
                f"Windows check.ps1 invocation must pass -ActiveUnitsFile as a named parameter: {line}",
            )

        compile_jobs = (
            "windows_build",
            "windows_static",
            "windows_e5",
            "windows_secondary_fault_build",
            "windows_secondary_no_default_build",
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
                self.assertIn(
                    '-ActiveUnitsFile "$env:CARGO_ACTIVE_UNITS_FILE"',
                    job_match.group(1),
                    f"{job_name} must pass -ActiveUnitsFile as a named parameter",
                )

    def test_check_workflow_scope_jobs_pass_push_env_inputs(self) -> None:
        workflow_text = CHECK_WORKFLOW.read_text(encoding="utf-8")

        top_permissions_match = re.search(
            r"^permissions:\n(.*?)(?=^[A-Za-z0-9_-]+:|\Z)",
            workflow_text,
            flags=re.MULTILINE | re.DOTALL,
        )
        self.assertIsNotNone(top_permissions_match, "missing top-level permissions in check.yml")
        assert top_permissions_match is not None
        top_perm_lines = {
            line.strip()
            for line in top_permissions_match.group(1).splitlines()
            if line.strip()
        }
        self.assertEqual(top_perm_lines, {"contents: read"})

        expected_lines = (
            "EVENT_NAME: ${{ github.event_name }}",
            "EVENT_FORCED: ${{ github.event.forced }}",
            "BASE_SHA: ${{ github.event_name == 'pull_request' && github.event.pull_request.base.sha || github.event.before }}",
            "HEAD_SHA: ${{ github.event_name == 'pull_request' && github.event.pull_request.head.sha || github.sha }}",
            "GH_REPO: ${{ github.repository }}",
            "GITHUB_TOKEN: ${{ github.token }}",
            "WORKFLOW_FILE: check.yml",
            "REF_NAME: ${{ github.ref_name }}",
            "CURRENT_RUN_ID: ${{ github.run_id }}",
            "run: scripts/ci-scope.sh",
        )

        for job_name in ("scope",):
            with self.subTest(job=job_name):
                job_match = re.search(
                    rf"^  {re.escape(job_name)}:\n(.*?)(?=^  [A-Za-z0-9_-]+:\n|\Z)",
                    workflow_text,
                    flags=re.MULTILINE | re.DOTALL,
                )
                self.assertIsNotNone(job_match, f"missing job {job_name} in check.yml")
                assert job_match is not None
                job_body = job_match.group(1)

                perm_match = re.search(
                    r"^    permissions:\n(.*?)(?=^    [A-Za-z0-9_-]+:|\Z)",
                    job_body,
                    flags=re.MULTILINE | re.DOTALL,
                )
                self.assertIsNotNone(perm_match, f"missing permissions in {job_name}")
                assert perm_match is not None
                perm_lines = {
                    line.strip()
                    for line in perm_match.group(1).splitlines()
                    if line.strip()
                }
                self.assertEqual(perm_lines, {"actions: read", "contents: read"})

                step_match = re.search(
                    r"^      - name: Classify changed paths\n(.*?)(?=^      - |\Z)",
                    job_body,
                    flags=re.MULTILINE | re.DOTALL,
                )
                self.assertIsNotNone(
                    step_match,
                    f"missing Classify changed paths step in {job_name}",
                )
                assert step_match is not None
                step_lines = {line.strip() for line in step_match.group(1).splitlines()}
                for expected in expected_lines:
                    self.assertIn(
                        expected,
                        step_lines,
                        f"{job_name} Classify changed paths step missing: {expected}",
                    )

    def test_check_workflow_gates_on_os_scoped_rust_outputs(self) -> None:
        workflow_text = CHECK_WORKFLOW.read_text(encoding="utf-8")

        scope_block = self._extract_check_workflow_job_body(workflow_text, "scope")
        self.assertIn(
            "linux_rust: ${{ steps.scope.outputs.linux_rust }}",
            scope_block,
        )
        self.assertIn(
            "windows_rust: ${{ steps.scope.outputs.windows_rust }}",
            scope_block,
        )
        self.assertIn(
            "static_scripts: ${{ steps.scope.outputs.static_scripts }}",
            scope_block,
        )
        self.assertIn(
            "conformance_static: ${{ steps.scope.outputs.conformance_static }}",
            scope_block,
        )

        conformance_static_block = self._extract_check_workflow_job_body(
            workflow_text, "linux_conformance_static"
        )
        self.assertIn(
            "if: needs.scope.outputs.skip != 'true' && needs.scope.outputs.conformance_static == 'true' && needs.scope.outputs.linux_rust != 'true'",
            conformance_static_block,
        )
        self.assertIn("python3 docs/m4/gen_wire_table.py --check", conformance_static_block)
        self.assertIn("python3 docs/m7/gen_wire_table.py --check", conformance_static_block)
        self.assertIn("! -name 'test_qualification_cases.py'", conformance_static_block)

        for job_name in ("linux_build", "linux_secondary", "linux_shard", "linux_refusals", "linux_e5"):
            with self.subTest(linux_job=job_name):
                self.assertIn(
                    "if: needs.scope.outputs.skip != 'true' && needs.scope.outputs.linux_rust == 'true'",
                    self._extract_check_workflow_job_body(workflow_text, job_name),
                )
        self.assertIn(
            "if: needs.scope.outputs.skip != 'true' && (needs.scope.outputs.linux_rust == 'true' || needs.scope.outputs.static_scripts == 'true')",
            self._extract_check_workflow_job_body(workflow_text, "linux_static"),
        )

        expected_windows_ifs = {
            "windows_build": "if: needs.scope.outputs.skip != 'true' && needs.scope.outputs.windows_rust == 'true' && (github.event_name != 'pull_request' || contains(github.event.pull_request.labels.*.name, 'full-ci'))",
            "windows_static": "if: needs.scope.outputs.skip != 'true' && needs.scope.outputs.windows_rust == 'true' && (github.event_name != 'pull_request' || contains(github.event.pull_request.labels.*.name, 'full-ci') || needs.scope.outputs.cache_pruning == 'true')",
            "windows_e5": "if: needs.scope.outputs.skip != 'true' && needs.scope.outputs.windows_rust == 'true' && needs.scope.outputs.e5 == 'true'",
            "windows_secondary_fault_build": "if: needs.scope.outputs.skip != 'true' && needs.scope.outputs.windows_rust == 'true' && needs.scope.outputs.fault == 'true' && (github.event_name != 'pull_request' || contains(github.event.pull_request.labels.*.name, 'full-ci') || needs.scope.outputs.cache_pruning == 'true')",
            "windows_secondary_fault_shard": "if: needs.scope.outputs.skip != 'true' && needs.scope.outputs.windows_rust == 'true' && needs.scope.outputs.fault == 'true' && (github.event_name != 'pull_request' || contains(github.event.pull_request.labels.*.name, 'full-ci'))",
            "windows_secondary_no_default_build": "if: needs.scope.outputs.skip != 'true' && needs.scope.outputs.windows_rust == 'true' && needs.scope.outputs.no_default == 'true' && (github.event_name != 'pull_request' || contains(github.event.pull_request.labels.*.name, 'full-ci') || needs.scope.outputs.cache_pruning == 'true')",
            "windows_secondary_no_default_shard": "if: needs.scope.outputs.skip != 'true' && needs.scope.outputs.windows_rust == 'true' && needs.scope.outputs.no_default == 'true' && (github.event_name != 'pull_request' || contains(github.event.pull_request.labels.*.name, 'full-ci'))",
            "windows_shard": "if: needs.scope.outputs.skip != 'true' && needs.scope.outputs.windows_rust == 'true' && (github.event_name != 'pull_request' || contains(github.event.pull_request.labels.*.name, 'full-ci'))",
        }
        for job_name, expected_if in expected_windows_ifs.items():
            with self.subTest(windows_job=job_name):
                self.assertIn(
                    expected_if,
                    self._extract_check_workflow_job_body(workflow_text, job_name),
                )
        linux_static_body = self._extract_check_workflow_job_body(workflow_text, "linux_static")
        self.assertIn('scripts/check.sh --ci-static --scope-fault "${SCOPE_FAULT}" --scope-no-default "${SCOPE_NO_DEFAULT}"', linux_static_body)
        windows_static_body = self._extract_check_workflow_job_body(workflow_text, "windows_static")
        self.assertIn('./scripts/check.ps1 -CiStatic -ScopeFault "$env:SCOPE_FAULT" -ScopeNoDefault "$env:SCOPE_NO_DEFAULT"', windows_static_body)

        linux_gate = self._extract_check_workflow_job_body(workflow_text, "linux")
        self.assertIn(
            "SCOPE_LINUX_RUST: ${{ needs.scope.outputs.linux_rust }}",
            linux_gate,
        )
        self.assertIn(
            "SCOPE_STATIC_SCRIPTS: ${{ needs.scope.outputs.static_scripts }}",
            linux_gate,
        )
        self.assertIn(
            "SCOPE_CONFORMANCE_STATIC: ${{ needs.scope.outputs.conformance_static }}",
            linux_gate,
        )
        self.assertIn(
            "LINUX_CONFORMANCE_STATIC_RESULT: ${{ needs.linux_conformance_static.result }}",
            linux_gate,
        )
        assert_docs_static_workflow_contract(
            self, scope_block, conformance_static_block, self._extract_check_workflow_job_body(workflow_text, "linux_docs_static"), linux_gate
        )
        self.assertNotIn("needs.scope.outputs.rust", linux_gate)

        windows_gate = self._extract_check_workflow_job_body(workflow_text, "windows")
        self.assertIn(
            "SCOPE_WINDOWS_RUST: ${{ needs.scope.outputs.windows_rust }}",
            windows_gate,
        )
        self.assertIn(
            "SCOPE_STATIC_SCRIPTS: ${{ needs.scope.outputs.static_scripts }}",
            windows_gate,
        )
        self.assertNotIn("needs.scope.outputs.rust", windows_gate)

    def test_check_mode_gha_emits_automation_and_m8_lab_outputs(self) -> None:
        repo, base = self.init_repo()
        pr_cases = (
            ("docs-only-auto", "README.md", "docs update\n", "false", "false"),
            ("auto-only", "scripts/automation/dummy.py", "# automation\n", "true", "false"),
            ("m8-lab-only", "scripts/m8-lab/m8_lab.py", "# m8 lab\n", "false", "true"),
        )
        last_head = base
        for branch, rel_path, content, exp_auto, exp_m8 in pr_cases:
            with self.subTest(branch=branch):
                git(repo, "checkout", "-B", branch, base)
                target = repo / rel_path
                target.parent.mkdir(parents=True, exist_ok=True)
                target.write_text(content, encoding="utf-8")
                git(repo, "add", rel_path)
                git(repo, "commit", "-m", f"edit {rel_path}")
                last_head = git(repo, "rev-parse", "HEAD")
                out = self.run_gha_mode(
                    repo,
                    {"EVENT_NAME": "pull_request", "BASE_SHA": base, "HEAD_SHA": last_head},
                    mode="check",
                    include_metadata=True,
                )
                self.assertEqual(out["automation"], exp_auto)
                self.assertEqual(out["m8_lab"], exp_m8)
                self.assertEqual(out["linux_rust"], "false")

        for label, env_overrides in (
            ("workflow_dispatch", {"EVENT_NAME": "workflow_dispatch"}),
            ("zero_base_diff", {"EVENT_NAME": "pull_request", "BASE_SHA": ZERO_OID, "HEAD_SHA": last_head}),
        ):
            with self.subTest(fail_open=label):
                out = self.run_gha_mode(repo, env_overrides, mode="check", include_metadata=True)
                self.assertEqual(out["automation"], "true")
                self.assertEqual(out["m8_lab"], "true")
                self.assertEqual(out["linux_rust"], "true")

    def test_check_workflow_gates_linux_automation_on_scope_outputs(self) -> None:
        workflow_text = CHECK_WORKFLOW.read_text(encoding="utf-8")

        self.assertIsNone(
            re.search(r"^  (linux_scope|windows_scope):\n", workflow_text, flags=re.MULTILINE),
            "check.yml should not define duplicate linux_scope or windows_scope jobs",
        )

        scope_body = self._extract_check_workflow_job_body(workflow_text, "scope")
        for omitted_step in ("Test worker helpers", "Test M8 lab harness", "Check M4 review risks"):
            self.assertNotIn(omitted_step, scope_body, f"scope must not run {omitted_step!r}")
        self.assertIn("automation: ${{ steps.scope.outputs.automation }}", scope_body)
        self.assertIn("m8_lab: ${{ steps.scope.outputs.m8_lab }}", scope_body)
        self.assertIn("fetch-depth: 0", scope_body)
        self.assertIn("filter: blob:none", scope_body)
        self.assertNotIn("fetch-depth: 1", scope_body)
        self.assertNotIn(
            "fetch-depth: ${{ github.event_name == 'pull_request' && 2 || 1 }}",
            scope_body,
        )

        auto_body = self._extract_check_workflow_job_body(workflow_text, "linux_automation")
        auto_lines = {line.strip() for line in auto_body.splitlines()}
        self.assertIn("name: check (linux automation)", auto_lines)
        self.assertIn("needs: [scope]", auto_lines)
        self.assertIn("runs-on: ubuntu-latest", auto_lines)
        self.assertIn("timeout-minutes: 5", auto_lines)
        self.assertIn(
            "if: needs.scope.outputs.skip != 'true' && (needs.scope.outputs.automation == 'true' || needs.scope.outputs.m8_lab == 'true' || (github.event_name == 'pull_request' && needs.scope.outputs.linux_rust == 'true'))",
            auto_lines,
        )
        self.assertIn(
            "fetch-depth: ${{ github.event_name == 'pull_request' && 2 || 1 }}",
            auto_lines,
        )

        def auto_step_lines(step_name: str) -> set[str]:
            step_match = re.search(
                rf"^      - name: {re.escape(step_name)}\n(.*?)(?=^      - |\Z)",
                auto_body,
                flags=re.MULTILINE | re.DOTALL,
            )
            self.assertIsNotNone(step_match, f"missing {step_name} step in linux_automation")
            assert step_match is not None
            return {line.strip() for line in step_match.group(1).splitlines()}

        worker_lines = auto_step_lines("Test worker helpers")
        self.assertIn("if: needs.scope.outputs.automation == 'true'", worker_lines)
        self.assertIn("run: python3 scripts/automation/run_tests.py", worker_lines)

        m8_lab_lines = auto_step_lines("Test M8 lab harness")
        self.assertIn("if: needs.scope.outputs.m8_lab == 'true'", m8_lab_lines)
        self.assertIn(
            "run: python3 -m unittest discover -s scripts/m8-lab -p 'test_*.py'",
            m8_lab_lines,
        )

        review_lines = auto_step_lines("Check M4 review risks")
        self.assertIn(
            "if: github.event_name == 'pull_request' && needs.scope.outputs.linux_rust == 'true'",
            review_lines,
        )
        self.assertIn(
            'python3 scripts/automation/review_check.py --base HEAD^1 --head HEAD >> "$GITHUB_STEP_SUMMARY"',
            review_lines,
        )

        linux_body = self._extract_check_workflow_job_body(workflow_text, "linux")
        needs_match = re.search(r"^    needs:\s*\[([^\]]+)\]", linux_body, flags=re.MULTILINE)
        self.assertIsNotNone(needs_match, "missing needs list in linux job")
        assert needs_match is not None
        needs_jobs = [item.strip() for item in needs_match.group(1).split(",")]
        self.assertIn("scope", needs_jobs)
        self.assertIn("linux_automation", needs_jobs)
        linux_lines = {line.strip() for line in linux_body.splitlines()}
        self.assertIn("SCOPE_AUTOMATION: ${{ needs.scope.outputs.automation }}", linux_lines)
        self.assertIn("SCOPE_M8_LAB: ${{ needs.scope.outputs.m8_lab }}", linux_lines)
        self.assertIn("LINUX_AUTOMATION_RESULT: ${{ needs.linux_automation.result }}", linux_lines)

        windows_body = self._extract_check_workflow_job_body(workflow_text, "windows")
        self.assertIn(
            "needs: [scope, windows_build, windows_static, windows_e5, windows_pr_core, windows_secondary_fault_build, windows_secondary_fault_shard, windows_secondary_no_default_build, windows_secondary_no_default_shard, windows_shard, windows_sentry_sidecar]",
            windows_body,
        )

        gate_run_match = re.search(
            r"^      - name: Require Linux checks to pass\n.*?^        run: \|\n(.*?)(?=^      - |\Z)",
            linux_body,
            flags=re.MULTILINE | re.DOTALL,
        )
        self.assertIsNotNone(gate_run_match, "missing Require Linux checks to pass run script")
        assert gate_run_match is not None
        gate_script = "\n".join(
            line[10:] if line.startswith(" " * 10) else line
            for line in gate_run_match.group(1).splitlines()
        )

        def non_rust_env(**overrides: str) -> dict[str, str]:
            base_env = {
                "EVENT_NAME": "pull_request",
                "SCOPE_RESULT": "success",
                "SCOPE_SKIP": "false",
                "SCOPE_LINUX_RUST": "false",
                "SCOPE_ACTIONS": "false",
                "SCOPE_AUTOMATION": "false",
                "SCOPE_M8_LAB": "false",
                "SCOPE_SIGN_ACTION": "false",
                "SCOPE_VERIFY_PROOF_ACTION": "false",
                "SCOPE_SENTRY_SIDECAR": "false",
                "LINUX_AUTOMATION_RESULT": "skipped",
                "LINUX_BUILD_RESULT": "skipped",
                "LINUX_STATIC_RESULT": "skipped",
                "LINUX_SECONDARY_RESULT": "skipped",
                "LINUX_SHARD_RESULT": "skipped",
                "LINUX_REFUSALS_RESULT": "skipped",
                "LINUX_E5_RESULT": "skipped",
                "LINUX_SIGN_ACTION_RESULT": "skipped",
                "LINUX_VERIFY_PROOF_ACTION_RESULT": "skipped",
                "LINUX_SENTRY_SIDECAR_RESULT": "skipped",
            }
            base_env.update(overrides)
            return base_env

        def rust_env(**overrides: str) -> dict[str, str]:
            base_env = non_rust_env(
                SCOPE_LINUX_RUST="true",
                SCOPE_FAULT="true",
                SCOPE_NO_DEFAULT="true",
                SCOPE_E5="true",
                LINUX_SECONDARY_LANES='["NoDefaultBackend","FaultInjection"]',
                LINUX_AUTOMATION_RESULT="success",
                LINUX_BUILD_RESULT="success",
                LINUX_STATIC_RESULT="success",
                LINUX_SECONDARY_RESULT="success",
                LINUX_SHARD_RESULT="success",
                LINUX_REFUSALS_RESULT="success",
                LINUX_E5_RESULT="success",
            )
            base_env.update(overrides)
            return base_env

        cases = [
            # (label, env_overrides, expected_rc, expected_verify)
            ("draft_pr_skips_automation_and_rust", non_rust_env(SCOPE_SKIP="true", SCOPE_LINUX_RUST="", SCOPE_ACTIONS="", SCOPE_AUTOMATION="", SCOPE_M8_LAB="", SCOPE_SIGN_ACTION="", SCOPE_VERIFY_PROOF_ACTION="", SCOPE_SENTRY_SIDECAR=""), 0, "verify=false"),
            ("docs_only_pr_passes_when_automation_skipped", non_rust_env(), 0, "verify=false"),
            ("non_rust_automation_pr_passes_when_automation_succeeds", non_rust_env(SCOPE_AUTOMATION="true", LINUX_AUTOMATION_RESULT="success"), 0, "verify=false"),
            ("non_rust_automation_pr_fails_when_automation_skipped", non_rust_env(SCOPE_AUTOMATION="true", LINUX_AUTOMATION_RESULT="skipped"), 1, None),
            ("non_rust_m8_lab_pr_passes_when_automation_succeeds", non_rust_env(SCOPE_M8_LAB="true", LINUX_AUTOMATION_RESULT="success"), 0, "verify=false"),
            ("non_rust_m8_lab_pr_fails_when_automation_skipped", non_rust_env(SCOPE_M8_LAB="true", LINUX_AUTOMATION_RESULT="skipped"), 1, None),
            ("non_rust_actions_only_pr_passes_when_smoke_jobs_skipped", non_rust_env(SCOPE_ACTIONS="true"), 0, "verify=false"),
            ("non_rust_sign_action_pr_passes_when_sign_action_succeeds", non_rust_env(SCOPE_ACTIONS="true", SCOPE_SIGN_ACTION="true", LINUX_SIGN_ACTION_RESULT="success"), 0, "verify=false"),
            ("non_rust_sign_action_pr_fails_when_sign_action_skipped", non_rust_env(SCOPE_ACTIONS="true", SCOPE_SIGN_ACTION="true"), 1, None),
            ("non_rust_verify_proof_action_pr_passes_when_succeeds", non_rust_env(SCOPE_ACTIONS="true", SCOPE_VERIFY_PROOF_ACTION="true", LINUX_VERIFY_PROOF_ACTION_RESULT="success"), 0, "verify=false"),
            ("non_rust_verify_proof_action_pr_fails_when_skipped", non_rust_env(SCOPE_ACTIONS="true", SCOPE_VERIFY_PROOF_ACTION="true"), 1, None),
            ("non_rust_sign_action_pr_fails_when_sign_action_fails", non_rust_env(SCOPE_SIGN_ACTION="true", LINUX_SIGN_ACTION_RESULT="failure"), 1, None),
            ("non_rust_ready_pr_fails_when_automation_fails", non_rust_env(LINUX_AUTOMATION_RESULT="failure"), 1, None),
            ("non_rust_ready_pr_fails_when_automation_cancelled", non_rust_env(LINUX_AUTOMATION_RESULT="cancelled"), 1, None),
            ("rust_ready_pr_passes_when_all_succeed_and_sign_action_skipped", rust_env(), 0, "verify=true"),
            ("rust_ready_pr_fails_when_automation_skipped", rust_env(LINUX_AUTOMATION_RESULT="skipped"), 1, None),
            ("rust_push_without_automation_passes_when_automation_skipped", rust_env(EVENT_NAME="push", LINUX_AUTOMATION_RESULT="skipped"), 0, "verify=true"),
            ("rust_push_with_m8_lab_fails_when_automation_skipped", rust_env(EVENT_NAME="push", SCOPE_M8_LAB="true", LINUX_AUTOMATION_RESULT="skipped"), 1, None),
            ("rust_and_sign_action_pr_passes_when_all_succeed", rust_env(SCOPE_SIGN_ACTION="true", LINUX_SIGN_ACTION_RESULT="success"), 0, "verify=true"),
            ("rust_and_sign_action_pr_fails_when_sign_action_fails", rust_env(SCOPE_SIGN_ACTION="true", LINUX_SIGN_ACTION_RESULT="failure"), 1, None),
            ("rust_ready_pr_fails_when_automation_fails", rust_env(LINUX_AUTOMATION_RESULT="failure"), 1, None),
        ]

        self.run_gate_script_cases(gate_script, cases, base_env={**BASE_LINUX_GATE_ENV, **LINUX_GATE_BASE_ENV, "SCOPE_DOCTEST": "false"}, use_github_output=True, subtest_key="case")

    def test_check_workflow_linux_sign_action_smoke_job(self) -> None:
        workflow_text = CHECK_WORKFLOW.read_text(encoding="utf-8")

        scope_body = self._extract_check_workflow_job_body(workflow_text, "scope")
        self.assertIn("actions: ${{ steps.scope.outputs.actions }}", scope_body)
        self.assertIn("sign_action: ${{ steps.scope.outputs.sign_action }}", scope_body)
        self.assertIn("verify_proof_action: ${{ steps.scope.outputs.verify_proof_action }}", scope_body)

        sign_body = self._extract_check_workflow_job_body(workflow_text, "linux_sign_action")
        sign_lines = {line.strip() for line in sign_body.splitlines()}
        self.assertIn("runs-on: ubuntu-latest", sign_lines)
        self.assertIn("if: needs.scope.outputs.skip != 'true' && needs.scope.outputs.sign_action == 'true'", sign_lines)
        self.assertNotIn("contents: write", sign_body)
        self.assertIn("uses: ./actions/setup-rust-toolchain", sign_lines)
        self.assertIn("uses: ./actions/sign", sign_lines)
        self.assertIn("upload: none", sign_lines)
        self.assertIn('echo "::add-mask::$key"', sign_body)
        self.assertIn("crates/pqvcs-kernel/vectors/onramp/secret-key-rfc-composite.txt", sign_body)
        self.assertIn('"$pqvcs_sign_bin" keygen --profile default --out "$keygen_file"', sign_body)
        self.assertNotIn("cargo run", sign_body)
        self.assertNotIn("rust-target-build-", sign_body)
        self.assertNotIn("sign-action-cold-fixtures", sign_body)

        cold_body = self._extract_check_workflow_job_body(workflow_text, "linux_sign_action_cold")
        cold_lines = {line.strip() for line in cold_body.splitlines()}
        self.assertIn("needs: [scope]", cold_lines)
        self.assertNotIn("sign-action-cold-fixtures", cold_body)
        self.assertIn("crates/pqvcs-kernel/vectors/onramp/secret-key-rfc-composite.txt", cold_body)
        self.assertIn('echo "::add-mask::$key"', cold_body)

        linux_body = self._extract_check_workflow_job_body(workflow_text, "linux")
        needs_match = re.search(r"^    needs:\s*\[([^\]]+)\]", linux_body, flags=re.MULTILINE)
        self.assertIsNotNone(needs_match, "missing needs list in linux job")
        assert needs_match is not None
        needs_jobs = [item.strip() for item in needs_match.group(1).split(",")]
        self.assertIn("linux_sign_action", needs_jobs)
        self.assertIn("linux_sign_action_cold", needs_jobs)
        self.assertIn("linux_verify_proof_action", needs_jobs)

    def test_check_workflow_linux_verify_proof_action_smoke_job(self) -> None:
        workflow_text = CHECK_WORKFLOW.read_text(encoding="utf-8")

        verify_body = self._extract_check_workflow_job_body(workflow_text, "linux_verify_proof_action")
        verify_lines = {line.strip() for line in verify_body.splitlines()}
        self.assertIn("runs-on: ubuntu-latest", verify_lines)
        self.assertIn("if: needs.scope.outputs.skip != 'true' && needs.scope.outputs.verify_proof_action == 'true'", verify_lines)
        self.assertNotIn("contents: write", verify_body)
        self.assertIn("uses: ./actions/setup-rust-toolchain", verify_lines)
        self.assertIn("uses: ./actions/verify-proof", verify_lines)
        self.assertIn("pqvcs/proof-verify-result/v1", verify_body)
        self.assertIn("pqvcs/proof-refusal/v1", verify_body)
        self.assertNotIn("verify-proof-action-cold-fixtures", verify_body)

        cold_body = self._extract_check_workflow_job_body(workflow_text, "linux_verify_proof_action_cold")
        cold_lines = {line.strip() for line in cold_body.splitlines()}
        self.assertIn("needs: [scope]", cold_lines)
        self.assertNotIn("verify-proof-action-cold-fixtures", cold_body)
        self.assertNotIn("actions/download-artifact", cold_body)
        self.assertIn('rm -rf "$RUNNER_TEMP/ord-verify-proof-target"', cold_body)
        self.assertIn('if [[ -e "$RUNNER_TEMP/ord-verify-proof-target/release-dist/ord" ]]; then', cold_body)

    def test_codeql_workflow_scope_job_passes_push_env_inputs(self) -> None:
        workflow_text = CODEQL_WORKFLOW.read_text(encoding="utf-8")
        job_match = re.search(
            r"^  codeql_scope:\n(.*?)(?=^  [A-Za-z0-9_-]+:\n|\Z)",
            workflow_text,
            flags=re.MULTILINE | re.DOTALL,
        )
        self.assertIsNotNone(job_match, "missing job codeql_scope in codeql.yml")
        assert job_match is not None
        job_body = job_match.group(1)

        perm_match = re.search(
            r"^    permissions:\n(.*?)(?=^    [A-Za-z0-9_-]+:|\Z)",
            job_body,
            flags=re.MULTILINE | re.DOTALL,
        )
        self.assertIsNotNone(perm_match, "missing permissions in codeql_scope")
        assert perm_match is not None
        perm_lines = {
            line.strip()
            for line in perm_match.group(1).splitlines()
            if line.strip()
        }
        self.assertEqual(perm_lines, {"actions: read", "contents: read"})
        self.assertIn("fetch-depth: 0", job_body)
        self.assertIn("filter: blob:none", job_body)
        self.assertNotIn("fetch-depth: 1", job_body)

        step_match = re.search(
            r"^      - name: Classify changed paths\n(.*?)(?=^      - |\Z)",
            job_body,
            flags=re.MULTILINE | re.DOTALL,
        )
        self.assertIsNotNone(
            step_match,
            "missing Classify changed paths step in codeql_scope",
        )
        assert step_match is not None
        step_lines = {line.strip() for line in step_match.group(1).splitlines()}
        expected_lines = (
            "EVENT_NAME: ${{ github.event_name }}",
            "EVENT_FORCED: ${{ github.event.forced }}",
            "BASE_SHA: ${{ github.event_name == 'pull_request' && github.event.pull_request.base.sha || github.event.before }}",
            "HEAD_SHA: ${{ github.event_name == 'pull_request' && github.event.pull_request.head.sha || github.sha }}",
            "GH_REPO: ${{ github.repository }}",
            "GITHUB_TOKEN: ${{ github.token }}",
            "WORKFLOW_FILE: codeql.yml",
            "REF_NAME: ${{ github.ref_name }}",
            "CURRENT_RUN_ID: ${{ github.run_id }}",
            "run: scripts/ci-scope.sh --mode codeql",
        )
        for expected in expected_lines:
            self.assertIn(
                expected,
                step_lines,
                f"codeql_scope Classify changed paths step missing: {expected}",
            )

    def test_codeql_workflow_rust_target_cache_key_is_toolchain_scoped(self) -> None:
        workflow_text = CODEQL_WORKFLOW.read_text(encoding="utf-8")
        step_match = re.search(
            r"^      - name: Restore CodeQL Rust extraction target cache\n(.*?)(?=^      - |\Z)",
            workflow_text,
            flags=re.MULTILINE | re.DOTALL,
        )
        self.assertIsNotNone(
            step_match,
            "missing Restore CodeQL Rust extraction target cache step in codeql.yml",
        )
        assert step_match is not None
        step_lines = [line.strip() for line in step_match.group(1).splitlines()]
        self.assertIn(
            "key: codeql-rust-target-${{ runner.os }}-${{ runner.arch }}-${{ hashFiles('rust-toolchain.toml') }}-${{ hashFiles('Cargo.lock', 'sidecars/sentry-telemetry/Cargo.lock') }}-${{ hashFiles('scripts/prune-target-cache.py') }}",
            step_lines,
        )
        self.assertIn(
            "codeql-rust-target-${{ runner.os }}-${{ runner.arch }}-${{ hashFiles('rust-toolchain.toml') }}-",
            step_lines,
        )
        self.assertNotIn(
            "codeql-rust-target-${{ runner.os }}-${{ runner.arch }}-",
            step_lines,
        )

    def test_codeql_config_excludes_non_production_ci_adapter_crates(self) -> None:
        config_lines = [
            line.strip()
            for line in CODEQL_CONFIG.read_text(encoding="utf-8").splitlines()
            if line.strip()
        ]
        for expected in (
            "- crates/*/tests/**",
            "- crates/pqvcs-server-sim/**",
            "- crates/pqvcs-bench/**",
            "- crates/pqvcs-e5-test-adapter/**",
            "- crates/pqvcs-feature-qualification-adapter/**",
            "- crates/pqvcs-nextest-adapter-common/**",
            "- crates/pqvcs-evidence-gate-adapter/**",
        ):
            self.assertIn(expected, config_lines)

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
            "windows_secondary_fault_build",
            "windows_secondary_no_default_build",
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


if __name__ == "__main__":
    unittest.main()
