import re
import subprocess
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
CHECK_WORKFLOW = ROOT / ".github" / "workflows" / "check.yml"

LINUX_GATE_BASE_ENV = {
    "SCOPE_CONFORMANCE_STATIC": "false",
    "LINUX_CONFORMANCE_STATIC_RESULT": "skipped",
    "SCOPE_DOCS_STATIC": "false",
    "LINUX_DOCS_STATIC_RESULT": "skipped",
    "SCOPE_PROTOTYPE_BROWSER": "false",
    "LINUX_PROTOTYPE_BROWSER_RESULT": "skipped",
    "SCOPE_PULUMI": "false",
    "LINUX_PULUMI_RESULT": "skipped",
    "SCOPE_SENTRY_SIDECAR": "false",
    "LINUX_SENTRY_SIDECAR_RESULT": "skipped",
    "LINUX_E5_RESULT": "skipped",
    "SCOPE_DOCTEST": "false",
}


def _git(repo: Path, *args: str) -> str:
    result = subprocess.run(
        ["git", "-C", str(repo), *args],
        check=True,
        capture_output=True,
        text=True,
    )
    return result.stdout.strip()


class PulumiCiScopeMixin:
    def test_pulumi_scope_and_workflow_contract(self) -> None:
        for path in (
            "infra/pulumi/index.ts",
            "infra/pulumi/package.json",
            "infra/pulumi/package-lock.json",
            "infra/pulumi/policy/index.ts",
            "infra/pulumi/policy/package.json",
            "infra/pulumi/policy/package-lock.json",
            "infra/pulumi/policy/tsconfig.json",
            "infra/pulumi/tsconfig.json",
        ):
            with self.subTest(pulumi_path=path):
                out = self.run_classify_stdin(f"{path}\n", mode="check", include_metadata=True)
                self.assertEqual(out["pulumi"], "true")
                for key in ("rust", "linux_rust", "windows_rust", "macos_rust"):
                    self.assertEqual(out[key], "false")

        self.assertEqual(
            self.run_classify_stdin(".github/workflows/check.yml\n", mode="check", include_metadata=True)["pulumi"],
            "true",
        )
        for mode in ("check", "codeql"):
            self.assertEqual(self.run_classify_stdin("", mode=mode, include_metadata=True)["pulumi"], "true")
        for path in ("README.md", "docs/onramp/README.md", "crates/pqvcs-cli/src/main.rs", "scripts/check.sh"):
            with self.subTest(unrelated_path=path):
                self.assertEqual(
                    self.run_classify_stdin(f"{path}\n", mode="check", include_metadata=True)["pulumi"],
                    "false",
                )

        repo, base = self.init_repo()
        policy_ts = repo / "infra" / "pulumi" / "policy" / "index.ts"
        policy_ts.parent.mkdir(parents=True, exist_ok=True)
        policy_ts.write_text("export const ok = true;\n", encoding="utf-8")
        _git(repo, "add", "infra/pulumi/policy/index.ts")
        _git(repo, "commit", "-m", "edit pulumi policy")
        gha_pulumi = self.run_gha_mode(
            repo,
            {"EVENT_NAME": "pull_request", "BASE_SHA": base, "HEAD_SHA": _git(repo, "rev-parse", "HEAD")},
            mode="check",
            include_metadata=True,
        )
        self.assertEqual(gha_pulumi["pulumi"], "true")
        for key in ("rust", "linux_rust", "windows_rust", "macos_rust"):
            self.assertEqual(gha_pulumi[key], "false")

        workflow_text = CHECK_WORKFLOW.read_text(encoding="utf-8")

        def job_body(job_name: str) -> str:
            match = re.search(
                rf"^  {re.escape(job_name)}:\n(.*?)(?=^  [A-Za-z0-9_-]+:\n|\Z)",
                workflow_text,
                flags=re.MULTILINE | re.DOTALL,
            )
            self.assertIsNotNone(match, f"missing job {job_name} in check.yml")
            assert match is not None
            return match.group(1)

        self.assertIn("pulumi: ${{ steps.scope.outputs.pulumi }}", job_body("scope"))
        pulumi_body = job_body("linux_pulumi")
        self.assertRegex(pulumi_body, r"uses:\s*actions/setup-node@[0-9a-f]{40}")
        for snippet in (
            "runs-on: ubuntu-latest",
            "if: needs.scope.outputs.skip != 'true' && needs.scope.outputs.pulumi == 'true'",
            'node-version: "22"',
            "- name: Restore npm cache",
            "path: ~/.npm",
            "infra/pulumi/package-lock.json",
            "infra/pulumi/policy/package-lock.json",
            "working-directory: infra/pulumi",
            "working-directory: infra/pulumi/policy",
            "npm ci",
            "npm run typecheck",
            "npm run build",
            "- name: Save npm cache",
            "if: github.event_name == 'push' && github.ref == 'refs/heads/main' && steps.npm_cache.outputs.cache-hit != 'true'",
        ):
            self.assertIn(snippet, pulumi_body)
        self.assertNotIn("cache: npm", pulumi_body)

        linux_body = job_body("linux")
        needs_match = re.search(r"^    needs:\s*\[([^\]]+)\]", linux_body, flags=re.MULTILINE)
        self.assertIsNotNone(needs_match)
        assert needs_match is not None
        self.assertIn("linux_pulumi", [item.strip() for item in needs_match.group(1).split(",")])
        self.assertIn("SCOPE_PULUMI: ${{ needs.scope.outputs.pulumi }}", linux_body)
        self.assertIn("LINUX_PULUMI_RESULT: ${{ needs.linux_pulumi.result }}", linux_body)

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
            env = {
                "EVENT_NAME": "pull_request",
                "SCOPE_RESULT": "success",
                "SCOPE_SKIP": "false",
                "SCOPE_LINUX_RUST": "false",
                "SCOPE_ACTIONS": "false",
                "SCOPE_AUTOMATION": "false",
                "SCOPE_M8_LAB": "false",
                "SCOPE_SIGN_ACTION": "false",
                "SCOPE_VERIFY_PROOF_ACTION": "false",
                "LINUX_AUTOMATION_RESULT": "skipped",
                "LINUX_BUILD_RESULT": "skipped",
                "LINUX_STATIC_RESULT": "skipped",
                "LINUX_SECONDARY_RESULT": "skipped",
                "LINUX_SHARD_RESULT": "skipped",
                "LINUX_REFUSALS_RESULT": "skipped",
                "LINUX_SIGN_ACTION_RESULT": "skipped",
                "LINUX_VERIFY_PROOF_ACTION_RESULT": "skipped",
            }
            env.update(overrides)
            return env

        def rust_env(**overrides: str) -> dict[str, str]:
            env = non_rust_env(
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
            env.update(overrides)
            return env

        self.run_gate_script_cases(
            gate_script,
            [
                ("non_rust_pulumi_pr_passes_when_pulumi_succeeds", non_rust_env(SCOPE_PULUMI="true", LINUX_PULUMI_RESULT="success"), 0, "verify=false"),
                ("non_rust_pulumi_pr_fails_when_pulumi_skipped", non_rust_env(SCOPE_PULUMI="true", LINUX_PULUMI_RESULT="skipped"), 1, None),
                ("non_rust_pulumi_pr_fails_when_pulumi_fails", non_rust_env(SCOPE_PULUMI="true", LINUX_PULUMI_RESULT="failure"), 1, None),
                ("rust_and_pulumi_pr_passes_when_pulumi_succeeds", rust_env(SCOPE_PULUMI="true", LINUX_PULUMI_RESULT="success"), 0, "verify=true"),
                ("rust_and_pulumi_pr_fails_when_pulumi_fails", rust_env(SCOPE_PULUMI="true", LINUX_PULUMI_RESULT="failure"), 1, None),
                ("rust_and_pulumi_pr_fails_when_pulumi_skipped", rust_env(SCOPE_PULUMI="true", LINUX_PULUMI_RESULT="skipped"), 1, None),
            ],
            base_env=LINUX_GATE_BASE_ENV,
            use_github_output=True,
            subtest_key="pulumi_gate_case",
        )
