import os
import re
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
SCRIPT = ROOT / "scripts" / "ci-scope.sh"
CHECK_WORKFLOW = ROOT / ".github" / "workflows" / "check.yml"
ZERO_OID = "0" * 40


def write_executable(path: Path, content: str) -> None:
    with open(path, "w", encoding="utf-8", newline="\n") as handle:
        handle.write(content)
    path.chmod(0o755)


def git(repo: Path, *args: str) -> str:
    result = subprocess.run(
        ["git", "-C", str(repo), *args],
        check=True,
        capture_output=True,
        text=True,
    )
    return result.stdout.strip()


def parse_kv(text: str) -> dict[str, str]:
    parsed: dict[str, str] = {}
    for line in text.splitlines():
        line = line.strip()
        if "=" in line:
            key, value = line.split("=", 1)
            parsed[key] = value
    return parsed


@unittest.skipUnless(
    shutil.which("git") and shutil.which("bash"),
    "ci-scope.sh tests need git and bash",
)
class CiScopeTest(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.tmp_root = Path(self.tmp.name)

    def run_classify_stdin(self, paths: str, mode: str | None = None) -> dict[str, str]:
        cmd = ["bash", str(SCRIPT)]
        if mode is not None:
            cmd.extend(["--mode", mode])
        cmd.append("--classify-stdin")
        result = subprocess.run(
            cmd,
            input=paths,
            capture_output=True,
            text=True,
            check=True,
        )
        return parse_kv(result.stdout)

    def run_gha_mode(
        self,
        cwd: Path,
        env_overrides: dict[str, str],
        mode: str = "codeql",
    ) -> dict[str, str]:
        output_file = self.tmp_root / f"github_output_{len(list(self.tmp_root.iterdir()))}.txt"
        output_file.write_text("", encoding="utf-8")
        env = os.environ.copy()
        env["GITHUB_OUTPUT"] = str(output_file)
        env.update(env_overrides)
        result = subprocess.run(
            ["bash", str(SCRIPT), "--mode", mode],
            cwd=cwd,
            env=env,
            capture_output=True,
            text=True,
        )
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        return parse_kv(output_file.read_text(encoding="utf-8"))

    def init_repo(self) -> tuple[Path, str]:
        repo = self.tmp_root / "repo"
        repo.mkdir()
        git(repo, "init")
        git(repo, "symbolic-ref", "HEAD", "refs/heads/main")
        git(repo, "config", "user.name", "Scope Test")
        git(repo, "config", "user.email", "scope-test@example.invalid")
        git(repo, "config", "commit.gpgsign", "false")
        (repo / "README.md").write_text("init\n", encoding="utf-8")
        git(repo, "add", "README.md")
        git(repo, "commit", "-m", "initial")
        return repo, git(repo, "rev-parse", "HEAD")

    def test_classify_stdin_empty_diff_fails_open(self) -> None:
        expected = {
            "rust": "true",
            "deps": "true",
            "actions": "true",
            "action_pins": "true",
            "automation": "true",
        }
        self.assertEqual(self.run_classify_stdin("", mode="codeql"), expected)
        self.assertEqual(self.run_classify_stdin("\n  \n", mode="codeql"), expected)

    def test_classify_stdin_codeql_workflow_edit_fails_open(self) -> None:
        self.assertEqual(
            self.run_classify_stdin(".github/workflows/codeql.yml\n", mode="codeql"),
            {
                "rust": "true",
                "deps": "false",
                "actions": "true",
                "action_pins": "true",
                "automation": "false",
            },
        )

    def test_classify_stdin_codeql_config_triggers_rust(self) -> None:
        self.assertEqual(
            self.run_classify_stdin(".github/codeql/codeql-config.yml\n", mode="codeql"),
            {
                "rust": "true",
                "deps": "false",
                "actions": "false",
                "action_pins": "false",
                "automation": "false",
            },
        )

    def test_classify_stdin_scripts_in_codeql_and_check_modes(self) -> None:
        for path, expected_automation in (
            ("scripts/check.ps1", "false"),
            ("scripts/check.sh", "false"),
            ("scripts/ci-scope.sh", "true"),
        ):
            with self.subTest(path=path):
                self.assertEqual(
                    self.run_classify_stdin(f"{path}\n", mode="codeql"),
                    {
                        "rust": "false",
                        "deps": "false",
                        "actions": "false",
                        "action_pins": "false",
                        "automation": expected_automation,
                    },
                )
                self.assertEqual(
                    self.run_classify_stdin(f"{path}\n", mode="check"),
                    {
                        "rust": "true",
                        "deps": "false",
                        "actions": "false",
                        "action_pins": "false",
                        "automation": expected_automation,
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
                        "deps": "false",
                        "actions": "false",
                        "action_pins": "false",
                        "automation": "false",
                    },
                )

    def test_classify_stdin_non_rust_workflow_and_docs(self) -> None:
        self.assertEqual(
            self.run_classify_stdin(".github/workflows/check.yml\n", mode="codeql"),
            {
                "rust": "false",
                "deps": "true",
                "actions": "true",
                "action_pins": "true",
                "automation": "false",
            },
        )
        self.assertEqual(
            self.run_classify_stdin(".github/workflows/check.yml\n", mode="check"),
            {
                "rust": "true",
                "deps": "true",
                "actions": "true",
                "action_pins": "true",
                "automation": "false",
            },
        )
        self.assertEqual(
            self.run_classify_stdin("actions/sign/action.yml\n", mode="codeql"),
            {
                "rust": "false",
                "deps": "false",
                "actions": "true",
                "action_pins": "true",
                "automation": "false",
            },
        )
        self.assertEqual(
            self.run_classify_stdin("docs/architecture.md\nREADME.md\n", mode="codeql"),
            {
                "rust": "false",
                "deps": "false",
                "actions": "false",
                "action_pins": "false",
                "automation": "false",
            },
        )

    def test_classify_stdin_action_pins_and_automation_paths(self) -> None:
        for path in (
            ".github/workflows/privacy-guard.yml",
            "actions/sign/action.yml",
            "actions/custom/action.yaml",
            "scripts/check-action-pins.py",
        ):
            with self.subTest(action_pin_path=path):
                out = self.run_classify_stdin(f"{path}\n", mode="check")
                self.assertEqual(out["action_pins"], "true")
                self.assertEqual(out["automation"], "false")

        for path in (
            "scripts/automation/test_githooks.py",
            ".githooks/pre-commit",
            ".githooks/pre-push",
            "scripts/ci-scope.sh",
        ):
            with self.subTest(automation_path=path):
                out = self.run_classify_stdin(f"{path}\n", mode="check")
                self.assertEqual(out["action_pins"], "false")
                self.assertEqual(out["automation"], "true")

        for path in (
            "scripts/prune-gha-target-caches.py",
            "scripts/prune-target-cache.py",
            "scripts/restore-git-mtime.py",
        ):
            with self.subTest(cache_or_mtime_script=path):
                self.assertEqual(
                    self.run_classify_stdin(f"{path}\n", mode="check"),
                    {
                        "rust": "true",
                        "deps": "false",
                        "actions": "false",
                        "action_pins": "false",
                        "automation": "true",
                    },
                )
                self.assertEqual(
                    self.run_classify_stdin(f"{path}\n", mode="codeql"),
                    {
                        "rust": "false",
                        "deps": "false",
                        "actions": "false",
                        "action_pins": "false",
                        "automation": "true",
                    },
                )

        self.assertEqual(
            self.run_classify_stdin(
                "scripts/restore-git-mtime.py\nREADME.md\n", mode="check"
            ),
            {
                "rust": "true",
                "deps": "false",
                "actions": "false",
                "action_pins": "false",
                "automation": "true",
            },
        )

        workflow_only = self.run_classify_stdin(
            ".github/workflows/privacy-guard.yml\n", mode="check"
        )
        self.assertEqual(workflow_only["rust"], "false")
        self.assertEqual(workflow_only["deps"], "false")

        automation_only = self.run_classify_stdin(
            "scripts/automation/test_githooks.py\n", mode="check"
        )
        self.assertEqual(automation_only["rust"], "false")
        self.assertEqual(automation_only["deps"], "false")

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

    def test_schedule_and_workflow_dispatch_fail_open(self) -> None:
        repo, head = self.init_repo()
        for event in ("schedule", "workflow_dispatch"):
            with self.subTest(event=event):
                out = self.run_gha_mode(
                    repo,
                    {
                        "EVENT_NAME": event,
                        "BASE_SHA": head,
                        "HEAD_SHA": head,
                    },
                )
                self.assertEqual(out, {"rust": "true", "actions": "true"})

    def test_push_zero_before_sha_and_force_push_fail_open(self) -> None:
        repo, base = self.init_repo()
        (repo / "README.md").write_text("docs change\n", encoding="utf-8")
        git(repo, "add", "README.md")
        git(repo, "commit", "-m", "docs")
        head = git(repo, "rev-parse", "HEAD")

        # Normal docs push skips both rust and actions.
        normal = self.run_gha_mode(
            repo,
            {
                "EVENT_NAME": "push",
                "EVENT_FORCED": "false",
                "BASE_SHA": base,
                "HEAD_SHA": head,
            },
        )
        self.assertEqual(normal, {"rust": "false", "actions": "false"})

        # All-zero before SHA fails open.
        zero_before = self.run_gha_mode(
            repo,
            {
                "EVENT_NAME": "push",
                "EVENT_FORCED": "false",
                "BASE_SHA": ZERO_OID,
                "HEAD_SHA": head,
            },
        )
        self.assertEqual(zero_before, {"rust": "true", "actions": "true"})

        # Force push fails open even when diff looks docs-only.
        forced = self.run_gha_mode(
            repo,
            {
                "EVENT_NAME": "push",
                "EVENT_FORCED": "true",
                "BASE_SHA": base,
                "HEAD_SHA": head,
            },
        )
        self.assertEqual(forced, {"rust": "true", "actions": "true"})

        # Empty diff (base == head) fails open.
        empty = self.run_gha_mode(
            repo,
            {
                "EVENT_NAME": "push",
                "EVENT_FORCED": "false",
                "BASE_SHA": head,
                "HEAD_SHA": head,
            },
        )
        self.assertEqual(empty, {"rust": "true", "actions": "true"})

    def test_push_workflow_edit_runs_actions_only(self) -> None:
        repo, base = self.init_repo()
        wf_dir = repo / ".github" / "workflows"
        wf_dir.mkdir(parents=True)
        (wf_dir / "check.yml").write_text("name: check\n", encoding="utf-8")
        git(repo, "add", ".github/workflows/check.yml")
        git(repo, "commit", "-m", "edit check workflow")
        head = git(repo, "rev-parse", "HEAD")

        out = self.run_gha_mode(
            repo,
            {
                "EVENT_NAME": "push",
                "EVENT_FORCED": "false",
                "BASE_SHA": base,
                "HEAD_SHA": head,
            },
        )
        self.assertEqual(out, {"rust": "false", "actions": "true"})

    def test_gh_api_fallback_and_300_file_ceiling(self) -> None:
        repo, head = self.init_repo()
        bin_dir = self.tmp_root / "bin"
        bin_dir.mkdir()
        stub_output = self.tmp_root / "gh_stub.txt"
        write_executable(
            bin_dir / "gh",
            "#!/bin/sh\ncat \"$GH_STUB_OUTPUT\"\n",
        )
        base_env = {
            "PATH": str(bin_dir) + os.pathsep + os.environ.get("PATH", ""),
            "EVENT_NAME": "push",
            "EVENT_FORCED": "false",
            "BASE_SHA": "a" * 40,
            "HEAD_SHA": head,
            "GH_REPO": "danielrwhitaker/ordinality",
            "GH_STUB_OUTPUT": str(stub_output),
        }

        # Under 300 files: classifies API response.
        stub_output.write_text(".github/workflows/check.yml\t\n", encoding="utf-8")
        under = self.run_gha_mode(repo, base_env)
        self.assertEqual(under, {"rust": "false", "actions": "true"})

        # Rename from Rust file to docs via previous_filename still triggers rust=true.
        stub_output.write_text("docs/moved.md\tcrates/pqvcs-kernel/src/lib.rs\n", encoding="utf-8")
        renamed = self.run_gha_mode(repo, base_env)
        self.assertEqual(renamed, {"rust": "true", "actions": "false"})

        # Exactly 300 files hits compare ceiling and fails open.
        stub_output.write_text(
            "".join(f"docs/file-{i}.md\t\n" for i in range(300)),
            encoding="utf-8",
        )
        ceiling = self.run_gha_mode(repo, base_env)
        self.assertEqual(ceiling, {"rust": "true", "actions": "true"})

    def test_check_mode_push_docs_only_and_fail_open(self) -> None:
        repo, base = self.init_repo()
        docs_dir = repo / "docs"
        docs_dir.mkdir(parents=True)
        (docs_dir / "guide.md").write_text("docs change\n", encoding="utf-8")
        git(repo, "add", "docs/guide.md")
        git(repo, "commit", "-m", "docs")
        head = git(repo, "rev-parse", "HEAD")

        # Docs-only push skips Rust checks in check mode.
        docs_only = self.run_gha_mode(
            repo,
            {
                "EVENT_NAME": "push",
                "EVENT_FORCED": "false",
                "BASE_SHA": base,
                "HEAD_SHA": head,
            },
            mode="check",
        )
        self.assertEqual(docs_only, {"rust": "false", "actions": "false"})

        # Force push fails open in check mode even for docs-only diffs.
        forced = self.run_gha_mode(
            repo,
            {
                "EVENT_NAME": "push",
                "EVENT_FORCED": "true",
                "BASE_SHA": base,
                "HEAD_SHA": head,
            },
            mode="check",
        )
        self.assertEqual(forced, {"rust": "true", "actions": "true"})

        # All-zero BASE_SHA fails open in check mode.
        zero_base = self.run_gha_mode(
            repo,
            {
                "EVENT_NAME": "push",
                "EVENT_FORCED": "false",
                "BASE_SHA": ZERO_OID,
                "HEAD_SHA": head,
            },
            mode="check",
        )
        self.assertEqual(zero_base, {"rust": "true", "actions": "true"})

    def test_check_mode_push_rust_and_check_workflow_edits(self) -> None:
        repo, base = self.init_repo()
        rust_dir = repo / "crates" / "pqvcs-kernel" / "src"
        rust_dir.mkdir(parents=True)
        (rust_dir / "lib.rs").write_text("pub fn ok() {}\n", encoding="utf-8")
        git(repo, "add", "crates/pqvcs-kernel/src/lib.rs")
        git(repo, "commit", "-m", "rust change")
        rust_head = git(repo, "rev-parse", "HEAD")

        rust_out = self.run_gha_mode(
            repo,
            {
                "EVENT_NAME": "push",
                "EVENT_FORCED": "false",
                "BASE_SHA": base,
                "HEAD_SHA": rust_head,
            },
            mode="check",
        )
        self.assertEqual(rust_out, {"rust": "true", "actions": "false"})

        wf_dir = repo / ".github" / "workflows"
        wf_dir.mkdir(parents=True)
        (wf_dir / "check.yml").write_text("name: check\n", encoding="utf-8")
        git(repo, "add", ".github/workflows/check.yml")
        git(repo, "commit", "-m", "edit check workflow")
        wf_head = git(repo, "rev-parse", "HEAD")

        wf_out = self.run_gha_mode(
            repo,
            {
                "EVENT_NAME": "push",
                "EVENT_FORCED": "false",
                "BASE_SHA": rust_head,
                "HEAD_SHA": wf_head,
            },
            mode="check",
        )
        self.assertEqual(wf_out, {"rust": "true", "actions": "true"})

    def test_check_workflow_scope_jobs_pass_push_env_inputs(self) -> None:
        workflow_text = CHECK_WORKFLOW.read_text(encoding="utf-8")
        expected_lines = (
            "EVENT_NAME: ${{ github.event_name }}",
            "EVENT_FORCED: ${{ github.event.forced }}",
            "BASE_SHA: ${{ github.event_name == 'pull_request' && github.event.pull_request.base.sha || github.event.before }}",
            "HEAD_SHA: ${{ github.event_name == 'pull_request' && github.event.pull_request.head.sha || github.sha }}",
            "GH_REPO: ${{ github.repository }}",
            "GITHUB_TOKEN: ${{ github.token }}",
            "run: scripts/ci-scope.sh",
        )

        for job_name in ("linux_scope", "windows_scope"):
            with self.subTest(job=job_name):
                job_match = re.search(
                    rf"^  {re.escape(job_name)}:\n(.*?)(?=^  [A-Za-z0-9_-]+:\n|\Z)",
                    workflow_text,
                    flags=re.MULTILINE | re.DOTALL,
                )
                self.assertIsNotNone(job_match, f"missing job {job_name} in check.yml")
                assert job_match is not None
                step_match = re.search(
                    r"^      - name: Classify changed paths\n(.*?)(?=^      - |\Z)",
                    job_match.group(1),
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


if __name__ == "__main__":
    unittest.main()
