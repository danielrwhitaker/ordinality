import re
import subprocess
import sys

from ci_scope_test_support import (
    CHECK_WORKFLOW,
    GRAPH_HELPER,
    ROOT,
    parse_kv,
)


class CiScopeToolchainContractsMixin:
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
            "windows_pr_core_build",
            "windows_secondary_fault_build",
            "windows_secondary_no_default",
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
        for job_name in ("linux_shard", "linux_refusals", "windows_shard", "windows_pr_core_shard", "macos_shard"):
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
        try:
            from scripts.automation import test_workflow_cache_keys
        except ModuleNotFoundError:
            import test_workflow_cache_keys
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
