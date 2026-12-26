import contextlib
import importlib.util
import io
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
GUARD_SCRIPT = ROOT / "scripts" / "check-cli-mldsa-cfg.py"
CLEAN_LIB_RS = "pub fn ok() {}\n"
CLI_CRATES = (
    "pqvcs-cli-core",
    "pqvcs-cli-runtime",
    "pqvcs-cli-hosted",
    "pqvcs-cli-wc",
    "pqvcs-cli-git",
    "pqvcs-cli-engine",
    "pqvcs-cli-proof",
    "pqvcs-cli-rehearse",
    "pqvcs-cli-agent",
    "pqvcs-cli-inspect",
    "pqvcs-cli-mutate",
    "pqvcs-cli",
)


def _load_guard_module():
    spec = importlib.util.spec_from_file_location("check_cli_mldsa_cfg", GUARD_SCRIPT)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


GUARD_MODULE = _load_guard_module()


class CheckCliMldsaCfgTest(unittest.TestCase):
    def _make_repo(self) -> Path:
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        repo = Path(tmp.name)
        for crate in (*CLI_CRATES, "pqvcs-kernel-primitives", "pqvcs-kernel", "pqvcs-sign", "pqvcs-keystore"):
            src = repo / "crates" / crate / "src"
            src.mkdir(parents=True, exist_ok=True)
            (src / "lib.rs").write_text(CLEAN_LIB_RS, encoding="utf-8")
        return repo

    def _run_guard(self, repo: Path, *extra_args: str) -> subprocess.CompletedProcess[str]:
        return subprocess.run(
            [sys.executable, str(GUARD_SCRIPT), "--repo-root", str(repo), *extra_args],
            cwd=ROOT,
            capture_output=True,
            text=True,
        )

    def _run_guard_in_process(
        self, repo: Path, *extra_args: str
    ) -> subprocess.CompletedProcess[str]:
        argv = ["--repo-root", str(repo), *extra_args]
        stdout_buf = io.StringIO()
        stderr_buf = io.StringIO()
        with contextlib.redirect_stdout(stdout_buf), contextlib.redirect_stderr(stderr_buf):
            try:
                returncode = GUARD_MODULE.main(argv)
            except SystemExit as exc:
                if exc.code is None:
                    returncode = 0
                elif isinstance(exc.code, int):
                    returncode = int(exc.code)
                else:
                    if exc.code:
                        stderr_buf.write(f"{exc.code}\n")
                    returncode = 1
        return subprocess.CompletedProcess(
            args=[str(GUARD_SCRIPT), *argv],
            returncode=returncode,
            stdout=stdout_buf.getvalue(),
            stderr=stderr_buf.getvalue(),
        )

    def test_clean_workspace_passes(self) -> None:
        proc = subprocess.run(
            [sys.executable, str(GUARD_SCRIPT)],
            cwd=ROOT,
            capture_output=True,
            text=True,
        )
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        self.assertIn("CLI mldsa-context cfg guard passed", proc.stdout)

    def test_rejects_mldsa_context_cfg_gates_in_all_cli_crates(self) -> None:
        snippets = (
            '#[cfg(feature = "mldsa-context")]\npub fn gated() {}\n',
            '#[cfg(not(feature = "mldsa-context"))]\npub fn gated() {}\n',
            '#![cfg(all(unix, feature = "mldsa-context"))]\n',
            '#[cfg_attr(feature = "mldsa-context", allow(dead_code))]\npub fn gated() {}\n',
            'pub fn f() -> bool { cfg!(feature = "mldsa-context") }\n',
            'pub fn f() -> Option<&\'static str> { option_env!("CARGO_FEATURE_MLDSA_CONTEXT") }\n',
        )
        repo = self._make_repo()
        for crate in CLI_CRATES:
            target = repo / "crates" / crate / "src" / "lib.rs"
            for idx, snippet in enumerate(snippets):
                with self.subTest(crate=crate, case=idx):
                    try:
                        target.write_text(snippet, encoding="utf-8")
                        proc = self._run_guard_in_process(repo)
                        self.assertEqual(proc.returncode, 1, proc.stdout + proc.stderr)
                        self.assertIn(crate, proc.stderr)
                        self.assertIn("Pass 3 Clippy", proc.stderr)
                    finally:
                        target.write_text(CLEAN_LIB_RS, encoding="utf-8")

    def test_rejects_aws_lc_sys_context_backend_outside_kernel(self) -> None:
        repo = self._make_repo()
        for crate in ("pqvcs-cli", "pqvcs-cli-core", "pqvcs-kernel", "pqvcs-sign", "pqvcs-keystore"):
            target = repo / "crates" / crate / "src" / "lib.rs"
            with self.subTest(crate=crate):
                try:
                    target.write_text(
                        "use pqvcs_kernel::crypto::AwsLcSysContextBackend;\n",
                        encoding="utf-8",
                    )
                    proc = self._run_guard_in_process(repo)
                    self.assertEqual(proc.returncode, 1, proc.stdout + proc.stderr)
                    self.assertIn("AwsLcSysContextBackend", proc.stderr)
                    self.assertIn("Pass 3 Clippy", proc.stderr)
                finally:
                    target.write_text(CLEAN_LIB_RS, encoding="utf-8")

    def test_allows_kernel_usage_and_ignores_comments_and_strings(self) -> None:
        repo = self._make_repo()
        (repo / "crates" / "pqvcs-kernel-primitives" / "src" / "lib.rs").write_text(
            '#[cfg(feature = "mldsa-context")]\npub struct AwsLcSysContextBackend;\n',
            encoding="utf-8",
        )
        (repo / "crates" / "pqvcs-cli" / "src" / "lib.rs").write_text(
            '// #[cfg(feature = "mldsa-context")]\n'
            '/* AwsLcSysContextBackend /* nested #[cfg(feature = "mldsa-context")] */ */\n'
            'pub const DOC: &str = "mldsa-context AwsLcSysContextBackend";\n'
            'pub const RAW: &str = r#"#[cfg(feature = "mldsa-context")]"#;\n',
            encoding="utf-8",
        )
        proc = self._run_guard_in_process(repo)
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)

    def test_explicit_file_and_fail_closed_on_missing_paths(self) -> None:
        repo = self._make_repo()
        bad_file = repo / "crates" / "pqvcs-cli" / "src" / "bad.rs"
        bad_file.write_text(
            '#[cfg(feature = "mldsa-context")]\npub fn x() {}\n',
            encoding="utf-8",
        )
        proc = self._run_guard(repo, "crates/pqvcs-cli/src/bad.rs")
        self.assertEqual(proc.returncode, 1, proc.stdout + proc.stderr)

        missing_proc = self._run_guard(repo, "crates/pqvcs-cli/src/does_not_exist.rs")
        self.assertEqual(missing_proc.returncode, 2, missing_proc.stdout + missing_proc.stderr)


if __name__ == "__main__":
    unittest.main()
