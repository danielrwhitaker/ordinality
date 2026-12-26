"""Unit tests for scripts/check-archive-bin-allowlist.py and archive allowlist wiring."""

from __future__ import annotations

import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
GUARD_SCRIPT = ROOT / "scripts" / "check-archive-bin-allowlist.py"
ALLOWLIST_FILE = ROOT / ".config" / "nextest-archive-bins.txt"
CHECK_SH = ROOT / "scripts" / "check.sh"
CHECK_PS1 = ROOT / "scripts" / "check.ps1"


class CheckArchiveBinAllowlistTests(unittest.TestCase):
    def _run_guard(self, repo_root: Path, *extra_args: str) -> subprocess.CompletedProcess[str]:
        return subprocess.run(
            [sys.executable, str(GUARD_SCRIPT), "--repo-root", str(repo_root), *extra_args],
            capture_output=True,
            text=True,
            check=False,
        )

    def _make_fake_repo(self, root: Path, bins: list[str], allowlist: list[str]) -> None:
        (root / ".config").mkdir(parents=True, exist_ok=True)
        (root / ".config" / "nextest-archive-bins.txt").write_text(
            "\n".join(allowlist) + "\n", encoding="utf-8"
        )
        crate_dir = root / "crates" / "demo-crate"
        (crate_dir / "src").mkdir(parents=True, exist_ok=True)
        (crate_dir / "tests").mkdir(parents=True, exist_ok=True)
        bin_blocks = "".join(
            f'\n[[bin]]\nname = "{name}"\npath = "src/{name.replace("-", "_")}.rs"\ntest = false\n'
            for name in bins
        )
        (crate_dir / "Cargo.toml").write_text(
            f'[package]\nname = "demo-crate"\nversion = "0.1.0"\nedition = "2021"\n{bin_blocks}',
            encoding="utf-8",
        )
        (crate_dir / "src" / "lib.rs").write_text("pub fn ok() {}\n", encoding="utf-8")

    def test_repo_tree_passes_allowlist_check(self) -> None:
        result = self._run_guard(ROOT)
        self.assertEqual(
            result.returncode,
            0,
            f"expected repo tree to pass:\nstdout={result.stdout}\nstderr={result.stderr}",
        )
        self.assertIn("11 allowlisted binaries", result.stdout)

    def test_allowlist_contains_expected_eleven_binaries_and_omits_unreferenced(self) -> None:
        entries = [
            line.split("#", 1)[0].strip()
            for line in ALLOWLIST_FILE.read_text(encoding="utf-8").splitlines()
            if line.split("#", 1)[0].strip()
        ]
        self.assertEqual(
            entries,
            [
                "ord",
                "pqvcs-bench",
                "pqvcs-build-firewall",
                "pqvcs-evidence-gate-adapter",
                "pqvcs-hosted-service",
                "pqvcs-sign",
                "real_os_sim_helper",
                "race_git",
                "fake_git",
                "probe_git",
                "filter_process",
            ],
        )
        for omitted in (
            "pqvcs-m8-production-service",
            "pqvcs-m8-production-adapter",
            "pqvcs-appliance",
            "pqvcs-bench-compare",
            "ord-fault",
        ):
            self.assertNotIn(omitted, entries)

    def test_missing_cargo_bin_exe_fails_fast(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp)
            self._make_fake_repo(repo, ["kept-bin", "missing-bin"], ["kept-bin"])
            (repo / "crates" / "demo-crate" / "tests" / "smoke.rs").write_text(
                '#[test]\nfn t() {\n    let _ = env!("CARGO_BIN_EXE_missing-bin");\n}\n',
                encoding="utf-8",
            )
            result = self._run_guard(repo)
            self.assertEqual(result.returncode, 1)
            self.assertIn("CARGO_BIN_EXE_missing-bin", result.stderr)
            self.assertIn("missing-bin", result.stderr)
            self.assertIn("crates/demo-crate/tests/smoke.rs:3", result.stderr)

    def test_missing_nextest_bin_exe_fails_fast(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp)
            self._make_fake_repo(repo, ["kept-bin", "other-bin"], ["kept-bin"])
            (repo / "crates" / "demo-crate" / "tests" / "smoke.rs").write_text(
                '#[test]\nfn t() {\n    let _ = std::env::var_os("NEXTEST_BIN_EXE_other-bin");\n}\n',
                encoding="utf-8",
            )
            result = self._run_guard(repo)
            self.assertEqual(result.returncode, 1)
            self.assertIn("NEXTEST_BIN_EXE_other-bin", result.stderr)
            self.assertIn("other-bin", result.stderr)

    def test_comments_and_dynamic_format_templates_do_not_false_positive(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp)
            self._make_fake_repo(repo, ["kept-bin"], ["kept-bin"])
            (repo / "crates" / "demo-crate" / "tests" / "smoke.rs").write_text(
                "// CARGO_BIN_EXE_commented_out\n"
                "/* NEXTEST_BIN_EXE_block_comment */\n"
                'fn helper(name: &str) -> String { format!("CARGO_BIN_EXE_{name}") }\n'
                'fn kept() { let _ = env!("CARGO_BIN_EXE_kept-bin"); }\n',
                encoding="utf-8",
            )
            result = self._run_guard(repo)
            self.assertEqual(result.returncode, 0, result.stdout + result.stderr)

    def test_duplicate_and_unknown_allowlist_entries_fail_closed(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp)
            self._make_fake_repo(repo, ["kept-bin"], ["kept-bin", "kept-bin", "ghost-bin"])
            result = self._run_guard(repo)
            self.assertEqual(result.returncode, 1)
            self.assertIn("duplicate allowlist entry `kept-bin`", result.stderr)
            self.assertIn("allowlisted binary `ghost-bin` is not declared", result.stderr)

    def test_check_scripts_wire_allowlist_and_static_guard(self) -> None:
        check_sh = CHECK_SH.read_text(encoding="utf-8")
        self.assertIn(".config/nextest-archive-bins.txt", check_sh)
        self.assertIn("scripts/check-archive-bin-allowlist.py", check_sh)
        self.assertIn(
            'cargo nextest archive --archive-file "$archive_file" --zstd-level 1 --locked --workspace "${ci_archive_exclude_args[@]}" "${ci_archive_target_args[@]}" ${feature_args[@]+"${feature_args[@]}"}',
            check_sh,
        )

        check_ps1 = CHECK_PS1.read_text(encoding="utf-8")
        self.assertIn(".config/nextest-archive-bins.txt", check_ps1)
        self.assertIn("scripts/check-archive-bin-allowlist.py", check_ps1)
        self.assertIn(
            "cargo nextest archive --archive-file $ArchiveFile --zstd-level 1 --locked @cargoWrapperArgs --workspace @archiveExcludeArgs @archiveTargetArgs @featureArgs",
            check_ps1,
        )


if __name__ == "__main__":
    unittest.main()
