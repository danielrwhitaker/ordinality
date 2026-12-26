#!/usr/bin/env python3
"""Unit tests for scripts/check-workspace-manifests.py."""

from __future__ import annotations

import importlib.util
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SCRIPT_PATH = ROOT / "scripts" / "check-workspace-manifests.py"


def _load_checker():
    spec = importlib.util.spec_from_file_location("check_workspace_manifests", SCRIPT_PATH)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


CHECKER = _load_checker()


def _write_synthetic_workspace(
    root: Path,
    crate_toml: str,
    lib_rs: str = "pub fn ok() {}\n",
    *,
    extra_files: dict[str, str] | None = None,
    clippy_flag: str = "--lib --bins --tests --examples",
) -> None:
    (root / "Cargo.toml").write_text(
        '[workspace]\nmembers = ["crates/*"]\n',
        encoding="utf-8",
    )
    crate_dir = root / "crates" / "demo"
    (crate_dir / "src").mkdir(parents=True)
    (crate_dir / "Cargo.toml").write_text(crate_toml, encoding="utf-8")
    (crate_dir / "src" / "lib.rs").write_text(lib_rs, encoding="utf-8")
    (root / "scripts").mkdir(parents=True, exist_ok=True)
    (root / "scripts" / "check.sh").write_text(
        f"cargo clippy --locked --workspace {clippy_flag} -- -D warnings\n",
        encoding="utf-8",
    )
    if extra_files:
        for rel, content in extra_files.items():
            dest = root / rel
            dest.parent.mkdir(parents=True, exist_ok=True)
            dest.write_text(content, encoding="utf-8")


class CheckWorkspaceManifestsTests(unittest.TestCase):
    def test_passes_on_live_workspace(self) -> None:
        result = subprocess.run(
            [sys.executable, str(SCRIPT_PATH)],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(
            result.returncode,
            0,
            f"check-workspace-manifests failed on live repo:\nstdout={result.stdout}\nstderr={result.stderr}",
        )

    def test_rejects_lib_test_false_without_bench_false(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _write_synthetic_workspace(
                root,
                '[package]\nname = "demo"\nversion = "0.1.0"\n\n[lib]\ntest = false\n',
            )
            violations = CHECKER.check_workspace(root)
            self.assertEqual(len(violations), 1)
            self.assertIn("[lib] sets test = false without bench = false", violations[0])

    def test_rejects_bin_test_false_without_bench_false(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _write_synthetic_workspace(
                root,
                '[package]\nname = "demo"\nversion = "0.1.0"\n\n'
                '[lib]\ntest = false\nbench = false\n\n'
                '[[bin]]\nname = "demo-bin"\npath = "src/main.rs"\ntest = false\n',
            )
            violations = CHECKER.check_workspace(root)
            self.assertEqual(len(violations), 1)
            self.assertIn("[[bin]] 'demo-bin' sets test = false without bench = false", violations[0])

    def test_rejects_orphaned_cfg_test_in_lib_test_false_crate(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _write_synthetic_workspace(
                root,
                '[package]\nname = "demo"\nversion = "0.1.0"\n\n[lib]\ntest = false\nbench = false\n',
                lib_rs="pub fn ok() {}\n#[cfg(test)]\nmod tests {}\n",
            )
            violations = CHECKER.check_workspace(root)
            self.assertEqual(len(violations), 1)
            self.assertIn("orphaned #[cfg(...test...)]", violations[0])

    def test_ignores_cfg_test_in_comments_and_strings(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _write_synthetic_workspace(
                root,
                '[package]\nname = "demo"\nversion = "0.1.0"\n\n[lib]\ntest = false\nbench = false\n',
                lib_rs='// #[cfg(test)]\npub const DOC: &str = "#[cfg(test)]";\n',
            )
            violations = CHECKER.check_workspace(root)
            self.assertEqual(violations, [])

    def test_rejects_new_bench_target_without_clippy_benches_flag(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _write_synthetic_workspace(
                root,
                '[package]\nname = "demo"\nversion = "0.1.0"\n\n'
                '[lib]\ntest = false\nbench = false\n\n'
                '[[bench]]\nname = "hot"\nharness = false\n',
                clippy_flag="--lib --bins --tests --examples",
            )
            violations = CHECKER.check_workspace(root)
            self.assertEqual(len(violations), 1)
            self.assertIn("benchmark targets found", violations[0])

    def test_allows_bench_target_when_clippy_includes_benches(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _write_synthetic_workspace(
                root,
                '[package]\nname = "demo"\nversion = "0.1.0"\n\n'
                '[lib]\ntest = false\nbench = false\n\n'
                '[[bench]]\nname = "hot"\nharness = false\n',
                clippy_flag="--lib --bins --tests --examples --benches",
            )
            violations = CHECKER.check_workspace(root)
            self.assertEqual(violations, [])


if __name__ == "__main__":
    unittest.main()
