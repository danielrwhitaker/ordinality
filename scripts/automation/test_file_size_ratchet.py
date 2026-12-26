"""Unit tests for scripts/check-file-size-ratchet.py."""

from __future__ import annotations

import importlib.util
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
SCRIPT_PATH = REPO_ROOT / "scripts" / "check-file-size-ratchet.py"


def load_ratchet_module():
    spec = importlib.util.spec_from_file_location("check_file_size_ratchet", SCRIPT_PATH)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


class FileSizeRatchetTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.mod = load_ratchet_module()

    def _write_lines(self, path: Path, count: int) -> None:
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text("".join(f"// line {i}\n" for i in range(count)), encoding="utf-8")

    def _write_baseline(
        self,
        root: Path,
        allowlist: dict[str, int],
        test_allowlist: dict[str, int] | None = None,
        max_lines: int = 1000,
    ) -> Path:
        baseline = root / "scripts" / "file-size-ratchet-baseline.json"
        baseline.parent.mkdir(parents=True, exist_ok=True)
        payload: dict[str, object] = {
            "max_lines": max_lines,
            "allowlist": allowlist,
        }
        if test_allowlist is not None:
            payload["test_allowlist"] = test_allowlist
        baseline.write_text(
            json.dumps(payload, indent=2) + "\n",
            encoding="utf-8",
        )
        return baseline

    def test_repo_tree_passes_ratchet_with_check_slack(self) -> None:
        result = subprocess.run(
            [sys.executable, "-S", str(SCRIPT_PATH), "--check-slack"],
            cwd=REPO_ROOT,
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(
            result.returncode,
            0,
            f"ratchet failed on repo tree:\nstdout={result.stdout}\nstderr={result.stderr}",
        )
        self.assertIn("File-size ratchet passed", result.stdout)
        self.assertIn("production files", result.stdout)
        self.assertIn("test files", result.stdout)

    def test_classify_source_categories(self) -> None:
        self.assertEqual(self.mod.classify_source("crates/demo/src/lib.rs"), "production")
        self.assertEqual(self.mod.classify_source("scripts/tool.py"), "production")
        self.assertEqual(self.mod.classify_source("docs/m4/reader.py"), "production")

        self.assertEqual(self.mod.classify_source("crates/demo/src/foo/tests.rs"), "test")
        self.assertEqual(self.mod.classify_source("crates/demo/src/foo/git_tests.rs"), "test")
        self.assertEqual(self.mod.classify_source("crates/demo/src/foo/tests/helper.rs"), "test")
        self.assertEqual(self.mod.classify_source("crates/demo/tests/integration.rs"), "test")
        self.assertEqual(self.mod.classify_source("scripts/automation/test_big.py"), "test")
        self.assertEqual(self.mod.classify_source("docs/m5/contract_test.py"), "test")

        self.assertIsNone(self.mod.classify_source("crates/demo/build.rs"))
        self.assertIsNone(self.mod.classify_source("crates/demo/examples/bench.rs"))
        self.assertIsNone(self.mod.classify_source("README.md"))

    def test_classify_script_and_web_sources(self) -> None:
        self.assertEqual(self.mod.classify_source("scripts/check.sh"), "production")
        self.assertEqual(self.mod.classify_source("scripts/check.ps1"), "production")
        self.assertEqual(self.mod.classify_source("scripts/experiment-2/lib.sh"), "production")
        self.assertEqual(self.mod.classify_source("docs/prototypes/app.js"), "production")
        self.assertEqual(self.mod.classify_source("docs/prototypes/styles.css"), "production")
        self.assertEqual(self.mod.classify_source("docs/prototypes/index.html"), "production")
        self.assertEqual(self.mod.classify_source(".opencode/plugin/entire.ts"), "production")

        self.assertEqual(self.mod.classify_source("scripts/experiment-2/selftest.sh"), "test")
        self.assertEqual(self.mod.classify_source("scripts/onramp-action-test.sh"), "test")
        self.assertEqual(self.mod.classify_source("scripts/test_helper.ps1"), "test")
        self.assertEqual(self.mod.classify_source("scripts/tests/fixture.sh"), "test")
        self.assertEqual(self.mod.classify_source("docs/prototypes/app.test.js"), "test")
        self.assertEqual(self.mod.classify_source(".opencode/plugin/entire.spec.ts"), "test")

        self.assertIsNone(self.mod.classify_source("crates/demo/script.sh"))
        self.assertIsNone(self.mod.classify_source("infra/pulumi/index.ts"))
        self.assertIsNone(self.mod.classify_source("index.html"))

    def test_enforces_ratchet_on_script_and_web_files_across_roots(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            allow_prod = "docs/prototypes/app.js"
            allow_test = "scripts/experiment-2/selftest.sh"
            baseline = self._write_baseline(root, {allow_prod: 1100}, {allow_test: 1050})

            self._write_lines(root / allow_prod, 1100)
            self._write_lines(root / allow_test, 1050)
            self._write_lines(root / "scripts" / "big.sh", 1001)
            self._write_lines(root / "scripts" / "big.ps1", 1002)
            self._write_lines(root / "docs" / "prototypes" / "big.css", 1003)
            self._write_lines(root / "docs" / "prototypes" / "big.html", 1004)
            self._write_lines(root / ".opencode" / "plugin" / "big.ts", 1005)
            self._write_lines(root / "scripts" / "foo-test.sh", 1006)

            res = self.mod.check_ratchet(root, baseline)
            self.assertEqual(res.prod_checked, 6)
            self.assertEqual(res.test_checked, 2)
            self.assertEqual(res.prod_allowlisted, 1)
            self.assertEqual(res.test_allowlisted, 1)
            self.assertEqual(len(res.violations), 6)
            joined = "\n".join(res.violations)
            self.assertIn("scripts/big.sh", joined)
            self.assertIn("scripts/big.ps1", joined)
            self.assertIn("docs/prototypes/big.css", joined)
            self.assertIn("docs/prototypes/big.html", joined)
            self.assertIn(".opencode/plugin/big.ts", joined)
            self.assertIn("scripts/foo-test.sh", joined)
            self.assertNotIn(allow_prod, joined)
            self.assertNotIn(allow_test, joined)

    def test_ci_rejects_nonzero_slack_tolerance(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            self._write_lines(root / "crates" / "demo" / "src" / "lib.rs", 10)
            self._write_baseline(root, {}, {})

            for ci_var in ("CI", "GITHUB_ACTIONS"):
                env = {
                    k: v
                    for k, v in __import__("os").environ.items()
                    if k not in ("CI", "GITHUB_ACTIONS")
                }
                env[ci_var] = "true"
                rejected = subprocess.run(
                    [
                        sys.executable,
                        "-S",
                        str(SCRIPT_PATH),
                        "--root",
                        str(root),
                        "--check-slack",
                        "--slack-tolerance",
                        "5",
                    ],
                    cwd=REPO_ROOT,
                    env=env,
                    capture_output=True,
                    text=True,
                    check=False,
                )
                self.assertEqual(rejected.returncode, 2)
                self.assertIn("forbidden in CI", rejected.stderr)

                allowed_zero = subprocess.run(
                    [
                        sys.executable,
                        "-S",
                        str(SCRIPT_PATH),
                        "--root",
                        str(root),
                        "--check-slack",
                        "--slack-tolerance",
                        "0",
                    ],
                    cwd=REPO_ROOT,
                    env=env,
                    capture_output=True,
                    text=True,
                    check=False,
                )
                self.assertEqual(allowed_zero.returncode, 0, allowed_zero.stderr)

    def test_rejects_new_synthetic_production_file_over_1000_lines(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            baseline = self._write_baseline(root, {}, {})
            self._write_lines(root / "crates" / "demo" / "src" / "oversized.rs", 1001)

            res = self.mod.check_ratchet(root, baseline)
            self.assertEqual(res.prod_checked, 1)
            self.assertEqual(res.test_checked, 0)
            self.assertEqual(len(res.violations), 1)
            self.assertIn("crates/demo/src/oversized.rs", res.violations[0])
            self.assertIn("1001 lines exceeds the 1000-line limit", res.violations[0])

    def test_rejects_allowlisted_file_growing_above_baseline(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            rel = "crates/demo/src/legacy.rs"
            baseline = self._write_baseline(root, {rel: 1200}, {})
            self._write_lines(root / rel, 1201)

            res = self.mod.check_ratchet(root, baseline)
            self.assertEqual(res.prod_checked, 1)
            self.assertEqual(res.prod_allowlisted, 1)
            self.assertEqual(len(res.violations), 1)
            self.assertIn("exceeds recorded production baseline of 1200 lines", res.violations[0])

    def test_allows_allowlisted_file_at_or_below_baseline_without_check_slack(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            rel = "crates/demo/src/legacy.rs"
            baseline = self._write_baseline(root, {rel: 1200}, {})
            self._write_lines(root / rel, 1190)

            res = self.mod.check_ratchet(root, baseline)
            self.assertEqual(res.prod_checked, 1)
            self.assertEqual(res.prod_allowlisted, 1)
            self.assertEqual(res.all_violations, [])

    def test_enforces_ratchet_on_dedicated_test_files(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            allow_test = "scripts/automation/test_existing.py"
            baseline = self._write_baseline(root, {}, {allow_test: 1500})
            self._write_lines(root / allow_test, 1500)
            self._write_lines(root / "crates" / "demo" / "src" / "foo" / "tests.rs", 1001)
            self._write_lines(root / "crates" / "demo" / "src" / "foo" / "git_tests.rs", 1002)
            self._write_lines(root / "crates" / "demo" / "src" / "foo" / "tests" / "mod.rs", 1003)
            self._write_lines(root / "crates" / "demo" / "tests" / "integration.rs", 1004)
            self._write_lines(root / "scripts" / "automation" / "test_big.py", 1005)
            self._write_lines(root / "docs" / "m4" / "reader_test.py", 1006)

            res = self.mod.check_ratchet(root, baseline)
            self.assertEqual(res.prod_checked, 0)
            self.assertEqual(res.test_checked, 7)
            self.assertEqual(res.test_allowlisted, 1)
            self.assertEqual(len(res.violations), 6)
            joined = "\n".join(res.violations)
            self.assertIn("crates/demo/src/foo/tests.rs", joined)
            self.assertIn("crates/demo/src/foo/git_tests.rs", joined)
            self.assertIn("crates/demo/src/foo/tests/mod.rs", joined)
            self.assertIn("crates/demo/tests/integration.rs", joined)
            self.assertIn("scripts/automation/test_big.py", joined)
            self.assertIn("docs/m4/reader_test.py", joined)
            self.assertNotIn(allow_test, joined)

    def test_rejects_allowlisted_test_file_growing_by_one_line(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            rel = "scripts/automation/test_ci_scope.py"
            baseline = self._write_baseline(root, {}, {rel: 1500})
            self._write_lines(root / rel, 1501)

            res = self.mod.check_ratchet(root, baseline)
            self.assertEqual(res.test_checked, 1)
            self.assertEqual(res.test_allowlisted, 1)
            self.assertEqual(len(res.violations), 1)
            self.assertIn("exceeds recorded test baseline of 1500 lines (+1 lines)", res.violations[0])

    def test_check_slack_fails_on_stale_missing_and_loose_entries(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            loose_prod = "crates/demo/src/loose.rs"
            stale_prod = "crates/demo/src/stale.rs"
            missing_prod = "crates/demo/src/deleted.rs"
            loose_test = "crates/demo/tests/loose_test.rs"
            baseline = self._write_baseline(
                root,
                {loose_prod: 1200, stale_prod: 1100, missing_prod: 1300},
                {loose_test: 1400},
            )
            self._write_lines(root / loose_prod, 1190)
            self._write_lines(root / stale_prod, 950)
            self._write_lines(root / loose_test, 1390)

            res = self.mod.check_ratchet(root, baseline, check_slack=True)
            self.assertEqual(res.violations, [])
            self.assertEqual(len(res.slack_violations), 4)
            joined = "\n".join(res.slack_violations)
            self.assertIn(loose_prod, joined)
            self.assertIn(stale_prod, joined)
            self.assertIn(missing_prod, joined)
            self.assertIn(loose_test, joined)

            # Respects configurable slack tolerance for loose caps (still flags stale/missing).
            res_tol = self.mod.check_ratchet(root, baseline, check_slack=True, slack_tolerance=10)
            self.assertEqual(len(res_tol.slack_violations), 2)
            joined_tol = "\n".join(res_tol.slack_violations)
            self.assertNotIn(loose_prod, joined_tol)
            self.assertNotIn(loose_test, joined_tol)
            self.assertIn(stale_prod, joined_tol)
            self.assertIn(missing_prod, joined_tol)

            # CLI failure recommends --tighten-baseline, not --write-baseline.
            proc = subprocess.run(
                [
                    sys.executable,
                    "-S",
                    str(SCRIPT_PATH),
                    "--root",
                    str(root),
                    "--check-slack",
                ],
                cwd=REPO_ROOT,
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(proc.returncode, 1)
            self.assertIn("--tighten-baseline", proc.stderr)
            self.assertNotIn("--write-baseline", proc.stderr)

    def test_tighten_baseline_only_lowers_caps_and_prunes_stale_entries(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            shrank_prod = "crates/demo/src/shrank.rs"
            stale_prod = "crates/demo/src/stale.rs"
            grew_prod = "crates/demo/src/grew.rs"
            missing_prod = "crates/demo/src/missing.rs"
            new_oversized_prod = "crates/demo/src/new_big.rs"
            shrank_test = "crates/demo/tests/shrank.rs"
            new_oversized_test = "crates/demo/tests/new_big.rs"

            baseline = self._write_baseline(
                root,
                {
                    shrank_prod: 1250,
                    stale_prod: 1100,
                    grew_prod: 1200,
                    missing_prod: 1300,
                },
                {shrank_test: 1400},
            )
            self._write_lines(root / shrank_prod, 1180)
            self._write_lines(root / stale_prod, 980)
            self._write_lines(root / grew_prod, 1225)
            self._write_lines(root / new_oversized_prod, 1050)
            self._write_lines(root / shrank_test, 1320)
            self._write_lines(root / new_oversized_test, 1050)

            proc = subprocess.run(
                [
                    sys.executable,
                    "-S",
                    str(SCRIPT_PATH),
                    "--root",
                    str(root),
                    "--tighten-baseline",
                ],
                cwd=REPO_ROOT,
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(proc.returncode, 0, proc.stderr)

            updated = json.loads(baseline.read_text(encoding="utf-8"))
            self.assertEqual(updated["allowlist"], {shrank_prod: 1180, grew_prod: 1200})
            self.assertEqual(updated["test_allowlist"], {shrank_test: 1320})
            self.assertNotIn(stale_prod, updated["allowlist"])
            self.assertNotIn(missing_prod, updated["allowlist"])
            self.assertNotIn(new_oversized_prod, updated["allowlist"])
            self.assertNotIn(new_oversized_test, updated["test_allowlist"])

    def test_scoped_paths_check_only_selected_source_files(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            baseline = self._write_baseline(root, {}, {})
            self._write_lines(root / "crates" / "good" / "src" / "lib.rs", 50)
            self._write_lines(root / "crates" / "bad" / "src" / "lib.rs", 1005)
            self._write_lines(root / "crates" / "good" / "tests" / "ok_test.rs", 200)
            self._write_lines(root / "crates" / "good" / "tests" / "big_test.rs", 1500)
            (root / "README.md").write_text("# readme\n", encoding="utf-8")

            # Scoped to good/src/lib.rs + ok_test.rs + README passes even though bad/src/lib.rs and big_test.rs are oversized.
            res = self.mod.check_ratchet(
                root,
                baseline,
                paths=[
                    "crates/good/src/lib.rs",
                    "crates/good/tests/ok_test.rs",
                    "README.md",
                ],
            )
            self.assertEqual(res.prod_checked, 1)
            self.assertEqual(res.test_checked, 1)
            self.assertEqual(res.violations, [])

            # Scoped to bad directory catches the oversized production file.
            res_bad = self.mod.check_ratchet(root, baseline, paths=["crates/bad"])
            self.assertEqual(res_bad.prod_checked, 1)
            self.assertEqual(len(res_bad.violations), 1)
            self.assertIn("crates/bad/src/lib.rs", res_bad.violations[0])

            # Scoped to oversized test file catches it.
            res_test = self.mod.check_ratchet(
                root,
                baseline,
                paths=["crates/good/tests/big_test.rs"],
            )
            self.assertEqual(res_test.test_checked, 1)
            self.assertEqual(len(res_test.violations), 1)
            self.assertIn("crates/good/tests/big_test.rs", res_test.violations[0])

    def test_write_and_tighten_baseline_cli_validation(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            self._write_lines(root / "crates" / "demo" / "src" / "lib.rs", 10)
            self._write_baseline(root, {}, {})

            for flag in ("--write-baseline", "--tighten-baseline"):
                result = subprocess.run(
                    [
                        sys.executable,
                        "-S",
                        str(SCRIPT_PATH),
                        "--root",
                        str(root),
                        flag,
                        "crates/demo/src/lib.rs",
                    ],
                    cwd=REPO_ROOT,
                    capture_output=True,
                    text=True,
                    check=False,
                )
                self.assertEqual(result.returncode, 2)
                self.assertIn(f"{flag} cannot be combined with explicit path arguments", result.stderr)

            both = subprocess.run(
                [
                    sys.executable,
                    "-S",
                    str(SCRIPT_PATH),
                    "--root",
                    str(root),
                    "--write-baseline",
                    "--tighten-baseline",
                ],
                cwd=REPO_ROOT,
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(both.returncode, 2)

            neg = subprocess.run(
                [
                    sys.executable,
                    "-S",
                    str(SCRIPT_PATH),
                    "--root",
                    str(root),
                    "--check-slack",
                    "--slack-tolerance",
                    "-1",
                ],
                cwd=REPO_ROOT,
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(neg.returncode, 2)

    def test_scoped_missing_path_exits_nonzero(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            self._write_baseline(root, {}, {})
            result = subprocess.run(
                [
                    sys.executable,
                    "-S",
                    str(SCRIPT_PATH),
                    "--root",
                    str(root),
                    "crates/demo/src/missing.rs",
                ],
                cwd=REPO_ROOT,
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertNotEqual(result.returncode, 0)
            self.assertIn("path not found", result.stderr)


if __name__ == "__main__":
    unittest.main()
