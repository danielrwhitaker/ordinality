import contextlib
import io
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from scripts import check_action_pins as CAP

try:
    from scripts.automation.harness_helpers import write_text
except ModuleNotFoundError:
    from harness_helpers import write_text

ROOT = Path(__file__).resolve().parents[2]
SCRIPT = ROOT / "scripts" / "check-action-pins.py"
PINNED_SHA = "a" * 40


def load_module():
    return CAP


class CheckActionPinsTest(unittest.TestCase):
    def test_default_dirs_include_github_actions(self) -> None:
        self.assertEqual(
            CAP.DEFAULT_DIRS,
            (
                CAP.ROOT / ".github" / "workflows",
                CAP.ROOT / ".github" / "actions",
                CAP.ROOT / "actions",
            ),
        )

    def test_iter_yaml_files_skips_missing_directories(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            tmp_root = Path(temp)
            existing = tmp_root / ".github" / "workflows" / "ci.yml"
            write_text(
                existing,
                f"jobs:\n  t:\n    steps:\n      - uses: actions/checkout@{PINNED_SHA}\n",
            )
            missing_github_actions = tmp_root / ".github" / "actions"
            missing_actions = tmp_root / "actions"

            files = CAP.iter_yaml_files(
                [tmp_root / ".github" / "workflows", missing_github_actions, missing_actions]
            )
            self.assertEqual(files, [existing])

    def test_main_enforces_sha_pins_in_github_actions_directory(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            tmp_root = Path(temp)
            default_dirs = (
                tmp_root / ".github" / "workflows",
                tmp_root / ".github" / "actions",
                tmp_root / "actions",
            )
            write_text(
                tmp_root / ".github" / "dependabot.yml",
                "version: 2\n"
                "updates:\n"
                '  - package-ecosystem: "github-actions"\n'
                '    directories: ["/", "/.github/actions/demo"]\n'
                "    schedule:\n"
                '      interval: "weekly"\n',
            )
            action_file = tmp_root / ".github" / "actions" / "demo" / "action.yml"
            write_text(
                action_file,
                "name: Demo\n"
                "runs:\n"
                "  using: composite\n"
                "  steps:\n"
                f"    - uses: actions/checkout@{PINNED_SHA}\n",
            )

            with (
                mock.patch.object(CAP, "ROOT", tmp_root),
                mock.patch.object(CAP, "DEFAULT_DIRS", default_dirs),
            ):
                stdout = io.StringIO()
                stderr = io.StringIO()
                with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
                    rc = CAP.main([])
                self.assertEqual(rc, 0, stdout.getvalue() + stderr.getvalue())
                self.assertIn("1 external uses directives checked across 1 YAML files", stdout.getvalue())

                write_text(
                    action_file,
                    "name: Demo\n"
                    "runs:\n"
                    "  using: composite\n"
                    "  steps:\n"
                    "    - uses: actions/checkout@v4\n",
                )
                stdout = io.StringIO()
                stderr = io.StringIO()
                with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
                    rc = CAP.main([])
                self.assertEqual(rc, 1)
                self.assertIn("unpinned external action 'actions/checkout@v4'", stderr.getvalue())
                self.assertIn(".github/actions/demo/action.yml", stderr.getvalue().replace("\\", "/"))

    def test_main_succeeds_when_github_actions_dir_is_absent(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            tmp_root = Path(temp)
            default_dirs = (
                tmp_root / ".github" / "workflows",
                tmp_root / ".github" / "actions",
                tmp_root / "actions",
            )
            write_text(
                tmp_root / ".github" / "workflows" / "ci.yml",
                f"jobs:\n  t:\n    steps:\n      - uses: actions/checkout@{PINNED_SHA}\n",
            )

            with (
                mock.patch.object(CAP, "ROOT", tmp_root),
                mock.patch.object(CAP, "DEFAULT_DIRS", default_dirs),
            ):
                stdout = io.StringIO()
                stderr = io.StringIO()
                with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
                    rc = CAP.main([])
                self.assertEqual(rc, 0, stdout.getvalue() + stderr.getvalue())
                self.assertIn("1 external uses directives checked across 1 YAML files", stdout.getvalue())

    def _run_main_in_tmp(self, tmp_root: Path, argv: list[str] | None = None) -> tuple[int, str, str]:
        default_dirs = (
            tmp_root / ".github" / "workflows",
            tmp_root / ".github" / "actions",
            tmp_root / "actions",
        )
        with (
            mock.patch.object(CAP, "ROOT", tmp_root),
            mock.patch.object(CAP, "DEFAULT_DIRS", default_dirs),
        ):
            stdout = io.StringIO()
            stderr = io.StringIO()
            with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
                rc = CAP.main(argv or [])
        return rc, stdout.getvalue(), stderr.getvalue()

    def test_dependabot_coverage_passes_for_covered_directories(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            tmp_root = Path(temp)
            write_text(
                tmp_root / ".github" / "dependabot.yml",
                "version: 2\n"
                "updates:\n"
                '  - package-ecosystem: "github-actions"\n'
                "    directories:\n"
                '      - "/"\n'
                '      - "/actions/sign"\n'
                "    schedule:\n"
                '      interval: "weekly"\n'
                '  - package-ecosystem: "github-actions"\n'
                '    directory: "/.github/actions/helper"\n'
                "    schedule:\n"
                '      interval: "weekly"\n',
            )
            write_text(
                tmp_root / "actions" / "sign" / "action.yml",
                "name: Sign\n"
                "runs:\n"
                "  using: composite\n"
                "  steps:\n"
                f"    - uses: actions/cache/restore@{PINNED_SHA}\n",
            )
            write_text(
                tmp_root / ".github" / "actions" / "helper" / "action.yml",
                "name: Helper\n"
                "runs:\n"
                "  using: composite\n"
                "  steps:\n"
                f"    - uses: actions/checkout@{PINNED_SHA}\n",
            )

            rc, stdout, stderr = self._run_main_in_tmp(tmp_root)
            self.assertEqual(rc, 0, stdout + stderr)
            self.assertIn("2 external uses directives checked across 2 YAML files", stdout)

    def test_dependabot_coverage_fails_for_missing_directory(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            tmp_root = Path(temp)
            write_text(
                tmp_root / ".github" / "dependabot.yml",
                "version: 2\n"
                "updates:\n"
                '  - package-ecosystem: "cargo"\n'
                '    directories: ["/actions/sign"]\n'
                "    schedule:\n"
                '      interval: "weekly"\n'
                '  - package-ecosystem: "github-actions"\n'
                '    directories: ["/", "/actions/setup-rust-toolchain"]\n'
                "    schedule:\n"
                '      interval: "weekly"\n',
            )
            write_text(
                tmp_root / "actions" / "sign" / "action.yml",
                "name: Sign\n"
                "runs:\n"
                "  using: composite\n"
                "  steps:\n"
                f"    - uses: actions/cache/restore@{PINNED_SHA}\n",
            )

            rc, _stdout, stderr = self._run_main_in_tmp(tmp_root)
            self.assertEqual(rc, 1)
            self.assertIn("actions/sign", stderr)
            self.assertIn(".github/dependabot.yml", stderr)

    def test_dependabot_coverage_fails_when_dependabot_yml_is_missing(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            tmp_root = Path(temp)
            write_text(
                tmp_root / "actions" / "sign" / "action.yml",
                "name: Sign\n"
                "runs:\n"
                "  using: composite\n"
                "  steps:\n"
                f"    - uses: actions/cache/restore@{PINNED_SHA}\n",
            )

            rc, _stdout, stderr = self._run_main_in_tmp(tmp_root)
            self.assertEqual(rc, 1)
            self.assertIn("actions/sign", stderr)
            self.assertIn(".github/dependabot.yml", stderr)

    def test_dependabot_coverage_supports_glob_matches(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            tmp_root = Path(temp)
            write_text(
                tmp_root / ".github" / "dependabot.yml",
                "version: 2\n"
                "updates:\n"
                '  - package-ecosystem: "github-actions"\n'
                "    directories: [\n"
                '      "/",\n'
                '      "/actions/*",\n'
                '      "/.github/actions/**", # recursive glob\n'
                "    ]\n"
                "    schedule:\n"
                '      interval: "weekly"\n',
            )
            write_text(
                tmp_root / "actions" / "verify-proof" / "action.yml",
                "name: Verify\n"
                "runs:\n"
                "  using: composite\n"
                "  steps:\n"
                f"    - uses: actions/cache/save@{PINNED_SHA}\n",
            )
            write_text(
                tmp_root / ".github" / "actions" / "nested" / "deep" / "action.yml",
                "name: Deep\n"
                "runs:\n"
                "  using: composite\n"
                "  steps:\n"
                f"    - uses: actions/checkout@{PINNED_SHA}\n",
            )

            rc, stdout, stderr = self._run_main_in_tmp(tmp_root)
            self.assertEqual(rc, 0, stdout + stderr)

            # Single-segment `*` under `/actions/*` must not match nested `actions/nested/deep`.
            write_text(
                tmp_root / "actions" / "nested" / "deep" / "action.yml",
                "name: Nested\n"
                "runs:\n"
                "  using: composite\n"
                "  steps:\n"
                f"    - uses: actions/checkout@{PINNED_SHA}\n",
            )
            rc, _stdout, stderr = self._run_main_in_tmp(tmp_root)
            self.assertEqual(rc, 1)
            self.assertIn("actions/nested/deep", stderr)
            self.assertIn(".github/dependabot.yml", stderr)

    def test_dependabot_coverage_skips_composite_actions_without_external_uses(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            tmp_root = Path(temp)
            write_text(
                tmp_root / ".github" / "dependabot.yml",
                "version: 2\n"
                "updates:\n"
                '  - package-ecosystem: "github-actions"\n'
                '    directories: ["/"]\n'
                "    schedule:\n"
                '      interval: "weekly"\n',
            )
            write_text(
                tmp_root / "actions" / "shell-only" / "action.yml",
                "name: ShellOnly\n"
                "runs:\n"
                "  using: composite\n"
                "  steps:\n"
                "    - run: echo hello\n"
                "      shell: bash\n"
                "    - uses: ./actions/local-helper\n",
            )

            rc, stdout, stderr = self._run_main_in_tmp(tmp_root)
            self.assertEqual(rc, 0, stdout + stderr)
            self.assertIn("0 external uses directives checked across 1 YAML files", stdout)

    def test_positional_path_mode_preserves_targeted_check_without_dependabot(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            tmp_root = Path(temp)
            action_file = tmp_root / "actions" / "sign" / "action.yml"
            write_text(
                action_file,
                "name: Sign\n"
                "runs:\n"
                "  using: composite\n"
                "  steps:\n"
                f"    - uses: actions/cache/restore@{PINNED_SHA}\n",
            )

            rc, stdout, stderr = self._run_main_in_tmp(tmp_root, [str(action_file)])
            self.assertEqual(rc, 0, stdout + stderr)
            self.assertIn("1 external uses directives checked across 1 YAML files", stdout)


if __name__ == "__main__":
    unittest.main()
