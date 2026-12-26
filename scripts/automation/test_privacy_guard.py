import io
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from unittest import mock

try:
    from scripts.automation.harness_helpers import git, write_text
except ModuleNotFoundError:
    from harness_helpers import git, write_text

ROOT = Path(__file__).resolve().parents[2]
SCRIPT = ROOT / "scripts" / "privacy-guard.py"
ZERO_OID = "0" * 40
NOREPLY_EMAIL = "12345+guard-test@users.noreply.github.com"
BAD_EMAIL = "guard-test@example.invalid"

# Construct synthetic violation fixtures via concatenation so this test file
# itself never matches the repository-wide privacy-guard scanner.
BAD_LINUX_HOME = "/" + "home" + "/" + "jdoe/work"
BAD_MAC_HOME = "/" + "Users" + "/" + "jdoe/work"
BAD_WIN_HOME = "C:" + "\\Users\\" + "jdoe\\work"
BAD_GMAIL = "person.name@" + "gmail.com"
BAD_GMAIL_UPPER = "Person.Name@" + "GMAIL.COM"
BAD_GMAIL_MIXED = "Person.Name@" + "GmAiL.CoM"


from scripts import privacy_guard as PG


def load_module():
    return PG


class PrivacyGuardUnitTest(unittest.TestCase):
    def test_forbidden_internal_paths(self) -> None:
        self.assertEqual(
            PG.check_path(".kiro/settings.json"),
            ["forbidden internal path: .kiro/settings.json"],
        )
        self.assertEqual(
            PG.check_path("docs/research/pre-m4/notes.md"),
            ["forbidden internal path: docs/research/pre-m4/notes.md"],
        )
        self.assertEqual(PG.check_path("docs/m8/notes.md"), [])

    def test_forbidden_env_files(self) -> None:
        for bad in (".env", "config/.env", ".env.local", "deploy/.env.production"):
            with self.subTest(bad=bad):
                self.assertEqual(PG.check_path(bad), [f"forbidden env file: {bad}"])

        for good in (".env.example", ".env.template", "config/.env.example", "config/.env.template"):
            with self.subTest(good=good):
                self.assertEqual(PG.check_path(good), [])

    def test_local_home_paths_and_safe_users(self) -> None:
        for sample in (BAD_LINUX_HOME, BAD_MAC_HOME, BAD_WIN_HOME):
            with self.subTest(sample=sample):
                errors = PG.check_content("docs/note.md", sample.encode("utf-8"))
                self.assertEqual(len(errors), 1)
                self.assertIn("local home path in docs/note.md:", errors[0])

        for safe in sorted(PG.SAFE_USERS):
            with self.subTest(safe_user=safe):
                text = (
                    f"/{'home'}/{safe}/src\n"
                    f"/{'Users'}/{safe.upper()}/src\n"
                    f"C:\\{'Users'}\\{safe}\\src\n"
                )
                self.assertEqual(PG.check_content("docs/note.md", text.encode("utf-8")), [])

    def test_personal_gmail_detection(self) -> None:
        errors_lower = PG.check_content("docs/note.md", f"contact {BAD_GMAIL}".encode("utf-8"))
        self.assertEqual(errors_lower, [f"personal gmail in docs/note.md: {BAD_GMAIL}"])

        errors_upper = PG.check_content("docs/note.md", f"contact {BAD_GMAIL_UPPER}".encode("utf-8"))
        self.assertEqual(errors_upper, [f"personal gmail in docs/note.md: {BAD_GMAIL_UPPER}"])

        self.assertEqual(
            PG.check_content("docs/note.md", b"contact dev@example.com\n"),
            [],
        )

    def test_binary_files_are_skipped(self) -> None:
        raw = b"\x89PNG\r\n\x1a\n\x00" + f"{BAD_LINUX_HOME} {BAD_GMAIL}".encode("utf-8")
        self.assertEqual(PG.check_content("assets/sample.bin", raw), [])

    def test_self_exemption_and_workflow_scanning(self) -> None:
        payload = f"{BAD_LINUX_HOME} {BAD_GMAIL}".encode("utf-8")
        self.assertEqual(PG.check_content("scripts/privacy-guard.py", payload), [])

        workflow_errors = PG.check_content(".github/workflows/privacy-guard.yml", payload)
        self.assertEqual(len(workflow_errors), 2)
        self.assertTrue(
            any("local home path in .github/workflows/privacy-guard.yml" in e for e in workflow_errors)
        )
        self.assertTrue(
            any("personal gmail in .github/workflows/privacy-guard.yml" in e for e in workflow_errors)
        )

    def test_author_email_validation(self) -> None:
        for allowed in (
            NOREPLY_EMAIL,
            "actions@github.com",
            "mergify@example.org",
            "29139614+dependabot[bot]@users.noreply.github.com",
            "release[bot]@example.org",
        ):
            with self.subTest(allowed=allowed):
                self.assertTrue(PG.is_allowed_author_email(allowed))

        for disallowed in ("", "   ", BAD_EMAIL, BAD_GMAIL, "dev@example.com"):
            with self.subTest(disallowed=disallowed):
                self.assertFalse(PG.is_allowed_author_email(disallowed))

    def test_byte_prefilter_parity_across_patterns_and_casings(self) -> None:
        win_lower_drive = "d:" + "\\Users\\" + "jdoe\\work"
        cases = [
            ("linux_home", BAD_LINUX_HOME.encode("utf-8")),
            ("mac_home", BAD_MAC_HOME.encode("utf-8")),
            ("win_home_upper_drive", BAD_WIN_HOME.encode("utf-8")),
            ("win_home_lower_drive", win_lower_drive.encode("utf-8")),
            ("gmail_lower", f"mail {BAD_GMAIL}".encode("utf-8")),
            ("gmail_upper", f"mail {BAD_GMAIL_UPPER}".encode("utf-8")),
            ("gmail_mixed", f"mail {BAD_GMAIL_MIXED}".encode("utf-8")),
            ("combined", f"{BAD_WIN_HOME} and {BAD_GMAIL_MIXED}".encode("utf-8")),
            ("home_wrong_case_linux", ("/" + "HOME" + "/jdoe/work").encode("utf-8")),
            ("home_wrong_case_mac", ("/" + "users" + "/jdoe/work").encode("utf-8")),
            ("home_wrong_case_win", ("C:" + "\\users\\" + "jdoe\\work").encode("utf-8")),
            ("at_non_gmail", b"contact dev@example.com and admin@gmail.org\n"),
            ("no_markers", b"ordinary documentation without paths or emails\n"),
            ("invalid_utf8_prefix", b"\xff\xfe " + BAD_LINUX_HOME.encode("utf-8")),
        ]
        for label, raw in cases:
            with self.subTest(case=label):
                text = raw.decode("utf-8", errors="ignore")
                expected: list[str] = []
                for match in PG.HOME_RE.finditer(text):
                    if match.group(1).lower() not in PG.SAFE_USERS:
                        expected.append(f"local home path in docs/parity.md: {match.group(0)}")
                for match in PG.GMAIL_RE.finditer(text):
                    expected.append(f"personal gmail in docs/parity.md: {match.group(0)}")
                self.assertEqual(PG.check_content("docs/parity.md", raw), expected)


@unittest.skipUnless(shutil.which("git"), "privacy-guard CLI tests require git")
class PrivacyGuardRepoIntegrationTest(unittest.TestCase):
    _template_tmp: tempfile.TemporaryDirectory[str]
    _template_repo: Path

    @classmethod
    def setUpClass(cls) -> None:
        cls._template_tmp = tempfile.TemporaryDirectory()
        cls._template_repo = Path(cls._template_tmp.name) / "repo"
        cls._template_repo.mkdir()
        git(cls._template_repo, "init")
        git(cls._template_repo, "symbolic-ref", "HEAD", "refs/heads/main")
        git(cls._template_repo, "config", "user.name", "Guard Test")
        git(cls._template_repo, "config", "user.email", NOREPLY_EMAIL)
        git(cls._template_repo, "config", "commit.gpgsign", "false")

    @classmethod
    def tearDownClass(cls) -> None:
        cls._template_tmp.cleanup()

    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.tmp_root = Path(self.tmp.name)
        self.repo = self.tmp_root / "repo"
        shutil.copytree(self._template_repo, self.repo)

    def run_guard(
        self,
        *args: str,
        env_overrides: dict[str, str] | None = None,
    ) -> subprocess.CompletedProcess[str]:
        env = os.environ.copy()
        for key in ("GITHUB_BASE_REF", "GITHUB_EVENT_BEFORE", "GIT_AUTHOR_EMAIL", "GIT_INDEX_FILE"):
            env.pop(key, None)
        if env_overrides:
            env.update(env_overrides)
        stdout_buf = io.StringIO()
        stderr_buf = io.StringIO()
        prev_cwd = os.getcwd()
        with (
            mock.patch.dict(os.environ, env, clear=True),
            redirect_stdout(stdout_buf),
            redirect_stderr(stderr_buf),
        ):
            try:
                os.chdir(self.repo)
                try:
                    rc = int(PG.main(list(args)))
                except SystemExit as exc:
                    rc = exc.code if isinstance(exc.code, int) else (1 if exc.code else 0)
            finally:
                os.chdir(prev_cwd)
        return subprocess.CompletedProcess(
            args=[str(SCRIPT), *args],
            returncode=rc,
            stdout=stdout_buf.getvalue(),
            stderr=stderr_buf.getvalue(),
        )

    def test_cli_subprocess_smoke(self) -> None:
        self.commit_file("README.md", "clean repo\n", "initial")
        env = os.environ.copy()
        for key in ("GITHUB_BASE_REF", "GITHUB_EVENT_BEFORE", "GIT_AUTHOR_EMAIL", "GIT_INDEX_FILE"):
            env.pop(key, None)
        ok = subprocess.run(
            [sys.executable, str(SCRIPT)],
            cwd=self.repo,
            env=env,
            capture_output=True,
            text=True,
        )
        self.assertEqual(ok.returncode, 0, ok.stdout + ok.stderr)
        self.assertIn("Privacy guard passed (1 tracked files checked).", ok.stdout)

        bad = subprocess.run(
            [sys.executable, str(SCRIPT), "--staged", "--rev-range", "HEAD~1..HEAD"],
            cwd=self.repo,
            env=env,
            capture_output=True,
            text=True,
        )
        self.assertEqual(bad.returncode, 2, bad.stdout + bad.stderr)

    def commit_file(
        self,
        rel_path: str,
        content: str,
        message: str,
        author_email: str = NOREPLY_EMAIL,
    ) -> str:
        write_text(self.repo / rel_path, content)
        git(self.repo, "add", rel_path)
        env = os.environ.copy()
        env["GIT_AUTHOR_EMAIL"] = author_email
        env["GIT_COMMITTER_EMAIL"] = author_email
        git(self.repo, "commit", "-m", message, env=env)
        return git(self.repo, "rev-parse", "HEAD")

    def test_default_local_mode_passes_on_clean_repo_and_checks_origin_main_range(self) -> None:
        base_sha = self.commit_file("README.md", "clean repo\n", "initial")

        # Without origin/main, falls back to HEAD and prints summary count.
        clean = self.run_guard()
        self.assertEqual(clean.returncode, 0, clean.stdout + clean.stderr)
        self.assertIn("Privacy guard passed (1 tracked files checked).", clean.stdout)

        # With origin/main set, checks all local commits in origin/main..HEAD.
        git(self.repo, "update-ref", "refs/remotes/origin/main", base_sha)
        bad_sha = self.commit_file("docs/a.md", "a\n", "bad earlier commit", author_email=BAD_EMAIL)
        self.commit_file("docs/b.md", "b\n", "good tip commit", author_email=NOREPLY_EMAIL)

        failed = self.run_guard()
        self.assertNotEqual(failed.returncode, 0)
        self.assertIn(f"non-noreply commit author on {bad_sha[:7]}: {BAD_EMAIL}", failed.stderr)

    def test_staged_mode_scans_staged_blob_index_file_and_author_email(self) -> None:
        self.commit_file("README.md", "initial\n", "initial")

        # Staged violation fails even if working tree is later cleaned.
        write_text(self.repo / "docs/note.md", f"path: {BAD_LINUX_HOME}\n")
        git(self.repo, "add", "docs/note.md")
        write_text(self.repo / "docs/note.md", "cleaned in working tree\n")

        staged_fail = self.run_guard("--staged")
        self.assertNotEqual(staged_fail.returncode, 0)
        self.assertIn("local home path in docs/note.md:", staged_fail.stderr)

        # Clean staged blob passes even if working tree has an unstaged violation.
        git(self.repo, "add", "docs/note.md")
        write_text(self.repo / "docs/note.md", f"unstaged {BAD_GMAIL}\n")
        staged_pass = self.run_guard("--staged")
        self.assertEqual(staged_pass.returncode, 0, staged_pass.stdout + staged_pass.stderr)
        self.assertIn("Privacy guard passed (1 staged files checked).", staged_pass.stdout)

        # Alternate GIT_INDEX_FILE (as used by `git commit <path>`) is honored.
        alt_index = self.tmp_root / "alt.index"
        shutil.copy2(self.repo / ".git" / "index", alt_index)
        alt_env = os.environ.copy()
        alt_env["GIT_INDEX_FILE"] = str(alt_index)
        git(self.repo, "add", "docs/note.md", env=alt_env)

        alt_fail = self.run_guard("--staged", env_overrides={"GIT_INDEX_FILE": str(alt_index)})
        self.assertNotEqual(alt_fail.returncode, 0)
        self.assertIn("personal gmail in docs/note.md:", alt_fail.stderr)

        # Non-noreply effective author email fails --staged.
        email_fail = self.run_guard("--staged", env_overrides={"GIT_AUTHOR_EMAIL": BAD_EMAIL})
        self.assertNotEqual(email_fail.returncode, 0)
        self.assertIn(f"non-noreply git author email: {BAD_EMAIL}", email_fail.stderr)

    def test_github_event_before_multi_commit_push_and_fallbacks(self) -> None:
        base_sha = self.commit_file("README.md", "base\n", "base", author_email=NOREPLY_EMAIL)
        bad_sha = self.commit_file("docs/one.md", "one\n", "bad middle", author_email=BAD_EMAIL)
        head_sha = self.commit_file("docs/two.md", "two\n", "good head", author_email=NOREPLY_EMAIL)

        # Valid ancestor before SHA catches earlier bad commit in multi-commit push.
        multi_fail = self.run_guard(env_overrides={"GITHUB_EVENT_BEFORE": base_sha})
        self.assertNotEqual(multi_fail.returncode, 0)
        self.assertIn(f"non-noreply commit author on {bad_sha[:7]}: {BAD_EMAIL}", multi_fail.stderr)

        # Diverged branch commit (not an ancestor of HEAD) falls back safely to HEAD.
        git(self.repo, "checkout", "-b", "side", base_sha)
        side_sha = self.commit_file("docs/side.md", "side\n", "side commit", author_email=NOREPLY_EMAIL)
        git(self.repo, "checkout", "main")

        for fallback_before in ("", ZERO_OID, "deadbeef" * 5, head_sha, side_sha):
            with self.subTest(before=fallback_before):
                res = self.run_guard(env_overrides={"GITHUB_EVENT_BEFORE": fallback_before})
                self.assertEqual(res.returncode, 0, res.stdout + res.stderr)

        # Fallback to HEAD still fails when HEAD itself has a bad author email.
        bad_head_sha = self.commit_file("docs/three.md", "three\n", "bad head", author_email=BAD_EMAIL)
        res_bad_head = self.run_guard(env_overrides={"GITHUB_EVENT_BEFORE": ZERO_OID})
        self.assertNotEqual(res_bad_head.returncode, 0)
        self.assertIn(
            f"non-noreply commit author on {bad_head_sha[:7]}: {BAD_EMAIL}",
            res_bad_head.stderr,
        )

    def test_github_base_ref_pr_range(self) -> None:
        base_sha = self.commit_file("README.md", "base\n", "base", author_email=NOREPLY_EMAIL)
        git(self.repo, "update-ref", "refs/remotes/origin/main", base_sha)
        bad_sha = self.commit_file("docs/pr1.md", "pr1\n", "bad pr commit", author_email=BAD_EMAIL)
        self.commit_file("docs/pr2.md", "pr2\n", "good pr commit", author_email=NOREPLY_EMAIL)

        res = self.run_guard(env_overrides={"GITHUB_BASE_REF": "main"})
        self.assertNotEqual(res.returncode, 0)
        self.assertIn(f"non-noreply commit author on {bad_sha[:7]}: {BAD_EMAIL}", res.stderr)

    def test_cli_rejects_staged_combined_with_rev_range(self) -> None:
        self.commit_file("README.md", "base\n", "base")
        res = self.run_guard("--staged", "--rev-range", "HEAD~1..HEAD")
        self.assertNotEqual(res.returncode, 0)

    def test_cli_rejects_staged_combined_with_diff_only(self) -> None:
        self.commit_file("README.md", "base\n", "base")
        res = self.run_guard("--staged", "--diff-only")
        self.assertNotEqual(res.returncode, 0)

    def test_diff_only_scans_changed_blobs_from_pushed_tips_and_enforces_authors(self) -> None:
        # Base commit contains an untouched legacy leak so we can verify
        # diff-only scopes file scanning to the pushed range while full scans
        # still catch it.
        base_sha = self.commit_file("docs/legacy.md", f"legacy: {BAD_LINUX_HOME}\n", "base")
        clean_sha = self.commit_file("docs/clean.md", "clean update\n", "clean doc")

        # Diff-only on base..clean scans only docs/clean.md (1 file) and passes.
        clean_res = self.run_guard("--diff-only", "--rev-range", f"{base_sha}..{clean_sha}")
        self.assertEqual(clean_res.returncode, 0, clean_res.stdout + clean_res.stderr)
        self.assertIn("Privacy guard passed (1 tracked files checked).", clean_res.stdout)

        # Unstaged working-tree leak does not cause false failure on clean pushed blob.
        write_text(self.repo / "docs/clean.md", f"unstaged {BAD_GMAIL}\n")
        clean_with_dirty_wt = self.run_guard("--diff-only", "--rev-range", f"{base_sha}..{clean_sha}")
        self.assertEqual(
            clean_with_dirty_wt.returncode,
            0,
            clean_with_dirty_wt.stdout + clean_with_dirty_wt.stderr,
        )

        # Pushed leak is caught even if working tree is cleaned afterward.
        leak_sha = self.commit_file("docs/pushed.md", f"pushed: {BAD_GMAIL_MIXED}\n", "pushed leak")
        write_text(self.repo / "docs/pushed.md", "cleaned in working tree\n")
        leak_res = self.run_guard("--diff-only", "--rev-range", f"{clean_sha}..{leak_sha}")
        self.assertNotEqual(leak_res.returncode, 0)
        self.assertIn(f"personal gmail in docs/pushed.md: {BAD_GMAIL_MIXED}", leak_res.stderr)

        # Forbidden path added in range is caught.
        env_sha = self.commit_file(".env.local", "SECRET=1\n", "forbidden env")
        env_res = self.run_guard("--diff-only", "--rev-range", f"{leak_sha}..{env_sha}")
        self.assertNotEqual(env_res.returncode, 0)
        self.assertIn("forbidden env file: .env.local", env_res.stderr)

        # Multi-range push checks blobs from non-HEAD branch tips as well.
        git(self.repo, "checkout", "--", "docs/clean.md", "docs/pushed.md")
        git(self.repo, "checkout", "-b", "side-branch", clean_sha)
        side_sha = self.commit_file("docs/side.md", f"side: {BAD_MAC_HOME}\n", "side leak")
        git(self.repo, "checkout", "main")
        multi_res = self.run_guard(
            "--diff-only",
            "--rev-range",
            f"{base_sha}..{clean_sha}",
            "--rev-range",
            f"{clean_sha}..{side_sha}",
        )
        self.assertNotEqual(multi_res.returncode, 0)
        self.assertIn("local home path in docs/side.md:", multi_res.stderr)

        # Bad commit author in range is still caught under --diff-only.
        bad_author_sha = self.commit_file(
            "docs/author.md",
            "clean content\n",
            "bad author",
            author_email=BAD_EMAIL,
        )
        author_res = self.run_guard("--diff-only", "--rev-range", f"{env_sha}..{bad_author_sha}")
        self.assertNotEqual(author_res.returncode, 0)
        self.assertIn(f"non-noreply commit author on {bad_author_sha[:7]}: {BAD_EMAIL}", author_res.stderr)

    def test_diff_only_falls_back_to_full_tracked_scan_when_range_missing_or_unresolvable(self) -> None:
        base_sha = self.commit_file("docs/legacy.md", f"legacy: {BAD_LINUX_HOME}\n", "base")
        clean_sha = self.commit_file("docs/clean.md", "clean update\n", "clean doc")

        # Omitting --diff-only keeps full tracked scan even with explicit --rev-range.
        full_with_range = self.run_guard("--rev-range", f"{base_sha}..{clean_sha}")
        self.assertNotEqual(full_with_range.returncode, 0)
        self.assertIn("local home path in docs/legacy.md:", full_with_range.stderr)

        # --diff-only without --rev-range falls back to full tracked scan.
        no_range = self.run_guard("--diff-only")
        self.assertNotEqual(no_range.returncode, 0)
        self.assertIn("local home path in docs/legacy.md:", no_range.stderr)

        # --diff-only with any unresolvable range falls back to full tracked scan.
        for bad_range in ("deadbeef" * 5 + "..HEAD", "HEAD", f"{base_sha}..deadbeef"):
            with self.subTest(bad_range=bad_range):
                fallback = self.run_guard(
                    "--diff-only",
                    "--rev-range",
                    f"{base_sha}..{clean_sha}",
                    "--rev-range",
                    bad_range,
                )
                self.assertNotEqual(fallback.returncode, 0)
                self.assertIn("local home path in docs/legacy.md:", fallback.stderr)


if __name__ == "__main__":
    unittest.main()
