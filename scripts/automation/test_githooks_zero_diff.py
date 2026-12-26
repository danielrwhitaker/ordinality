"""Regression tests for zero-diff fast-path behavior in .githooks/pre-push."""

from __future__ import annotations

import shutil
import subprocess
import sys
import unittest
from pathlib import Path

try:
    from scripts.automation.githooks_test_support import (
        BAD_EMAIL,
        GitHooksTestBase,
        ZERO_OID,
        git,
        shell_path,
        write_executable,
        write_text,
    )
except ModuleNotFoundError:
    from githooks_test_support import (
        BAD_EMAIL,
        GitHooksTestBase,
        ZERO_OID,
        git,
        shell_path,
        write_executable,
        write_text,
    )


class PrePushZeroDiffTest(GitHooksTestBase):

    def test_pre_push_fast_paths_zero_diff_empty_commit_multi_ref_and_fail_open(self):
        self.init_hook_repo(real_privacy_guard=True, real_naming_guard=True, real_action_pins=True, real_m8_lab=True)
        write_executable(self.repo / "scripts" / "check.sh", "#!/usr/bin/env bash\nprintf '%s\\n' \"$*\" > \"$HOOK_TEST_CHECK_LOG\"\n")
        write_text(self.repo / "crates" / "pqvcs-server-ops" / "Cargo.toml", '[package]\nname = "pqvcs-server-ops"\nversion = "0.1.0"\nedition = "2024"\n')
        write_text(self.repo / "crates" / "pqvcs-server-ops" / "src" / "lib.rs", "pub fn base() -> u32 { 1 }\n")
        git(self.repo, "add", "scripts/check.sh", "crates/pqvcs-server-ops/Cargo.toml", "crates/pqvcs-server-ops/src/lib.rs")
        git(self.repo, "commit", "-m", "add crate and check arg recorder")
        base_sha = git(self.repo, "rev-parse", "HEAD")
        bin_dir = self.tmp_root / "zerodiff_bin"
        bin_dir.mkdir()
        write_executable(bin_dir / "pwsh", "#!/bin/sh\nprintf '%s\\n' \"$*\" > \"$HOOK_TEST_CHECK_LOG\"\nexit 0\n")
        check_log = self.tmp_root / "check.log"
        env = self.hook_env(bin_dir, HOOK_TEST_CHECK_LOG=check_log)
        missing_sha = "f" * 40
        for name, line in (
            ("unresolvable_base", f"refs/tags/v0.1.0 {base_sha} refs/tags/v0.1.0 {ZERO_OID}\n"),
            ("missing_local", f"refs/heads/main {missing_sha} refs/heads/main {base_sha}\n"),
            ("missing_remote", f"refs/heads/main {base_sha} refs/heads/main {missing_sha}\n"),
            ("empty_stdin", ""),
        ):
            with self.subTest(fail_open=name):
                check_log.unlink(missing_ok=True)
                res = self.run_hook(".githooks/pre-push", env, line, "origin")
                self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
                self.assertIn("automation unit tests", res.stdout)
                self.assertIn("--workspace", check_log.read_text(encoding="utf-8"))
        # Verified zero-diff tag, annotated tag, new branch, and backward force-push fast-path cleanly.
        git(self.repo, "update-ref", "refs/remotes/origin/main", base_sha)
        git(self.repo, "tag", "v0.1.0-light", base_sha)
        git(self.repo, "tag", "-a", "v0.1.0-annot", "-m", "release", base_sha)
        annot_sha = git(self.repo, "rev-parse", "refs/tags/v0.1.0-annot")
        git(self.repo, "branch", "mirror-main", base_sha)
        git(self.repo, "checkout", "-b", "rewind-branch", base_sha)
        write_text(self.repo / "docs" / "temp.md", "temp\n")
        git(self.repo, "add", "docs/temp.md")
        git(self.repo, "commit", "-m", "commit to rewind")
        ahead_sha = git(self.repo, "rev-parse", "HEAD")
        git(self.repo, "checkout", "main")
        for name, line in (
            ("lightweight_tag", f"refs/tags/v0.1.0-light {base_sha} refs/tags/v0.1.0-light {ZERO_OID}\n"),
            ("annotated_tag", f"refs/tags/v0.1.0-annot {annot_sha} refs/tags/v0.1.0-annot {ZERO_OID}\n"),
            ("new_branch", f"refs/heads/mirror-main {base_sha} refs/heads/mirror-main {ZERO_OID}\n"),
            ("rewind_ancestor", f"refs/heads/rewind-branch {base_sha} refs/heads/rewind-branch {ahead_sha}\n"),
        ):
            with self.subTest(fast_path=name):
                check_log.unlink(missing_ok=True)
                res = self.run_hook(".githooks/pre-push", env, line, "origin")
                self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
                self.assertIn("no new commits or file changes in pushed refs; skipping checks", res.stdout)
                for skipped in ("privacy and hygiene guard", "naming hygiene guard", "GitHub Actions SHA pinning", "automation unit tests", "M8 lab unit tests"):
                    self.assertNotIn(skipped, res.stdout)
                self.assertFalse(check_log.exists())
        # Empty commit runs privacy/naming guards without failing open to Cargo or automation checks.
        git(self.repo, "checkout", "-b", "empty-clean", base_sha)
        git(self.repo, "commit", "--allow-empty", "-m", "clean empty")
        empty_sha = git(self.repo, "rev-parse", "HEAD")
        res_clean = self.run_hook(".githooks/pre-push", env, f"refs/heads/empty-clean {empty_sha} refs/heads/empty-clean {ZERO_OID}\n", "origin")
        self.assertEqual(res_clean.returncode, 0, res_clean.stdout + res_clean.stderr)
        self.assertIn("privacy and hygiene guard", res_clean.stdout)
        self.assertIn("naming hygiene guard", res_clean.stdout)
        self.assertIn("skipping remaining checks", res_clean.stdout)
        self.assertNotIn("automation unit tests", res_clean.stdout)
        self.assertFalse(check_log.exists())
        git(self.repo, "checkout", "-b", "empty-bad", base_sha)
        bad_env = dict(env, GIT_AUTHOR_EMAIL=BAD_EMAIL, GIT_COMMITTER_EMAIL=BAD_EMAIL)
        subprocess.run(["git", "-C", str(self.repo), "commit", "--allow-empty", "-m", "bad email"], check=True, capture_output=True, env=bad_env)
        bad_sha = git(self.repo, "rev-parse", "HEAD")
        res_bad = self.run_hook(".githooks/pre-push", env, f"refs/heads/empty-bad {bad_sha} refs/heads/empty-bad {ZERO_OID}\n", "origin")
        self.assertNotEqual(res_bad.returncode, 0)
        self.assertIn("FAILED [pre-push]: privacy and hygiene guard", res_bad.stderr)
        self.assertIn(BAD_EMAIL, res_bad.stderr)
        # Multi-ref push with zero-diff tag + Rust branch stays targeted (no --workspace fail-open).
        git(self.repo, "checkout", "-b", "rust-branch", base_sha)
        write_text(self.repo / "crates" / "pqvcs-server-ops" / "src" / "lib.rs", "pub fn base() -> u32 { 2 }\n")
        git(self.repo, "add", "crates/pqvcs-server-ops/src/lib.rs")
        git(self.repo, "commit", "-m", "update crate")
        rust_sha = git(self.repo, "rev-parse", "HEAD")
        multi = self.run_hook(".githooks/pre-push", env, f"refs/tags/v0.1.0-light {base_sha} refs/tags/v0.1.0-light {ZERO_OID}\nrefs/heads/rust-branch {rust_sha} refs/heads/rust-branch {base_sha}\n", "origin")
        self.assertEqual(multi.returncode, 0, multi.stdout + multi.stderr)
        self.assertNotIn("automation unit tests", multi.stdout)
        self.assertIn("--package pqvcs-server-ops", check_log.read_text(encoding="utf-8"))
        self.assertNotIn("--workspace", check_log.read_text(encoding="utf-8"))
        # Non-zero git diff exit code fails open instead of fast-pathing.
        diff_fail_bin = self.tmp_root / "diff_fail_bin"
        diff_fail_bin.mkdir()
        write_executable(diff_fail_bin / "pwsh", "#!/bin/sh\nprintf '%s\\n' \"$*\" > \"$HOOK_TEST_CHECK_LOG\"\nexit 0\n")
        write_executable(diff_fail_bin / "git", f"#!/bin/sh\n[ \"${{1:-}}\" = \"diff\" ] && [ \"${{2:-}}\" = \"--name-only\" ] && exit 2\nexec \"{shell_path(shutil.which('git'))}\" \"$@\"\n")
        check_log.unlink(missing_ok=True)
        res_err = self.run_hook(".githooks/pre-push", self.hook_env(diff_fail_bin, HOOK_TEST_CHECK_LOG=check_log), f"refs/tags/v0.1.0-light {base_sha} refs/tags/v0.1.0-light {ZERO_OID}\n", "origin")
        self.assertEqual(res_err.returncode, 0, res_err.stdout + res_err.stderr)
        self.assertIn("automation unit tests", res_err.stdout)
        self.assertIn("--workspace", check_log.read_text(encoding="utf-8"))
