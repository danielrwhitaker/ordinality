import shutil

try:
    from scripts.automation.githooks_test_support import git, shell_path, write_executable, write_text
except ModuleNotFoundError:
    from githooks_test_support import git, shell_path, write_executable, write_text

PINNED_SHA = "a" * 40


class ParallelPreCommitHooksMixin:
    def test_pre_commit_concurrent_hygiene_guards_deterministic_output_and_failure_propagation(self):
        self.init_hook_repo(cargo_env_fails=True)
        bin_dir = self.make_cargo_stubs()
        cargo_log = self.tmp_root / "cargo.log"
        custom_tmp = self.tmp_root / "hook_tmp"
        custom_tmp.mkdir()
        index_log = self.tmp_root / "hygiene-index.log"

        write_text(self.repo / "docs" / "concurrent.md", "clean doc\n")
        git(self.repo, "add", "docs/concurrent.md")

        # Stub both guards to verify deterministic ordering, GIT_INDEX_FILE preservation,
        # exact exit code propagation, and temp-dir cleanup.
        write_text(
            self.repo / "scripts" / "privacy-guard.py",
            "import os, sys, time\n"
            "time.sleep(0.05)\n"
            "if os.environ.get('HOOK_TEST_INDEX_LOG'):\n"
            "    with open(os.environ['HOOK_TEST_INDEX_LOG'], 'a', encoding='utf-8') as h:\n"
            "        h.write('privacy:' + os.environ.get('GIT_INDEX_FILE', '') + '\\n')\n"
            "print('privacy-stdout')\n"
            "rc = int(os.environ.get('HOOK_TEST_PRIVACY_RC', '0'))\n"
            "if rc != 0:\n"
            "    print('privacy-stderr-fail', file=sys.stderr)\n"
            "sys.exit(rc)\n",
        )
        write_text(
            self.repo / "scripts" / "naming-guard.py",
            "import os, sys\n"
            "if os.environ.get('HOOK_TEST_INDEX_LOG'):\n"
            "    with open(os.environ['HOOK_TEST_INDEX_LOG'], 'a', encoding='utf-8') as h:\n"
            "        h.write('naming:' + os.environ.get('GIT_INDEX_FILE', '') + '\\n')\n"
            "print('naming-stdout')\n"
            "rc = int(os.environ.get('HOOK_TEST_NAMING_RC', '0'))\n"
            "if rc != 0:\n"
            "    print('naming-stderr-fail', file=sys.stderr)\n"
            "sys.exit(rc)\n",
        )

        alt_index = self.tmp_root / "concurrent.index"
        shutil.copy2(self.repo / ".git" / "index", alt_index)

        def run_case(privacy_rc, naming_rc):
            if index_log.exists():
                index_log.unlink()
            env = self.hook_env(
                bin_dir,
                HOOK_TEST_CARGO_LOG=cargo_log,
                HOOK_TEST_INDEX_LOG=index_log,
                TMPDIR=custom_tmp,
                RUNNER_TEMP=custom_tmp,
                GIT_INDEX_FILE=alt_index,
            )
            env["HOOK_TEST_PRIVACY_RC"] = str(privacy_rc)
            env["HOOK_TEST_NAMING_RC"] = str(naming_rc)
            return self.run_hook(".githooks/pre-commit", env)

        # 1. Both pass: deterministic stdout order even though privacy sleeps longer,
        # GIT_INDEX_FILE preserved for both, and temp dir cleaned up via trap.
        ok = run_case(0, 0)
        self.assertEqual(ok.returncode, 0, ok.stdout + ok.stderr)
        self.assertLess(
            ok.stdout.index("==> [pre-commit] privacy and hygiene guard"),
            ok.stdout.index("==> [pre-commit] naming hygiene guard"),
        )
        self.assertLess(
            ok.stdout.index("privacy-stdout"),
            ok.stdout.index("naming-stdout"),
        )
        logged_indices = set(index_log.read_text(encoding="utf-8").splitlines())
        self.assertEqual(
            logged_indices,
            {f"privacy:{shell_path(alt_index)}", f"naming:{shell_path(alt_index)}"},
        )
        self.assertEqual(list(custom_tmp.glob("ord-pre-commit-*")), [])

        # 2. Only privacy fails -> exact exit code propagated, deterministic output, temp cleaned.
        priv_fail = run_case(7, 0)
        self.assertEqual(priv_fail.returncode, 7, priv_fail.stdout + priv_fail.stderr)
        self.assertIn("privacy-stderr-fail", priv_fail.stderr)
        self.assertIn("FAILED [pre-commit]: privacy and hygiene guard", priv_fail.stderr)
        self.assertNotIn("FAILED [pre-commit]: naming hygiene guard", priv_fail.stderr)
        self.assertIn("==> [pre-commit] naming hygiene guard", priv_fail.stdout)
        self.assertEqual(list(custom_tmp.glob("ord-pre-commit-*")), [])

        # 3. Only naming fails -> exact exit code propagated, deterministic output, temp cleaned.
        name_fail = run_case(0, 9)
        self.assertEqual(name_fail.returncode, 9, name_fail.stdout + name_fail.stderr)
        self.assertIn("naming-stderr-fail", name_fail.stderr)
        self.assertIn("FAILED [pre-commit]: naming hygiene guard", name_fail.stderr)
        self.assertNotIn("FAILED [pre-commit]: privacy and hygiene guard", name_fail.stderr)
        self.assertIn("==> [pre-commit] privacy and hygiene guard", name_fail.stdout)
        self.assertEqual(list(custom_tmp.glob("ord-pre-commit-*")), [])

        # 4. Both fail -> both failure diagnostics emitted in deterministic order.
        both_fail = run_case(5, 6)
        self.assertEqual(both_fail.returncode, 5, both_fail.stdout + both_fail.stderr)
        self.assertLess(
            both_fail.stderr.index("FAILED [pre-commit]: privacy and hygiene guard"),
            both_fail.stderr.index("FAILED [pre-commit]: naming hygiene guard"),
        )
        self.assertEqual(list(custom_tmp.glob("ord-pre-commit-*")), [])
        self.assertFalse(cargo_log.exists())

    def test_pre_commit_runs_multiple_enabled_python_checks_concurrently(self):
        self.init_hook_repo(
            cargo_env_fails=True,
            real_action_pins=True,
            real_automation_runner=True,
            real_m8_lab=True,
        )
        bin_dir = self.make_cargo_stubs()
        cargo_log = self.tmp_root / "cargo.log"
        custom_tmp = self.tmp_root / "multi_py_tmp"
        custom_tmp.mkdir()
        env = self.hook_env(
            bin_dir,
            HOOK_TEST_CARGO_LOG=cargo_log,
            TMPDIR=custom_tmp,
            RUNNER_TEMP=custom_tmp,
        )

        # Stage changes enabling action_pins, automation, and m8_lab simultaneously.
        write_text(
            self.repo / ".github" / "workflows" / "sample.yml",
            f"name: sample-multi\njobs:\n  t:\n    steps:\n      - uses: actions/checkout@{PINNED_SHA}\n",
        )
        write_text(
            self.repo / "scripts" / "automation" / "test_sample.py",
            "import unittest\n\n\nclass SampleTest(unittest.TestCase):\n    def test_ok(self):\n        self.assertEqual(2 + 2, 4)\n",
        )
        write_text(
            self.repo / "scripts" / "m8-lab" / "test_sample.py",
            "import unittest\n\n\nclass SampleM8LabTest(unittest.TestCase):\n    def test_ok(self):\n        self.assertEqual(3 + 3, 6)\n",
        )
        git(
            self.repo,
            "add",
            ".github/workflows/sample.yml",
            "scripts/automation/test_sample.py",
            "scripts/m8-lab/test_sample.py",
        )

        passed = self.run_hook(".githooks/pre-commit", env)
        self.assertEqual(passed.returncode, 0, passed.stdout + passed.stderr)
        idx_pins = passed.stdout.index("==> [pre-commit] GitHub Actions SHA pinning")
        idx_auto = passed.stdout.index("==> [pre-commit] automation unit tests")
        idx_m8 = passed.stdout.index("==> [pre-commit] M8 lab unit tests")
        self.assertLess(idx_pins, idx_auto)
        self.assertLess(idx_auto, idx_m8)
        self.assertEqual(list(custom_tmp.glob("ord-pre-commit-*")), [])
        self.assertFalse(cargo_log.exists())

        # Break m8_lab while action_pins and automation remain green -> fails reliably.
        write_text(
            self.repo / "scripts" / "m8-lab" / "test_sample.py",
            "import unittest\n\n\nclass SampleM8LabTest(unittest.TestCase):\n    def test_broken(self):\n        self.assertEqual(1, 2)\n",
        )
        git(self.repo, "add", "scripts/m8-lab/test_sample.py")
        failed = self.run_hook(".githooks/pre-commit", env)
        self.assertNotEqual(failed.returncode, 0)
        self.assertIn("==> [pre-commit] GitHub Actions SHA pinning", failed.stdout)
        self.assertIn("==> [pre-commit] automation unit tests", failed.stdout)
        self.assertIn("==> [pre-commit] M8 lab unit tests", failed.stdout)
        self.assertIn("FAILED [pre-commit]: M8 lab unit tests", failed.stderr)
        self.assertEqual(list(custom_tmp.glob("ord-pre-commit-*")), [])
        self.assertFalse(cargo_log.exists())


class ParallelPrePushHooksMixin:
    def test_pre_push_concurrent_hygiene_guards_deterministic_output_and_failure_propagation(self):
        self.init_hook_repo(cargo_env_fails=True)
        bin_dir = self.make_cargo_stubs()
        cargo_log = self.tmp_root / "cargo.log"
        custom_tmp = self.tmp_root / "pre_push_hygiene_tmp"
        custom_tmp.mkdir()

        write_text(
            self.repo / "scripts" / "privacy-guard.py",
            "import os, sys, time\n"
            "time.sleep(0.05)\n"
            "print('privacy-push-stdout')\n"
            "rc = int(os.environ.get('HOOK_TEST_PRIVACY_RC', '0'))\n"
            "if rc != 0:\n"
            "    print('privacy-push-stderr-fail', file=sys.stderr)\n"
            "sys.exit(rc)\n",
        )
        write_text(
            self.repo / "scripts" / "naming-guard.py",
            "import os, sys\n"
            "print('naming-push-stdout')\n"
            "rc = int(os.environ.get('HOOK_TEST_NAMING_RC', '0'))\n"
            "if rc != 0:\n"
            "    print('naming-push-stderr-fail', file=sys.stderr)\n"
            "sys.exit(rc)\n",
        )
        git(self.repo, "add", "scripts/privacy-guard.py", "scripts/naming-guard.py")
        git(self.repo, "commit", "-m", "stub hygiene guards for pre-push")
        base_sha = git(self.repo, "rev-parse", "HEAD")

        git(self.repo, "commit", "--allow-empty", "-m", "empty commit for hygiene guard test")
        head_sha = git(self.repo, "rev-parse", "HEAD")

        stdin_text = f"refs/heads/main {head_sha} refs/heads/main {base_sha}\n"

        def run_case(privacy_rc, naming_rc):
            env = self.hook_env(
                bin_dir,
                HOOK_TEST_CARGO_LOG=cargo_log,
                TMPDIR=custom_tmp,
                RUNNER_TEMP=custom_tmp,
            )
            env["HOOK_TEST_PRIVACY_RC"] = str(privacy_rc)
            env["HOOK_TEST_NAMING_RC"] = str(naming_rc)
            return self.run_hook(".githooks/pre-push", env, stdin_text, "origin")

        ok = run_case(0, 0)
        self.assertEqual(ok.returncode, 0, ok.stdout + ok.stderr)
        self.assertLess(
            ok.stdout.index("==> [pre-push] privacy and hygiene guard"),
            ok.stdout.index("==> [pre-push] naming hygiene guard"),
        )
        self.assertLess(
            ok.stdout.index("privacy-push-stdout"),
            ok.stdout.index("naming-push-stdout"),
        )
        self.assertEqual(list(custom_tmp.glob("ord-pre-push-*")), [])

        priv_fail = run_case(7, 0)
        self.assertEqual(priv_fail.returncode, 7, priv_fail.stdout + priv_fail.stderr)
        self.assertIn("privacy-push-stderr-fail", priv_fail.stderr)
        self.assertIn("FAILED [pre-push]: privacy and hygiene guard", priv_fail.stderr)
        self.assertNotIn("FAILED [pre-push]: naming hygiene guard", priv_fail.stderr)
        self.assertIn("==> [pre-push] naming hygiene guard", priv_fail.stdout)
        self.assertEqual(list(custom_tmp.glob("ord-pre-push-*")), [])

        name_fail = run_case(0, 9)
        self.assertEqual(name_fail.returncode, 9, name_fail.stdout + name_fail.stderr)
        self.assertIn("naming-push-stderr-fail", name_fail.stderr)
        self.assertIn("FAILED [pre-push]: naming hygiene guard", name_fail.stderr)
        self.assertNotIn("FAILED [pre-push]: privacy and hygiene guard", name_fail.stderr)
        self.assertIn("==> [pre-push] privacy and hygiene guard", name_fail.stdout)
        self.assertEqual(list(custom_tmp.glob("ord-pre-push-*")), [])

        both_fail = run_case(5, 6)
        self.assertEqual(both_fail.returncode, 5, both_fail.stdout + both_fail.stderr)
        self.assertLess(
            both_fail.stderr.index("FAILED [pre-push]: privacy and hygiene guard"),
            both_fail.stderr.index("FAILED [pre-push]: naming hygiene guard"),
        )
        self.assertEqual(list(custom_tmp.glob("ord-pre-push-*")), [])
        self.assertFalse(cargo_log.exists())

    def test_pre_push_runs_docs_static_and_other_python_checks_concurrently(self):
        self.init_hook_repo(
            cargo_env_fails=True,
            real_action_pins=True,
            real_automation_runner=True,
            real_m8_lab=True,
        )
        bin_dir = self.make_cargo_stubs()
        cargo_log = self.tmp_root / "cargo.log"
        custom_tmp = self.tmp_root / "pre_push_multi_py_tmp"
        custom_tmp.mkdir()
        env = self.hook_env(
            bin_dir,
            HOOK_TEST_CARGO_LOG=cargo_log,
            TMPDIR=custom_tmp,
            RUNNER_TEMP=custom_tmp,
        )

        # Stub the 3 docs_static checks so we can verify deterministic flush order and failure propagation.
        write_text(
            self.repo / "scripts" / "test_doc_honesty.py",
            "import os, time, unittest\n\n\n"
            "class DocHonestyParallelStub(unittest.TestCase):\n"
            "    def test_ok(self):\n"
            "        time.sleep(0.05)\n"
            "        if os.environ.get('HOOK_FAIL_STEP') == 'doc_honesty':\n"
            "            self.fail('synthetic doc honesty failure')\n",
        )
        write_text(
            self.repo / "scripts" / "check-cli-docs-coverage.py",
            "import os, sys\n"
            "print('cli-docs-ok')\n"
            "if os.environ.get('HOOK_FAIL_STEP') == 'cli_docs':\n"
            "    print('synthetic cli docs failure', file=sys.stderr)\n"
            "    sys.exit(3)\n",
        )
        write_text(
            self.repo / "docs" / "prototypes" / "prototype_audit.py",
            "import os, sys\n"
            "print('prototype-audit-ok')\n"
            "if os.environ.get('HOOK_FAIL_STEP') == 'prototype_audit':\n"
            "    print('synthetic prototype audit failure', file=sys.stderr)\n"
            "    sys.exit(4)\n",
        )
        git(
            self.repo,
            "add",
            "scripts/test_doc_honesty.py",
            "scripts/check-cli-docs-coverage.py",
            "docs/prototypes/prototype_audit.py",
        )
        git(self.repo, "commit", "-m", "stub docs_static checks for parallel pre-push test")
        base_sha = git(self.repo, "rev-parse", "HEAD")

        # Commit changes triggering docs_static, action_pins, automation, and m8_lab together.
        write_text(self.repo / "docs" / "parallel_check.md", "# Parallel pre-push doc\n")
        write_text(
            self.repo / ".github" / "workflows" / "sample.yml",
            f"name: sample-multi\njobs:\n  t:\n    steps:\n      - uses: actions/checkout@{PINNED_SHA}\n",
        )
        write_text(
            self.repo / "scripts" / "automation" / "test_sample.py",
            "import unittest\n\n\nclass SampleTest(unittest.TestCase):\n    def test_ok(self):\n        self.assertEqual(2 + 2, 4)\n",
        )
        write_text(
            self.repo / "scripts" / "m8-lab" / "test_sample.py",
            "import unittest\n\n\nclass SampleM8LabTest(unittest.TestCase):\n    def test_ok(self):\n        self.assertEqual(3 + 3, 6)\n",
        )
        git(
            self.repo,
            "add",
            "docs/parallel_check.md",
            ".github/workflows/sample.yml",
            "scripts/automation/test_sample.py",
            "scripts/m8-lab/test_sample.py",
        )
        git(self.repo, "commit", "-m", "trigger docs_static + action_pins + automation + m8_lab")
        head_sha = git(self.repo, "rev-parse", "HEAD")
        stdin_text = f"refs/heads/main {head_sha} refs/heads/main {base_sha}\n"

        passed = self.run_hook(".githooks/pre-push", env, stdin_text, "origin")
        self.assertEqual(passed.returncode, 0, passed.stdout + passed.stderr)
        headers = [
            "==> [pre-push] documentation honesty check",
            "==> [pre-push] CLI user-guide documentation coverage",
            "==> [pre-push] prototype suite audit",
            "==> [pre-push] GitHub Actions SHA pinning",
            "==> [pre-push] automation unit tests",
            "==> [pre-push] M8 lab unit tests",
        ]
        positions = [passed.stdout.index(h) for h in headers]
        self.assertEqual(positions, sorted(positions), passed.stdout)
        self.assertEqual(list(custom_tmp.glob("ord-pre-push-*")), [])
        self.assertFalse(cargo_log.exists())

        # Fail one docs_static check -> exact exit code propagated, all steps flushed, temp cleaned.
        fail_env = env.copy()
        fail_env["HOOK_FAIL_STEP"] = "cli_docs"
        failed = self.run_hook(".githooks/pre-push", fail_env, stdin_text, "origin")
        self.assertEqual(failed.returncode, 3, failed.stdout + failed.stderr)
        for h in headers:
            self.assertIn(h, failed.stdout)
        self.assertIn("synthetic cli docs failure", failed.stderr)
        self.assertIn("FAILED [pre-push]: CLI user-guide documentation coverage", failed.stderr)
        self.assertEqual(list(custom_tmp.glob("ord-pre-push-*")), [])
        self.assertFalse(cargo_log.exists())

    def test_pre_commit_overlaps_deps_checks_with_clippy_and_propagates_all_failures(self):
        self.init_hook_repo()
        bin_dir = self.make_cargo_stubs()
        cargo_log = self.tmp_root / "deps_rust_cargo.log"
        custom_tmp = self.tmp_root / "deps_rust_tmp"
        custom_tmp.mkdir()
        target_dir = self.tmp_root / "deps_rust_target"

        # Replace cargo stub so we can inject failures in build/firewall/deny/clippy
        # and verify overlap markers.
        write_executable(
            bin_dir / "cargo",
            "#!/bin/sh\n"
            "printf '%s\\n' \"$*\" >> \"$HOOK_TEST_CARGO_LOG\"\n"
            "if [ \"${1:-}\" = \"build\" ]; then\n"
            "  case \" $* \" in\n"
            "    *' pqvcs-build-firewall '*)\n"
            "      _tdir=\"${CARGO_TARGET_DIR:-target}/debug\"\n"
            "      mkdir -p \"$_tdir\"\n"
            "      cat > \"$_tdir/pqvcs-build-firewall\" <<'FWEOF'\n"
            "#!/bin/sh\n"
            "printf 'firewall %s\\n' \"$*\" >> \"$HOOK_TEST_CARGO_LOG\"\n"
            "if [ \"${HOOK_TEST_FAIL_STEP:-}\" = \"firewall\" ]; then\n"
            "  printf 'simulated firewall violation\\n' >&2\n"
            "  exit 23\n"
            "fi\n"
            "exit 0\n"
            "FWEOF\n"
            "      chmod 755 \"$_tdir/pqvcs-build-firewall\"\n"
            "      cp \"$_tdir/pqvcs-build-firewall\" \"$_tdir/pqvcs-build-firewall.exe\" 2>/dev/null || true\n"
            "      ;;\n"
            "  esac\n"
            "fi\n"
            "if [ \"${1:-}\" = \"deny\" ] && [ \"${HOOK_TEST_FAIL_STEP:-}\" = \"deny\" ]; then\n"
            "  printf 'simulated cargo deny violation\\n' >&2\n"
            "  exit 29\n"
            "fi\n"
            "if [ \"${1:-}\" = \"clippy\" ] && [ \"${HOOK_TEST_FAIL_STEP:-}\" = \"clippy\" ]; then\n"
            "  printf 'simulated clippy violation\\n' >&2\n"
            "  exit 31\n"
            "fi\n"
            "exit 0\n",
        )

        # Stage both a Rust source file and Cargo.toml so both rust=true and deps=true.
        write_text(self.repo / "Cargo.toml", '[workspace]\nmembers = ["crates/demo"]\n')
        write_text(
            self.repo / "crates" / "demo" / "Cargo.toml",
            '[package]\nname = "demo"\nversion = "0.1.0"\nedition = "2021"\n',
        )
        write_text(self.repo / "crates" / "demo" / "src" / "lib.rs", "pub fn demo() -> u32 { 1 }\n")
        git(self.repo, "add", "Cargo.toml", "crates/demo/Cargo.toml", "crates/demo/src/lib.rs")

        def run_case(fail_step=""):
            if cargo_log.exists():
                cargo_log.unlink()
            env = self.hook_env(
                bin_dir,
                HOOK_TEST_CARGO_LOG=cargo_log,
                CARGO_TARGET_DIR=target_dir,
                TMPDIR=custom_tmp,
                RUNNER_TEMP=custom_tmp,
            )
            env["HOOK_TEST_FAIL_STEP"] = fail_step
            return self.run_hook(".githooks/pre-commit", env)

        # 1. Passing run: deterministic flush order, shared metadata, temp cleaned up.
        ok = run_case()
        self.assertEqual(ok.returncode, 0, ok.stdout + ok.stderr)
        idx_build = ok.stdout.index("==> [pre-commit] cargo build (pqvcs-build-firewall)")
        idx_meta = ok.stdout.index("==> [pre-commit] cargo metadata (shared dependency graph)")
        idx_clippy = ok.stdout.index("==> [pre-commit] cargo clippy")
        idx_fw = ok.stdout.index("==> [pre-commit] locked dependency qualification and build firewall")
        idx_deny = ok.stdout.index("==> [pre-commit] cargo deny check")
        self.assertLess(idx_build, idx_meta)
        self.assertLess(idx_meta, idx_clippy)
        self.assertLess(idx_clippy, idx_fw)
        self.assertLess(idx_fw, idx_deny)
        self.assertEqual(list(custom_tmp.glob("ord-pre-commit-*")), [])

        # 2. Firewall violation fails with exact exit code and deterministic flush.
        fw_fail = run_case("firewall")
        self.assertEqual(fw_fail.returncode, 23, fw_fail.stdout + fw_fail.stderr)
        self.assertIn("simulated firewall violation", fw_fail.stderr)
        self.assertIn("FAILED [pre-commit]: locked dependency qualification and build firewall", fw_fail.stderr)
        self.assertIn("==> [pre-commit] cargo deny check", fw_fail.stdout)
        self.assertEqual(list(custom_tmp.glob("ord-pre-commit-*")), [])

        # 3. cargo deny violation fails with exact exit code and deterministic flush.
        deny_fail = run_case("deny")
        self.assertEqual(deny_fail.returncode, 29, deny_fail.stdout + deny_fail.stderr)
        self.assertIn("simulated cargo deny violation", deny_fail.stderr)
        self.assertIn("FAILED [pre-commit]: cargo deny check", deny_fail.stderr)
        self.assertEqual(list(custom_tmp.glob("ord-pre-commit-*")), [])

        # 4. Clippy violation fails with exact exit code and still flushes background deps checks.
        clippy_fail = run_case("clippy")
        self.assertEqual(clippy_fail.returncode, 31, clippy_fail.stdout + clippy_fail.stderr)
        self.assertIn("simulated clippy violation", clippy_fail.stderr)
        self.assertIn("FAILED [pre-commit]: cargo clippy", clippy_fail.stderr)
        self.assertIn("==> [pre-commit] locked dependency qualification and build firewall", clippy_fail.stdout)
        self.assertIn("==> [pre-commit] cargo deny check", clippy_fail.stdout)
        self.assertEqual(list(custom_tmp.glob("ord-pre-commit-*")), [])
