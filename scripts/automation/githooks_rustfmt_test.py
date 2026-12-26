"""Pre-commit staged rustfmt Edition 2024 and root rustfmt.toml mixin tests."""

import shutil

try:
    from scripts.automation.githooks_test_support import (
        git,
        shell_path,
        write_executable,
        write_text,
    )
except ModuleNotFoundError:
    from githooks_test_support import (
        git,
        shell_path,
        write_executable,
        write_text,
    )


class RustfmtPreCommitHooksMixin:
    def test_pre_commit_fast_path_supports_edition_2024_and_tracked_root_rustfmt_config(self):
        for cfg_name in ("rustfmt.toml", ".rustfmt.toml"):
            with self.subTest(config=cfg_name):
                self.setUp()
                self.init_hook_repo()
                write_text(
                    self.repo / "Cargo.toml",
                    '[workspace]\nmembers = ["crates/sample"]\n\n[workspace.package]\nedition = "2024"\n',
                )
                write_text(
                    self.repo / "crates" / "sample" / "Cargo.toml",
                    '[package]\nname = "sample"\nversion = "0.1.0"\nedition.workspace = true\n',
                )
                write_text(self.repo / cfg_name, 'style_edition = "2021"\n')
                git(self.repo, "add", "Cargo.toml", "crates/sample/Cargo.toml", cfg_name)
                git(self.repo, "commit", "-m", f"add edition 2024 workspace and {cfg_name}")

                write_text(
                    self.repo / "crates" / "sample" / "src" / "lib.rs",
                    "pub fn ok() {}\n",
                )
                git(self.repo, "add", "crates/sample/src/lib.rs")

                bin_dir = self.make_cargo_stubs()
                cfg_seen_log = self.tmp_root / f"cfg_seen_{cfg_name.lstrip('.')}.log"
                write_executable(
                    bin_dir / "rustfmt",
                    "#!/bin/sh\n"
                    "printf '%s\\n' \"$*\" >> \"$HOOK_TEST_RUSTFMT_LOG\"\n"
                    "cfg_path=\"\"\n"
                    "prev=\"\"\n"
                    "for arg in \"$@\"; do\n"
                    "  if [ \"$prev\" = \"--config-path\" ]; then\n"
                    "    cfg_path=\"$arg\"\n"
                    "    break\n"
                    "  fi\n"
                    "  prev=\"$arg\"\n"
                    "done\n"
                    "if [ -n \"$cfg_path\" ] && [ -f \"$cfg_path\" ]; then\n"
                    "  cat \"$cfg_path\" >> \"$HOOK_TEST_CFG_SEEN_LOG\"\n"
                    "fi\n"
                    "exit 0\n",
                )
                cargo_log = self.tmp_root / f"cargo_{cfg_name.lstrip('.')}.log"
                rustfmt_log = self.tmp_root / f"rustfmt_{cfg_name.lstrip('.')}.log"
                env = self.hook_env(
                    bin_dir,
                    HOOK_TEST_CARGO_LOG=cargo_log,
                    HOOK_TEST_RUSTFMT_LOG=rustfmt_log,
                    HOOK_TEST_CFG_SEEN_LOG=cfg_seen_log,
                )
                res = self.run_hook(".githooks/pre-commit", env)
                self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
                self.assertIn("rustfmt --check (staged .rs)", res.stdout)
                self.assertEqual(
                    rustfmt_log.read_text(encoding="utf-8").splitlines(),
                    [
                        f"--edition 2024 --check --config skip_children=true "
                        f"--config-path {cfg_name} crates/sample/src/lib.rs"
                    ],
                )
                self.assertEqual(
                    cfg_seen_log.read_text(encoding="utf-8"),
                    'style_edition = "2021"\n',
                )
                self.assertNotIn("fmt --all -- --check", cargo_log.read_text(encoding="utf-8"))

                # Staging a modification to the root config itself falls back to full fmt.
                write_text(self.repo / cfg_name, 'style_edition = "2024"\n')
                git(self.repo, "add", cfg_name)
                cargo_log.unlink()
                rustfmt_log.unlink()
                res_cfg_mod = self.run_hook(".githooks/pre-commit", env)
                self.assertEqual(res_cfg_mod.returncode, 0, res_cfg_mod.stdout + res_cfg_mod.stderr)
                self.assertIn("fmt --all -- --check", cargo_log.read_text(encoding="utf-8"))
                self.assertFalse(rustfmt_log.exists())

                # Staging a deletion of the root config also falls back to full fmt.
                git(self.repo, "rm", "-f", cfg_name)
                cargo_log.unlink()
                res_cfg_del = self.run_hook(".githooks/pre-commit", env)
                self.assertEqual(res_cfg_del.returncode, 0, res_cfg_del.stdout + res_cfg_del.stderr)
                self.assertIn("fmt --all -- --check", cargo_log.read_text(encoding="utf-8"))
                self.assertFalse(rustfmt_log.exists())

    def test_pre_commit_falls_back_on_nested_dual_risky_config_or_invalid_manifests(self):
        self.init_hook_repo()
        write_text(
            self.repo / "Cargo.toml",
            '[workspace]\nmembers = ["crates/sample"]\n\n[workspace.package]\nedition = "2024"\n',
        )
        write_text(
            self.repo / "crates" / "sample" / "Cargo.toml",
            '[package]\nname = "sample"\nversion = "0.1.0"\nedition.workspace = true\n',
        )
        write_text(self.repo / "crates" / "sample" / "src" / "lib.rs", "pub fn init() {}\n")
        git(self.repo, "add", "Cargo.toml", "crates/sample/Cargo.toml", "crates/sample/src/lib.rs")
        git(self.repo, "commit", "-m", "add edition 2024 workspace")

        write_text(self.repo / "crates" / "sample" / "src" / "lib.rs", "pub fn changed() {}\n")
        git(self.repo, "add", "crates/sample/src/lib.rs")

        bin_dir = self.make_cargo_stubs()
        cargo_log = self.tmp_root / "cargo.log"
        rustfmt_log = self.tmp_root / "rustfmt.log"
        env = self.hook_env(
            bin_dir,
            HOOK_TEST_CARGO_LOG=cargo_log,
            HOOK_TEST_RUSTFMT_LOG=rustfmt_log,
        )

        def assert_fallback(case_name):
            if cargo_log.exists():
                cargo_log.unlink()
            if rustfmt_log.exists():
                rustfmt_log.unlink()
            res = self.run_hook(".githooks/pre-commit", env)
            self.assertEqual(res.returncode, 0, f"{case_name}: {res.stdout}{res.stderr}")
            self.assertIn(
                "fmt --all -- --check",
                cargo_log.read_text(encoding="utf-8"),
                f"{case_name} did not fall back",
            )
            self.assertFalse(rustfmt_log.exists(), f"{case_name} unexpectedly ran rustfmt")

        # 1. Nested rustfmt.toml triggers fallback.
        nested_cfg = self.repo / "crates" / "sample" / "rustfmt.toml"
        write_text(nested_cfg, "max_width = 100\n")
        assert_fallback("nested rustfmt.toml")
        nested_cfg.unlink()

        # 2. Both rustfmt.toml and .rustfmt.toml at root trigger fallback.
        write_text(self.repo / "rustfmt.toml", 'style_edition = "2021"\n')
        write_text(self.repo / ".rustfmt.toml", "max_width = 100\n")
        git(self.repo, "add", "rustfmt.toml", ".rustfmt.toml")
        git(self.repo, "commit", "-m", "dual configs")
        write_text(self.repo / "crates" / "sample" / "src" / "lib.rs", "pub fn dual() {}\n")
        git(self.repo, "add", "crates/sample/src/lib.rs")
        assert_fallback("dual root configs")
        git(self.repo, "rm", ".rustfmt.toml")
        git(self.repo, "commit", "-m", "remove .rustfmt.toml")

        # 3. Risky keys, non-flat tables, and invalid TOML in tracked root rustfmt.toml.
        bad_configs = {
            "ignore": 'ignore = ["crates/sample/src/lib.rs"]\n',
            "skip_children": "skip_children = false\n",
            "disable_all_formatting": "disable_all_formatting = true\n",
            "unstable_features": "unstable_features = true\n",
            "edition": 'edition = "2021"\n',
            "nested_table": "[section]\nmax_width = 100\n",
            "invalid_toml": "max_width = [\n",
        }
        for label, content in bad_configs.items():
            write_text(self.repo / "rustfmt.toml", content)
            git(self.repo, "add", "rustfmt.toml")
            git(self.repo, "commit", "-m", f"bad config {label}")
            write_text(
                self.repo / "crates" / "sample" / "src" / "lib.rs",
                f"pub fn bad_{label}() {{}}\n",
            )
            git(self.repo, "add", "crates/sample/src/lib.rs")
            assert_fallback(f"risky config {label}")

        # Restore safe root rustfmt.toml for manifest checks.
        write_text(self.repo / "rustfmt.toml", 'style_edition = "2021"\n')
        git(self.repo, "add", "rustfmt.toml")
        git(self.repo, "commit", "-m", "restore safe rustfmt.toml")

        # 4. Missing edition in [package] triggers fallback.
        write_text(
            self.repo / "crates" / "sample" / "Cargo.toml",
            '[package]\nname = "sample"\nversion = "0.1.0"\n',
        )
        write_text(self.repo / "crates" / "sample" / "src" / "lib.rs", "pub fn missing_ed() {}\n")
        git(self.repo, "add", "crates/sample/src/lib.rs")
        assert_fallback("missing package edition")

        # 5. Per-target edition overrides ([lib] and [[bin]]) trigger fallback.
        for target_label, target_toml in (
            ("lib", '[lib]\nedition = "2021"\n'),
            ("bin", '[[bin]]\nname = "tool"\nedition = "2021"\n'),
        ):
            write_text(
                self.repo / "crates" / "sample" / "Cargo.toml",
                '[package]\nname = "sample"\nversion = "0.1.0"\nedition.workspace = true\n\n'
                + target_toml,
            )
            assert_fallback(f"target-level edition override ({target_label})")

    def test_pre_commit_returns_early_for_non_rs_staged_files_under_crates(self):
        self.init_hook_repo()
        write_text(
            self.repo / "Cargo.toml",
            '[workspace]\nmembers = ["crates/sample"]\n\n[workspace.package]\nedition = "2024"\n',
        )
        write_text(
            self.repo / "crates" / "sample" / "Cargo.toml",
            '[package]\nname = "sample"\nversion = "0.1.0"\nedition.workspace = true\n',
        )
        write_text(self.repo / "rustfmt.toml", 'style_edition = "2021"\n')
        git(self.repo, "add", "Cargo.toml", "crates/sample/Cargo.toml", "rustfmt.toml")
        git(self.repo, "commit", "-m", "add edition 2024 workspace")

        # Even if an untracked nested rustfmt.toml exists, staging only a non-.rs file
        # under crates/ returns early without running rustfmt or falling back.
        write_text(self.repo / "crates" / "sample" / "rustfmt.toml", "max_width = 80\n")
        write_text(self.repo / "crates" / "sample" / "fixtures" / "data.json", '{"ok": true}\n')
        git(self.repo, "add", "crates/sample/fixtures/data.json")

        bin_dir = self.make_cargo_stubs()
        cargo_log = self.tmp_root / "cargo.log"
        rustfmt_log = self.tmp_root / "rustfmt.log"
        env = self.hook_env(
            bin_dir,
            HOOK_TEST_CARGO_LOG=cargo_log,
            HOOK_TEST_RUSTFMT_LOG=rustfmt_log,
        )
        res = self.run_hook(".githooks/pre-commit", env)
        self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
        self.assertIn("no staged .rs files; skipping rustfmt", res.stdout)
        self.assertFalse(rustfmt_log.exists())
        self.assertNotIn("fmt --all -- --check", cargo_log.read_text(encoding="utf-8"))

    def test_pre_commit_partial_staging_reads_root_rustfmt_toml_from_index(self):
        real_rustfmt = shutil.which("rustfmt")
        self.init_hook_repo()
        write_text(
            self.repo / "Cargo.toml",
            '[workspace]\nmembers = ["crates/sample"]\n\n[workspace.package]\nedition = "2024"\n',
        )
        write_text(
            self.repo / "crates" / "sample" / "Cargo.toml",
            '[package]\nname = "sample"\nversion = "0.1.0"\nedition.workspace = true\n',
        )
        write_text(self.repo / "rustfmt.toml", 'style_edition = "2021"\n')
        write_text(self.repo / "crates" / "sample" / "src" / "lib.rs", "pub fn init() {}\n")
        git(
            self.repo,
            "add",
            "Cargo.toml",
            "crates/sample/Cargo.toml",
            "rustfmt.toml",
            "crates/sample/src/lib.rs",
        )
        git(self.repo, "commit", "-m", "initial edition 2024 workspace")

        # Stage formatted .rs, then leave unstaged broken rustfmt.toml and unformatted .rs in worktree.
        write_text(self.repo / "crates" / "sample" / "src" / "lib.rs", "pub fn good() {}\n")
        git(self.repo, "add", "crates/sample/src/lib.rs")
        write_text(self.repo / "rustfmt.toml", 'ignore = ["crates/sample/src/lib.rs"]\ninvalid = [\n')
        write_text(self.repo / "crates" / "sample" / "src" / "lib.rs", "pub fn   bad(  ) {}\n")

        bin_dir = self.make_cargo_stubs(include_rustfmt=real_rustfmt is None)
        if real_rustfmt is not None:
            write_executable(
                bin_dir / "rustfmt",
                f'#!/bin/sh\nexec "{shell_path(real_rustfmt)}" "$@"\n',
            )
        cargo_log = self.tmp_root / "cargo.log"
        env = self.hook_env(bin_dir, HOOK_TEST_CARGO_LOG=cargo_log)

        res = self.run_hook(".githooks/pre-commit", env)
        self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
        self.assertIn("rustfmt --check (staged .rs)", res.stdout)
        self.assertNotIn("fmt --all -- --check", cargo_log.read_text(encoding="utf-8"))
