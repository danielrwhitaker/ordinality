import hashlib
import importlib.util
import io
import json
import os
import shutil
import subprocess
import sys
import tempfile
import time
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from unittest import mock

try:
    from scripts.automation.prune_target_cache_clippy_test import PruneTargetCacheClippyMixin
    from scripts.automation.prune_target_cache_macos_test import PruneTargetCacheMacosMixin
except ModuleNotFoundError:
    from prune_target_cache_clippy_test import PruneTargetCacheClippyMixin
    from prune_target_cache_macos_test import PruneTargetCacheMacosMixin
ROOT = Path(__file__).resolve().parents[2]
SCRIPT = ROOT / "scripts" / "prune-target-cache.py"
_PRUNE_MODULE = None


def _load_prune_module():
    global _PRUNE_MODULE
    if _PRUNE_MODULE is not None:
        return _PRUNE_MODULE
    spec = importlib.util.spec_from_file_location("prune_target_cache_mod", SCRIPT)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    _PRUNE_MODULE = module
    return module


def _init_git_repo(repo: Path) -> None:
    subprocess.run(["git", "init", "-q"], cwd=repo, check=True)
    subprocess.run(["git", "config", "user.name", "Test User"], cwd=repo, check=True)
    subprocess.run(["git", "config", "user.email", "test@example.com"], cwd=repo, check=True)


def _git_commit_all(repo: Path, message: str) -> None:
    subprocess.run(["git", "add", "-A"], cwd=repo, check=True)
    subprocess.run(["git", "commit", "-q", "-m", message], cwd=repo, check=True)


class PruneTargetCacheTest(PruneTargetCacheMacosMixin, PruneTargetCacheClippyMixin, unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.tmp_root = Path(self.tmp.name)
    def run_script(self, *args: str, cwd: Path | None = None, env: dict[str, str] | None = None) -> subprocess.CompletedProcess[str]:
        mod = _load_prune_module()
        stdout_buf = io.StringIO()
        stderr_buf = io.StringIO()
        prev_cwd = os.getcwd() if cwd is not None else None
        env_patch = mock.patch.dict(os.environ, env, clear=True) if env is not None else None
        if env_patch is not None:
            env_patch.start()
        try:
            if cwd is not None:
                os.chdir(cwd)
            with redirect_stdout(stdout_buf), redirect_stderr(stderr_buf):
                try:
                    rc = int(mod.main(list(args)))
                except SystemExit as exc:
                    rc = exc.code if isinstance(exc.code, int) else (1 if exc.code else 0)
        finally:
            if prev_cwd is not None:
                os.chdir(prev_cwd)
            if env_patch is not None:
                env_patch.stop()
        return subprocess.CompletedProcess(
            args=[str(SCRIPT), *args],
            returncode=rc,
            stdout=stdout_buf.getvalue(),
            stderr=stderr_buf.getvalue(),
        )

    def test_cli_subprocess_smoke(self) -> None:
        missing = self.tmp_root / "missing-cli-target"
        ok = subprocess.run(
            [sys.executable, str(SCRIPT), "--target", str(missing)], capture_output=True, text=True
        )
        self.assertEqual(ok.returncode, 0, ok.stdout + ok.stderr)
        self.assertIn("does not exist", ok.stdout)

        bad = subprocess.run(
            [sys.executable, str(SCRIPT), "--prepare", "--restore-mtimes"],
            capture_output=True,
            text=True,
        )
        self.assertEqual(bad.returncode, 2, bad.stdout + bad.stderr)
        self.assertIn("cannot be combined", bad.stderr)

    def test_missing_target_dir_exits_zero(self) -> None:
        missing = self.tmp_root / "does-not-exist"
        proc = self.run_script("--target", str(missing))
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        self.assertIn("does not exist", proc.stdout)

    def test_removes_non_reusable_dirs_and_empty_dirs(self) -> None:
        target = self.tmp_root / "target"
        for name in ("doc", "tmp", "nextest", "package", "criterion", "llvm-cov-target"):
            d = target / name / "nested"
            d.mkdir(parents=True)
            (d / "artifact.bin").write_bytes(b"12345")

        inc = target / "debug" / "incremental" / "crate-abc"
        inc.mkdir(parents=True)
        (inc / "query-cache.bin").write_bytes(b"inc")

        empty_dir = target / "debug" / "empty-subdir"
        empty_dir.mkdir(parents=True)

        keep_file = target / "CACHEDIR.TAG"
        keep_file.write_text("Signature: 8a477f597d28d172789f06886806bc55\n", encoding="utf-8")

        proc = self.run_script("--target", str(target))
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)

        for name in ("doc", "tmp", "nextest", "package", "criterion", "llvm-cov-target"):
            self.assertFalse((target / name).exists(), f"{name} should be removed")
        self.assertFalse((target / "debug" / "incremental").exists())
        self.assertFalse(empty_dir.exists())
        self.assertTrue(keep_file.exists())

    def test_atime_mode_prunes_untouched_modern_and_classic_units(self) -> None:
        target = self.tmp_root / "target"
        marker = self.tmp_root / "marker.json"

        now = time.time()
        old = now - 3600.0
        build_start = now - 60.0
        recent = now - 10.0

        # Modern Cargo 1.100+ layout: one touched unit, one untouched unit.
        touched_unit = target / "debug" / "build" / "dep_a" / "0123456789abcdef"
        (touched_unit / "fingerprint").mkdir(parents=True)
        (touched_unit / "out").mkdir(parents=True)
        fp_touched = touched_unit / "fingerprint" / "lib-dep_a"
        out_touched = touched_unit / "out" / "libdep_a-0123456789abcdef.rlib"
        fp_touched.write_bytes(b"fp")
        out_touched.write_bytes(b"rlib-reused")
        # Fingerprint was read during build (atime >= build_start), rlib untouched.
        os.utime(fp_touched, (recent, old))
        os.utime(out_touched, (old, old))

        stale_unit = target / "debug" / "build" / "dep_a" / "fedcba9876543210"
        (stale_unit / "fingerprint").mkdir(parents=True)
        (stale_unit / "out").mkdir(parents=True)
        fp_stale = stale_unit / "fingerprint" / "lib-dep_a"
        out_stale = stale_unit / "out" / "libdep_a-fedcba9876543210.rlib"
        fp_stale.write_bytes(b"old-fp")
        out_stale.write_bytes(b"old-rlib")
        os.utime(fp_stale, (old, old))
        os.utime(out_stale, (old, old))

        # Classic layout: one active hash, one stale hash.
        classic_fp_active = target / "release" / ".fingerprint" / "foo-1111222233334444"
        classic_fp_stale = target / "release" / ".fingerprint" / "foo-5555666677778888"
        classic_deps = target / "release" / "deps"
        classic_fp_active.mkdir(parents=True)
        classic_fp_stale.mkdir(parents=True)
        classic_deps.mkdir(parents=True)

        f_active = classic_fp_active / "lib-foo"
        f_stale = classic_fp_stale / "lib-foo"
        d_active = classic_deps / "libfoo-1111222233334444.rlib"
        d_stale = classic_deps / "libfoo-5555666677778888.rlib"
        f_active.write_bytes(b"active")
        f_stale.write_bytes(b"stale")
        d_active.write_bytes(b"active-rlib")
        d_stale.write_bytes(b"stale-rlib")
        os.utime(f_active, (recent, old))
        os.utime(d_active, (old, old))
        os.utime(f_stale, (old, old))
        os.utime(d_stale, (old, old))

        marker.write_text(
            json.dumps({"build_start": build_start, "atime_supported": True}),
            encoding="utf-8",
        )

        proc = self.run_script("--target", str(target), "--marker", str(marker))
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        self.assertIn("mode=atime", proc.stdout)

        # Warm-reused modern unit and its rlib must remain intact.
        self.assertTrue(fp_touched.exists())
        self.assertTrue(out_touched.exists())
        # Untouched modern unit must be removed.
        self.assertFalse(stale_unit.exists())

        # Warm-reused classic unit and its deps artifact must remain intact.
        self.assertTrue(f_active.exists())
        self.assertTrue(d_active.exists())
        # Stale classic unit and its deps artifact must be removed.
        self.assertFalse(classic_fp_stale.exists())
        self.assertFalse(d_stale.exists())

    def test_mtime_fallback_preserves_recent_units_and_prunes_old_ones(self) -> None:
        target = self.tmp_root / "target"
        marker = self.tmp_root / "marker.json"

        now = time.time()
        two_days_ago = now - (2 * 86400.0)
        ten_days_ago = now - (10 * 86400.0)

        recent_unit = target / "debug" / "build" / "aws_lc_sys" / "aaaaaaaaaaaaaaaa"
        old_unit = target / "debug" / "build" / "aws_lc_sys" / "bbbbbbbbbbbbbbbb"
        (recent_unit / "out").mkdir(parents=True)
        (old_unit / "out").mkdir(parents=True)

        f_recent = recent_unit / "out" / "libaws_lc_sys.a"
        f_old = old_unit / "out" / "libaws_lc_sys.a"
        f_recent.write_bytes(b"recent")
        f_old.write_bytes(b"old")
        os.utime(f_recent, (two_days_ago, two_days_ago))
        os.utime(f_old, (ten_days_ago, ten_days_ago))

        # Marker indicates atime is not supported (e.g. Windows NTFS DisableLastAccess).
        marker.write_text(
            json.dumps({"build_start": now - 10.0, "atime_supported": False}),
            encoding="utf-8",
        )

        proc = self.run_script("--target", str(target), "--marker", str(marker), "--max-age-days", "7")
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        self.assertIn("mode=mtime>7d", proc.stdout)
        self.assertTrue(f_recent.exists())
        self.assertFalse(old_unit.exists())

    @unittest.skipUnless(shutil.which("cargo"), "cargo integration test requires cargo")
    def test_prepare_and_prune_keeps_warm_cargo_cache_and_removes_stale_unit(self) -> None:
        ws = self.tmp_root / "ws"
        (ws / "src").mkdir(parents=True)
        (ws / "Cargo.toml").write_text(
            '[package]\nname = "sample"\nversion = "0.1.0"\nedition = "2021"\n',
            encoding="utf-8",
        )
        (ws / "src" / "lib.rs").write_text("pub fn v() -> u32 { 1 }\n", encoding="utf-8")

        old_src = time.time() - 86400.0
        os.utime(ws / "Cargo.toml", (old_src, old_src))
        os.utime(ws / "src" / "lib.rs", (old_src, old_src))

        env = dict(os.environ, CARGO_INCREMENTAL="0")
        subprocess.run(["cargo", "check"], cwd=ws, env=env, check=True, capture_output=True)

        target = ws / "target"
        # Inject an obsolete unit and non-reusable target/doc output.
        obsolete = target / "debug" / "build" / "sample" / "0000000000000000"
        (obsolete / "out").mkdir(parents=True)
        obsolete_file = obsolete / "out" / "stale.rlib"
        obsolete_file.write_bytes(b"stale")
        (target / "doc").mkdir(parents=True)
        (target / "doc" / "index.html").write_text("<html/>", encoding="utf-8")

        # Set target/ timestamps slightly older than now (newer than old_src).
        cached_ts = time.time() - 3600.0
        for item in target.rglob("*"):
            if item.is_file():
                os.utime(item, (cached_ts, cached_ts))

        marker = self.tmp_root / "cargo-marker.json"
        prep = self.run_script("--prepare", "--target", str(target), "--marker", str(marker))
        self.assertEqual(prep.returncode, 0, prep.stdout + prep.stderr)

        # Warm build should reuse `sample` without recompiling.
        warm1 = subprocess.run(
            ["cargo", "check"],
            cwd=ws,
            env=env,
            check=True,
            capture_output=True,
            text=True,
        )
        self.assertNotIn("Checking sample", warm1.stderr)

        prune_proc = self.run_script("--target", str(target), "--marker", str(marker))
        self.assertEqual(prune_proc.returncode, 0, prune_proc.stdout + prune_proc.stderr)

        self.assertFalse((target / "doc").exists())
        marker_data = json.loads(marker.read_text(encoding="utf-8"))
        if marker_data["atime_supported"]:
            self.assertFalse(obsolete.exists(), "untouched obsolete unit should be pruned")

        # Subsequent build must STILL be a warm cache hit (nothing corrupted).
        warm2 = subprocess.run(
            ["cargo", "check"],
            cwd=ws,
            env=env,
            check=True,
            capture_output=True,
            text=True,
        )
        self.assertNotIn("Checking sample", warm2.stderr)

    @unittest.skipUnless(shutil.which("git"), "manifest tests require git")
    def test_prune_writes_and_preserves_source_mtimes_manifest(self) -> None:
        repo = self.tmp_root / "repo"
        (repo / "crates" / "alpha" / "src").mkdir(parents=True)
        (repo / ".gitignore").write_text("/target/\n", encoding="utf-8")
        tracked = repo / "crates" / "alpha" / "src" / "lib.rs"
        tracked.write_text("pub fn a() -> u32 { 1 }\n", encoding="utf-8")
        dirty_file = repo / "dirty.txt"
        dirty_file.write_text("clean\n", encoding="utf-8")

        _init_git_repo(repo)
        _git_commit_all(repo, "initial")

        # Make dirty_file dirty and add an untracked file; neither should be recorded.
        dirty_file.write_text("modified\n", encoding="utf-8")
        untracked = repo / "untracked.txt"
        untracked.write_text("untracked\n", encoding="utf-8")

        # Set a deterministic sub-second mtime on the clean tracked file.
        expected_mtime_ns = 1_700_000_000_123_456_700
        os.utime(tracked, ns=(expected_mtime_ns, expected_mtime_ns))
        actual_recorded_ns = tracked.stat().st_mtime_ns

        target = repo / "target"
        (target / "doc").mkdir(parents=True)
        (target / "doc" / "index.html").write_text("<html/>", encoding="utf-8")

        proc = self.run_script("--target", str(target), cwd=repo)
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        self.assertFalse((target / "doc").exists())

        manifest_path = target / ".ci-source-mtimes.json"
        self.assertTrue(manifest_path.is_file(), "manifest should be created in target/")

        manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
        self.assertEqual(manifest["version"], 1)
        files = manifest["files"]
        self.assertIn("crates/alpha/src/lib.rs", files)
        self.assertNotIn("dirty.txt", files)
        self.assertNotIn("untracked.txt", files)

        entry = files["crates/alpha/src/lib.rs"]
        expected_sha = hashlib.sha256(tracked.read_bytes()).hexdigest()
        self.assertEqual(entry["sha256"], expected_sha)
        self.assertEqual(entry["mtime_ns"], actual_recorded_ns)

        # Running prune again must preserve the manifest file.
        proc2 = self.run_script("--target", str(target), cwd=repo)
        self.assertEqual(proc2.returncode, 0, proc2.stdout + proc2.stderr)
        self.assertTrue(manifest_path.is_file())

    def test_prune_preserves_existing_manifest_in_non_git_directory(self) -> None:
        target = self.tmp_root / "target"
        (target / "doc").mkdir(parents=True)
        (target / "doc" / "index.html").write_text("<html/>", encoding="utf-8")
        manifest_path = target / ".ci-source-mtimes.json"
        original_content = json.dumps({"version": 1, "files": {}}) + "\n"
        manifest_path.write_text(original_content, encoding="utf-8")

        proc = self.run_script("--target", str(target))
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        self.assertFalse((target / "doc").exists())
        self.assertTrue(manifest_path.is_file())
        self.assertEqual(manifest_path.read_text(encoding="utf-8"), original_content)

    @unittest.skipUnless(shutil.which("git"), "manifest tests require git")
    def test_restore_mtimes_exact_match_and_skips_modified_dirty_untracked(self) -> None:
        repo = self.tmp_root / "repo"
        (repo / "src").mkdir(parents=True)
        (repo / ".gitignore").write_text("/target/\n", encoding="utf-8")
        unchanged = repo / "src" / "unchanged.rs"
        changed = repo / "src" / "changed.rs"
        dirty = repo / "src" / "dirty.rs"
        unchanged.write_text("pub const A: u32 = 1;\n", encoding="utf-8")
        changed.write_text("pub const B: u32 = 1;\n", encoding="utf-8")
        dirty.write_text("pub const C: u32 = 1;\n", encoding="utf-8")

        _init_git_repo(repo)
        _git_commit_all(repo, "base")

        old_ns = 1_700_000_000_234_567_800
        for f in (unchanged, changed, dirty):
            os.utime(f, ns=(old_ns, old_ns))
        recorded_unchanged_ns = unchanged.stat().st_mtime_ns

        target = repo / "target"
        target.mkdir(parents=True)
        prune_proc = self.run_script("--target", str(target), cwd=repo)
        self.assertEqual(prune_proc.returncode, 0, prune_proc.stdout + prune_proc.stderr)

        # Simulate a PR modifying `changed.rs` (committed), local edit to `dirty.rs`,
        # an untracked file, and fresh checkout timestamps on everything.
        changed.write_text("pub const B: u32 = 2;\n", encoding="utf-8")
        _git_commit_all(repo, "pr change")

        dirty.write_text("pub const C: u32 = 99;\n", encoding="utf-8")
        untracked = repo / "src" / "untracked.rs"
        untracked.write_text("pub const U: u32 = 0;\n", encoding="utf-8")

        fresh_ns = int(time.time() * 1_000_000_000)
        for f in (unchanged, changed, dirty, untracked):
            os.utime(f, ns=(fresh_ns, fresh_ns))
        changed_fresh_ns = changed.stat().st_mtime_ns
        dirty_fresh_ns = dirty.stat().st_mtime_ns
        untracked_fresh_ns = untracked.stat().st_mtime_ns

        restore_proc = self.run_script("--restore-mtimes", "--target", str(target), cwd=repo)
        self.assertEqual(restore_proc.returncode, 0, restore_proc.stdout + restore_proc.stderr)
        self.assertIn("restored mtimes for", restore_proc.stdout)
        self.assertIn("hash-mismatch", restore_proc.stdout)

        # Exact mtime_ns restored for matching digest.
        self.assertEqual(unchanged.stat().st_mtime_ns, recorded_unchanged_ns)
        # Modified, dirty, and untracked files retain fresh timestamps.
        self.assertEqual(changed.stat().st_mtime_ns, changed_fresh_ns)
        self.assertEqual(dirty.stat().st_mtime_ns, dirty_fresh_ns)
        self.assertEqual(untracked.stat().st_mtime_ns, untracked_fresh_ns)

    @unittest.skipUnless(shutil.which("git"), "manifest tests require git")
    def test_manifest_and_restore_skip_symlinks(self) -> None:
        repo = self.tmp_root / "repo"
        (repo / "crates").mkdir(parents=True)
        (repo / ".gitignore").write_text("/target/\n", encoding="utf-8")
        real_file = repo / "crates" / "real.txt"
        real_file.write_text("hello\n", encoding="utf-8")
        link_file = repo / "crates" / "link.txt"
        try:
            os.symlink("real.txt", link_file)
        except (OSError, NotImplementedError):
            self.skipTest("symlinks unavailable on this platform")

        _init_git_repo(repo)
        _git_commit_all(repo, "with symlink")

        target = repo / "target"
        target.mkdir(parents=True)
        prune_proc = self.run_script("--target", str(target), cwd=repo)
        self.assertEqual(prune_proc.returncode, 0, prune_proc.stdout + prune_proc.stderr)

        manifest_path = target / ".ci-source-mtimes.json"
        manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
        self.assertIn("crates/real.txt", manifest["files"])
        self.assertNotIn("crates/link.txt", manifest["files"])

        # Even if a manifest is manually crafted with an entry for the symlink,
        # --restore-mtimes must skip the symlink and leave the target untouched.
        fresh_ns = int(time.time() * 1_000_000_000)
        os.utime(real_file, ns=(fresh_ns, fresh_ns))
        real_fresh_ns = real_file.stat().st_mtime_ns

        crafted = {
            "version": 1,
            "files": {
                "crates/link.txt": {
                    "sha256": hashlib.sha256(real_file.read_bytes()).hexdigest(),
                    "mtime_ns": 1_700_000_000_000_000_000,
                }
            },
        }
        manifest_path.write_text(json.dumps(crafted) + "\n", encoding="utf-8")

        restore_proc = self.run_script("--restore-mtimes", "--target", str(target), cwd=repo)
        self.assertEqual(restore_proc.returncode, 0, restore_proc.stdout + restore_proc.stderr)
        self.assertEqual(real_file.stat().st_mtime_ns, real_fresh_ns)

    def test_restore_mtimes_fails_open_on_missing_malformed_or_unknown_version(self) -> None:
        target = self.tmp_root / "target"

        # 1. Missing target / missing manifest.
        proc = self.run_script("--restore-mtimes", "--target", str(target))
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        self.assertIn("warning", proc.stderr.lower())

        target.mkdir(parents=True)
        manifest_path = target / ".ci-source-mtimes.json"

        # 2. Malformed JSON.
        manifest_path.write_text("{not valid json", encoding="utf-8")
        proc = self.run_script("--restore-mtimes", "--target", str(target))
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        self.assertIn("warning", proc.stderr.lower())

        # 3. Unrecognized version (future version, string version, boolean True).
        for bad_version in (2, "1", True):
            manifest_path.write_text(
                json.dumps({"version": bad_version, "files": {}}),
                encoding="utf-8",
            )
            proc = self.run_script("--restore-mtimes", "--target", str(target))
            self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
            self.assertIn("unrecognized", proc.stderr.lower())

        # 4. Malformed files map.
        manifest_path.write_text(json.dumps({"version": 1, "files": []}), encoding="utf-8")
        proc = self.run_script("--restore-mtimes", "--target", str(target))
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        self.assertIn("malformed", proc.stderr.lower())

    def test_fail_open_when_git_is_unavailable(self) -> None:
        target = self.tmp_root / "target"
        target.mkdir(parents=True)
        manifest_path = target / ".ci-source-mtimes.json"
        manifest_path.write_text(json.dumps({"version": 1, "files": {}}), encoding="utf-8")

        no_git_env = dict(os.environ)
        no_git_env["PATH"] = ""

        restore_proc = self.run_script("--restore-mtimes", "--target", str(target), env=no_git_env)
        self.assertEqual(restore_proc.returncode, 0, restore_proc.stdout + restore_proc.stderr)
        self.assertIn("git unavailable", restore_proc.stderr.lower())

        prune_proc = self.run_script("--target", str(target), env=no_git_env)
        self.assertEqual(prune_proc.returncode, 0, prune_proc.stdout + prune_proc.stderr)
        self.assertIn("git unavailable", prune_proc.stderr.lower())
        self.assertTrue(manifest_path.is_file())

    @unittest.skipUnless(
        shutil.which("cargo") and shutil.which("git"),
        "cargo workspace mtime simulation requires cargo and git",
    )
    def test_cargo_workspace_reuses_cache_after_checkout_touch_and_selective_pr_edit(self) -> None:
        ws = self.tmp_root / "cargo-ws"
        (ws / "crates" / "crate_a" / "src").mkdir(parents=True)
        (ws / "crates" / "crate_b" / "src").mkdir(parents=True)
        (ws / "crates" / "crate_c" / "src").mkdir(parents=True)

        (ws / ".gitignore").write_text("/target/\n", encoding="utf-8")
        (ws / "Cargo.toml").write_text(
            '[workspace]\nresolver = "2"\nmembers = ["crates/crate_a", "crates/crate_b", "crates/crate_c"]\n',
            encoding="utf-8",
        )
        (ws / "crates" / "crate_a" / "Cargo.toml").write_text(
            '[package]\nname = "crate_a"\nversion = "0.1.0"\nedition = "2021"\n',
            encoding="utf-8",
        )
        (ws / "crates" / "crate_a" / "src" / "lib.rs").write_text(
            "pub fn a() -> u32 { 1 }\n",
            encoding="utf-8",
        )
        (ws / "crates" / "crate_b" / "Cargo.toml").write_text(
            '[package]\nname = "crate_b"\nversion = "0.1.0"\nedition = "2021"\n\n'
            '[dependencies]\ncrate_a = { path = "../crate_a" }\n',
            encoding="utf-8",
        )
        (ws / "crates" / "crate_b" / "src" / "lib.rs").write_text(
            "pub fn b() -> u32 { crate_a::a() + 1 }\n",
            encoding="utf-8",
        )
        (ws / "crates" / "crate_c" / "Cargo.toml").write_text(
            '[package]\nname = "crate_c"\nversion = "0.1.0"\nedition = "2021"\n',
            encoding="utf-8",
        )
        (ws / "crates" / "crate_c" / "src" / "lib.rs").write_text(
            "pub fn c() -> u32 { 42 }\n",
            encoding="utf-8",
        )

        _init_git_repo(ws)
        _git_commit_all(ws, "initial workspace")

        # Initial main build + prune (saves target/.ci-source-mtimes.json).
        env = dict(os.environ, CARGO_INCREMENTAL="0", CARGO_TARGET_DIR=str(ws / "target"))
        cold = subprocess.run(
            ["cargo", "check", "--workspace"],
            cwd=ws,
            env=env,
            check=True,
            capture_output=True,
            text=True,
        )
        self.assertIn("Checking crate_a", cold.stderr)
        self.assertIn("Checking crate_b", cold.stderr)
        self.assertIn("Checking crate_c", cold.stderr)

        target = ws / "target"
        prune_proc = self.run_script("--target", str(target), cwd=ws)
        self.assertEqual(prune_proc.returncode, 0, prune_proc.stdout + prune_proc.stderr)
        self.assertTrue((target / ".ci-source-mtimes.json").is_file())

        def touch_all_tracked(ts_ns: int) -> None:
            ls = subprocess.run(
                ["git", "ls-files", "-z"],
                cwd=ws,
                check=True,
                capture_output=True,
            )
            for raw in ls.stdout.split(b"\x00"):
                if not raw:
                    continue
                p = ws.joinpath(*raw.decode("utf-8").split("/"))
                if p.is_file() and not p.is_symlink():
                    os.utime(p, ns=(ts_ns, ts_ns))

        # Scenario 1: Zero-Rust-change run after fresh shallow checkout (newer mtimes).
        future_ns = int((time.time() + 10.0) * 1_000_000_000)
        touch_all_tracked(future_ns)

        restore1 = self.run_script("--restore-mtimes", "--target", str(target), cwd=ws)
        self.assertEqual(restore1.returncode, 0, restore1.stdout + restore1.stderr)

        warm = subprocess.run(
            ["cargo", "check", "--workspace"],
            cwd=ws,
            env=env,
            check=True,
            capture_output=True,
            text=True,
        )
        self.assertNotIn("Checking crate_a", warm.stderr)
        self.assertNotIn("Checking crate_b", warm.stderr)
        self.assertNotIn("Checking crate_c", warm.stderr)

        # Scenario 2: PR modifies only crate_a; crate_b depends on crate_a, crate_c is untouched.
        (ws / "crates" / "crate_a" / "src" / "lib.rs").write_text(
            "pub fn a() -> u32 { 2 }\n",
            encoding="utf-8",
        )
        _git_commit_all(ws, "modify crate_a")

        future_ns_2 = int((time.time() + 20.0) * 1_000_000_000)
        touch_all_tracked(future_ns_2)

        restore2 = self.run_script("--restore-mtimes", "--target", str(target), cwd=ws)
        self.assertEqual(restore2.returncode, 0, restore2.stdout + restore2.stderr)

        pr_build = subprocess.run(
            ["cargo", "check", "--workspace"],
            cwd=ws,
            env=env,
            check=True,
            capture_output=True,
            text=True,
        )
        self.assertIn("Checking crate_a", pr_build.stderr)
        self.assertIn("Checking crate_b", pr_build.stderr)
        self.assertNotIn("Checking crate_c", pr_build.stderr)

    def test_prepare_probes_atime_before_rewinding_and_skips_rewind_when_unsupported(self) -> None:
        mod = _load_prune_module()
        target = self.tmp_root / "target"
        unit = target / "debug" / "build" / "dep_a" / "0123456789abcdef" / "out"
        unit.mkdir(parents=True)
        (unit / "libdep_a.rlib").write_bytes(b"data")
        marker = self.tmp_root / "marker-false.json"

        with (
            mock.patch.object(mod, "probe_atime_support", return_value=False) as mock_probe,
            mock.patch.object(mod, "rewind_atimes", return_value=99) as mock_rewind,
        ):
            buf = io.StringIO()
            with redirect_stdout(buf):
                rc = mod.prepare(target, marker)

        self.assertEqual(rc, 0)
        mock_probe.assert_called_once_with(target)
        mock_rewind.assert_not_called()
        self.assertIn("atime_supported=False", buf.getvalue())
        self.assertIn("rewound=0 files", buf.getvalue())
        marker_data = json.loads(marker.read_text(encoding="utf-8"))
        self.assertFalse(marker_data["atime_supported"])

        # When atime IS supported, probe_atime_support must still run before rewind_atimes.
        call_order: list[str] = []

        def record_probe(_dir: Path) -> bool:
            call_order.append("probe")
            return True

        def record_rewind(_dir: Path, _cutoff: float) -> int:
            call_order.append("rewind")
            return 1

        marker_true = self.tmp_root / "marker-true.json"
        with (
            mock.patch.object(mod, "probe_atime_support", side_effect=record_probe),
            mock.patch.object(mod, "rewind_atimes", side_effect=record_rewind),
        ):
            buf_true = io.StringIO()
            with redirect_stdout(buf_true):
                rc_true = mod.prepare(target, marker_true)

        self.assertEqual(rc_true, 0)
        self.assertEqual(call_order, ["probe", "rewind"])
        self.assertIn("atime_supported=True", buf_true.getvalue())
        self.assertIn("rewound=1 files", buf_true.getvalue())

    def test_prepare_skip_atime_rewind_records_build_start_without_probing_or_walking(self) -> None:
        mod = _load_prune_module()
        target = self.tmp_root / "target"
        unit = target / "debug" / "build" / "dep_a" / "0123456789abcdef" / "out"
        unit.mkdir(parents=True)
        (unit / "libdep_a.rlib").write_bytes(b"data")
        marker = self.tmp_root / "marker-skip.json"

        before = time.time() - 1.0
        with (
            mock.patch.object(mod, "probe_atime_support", side_effect=AssertionError("should not probe")) as mock_probe,
            mock.patch.object(mod, "rewind_atimes", side_effect=AssertionError("should not rewind")) as mock_rewind,
        ):
            proc = self.run_script(
                "--prepare",
                "--skip-atime-rewind",
                "--target",
                str(target),
                "--marker",
                str(marker),
            )
        after = time.time() + 1.0

        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        mock_probe.assert_not_called()
        mock_rewind.assert_not_called()
        self.assertIn("atime_supported=False", proc.stdout)
        self.assertIn("rewound=0 files", proc.stdout)
        marker_data = json.loads(marker.read_text(encoding="utf-8"))
        self.assertFalse(marker_data["atime_supported"])
        self.assertGreaterEqual(marker_data["build_start"], before)
        self.assertLessEqual(marker_data["build_start"], after)

        bad = self.run_script("--skip-atime-rewind", "--target", str(target))
        self.assertEqual(bad.returncode, 2, bad.stdout + bad.stderr)
        self.assertIn("--skip-atime-rewind requires --prepare", bad.stderr)

    def test_cargo_units_mode_prunes_unreferenced_modern_and_classic_units_when_atime_unsupported(
        self,
    ) -> None:
        target = self.tmp_root / "target"
        marker = self.tmp_root / "marker.json"
        active_units = self.tmp_root / "active-units.jsonl"

        now = time.time()
        recent_before_build = now - 300.0
        build_start = now - 60.0
        modified_during_build = now - 10.0

        # Modern Cargo 1.100+ units: all have recent mtimes (< 7 days).
        modern_active = target / "debug" / "build" / "dep_a" / "0123456789abcdef" / "out"
        modern_build_script = target / "debug" / "build" / "aws_lc_sys" / "1122334455667788" / "out"
        modern_modified = target / "debug" / "build" / "dep_b" / "abcdef0123456789" / "out"
        modern_stale = target / "debug" / "build" / "dep_a" / "fedcba9876543210" / "out"
        for d in (modern_active, modern_build_script, modern_modified, modern_stale):
            d.mkdir(parents=True)

        f_modern_active = modern_active / "libdep_a-0123456789abcdef.rlib"
        f_modern_bs = modern_build_script / "libaws_lc_sys.a"
        f_modern_modified = modern_modified / "libdep_b-abcdef0123456789.rlib"
        f_modern_stale = modern_stale / "libdep_a-fedcba9876543210.rlib"
        for f, ts in (
            (f_modern_active, recent_before_build),
            (f_modern_bs, recent_before_build),
            (f_modern_modified, modified_during_build),
            (f_modern_stale, recent_before_build),
        ):
            f.write_bytes(b"payload")
            os.utime(f, (ts, ts))

        # Classic Cargo units: all have recent mtimes (< 7 days).
        classic_fp_active = target / "release" / ".fingerprint" / "foo-1111222233334444"
        classic_fp_stale = target / "release" / ".fingerprint" / "foo-5555666677778888"
        classic_build_active = target / "release" / "build" / "bar-9999aaaabbbbcccc" / "out"
        classic_build_stale = target / "release" / "build" / "bar-ddddeeeeffff0000" / "out"
        classic_deps = target / "release" / "deps"
        for d in (
            classic_fp_active,
            classic_fp_stale,
            classic_build_active,
            classic_build_stale,
            classic_deps,
        ):
            d.mkdir(parents=True)

        f_classic_fp_active = classic_fp_active / "lib-foo"
        f_classic_fp_stale = classic_fp_stale / "lib-foo"
        f_classic_build_active = classic_build_active / "generated.rs"
        f_classic_build_stale = classic_build_stale / "generated.rs"
        f_classic_dep_active = classic_deps / "libfoo-1111222233334444.rlib"
        f_classic_dep_stale = classic_deps / "libfoo-5555666677778888.rlib"
        for f in (
            f_classic_fp_active,
            f_classic_fp_stale,
            f_classic_build_active,
            f_classic_build_stale,
            f_classic_dep_active,
            f_classic_dep_stale,
        ):
            f.write_bytes(b"classic")
            os.utime(f, (recent_before_build, recent_before_build))

        marker.write_text(
            json.dumps({"build_start": build_start, "atime_supported": False}),
            encoding="utf-8",
        )

        # Simulate Windows-style Cargo JSON messages (backslashes, fresh: true).
        json_lines = [
            json.dumps(
                {
                    "reason": "compiler-artifact",
                    "fresh": True,
                    "filenames": [
                        r"C:\a\ordinality\target\debug\build\dep_a\0123456789abcdef\out\libdep_a-0123456789abcdef.rlib"
                    ],
                    "executable": None,
                }
            ),
            json.dumps(
                {
                    "reason": "build-script-executed",
                    "out_dir": r"C:\a\ordinality\target\debug\build\aws_lc_sys\1122334455667788\out",
                }
            ),
            json.dumps(
                {
                    "reason": "compiler-artifact",
                    "fresh": True,
                    "filenames": [
                        r"C:\a\ordinality\target\release\deps\libfoo-1111222233334444.rlib"
                    ],
                }
            ),
            json.dumps(
                {
                    "reason": "build-script-executed",
                    "out_dir": r"C:\a\ordinality\target\release\build\bar-9999aaaabbbbcccc\out",
                }
            ),
            json.dumps({"reason": "build-finished", "success": True}),
        ]
        active_units.write_text("\n".join(json_lines) + "\n", encoding="utf-8")

        proc = self.run_script(
            "--target",
            str(target),
            "--marker",
            str(marker),
            "--active-units",
            str(active_units),
        )
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        self.assertIn("mode=cargo-units", proc.stdout)
        self.assertIn("active_units=4", proc.stdout)
        self.assertIn("retained_units=", proc.stdout)
        self.assertIn("MiB freed", proc.stdout)

        # Active and post-build_start units must be preserved.
        self.assertTrue(f_modern_active.exists())
        self.assertTrue(f_modern_bs.exists())
        self.assertTrue(f_modern_modified.exists())
        self.assertTrue(f_classic_fp_active.exists())
        self.assertTrue(f_classic_build_active.exists())
        self.assertTrue(f_classic_dep_active.exists())

        # Unreferenced units must be removed despite recent mtime and atime_supported=False.
        self.assertFalse(modern_stale.parent.exists())
        self.assertFalse(classic_fp_stale.exists())
        self.assertFalse(classic_build_stale.parent.exists())
        self.assertFalse(f_classic_dep_stale.exists())

    def test_cargo_units_unions_multiple_invocations_and_newline_manifest(self) -> None:
        target = self.tmp_root / "target"
        marker = self.tmp_root / "marker.json"
        stream_a = self.tmp_root / "pass-a.jsonl"
        stream_b = self.tmp_root / "pass-b.txt"

        now = time.time()
        recent = now - 600.0
        marker.write_text(
            json.dumps({"build_start": now - 10.0, "atime_supported": False}),
            encoding="utf-8",
        )

        hashes = {
            "feat_a": "aaaa000000000001",
            "feat_b": "bbbb000000000002",
            "feat_c": "cccc000000000003",
            "stale": "dddd000000000004",
        }
        unit_files: dict[str, Path] = {}
        for label, h in hashes.items():
            out_dir = target / "debug" / "build" / "pqvcs_cli" / h / "out"
            out_dir.mkdir(parents=True)
            f = out_dir / f"libpqvcs_cli-{h}.rmeta"
            f.write_bytes(b"rmeta")
            os.utime(f, (recent, recent))
            unit_files[label] = f

        # First file has two concatenated Cargo JSON invocations (feat_a + feat_b).
        stream_a.write_text(
            "\n".join(
                [
                    json.dumps(
                        {
                            "reason": "compiler-artifact",
                            "fresh": True,
                            "filenames": [
                                f"target/debug/build/pqvcs_cli/{hashes['feat_a']}/out/libpqvcs_cli-{hashes['feat_a']}.rmeta"
                            ],
                        }
                    ),
                    json.dumps({"reason": "build-finished", "success": True}),
                    json.dumps(
                        {
                            "reason": "compiler-artifact",
                            "fresh": True,
                            "filenames": [
                                f"target/debug/build/pqvcs_cli/{hashes['feat_b']}/out/libpqvcs_cli-{hashes['feat_b']}.rmeta"
                            ],
                        }
                    ),
                    json.dumps({"reason": "build-finished", "success": True}),
                ]
            )
            + "\n",
            encoding="utf-8",
        )
        # Second file is a newline-delimited active-unit file (bare 16-hex hash).
        stream_b.write_text(f"{hashes['feat_c']}\n", encoding="utf-8")

        proc = self.run_script(
            "--target",
            str(target),
            "--marker",
            str(marker),
            "--active-units",
            str(stream_a),
            "--active-units",
            str(stream_b),
        )
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        self.assertIn("mode=cargo-units", proc.stdout)
        self.assertIn("active_units=3", proc.stdout)

        self.assertTrue(unit_files["feat_a"].exists())
        self.assertTrue(unit_files["feat_b"].exists())
        self.assertTrue(unit_files["feat_c"].exists())
        self.assertFalse(unit_files["stale"].parent.parent.exists())

    def test_cargo_units_fails_open_on_missing_empty_or_malformed_manifest(self) -> None:
        target = self.tmp_root / "target"
        marker = self.tmp_root / "marker.json"

        now = time.time()
        recent = now - 3600.0
        unit_out = target / "debug" / "build" / "dep_a" / "0123456789abcdef" / "out"
        unit_out.mkdir(parents=True)
        unit_file = unit_out / "libdep_a.rlib"
        unit_file.write_bytes(b"keep-me")
        os.utime(unit_file, (recent, recent))

        marker.write_text(
            json.dumps({"build_start": now - 10.0, "atime_supported": False}),
            encoding="utf-8",
        )

        # 1. Missing manifest file.
        missing = self.tmp_root / "does-not-exist.jsonl"
        proc_missing = self.run_script(
            "--target", str(target), "--marker", str(marker), "--active-units", str(missing)
        )
        self.assertEqual(proc_missing.returncode, 0, proc_missing.stdout + proc_missing.stderr)
        self.assertIn("mode=mtime>7d", proc_missing.stdout)
        self.assertIn("warning", proc_missing.stderr.lower())
        self.assertTrue(unit_file.exists())

        # 2. Empty manifest file.
        empty = self.tmp_root / "empty.jsonl"
        empty.write_text("", encoding="utf-8")
        proc_empty = self.run_script(
            "--target", str(target), "--marker", str(marker), "--active-units", str(empty)
        )
        self.assertEqual(proc_empty.returncode, 0, proc_empty.stdout + proc_empty.stderr)
        self.assertIn("mode=mtime>7d", proc_empty.stdout)
        self.assertIn("warning", proc_empty.stderr.lower())
        self.assertTrue(unit_file.exists())

        # 3. Malformed manifest file.
        malformed = self.tmp_root / "malformed.jsonl"
        malformed.write_text("{not valid json\nplain garbage line\n", encoding="utf-8")
        proc_bad = self.run_script(
            "--target", str(target), "--marker", str(marker), "--active-units", str(malformed)
        )
        self.assertEqual(proc_bad.returncode, 0, proc_bad.stdout + proc_bad.stderr)
        self.assertIn("mode=mtime>7d", proc_bad.stdout)
        self.assertIn("warning", proc_bad.stderr.lower())
        self.assertTrue(unit_file.exists())

    @unittest.skipUnless(shutil.which("cargo"), "cargo integration test requires cargo")
    def test_cargo_units_real_cargo_warm_build_preserves_build_script_and_prunes_stale(
        self,
    ) -> None:
        ws = self.tmp_root / "ws-json"
        (ws / "src").mkdir(parents=True)
        (ws / "Cargo.toml").write_text(
            '[package]\nname = "sample_bs"\nversion = "0.1.0"\nedition = "2021"\n',
            encoding="utf-8",
        )
        (ws / "build.rs").write_text(
            'fn main() { println!("cargo:rerun-if-changed=build.rs"); }\n',
            encoding="utf-8",
        )
        (ws / "src" / "lib.rs").write_text("pub fn v() -> u32 { 7 }\n", encoding="utf-8")

        old_src = time.time() - 86400.0
        for p in (ws / "Cargo.toml", ws / "build.rs", ws / "src" / "lib.rs"):
            os.utime(p, (old_src, old_src))

        env = dict(os.environ, CARGO_INCREMENTAL="0")
        subprocess.run(["cargo", "check"], cwd=ws, env=env, check=True, capture_output=True)

        target = ws / "target"
        stale_unit = target / "debug" / "build" / "sample_bs" / "0000000000000000"
        (stale_unit / "out").mkdir(parents=True)
        (stale_unit / "out" / "stale.rlib").write_bytes(b"stale")

        cached_ts = time.time() - 300.0
        for item in target.rglob("*"):
            if item.is_file():
                os.utime(item, (cached_ts, cached_ts))

        marker = self.tmp_root / "marker-json.json"
        marker.write_text(
            json.dumps({"build_start": time.time(), "atime_supported": False}),
            encoding="utf-8",
        )

        # Warm build emits fresh: true compiler-artifact and build-script-executed messages.
        warm_json = subprocess.run(
            ["cargo", "check", "--message-format=json"],
            cwd=ws,
            env=env,
            check=True,
            capture_output=True,
            text=True,
        )
        self.assertNotIn("Checking sample_bs", warm_json.stderr)
        active_units = self.tmp_root / "cargo-active-units.jsonl"
        active_units.write_text(warm_json.stdout, encoding="utf-8")

        prune_proc = self.run_script(
            "--target",
            str(target),
            "--marker",
            str(marker),
            "--active-units",
            str(active_units),
        )
        self.assertEqual(prune_proc.returncode, 0, prune_proc.stdout + prune_proc.stderr)
        self.assertIn("mode=cargo-units", prune_proc.stdout)
        self.assertFalse(stale_unit.exists(), "unreferenced stale unit should be pruned")

        # Subsequent cargo check must still be a warm cache hit (build script & lib preserved).
        warm_after = subprocess.run(
            ["cargo", "check"],
            cwd=ws,
            env=env,
            check=True,
            capture_output=True,
            text=True,
        )
        self.assertNotIn("Checking sample_bs", warm_after.stderr)
        self.assertNotIn("Compiling sample_bs", warm_after.stderr)

    def test_dry_run_with_valid_active_units_reports_summary_without_modifying_target(self) -> None:
        repo = self.tmp_root / "repo-dry-run"
        repo.mkdir()
        _init_git_repo(repo)
        (repo / "lib.rs").write_text("pub fn x() -> u32 { 1 }\n", encoding="utf-8")
        _git_commit_all(repo, "init")

        target = repo / "target"
        marker = self.tmp_root / "dry-run-marker.json"
        active_units = self.tmp_root / "dry-run-active-units.jsonl"

        now = time.time()
        recent = now - 300.0
        marker.write_text(
            json.dumps({"build_start": now - 10.0, "atime_supported": False}),
            encoding="utf-8",
        )

        # Non-reusable directory that real prune would remove.
        doc_file = target / "doc" / "index.html"
        doc_file.parent.mkdir(parents=True)
        doc_file.write_bytes(b"docs")

        # Active and stale modern units.
        active_file = target / "debug" / "build" / "dep_a" / "0123456789abcdef" / "out" / "libdep_a.rlib"
        stale_file = target / "debug" / "build" / "dep_a" / "fedcba9876543210" / "out" / "libdep_a.rlib"
        active_file.parent.mkdir(parents=True)
        stale_file.parent.mkdir(parents=True)
        active_file.write_bytes(b"active-bytes")
        stale_file.write_bytes(b"stale-bytes")
        os.utime(active_file, (recent, recent))
        os.utime(stale_file, (recent, recent))

        active_units.write_text(
            json.dumps(
                {
                    "reason": "compiler-artifact",
                    "fresh": True,
                    "filenames": [str(active_file)],
                }
            )
            + "\n",
            encoding="utf-8",
        )

        proc = self.run_script(
            "--target",
            str(target),
            "--repo",
            str(repo),
            "--marker",
            str(marker),
            "--active-units",
            str(active_units),
            "--dry-run",
        )
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        self.assertIn("[dry-run] would remove", proc.stdout)
        self.assertIn("mode=cargo-units, active_units=1, retained_units=1", proc.stdout)

        # Nothing in target/ should be deleted or written.
        self.assertTrue(doc_file.exists())
        self.assertTrue(active_file.exists())
        self.assertTrue(stale_file.exists())
        self.assertFalse((target / ".ci-source-mtimes.json").exists())

    def test_dry_run_exits_nonzero_when_active_units_has_no_valid_units(self) -> None:
        target = self.tmp_root / "target-dry-empty"
        marker = self.tmp_root / "marker-dry-empty.json"

        unit_file = target / "debug" / "build" / "dep_a" / "0123456789abcdef" / "out" / "libdep_a.rlib"
        unit_file.parent.mkdir(parents=True)
        unit_file.write_bytes(b"keep-me")
        marker.write_text(
            json.dumps({"build_start": time.time() - 10.0, "atime_supported": False}),
            encoding="utf-8",
        )

        missing = self.tmp_root / "missing.jsonl"
        empty = self.tmp_root / "empty.jsonl"
        empty.write_text("", encoding="utf-8")
        malformed = self.tmp_root / "malformed.jsonl"
        malformed.write_text("{bad json\nnot-a-hash\n", encoding="utf-8")

        for label, path in (("missing", missing), ("empty", empty), ("malformed", malformed)):
            with self.subTest(case=label):
                proc = self.run_script(
                    "--target",
                    str(target),
                    "--marker",
                    str(marker),
                    "--active-units",
                    str(path),
                    "--dry-run",
                )
                self.assertNotEqual(proc.returncode, 0, proc.stdout + proc.stderr)
                self.assertIn("no active Cargo units loaded", proc.stderr)
                self.assertTrue(unit_file.exists())
                self.assertFalse((target / ".ci-source-mtimes.json").exists())

    def test_dry_run_rejects_prepare_and_restore_mtimes(self) -> None:
        marker = self.tmp_root / "m.json"
        for extra in (["--prepare", "--marker", str(marker)], ["--restore-mtimes"]):
            with self.subTest(extra=extra):
                proc = self.run_script("--dry-run", *extra)
                self.assertNotEqual(proc.returncode, 0)
                self.assertIn("--dry-run cannot be combined", proc.stderr)

    def test_prunes_stale_and_retains_active_rcgu_dwo_in_modern_and_classic_layouts(self) -> None:
        now = time.time()
        old = now - 3600.0
        build_start = now - 60.0
        recent = now - 10.0

        for mode in ("atime", "cargo-units"):
            with self.subTest(mode=mode):
                target = self.tmp_root / f"target-dwo-{mode}"
                marker = self.tmp_root / f"marker-dwo-{mode}.json"

                # Modern Cargo 1.100+ layout: <profile>/build/<pkg>/<16hex>/out/*.rcgu.dwo
                modern_active = target / "debug" / "build" / "pqvcs_cli" / "0123456789abcdef"
                modern_stale = target / "debug" / "build" / "pqvcs_cli" / "fedcba9876543210"
                for unit in (modern_active, modern_stale):
                    (unit / "fingerprint").mkdir(parents=True)
                    (unit / "out").mkdir(parents=True)

                m_fp_active = modern_active / "fingerprint" / "bin-ord"
                m_dwo_active = (
                    modern_active
                    / "out"
                    / "pqvcs_cli-0123456789abcdef.3a1b2c3d4e5f6a7b.rcgu.dwo"
                )
                m_fp_stale = modern_stale / "fingerprint" / "bin-ord"
                m_dwo_stale = (
                    modern_stale
                    / "out"
                    / "pqvcs_cli-fedcba9876543210.7f6e5d4c3b2a1908.rcgu.dwo"
                )
                for f in (m_fp_active, m_dwo_active, m_fp_stale, m_dwo_stale):
                    f.write_bytes(b"dwo-modern")
                    os.utime(f, (old, old))

                # Classic layout: <profile>/.fingerprint/<pkg>-<16hex>/ + <profile>/deps/*.rcgu.dwo
                classic_fp_active = target / "debug" / ".fingerprint" / "pqvcs_cli-1111222233334444"
                classic_fp_stale = target / "debug" / ".fingerprint" / "pqvcs_cli-5555666677778888"
                classic_deps = target / "debug" / "deps"
                for d in (classic_fp_active, classic_fp_stale, classic_deps):
                    d.mkdir(parents=True)

                c_fp_active = classic_fp_active / "bin-ord"
                c_fp_stale = classic_fp_stale / "bin-ord"
                c_dwo_active = (
                    classic_deps / "pqvcs_cli-1111222233334444.a1b2c3d4e5f60718.rcgu.dwo"
                )
                c_dwo_stale = (
                    classic_deps / "pqvcs_cli-5555666677778888.81706f5e4d3c2b1a.rcgu.dwo"
                )
                for f in (c_fp_active, c_fp_stale, c_dwo_active, c_dwo_stale):
                    f.write_bytes(b"dwo-classic")
                    os.utime(f, (old, old))

                args = ["--target", str(target), "--marker", str(marker)]
                if mode == "atime":
                    os.utime(m_fp_active, (recent, old))
                    os.utime(c_fp_active, (recent, old))
                    marker.write_text(
                        json.dumps({"build_start": build_start, "atime_supported": True}),
                        encoding="utf-8",
                    )
                else:
                    marker.write_text(
                        json.dumps({"build_start": build_start, "atime_supported": False}),
                        encoding="utf-8",
                    )
                    active_units = self.tmp_root / f"active-units-dwo-{mode}.jsonl"
                    active_units.write_text(
                        "\n".join(
                            [
                                json.dumps(
                                    {
                                        "reason": "compiler-artifact",
                                        "fresh": True,
                                        "filenames": [
                                            "target/debug/build/pqvcs_cli/0123456789abcdef/out/ord"
                                        ],
                                    }
                                ),
                                json.dumps(
                                    {
                                        "reason": "compiler-artifact",
                                        "fresh": True,
                                        "filenames": [
                                            "target/debug/deps/pqvcs_cli-1111222233334444"
                                        ],
                                    }
                                ),
                            ]
                        )
                        + "\n",
                        encoding="utf-8",
                    )
                    args.extend(["--active-units", str(active_units)])

                proc = self.run_script(*args)
                self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)

                # Active .rcgu.dwo files must be retained in both layouts.
                self.assertTrue(m_dwo_active.exists())
                self.assertTrue(c_dwo_active.exists())
                # Stale .rcgu.dwo files must be removed in both layouts.
                self.assertFalse(m_dwo_stale.exists())
                self.assertFalse(modern_stale.exists())
                self.assertFalse(c_dwo_stale.exists())
                self.assertFalse(classic_fp_stale.exists())

    @unittest.skipUnless(shutil.which("git"), "manifest tests require git")
    def test_cargo_pathspecs_skip_non_cargo_files_and_keep_include_str_inputs(self) -> None:
        mod = _load_prune_module()
        repo = self.tmp_root / "scoped-repo"
        (repo / "crates" / "demo" / "src").mkdir(parents=True)
        (repo / ".cargo").mkdir(parents=True)
        (repo / "artifacts" / "public-release-gate").mkdir(parents=True)
        (repo / "docs" / "m4").mkdir(parents=True)
        (repo / "scripts").mkdir(parents=True)
        (repo / ".github" / "workflows").mkdir(parents=True)
        (repo / ".gitignore").write_text("/target/\n", encoding="utf-8")

        # Cargo build inputs + compile-time include_str! references (must be kept).
        # Note: optional pathspecs like `src` and `sidecars` intentionally match zero files.
        kept_files = {
            "Cargo.toml": '[workspace]\nmembers = ["crates/demo"]\n',
            "Cargo.lock": "# lockfile\n",
            "rust-toolchain.toml": '[toolchain]\nchannel = "1.100.1"\n',
            "clippy.toml": 'disallowed-methods = []\n',
            ".clippy.toml": 'disallowed-methods = []\n',
            ".cargo/config.toml": "[build]\n",
            "crates/demo/src/lib.rs": "pub fn f() -> u32 { 1 }\n",
            "artifacts/public-release-gate/public-release-packet.schema.json": "{}\n",
            "docs/m4/operations-guide.md": "# Operations Guide\n",
            "scripts/check.sh": "#!/usr/bin/env bash\n",
        }
        # Non-Cargo tracked files (must be skipped).
        skipped_files = {
            "docs/readme.md": "# Readme\n",
            "scripts/helper.py": "print('helper')\n",
            ".github/workflows/ci.yml": "name: ci\n",
        }

        for rel, content in {**kept_files, **skipped_files}.items():
            p = repo.joinpath(*rel.split("/"))
            p.write_text(content, encoding="utf-8")

        _init_git_repo(repo)
        _git_commit_all(repo, "initial")

        old_ns = 1_700_000_000_333_444_500
        for rel in {**kept_files, **skipped_files}:
            os.utime(repo.joinpath(*rel.split("/")), ns=(old_ns, old_ns))
        recorded_ns = {
            rel: repo.joinpath(*rel.split("/")).stat().st_mtime_ns for rel in kept_files
        }

        target = repo / "target"
        target.mkdir(parents=True)
        prune_proc = self.run_script("--target", str(target), cwd=repo)
        self.assertEqual(prune_proc.returncode, 0, prune_proc.stdout + prune_proc.stderr)

        manifest_path = target / ".ci-source-mtimes.json"
        manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
        files = manifest["files"]

        for rel in kept_files:
            self.assertIn(rel, files, f"{rel} should be included in manifest")
        for rel in skipped_files:
            self.assertNotIn(rel, files, f"{rel} should be excluded from manifest")

        # Touch all files to fresh timestamps and verify restore updates only kept files.
        fresh_ns = int(time.time() * 1_000_000_000)
        for rel in {**kept_files, **skipped_files}:
            os.utime(repo.joinpath(*rel.split("/")), ns=(fresh_ns, fresh_ns))
        skipped_fresh_ns = {
            rel: repo.joinpath(*rel.split("/")).stat().st_mtime_ns for rel in skipped_files
        }

        restore_proc = self.run_script("--restore-mtimes", "--target", str(target), cwd=repo)
        self.assertEqual(restore_proc.returncode, 0, restore_proc.stdout + restore_proc.stderr)

        for rel, expected_ns in recorded_ns.items():
            self.assertEqual(repo.joinpath(*rel.split("/")).stat().st_mtime_ns, expected_ns)
        for rel, expected_fresh in skipped_fresh_ns.items():
            self.assertEqual(repo.joinpath(*rel.split("/")).stat().st_mtime_ns, expected_fresh)

        # Optional pathspecs parameter supports custom filters, empty sequence, and None (unscoped).
        custom = mod.discover_clean_tracked_files(repo, pathspecs=("docs/readme.md",))
        self.assertIsNotNone(custom)
        assert custom is not None
        self.assertEqual(custom[1], ["docs/readme.md"])

        empty = mod.discover_clean_tracked_files(repo, pathspecs=())
        self.assertIsNotNone(empty)
        assert empty is not None
        self.assertEqual(empty[1], [])
        self.assertEqual(empty[2], 0)

        unscoped = mod.discover_clean_tracked_files(repo, pathspecs=None)
        self.assertIsNotNone(unscoped)
        assert unscoped is not None
        self.assertIn("docs/readme.md", unscoped[1])
        self.assertIn("scripts/helper.py", unscoped[1])
        self.assertIn("crates/demo/src/lib.rs", unscoped[1])

    def test_remove_tree_single_pass_counts_handles_symlinks_and_oserror(self) -> None:
        mod = _load_prune_module()

        # 1. Nested tree with regular files, empty subdir, and symlink to outside directory.
        outside_dir = self.tmp_root / "outside-target"
        outside_dir.mkdir(parents=True)
        outside_file = outside_dir / "keep.bin"
        outside_file.write_bytes(b"0123456789")

        tree = self.tmp_root / "prune-me"
        nested = tree / "a" / "b"
        empty_sub = tree / "empty"
        nested.mkdir(parents=True)
        empty_sub.mkdir(parents=True)

        f1 = tree / "root.bin"
        f2 = nested / "deep.bin"
        f1.write_bytes(b"abc")       # 3 bytes
        f2.write_bytes(b"defghij")   # 7 bytes

        has_symlinks = True
        dir_link = tree / "a" / "link-to-outside"
        file_link = tree / "link-to-file"
        try:
            os.symlink(outside_dir, dir_link, target_is_directory=True)
            os.symlink(outside_file, file_link)
        except (OSError, NotImplementedError):
            has_symlinks = False

        stats = mod.PruneStats()
        with mock.patch.object(os, "walk", side_effect=AssertionError("remove_tree must not call os.walk")):
            mod.remove_tree(tree, stats)

        self.assertFalse(tree.exists())
        # Outside directory and its file must remain completely untouched.
        self.assertTrue(outside_dir.is_dir())
        self.assertTrue(outside_file.is_file())
        self.assertEqual(outside_file.read_bytes(), b"0123456789")

        expected_files = 4 if has_symlinks else 2
        self.assertEqual(stats.files_removed, expected_files)
        self.assertEqual(stats.bytes_freed, 10)
        # Directories removed: tree, tree/a, tree/a/b, tree/empty -> 4 dirs.
        self.assertEqual(stats.dirs_removed, 4)

        # 2. Failed unlink/rmdir on OSError must not increment stats for failed items.
        busy_tree = self.tmp_root / "busy-tree"
        busy_tree.mkdir(parents=True)
        ok_file = busy_tree / "ok.bin"
        locked_file = busy_tree / "locked.bin"
        ok_file.write_bytes(b"1234")
        locked_file.write_bytes(b"56789")

        real_unlink = os.unlink

        def flaky_unlink(p: str | os.PathLike[str]) -> None:
            if Path(p) == locked_file:
                raise PermissionError("file in use")
            real_unlink(p)

        busy_stats = mod.PruneStats()
        with mock.patch.object(os, "unlink", side_effect=flaky_unlink):
            mod.remove_tree(busy_tree, busy_stats)

        self.assertFalse(ok_file.exists())
        self.assertTrue(locked_file.exists())
        self.assertTrue(busy_tree.exists())
        self.assertEqual(busy_stats.files_removed, 1)
        self.assertEqual(busy_stats.bytes_freed, 4)
        self.assertEqual(busy_stats.dirs_removed, 0)

    def test_parse_package_name_from_id_supports_pkgidspec_and_legacy_formats(self) -> None:
        mod = _load_prune_module()
        cases = (
            ("path+file:///C:/a/ordinality/crates/pqvcs-cli#0.1.0", "pqvcs-cli"),
            ("path+file:///C:/a/ordinality/crates/cli-dir#pqvcs-cli@0.1.0", "pqvcs-cli"),
            ("path+file:///tmp/my%20ws/sample-app#0.2.3", "sample-app"),
            ("registry+https://github.com/rust-lang/crates.io-index#serde@1.0.215", "serde"),
            ("registry+https://github.com/rust-lang/crates.io-index#serde", "serde"),
            ("git+https://github.com/org/my-pkg.git?rev=abcdef#0.1.0", "my-pkg"),
            ("git+https://github.com/org/repo.git?branch=main#custom-pkg@0.4.0", "custom-pkg"),
            ("pqvcs-cli 0.1.0 (path+file:///C:/a/ordinality/crates/pqvcs-cli)", "pqvcs-cli"),
            ("serde 1.0.215 (registry+https://github.com/rust-lang/crates.io-index)", "serde"),
            ("", None),
            ("   ", None),
            ("#0.1.0", None),
            ("path+file:///#0.1.0", None),
        )
        for package_id, expected in cases:
            with self.subTest(package_id=package_id):
                self.assertEqual(mod.parse_package_name_from_id(package_id), expected)

    def test_cargo_units_retains_unhashed_bin_and_example_in_modern_and_classic_layouts(
        self,
    ) -> None:
        target = self.tmp_root / "target-unhashed"
        marker = self.tmp_root / "marker-unhashed.json"
        active_units = self.tmp_root / "active-unhashed.jsonl"

        now = time.time()
        recent_before_build = now - 300.0
        build_start = now - 60.0

        # Modern layout with hyphenated package and target names.
        m_bin = target / "debug" / "build" / "pqvcs-cli" / "1111111111111111"
        m_ex = target / "debug" / "build" / "pqvcs-cli" / "2222222222222222"
        m_test_bin = target / "debug" / "build" / "pqvcs-cli" / "3333333333333333"
        m_stale = target / "debug" / "build" / "pqvcs-cli" / "4444444444444444"
        for unit, fp_name, out_name in (
            (m_bin, "bin-ord-cli", "ord_cli.exe"),
            (m_ex, "example-demo-ex", "demo_ex.exe"),
            (m_test_bin, "bin-ignored-test", "ignored_test.exe"),
            (m_stale, "bin-old-bin", "old_bin.exe"),
        ):
            (unit / "fingerprint").mkdir(parents=True)
            (unit / "out").mkdir(parents=True)
            fp_file = unit / "fingerprint" / fp_name
            out_file = unit / "out" / out_name
            fp_file.write_bytes(b"fp")
            out_file.write_bytes(b"bin")
            os.utime(fp_file, (recent_before_build, recent_before_build))
            os.utime(out_file, (recent_before_build, recent_before_build))

        # Classic layout: .fingerprint/<pkg>-<16hex>/ + matching build/ + deps/.
        c_fp_bin = target / "release" / ".fingerprint" / "pqvcs-cli-aaaa1111bbbb2222"
        c_fp_ex = target / "release" / ".fingerprint" / "my-examples-cccc3333dddd4444"
        c_fp_stale = target / "release" / ".fingerprint" / "pqvcs-cli-eeee5555ffff6666"
        c_build_bin = target / "release" / "build" / "pqvcs-cli-aaaa1111bbbb2222" / "out"
        c_build_stale = target / "release" / "build" / "pqvcs-cli-eeee5555ffff6666" / "out"
        c_deps = target / "release" / "deps"
        for d in (c_fp_bin, c_fp_ex, c_fp_stale, c_build_bin, c_build_stale, c_deps):
            d.mkdir(parents=True)

        classic_files = [
            c_fp_bin / "bin-ord-cli",
            c_fp_ex / "example-demo-ex",
            c_fp_stale / "bin-old-bin",
            c_build_bin / "generated.rs",
            c_build_stale / "generated.rs",
            c_deps / "ord_cli-aaaa1111bbbb2222.d",
            c_deps / "demo_ex-cccc3333dddd4444.d",
            c_deps / "old_bin-eeee5555ffff6666.d",
        ]
        for f in classic_files:
            f.write_bytes(b"classic")
            os.utime(f, (recent_before_build, recent_before_build))

        marker.write_text(
            json.dumps({"build_start": build_start, "atime_supported": False}),
            encoding="utf-8",
        )

        # Only unhashed compiler-artifact records (no 16-hex hashes anywhere in the stream)
        # to verify use_cargo_units activates on unhashed targets alone.
        json_lines = [
            json.dumps(
                {
                    "reason": "compiler-artifact",
                    "package_id": "path+file:///C:/a/ordinality/crates/pqvcs-cli#0.1.0",
                    "target": {"name": "ord-cli", "kind": ["bin"]},
                    "profile": {"test": False},
                    "filenames": [r"C:\a\ordinality\target\debug\ord-cli.exe"],
                    "executable": r"C:\a\ordinality\target\debug\ord-cli.exe",
                    "fresh": True,
                }
            ),
            json.dumps(
                {
                    "reason": "compiler-artifact",
                    "package_id": "path+file:///C:/a/ordinality/crates/pqvcs-cli#0.1.0",
                    "target": {"name": "demo-ex", "kind": ["example"]},
                    "profile": {"test": False},
                    "filenames": [r"C:\a\ordinality\target\debug\examples\demo-ex.exe"],
                    "executable": r"C:\a\ordinality\target\debug\examples\demo-ex.exe",
                    "fresh": True,
                }
            ),
            json.dumps(
                {
                    "reason": "compiler-artifact",
                    "package_id": "my-examples 0.1.0 (path+file:///C:/a/ordinality/examples)",
                    "target": {"name": "demo-ex", "kind": ["example"]},
                    "profile": {"test": False},
                    "filenames": [r"C:\a\ordinality\target\release\examples\demo-ex.exe"],
                    "executable": r"C:\a\ordinality\target\release\examples\demo-ex.exe",
                    "fresh": True,
                }
            ),
            # profile.test=True with no hashes must NOT retain bin-ignored-test.
            json.dumps(
                {
                    "reason": "compiler-artifact",
                    "package_id": "path+file:///C:/a/ordinality/crates/pqvcs-cli#0.1.0",
                    "target": {"name": "ignored-test", "kind": ["bin"]},
                    "profile": {"test": True},
                    "filenames": [r"C:\a\ordinality\target\debug\ignored-test.exe"],
                    "executable": r"C:\a\ordinality\target\debug\ignored-test.exe",
                    "fresh": True,
                }
            ),
            json.dumps({"reason": "build-finished", "success": True}),
        ]
        active_units.write_text("\n".join(json_lines) + "\n", encoding="utf-8")

        proc = self.run_script(
            "--target",
            str(target),
            "--marker",
            str(marker),
            "--active-units",
            str(active_units),
        )
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        self.assertIn("mode=cargo-units, active_units=3", proc.stdout)

        # Active modern bin and example units must be retained.
        self.assertTrue((m_bin / "out" / "ord_cli.exe").exists())
        self.assertTrue((m_ex / "out" / "demo_ex.exe").exists())
        # Non-matching modern units must be pruned.
        self.assertFalse(m_test_bin.exists())
        self.assertFalse(m_stale.exists())

        # Active classic bin/example units and their build/ + deps/ entries must be retained.
        self.assertTrue((c_fp_bin / "bin-ord-cli").exists())
        self.assertTrue((c_fp_ex / "example-demo-ex").exists())
        self.assertTrue((c_build_bin / "generated.rs").exists())
        self.assertTrue((c_deps / "ord_cli-aaaa1111bbbb2222.d").exists())
        self.assertTrue((c_deps / "demo_ex-cccc3333dddd4444.d").exists())
        # Stale classic units and their build/ + deps/ entries must be pruned.
        self.assertFalse(c_fp_stale.exists())
        self.assertFalse(c_build_stale.parent.exists())
        self.assertFalse((c_deps / "old_bin-eeee5555ffff6666.d").exists())

    def test_cargo_units_unhashed_duplicate_pruning_keeps_newest_and_recent_prunes_old(
        self,
    ) -> None:
        target = self.tmp_root / "target-dups"
        marker = self.tmp_root / "marker-dups.json"
        active_units = self.tmp_root / "active-dups.jsonl"

        now = time.time()
        build_start = now - 60.0
        recent_1 = now - 300.0
        recent_2 = now - 600.0
        old_1 = now - (10.0 * 86400.0)
        old_2 = now - (12.0 * 86400.0)

        # Modern duplicates for (my-app, bin-app):
        # - newest (recent_1) -> retained
        # - recent_dup (recent_2, within 7d cutoff) -> retained (multi-feature build)
        # - old_dup (old_1, older than 7d cutoff, not hashed) -> pruned
        # - old_hashed_dup (old_2, older than 7d cutoff, in active_unit_hashes) -> retained
        m_units = {
            "newest": ("1111000000000001", "bin-app", recent_1),
            "recent_dup": ("2222000000000002", "bin-app", recent_2),
            "old_dup": ("3333000000000003", "bin-app", old_1),
            "old_hashed": ("4444000000000004", "bin-app", old_2),
            # Single old unit for active example-solo -> still retained because it is newest.
            "solo_old": ("5555000000000005", "example-solo", old_1),
        }
        m_dirs: dict[str, Path] = {}
        for label, (h, fp_name, ts) in m_units.items():
            unit = target / "debug" / "build" / "my-app" / h
            (unit / "fingerprint").mkdir(parents=True)
            f = unit / "fingerprint" / fp_name
            f.write_bytes(b"fp")
            os.utime(f, (ts, ts))
            m_dirs[label] = unit

        # Classic duplicates for (my-app, bin-app):
        c_units = {
            "newest": ("aaaa000000000001", recent_1),
            "recent_dup": ("bbbb000000000002", recent_2),
            "old_dup": ("cccc000000000003", old_1),
            "old_hashed": ("dddd000000000004", old_2),
        }
        c_deps = target / "release" / "deps"
        c_deps.mkdir(parents=True)
        c_fp_dirs: dict[str, Path] = {}
        c_dep_files: dict[str, Path] = {}
        for label, (h, ts) in c_units.items():
            fp_dir = target / "release" / ".fingerprint" / f"my-app-{h}"
            fp_dir.mkdir(parents=True)
            fp_file = fp_dir / "bin-app"
            fp_file.write_bytes(b"fp")
            os.utime(fp_file, (ts, ts))
            dep_file = c_deps / f"app-{h}.d"
            dep_file.write_bytes(b"dep")
            os.utime(dep_file, (ts, ts))
            c_fp_dirs[label] = fp_dir
            c_dep_files[label] = dep_file

        marker.write_text(
            json.dumps({"build_start": build_start, "atime_supported": False}),
            encoding="utf-8",
        )
        active_units.write_text(
            "\n".join(
                [
                    json.dumps(
                        {
                            "reason": "compiler-artifact",
                            "package_id": "path+file:///repo/crates/my-app#0.1.0",
                            "target": {"name": "app", "kind": ["bin"]},
                            "profile": {"test": False},
                            "filenames": ["target/debug/app"],
                            "executable": "target/debug/app",
                            "fresh": True,
                        }
                    ),
                    json.dumps(
                        {
                            "reason": "compiler-artifact",
                            "package_id": "path+file:///repo/crates/my-app#0.1.0",
                            "target": {"name": "solo", "kind": ["example"]},
                            "profile": {"test": False},
                            "filenames": ["target/debug/examples/solo"],
                            "executable": "target/debug/examples/solo",
                            "fresh": True,
                        }
                    ),
                    # Explicitly keep old_hashed units via active_unit_hashes.
                    "4444000000000004",
                    "dddd000000000004",
                ]
            )
            + "\n",
            encoding="utf-8",
        )

        proc = self.run_script(
            "--target",
            str(target),
            "--marker",
            str(marker),
            "--active-units",
            str(active_units),
            "--max-age-days",
            "7",
        )
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        self.assertIn("mode=cargo-units", proc.stdout)

        # Modern assertions.
        self.assertTrue(m_dirs["newest"].exists())
        self.assertTrue(m_dirs["recent_dup"].exists())
        self.assertFalse(m_dirs["old_dup"].exists())
        self.assertTrue(m_dirs["old_hashed"].exists())
        self.assertTrue(m_dirs["solo_old"].exists())

        # Classic assertions.
        self.assertTrue(c_fp_dirs["newest"].exists())
        self.assertTrue(c_dep_files["newest"].exists())
        self.assertTrue(c_fp_dirs["recent_dup"].exists())
        self.assertTrue(c_dep_files["recent_dup"].exists())
        self.assertFalse(c_fp_dirs["old_dup"].exists())
        self.assertFalse(c_dep_files["old_dup"].exists())
        self.assertTrue(c_fp_dirs["old_hashed"].exists())
        self.assertTrue(c_dep_files["old_hashed"].exists())

    @unittest.skipUnless(shutil.which("cargo"), "cargo integration test requires cargo")
    def test_cargo_units_real_cargo_retains_unhashed_bin_and_example_for_warm_reuse(
        self,
    ) -> None:
        ws = self.tmp_root / "ws-bin-example"
        (ws / "src").mkdir(parents=True)
        (ws / "examples").mkdir(parents=True)
        (ws / "Cargo.toml").write_text(
            '[package]\nname = "sample-app"\nversion = "0.1.0"\nedition = "2021"\n\n'
            '[[bin]]\nname = "sample-bin"\npath = "src/main.rs"\n',
            encoding="utf-8",
        )
        (ws / "src" / "lib.rs").write_text("pub fn v() -> u32 { 42 }\n", encoding="utf-8")
        (ws / "src" / "main.rs").write_text(
            'fn main() { println!("{}", sample_app::v()); }\n', encoding="utf-8"
        )
        (ws / "examples" / "sample-ex.rs").write_text(
            'fn main() { println!("{}", sample_app::v()); }\n', encoding="utf-8"
        )

        old_src = time.time() - 86400.0
        for p in (
            ws / "Cargo.toml",
            ws / "src" / "lib.rs",
            ws / "src" / "main.rs",
            ws / "examples" / "sample-ex.rs",
        ):
            os.utime(p, (old_src, old_src))

        env = dict(os.environ, CARGO_INCREMENTAL="0")
        subprocess.run(
            ["cargo", "test", "--no-run"], cwd=ws, env=env, check=True, capture_output=True
        )
        subprocess.run(
            ["cargo", "build", "--bins", "--examples"],
            cwd=ws,
            env=env,
            check=True,
            capture_output=True,
        )

        target = ws / "target"
        stale_unit = target / "debug" / "build" / "sample-app" / "0000000000000000"
        (stale_unit / "out").mkdir(parents=True)
        (stale_unit / "out" / "stale.rlib").write_bytes(b"stale")

        old_dup_bin = target / "debug" / "build" / "sample-app" / "1111111111111111"
        (old_dup_bin / "fingerprint").mkdir(parents=True)
        old_dup_fp = old_dup_bin / "fingerprint" / "bin-sample-bin"
        old_dup_fp.write_bytes(b"old-dup")

        cached_ts = time.time() - 300.0
        old_dup_ts = time.time() - (10.0 * 86400.0)
        for item in target.rglob("*"):
            if item.is_file():
                ts = old_dup_ts if item == old_dup_fp else cached_ts
                os.utime(item, (ts, ts))

        marker = self.tmp_root / "marker-bin-ex.json"
        marker.write_text(
            json.dumps({"build_start": time.time(), "atime_supported": False}),
            encoding="utf-8",
        )

        warm_test = subprocess.run(
            ["cargo", "test", "--no-run", "--message-format=json"],
            cwd=ws,
            env=env,
            check=True,
            capture_output=True,
            text=True,
        )
        warm_bins = subprocess.run(
            ["cargo", "build", "--bins", "--examples", "--message-format=json"],
            cwd=ws,
            env=env,
            check=True,
            capture_output=True,
            text=True,
        )
        self.assertNotIn("Compiling sample-app", warm_test.stderr)
        self.assertNotIn("Compiling sample-app", warm_bins.stderr)

        units_test = self.tmp_root / "units-test.jsonl"
        units_bins = self.tmp_root / "units-bins.jsonl"
        units_test.write_text(warm_test.stdout, encoding="utf-8")
        units_bins.write_text(warm_bins.stdout, encoding="utf-8")

        prune_proc = self.run_script(
            "--target",
            str(target),
            "--marker",
            str(marker),
            "--active-units",
            str(units_test),
            "--active-units",
            str(units_bins),
        )
        self.assertEqual(prune_proc.returncode, 0, prune_proc.stdout + prune_proc.stderr)
        self.assertIn("mode=cargo-units", prune_proc.stdout)
        self.assertFalse(stale_unit.exists(), "unreferenced stale unit should be pruned")
        self.assertFalse(old_dup_bin.exists(), "old duplicate bin unit should be pruned")

        # Subsequent builds must remain warm cache hits (bin and example units preserved).
        after_test = subprocess.run(
            ["cargo", "test", "--no-run"],
            cwd=ws,
            env=env,
            check=True,
            capture_output=True,
            text=True,
        )
        after_bins = subprocess.run(
            ["cargo", "build", "--bins", "--examples"],
            cwd=ws,
            env=env,
            check=True,
            capture_output=True,
            text=True,
        )
        self.assertNotIn("Compiling sample-app", after_test.stderr)
        self.assertNotIn("Compiling sample-app", after_bins.stderr)

    @unittest.skipUnless(shutil.which("git"), "manifest tests require git")
    def test_parallel_manifest_write_and_restore_with_dirty_and_symlink(self) -> None:
        self.assertGreater(_load_prune_module()._hash_worker_count(12), 1)
        repo, src_dir, target = self.tmp_root / "parallel-repo", self.tmp_root / "parallel-repo" / "crates" / "pkg" / "src", self.tmp_root / "parallel-repo" / "target"
        src_dir.mkdir(parents=True)
        target.mkdir()
        (repo / ".gitignore").write_text("/target/\n", encoding="utf-8")
        files = [src_dir / f"f_{i:02d}.rs" for i in range(11, -1, -1)]
        for idx, p in enumerate(files):
            p.write_text(f"pub const V_{idx}: u32 = {idx};\n", encoding="utf-8")
        dirty = src_dir / "dirty.rs"
        dirty.write_text("pub const D: u32 = 1;\n", encoding="utf-8")
        try:
            os.symlink("f_00.rs", src_dir / "link.rs")
            has_symlink = True
        except (OSError, NotImplementedError):
            has_symlink = False
        _init_git_repo(repo)
        _git_commit_all(repo, "init parallel")
        dirty.write_text("pub const D: u32 = 2;\n", encoding="utf-8")
        recorded_ns = {}
        for idx, p in enumerate(files):
            ts_ns = 1_700_000_000_000_000_000 + (idx + 1) * 1_000_000
            os.utime(p, ns=(ts_ns, ts_ns))
            recorded_ns[p.name] = p.stat().st_mtime_ns
        self.assertEqual(self.run_script("--target", str(target), cwd=repo).returncode, 0)
        manifest = json.loads((target / ".ci-source-mtimes.json").read_text(encoding="utf-8"))
        keys = list(manifest["files"].keys())
        self.assertEqual((manifest["version"], keys, len(keys)), (1, sorted(keys), len(files)))
        self.assertNotIn("crates/pkg/src/dirty.rs", manifest["files"])
        if has_symlink:
            self.assertNotIn("crates/pkg/src/link.rs", manifest["files"])
        files[0].write_text("pub const CHANGED: u32 = 999;\n", encoding="utf-8")
        _git_commit_all(repo, "edit one")
        fresh_ns = int(time.time() * 1_000_000_000)
        [os.utime(p, ns=(fresh_ns, fresh_ns)) for p in (*files, dirty)]
        changed_fresh, dirty_fresh = files[0].stat().st_mtime_ns, dirty.stat().st_mtime_ns
        self.assertEqual(self.run_script("--restore-mtimes", "--target", str(target), cwd=repo).returncode, 0)
        self.assertEqual((files[0].stat().st_mtime_ns, dirty.stat().st_mtime_ns), (changed_fresh, dirty_fresh))
        self.assertEqual({p.name: p.stat().st_mtime_ns for p in files[1:]}, {p.name: recorded_ns[p.name] for p in files[1:]})

    @unittest.skipUnless(shutil.which("git"), "manifest tests require git")
    def test_manifest_and_restore_without_head_skips_rev_parse_verify(self) -> None:
        mod, repo, target = _load_prune_module(), self.tmp_root / "unborn-head-repo", self.tmp_root / "unborn-head-repo" / "target"
        (repo / "src").mkdir(parents=True)
        target.mkdir()
        (repo / ".gitignore").write_text("/target/\n", encoding="utf-8")
        staged = [repo / "src" / f"s{i}.rs" for i in range(4)]
        for idx, p in enumerate(staged):
            p.write_text(f"pub const S{idx}: u32 = {idx};\n", encoding="utf-8")
            os.utime(p, ns=(1_700_000_100_000_000_000, 1_700_000_100_000_000_000))
        _init_git_repo(repo)
        subprocess.run(["git", "add", "src"], cwd=repo, check=True)
        expected_ns, calls, orig_run_git = [p.stat().st_mtime_ns for p in staged], [], mod.run_git
        with mock.patch.object(mod, "run_git", side_effect=lambda r, *a: (calls.append(a), orig_run_git(r, *a))[1]):
            self.assertEqual(self.run_script("--target", str(target), cwd=repo).returncode, 0)
            fresh_ns = int(time.time() * 1_000_000_000)
            [os.utime(p, ns=(fresh_ns, fresh_ns)) for p in staged]
            self.assertEqual(self.run_script("--restore-mtimes", "--target", str(target), cwd=repo).returncode, 0)
        self.assertNotIn(("rev-parse", "--verify", "HEAD"), calls)
        self.assertIn(("diff", "--name-only", "--no-renames", "-z", "HEAD"), calls)
        self.assertEqual([p.stat().st_mtime_ns for p in staged], expected_ns)


if __name__ == "__main__":
    unittest.main()
