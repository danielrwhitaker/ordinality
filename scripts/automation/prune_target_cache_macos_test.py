"""macOS .dSYM bundle and top-level/examples artifact pruning tests for scripts/prune-target-cache.py."""

from __future__ import annotations

import json
import os
import time
from pathlib import Path


def _create_dsym_bundle(
    bundle_dir: Path,
    dwarf_name: str,
    *,
    atime: float,
    mtime: float,
    payload: bytes = b"dwarf-debug-symbols",
) -> Path:
    dwarf_dir = bundle_dir / "Contents" / "Resources" / "DWARF"
    dwarf_dir.mkdir(parents=True, exist_ok=True)
    plist = bundle_dir / "Contents" / "Info.plist"
    dwarf = dwarf_dir / dwarf_name
    plist.write_bytes(b"<plist/>")
    dwarf.write_bytes(payload)
    os.utime(plist, (atime, mtime))
    os.utime(dwarf, (atime, mtime))
    return dwarf


class PruneTargetCacheMacosMixin:
    def test_deps_dsym_bundles_pruned_across_cargo_units_atime_mtime_and_dry_run(self) -> None:
        now = time.time()
        old = now - (10.0 * 86400.0)
        recent_before_build = now - 300.0
        build_start = now - 60.0
        during_build = now - 10.0

        # 1. cargo-units mode (and --dry-run verification).
        target = self.tmp_root / "target-deps-dsym-units"
        deps = target / "debug" / "deps"
        deps.mkdir(parents=True)
        marker = self.tmp_root / "marker-deps-dsym-units.json"
        active_units = self.tmp_root / "active-deps-dsym.jsonl"

        active_dsym = deps / "pqvcs_cli-1111222233334444.dSYM"
        modified_dsym = deps / "pqvcs_sign-2222333344445555.dSYM"
        stale_dsym = deps / "pqvcs_cli-9999aaaabbbbcccc.dSYM"
        stale_dylib_dsym = deps / "libfoo-ddddeeeeffff0000.dylib.dSYM"
        _create_dsym_bundle(active_dsym, "pqvcs_cli", atime=recent_before_build, mtime=recent_before_build)
        _create_dsym_bundle(modified_dsym, "pqvcs_sign", atime=during_build, mtime=during_build)
        _create_dsym_bundle(
            stale_dsym, "pqvcs_cli", atime=recent_before_build, mtime=recent_before_build, payload=b"x" * 2048
        )
        _create_dsym_bundle(
            stale_dylib_dsym, "libfoo.dylib", atime=recent_before_build, mtime=recent_before_build, payload=b"y" * 1024
        )

        # Symlinked .dSYM in deps/ must never be followed.
        outside = self.tmp_root / "outside-dsym"
        outside_dwarf = _create_dsym_bundle(outside, "outside", atime=old, mtime=old)
        symlink_dsym = deps / "linked-aaaa0000bbbb1111.dSYM"
        has_symlink = True
        try:
            os.symlink(outside, symlink_dsym, target_is_directory=True)
        except (OSError, NotImplementedError):
            has_symlink = False

        marker.write_text(
            json.dumps({"build_start": build_start, "atime_supported": False}),
            encoding="utf-8",
        )
        active_units.write_text(
            json.dumps(
                {
                    "reason": "compiler-artifact",
                    "package_id": "path+file:///repo/crates/pqvcs-cli#0.1.0",
                    "target": {"name": "pqvcs-cli", "kind": ["test"]},
                    "profile": {"test": True},
                    "filenames": ["/repo/target/debug/deps/pqvcs_cli-1111222233334444"],
                    "executable": "/repo/target/debug/deps/pqvcs_cli-1111222233334444",
                    "fresh": True,
                }
            )
            + "\n",
            encoding="utf-8",
        )

        dry = self.run_script(
            "--target",
            str(target),
            "--marker",
            str(marker),
            "--active-units",
            str(active_units),
            "--dry-run",
        )
        self.assertEqual(dry.returncode, 0, dry.stdout + dry.stderr)
        self.assertIn("[dry-run] would remove", dry.stdout)
        self.assertIn("mode=cargo-units", dry.stdout)
        self.assertTrue(stale_dsym.is_dir(), "--dry-run must not delete stale .dSYM")
        self.assertTrue(stale_dylib_dsym.is_dir(), "--dry-run must not delete stale .dylib.dSYM")

        proc = self.run_script(
            "--target",
            str(target),
            "--marker",
            str(marker),
            "--active-units",
            str(active_units),
        )
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        self.assertTrue(active_dsym.is_dir())
        self.assertTrue(modified_dsym.is_dir())
        self.assertFalse(stale_dsym.exists())
        self.assertFalse(stale_dylib_dsym.exists())
        self.assertTrue(outside_dwarf.is_file())
        if has_symlink:
            self.assertTrue(symlink_dsym.is_symlink())

        # 2. atime mode: touched .dSYM retained, untouched .dSYM removed.
        target_atime = self.tmp_root / "target-deps-dsym-atime"
        deps_atime = target_atime / "debug" / "deps"
        deps_atime.mkdir(parents=True)
        touched_dsym = deps_atime / "touched-1111111111111111.dSYM"
        untouched_dsym = deps_atime / "untouched-2222222222222222.dSYM"
        _create_dsym_bundle(touched_dsym, "touched", atime=during_build, mtime=recent_before_build)
        _create_dsym_bundle(untouched_dsym, "untouched", atime=recent_before_build, mtime=recent_before_build)
        marker_atime = self.tmp_root / "marker-deps-dsym-atime.json"
        marker_atime.write_text(
            json.dumps({"build_start": build_start, "atime_supported": True}),
            encoding="utf-8",
        )
        proc_atime = self.run_script("--target", str(target_atime), "--marker", str(marker_atime))
        self.assertEqual(proc_atime.returncode, 0, proc_atime.stdout + proc_atime.stderr)
        self.assertIn("mode=atime", proc_atime.stdout)
        self.assertTrue(touched_dsym.is_dir())
        self.assertFalse(untouched_dsym.exists())

        # 3. mtime mode: recent .dSYM retained, old .dSYM removed.
        target_mtime = self.tmp_root / "target-deps-dsym-mtime"
        deps_mtime = target_mtime / "debug" / "deps"
        deps_mtime.mkdir(parents=True)
        recent_dsym = deps_mtime / "recent-3333333333333333.dSYM"
        old_dsym = deps_mtime / "old-4444444444444444.dSYM"
        _create_dsym_bundle(recent_dsym, "recent", atime=recent_before_build, mtime=recent_before_build)
        _create_dsym_bundle(old_dsym, "old", atime=old, mtime=old)
        marker_mtime = self.tmp_root / "marker-deps-dsym-mtime.json"
        marker_mtime.write_text(
            json.dumps({"build_start": build_start, "atime_supported": False}),
            encoding="utf-8",
        )
        proc_mtime = self.run_script(
            "--target", str(target_mtime), "--marker", str(marker_mtime), "--max-age-days", "7"
        )
        self.assertEqual(proc_mtime.returncode, 0, proc_mtime.stdout + proc_mtime.stderr)
        self.assertIn("mode=mtime>7d", proc_mtime.stdout)
        self.assertTrue(recent_dsym.is_dir())
        self.assertFalse(old_dsym.exists())

    def test_top_level_binaries_dsym_and_examples_pruned_across_all_modes(self) -> None:
        now = time.time()
        old = now - (10.0 * 86400.0)
        recent_before_build = now - 300.0
        build_start = now - 60.0
        during_build = now - 10.0

        # 1. cargo-units mode + --dry-run.
        target = self.tmp_root / "target-top-level-units"
        debug = target / "debug"
        examples = debug / "examples"
        (debug / "deps").mkdir(parents=True)
        examples.mkdir(parents=True)

        # Preserve .cargo-lock and target/.ci-source-mtimes.json.
        cargo_lock = debug / ".cargo-lock"
        cargo_lock.write_bytes(b"")
        os.utime(cargo_lock, (old, old))
        mtimes_manifest = target / ".ci-source-mtimes.json"
        mtimes_manifest.write_text(json.dumps({"version": 1, "files": {}}) + "\n", encoding="utf-8")

        # Active binaries: ord and pqvcs-sign + companions.
        for name in ("ord", "pqvcs-sign"):
            bin_file = debug / name
            dep_file = debug / f"{name}.d"
            bin_file.write_bytes(b"active-bin")
            dep_file.write_bytes(b"active-dep")
            os.utime(bin_file, (recent_before_build, recent_before_build))
            os.utime(dep_file, (recent_before_build, recent_before_build))
            _create_dsym_bundle(debug / f"{name}.dSYM", name, atime=recent_before_build, mtime=recent_before_build)

        # Stale top-level binary + companions.
        stale_bin = debug / "obsolete-tool"
        stale_dep = debug / "obsolete-tool.d"
        stale_dsym = debug / "obsolete-tool.dSYM"
        stale_bin.write_bytes(b"stale-bin" * 200)
        stale_dep.write_bytes(b"stale-dep")
        os.utime(stale_bin, (recent_before_build, recent_before_build))
        os.utime(stale_dep, (recent_before_build, recent_before_build))
        _create_dsym_bundle(stale_dsym, "obsolete-tool", atime=recent_before_build, mtime=recent_before_build)

        # Active and stale examples.
        active_ex = examples / "demo-ex"
        active_ex_d = examples / "demo-ex.d"
        active_ex_dsym = examples / "demo-ex.dSYM"
        stale_ex = examples / "old-ex"
        stale_ex_d = examples / "old-ex.d"
        stale_ex_dsym = examples / "old-ex-1234567890abcdef.dSYM"
        for f in (active_ex, active_ex_d, stale_ex, stale_ex_d):
            f.write_bytes(b"example")
            os.utime(f, (recent_before_build, recent_before_build))
        _create_dsym_bundle(active_ex_dsym, "demo-ex", atime=recent_before_build, mtime=recent_before_build)
        _create_dsym_bundle(stale_ex_dsym, "old-ex", atime=recent_before_build, mtime=recent_before_build)

        # Top-level symlink must not be followed.
        outside_file = self.tmp_root / "outside-bin"
        outside_file.write_bytes(b"do-not-delete")
        symlink_bin = debug / "linked-bin"
        has_symlink = True
        try:
            os.symlink(outside_file, symlink_bin)
        except (OSError, NotImplementedError):
            has_symlink = False

        marker = self.tmp_root / "marker-top-level.json"
        marker.write_text(
            json.dumps({"build_start": build_start, "atime_supported": False}),
            encoding="utf-8",
        )
        active_units = self.tmp_root / "active-top-level.jsonl"
        active_units.write_text(
            "\n".join(
                [
                    json.dumps(
                        {
                            "reason": "compiler-artifact",
                            "package_id": "path+file:///repo/crates/pqvcs-cli#0.1.0",
                            "target": {"name": "ord", "kind": ["bin"]},
                            "profile": {"test": False},
                            "filenames": ["/repo/target/debug/ord"],
                            "executable": "/repo/target/debug/ord",
                            "fresh": True,
                        }
                    ),
                    json.dumps(
                        {
                            "reason": "compiler-artifact",
                            "package_id": "path+file:///repo/crates/pqvcs-sign#0.1.0",
                            "target": {"name": "pqvcs-sign", "kind": ["bin"]},
                            "profile": {"test": False},
                            "filenames": ["/repo/target/debug/pqvcs-sign"],
                            "executable": "/repo/target/debug/pqvcs-sign",
                            "fresh": True,
                        }
                    ),
                    json.dumps(
                        {
                            "reason": "compiler-artifact",
                            "package_id": "path+file:///repo/crates/pqvcs-cli#0.1.0",
                            "target": {"name": "demo-ex", "kind": ["example"]},
                            "profile": {"test": False},
                            "filenames": ["/repo/target/debug/examples/demo-ex"],
                            "executable": "/repo/target/debug/examples/demo-ex",
                            "fresh": True,
                        }
                    ),
                ]
            )
            + "\n",
            encoding="utf-8",
        )

        dry = self.run_script(
            "--target",
            str(target),
            "--marker",
            str(marker),
            "--active-units",
            str(active_units),
            "--dry-run",
        )
        self.assertEqual(dry.returncode, 0, dry.stdout + dry.stderr)
        self.assertIn("[dry-run] would remove", dry.stdout)
        self.assertTrue(stale_bin.is_file())
        self.assertTrue(stale_dsym.is_dir())
        self.assertTrue(stale_ex_dsym.is_dir())

        proc = self.run_script(
            "--target",
            str(target),
            "--marker",
            str(marker),
            "--active-units",
            str(active_units),
        )
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        for name in ("ord", "pqvcs-sign"):
            self.assertTrue((debug / name).is_file())
            self.assertTrue((debug / f"{name}.d").is_file())
            self.assertTrue((debug / f"{name}.dSYM").is_dir())
        self.assertTrue(active_ex.is_file())
        self.assertTrue(active_ex_d.is_file())
        self.assertTrue(active_ex_dsym.is_dir())
        self.assertTrue(cargo_lock.is_file())
        self.assertTrue(mtimes_manifest.is_file())
        self.assertFalse(stale_bin.exists())
        self.assertFalse(stale_dep.exists())
        self.assertFalse(stale_dsym.exists())
        self.assertFalse(stale_ex.exists())
        self.assertFalse(stale_ex_d.exists())
        self.assertFalse(stale_ex_dsym.exists())
        self.assertTrue(outside_file.is_file())
        if has_symlink:
            self.assertTrue(symlink_bin.is_symlink())

        # 2. atime mode for top-level binaries and .dSYM bundles.
        target_atime = self.tmp_root / "target-top-atime"
        debug_a = target_atime / "debug"
        (debug_a / "deps").mkdir(parents=True)
        keep_a = debug_a / "ord"
        stale_a = debug_a / "old-bin"
        keep_a.write_bytes(b"k")
        stale_a.write_bytes(b"s")
        os.utime(keep_a, (during_build, recent_before_build))
        os.utime(stale_a, (recent_before_build, recent_before_build))
        _create_dsym_bundle(debug_a / "ord.dSYM", "ord", atime=during_build, mtime=recent_before_build)
        _create_dsym_bundle(debug_a / "old-bin.dSYM", "old-bin", atime=recent_before_build, mtime=recent_before_build)
        marker_a = self.tmp_root / "marker-top-atime.json"
        marker_a.write_text(json.dumps({"build_start": build_start, "atime_supported": True}), encoding="utf-8")
        proc_a = self.run_script("--target", str(target_atime), "--marker", str(marker_a))
        self.assertEqual(proc_a.returncode, 0, proc_a.stdout + proc_a.stderr)
        self.assertIn("mode=atime", proc_a.stdout)
        self.assertTrue(keep_a.is_file())
        self.assertTrue((debug_a / "ord.dSYM").is_dir())
        self.assertFalse(stale_a.exists())
        self.assertFalse((debug_a / "old-bin.dSYM").exists())

        # 3. mtime mode for top-level binaries and .dSYM bundles.
        target_mtime = self.tmp_root / "target-top-mtime"
        debug_m = target_mtime / "debug"
        (debug_m / "deps").mkdir(parents=True)
        keep_m = debug_m / "ord"
        stale_m = debug_m / "old-bin"
        keep_m.write_bytes(b"k")
        stale_m.write_bytes(b"s")
        os.utime(keep_m, (recent_before_build, recent_before_build))
        os.utime(stale_m, (old, old))
        _create_dsym_bundle(debug_m / "ord.dSYM", "ord", atime=recent_before_build, mtime=recent_before_build)
        _create_dsym_bundle(debug_m / "old-bin.dSYM", "old-bin", atime=old, mtime=old)
        marker_m = self.tmp_root / "marker-top-mtime.json"
        marker_m.write_text(json.dumps({"build_start": build_start, "atime_supported": False}), encoding="utf-8")
        proc_m = self.run_script("--target", str(target_mtime), "--marker", str(marker_m), "--max-age-days", "7")
        self.assertEqual(proc_m.returncode, 0, proc_m.stdout + proc_m.stderr)
        self.assertIn("mode=mtime>7d", proc_m.stdout)
        self.assertTrue(keep_m.is_file())
        self.assertTrue((debug_m / "ord.dSYM").is_dir())
        self.assertFalse(stale_m.exists())
        self.assertFalse((debug_m / "old-bin.dSYM").exists())
