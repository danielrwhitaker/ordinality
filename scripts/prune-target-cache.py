#!/usr/bin/env python3
"""Trim non-reusable and stale artifacts from a Cargo `target/` directory
before saving it to GitHub Actions cache.

Supports three phases:

1. Optional `--restore-mtimes` phase (run right after `actions/cache/restore`
   and before the Cargo build):
   - Reads `target/.ci-source-mtimes.json` (saved with the target cache).
   - Hashes each clean tracked Cargo input file from `git ls-files -z -- <pathspecs>`
     and restores its exact `st_mtime_ns` via `os.utime(path, ns=(mtime_ns, mtime_ns))`
     only when its SHA-256 digest matches the manifest entry.
   - Fails open with exit code `0` and a warning if `git` is unavailable or
     the manifest is missing, unreadable, or has an unrecognized version.

2. Optional `--prepare` phase (run right after `actions/cache/restore` and
   before the Cargo build):
   - Probes whether the filesystem updates `atime` on file reads.
   - When `atime` is supported, rewinds `atime` of restored files in `target/`
     without modifying `mtime` so `relatime` filesystems record reads on reused
     fingerprints. Skips rewinding when `atime` is unsupported (e.g., Windows
     NTFS with last-access updates disabled).
   - Writes a JSON marker file (`--marker`) containing `build_start` and
     `atime_supported`.

3. Default prune phase (run after the Cargo build and before
   `actions/cache/save`):
   - Always removes non-reusable directories (`target/doc`, `target/tmp`,
     `target/nextest`, `target/package`, `target/criterion`,
     `target/llvm-cov-target`, and `<profile>/incremental`).
   - If one or more `--active-units` files yield a non-empty set of active
     Cargo unit hashes (from Cargo JSON `compiler-artifact` /
     `build-script-executed` streams or newline-delimited unit manifests),
     retains all active unit hashes (plus units modified at or after
     `build_start`) and removes all other stale modern and classic build units
     regardless of `atime_supported`.
   - Otherwise, if `--marker` reports `atime_supported: true`, removes Cargo
     build units (both Cargo 1.100+ `<profile>/build/<pkg>/<16hex>/` units and
     classic `<profile>/.fingerprint/<pkg>-<16hex>/` + matching `deps/` and
     `build/` entries) that were completely untouched during the current build
     (`max(atime, mtime) < build_start`), while keeping rebuilt and warm-reused
     units intact.
   - Otherwise, safely falls back to pruning build units and stale files whose
     newest `mtime` is older than `--max-age-days` (default: 7).
   - Removes empty subdirectories bottom-up.
   - Writes/preserves `target/.ci-source-mtimes.json` mapping each clean
     tracked POSIX relative path to its SHA-256 hex digest and `st_mtime_ns`.

Usage:
    python3 scripts/prune-target-cache.py --restore-mtimes [--target PATH] [--repo PATH]
    python3 scripts/prune-target-cache.py --prepare [--skip-atime-rewind] [--target PATH] --marker PATH
    python3 scripts/prune-target-cache.py [--target PATH] [--marker PATH] [--active-units PATH ...] [--max-age-days N] [--repo PATH] [--dry-run]
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import stat
import subprocess
import sys
import tempfile
import importlib.util
import time
from collections.abc import Sequence
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
from pathlib import Path

try:
    from scripts import prune_target_cache_units as _units
except ModuleNotFoundError:
    _units_path = Path(__file__).resolve().with_name("prune_target_cache_units.py")
    _units_spec = importlib.util.spec_from_file_location("prune_target_cache_units", _units_path)
    assert _units_spec is not None and _units_spec.loader is not None
    _units = importlib.util.module_from_spec(_units_spec)
    sys.modules[_units_spec.name] = _units
    _units_spec.loader.exec_module(_units)

CLASSIC_HASH_SUFFIX_RE = _units.CLASSIC_HASH_SUFFIX_RE
HEX_HASH_RE = _units.HEX_HASH_RE
ActiveCargoUnits = _units.ActiveCargoUnits
extract_unit_hashes_from_path = _units.extract_unit_hashes_from_path
_is_dir_unit_retained = _units.is_dir_unit_retained
_is_file_unit_retained = _units.is_file_unit_retained
load_active_unit_hashes = _units.load_active_unit_hashes
load_active_units = _units.load_active_units
parse_package_name_from_id = _units.parse_package_name_from_id
_prune_profile_top_level_artifacts = _units.prune_profile_top_level_artifacts
_select_retained_unhashed_units = _units.select_retained_unhashed_units
unit_timestamps = _units.unit_timestamps

SOURCE_MTIMES_MANIFEST = ".ci-source-mtimes.json"
SOURCE_MTIMES_VERSION = 1

# Tracked Cargo build inputs, Clippy configs, and compile-time `include_str!`-referenced files.
CARGO_INPUT_PATHSPECS: tuple[str, ...] = (
    "Cargo.toml",
    "Cargo.lock",
    "rust-toolchain.toml",
    "clippy.toml",
    ".clippy.toml",
    ".cargo",
    "crates",
    "sidecars",
    "src",
    "artifacts",
    "docs/m4/operations-guide.md",
    "scripts/check.sh",
)

NON_REUSABLE_TOP_DIRS = (
    "doc",
    "tmp",
    "nextest",
    "package",
    "criterion",
    "llvm-cov-target",
)


@dataclass
class PruneStats:
    files_removed: int = 0
    dirs_removed: int = 0
    bytes_freed: int = 0
    units_retained: int = 0


def probe_atime_support(directory: Path) -> bool:
    """Return True if reading a file in `directory` updates its st_atime."""
    directory.mkdir(parents=True, exist_ok=True)
    fd, raw_path = tempfile.mkstemp(prefix=".prune-atime-probe-", dir=str(directory))
    probe = Path(raw_path)
    try:
        os.write(fd, b"probe\n")
        os.close(fd)
        fd = -1
        old_ts = time.time() - 86400.0
        os.utime(probe, (old_ts, old_ts))
        with probe.open("rb") as handle:
            _ = handle.read()
        after_atime = probe.stat().st_atime
        return after_atime > old_ts + 3600.0
    except OSError:
        return False
    finally:
        if fd != -1:
            try:
                os.close(fd)
            except OSError:
                pass
        try:
            probe.unlink(missing_ok=True)
        except OSError:
            pass


def rewind_atimes(target_dir: Path, cutoff: float) -> int:
    """Rewind st_atime to <= min(st_mtime, cutoff) without altering st_mtime."""
    rewound = 0
    for root, _dirs, files in os.walk(target_dir):
        for name in files:
            path = Path(root) / name
            try:
                if path.is_symlink():
                    continue
                st = path.stat()
                new_atime = min(st.st_mtime, cutoff)
                if st.st_atime > new_atime:
                    os.utime(path, (new_atime, st.st_mtime))
                    rewound += 1
            except OSError:
                continue
    return rewound


def prepare(
    target_dir: Path,
    marker_path: Path,
    *,
    skip_atime_rewind: bool = False,
) -> int:
    start = time.monotonic()
    now = time.time()
    rewound = 0

    if skip_atime_rewind:
        atime_supported = False
    elif target_dir.is_dir():
        atime_supported = probe_atime_support(target_dir)
        if atime_supported:
            rewound = rewind_atimes(target_dir, now - 2.0)
    else:
        probe_dir = target_dir.parent if target_dir.parent.is_dir() else Path.cwd()
        atime_supported = probe_atime_support(probe_dir)

    build_start = time.time()
    marker_path.parent.mkdir(parents=True, exist_ok=True)
    payload = {
        "build_start": build_start,
        "atime_supported": atime_supported,
    }
    marker_path.write_text(json.dumps(payload) + "\n", encoding="utf-8")

    elapsed = time.monotonic() - start
    print(
        f"prune-target-cache: prepared marker at {marker_path} "
        f"(atime_supported={atime_supported}, rewound={rewound} files in {elapsed:.2f}s)"
    )
    return 0


def remove_file(path: Path, stats: PruneStats, *, dry_run: bool = False) -> None:
    try:
        size = 0 if path.is_symlink() else path.stat().st_size
        if not dry_run:
            path.unlink()
        stats.files_removed += 1
        stats.bytes_freed += size
    except OSError:
        pass


def remove_tree(path: Path, stats: PruneStats, *, dry_run: bool = False) -> None:
    if not path.exists() and not path.is_symlink():
        return
    if path.is_symlink() or not path.is_dir():
        remove_file(path, stats, dry_run=dry_run)
        return

    def _remove_dir(current: Path) -> None:
        try:
            with os.scandir(current) as it:
                entries = list(it)
        except OSError:
            return
        for entry in entries:
            try:
                is_link = entry.is_symlink()
                if not is_link and entry.is_dir(follow_symlinks=False):
                    _remove_dir(Path(entry.path))
                    continue
                size = 0 if is_link else entry.stat(follow_symlinks=False).st_size
                if not dry_run:
                    os.unlink(entry.path)
                stats.files_removed += 1
                stats.bytes_freed += size
            except OSError:
                # Best-effort fallback if a handle is briefly busy on Windows.
                continue
        try:
            if not dry_run:
                os.rmdir(current)
            stats.dirs_removed += 1
        except OSError:
            # Best-effort fallback if a handle is briefly busy on Windows.
            pass

    _remove_dir(path)


def discover_profile_dirs(target_dir: Path) -> list[Path]:
    """Find `<target>/<profile>` and `<target>/<triple>/<profile>` directories."""
    profile_dirs: list[Path] = []
    markers = ("build", ".fingerprint", "deps", "incremental")

    def is_profile_dir(candidate: Path) -> bool:
        return any((candidate / m).is_dir() for m in markers)

    if not target_dir.is_dir():
        return profile_dirs

    for child in sorted(target_dir.iterdir()):
        if not child.is_dir() or child.is_symlink():
            continue
        if child.name in NON_REUSABLE_TOP_DIRS:
            continue
        if is_profile_dir(child):
            profile_dirs.append(child)
        else:
            for grandchild in sorted(child.iterdir()):
                if grandchild.is_dir() and not grandchild.is_symlink() and is_profile_dir(grandchild):
                    profile_dirs.append(grandchild)
    return profile_dirs


def prune_modern_build_units(
    build_dir: Path,
    *,
    active_unit_hashes: set[str] | None,
    active_unhashed_targets: set[tuple[str, str]] | None = None,
    use_atime: bool,
    build_start: float | None,
    mtime_cutoff: float,
    stats: PruneStats,
    dry_run: bool = False,
) -> None:
    """Prune Cargo 1.100+ `<profile>/build/<pkg>/<16hex>/` unit directories."""
    if not build_dir.is_dir():
        return

    use_cargo_units = bool(active_unit_hashes) or bool(active_unhashed_targets)
    targets_by_pkg: dict[str, set[str]] = {}
    if active_unhashed_targets:
        for pkg_name, fp_name in active_unhashed_targets:
            targets_by_pkg.setdefault(pkg_name, set()).add(fp_name)

    for pkg_dir in sorted(build_dir.iterdir()):
        if not pkg_dir.is_dir() or pkg_dir.is_symlink():
            continue
        # Classic layout uses `<pkg>-<16hex>` directly under `build/`; skip here.
        if CLASSIC_HASH_SUFFIX_RE.search(pkg_dir.name):
            continue

        unit_entries: list[tuple[Path, str]] = []
        for unit_dir in sorted(pkg_dir.iterdir()):
            if not unit_dir.is_dir() or unit_dir.is_symlink():
                continue
            unit_hash = unit_dir.name.lower()
            if not HEX_HASH_RE.match(unit_hash):
                continue
            unit_entries.append((unit_dir, unit_hash))

        retained_unhashed: set[Path] = set()
        pkg_targets = targets_by_pkg.get(pkg_dir.name)
        if use_cargo_units and pkg_targets:
            matches_by_target: dict[tuple[str, str], list[tuple[Path, float]]] = {}
            for unit_dir, _unit_hash in unit_entries:
                fp_dir = unit_dir / "fingerprint"
                matched_fps = [fp for fp in pkg_targets if (fp_dir / fp).is_file()]
                if not matched_fps:
                    continue
                max_mtime = unit_timestamps(unit_dir)[0]
                for fp_name in matched_fps:
                    matches_by_target.setdefault((pkg_dir.name, fp_name), []).append(
                        (unit_dir, max_mtime)
                    )
            retained_unhashed = _select_retained_unhashed_units(
                matches_by_target,
                mtime_cutoff=mtime_cutoff,
            )

        for unit_dir, unit_hash in unit_entries:
            if unit_dir in retained_unhashed or _is_dir_unit_retained(
                unit_dir,
                unit_hash,
                active_unit_hashes=active_unit_hashes,
                use_cargo_units=use_cargo_units,
                use_atime=use_atime,
                build_start=build_start,
                mtime_cutoff=mtime_cutoff,
            ):
                stats.units_retained += 1
            else:
                remove_tree(unit_dir, stats, dry_run=dry_run)


def prune_classic_units(
    profile_dir: Path,
    *,
    active_unit_hashes: set[str] | None,
    active_unhashed_targets: set[tuple[str, str]] | None = None,
    use_atime: bool,
    build_start: float | None,
    mtime_cutoff: float,
    stats: PruneStats,
    dry_run: bool = False,
) -> None:
    """Prune classic `<profile>/.fingerprint/<pkg>-<16hex>/`, `deps/`, and `build/`."""
    fp_dir = profile_dir / ".fingerprint"
    deps_dir = profile_dir / "deps"
    build_dir = profile_dir / "build"

    use_cargo_units = bool(active_unit_hashes) or bool(active_unhashed_targets)
    targets_by_pkg: dict[str, set[str]] = {}
    if active_unhashed_targets:
        for pkg_name, fp_name in active_unhashed_targets:
            targets_by_pkg.setdefault(pkg_name, set()).add(fp_name)

    active_hashes: set[str] = set()
    stale_hashes: set[str] = set()

    if fp_dir.is_dir():
        fp_entries: list[tuple[Path, str, str]] = []
        for entry in sorted(fp_dir.iterdir()):
            if not entry.is_dir() or entry.is_symlink():
                continue
            match = CLASSIC_HASH_SUFFIX_RE.search(entry.name.lower())
            if not match:
                continue
            pkg_name = entry.name[: match.start()]
            unit_hash = match.group(1)
            fp_entries.append((entry, pkg_name, unit_hash))

        retained_unhashed: set[Path] = set()
        if use_cargo_units and targets_by_pkg:
            matches_by_target: dict[tuple[str, str], list[tuple[Path, float]]] = {}
            for entry, pkg_name, _unit_hash in fp_entries:
                pkg_targets = targets_by_pkg.get(pkg_name)
                if not pkg_targets:
                    continue
                matched_fps = [fp for fp in pkg_targets if (entry / fp).is_file()]
                if not matched_fps:
                    continue
                max_mtime = unit_timestamps(entry)[0]
                for fp_name in matched_fps:
                    matches_by_target.setdefault((pkg_name, fp_name), []).append(
                        (entry, max_mtime)
                    )
            retained_unhashed = _select_retained_unhashed_units(
                matches_by_target,
                mtime_cutoff=mtime_cutoff,
            )

        for entry, _pkg_name, unit_hash in fp_entries:
            if entry in retained_unhashed or _is_dir_unit_retained(
                entry,
                unit_hash,
                active_unit_hashes=active_unit_hashes,
                use_cargo_units=use_cargo_units,
                use_atime=use_atime,
                build_start=build_start,
                mtime_cutoff=mtime_cutoff,
            ):
                active_hashes.add(unit_hash)
                stats.units_retained += 1
            else:
                stale_hashes.add(unit_hash)
                remove_tree(entry, stats, dry_run=dry_run)

    if build_dir.is_dir():
        for entry in sorted(build_dir.iterdir()):
            if not entry.is_dir() or entry.is_symlink():
                continue
            match = CLASSIC_HASH_SUFFIX_RE.search(entry.name.lower())
            if not match:
                continue
            unit_hash = match.group(1)
            if unit_hash in active_hashes:
                continue
            if not use_cargo_units and unit_hash in stale_hashes:
                remove_tree(entry, stats, dry_run=dry_run)
                continue
            if _is_dir_unit_retained(
                entry,
                unit_hash,
                active_unit_hashes=active_unit_hashes,
                use_cargo_units=use_cargo_units,
                use_atime=use_atime,
                build_start=build_start,
                mtime_cutoff=mtime_cutoff,
            ):
                active_hashes.add(unit_hash)
                stats.units_retained += 1
            else:
                remove_tree(entry, stats, dry_run=dry_run)

    if deps_dir.is_dir():
        for entry in sorted(deps_dir.iterdir()):
            if entry.is_symlink():
                continue
            is_dir = entry.is_dir()
            if (is_dir and not entry.name.lower().endswith(".dsym")) or (not is_dir and not entry.is_file()):
                continue
            match = CLASSIC_HASH_SUFFIX_RE.search(entry.name.lower())
            if not match:
                continue
            unit_hash = match.group(1)
            if unit_hash in active_hashes:
                continue
            remove_fn = remove_tree if is_dir else remove_file
            if not use_cargo_units and unit_hash in stale_hashes:
                remove_fn(entry, stats, dry_run=dry_run)
                continue
            retained = (_is_dir_unit_retained if is_dir else _is_file_unit_retained)(
                entry,
                unit_hash,
                active_unit_hashes=active_unit_hashes,
                use_cargo_units=use_cargo_units,
                use_atime=use_atime,
                build_start=build_start,
                mtime_cutoff=mtime_cutoff,
            )
            if retained:
                if use_cargo_units:
                    active_hashes.add(unit_hash)
                    stats.units_retained += 1
            else:
                remove_fn(entry, stats, dry_run=dry_run)


def remove_empty_dirs(target_dir: Path, stats: PruneStats) -> None:
    """Remove empty subdirectories beneath `target_dir` without removing `target_dir`."""
    for root, dirs, files in os.walk(target_dir, topdown=False):
        current = Path(root)
        if current == target_dir:
            continue
        if dirs or files:
            # Re-check because children may have been removed in earlier iterations.
            try:
                if any(current.iterdir()):
                    continue
            except OSError:
                continue
        try:
            current.rmdir()
            stats.dirs_removed += 1
        except OSError:
            pass


def load_marker(marker_path: Path | None) -> tuple[float | None, bool]:
    if marker_path is None or not marker_path.is_file():
        return None, False
    try:
        data = json.loads(marker_path.read_text(encoding="utf-8"))
        build_start = float(data["build_start"])
        atime_supported = bool(data.get("atime_supported", False))
        return build_start, atime_supported
    except (OSError, ValueError, KeyError, TypeError):
        return None, False


def run_git(repo: Path, *args: str) -> subprocess.CompletedProcess[bytes] | None:
    try:
        return subprocess.run(
            ["git", "-C", str(repo), *args],
            capture_output=True,
            check=False,
        )
    except OSError as exc:
        print(
            f"prune-target-cache: warning: git unavailable ({exc}); skipping source mtime manifest.",
            file=sys.stderr,
        )
        return None


def discover_clean_tracked_files(
    repo: Path,
    pathspecs: Sequence[str] | None = CARGO_INPUT_PATHSPECS,
) -> tuple[Path, list[str], int, int] | None:
    """Return (repo_root, sorted_clean_posix_paths, total_tracked, dirty_count) or None."""
    top_proc = run_git(repo, "rev-parse", "--show-toplevel")
    if top_proc is None:
        return None
    if top_proc.returncode != 0:
        err = top_proc.stderr.decode("utf-8", errors="replace").strip()
        print(
            f"prune-target-cache: warning: not a git repository ({err}); skipping source mtime manifest.",
            file=sys.stderr,
        )
        return None

    repo_root = Path(os.fsdecode(top_proc.stdout.rstrip(b"\r\n")))

    if pathspecs is None:
        ls_proc = run_git(repo_root, "ls-files", "-z")
    elif not pathspecs:
        return repo_root, [], 0, 0
    else:
        ls_proc = run_git(repo_root, "ls-files", "-z", "--", *pathspecs)
    if ls_proc is None:
        return None
    if ls_proc.returncode != 0:
        err = ls_proc.stderr.decode("utf-8", errors="replace").strip()
        print(
            f"prune-target-cache: warning: git ls-files failed ({err}); skipping source mtime manifest.",
            file=sys.stderr,
        )
        return None

    tracked_raw = [entry for entry in ls_proc.stdout.split(b"\x00") if entry]
    total_tracked = len(tracked_raw)

    dirty: set[bytes] = set()
    diff_proc = run_git(repo_root, "diff", "--name-only", "--no-renames", "-z", "HEAD")
    if diff_proc is not None and diff_proc.returncode == 0:
        dirty = {entry for entry in diff_proc.stdout.split(b"\x00") if entry}

    clean_paths: list[str] = []
    dirty_count = 0
    for raw in tracked_raw:
        if raw in dirty:
            dirty_count += 1
            continue
        try:
            rel_str = raw.decode("utf-8")
        except UnicodeDecodeError:
            continue
        clean_paths.append(rel_str)

    clean_paths.sort()
    return repo_root, clean_paths, total_tracked, dirty_count


def _hash_worker_count(file_count: int) -> int:
    return 1 if file_count <= 1 else max(1, min(8, (os.cpu_count() or 1) * 2, file_count))


def _map_bounded(fn, items):
    workers = _hash_worker_count(len(items))
    if workers <= 1:
        return [fn(item) for item in items]
    with ThreadPoolExecutor(max_workers=workers) as pool:
        return list(pool.map(fn, items))


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        while True:
            chunk = handle.read(65536)
            if not chunk:
                break
            digest.update(chunk)
    return digest.hexdigest()


def write_source_mtimes_manifest(
    target_dir: Path,
    repo: Path,
    pathspecs: Sequence[str] | None = CARGO_INPUT_PATHSPECS,
) -> int:
    """Write `target/.ci-source-mtimes.json` for clean tracked regular files matching `pathspecs`."""
    start = time.monotonic()
    discovered = discover_clean_tracked_files(repo, pathspecs=pathspecs)
    if discovered is None:
        return 0

    repo_root, clean_paths, total_tracked, dirty_count = discovered
    entries: dict[str, dict[str, object]] = {}
    skipped = dirty_count

    def _hash_entry(rel_str: str) -> tuple[str, dict[str, object] | None]:
        path = repo_root.joinpath(*rel_str.split("/"))
        try:
            st = os.lstat(path)
            if not stat.S_ISREG(st.st_mode):
                return rel_str, None
            digest = sha256_file(path)
        except OSError:
            return rel_str, None
        return rel_str, {"sha256": digest, "mtime_ns": int(st.st_mtime_ns)}

    for rel_str, item in _map_bounded(_hash_entry, clean_paths):
        if item is None:
            skipped += 1
        else:
            entries[rel_str] = item

    manifest_path = target_dir / SOURCE_MTIMES_MANIFEST
    payload = {
        "version": SOURCE_MTIMES_VERSION,
        "files": entries,
    }

    tmp_path: Path | None = None
    try:
        target_dir.mkdir(parents=True, exist_ok=True)
        with tempfile.NamedTemporaryFile(
            mode="w",
            encoding="utf-8",
            prefix=".ci-source-mtimes-",
            suffix=".tmp",
            dir=str(target_dir),
            delete=False,
        ) as tmp_file:
            tmp_path = Path(tmp_file.name)
            json.dump(payload, tmp_file, sort_keys=True, separators=(",", ":"))
            tmp_file.write("\n")
        os.replace(tmp_path, manifest_path)
        tmp_path = None
    except OSError as exc:
        print(
            f"prune-target-cache: warning: failed to write {manifest_path} ({exc}); continuing.",
            file=sys.stderr,
        )
        return 0
    finally:
        if tmp_path is not None:
            try:
                tmp_path.unlink(missing_ok=True)
            except OSError:
                pass

    elapsed = time.monotonic() - start
    extra = f" ({skipped} skipped)" if skipped else ""
    print(
        f"prune-target-cache: wrote source mtimes manifest at {manifest_path} "
        f"({len(entries)}/{total_tracked} tracked files in {elapsed:.2f}s{extra})"
    )
    return 0


def restore_source_mtimes(
    target_dir: Path,
    repo: Path,
    pathspecs: Sequence[str] | None = CARGO_INPUT_PATHSPECS,
) -> int:
    """Restore `st_mtime_ns` for clean tracked files matching `target/.ci-source-mtimes.json`."""
    start = time.monotonic()
    manifest_path = target_dir / SOURCE_MTIMES_MANIFEST

    def _warn_skip(message: str) -> int:
        print(f"prune-target-cache: warning: {message}; skipping.", file=sys.stderr)
        return 0

    if manifest_path.is_symlink() or not manifest_path.is_file():
        return _warn_skip(f"source mtimes manifest not found at {manifest_path}")

    try:
        data = json.loads(manifest_path.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        return _warn_skip(f"failed to read {manifest_path} ({exc})")

    if not isinstance(data, dict):
        return _warn_skip(f"malformed source mtimes manifest at {manifest_path}")

    version = data.get("version")
    if type(version) is not int or version != SOURCE_MTIMES_VERSION:
        return _warn_skip(f"unrecognized source mtimes manifest version {version!r} at {manifest_path}")

    manifest_files = data.get("files")
    if not isinstance(manifest_files, dict):
        return _warn_skip(f"malformed files map in {manifest_path}")

    discovered = discover_clean_tracked_files(repo, pathspecs=pathspecs)
    if discovered is None:
        return 0

    repo_root, clean_paths, total_tracked, dirty_count = discovered
    uncached = 0
    counts = {"restored": 0, "mismatched": 0, "skipped": dirty_count, "error": 0}
    work_items: list[tuple[str, str, int]] = []
    for rel_str in clean_paths:
        entry = manifest_files.get(rel_str)
        if entry is None:
            uncached += 1
            continue
        if not isinstance(entry, dict):
            counts["skipped"] += 1
            continue
        expected_sha256, mtime_ns = entry.get("sha256"), entry.get("mtime_ns")
        if not isinstance(expected_sha256, str) or type(mtime_ns) is not int or mtime_ns < 0:
            counts["skipped"] += 1
            continue
        work_items.append((rel_str, expected_sha256, mtime_ns))

    def _restore_one(item: tuple[str, str, int]) -> tuple[str, str, str | None]:
        rel_str, expected_sha256, mtime_ns = item
        path = repo_root.joinpath(*rel_str.split("/"))
        try:
            st = os.lstat(path)
            if not stat.S_ISREG(st.st_mode):
                return "skipped", rel_str, None
            if sha256_file(path) != expected_sha256:
                return "mismatched", rel_str, None
            os.utime(path, ns=(mtime_ns, mtime_ns))
            return "restored", rel_str, None
        except OSError as exc:
            return "error", rel_str, str(exc)

    for status, rel_str, err_msg in _map_bounded(_restore_one, work_items):
        counts[status] += 1
        if err_msg is not None:
            print(f"prune-target-cache: warning: failed to restore mtime for {rel_str}: {err_msg}", file=sys.stderr)

    elapsed = time.monotonic() - start
    details = [
        f"{count} {label}"
        for count, label in (
            (counts["mismatched"], "hash-mismatch"),
            (uncached, "uncached"),
            (counts["skipped"], "skipped"),
            (counts["error"], "errors"),
        )
        if count
    ]
    suffix = f" ({', '.join(details)})" if details else ""
    print(
        f"prune-target-cache: restored mtimes for {counts['restored']}/{total_tracked} tracked files "
        f"in {elapsed:.2f}s{suffix}"
    )
    return 0


def prune(
    target_dir: Path,
    marker_path: Path | None,
    max_age_days: float,
    repo: Path | None = None,
    active_units_paths: list[Path] | None = None,
    dry_run: bool = False,
) -> int:
    start = time.monotonic()
    loaded_units: ActiveCargoUnits | None = None
    if active_units_paths:
        loaded = load_active_units(active_units_paths)
        if loaded:
            loaded_units = loaded
        else:
            joined = ", ".join(str(p) for p in active_units_paths)
            if dry_run:
                print(
                    f"prune-target-cache: error: no active Cargo units loaded from {joined} "
                    "in --dry-run mode.",
                    file=sys.stderr,
                )
                return 1
            print(
                f"prune-target-cache: warning: no active Cargo units loaded from {joined}; "
                "falling back to atime/mtime pruning.",
                file=sys.stderr,
            )

    if not target_dir.is_dir():
        print(f"prune-target-cache: {target_dir} does not exist; nothing to prune.")
        return 0

    stats = PruneStats()
    build_start, atime_supported = load_marker(marker_path)

    active_unit_hashes = loaded_units.hashes if loaded_units is not None else None
    active_unhashed_targets = loaded_units.unhashed_targets if loaded_units is not None else None
    use_cargo_units = loaded_units is not None
    use_atime = (not use_cargo_units) and atime_supported and build_start is not None
    mtime_cutoff = time.time() - (max_age_days * 86400.0)

    # 1. Always remove non-reusable top-level directories.
    for name in NON_REUSABLE_TOP_DIRS:
        candidate = target_dir / name
        if candidate.exists() or candidate.is_symlink():
            remove_tree(candidate, stats, dry_run=dry_run)

    # 2. Prune each profile directory (e.g., target/debug, target/<triple>/debug).
    for profile_dir in discover_profile_dirs(target_dir):
        inc_dir = profile_dir / "incremental"
        if inc_dir.exists() or inc_dir.is_symlink():
            remove_tree(inc_dir, stats, dry_run=dry_run)

        prune_modern_build_units(
            profile_dir / "build",
            active_unit_hashes=active_unit_hashes,
            active_unhashed_targets=active_unhashed_targets,
            use_atime=use_atime,
            build_start=build_start,
            mtime_cutoff=mtime_cutoff,
            stats=stats,
            dry_run=dry_run,
        )
        prune_classic_units(
            profile_dir,
            active_unit_hashes=active_unit_hashes,
            active_unhashed_targets=active_unhashed_targets,
            use_atime=use_atime,
            build_start=build_start,
            mtime_cutoff=mtime_cutoff,
            stats=stats,
            dry_run=dry_run,
        )
        _prune_profile_top_level_artifacts(
            profile_dir, active_units=loaded_units, use_atime=use_atime,
            build_start=build_start, mtime_cutoff=mtime_cutoff, stats=stats,
            remove_file_fn=remove_file, remove_tree_fn=remove_tree, dry_run=dry_run,
        )

    # 3. Clean up empty directories left behind.
    if not dry_run:
        remove_empty_dirs(target_dir, stats)

    elapsed = time.monotonic() - start
    if use_cargo_units:
        active_count = len(active_unit_hashes or ()) + len(active_unhashed_targets or ())
        mode_detail = (
            f"mode=cargo-units, active_units={active_count}, "
            f"retained_units={stats.units_retained}"
        )
    elif use_atime:
        mode_detail = "mode=atime"
    else:
        mode_detail = f"mode=mtime>{max_age_days:g}d"
    freed_mib = stats.bytes_freed / (1024 * 1024)
    action = "[dry-run] would remove" if dry_run else "removed"
    freed_verb = "would be freed" if dry_run else "freed"
    print(
        f"prune-target-cache: {action} {stats.files_removed} files and "
        f"{stats.dirs_removed} dirs ({freed_mib:.2f} MiB {freed_verb}, {mode_detail}) "
        f"in {elapsed:.2f}s"
    )
    if dry_run:
        return 0

    # 4. Write/preserve the content-hash source mtimes manifest inside target/.
    repo_dir = repo if repo is not None else target_dir.resolve().parent
    write_source_mtimes_manifest(target_dir, repo_dir)
    return 0


def main(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(
        description="Prune non-reusable and stale artifacts from Cargo's target/ directory."
    )
    parser.add_argument(
        "--target",
        type=Path,
        default=Path("target"),
        help="Path to the Cargo target directory (default: target).",
    )
    parser.add_argument(
        "--repo",
        type=Path,
        default=None,
        help="Path inside the git repository (defaults to parent of --target).",
    )
    parser.add_argument(
        "--restore-mtimes",
        action="store_true",
        help="Restore tracked source file mtimes from target/.ci-source-mtimes.json.",
    )
    parser.add_argument(
        "--prepare",
        action="store_true",
        help="Prepare atime tracking before the build and write the marker file.",
    )
    parser.add_argument(
        "--skip-atime-rewind",
        action="store_true",
        help=(
            "Skip probing atime and rewinding target/ files during --prepare "
            "(for callers that prune with --active-units)."
        ),
    )
    parser.add_argument(
        "--marker",
        type=Path,
        default=None,
        help="Path to the JSON build-start marker file.",
    )
    parser.add_argument(
        "--active-units",
        action="append",
        type=Path,
        default=[],
        help=(
            "Path to a Cargo JSON message stream or newline-delimited active-unit "
            "manifest (may be passed multiple times)."
        ),
    )
    parser.add_argument(
        "--max-age-days",
        type=float,
        default=7.0,
        help="Fallback age threshold in days when atime tracking is unavailable (default: 7).",
    )
    parser.add_argument(
        "--dry-run",
        action="store_true",
        help=(
            "Compute and print pruning statistics without deleting files or "
            "writing target/.ci-source-mtimes.json; fails if --active-units "
            "yields no valid Cargo units."
        ),
    )
    args = parser.parse_args(argv)

    if args.prepare and args.restore_mtimes:
        parser.error("--prepare and --restore-mtimes cannot be combined")
    if args.skip_atime_rewind and not args.prepare:
        parser.error("--skip-atime-rewind requires --prepare")
    if args.dry_run and (args.prepare or args.restore_mtimes):
        parser.error("--dry-run cannot be combined with --prepare or --restore-mtimes")

    if args.restore_mtimes:
        repo_dir = args.repo if args.repo is not None else args.target.resolve().parent
        return restore_source_mtimes(args.target, repo_dir)

    if args.prepare:
        if args.marker is None:
            parser.error("--prepare requires --marker PATH")
        return prepare(args.target, args.marker, skip_atime_rewind=args.skip_atime_rewind)

    return prune(
        args.target,
        args.marker,
        args.max_age_days,
        repo=args.repo,
        active_units_paths=args.active_units or None,
        dry_run=args.dry_run,
    )


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
