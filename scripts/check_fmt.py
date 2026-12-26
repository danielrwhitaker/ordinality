#!/usr/bin/env python3
"""Run `rustfmt --check` in parallel across workspace `.rs` files.

Discovers workspace member packages and their Rust editions via
`cargo metadata --no-deps --format-version 1`, walks each member directory
(skipping `target/`), groups unique relative `.rs` paths by edition, balances
files into size-weighted LPT buckets across CPU cores, splits any bucket whose
command line would exceed 24,000 characters (for Windows CreateProcessW
headroom), and runs `rustfmt --edition <ed> --check --config skip_children=true`
concurrently.
"""

from __future__ import annotations

import argparse
import concurrent.futures
import functools
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
from dataclasses import dataclass
from pathlib import Path

DEFAULT_MAX_CMD_CHARS = 24_000
PARITY_RECEIPT_SCHEMA_VERSION = 1
_RUSTFMT_TIMING_RE = re.compile(
    r"^Spent [0-9.]+ secs in the parsing phase, and [0-9.]+ secs in the formatting phase$"
)
_TOP_LEVEL_MOD_RE = re.compile(
    r"^\s*(?:#\[[^\]]*\]\s*)*(?:pub(?:\s*\([^)]*\))?\s+)?mod\s+(?:r#)?([A-Za-z_][A-Za-z0-9_]*)\s*;"
)


@dataclass(frozen=True)
class MemberPackage:
    name: str
    edition: str
    directory: Path


@dataclass(frozen=True)
class WorkspaceMetadata:
    workspace_root: Path
    members: list[MemberPackage]
    local_package_names: set[str]
    target_roots_by_edition: dict[str, list[str]]
    metadata_path: Path | None = None


@dataclass(frozen=True)
class RustfmtJobResult:
    index: int
    command: list[str]
    returncode: int
    stdout: str
    stderr: str


@functools.lru_cache(maxsize=8)
def _resolve_rustfmt_binary_cached(cwd_str: str | None) -> str:
    try:
        proc = subprocess.run(
            ["rustup", "which", "rustfmt"],
            cwd=cwd_str,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            check=False,
        )
        if proc.returncode == 0:
            candidate = proc.stdout.strip()
            if candidate and Path(candidate).is_file():
                return candidate
    except OSError:
        pass
    return shutil.which("rustfmt") or "rustfmt"


def resolve_rustfmt_binary(workspace_root: Path | None = None) -> str:
    """Resolve the direct rustfmt binary once via `rustup which rustfmt`."""
    cwd_str = str(workspace_root.resolve()) if workspace_root is not None else None
    return _resolve_rustfmt_binary_cached(cwd_str)


def load_workspace_metadata(
    workspace_dir: Path,
    metadata_path: Path | None = None,
    *,
    include_deps: bool = False,
) -> WorkspaceMetadata:
    """Query Cargo metadata (or read a precomputed JSON file) for workspace packages and target roots."""
    resolved_metadata_path: Path | None = None
    if metadata_path is not None:
        resolved_metadata_path = metadata_path.resolve()
        try:
            raw_metadata = metadata_path.read_text(encoding="utf-8")
        except FileNotFoundError:
            raise
        except (OSError, UnicodeDecodeError) as exc:
            raise RuntimeError(
                f"failed to read metadata file {metadata_path}: {exc}"
            ) from exc
    else:
        cmd = ["cargo", "metadata", "--format-version", "1"]
        if include_deps:
            if (workspace_dir / "Cargo.lock").is_file():
                cmd.append("--locked")
        else:
            cmd.append("--no-deps")
        proc = subprocess.run(
            cmd,
            cwd=workspace_dir,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            check=False,
        )
        if proc.returncode != 0:
            if proc.stderr:
                sys.stderr.write(proc.stderr)
            raise RuntimeError(
                f"cargo metadata failed with exit code {proc.returncode}"
            )
        raw_metadata = proc.stdout

    try:
        metadata = json.loads(raw_metadata)
    except json.JSONDecodeError as exc:
        raise RuntimeError(f"invalid cargo metadata JSON: {exc}") from exc

    if not isinstance(metadata, dict):
        raise RuntimeError("invalid cargo metadata JSON: root must be an object")

    raw_root = metadata.get("workspace_root")
    raw_members = metadata.get("workspace_members")
    raw_packages = metadata.get("packages")
    if (
        not isinstance(raw_root, str)
        or not raw_root
        or not isinstance(raw_members, list)
        or not isinstance(raw_packages, list)
    ):
        raise RuntimeError(
            "invalid cargo metadata JSON: missing required workspace_root, workspace_members, or packages"
        )

    workspace_root = Path(raw_root).resolve()
    member_ids = set(raw_members)

    members: list[MemberPackage] = []
    local_package_names: set[str] = set()
    target_roots_sets: dict[str, set[str]] = {}
    for pkg in raw_packages:
        if not isinstance(pkg, dict):
            continue
        if pkg.get("source") is None and "name" in pkg:
            local_package_names.add(str(pkg["name"]))
        if pkg.get("id") not in member_ids:
            continue
        manifest_path = Path(pkg["manifest_path"]).resolve()
        pkg_edition = str(pkg["edition"])
        members.append(
            MemberPackage(
                name=str(pkg["name"]),
                edition=pkg_edition,
                directory=manifest_path.parent,
            )
        )
        raw_targets = pkg.get("targets")
        if isinstance(raw_targets, list):
            for target in raw_targets:
                if not isinstance(target, dict):
                    continue
                raw_src = target.get("src_path")
                if not isinstance(raw_src, str) or not raw_src:
                    continue
                src_path = Path(raw_src).resolve()
                try:
                    rel_src = src_path.relative_to(workspace_root).as_posix()
                except ValueError:
                    continue
                target_edition = str(target.get("edition") or pkg_edition)
                target_roots_sets.setdefault(target_edition, set()).add(rel_src)

    target_roots_by_edition = {
        edition: sorted(paths)
        for edition, paths in sorted(target_roots_sets.items())
    }
    return WorkspaceMetadata(
        workspace_root=workspace_root,
        members=members,
        local_package_names=local_package_names,
        target_roots_by_edition=target_roots_by_edition,
        metadata_path=resolved_metadata_path,
    )


def load_workspace_packages(
    workspace_dir: Path,
    metadata_path: Path | None = None,
) -> tuple[Path, list[MemberPackage]]:
    """Query Cargo metadata (or read a precomputed JSON file) for `[workspace].members`."""
    meta = load_workspace_metadata(
        workspace_dir, metadata_path=metadata_path, include_deps=False
    )
    return meta.workspace_root, meta.members


def _find_owning_member(
    resolved_posix: str,
    ordered_members: list[tuple[MemberPackage, str]],
) -> MemberPackage | None:
    """Return the deepest workspace member containing `resolved_posix`, if any."""
    for member, pkg_prefix in ordered_members:
        if resolved_posix.startswith(pkg_prefix):
            rel_to_member = resolved_posix[len(pkg_prefix) :]
            if "target" in rel_to_member.split("/"):
                return None
            return member
    return None


def discover_rust_files(
    workspace_root: Path,
    members: list[MemberPackage],
    paths: list[str] | None = None,
) -> dict[str, list[tuple[str, int]]]:
    """Walk workspace member directories (or explicit paths) and collect unique `.rs` files by edition.

    Returns a mapping `{edition: [(rel_path_str, size_bytes), ...]}` where each
    relative path is relative to `workspace_root` using forward slashes.
    """
    resolved_root = workspace_root.resolve()
    resolved_root_prefix = f"{resolved_root.as_posix().rstrip('/')}/"
    # Visit deepest member directories first so nested members (if any) claim
    # their own files with their own edition before a parent package walk.
    ordered_members: list[tuple[MemberPackage, Path]] = [
        (member, member.directory.resolve()) for member in members
    ]
    ordered_members.sort(
        key=lambda item: (-len(item[1].parts), item[0].directory.as_posix()),
    )
    ordered_member_prefixes: list[tuple[MemberPackage, str]] = [
        (member, f"{pkg_dir.as_posix().rstrip('/')}/")
        for member, pkg_dir in ordered_members
    ]

    seen_paths: set[str] = set()
    files_by_edition: dict[str, list[tuple[str, int]]] = {}

    if paths:
        for raw in paths:
            candidate = Path(raw)
            if not candidate.is_absolute():
                candidate = resolved_root / candidate
            if not candidate.exists():
                raise FileNotFoundError(f"path not found: {raw}")

            if candidate.is_file():
                if candidate.suffix != ".rs":
                    continue
                resolved_file = candidate.resolve()
                resolved_posix = resolved_file.as_posix()
                member = _find_owning_member(resolved_posix, ordered_member_prefixes)
                if member is None:
                    continue
                if not resolved_posix.startswith(resolved_root_prefix):
                    continue
                rel_path = resolved_posix[len(resolved_root_prefix) :]
                if rel_path in seen_paths:
                    continue
                seen_paths.add(rel_path)
                size_bytes = resolved_file.stat().st_size
                files_by_edition.setdefault(member.edition, []).append(
                    (rel_path, size_bytes)
                )
            elif candidate.is_dir():
                resolved_dir = candidate.resolve()
                stack: list[str] = [str(resolved_dir)]
                while stack:
                    current_dir = stack.pop()
                    with os.scandir(current_dir) as entries:
                        for entry in entries:
                            name = entry.name
                            if entry.is_symlink():
                                # Match os.walk(followlinks=False): skip symlinked dirs,
                                # resolve symlinked .rs files.
                                if entry.is_dir(follow_symlinks=True):
                                    continue
                                if not name.endswith(".rs") or not entry.is_file(
                                    follow_symlinks=True
                                ):
                                    continue
                                resolved_file = Path(entry.path).resolve()
                                resolved_posix = resolved_file.as_posix()
                                member = _find_owning_member(
                                    resolved_posix, ordered_member_prefixes
                                )
                                if member is None:
                                    continue
                                if not resolved_posix.startswith(resolved_root_prefix):
                                    continue
                                rel_path = resolved_posix[len(resolved_root_prefix) :]
                                if rel_path in seen_paths:
                                    continue
                                seen_paths.add(rel_path)
                                size_bytes = resolved_file.stat().st_size
                                files_by_edition.setdefault(member.edition, []).append(
                                    (rel_path, size_bytes)
                                )
                            elif entry.is_dir(follow_symlinks=False):
                                if name == "target":
                                    continue
                                stack.append(entry.path)
                            elif entry.is_file(follow_symlinks=False):
                                if not name.endswith(".rs"):
                                    continue
                                entry_posix = entry.path.replace("\\", "/")
                                if not entry_posix.startswith(resolved_root_prefix):
                                    continue
                                rel_path = entry_posix[len(resolved_root_prefix) :]
                                if rel_path in seen_paths:
                                    continue
                                member = _find_owning_member(
                                    entry_posix, ordered_member_prefixes
                                )
                                if member is None:
                                    continue
                                seen_paths.add(rel_path)
                                size_bytes = entry.stat(follow_symlinks=False).st_size
                                files_by_edition.setdefault(member.edition, []).append(
                                    (rel_path, size_bytes)
                                )
    else:
        for member, pkg_dir in ordered_members:
            if not pkg_dir.is_dir():
                continue
            try:
                pkg_rel = pkg_dir.relative_to(resolved_root).as_posix()
            except ValueError:
                continue
            pkg_prefix = "" if pkg_rel == "." else f"{pkg_rel}/"
            member_stack: list[tuple[str, str]] = [(str(pkg_dir), pkg_prefix)]
            while member_stack:
                current_dir, rel_prefix = member_stack.pop()
                with os.scandir(current_dir) as entries:
                    for entry in entries:
                        name = entry.name
                        if entry.is_symlink():
                            # Match os.walk(followlinks=False): skip symlinked dirs,
                            # resolve symlinked .rs files.
                            if entry.is_dir(follow_symlinks=True):
                                continue
                            if not name.endswith(".rs") or not entry.is_file(
                                follow_symlinks=True
                            ):
                                continue
                            resolved_entry = Path(entry.path).resolve()
                            try:
                                rel_path = resolved_entry.relative_to(
                                    resolved_root
                                ).as_posix()
                            except ValueError:
                                continue
                            if rel_path in seen_paths:
                                continue
                            seen_paths.add(rel_path)
                            size_bytes = resolved_entry.stat().st_size
                            files_by_edition.setdefault(member.edition, []).append(
                                (rel_path, size_bytes)
                            )
                        elif entry.is_dir(follow_symlinks=False):
                            if name == "target":
                                continue
                            member_stack.append((entry.path, f"{rel_prefix}{name}/"))
                        elif entry.is_file(follow_symlinks=False):
                            if not name.endswith(".rs"):
                                continue
                            rel_path = f"{rel_prefix}{name}"
                            if rel_path in seen_paths:
                                continue
                            seen_paths.add(rel_path)
                            size_bytes = entry.stat(follow_symlinks=False).st_size
                            files_by_edition.setdefault(member.edition, []).append(
                                (rel_path, size_bytes)
                            )

    for edition in files_by_edition:
        files_by_edition[edition].sort(key=lambda item: item[0])

    return files_by_edition


def discover_workspace_rust_files(
    workspace_dir: Path,
    paths: list[str] | None = None,
    metadata_path: Path | None = None,
) -> tuple[Path, dict[str, list[tuple[str, int]]]]:
    """Load Cargo metadata and discover workspace `.rs` files grouped by edition."""
    workspace_root, members = load_workspace_packages(
        workspace_dir, metadata_path=metadata_path
    )
    files_by_edition = discover_rust_files(workspace_root, members, paths=paths)
    return workspace_root, files_by_edition


def balance_buckets(
    files_with_sizes: list[tuple[str, int]],
    bucket_count: int,
) -> list[list[str]]:
    """Assign files to size-balanced buckets using LPT (largest-first) scheduling."""
    if not files_with_sizes:
        return []
    num_buckets = max(1, min(bucket_count, len(files_with_sizes)))
    ordered = sorted(files_with_sizes, key=lambda item: (-item[1], item[0]))

    buckets: list[list[str]] = [[] for _ in range(num_buckets)]
    loads = [0] * num_buckets

    for rel_path, size_bytes in ordered:
        lightest_idx = min(range(num_buckets), key=lambda idx: (loads[idx], idx))
        buckets[lightest_idx].append(rel_path)
        loads[lightest_idx] += size_bytes

    return [bucket for bucket in buckets if bucket]


def _arg_cmd_len(arg: str) -> int:
    # Account for separating space and potential quoting on Windows.
    return len(arg) + 3


def estimate_command_length(cmd: list[str]) -> int:
    """Conservatively estimate command-line character length for a subprocess call."""
    return sum(_arg_cmd_len(arg) for arg in cmd)


def chunk_bucket(
    base_cmd: list[str],
    files: list[str],
    max_cmd_chars: int = DEFAULT_MAX_CMD_CHARS,
) -> list[list[str]]:
    """Split a bucket's file list so each command stays within `max_cmd_chars`."""
    if not files:
        return []
    base_len = estimate_command_length(base_cmd)
    chunks: list[list[str]] = []
    current_chunk: list[str] = []
    current_len = base_len

    for rel_path in files:
        arg_len = _arg_cmd_len(rel_path)
        if current_chunk and current_len + arg_len > max_cmd_chars:
            chunks.append(current_chunk)
            current_chunk = [rel_path]
            current_len = base_len + arg_len
        else:
            current_chunk.append(rel_path)
            current_len += arg_len

    if current_chunk:
        chunks.append(current_chunk)
    return chunks


def build_rustfmt_commands(
    files_by_edition: dict[str, list[tuple[str, int]]],
    workers: int,
    max_cmd_chars: int = DEFAULT_MAX_CMD_CHARS,
    rustfmt_bin: str | None = None,
) -> list[list[str]]:
    """Build deterministic `rustfmt` commands across editions, LPT buckets, and chunks."""
    resolved_bin = rustfmt_bin or resolve_rustfmt_binary()
    commands: list[list[str]] = []
    for edition in sorted(files_by_edition):
        base_cmd = [
            resolved_bin,
            "--edition",
            edition,
            "--check",
            "--config",
            "skip_children=true",
        ]
        buckets = balance_buckets(files_by_edition[edition], workers)
        for bucket in buckets:
            for chunk in chunk_bucket(base_cmd, bucket, max_cmd_chars=max_cmd_chars):
                commands.append(base_cmd + chunk)
    return commands


def normalize_rustfmt_verbose_path(raw_path: str, workspace_root: Path) -> str:
    """Normalize a `Formatting <path>` line from `rustfmt -v` relative to `workspace_root`."""
    cleaned = raw_path.strip()
    if cleaned.startswith("\\\\?\\"):
        cleaned = cleaned[4:]
    return Path(cleaned).resolve().relative_to(workspace_root.resolve()).as_posix()


def compute_discovered_files_sha256(discovered_paths: set[str] | list[str]) -> str:
    """Return a deterministic SHA-256 hex digest of sorted workspace-relative `.rs` paths."""
    payload = "\n".join(sorted(discovered_paths)).encode("utf-8")
    return hashlib.sha256(payload).hexdigest()


def _target_root_priority(rel_path: str) -> tuple[int, str]:
    name = rel_path.rsplit("/", 1)[-1]
    if name == "lib.rs":
        return (0, rel_path)
    if name == "main.rs":
        return (1, rel_path)
    if name == "mod.rs":
        return (2, rel_path)
    return (3, rel_path)


def _extract_top_level_mod_names(root_file: Path) -> set[str]:
    """Return external `mod <name>;` declarations at top level of a Rust target root."""
    try:
        source = root_file.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return set()
    cleaned = re.sub(r"/\*.*?\*/", "", source, flags=re.DOTALL)
    mods: set[str] = set()
    brace_depth = 0
    for raw_line in cleaned.splitlines():
        line = raw_line.split("//", 1)[0]
        if brace_depth == 0:
            match = _TOP_LEVEL_MOD_RE.match(line)
            if match is not None:
                mods.add(match.group(1))
        brace_depth = max(0, brace_depth + line.count("{") - line.count("}"))
    return mods


def weight_target_roots(
    target_roots_by_edition: dict[str, list[str]],
    files_by_edition: dict[str, list[tuple[str, int]]],
    workspace_root: Path | None = None,
) -> dict[str, list[tuple[str, int]]]:
    """Attribute discovered file byte sizes to owning Cargo target roots for LPT balancing."""
    size_by_rel = {
        rel_path: size_bytes
        for entries in files_by_edition.values()
        for rel_path, size_bytes in entries
    }
    all_roots: set[str] = {
        rel_path
        for roots in target_roots_by_edition.values()
        for rel_path in roots
    }
    weights: dict[str, int] = {
        rel_path: size_by_rel.get(rel_path, 0) for rel_path in all_roots
    }

    # Group target roots by parent directory, ordered deterministically by priority.
    roots_by_dir: dict[str, list[str]] = {}
    for rel_path in sorted(all_roots, key=_target_root_priority):
        parent = rel_path.rsplit("/", 1)[0] if "/" in rel_path else ""
        roots_by_dir.setdefault(parent, []).append(rel_path)

    # For multi-root directories, inspect top-level `mod` declarations so each
    # declared module file and its matching subdirectory subtree are attributed
    # to every root that declares it (mirroring rustfmt traversal).
    multi_root_mod_owners: dict[str, dict[str, list[str]]] = {}
    if workspace_root is not None:
        for parent, dir_roots in roots_by_dir.items():
            if len(dir_roots) <= 1:
                continue
            mod_owners: dict[str, list[str]] = {}
            for root_rel in dir_roots:
                for mod_name in _extract_top_level_mod_names(workspace_root / root_rel):
                    mod_owners.setdefault(mod_name, []).append(root_rel)
            if mod_owners:
                multi_root_mod_owners[parent] = mod_owners

    ordered_dir_prefixes = sorted(
        (
            ("" if parent == "" else f"{parent}/", parent, dir_roots[0])
            for parent, dir_roots in roots_by_dir.items()
        ),
        key=lambda item: (-len(item[0]), item[0]),
    )

    for rel_path, size_bytes in size_by_rel.items():
        if rel_path in all_roots:
            continue
        for prefix, parent, primary_root in ordered_dir_prefixes:
            if prefix == "" or rel_path.startswith(prefix):
                mod_owners = multi_root_mod_owners.get(parent)
                if mod_owners is not None:
                    remainder = rel_path[len(prefix) :]
                    if "/" in remainder:
                        top_mod = remainder.split("/", 1)[0]
                    elif remainder.endswith(".rs"):
                        top_mod = remainder[:-3]
                    else:
                        top_mod = remainder
                    owners = mod_owners.get(top_mod)
                    if owners:
                        for owner_root in owners:
                            weights[owner_root] += size_bytes
                        break
                weights[primary_root] += size_bytes
                break

    return {
        edition: [(root_rel, weights[root_rel]) for root_rel in roots]
        for edition, roots in sorted(target_roots_by_edition.items())
    }


def build_parity_rustfmt_commands(
    weighted_target_roots_by_edition: dict[str, list[tuple[str, int]]],
    workers: int,
    max_cmd_chars: int = DEFAULT_MAX_CMD_CHARS,
    rustfmt_bin: str | None = None,
) -> list[list[str]]:
    """Build parallel `rustfmt --edition <ed> --check -v` commands over Cargo target roots."""
    resolved_bin = rustfmt_bin or resolve_rustfmt_binary()
    commands: list[list[str]] = []
    for edition in sorted(weighted_target_roots_by_edition):
        base_cmd = [
            resolved_bin,
            "--edition",
            edition,
            "--check",
            "-v",
        ]
        buckets = balance_buckets(weighted_target_roots_by_edition[edition], workers)
        for bucket in buckets:
            for chunk in chunk_bucket(base_cmd, bucket, max_cmd_chars=max_cmd_chars):
                commands.append(base_cmd + chunk)
    return commands


def _write_parity_receipt(receipt_path: Path, payload: dict[str, object]) -> None:
    receipt_path.parent.mkdir(parents=True, exist_ok=True)
    tmp_path = receipt_path.with_name(f".{receipt_path.name}.tmp.{os.getpid()}")
    tmp_path.write_text(
        json.dumps(payload, indent=2, sort_keys=True) + "\n",
        encoding="utf-8",
    )
    os.replace(tmp_path, receipt_path)


def run_unified_parity_check(
    workspace_dir: Path,
    *,
    metadata_path: Path | None = None,
    workers: int = 1,
    max_cmd_chars: int = DEFAULT_MAX_CMD_CHARS,
    parity_receipt: Path | None = None,
) -> int:
    """Run one parallel `rustfmt --check -v` pass over Cargo target roots and verify 1-to-1 discovery parity."""
    if parity_receipt is not None and parity_receipt.exists():
        parity_receipt.unlink()

    meta = load_workspace_metadata(
        workspace_dir, metadata_path=metadata_path, include_deps=True
    )
    workspace_root = meta.workspace_root
    members = meta.members
    member_names = {member.name for member in members}

    if member_names != meta.local_package_names:
        extra = sorted(member_names - meta.local_package_names)
        missing = sorted(meta.local_package_names - member_names)
        sys.stderr.write(
            "check_fmt.py parity failed: workspace members differ from local path packages: "
            f"extra={extra}; missing={missing}\n"
        )
        return 1

    files_by_edition = discover_rust_files(workspace_root, members)
    discovered = {
        rel_path
        for entries in files_by_edition.values()
        for rel_path, _size in entries
    }
    if not discovered:
        sys.stderr.write(
            "check_fmt.py parity failed: discovered 0 workspace .rs files\n"
        )
        return 1

    weighted_roots = weight_target_roots(
        meta.target_roots_by_edition,
        files_by_edition,
        workspace_root=workspace_root,
    )
    rustfmt_bin = resolve_rustfmt_binary(workspace_root)
    commands = build_parity_rustfmt_commands(
        weighted_roots,
        workers=workers,
        max_cmd_chars=max_cmd_chars,
        rustfmt_bin=rustfmt_bin,
    )
    if not commands:
        sys.stderr.write(
            "check_fmt.py parity failed: no Cargo target roots found in metadata\n"
        )
        return 1

    max_workers = max(1, min(workers, len(commands)))
    results: list[RustfmtJobResult | None] = [None] * len(commands)
    with concurrent.futures.ThreadPoolExecutor(max_workers=max_workers) as executor:
        futures = [
            executor.submit(_run_one_command, idx, cmd, workspace_root)
            for idx, cmd in enumerate(commands)
        ]
        for future in concurrent.futures.as_completed(futures):
            result = future.result()
            results[result.index] = result

    formatted_files: set[str] = set()
    exit_code = 0
    for result in results:
        assert result is not None
        if result.stdout:
            filtered_lines: list[str] = []
            for line in result.stdout.splitlines():
                if line.startswith("Formatting "):
                    formatted_files.add(
                        normalize_rustfmt_verbose_path(
                            line[len("Formatting ") :], workspace_root
                        )
                    )
                elif _RUSTFMT_TIMING_RE.match(line):
                    continue
                else:
                    filtered_lines.append(line)
            if filtered_lines:
                sys.stdout.write("\n".join(filtered_lines) + "\n")
        if result.stderr:
            sys.stderr.write(result.stderr)
        if result.returncode != 0 and exit_code == 0:
            exit_code = result.returncode

    sys.stdout.flush()
    sys.stderr.flush()

    if exit_code != 0:
        return exit_code

    if discovered != formatted_files:
        extra = sorted(discovered - formatted_files)
        missing = sorted(formatted_files - discovered)
        sys.stderr.write(
            "check_fmt.py parity failed: discovered workspace .rs files do not match rustfmt target-root traversal: "
            f"extra in check_fmt: {extra}; missing from check_fmt: {missing}\n"
        )
        return 1

    if parity_receipt is not None:
        target_root_count = sum(
            len(roots) for roots in meta.target_roots_by_edition.values()
        )
        receipt_payload: dict[str, object] = {
            "schema_version": PARITY_RECEIPT_SCHEMA_VERSION,
            "status": "ok",
            "workspace_root": str(workspace_root),
            "metadata_path": (
                str(meta.metadata_path) if meta.metadata_path is not None else None
            ),
            "member_count": len(member_names),
            "local_package_count": len(meta.local_package_names),
            "target_root_count": target_root_count,
            "discovered_file_count": len(discovered),
            "formatted_file_count": len(formatted_files),
            "discovered_files_sha256": compute_discovered_files_sha256(discovered),
        }
        _write_parity_receipt(parity_receipt, receipt_payload)

    return 0


def _run_one_command(
    index: int,
    command: list[str],
    workspace_root: Path,
) -> RustfmtJobResult:
    proc = subprocess.run(
        command,
        cwd=workspace_root,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        check=False,
    )
    return RustfmtJobResult(
        index=index,
        command=command,
        returncode=proc.returncode,
        stdout=proc.stdout,
        stderr=proc.stderr,
    )


def run_rustfmt_checks(
    workspace_root: Path,
    commands: list[list[str]],
    workers: int,
) -> int:
    """Execute all `rustfmt` commands concurrently and emit deterministic output."""
    if not commands:
        return 0

    max_workers = max(1, min(workers, len(commands)))
    results: list[RustfmtJobResult | None] = [None] * len(commands)

    with concurrent.futures.ThreadPoolExecutor(max_workers=max_workers) as executor:
        futures = [
            executor.submit(_run_one_command, idx, cmd, workspace_root)
            for idx, cmd in enumerate(commands)
        ]
        # Wait for every active worker so no diffs or errors are dropped.
        for future in concurrent.futures.as_completed(futures):
            result = future.result()
            results[result.index] = result

    exit_code = 0
    for result in results:
        assert result is not None
        if result.stdout:
            sys.stdout.write(result.stdout)
        if result.stderr:
            sys.stderr.write(result.stderr)
        if result.returncode != 0 and exit_code == 0:
            exit_code = result.returncode

    sys.stdout.flush()
    sys.stderr.flush()
    return exit_code


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Run parallel rustfmt --check across workspace .rs files."
    )
    parser.add_argument(
        "--workspace-root",
        type=Path,
        default=Path.cwd(),
        help="Workspace directory to inspect with cargo metadata (default: cwd).",
    )
    parser.add_argument(
        "--metadata-path",
        type=Path,
        default=None,
        help="Optional precomputed cargo metadata JSON file (skips invoking cargo metadata).",
    )
    parser.add_argument(
        "--workers",
        type=int,
        default=os.cpu_count() or 1,
        help="Maximum parallel rustfmt worker processes (default: os.cpu_count()).",
    )
    parser.add_argument(
        "--max-cmd-chars",
        type=int,
        default=DEFAULT_MAX_CMD_CHARS,
        help=f"Maximum command-line length per rustfmt call (default: {DEFAULT_MAX_CMD_CHARS}).",
    )
    parser.add_argument(
        "--verify-parity",
        action="store_true",
        help="Run direct rustfmt --check -v over Cargo target roots and verify 1-to-1 discovery parity.",
    )
    parser.add_argument(
        "--parity-receipt",
        type=Path,
        default=None,
        help="Write a JSON parity receipt to this path when --verify-parity succeeds (implies --verify-parity).",
    )
    parser.add_argument(
        "paths",
        nargs="*",
        metavar="path",
        help="Optional .rs files or crate directories to check (default: all workspace members).",
    )
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv)
    if args.workers < 1:
        sys.stderr.write("--workers must be >= 1\n")
        return 2
    if args.max_cmd_chars < 1:
        sys.stderr.write("--max-cmd-chars must be >= 1\n")
        return 2

    verify_parity = args.verify_parity or args.parity_receipt is not None
    if verify_parity and args.paths:
        sys.stderr.write(
            "--verify-parity and --parity-receipt cannot be combined with explicit paths\n"
        )
        return 2

    try:
        if verify_parity:
            return run_unified_parity_check(
                args.workspace_root,
                metadata_path=args.metadata_path,
                workers=args.workers,
                max_cmd_chars=args.max_cmd_chars,
                parity_receipt=args.parity_receipt,
            )

        workspace_root, files_by_edition = discover_workspace_rust_files(
            args.workspace_root,
            paths=args.paths or None,
            metadata_path=args.metadata_path,
        )
        commands = build_rustfmt_commands(
            files_by_edition,
            workers=args.workers,
            max_cmd_chars=args.max_cmd_chars,
            rustfmt_bin=resolve_rustfmt_binary(workspace_root),
        )
        return run_rustfmt_checks(
            workspace_root,
            commands,
            workers=args.workers,
        )
    except FileNotFoundError as exc:
        sys.stderr.write(f"check_fmt.py failed: {exc}\n")
        return 1
    except RuntimeError as exc:
        sys.stderr.write(f"check_fmt.py failed: {exc}\n")
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
