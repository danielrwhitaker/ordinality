#!/usr/bin/env python3
"""Build, extract, and verify a prebuilt static AWS-LC install prefix for aws-lc-sys.

Supports three subcommands:
  - cache-key: compute a version- and compiler-pinned cache key for CI.
  - extract:   assemble a verified static prefix (include/, lib/,
               share/rust/aws_lc_bindings.rs, aws-lc-prefix.json) from a
               Cargo target build of aws-lc-sys (optionally building it first).
  - verify:    validate an existing prefix against Cargo.lock and optionally
               export AWS_LC_SYS_SYSTEM_DIR and AWS_LC_SYS_STATIC=1 to
               GITHUB_ENV.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import platform
import re
import shlex
import shutil
import subprocess
import sys
import tempfile
from collections.abc import Mapping
from pathlib import Path

try:
    import tomllib
except ModuleNotFoundError:  # pragma: no cover - Python < 3.11 fallback
    tomllib = None  # type: ignore[assignment]

PREFIX_SCHEMA_VERSION = "v2"
MANIFEST_FILENAME = "aws-lc-prefix.json"
MIN_AWS_LC_VERSION = (4, 2, 0)


def normalize_os(raw_os: str | None = None) -> str:
    value = (raw_os or platform.system()).strip().lower()
    if value.startswith("linux"):
        return "linux"
    if value.startswith(("win", "mingw", "msys", "cygwin")):
        return "windows"
    if value.startswith(("darwin", "mac")):
        return "macos"
    return value or "unknown"


def normalize_arch(raw_arch: str | None = None) -> str:
    value = (raw_arch or platform.machine()).strip().lower()
    if value in ("x86_64", "amd64", "x64"):
        return "x64"
    if value in ("aarch64", "arm64"):
        return "arm64"
    return value or "unknown"


def symbol_prefix_for_version(version: str) -> str:
    return f"aws_lc_{version.replace('.', '_')}"


def read_aws_lc_sys_version(cargo_lock: Path) -> str:
    text = cargo_lock.read_text(encoding="utf-8")
    if tomllib is not None:
        data = tomllib.loads(text)
        versions = sorted(
            {
                pkg["version"]
                for pkg in data.get("package", [])
                if pkg.get("name") == "aws-lc-sys" and isinstance(pkg.get("version"), str)
            }
        )
    else:
        versions = sorted(
            set(
                re.findall(
                    r'(?ms)^\[\[package\]\]\s*\nname\s*=\s*"aws-lc-sys"\s*\nversion\s*=\s*"([^"]+)"',
                    text,
                )
            )
        )
    if not versions:
        raise RuntimeError(f"aws-lc-sys package entry not found in {cargo_lock}")
    if len(versions) > 1:
        raise RuntimeError(
            f"multiple aws-lc-sys versions found in {cargo_lock}: {', '.join(versions)}"
        )
    return versions[0]


def read_aws_lc_sys_opt_level(cargo_toml: Path, profile: str = "debug") -> str:
    if not cargo_toml.is_file():
        return "default"
    cargo_profile = "dev" if profile == "debug" else profile
    text = cargo_toml.read_text(encoding="utf-8")
    if tomllib is not None:
        data = tomllib.loads(text)
        profile_cfg = data.get("profile", {}).get(cargo_profile, {})
        opt = profile_cfg.get("package", {}).get("aws-lc-sys", {}).get("opt-level")
        if opt is None and cargo_profile != "dev":
            opt = profile_cfg.get("opt-level")
        if opt is not None:
            return str(opt)
        return "default"
    escaped_profile = re.escape(cargo_profile)
    match = re.search(
        rf"(?ms)^\[profile\.{escaped_profile}\.package\.aws-lc-sys\]\s*\n(?:[^\[]*\n)*?opt-level\s*=\s*([^\s#]+)",
        text,
    )
    if match:
        return match.group(1).strip('"\'')
    if cargo_profile != "dev":
        match = re.search(
            rf"(?ms)^\[profile\.{escaped_profile}\]\s*\n(?:[^\[]*\n)*?opt-level\s*=\s*([^\s#]+)",
            text,
        )
        if match:
            return match.group(1).strip('"\'')
    return "default"


def read_aws_lc_sys_dev_opt_level(cargo_toml: Path) -> str:
    return read_aws_lc_sys_opt_level(cargo_toml, "debug")


def read_aws_lc_sys_no_jitter_entropy(cargo_config: Path) -> str:
    env_override = os.environ.get("AWS_LC_SYS_NO_JITTER_ENTROPY")
    if env_override is not None and env_override.strip() != "":
        return env_override.strip()
    if not cargo_config.is_file():
        return "0"
    text = cargo_config.read_text(encoding="utf-8")
    if tomllib is not None:
        data = tomllib.loads(text)
        val = data.get("env", {}).get("AWS_LC_SYS_NO_JITTER_ENTROPY")
        if isinstance(val, dict):
            val = val.get("value")
        if val is not None and str(val).strip() != "":
            return str(val).strip()
        return "0"
    match = re.search(
        r'(?ms)^\[env\]\s*\n(?:[^\[]*\n)*?AWS_LC_SYS_NO_JITTER_ENTROPY\s*=\s*"([^"]+)"',
        text,
    )
    return match.group(1).strip() if match else "0"


def _run_version_cmd(argv: list[str]) -> str | None:
    try:
        proc = subprocess.run(
            argv,
            capture_output=True,
            text=True,
            timeout=15,
            check=False,
        )
    except OSError:
        return None
    output = (proc.stdout or "") + "\n" + (proc.stderr or "")
    for line in output.splitlines():
        stripped = line.strip()
        if stripped:
            return stripped
    return None


def detect_compiler_version(target_os: str) -> str:
    if target_os == "windows":
        parts: list[str] = []
        program_files_x86 = os.environ.get("ProgramFiles(x86)", r"C:\Program Files (x86)")
        vswhere = Path(program_files_x86) / "Microsoft Visual Studio" / "Installer" / "vswhere.exe"
        if vswhere.is_file():
            vs_ver = _run_version_cmd(
                [str(vswhere), "-latest", "-products", "*", "-property", "installationVersion"]
            )
            if vs_ver:
                parts.append(f"vs={vs_ver}")
            vs_path = _run_version_cmd(
                [str(vswhere), "-latest", "-products", "*", "-property", "installationPath"]
            )
            if vs_path:
                msvc_dir = Path(vs_path) / "VC" / "Tools" / "MSVC"
                if msvc_dir.is_dir():
                    toolsets = sorted(p.name for p in msvc_dir.iterdir() if p.is_dir())
                    if toolsets:
                        parts.append(f"msvc={toolsets[-1]}")
        cl_exe = shutil.which("cl.exe") or shutil.which("cl")
        if cl_exe:
            cl_ver = _run_version_cmd([cl_exe])
            if cl_ver:
                parts.append(f"cl={cl_ver}")
        if parts:
            return "; ".join(parts)

    cc_env = os.environ.get("CC", "").strip()
    candidates: list[str] = []
    if cc_env:
        tokens = cc_env.split()
        if tokens:
            first = Path(tokens[0]).stem.lower()
            if first in ("sccache", "ccache", "distcc") and len(tokens) > 1:
                candidates.append(tokens[1])
            else:
                candidates.append(tokens[0])
    candidates.extend(["cc", "gcc", "clang"])
    for cand in candidates:
        resolved = shutil.which(cand)
        if not resolved:
            continue
        ver = _run_version_cmd([resolved, "--version"])
        if ver:
            return ver
    return f"unknown-{target_os}"


def compute_cache_key(
    *,
    cargo_lock: Path,
    cargo_toml: Path,
    runner_os: str,
    runner_arch: str,
    compiler_version: str | None = None,
    cargo_config: Path | None = None,
) -> dict[str, str]:
    version = read_aws_lc_sys_version(cargo_lock)
    opt_level = read_aws_lc_sys_dev_opt_level(cargo_toml)
    resolved_cargo_config = (
        cargo_config if cargo_config is not None else cargo_toml.parent / ".cargo" / "config.toml"
    )
    no_jitter = read_aws_lc_sys_no_jitter_entropy(resolved_cargo_config)
    norm_os = normalize_os(runner_os)
    norm_arch = normalize_arch(runner_arch)
    cc_ver = compiler_version if compiler_version is not None else detect_compiler_version(norm_os)
    digest_input = (
        f"{PREFIX_SCHEMA_VERSION}|{norm_os}|{norm_arch}|{version}"
        f"|opt={opt_level}|no_jitter={no_jitter}|{cc_ver}"
    )
    cc_hash = hashlib.sha256(digest_input.encode("utf-8")).hexdigest()[:16]
    key = f"aws-lc-prefix-{PREFIX_SCHEMA_VERSION}-{runner_os}-{runner_arch}-{version}-{cc_hash}"
    return {
        "key": key,
        "version": version,
        "opt_level": opt_level,
        "no_jitter_entropy": no_jitter,
        "compiler_version": cc_ver,
        "compiler_hash": cc_hash,
    }


def _find_define(content: str, macro: str) -> str | None:
    for line in content.splitlines():
        tokens = line.split()
        if len(tokens) >= 2 and tokens[0] == "#define" and tokens[1] == macro:
            return tokens[2] if len(tokens) >= 3 else ""
    return None


def _parse_version_tuple(raw: str) -> tuple[int, int, int] | None:
    parts = raw.strip('"').split(".")
    if len(parts) != 3:
        return None
    try:
        return (int(parts[0]), int(parts[1]), int(parts[2]))
    except ValueError:
        return None


def strip_inner_allow_prelude(bindings_text: str) -> str:
    """Remove the crate/module-level `#![allow(...)]` block so `include!()` compiles."""
    return re.sub(r"(?ms)^#!\[allow\([^\]]*\)\]\s*\n", "", bindings_text, count=1)


def _archive_filenames(version: str, target_os: str) -> tuple[str, str]:
    """Return (source_archive_name, install_archive_name)."""
    prefix = symbol_prefix_for_version(version)
    if target_os == "windows":
        return (f"{prefix}_crypto.lib", "crypto.lib")
    return (f"lib{prefix}_crypto.a", "libcrypto.a")


def find_built_out_dir(target_dir: Path, profile: str, version: str, target_os: str) -> Path | None:
    build_root = target_dir / profile / "build"
    if not build_root.is_dir():
        return None
    src_archive, _ = _archive_filenames(version, target_os)
    candidates: list[Path] = []
    # Cargo 1.100+ layout: target/<profile>/build/aws-lc-sys/<hash>/out
    nested_root = build_root / "aws-lc-sys"
    if nested_root.is_dir():
        for entry in nested_root.iterdir():
            out_dir = entry / "out"
            if (out_dir / src_archive).is_file() and (out_dir / "include" / "openssl" / "base.h").is_file():
                candidates.append(out_dir)
    # Legacy Cargo layout: target/<profile>/build/aws-lc-sys-<hash>/out
    for entry in build_root.iterdir():
        if entry.is_dir() and entry.name.startswith("aws-lc-sys-"):
            out_dir = entry / "out"
            if (out_dir / src_archive).is_file() and (out_dir / "include" / "openssl" / "base.h").is_file():
                candidates.append(out_dir)
    if not candidates:
        return None
    candidates.sort(key=lambda p: (p / src_archive).stat().st_mtime, reverse=True)
    return candidates[0]


def find_universal_bindings(version: str, cargo_home: Path | None, repo_root: Path) -> Path:
    search_homes: list[Path] = []
    if cargo_home is not None:
        search_homes.append(cargo_home)
    env_cargo_home = os.environ.get("CARGO_HOME")
    if env_cargo_home:
        search_homes.append(Path(env_cargo_home))
    search_homes.append(Path.home() / ".cargo")

    crate_dir_name = f"aws-lc-sys-{version}"
    for home in search_homes:
        registry_src = home / "registry" / "src"
        if not registry_src.is_dir():
            continue
        for index_dir in sorted(registry_src.iterdir()):
            candidate = index_dir / crate_dir_name / "src" / "universal_crypto.rs"
            if candidate.is_file():
                return candidate

    # Fallback: ask `cargo metadata` for the exact manifest path.
    proc = subprocess.run(
        ["cargo", "metadata", "--locked", "--format-version", "1"],
        cwd=repo_root,
        capture_output=True,
        text=True,
        check=False,
    )
    if proc.returncode == 0:
        metadata = json.loads(proc.stdout)
        for pkg in metadata.get("packages", []):
            if pkg.get("name") == "aws-lc-sys" and pkg.get("version") == version:
                manifest_path = Path(pkg["manifest_path"])
                candidate = manifest_path.parent / "src" / "universal_crypto.rs"
                if candidate.is_file():
                    return candidate

    raise RuntimeError(
        f"unable to locate src/universal_crypto.rs for aws-lc-sys {version}"
    )


def verify_prefix(
    *,
    prefix: Path,
    cargo_lock: Path,
    target_os: str,
    target_arch: str,
    profile: str = "debug",
    cargo_toml: Path | None = None,
    cargo_config: Path | None = None,
) -> tuple[bool, str]:
    version = read_aws_lc_sys_version(cargo_lock)
    resolved_cargo_toml = (
        cargo_toml if cargo_toml is not None else cargo_lock.parent / "Cargo.toml"
    )
    resolved_cargo_config = (
        cargo_config
        if cargo_config is not None
        else resolved_cargo_toml.parent / ".cargo" / "config.toml"
    )
    expected_opt_level = read_aws_lc_sys_opt_level(resolved_cargo_toml, profile)
    expected_no_jitter = read_aws_lc_sys_no_jitter_entropy(resolved_cargo_config)
    expected_symbol_prefix = symbol_prefix_for_version(version)
    _, install_archive = _archive_filenames(version, target_os)

    if not prefix.is_dir():
        return (False, f"prefix directory does not exist: {prefix}")

    base_h = prefix / "include" / "openssl" / "base.h"
    if not base_h.is_file():
        return (False, f"missing header: {base_h}")
    base_h_text = base_h.read_text(encoding="utf-8", errors="replace")
    if _find_define(base_h_text, "OPENSSL_IS_AWSLC") is None:
        return (False, f"missing OPENSSL_IS_AWSLC marker in {base_h}")
    awslc_ver_raw = _find_define(base_h_text, "AWSLC_VERSION_NUMBER_STRING")
    awslc_ver = _parse_version_tuple(awslc_ver_raw) if awslc_ver_raw else None
    if awslc_ver is None or awslc_ver < MIN_AWS_LC_VERSION:
        return (
            False,
            f"invalid or too-old AWSLC_VERSION_NUMBER_STRING ({awslc_ver_raw!r}) in {base_h}",
        )

    archive_path = prefix / "lib" / install_archive
    if not archive_path.is_file() or archive_path.stat().st_size == 0:
        return (False, f"missing or empty static archive: {archive_path}")
    if target_os == "windows":
        sibling_dll = prefix / "bin" / "crypto.dll"
        if sibling_dll.exists():
            return (False, f"unexpected sibling DLL {sibling_dll} alongside static archive")

    bindings_path = prefix / "share" / "rust" / "aws_lc_bindings.rs"
    if not bindings_path.is_file() or bindings_path.stat().st_size == 0:
        return (False, f"missing or empty bindings file: {bindings_path}")
    bindings_text = bindings_path.read_text(encoding="utf-8", errors="replace")
    if "#![allow(" in bindings_text:
        return (
            False,
            f"bindings file {bindings_path} contains crate-level #![allow(...)] incompatible with include!()",
        )
    expected_link_marker = f'#[link_name = "{expected_symbol_prefix}_'
    if expected_link_marker not in bindings_text:
        return (
            False,
            f"bindings file {bindings_path} does not match expected symbol prefix {expected_symbol_prefix}",
        )

    manifest_path = prefix / MANIFEST_FILENAME
    if not manifest_path.is_file():
        return (False, f"missing prefix manifest: {manifest_path}")
    try:
        manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    except json.JSONDecodeError as exc:
        return (False, f"invalid JSON in {manifest_path}: {exc}")
    if not isinstance(manifest, dict):
        return (False, f"invalid manifest object in {manifest_path}")

    if manifest.get("schema") != PREFIX_SCHEMA_VERSION:
        return (
            False,
            f"manifest schema mismatch: expected {PREFIX_SCHEMA_VERSION!r}, got {manifest.get('schema')!r}",
        )
    if manifest.get("aws_lc_sys_version") != version:
        return (
            False,
            f"manifest aws_lc_sys_version mismatch: expected {version!r}, got {manifest.get('aws_lc_sys_version')!r}",
        )
    if manifest.get("symbol_prefix") != expected_symbol_prefix:
        return (
            False,
            f"manifest symbol_prefix mismatch: expected {expected_symbol_prefix!r}, got {manifest.get('symbol_prefix')!r}",
        )
    if manifest.get("target_os") != target_os or manifest.get("target_arch") != target_arch:
        return (
            False,
            f"manifest platform mismatch: expected {target_os}/{target_arch}, "
            f"got {manifest.get('target_os')}/{manifest.get('target_arch')}",
        )
    if manifest.get("profile") != profile:
        return (
            False,
            f"manifest profile mismatch: expected {profile!r}, got {manifest.get('profile')!r}",
        )
    if manifest.get("opt_level") != expected_opt_level:
        return (
            False,
            f"manifest opt_level mismatch: expected {expected_opt_level!r}, got {manifest.get('opt_level')!r}",
        )
    if manifest.get("no_jitter_entropy") != expected_no_jitter:
        return (
            False,
            f"manifest no_jitter_entropy mismatch: expected {expected_no_jitter!r}, "
            f"got {manifest.get('no_jitter_entropy')!r}",
        )

    actual_sha256 = hashlib.sha256(archive_path.read_bytes()).hexdigest()
    if manifest.get("archive_sha256") != actual_sha256:
        return (
            False,
            f"archive SHA-256 mismatch for {archive_path}: "
            f"expected {manifest.get('archive_sha256')}, got {actual_sha256}",
        )

    return (
        True,
        f"verified AWS-LC static prefix at {prefix} (aws-lc-sys={version}, archive={install_archive})",
    )


def extract_prefix(
    *,
    prefix: Path,
    target_dir: Path,
    profile: str,
    cargo_lock: Path,
    cargo_home: Path | None,
    repo_root: Path,
    target_os: str,
    target_arch: str,
    build_if_missing: bool,
    cargo_toml: Path | None = None,
    cargo_config: Path | None = None,
) -> Path:
    version = read_aws_lc_sys_version(cargo_lock)
    resolved_cargo_toml = (
        cargo_toml if cargo_toml is not None else cargo_lock.parent / "Cargo.toml"
    )
    resolved_cargo_config = (
        cargo_config
        if cargo_config is not None
        else resolved_cargo_toml.parent / ".cargo" / "config.toml"
    )
    opt_level = read_aws_lc_sys_opt_level(resolved_cargo_toml, profile)
    no_jitter_entropy = read_aws_lc_sys_no_jitter_entropy(resolved_cargo_config)
    out_dir = find_built_out_dir(target_dir, profile, version, target_os)
    if out_dir is None and build_if_missing:
        env = os.environ.copy()
        env.pop("AWS_LC_SYS_SYSTEM_DIR", None)
        env["CARGO_TARGET_DIR"] = str(target_dir)
        cmd = ["cargo", "build", "--locked", "-p", "aws-lc-sys"]
        if profile == "release":
            cmd.append("--release")
        elif profile != "debug":
            cmd.extend(["--profile", profile])
        proc = subprocess.run(cmd, cwd=repo_root, env=env, check=False)
        if proc.returncode != 0:
            raise RuntimeError(f"{' '.join(cmd)} failed with exit code {proc.returncode}")
        out_dir = find_built_out_dir(target_dir, profile, version, target_os)

    if out_dir is None:
        raise RuntimeError(
            f"could not find compiled aws-lc-sys {version} artifacts under {target_dir / profile / 'build'}"
        )

    src_archive, install_archive = _archive_filenames(version, target_os)
    archive_src = out_dir / src_archive
    include_src = out_dir / "include"
    bindings_src = find_universal_bindings(version, cargo_home, repo_root)

    prefix.parent.mkdir(parents=True, exist_ok=True)
    staging = Path(tempfile.mkdtemp(prefix=".aws-lc-prefix-stage-", dir=str(prefix.parent)))
    try:
        shutil.copytree(include_src, staging / "include")
        lib_dir = staging / "lib"
        lib_dir.mkdir(parents=True, exist_ok=True)
        archive_dst = lib_dir / install_archive
        shutil.copy2(archive_src, archive_dst)

        rust_share = staging / "share" / "rust"
        rust_share.mkdir(parents=True, exist_ok=True)
        raw_bindings = bindings_src.read_text(encoding="utf-8")
        cleaned_bindings = strip_inner_allow_prelude(raw_bindings)
        (rust_share / "aws_lc_bindings.rs").write_text(
            cleaned_bindings, encoding="utf-8", newline="\n"
        )

        manifest = {
            "schema": PREFIX_SCHEMA_VERSION,
            "aws_lc_sys_version": version,
            "symbol_prefix": symbol_prefix_for_version(version),
            "target_os": target_os,
            "target_arch": target_arch,
            "profile": profile,
            "opt_level": opt_level,
            "no_jitter_entropy": no_jitter_entropy,
            "archive_filename": install_archive,
            "archive_sha256": hashlib.sha256(archive_dst.read_bytes()).hexdigest(),
        }
        (staging / MANIFEST_FILENAME).write_text(
            json.dumps(manifest, indent=2, sort_keys=True) + "\n",
            encoding="utf-8",
            newline="\n",
        )

        ok, msg = verify_prefix(
            prefix=staging,
            cargo_lock=cargo_lock,
            target_os=target_os,
            target_arch=target_arch,
            profile=profile,
            cargo_toml=resolved_cargo_toml,
            cargo_config=resolved_cargo_config,
        )
        if not ok:
            raise RuntimeError(f"staged prefix failed verification: {msg}")

        if prefix.exists():
            shutil.rmtree(prefix)
        staging.rename(prefix)
    except Exception:
        shutil.rmtree(staging, ignore_errors=True)
        raise

    return prefix


def _append_kv(path: Path, pairs: list[tuple[str, str]]) -> None:
    with path.open("a", encoding="utf-8", newline="\n") as handle:
        for key, value in pairs:
            handle.write(f"{key}={value}\n")


def format_shell_env(shell: str, prefix: Path) -> str:
    prefix_str = str(prefix)
    if shell == "sh":
        return (
            f"export AWS_LC_SYS_SYSTEM_DIR={shlex.quote(prefix_str)}\n"
            "export AWS_LC_SYS_STATIC=1\n"
        )
    if shell == "pwsh":
        escaped = prefix_str.replace("'", "''")
        return (
            f"$env:AWS_LC_SYS_SYSTEM_DIR = '{escaped}'\n"
            "$env:AWS_LC_SYS_STATIC = '1'\n"
        )
    raise ValueError(f"unsupported shell export format: {shell!r}")


def resolve_local_prefix_dir(env: Mapping[str, str] | None = None) -> Path | None:
    source = os.environ if env is None else env
    home_raw = source.get("USERPROFILE") or source.get("HOME")
    raw_dir = source.get("ORD_AWS_LC_PREFIX_DIR")
    if raw_dir:
        if raw_dir == "~" or raw_dir.startswith(("~/", "~\\")):
            rel = raw_dir[1:].lstrip("/\\")
            if home_raw:
                base = Path(home_raw)
                return (base / rel if rel else base).resolve()
            return Path(os.path.expanduser(raw_dir)).resolve()
        return Path(raw_dir).resolve()
    if home_raw:
        return (Path(home_raw) / ".cache" / "aws-lc-prefix").resolve()
    try:
        return (Path.home() / ".cache" / "aws-lc-prefix").resolve()
    except RuntimeError:
        return None


def auto_env_local(
    shell: str,
    repo_root: Path,
    profile: str = "debug",
    runner_os: str | None = None,
    runner_arch: str | None = None,
    env: Mapping[str, str] | None = None,
) -> str:
    source = os.environ if env is None else env
    if source.get("ORD_DISABLE_AWS_LC_PREFIX") == "1" or "AWS_LC_SYS_SYSTEM_DIR" in source:
        return ""
    prefix = resolve_local_prefix_dir(source)
    if prefix is None or not prefix.is_dir():
        return ""
    root = repo_root.resolve()
    ok, _ = verify_prefix(
        prefix=prefix,
        cargo_lock=root / "Cargo.lock",
        target_os=normalize_os(runner_os),
        target_arch=normalize_arch(runner_arch),
        profile=profile,
        cargo_toml=root / "Cargo.toml",
        cargo_config=root / ".cargo" / "config.toml",
    )
    if not ok:
        return ""
    return format_shell_env(shell, prefix)


def seed_local_prefix(
    repo_root: Path,
    target_dir: Path | None = None,
    profile: str = "debug",
    runner_os: str | None = None,
    runner_arch: str | None = None,
    env: Mapping[str, str] | None = None,
) -> Path | None:
    source = os.environ if env is None else env
    if source.get("CI") or source.get("ORD_DISABLE_AWS_LC_PREFIX") == "1" or "AWS_LC_SYS_SYSTEM_DIR" in source:
        return None
    prefix = resolve_local_prefix_dir(source)
    if prefix is None:
        return None
    root = repo_root.resolve()
    if target_dir is None:
        env_target = source.get("CARGO_TARGET_DIR")
        if env_target:
            candidate = Path(env_target)
            resolved_target = candidate.resolve() if candidate.is_absolute() else (root / candidate).resolve()
        else:
            resolved_target = (root / "target").resolve()
    else:
        resolved_target = target_dir.resolve()
    try:
        cargo_home_raw = source.get("CARGO_HOME")
        extract_prefix(
            prefix=prefix,
            target_dir=resolved_target,
            profile=profile,
            cargo_lock=root / "Cargo.lock",
            cargo_home=Path(os.path.expanduser(cargo_home_raw)) if cargo_home_raw else None,
            repo_root=root,
            target_os=normalize_os(runner_os),
            target_arch=normalize_arch(runner_arch),
            build_if_missing=False,
            cargo_toml=root / "Cargo.toml",
            cargo_config=root / ".cargo" / "config.toml",
        )
    except Exception:
        return None
    return prefix


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Build, extract, and verify a prebuilt AWS-LC static install prefix."
    )
    sub = parser.add_subparsers(dest="command", required=True)

    p_key = sub.add_parser("cache-key", help="Compute version- and compiler-pinned cache key.")
    p_key.add_argument("--cargo-lock", default="Cargo.lock")
    p_key.add_argument("--cargo-toml", default="Cargo.toml")
    p_key.add_argument("--cargo-config", default=None)
    p_key.add_argument("--os", dest="runner_os", default=platform.system())
    p_key.add_argument("--arch", dest="runner_arch", default=platform.machine())
    p_key.add_argument("--compiler-version", default=None)
    p_key.add_argument("--github-output", default=None)

    p_verify = sub.add_parser("verify", help="Verify an existing AWS-LC static prefix.")
    p_verify.add_argument("--prefix", required=True)
    p_verify.add_argument("--profile", default="debug")
    p_verify.add_argument("--cargo-lock", default="Cargo.lock")
    p_verify.add_argument("--cargo-toml", default=None)
    p_verify.add_argument("--cargo-config", default=None)
    p_verify.add_argument("--os", dest="runner_os", default=platform.system())
    p_verify.add_argument("--arch", dest="runner_arch", default=platform.machine())
    p_verify.add_argument("--github-env", default=None)
    p_verify.add_argument("--github-output", default=None)
    p_verify.add_argument(
        "--shell-env",
        choices=("sh", "pwsh"),
        default=None,
        help="Print shell environment assignments for AWS_LC_SYS_SYSTEM_DIR and AWS_LC_SYS_STATIC=1.",
    )
    p_verify.add_argument(
        "--allow-missing",
        action="store_true",
        help="Exit 0 with valid=false when the prefix is missing or invalid (clean source fallback).",
    )

    p_extract = sub.add_parser(
        "extract", help="Extract a verified AWS-LC static prefix from Cargo build output."
    )
    p_extract.add_argument("--prefix", required=True)
    p_extract.add_argument("--target-dir", default="target")
    p_extract.add_argument("--profile", default="debug")
    p_extract.add_argument("--cargo-lock", default="Cargo.lock")
    p_extract.add_argument("--cargo-toml", default=None)
    p_extract.add_argument("--cargo-config", default=None)
    p_extract.add_argument("--cargo-home", default=None)
    p_extract.add_argument("--repo-root", default=".")
    p_extract.add_argument("--os", dest="runner_os", default=platform.system())
    p_extract.add_argument("--arch", dest="runner_arch", default=platform.machine())
    p_extract.add_argument(
        "--build",
        action="store_true",
        help="Run `cargo build --locked -p aws-lc-sys` if no built archive is found.",
    )

    p_auto = sub.add_parser(
        "auto-env", help="Emit shell exports for a valid local AWS-LC prefix when enabled."
    )
    p_auto.add_argument("--shell-env", choices=("sh", "pwsh"), required=True)
    p_auto.add_argument("--repo-root", default=".")
    p_auto.add_argument("--profile", default="debug")
    p_auto.add_argument("--os", dest="runner_os", default=platform.system())
    p_auto.add_argument("--arch", dest="runner_arch", default=platform.machine())

    p_seed = sub.add_parser(
        "seed-local", help="Best-effort seed local AWS-LC prefix from existing target output without building."
    )
    p_seed.add_argument("--repo-root", default=".")
    p_seed.add_argument("--target-dir", default=None)
    p_seed.add_argument("--profile", default="debug")
    p_seed.add_argument("--os", dest="runner_os", default=platform.system())
    p_seed.add_argument("--arch", dest="runner_arch", default=platform.machine())

    args = parser.parse_args(argv)

    if args.command == "cache-key":
        info = compute_cache_key(
            cargo_lock=Path(args.cargo_lock),
            cargo_toml=Path(args.cargo_toml),
            runner_os=args.runner_os,
            runner_arch=args.runner_arch,
            compiler_version=args.compiler_version,
            cargo_config=Path(args.cargo_config) if args.cargo_config else None,
        )
        print(f"key={info['key']}")
        print(f"version={info['version']}")
        print(f"compiler_hash={info['compiler_hash']}")
        if args.github_output:
            _append_kv(
                Path(args.github_output),
                [
                    ("key", info["key"]),
                    ("version", info["version"]),
                    ("compiler_hash", info["compiler_hash"]),
                ],
            )
        return 0

    if args.command == "verify":
        prefix = Path(os.path.expanduser(args.prefix)).resolve()
        ok, msg = verify_prefix(
            prefix=prefix,
            cargo_lock=Path(args.cargo_lock),
            target_os=normalize_os(args.runner_os),
            target_arch=normalize_arch(args.runner_arch),
            profile=args.profile,
            cargo_toml=Path(args.cargo_toml) if args.cargo_toml else None,
            cargo_config=Path(args.cargo_config) if args.cargo_config else None,
        )
        if args.github_output:
            _append_kv(Path(args.github_output), [("valid", "true" if ok else "false")])
        if ok:
            if args.github_env:
                _append_kv(
                    Path(args.github_env),
                    [
                        ("AWS_LC_SYS_SYSTEM_DIR", str(prefix)),
                        ("AWS_LC_SYS_STATIC", "1"),
                    ],
                )
            if args.shell_env:
                sys.stdout.write(format_shell_env(args.shell_env, prefix))
            else:
                print(msg)
            return 0
        if args.shell_env:
            if not args.allow_missing:
                print(msg, file=sys.stderr)
        else:
            print(msg)
        return 0 if args.allow_missing else 1

    if args.command == "extract":
        prefix = Path(os.path.expanduser(args.prefix)).resolve()
        extract_prefix(
            prefix=prefix,
            target_dir=Path(args.target_dir).resolve(),
            profile=args.profile,
            cargo_lock=Path(args.cargo_lock),
            cargo_home=Path(os.path.expanduser(args.cargo_home)) if args.cargo_home else None,
            repo_root=Path(args.repo_root).resolve(),
            target_os=normalize_os(args.runner_os),
            target_arch=normalize_arch(args.runner_arch),
            build_if_missing=args.build,
            cargo_toml=Path(args.cargo_toml) if args.cargo_toml else None,
            cargo_config=Path(args.cargo_config) if args.cargo_config else None,
        )
        print(f"extracted verified AWS-LC static prefix to {prefix}")
        return 0

    if args.command == "auto-env":
        exports = auto_env_local(
            shell=args.shell_env,
            repo_root=Path(args.repo_root),
            profile=args.profile,
            runner_os=args.runner_os,
            runner_arch=args.runner_arch,
        )
        if exports:
            sys.stdout.write(exports)
        return 0

    if args.command == "seed-local":
        seeded = seed_local_prefix(
            repo_root=Path(args.repo_root),
            target_dir=Path(args.target_dir) if args.target_dir else None,
            profile=args.profile,
            runner_os=args.runner_os,
            runner_arch=args.runner_arch,
        )
        if seeded is not None:
            print(f"==> seeded local AWS-LC static prefix at {seeded}")
        return 0

    return 2


if __name__ == "__main__":
    sys.exit(main())
