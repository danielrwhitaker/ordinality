#!/usr/bin/env python3
"""Tests for multi-platform release workflow, installers, fetcher, and Homebrew formula."""

from __future__ import annotations

import functools
import hashlib
import http.server
import os
import shutil
import socketserver
import stat
import subprocess
import tarfile
import tempfile
import threading
import unittest
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
INSTALL_SH = ROOT / "scripts" / "install-ord.sh"
INSTALL_PS1 = ROOT / "scripts" / "install-ord.ps1"
FETCH_SH = ROOT / "scripts" / "fetch-release-binary.sh"
RENDER_BREW = ROOT / "scripts" / "render-homebrew-formula.py"
BREW_TMPL = ROOT / "packaging" / "homebrew" / "ordinality.rb.tmpl"
RELEASE_YML = ROOT / ".github" / "workflows" / "release.yml"
SIGN_ACTION_YML = ROOT / "actions" / "sign" / "action.yml"
VERIFY_ACTION_YML = ROOT / "actions" / "verify-proof" / "action.yml"

FAKE_ORD_SCRIPT = """#!/bin/sh
if [ "$1" = "version" ] && [ "$2" = "--json" ]; then
    printf '{"schema":"ordinality.cli.v1","command":"version","ok":true,"data":{"product":"Ordinality","binary":"ord","version":"0.1.0"}}\\n'
    exit 0
fi
exit 0
"""

FAKE_ORD_V2_SCRIPT = """#!/bin/sh
if [ "$1" = "version" ] && [ "$2" = "--json" ]; then
    printf '{"schema":"ordinality.cli.v1","command":"version","ok":true,"data":{"product":"Ordinality","binary":"ord","version":"0.2.0"}}\\n'
    exit 0
fi
exit 0
"""

FAKE_SIGN_SCRIPT = """#!/bin/sh
if [ "$1" = "--version" ] && [ "$2" = "--json" ]; then
    printf '{"schema":"ordinality.sign.v1","command":"version","ok":true,"data":{"product":"pqvcs-sign","version":"0.1.0"}}\\n'
    exit 0
fi
if [ "$1" = "--version" ]; then
    printf 'pqvcs-sign 0.1.0\\n'
    exit 0
fi
exit 0
"""


def sha256_file(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def make_executable(path: Path, content: str) -> Path:
    path.write_text(content, encoding="utf-8")
    path.chmod(path.stat().st_mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)
    return path


def create_tar_gz(archive_path: Path, files: dict[str, Path]) -> str:
    with tarfile.open(archive_path, "w:gz") as tf:
        for arcname, src in files.items():
            tf.add(src, arcname=arcname)
    return sha256_file(archive_path)


def create_zip(archive_path: Path, files: dict[str, Path]) -> str:
    with zipfile.ZipFile(archive_path, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        for arcname, src in files.items():
            zf.write(src, arcname=arcname)
    return sha256_file(archive_path)


class _QuietHandler(http.server.SimpleHTTPRequestHandler):
    def log_message(self, format: str, *args: object) -> None:
        return


def start_file_server(directory: Path) -> tuple[socketserver.TCPServer, str]:
    handler = functools.partial(_QuietHandler, directory=str(directory))
    server = socketserver.TCPServer(("127.0.0.1", 0), handler)
    port = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    return server, f"http://127.0.0.1:{port}"


def parse_github_output(path: Path) -> dict[str, str]:
    out: dict[str, str] = {}
    for line in path.read_text(encoding="utf-8").splitlines():
        if "=" in line:
            k, v = line.split("=", 1)
            out[k] = v
    return out


class ReleaseDistributionTests(unittest.TestCase):
    def test_install_ord_sh_downloads_and_verifies_prebuilt_without_cargo(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            release_dir = tmp_path / "release"
            release_dir.mkdir()
            prefix_dir = tmp_path / "prefix"

            fake_ord = make_executable(tmp_path / "ord", FAKE_ORD_SCRIPT)
            archive = release_dir / "ord-v0.1.0-x86_64-unknown-linux-gnu.tar.gz"
            digest = create_tar_gz(archive, {"ord": fake_ord})
            (release_dir / "SHA256SUMS").write_text(
                f"{digest}  {archive.name}\n",
                encoding="utf-8",
            )

            # Construct a minimal PATH without cargo to prove prebuilt install needs no Rust toolchain.
            clean_path = "/usr/bin:/bin"
            env = {
                "PATH": clean_path,
                "HOME": str(tmp_path),
                "ORD_RELEASE_BASE_URL": release_dir.as_uri(),
            }
            proc = subprocess.run(
                [
                    "bash",
                    str(INSTALL_SH),
                    "--version",
                    "v0.1.0",
                    "--prefix",
                    str(prefix_dir),
                ],
                env=env,
                capture_output=True,
                text=True,
            )
            self.assertEqual(proc.returncode, 0, f"stdout={proc.stdout}\nstderr={proc.stderr}")
            self.assertTrue((prefix_dir / "ord").is_file())
            self.assertTrue((prefix_dir / "ordinality").is_file())

            # Upgrade to v0.2.0 requires --upgrade.
            fake_ord_v2 = make_executable(tmp_path / "ord-v2", FAKE_ORD_V2_SCRIPT)
            archive_v2 = release_dir / "ord-v0.2.0-x86_64-unknown-linux-gnu.tar.gz"
            digest_v2 = create_tar_gz(archive_v2, {"ord": fake_ord_v2})
            (release_dir / "SHA256SUMS").write_text(
                f"{digest}  {archive.name}\n{digest_v2}  {archive_v2.name}\n",
                encoding="utf-8",
            )

            no_upgrade = subprocess.run(
                [
                    "bash",
                    str(INSTALL_SH),
                    "--version",
                    "v0.2.0",
                    "--prefix",
                    str(prefix_dir),
                ],
                env=env,
                capture_output=True,
                text=True,
            )
            self.assertEqual(no_upgrade.returncode, 1)
            self.assertIn("--upgrade", no_upgrade.stderr)

            upgraded = subprocess.run(
                [
                    "bash",
                    str(INSTALL_SH),
                    "--version",
                    "v0.2.0",
                    "--prefix",
                    str(prefix_dir),
                    "--upgrade",
                ],
                env=env,
                capture_output=True,
                text=True,
            )
            self.assertEqual(upgraded.returncode, 0, upgraded.stderr)
            ver = subprocess.run(
                [str(prefix_dir / "ordinality"), "version", "--json"],
                capture_output=True,
                text=True,
                check=True,
            )
            self.assertIn('"version":"0.2.0"', ver.stdout)

    def test_install_ord_sh_fails_closed_on_tampered_checksum(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            release_dir = tmp_path / "release"
            release_dir.mkdir()
            prefix_dir = tmp_path / "prefix"

            fake_ord = make_executable(tmp_path / "ord", FAKE_ORD_SCRIPT)
            archive = release_dir / "ord-v0.1.0-x86_64-unknown-linux-gnu.tar.gz"
            create_tar_gz(archive, {"ord": fake_ord})
            (release_dir / "SHA256SUMS").write_text(
                f"{'0' * 64}  {archive.name}\n",
                encoding="utf-8",
            )

            env = {
                "PATH": "/usr/bin:/bin",
                "HOME": str(tmp_path),
                "ORD_RELEASE_BASE_URL": release_dir.as_uri(),
            }
            proc = subprocess.run(
                [
                    "bash",
                    str(INSTALL_SH),
                    "--version",
                    "v0.1.0",
                    "--prefix",
                    str(prefix_dir),
                ],
                env=env,
                capture_output=True,
                text=True,
            )
            self.assertEqual(proc.returncode, 1)
            self.assertIn("SHA-256 checksum mismatch", proc.stderr)
            self.assertFalse((prefix_dir / "ord").exists())
            self.assertFalse((prefix_dir / "ordinality").exists())

    def test_install_ord_sh_preserves_bin_alias_only_and_collision_safety(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            prefix_dir = tmp_path / "prefix"
            foreign_bin_dir = tmp_path / "foreign"
            foreign_bin_dir.mkdir()
            make_executable(foreign_bin_dir / "ord", "#!/bin/sh\necho unrelated\n")
            fake_ord = make_executable(tmp_path / "ord-local", FAKE_ORD_SCRIPT)

            env = {
                "PATH": f"{foreign_bin_dir}:/usr/bin:/bin",
                "HOME": str(tmp_path),
            }
            # Refuses to shadow unrelated ord on PATH.
            collision = subprocess.run(
                ["bash", str(INSTALL_SH), "--bin", str(fake_ord), "--prefix", str(prefix_dir)],
                env=env,
                capture_output=True,
                text=True,
            )
            self.assertEqual(collision.returncode, 1)
            self.assertIn("unrelated ord on PATH", collision.stderr)
            self.assertFalse((prefix_dir / "ord").exists())
            self.assertFalse((prefix_dir / "ordinality").exists())

            # --alias-only installs only ordinality.
            alias_only = subprocess.run(
                [
                    "bash",
                    str(INSTALL_SH),
                    "--bin",
                    str(fake_ord),
                    "--prefix",
                    str(prefix_dir),
                    "--alias-only",
                ],
                env=env,
                capture_output=True,
                text=True,
            )
            self.assertEqual(alias_only.returncode, 0, alias_only.stderr)
            self.assertFalse((prefix_dir / "ord").exists())
            self.assertTrue((prefix_dir / "ordinality").is_file())

            # --bin and --from-source are mutually exclusive (exit 2).
            both = subprocess.run(
                ["bash", str(INSTALL_SH), "--bin", str(fake_ord), "--from-source"],
                env=env,
                capture_output=True,
                text=True,
            )
            self.assertEqual(both.returncode, 2)

    def test_fetch_release_binary_verifies_checksum_attestation_and_strips_signing_keys(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            release_dir = tmp_path / "release"
            release_dir.mkdir()
            dest_dir = tmp_path / "dest"
            fake_bin_dir = tmp_path / "fake-bin"
            fake_bin_dir.mkdir()
            gh_log = tmp_path / "gh-log.txt"

            fake_sign = make_executable(tmp_path / "pqvcs-sign", FAKE_SIGN_SCRIPT)
            archive = release_dir / "pqvcs-sign-v0.1.0-x86_64-unknown-linux-gnu.tar.gz"
            digest = create_tar_gz(archive, {"pqvcs-sign": fake_sign})
            (release_dir / "SHA256SUMS").write_text(
                f"{digest}  {archive.name}\n",
                encoding="utf-8",
            )

            # Stand-in gh records args and verifies signing keys are unset.
            make_executable(
                fake_bin_dir / "gh",
                f"""#!/bin/sh
printf 'ARGS=%s\\n' "$*" >> "{gh_log}"
printf 'INPUT_KEY=%s\\n' "${{INPUT_KEY-UNSET}}" >> "{gh_log}"
printf 'PQVCS_SIGNING_KEY=%s\\n' "${{PQVCS_SIGNING_KEY-UNSET}}" >> "{gh_log}"
if [ "${{FAIL_ATTESTATION-0}}" = "1" ]; then
    echo "attestation verification failed" >&2
    exit 1
fi
exit 0
""",
            )

            env = {
                "PATH": f"{fake_bin_dir}:/usr/bin:/bin",
                "ORD_RELEASE_BASE_URL": release_dir.as_uri(),
                "INPUT_KEY": "secret-key-must-never-leak",
                "PQVCS_SIGNING_KEY": "secret-signing-key-must-never-leak",
            }
            proc = subprocess.run(
                [
                    "bash",
                    str(FETCH_SH),
                    "--tool",
                    "pqvcs-sign",
                    "--dest",
                    str(dest_dir),
                    "--version",
                    "v0.1.0",
                    "--verify-attestation",
                    "true",
                ],
                env=env,
                capture_output=True,
                text=True,
            )
            self.assertEqual(proc.returncode, 0, proc.stderr)
            out_bin = Path(proc.stdout.strip())
            self.assertEqual(out_bin, (dest_dir / "pqvcs-sign").resolve())
            self.assertTrue(out_bin.is_file())

            log_text = gh_log.read_text(encoding="utf-8")
            self.assertIn("attestation verify", log_text)
            self.assertIn("INPUT_KEY=UNSET", log_text)
            self.assertIn("PQVCS_SIGNING_KEY=UNSET", log_text)
            self.assertNotIn("secret-key-must-never-leak", log_text)
            self.assertNotIn("secret-signing-key-must-never-leak", log_text)

            # Failing attestation fails closed and does not write binary.
            dest_fail = tmp_path / "dest-fail"
            env_fail = dict(env, FAIL_ATTESTATION="1")
            proc_fail = subprocess.run(
                [
                    "bash",
                    str(FETCH_SH),
                    "--tool",
                    "pqvcs-sign",
                    "--dest",
                    str(dest_fail),
                    "--version",
                    "v0.1.0",
                    "--verify-attestation",
                    "true",
                ],
                env=env_fail,
                capture_output=True,
                text=True,
            )
            self.assertEqual(proc_fail.returncode, 1)
            self.assertIn("attestation verification failed", proc_fail.stderr)
            self.assertFalse((dest_fail / "pqvcs-sign").exists())

            # Tampered checksum fails closed before calling gh.
            (release_dir / "SHA256SUMS").write_text(
                f"{'f' * 64}  {archive.name}\n",
                encoding="utf-8",
            )
            dest_bad_sha = tmp_path / "dest-bad-sha"
            proc_bad_sha = subprocess.run(
                [
                    "bash",
                    str(FETCH_SH),
                    "--tool",
                    "pqvcs-sign",
                    "--dest",
                    str(dest_bad_sha),
                    "--version",
                    "v0.1.0",
                    "--verify-attestation",
                    "true",
                ],
                env=env,
                capture_output=True,
                text=True,
            )
            self.assertEqual(proc_bad_sha.returncode, 1)
            self.assertIn("SHA-256 checksum mismatch", proc_bad_sha.stderr)
            self.assertFalse((dest_bad_sha / "pqvcs-sign").exists())

    def test_install_ord_sh_with_sign_downloads_prebuilt_without_cargo(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            release_dir = tmp_path / "release"
            release_dir.mkdir()
            prefix_dir = tmp_path / "prefix"

            fake_ord = make_executable(tmp_path / "ord", FAKE_ORD_SCRIPT)
            fake_sign = make_executable(tmp_path / "pqvcs-sign", FAKE_SIGN_SCRIPT)
            ord_archive = release_dir / "ord-v0.1.0-x86_64-unknown-linux-gnu.tar.gz"
            sign_archive = release_dir / "pqvcs-sign-v0.1.0-x86_64-unknown-linux-gnu.tar.gz"
            ord_digest = create_tar_gz(ord_archive, {"ord": fake_ord})
            sign_digest = create_tar_gz(sign_archive, {"pqvcs-sign": fake_sign})
            (release_dir / "SHA256SUMS").write_text(
                f"{ord_digest}  {ord_archive.name}\n{sign_digest}  {sign_archive.name}\n",
                encoding="utf-8",
            )

            env = {
                "PATH": "/usr/bin:/bin",
                "HOME": str(tmp_path),
                "ORD_RELEASE_BASE_URL": release_dir.as_uri(),
            }
            proc = subprocess.run(
                [
                    "bash",
                    str(INSTALL_SH),
                    "--alias-only",
                    "--with-sign",
                    "--version",
                    "v0.1.0",
                    "--prefix",
                    str(prefix_dir),
                ],
                env=env,
                capture_output=True,
                text=True,
            )
            self.assertEqual(proc.returncode, 0, f"stdout={proc.stdout}\nstderr={proc.stderr}")
            self.assertFalse((prefix_dir / "ord").exists())
            self.assertTrue((prefix_dir / "ordinality").is_file())
            self.assertTrue((prefix_dir / "pqvcs-sign").is_file())

            # Tampered pqvcs-sign checksum fails closed without writing any files.
            prefix_bad = tmp_path / "prefix-bad"
            (release_dir / "SHA256SUMS").write_text(
                f"{ord_digest}  {ord_archive.name}\n{'0' * 64}  {sign_archive.name}\n",
                encoding="utf-8",
            )
            proc_bad = subprocess.run(
                [
                    "bash",
                    str(INSTALL_SH),
                    "--alias-only",
                    "--with-sign",
                    "--version",
                    "v0.1.0",
                    "--prefix",
                    str(prefix_bad),
                ],
                env=env,
                capture_output=True,
                text=True,
            )
            self.assertEqual(proc_bad.returncode, 1)
            self.assertIn("SHA-256 checksum mismatch", proc_bad.stderr)
            self.assertFalse((prefix_bad / "ordinality").exists())
            self.assertFalse((prefix_bad / "pqvcs-sign").exists())

    def test_install_ord_sh_maps_all_six_targets(self) -> None:
        cases = [
            ("Linux", "x86_64", "x86_64-unknown-linux-gnu", "tar.gz", ""),
            ("Linux", "aarch64", "aarch64-unknown-linux-gnu", "tar.gz", ""),
            ("Darwin", "x86_64", "x86_64-apple-darwin", "tar.gz", ""),
            ("Darwin", "arm64", "aarch64-apple-darwin", "tar.gz", ""),
            ("MINGW64_NT-10.0", "x86_64", "x86_64-pc-windows-msvc", "zip", ".exe"),
            ("MINGW64_NT-10.0", "aarch64", "aarch64-pc-windows-msvc", "zip", ".exe"),
        ]
        for uname_s, uname_m, target, ext, exe_ext in cases:
            with self.subTest(target=target), tempfile.TemporaryDirectory() as tmp:
                tmp_path = Path(tmp)
                release_dir = tmp_path / "release"
                release_dir.mkdir()
                prefix_dir = tmp_path / "prefix"
                stub_bin = tmp_path / "stub-bin"
                stub_bin.mkdir()

                make_executable(
                    stub_bin / "uname",
                    f"#!/bin/sh\nif [ \"$1\" = \"-s\" ]; then echo '{uname_s}'; else echo '{uname_m}'; fi\n",
                )
                fake_ord = make_executable(tmp_path / f"ord{exe_ext}", FAKE_ORD_SCRIPT)
                archive = release_dir / f"ord-v0.1.0-{target}.{ext}"
                if ext == "tar.gz":
                    digest = create_tar_gz(archive, {f"ord{exe_ext}": fake_ord})
                else:
                    digest = create_zip(archive, {f"ord{exe_ext}": fake_ord})
                (release_dir / "SHA256SUMS").write_text(
                    f"{digest}  {archive.name}\n",
                    encoding="utf-8",
                )

                env = {
                    "PATH": f"{stub_bin}:/usr/bin:/bin",
                    "HOME": str(tmp_path),
                    "ORD_RELEASE_BASE_URL": release_dir.as_uri(),
                }
                proc = subprocess.run(
                    [
                        "bash",
                        str(INSTALL_SH),
                        "--alias-only",
                        "--version",
                        "v0.1.0",
                        "--prefix",
                        str(prefix_dir),
                    ],
                    env=env,
                    capture_output=True,
                    text=True,
                )
                self.assertEqual(proc.returncode, 0, f"target={target}\nstderr={proc.stderr}")
                self.assertTrue((prefix_dir / f"ordinality{exe_ext}").is_file())

    def test_fetch_release_binary_fallback_and_six_targets(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)

            # 1. Verify all 6 RUNNER_OS/RUNNER_ARCH mappings succeed and emit used-binary=true.
            target_cases = [
                ("Linux", "X64", "x86_64-unknown-linux-gnu", "tar.gz", ""),
                ("Linux", "ARM64", "aarch64-unknown-linux-gnu", "tar.gz", ""),
                ("macOS", "X64", "x86_64-apple-darwin", "tar.gz", ""),
                ("macOS", "ARM64", "aarch64-apple-darwin", "tar.gz", ""),
                ("Windows", "X64", "x86_64-pc-windows-msvc", "zip", ".exe"),
                ("Windows", "ARM64", "aarch64-pc-windows-msvc", "zip", ".exe"),
            ]
            for runner_os, runner_arch, target, ext, exe_ext in target_cases:
                with self.subTest(target=target):
                    release_dir = tmp_path / f"rel-{target}"
                    release_dir.mkdir()
                    dest_dir = tmp_path / f"dest-{target}"
                    gh_out = tmp_path / f"gh-{target}.out"
                    gh_out.write_text("", encoding="utf-8")

                    fake_ord = make_executable(tmp_path / f"ord-{target}{exe_ext}", FAKE_ORD_SCRIPT)
                    archive = release_dir / f"ord-v0.1.0-{target}.{ext}"
                    if ext == "tar.gz":
                        digest = create_tar_gz(archive, {f"ord{exe_ext}": fake_ord})
                    else:
                        digest = create_zip(archive, {f"ord{exe_ext}": fake_ord})
                    (release_dir / "SHA256SUMS").write_text(
                        f"{digest}  {archive.name}\n",
                        encoding="utf-8",
                    )

                    env = {
                        "PATH": "/usr/bin:/bin",
                        "RUNNER_OS": runner_os,
                        "RUNNER_ARCH": runner_arch,
                        "GITHUB_OUTPUT": str(gh_out),
                        "ORD_RELEASE_BASE_URL": release_dir.as_uri(),
                    }
                    proc = subprocess.run(
                        [
                            "bash",
                            str(FETCH_SH),
                            "--tool",
                            "ord",
                            "--dest",
                            str(dest_dir),
                            "--version",
                            "v0.1.0",
                            "--verify-attestation",
                            "false",
                            "--allow-fallback",
                        ],
                        env=env,
                        capture_output=True,
                        text=True,
                    )
                    self.assertEqual(proc.returncode, 0, proc.stderr)
                    outputs = parse_github_output(gh_out)
                    self.assertEqual(outputs["used-binary"], "true")
                    self.assertEqual(outputs["release-tag"], "v0.1.0")
                    self.assertTrue(Path(outputs["bin"]).is_file())

            # 2. Unsupported arch with --allow-fallback emits used-binary=false and exits 0.
            gh_arch = tmp_path / "gh-arch.out"
            gh_arch.write_text("", encoding="utf-8")
            proc_arch = subprocess.run(
                [
                    "bash",
                    str(FETCH_SH),
                    "--tool",
                    "ord",
                    "--dest",
                    str(tmp_path / "dest-arch"),
                    "--version",
                    "v0.1.0",
                    "--verify-attestation",
                    "false",
                    "--allow-fallback",
                ],
                env={
                    "PATH": "/usr/bin:/bin",
                    "RUNNER_OS": "Linux",
                    "RUNNER_ARCH": "ARM",
                    "GITHUB_OUTPUT": str(gh_arch),
                },
                capture_output=True,
                text=True,
            )
            self.assertEqual(proc_arch.returncode, 0, proc_arch.stderr)
            self.assertEqual(parse_github_output(gh_arch)["used-binary"], "false")

            # 3. HTTP 404 (unreleased ref/tag) with --allow-fallback emits used-binary=false.
            empty_dir = tmp_path / "empty-http"
            empty_dir.mkdir()
            server, base_url = start_file_server(empty_dir)
            try:
                gh_404 = tmp_path / "gh-404.out"
                gh_404.write_text("", encoding="utf-8")
                proc_404 = subprocess.run(
                    [
                        "bash",
                        str(FETCH_SH),
                        "--tool",
                        "pqvcs-sign",
                        "--dest",
                        str(tmp_path / "dest-404"),
                        "--version",
                        "v0.1.0",
                        "--verify-attestation",
                        "false",
                        "--allow-fallback",
                    ],
                    env={
                        "PATH": "/usr/bin:/bin",
                        "RUNNER_OS": "Linux",
                        "RUNNER_ARCH": "X64",
                        "GITHUB_OUTPUT": str(gh_404),
                        "ORD_RELEASE_BASE_URL": base_url,
                    },
                    capture_output=True,
                    text=True,
                )
                self.assertEqual(proc_404.returncode, 0, proc_404.stderr)
                self.assertEqual(parse_github_output(gh_404)["used-binary"], "false")

                # 4. SHA-256 mismatch with --allow-fallback STILL exits 1 (fail closed).
                fake_sign = make_executable(tmp_path / "sign-tamper", FAKE_SIGN_SCRIPT)
                archive = empty_dir / "pqvcs-sign-v0.1.0-x86_64-unknown-linux-gnu.tar.gz"
                create_tar_gz(archive, {"pqvcs-sign": fake_sign})
                (empty_dir / "SHA256SUMS").write_text(
                    f"{'f' * 64}  {archive.name}\n",
                    encoding="utf-8",
                )
                gh_bad_sha = tmp_path / "gh-bad-sha.out"
                gh_bad_sha.write_text("", encoding="utf-8")
                proc_bad_sha = subprocess.run(
                    [
                        "bash",
                        str(FETCH_SH),
                        "--tool",
                        "pqvcs-sign",
                        "--dest",
                        str(tmp_path / "dest-bad-sha"),
                        "--version",
                        "v0.1.0",
                        "--verify-attestation",
                        "false",
                        "--allow-fallback",
                    ],
                    env={
                        "PATH": "/usr/bin:/bin",
                        "RUNNER_OS": "Linux",
                        "RUNNER_ARCH": "X64",
                        "GITHUB_OUTPUT": str(gh_bad_sha),
                        "ORD_RELEASE_BASE_URL": base_url,
                    },
                    capture_output=True,
                    text=True,
                )
                self.assertEqual(proc_bad_sha.returncode, 1)
                self.assertIn("SHA-256 checksum mismatch", proc_bad_sha.stderr)
                self.assertEqual(parse_github_output(gh_bad_sha), {})

                # 5. Failed attestation verify with --allow-fallback STILL exits 1 and strips OIDC token.
                valid_digest = sha256_file(archive)
                (empty_dir / "SHA256SUMS").write_text(
                    f"{valid_digest}  {archive.name}\n",
                    encoding="utf-8",
                )
                fake_gh_dir = tmp_path / "fake-gh-fallback"
                fake_gh_dir.mkdir()
                gh_token_log = tmp_path / "gh-fallback-log.txt"
                make_executable(
                    fake_gh_dir / "gh",
                    f"""#!/bin/sh
printf 'INPUT_KEY=%s\\n' "${{INPUT_KEY-UNSET}}" >> "{gh_token_log}"
printf 'PQVCS_SIGNING_KEY=%s\\n' "${{PQVCS_SIGNING_KEY-UNSET}}" >> "{gh_token_log}"
printf 'ACTIONS_ID_TOKEN_REQUEST_TOKEN=%s\\n' "${{ACTIONS_ID_TOKEN_REQUEST_TOKEN-UNSET}}" >> "{gh_token_log}"
echo "attestation failed" >&2
exit 1
""",
                )
                gh_bad_att = tmp_path / "gh-bad-att.out"
                gh_bad_att.write_text("", encoding="utf-8")
                proc_bad_att = subprocess.run(
                    [
                        "bash",
                        str(FETCH_SH),
                        "--tool",
                        "pqvcs-sign",
                        "--dest",
                        str(tmp_path / "dest-bad-att"),
                        "--version",
                        "v0.1.0",
                        "--verify-attestation",
                        "true",
                        "--allow-fallback",
                    ],
                    env={
                        "PATH": f"{fake_gh_dir}:/usr/bin:/bin",
                        "RUNNER_OS": "Linux",
                        "RUNNER_ARCH": "X64",
                        "GITHUB_OUTPUT": str(gh_bad_att),
                        "ORD_RELEASE_BASE_URL": base_url,
                        "INPUT_KEY": "secret-1",
                        "PQVCS_SIGNING_KEY": "secret-2",
                        "ACTIONS_ID_TOKEN_REQUEST_TOKEN": "oidc-secret-3",
                    },
                    capture_output=True,
                    text=True,
                )
                self.assertEqual(proc_bad_att.returncode, 1)
                self.assertIn("attestation verification failed", proc_bad_att.stderr)
                self.assertEqual(parse_github_output(gh_bad_att), {})
                token_log_text = gh_token_log.read_text(encoding="utf-8")
                self.assertIn("INPUT_KEY=UNSET", token_log_text)
                self.assertIn("PQVCS_SIGNING_KEY=UNSET", token_log_text)
                self.assertIn("ACTIONS_ID_TOKEN_REQUEST_TOKEN=UNSET", token_log_text)
            finally:
                server.shutdown()
                server.server_close()

    def test_render_homebrew_formula_generates_valid_ruby_and_fails_closed(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            sums = tmp_path / "SHA256SUMS"
            out = tmp_path / "ordinality.rb"

            sums.write_text(
                "\n".join(
                    [
                        f"{'1' * 64}  ord-v0.1.0-x86_64-apple-darwin.tar.gz",
                        f"{'2' * 64}  pqvcs-sign-v0.1.0-x86_64-apple-darwin.tar.gz",
                        f"{'3' * 64}  ord-v0.1.0-aarch64-apple-darwin.tar.gz",
                        f"{'4' * 64}  pqvcs-sign-v0.1.0-aarch64-apple-darwin.tar.gz",
                        f"{'5' * 64}  ord-v0.1.0-x86_64-unknown-linux-gnu.tar.gz",
                        f"{'6' * 64}  pqvcs-sign-v0.1.0-x86_64-unknown-linux-gnu.tar.gz",
                        f"{'7' * 64}  ord-v0.1.0-aarch64-unknown-linux-gnu.tar.gz",
                        f"{'8' * 64}  pqvcs-sign-v0.1.0-aarch64-unknown-linux-gnu.tar.gz",
                    ]
                )
                + "\n",
                encoding="utf-8",
            )

            proc = subprocess.run(
                [
                    "python3",
                    str(RENDER_BREW),
                    "--version",
                    "v0.1.0",
                    "--checksums",
                    str(sums),
                    "--template",
                    str(BREW_TMPL),
                    "--out",
                    str(out),
                ],
                capture_output=True,
                text=True,
            )
            self.assertEqual(proc.returncode, 0, proc.stderr)
            formula = out.read_text(encoding="utf-8")
            self.assertIn('version "0.1.0"', formula)
            self.assertIn("ord-v0.1.0-x86_64-apple-darwin.tar.gz", formula)
            self.assertIn("pqvcs-sign-v0.1.0-x86_64-apple-darwin.tar.gz", formula)
            self.assertIn("ord-v0.1.0-aarch64-apple-darwin.tar.gz", formula)
            self.assertIn("pqvcs-sign-v0.1.0-aarch64-apple-darwin.tar.gz", formula)
            self.assertIn("ord-v0.1.0-x86_64-unknown-linux-gnu.tar.gz", formula)
            self.assertIn("pqvcs-sign-v0.1.0-x86_64-unknown-linux-gnu.tar.gz", formula)
            self.assertIn("ord-v0.1.0-aarch64-unknown-linux-gnu.tar.gz", formula)
            self.assertIn("pqvcs-sign-v0.1.0-aarch64-unknown-linux-gnu.tar.gz", formula)
            self.assertEqual(formula.count("on_intel do"), 2)
            self.assertEqual(formula.count("on_arm do"), 2)
            self.assertIn('bin.install_symlink "ord" => "ordinality"', formula)
            self.assertIn("ordinality version --json", formula)

            if shutil.which("ruby"):
                ruby_check = subprocess.run(
                    ["ruby", "-c", str(out)],
                    capture_output=True,
                    text=True,
                )
                self.assertEqual(ruby_check.returncode, 0, ruby_check.stderr)

            # Missing entry fails closed.
            sums.write_text(
                f"{'1' * 64}  ord-v0.1.0-aarch64-apple-darwin.tar.gz\n",
                encoding="utf-8",
            )
            proc_missing = subprocess.run(
                [
                    "python3",
                    str(RENDER_BREW),
                    "--version",
                    "v0.1.0",
                    "--checksums",
                    str(sums),
                    "--template",
                    str(BREW_TMPL),
                    "--out",
                    str(tmp_path / "missing.rb"),
                ],
                capture_output=True,
                text=True,
            )
            self.assertEqual(proc_missing.returncode, 1)
            self.assertIn("missing or invalid SHA-256 digest", proc_missing.stderr)

    def test_workflow_and_action_contracts(self) -> None:
        release_text = RELEASE_YML.read_text(encoding="utf-8")
        self.assertIn("v*.*.*", release_text)
        self.assertIn("--locked --profile release-dist", release_text)
        for target in (
            "x86_64-unknown-linux-gnu",
            "aarch64-unknown-linux-gnu",
            "x86_64-apple-darwin",
            "aarch64-apple-darwin",
            "x86_64-pc-windows-msvc",
            "aarch64-pc-windows-msvc",
        ):
            self.assertIn(target, release_text)
        for runner in (
            "ubuntu-latest",
            "ubuntu-24.04-arm",
            "macos-15-intel",
            "macos-15",
            "windows-latest",
            "windows-11-arm",
        ):
            self.assertIn(runner, release_text)
        self.assertIn("SHA256SUMS", release_text)
        self.assertIn("actions/attest-build-provenance@", release_text)
        self.assertIn("subject-checksums: dist/SHA256SUMS", release_text)
        self.assertIn("CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_RUSTFLAGS", release_text)
        self.assertIn("CARGO_TARGET_AARCH64_UNKNOWN_LINUX_GNU_RUSTFLAGS", release_text)
        self.assertIn("-C link-arg=-Wl,-z,pack-relative-relocs", release_text)
        self.assertIn("readelf -d", release_text)
        self.assertIn("(RELR)", release_text)
        self.assertIn("(RELRSZ)", release_text)

        sign_text = SIGN_ACTION_YML.read_text(encoding="utf-8")
        self.assertIn("build-from-source:", sign_text)
        self.assertIn("fetch-release-binary.sh", sign_text)
        self.assertIn("--allow-fallback", sign_text)
        self.assertIn("steps.download.outputs.used-binary != 'true'", sign_text)
        # Ensure INPUT_KEY is not passed to the Download step.
        download_block = sign_text.split("- name: Download and verify prebuilt pqvcs-sign", 1)[1].split(
            "- name: Resolve cache keys", 1
        )[0]
        self.assertNotIn("INPUT_KEY:", download_block)
        self.assertNotIn("PQVCS_SIGNING_KEY:", download_block)
        self.assertIn("env -u PQVCS_SIGNING_KEY -u INPUT_KEY -u ACTIONS_ID_TOKEN_REQUEST_TOKEN", download_block)

        verify_text = VERIFY_ACTION_YML.read_text(encoding="utf-8")
        self.assertIn("build-from-source:", verify_text)
        self.assertIn("fetch-release-binary.sh", verify_text)
        self.assertIn("--allow-fallback", verify_text)
        self.assertIn("steps.download.outputs.used-binary != 'true'", verify_text)

        # Cargo.toml must keep publish = false.
        cargo_toml = (ROOT / "Cargo.toml").read_text(encoding="utf-8")
        self.assertIn("publish = false", cargo_toml)

        # install-ord.ps1 must support all 6 targets, -FromSource, -Version, SHA256SUMS, and prebuilt pqvcs-sign.
        ps1_text = INSTALL_PS1.read_text(encoding="utf-8")
        self.assertIn("[switch]$FromSource", ps1_text)
        self.assertIn('[string]$Version = "latest"', ps1_text)
        self.assertIn("SHA256SUMS", ps1_text)
        self.assertIn("Get-FileHash", ps1_text)
        self.assertIn("Get-PrebuiltReleaseBinary 'pqvcs-sign'", ps1_text)
        for target in (
            "x86_64-unknown-linux-gnu",
            "aarch64-unknown-linux-gnu",
            "x86_64-apple-darwin",
            "aarch64-apple-darwin",
            "x86_64-pc-windows-msvc",
            "aarch64-pc-windows-msvc",
        ):
            self.assertIn(target, ps1_text)


if __name__ == "__main__":
    unittest.main()
