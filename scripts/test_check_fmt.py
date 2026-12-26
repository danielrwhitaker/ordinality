#!/usr/bin/env python3
"""Parity and unit tests for scripts/check_fmt.py."""

from __future__ import annotations

import concurrent.futures
import contextlib
import io
import json
import os
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path
from unittest import mock

SCRIPTS_DIR = Path(__file__).resolve().parent
REPO_ROOT = SCRIPTS_DIR.parent

from scripts import check_fmt

ENV_CARGO_METADATA_PATH = "ORD_CARGO_METADATA_PATH"
ENV_FMT_PARITY_RECEIPT = "ORD_FMT_PARITY_RECEIPT"
ENV_FMT_PARITY_RC_PATH = "ORD_FMT_PARITY_RC_PATH"
PARITY_RECEIPT_WAIT_TIMEOUT_SECS = 120.0
PARITY_RECEIPT_POLL_INTERVAL_SECS = 0.05


def _env_path(var_name: str) -> Path | None:
    raw = os.environ.get(var_name, "").strip()
    return Path(raw) if raw else None


def _wait_for_parity_receipt(
    receipt_path: Path,
    rc_path: Path | None,
    timeout_secs: float = PARITY_RECEIPT_WAIT_TIMEOUT_SECS,
) -> None:
    """Wait for Worker A to finish writing either the parity receipt or its step `.rc` file."""
    if receipt_path.is_file() or rc_path is None:
        return
    deadline = time.monotonic() + timeout_secs
    while time.monotonic() < deadline:
        if receipt_path.is_file() or rc_path.is_file():
            return
        time.sleep(PARITY_RECEIPT_POLL_INTERVAL_SECS)


def _normalize_rustfmt_verbose_path(raw_path: str, workspace_root: Path) -> str:
    return check_fmt.normalize_rustfmt_verbose_path(raw_path, workspace_root)


def _run_cargo_fmt_bucket(
    packages: list[str], repo_root: Path
) -> subprocess.CompletedProcess[str]:
    cmd = ["cargo", "fmt"]
    for pkg in packages:
        cmd.extend(["-p", pkg])
    cmd.extend(["--", "--check", "-v"])
    return subprocess.run(
        cmd,
        cwd=repo_root,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        check=False,
    )


class CheckFmtUnitTests(unittest.TestCase):
    def _validate_parity_receipt(
        self,
        receipt_path: Path,
        *,
        workspace_root: Path,
        member_names: set[str],
        local_packages: set[str],
        discovered: set[str],
        metadata_path: Path | None,
    ) -> None:
        self.assertTrue(
            receipt_path.is_file(),
            msg=(
                f"CI parity receipt missing at {receipt_path}; "
                "refusing to skip full-workspace rustfmt parity verification"
            ),
        )
        try:
            receipt = json.loads(receipt_path.read_text(encoding="utf-8"))
        except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
            self.fail(f"failed to parse CI parity receipt {receipt_path}: {exc}")

        self.assertIsInstance(receipt, dict, "CI parity receipt must be a JSON object")
        self.assertEqual(
            receipt.get("schema_version"),
            check_fmt.PARITY_RECEIPT_SCHEMA_VERSION,
        )
        self.assertEqual(receipt.get("status"), "ok")
        raw_root = receipt.get("workspace_root")
        self.assertIsInstance(raw_root, str)
        self.assertEqual(Path(raw_root).resolve(), workspace_root.resolve())
        self.assertEqual(receipt.get("member_count"), len(member_names))
        self.assertEqual(receipt.get("local_package_count"), len(local_packages))
        self.assertGreater(int(receipt.get("target_root_count") or 0), 0)
        self.assertEqual(receipt.get("discovered_file_count"), len(discovered))
        self.assertEqual(receipt.get("formatted_file_count"), len(discovered))
        self.assertEqual(
            receipt.get("discovered_files_sha256"),
            check_fmt.compute_discovered_files_sha256(discovered),
        )
        if metadata_path is not None and receipt.get("metadata_path") is not None:
            self.assertEqual(
                Path(str(receipt["metadata_path"])).resolve(),
                metadata_path.resolve(),
            )

    def _run_check_fmt_main(self, argv: list[str]) -> tuple[int, str, str]:
        stdout_buf, stderr_buf = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(stdout_buf), contextlib.redirect_stderr(stderr_buf):
            rc = check_fmt.main(argv)
        return rc, stdout_buf.getvalue(), stderr_buf.getvalue()

    def _write_temp_workspace_metadata(
        self, workspace_root: Path, out_path: Path, *, include_deps: bool = False
    ) -> Path:
        cmd = ["cargo", "metadata", "--format-version", "1"] + ([] if include_deps else ["--no-deps"])
        proc = subprocess.run(cmd, cwd=workspace_root, capture_output=True, text=True, encoding="utf-8", errors="replace", check=False)
        self.assertEqual(proc.returncode, 0, proc.stderr)
        out_path.write_text(proc.stdout, encoding="utf-8")
        return out_path

    def test_workspace_discovery_matches_cargo_fmt_verbose_1_to_1(self) -> None:
        env_metadata_path = _env_path(ENV_CARGO_METADATA_PATH)
        receipt_path = _env_path(ENV_FMT_PARITY_RECEIPT)

        if receipt_path is not None:
            _wait_for_parity_receipt(receipt_path, _env_path(ENV_FMT_PARITY_RC_PATH))
            self.assertTrue(
                receipt_path.is_file(),
                msg=f"CI parity receipt missing at {receipt_path}; refusing to skip full-workspace rustfmt parity verification",
            )
            meta = check_fmt.load_workspace_metadata(REPO_ROOT, metadata_path=env_metadata_path, include_deps=True)
            files_by_edition = check_fmt.discover_rust_files(meta.workspace_root, meta.members)
            discovered = {rel_path for entries in files_by_edition.values() for rel_path, _size in entries}
            member_names = {member.name for member in meta.members}
            self.assertGreater(len(discovered), 0)
            self.assertEqual(
                member_names,
                meta.local_package_names,
                msg=f"workspace members differ from local path packages: extra={sorted(member_names - meta.local_package_names)}; missing={sorted(meta.local_package_names - member_names)}",
            )
            self._validate_parity_receipt(
                receipt_path,
                workspace_root=meta.workspace_root,
                member_names=member_names,
                local_packages=meta.local_package_names,
                discovered=discovered,
                metadata_path=env_metadata_path,
            )
            return

        preloaded_local_packages: set[str] | None = None
        if env_metadata_path is not None:
            meta = check_fmt.load_workspace_metadata(
                REPO_ROOT, metadata_path=env_metadata_path, include_deps=True
            )
            workspace_root = meta.workspace_root
            members = meta.members
            preloaded_local_packages = meta.local_package_names
        else:
            workspace_root, members = check_fmt.load_workspace_packages(REPO_ROOT)

        files_by_edition = check_fmt.discover_rust_files(workspace_root, members)
        discovered_entries = [
            (rel_path, size)
            for entries in files_by_edition.values()
            for rel_path, size in entries
        ]
        discovered = {rel_path for rel_path, _size in discovered_entries}
        member_names = {member.name for member in members}
        self.assertGreater(len(discovered), 0)

        # Attribute discovered file byte sizes to their owning workspace member
        # without re-walking the filesystem.
        resolved_root = workspace_root.resolve()
        ordered_members = sorted(
            members,
            key=lambda m: (-len(m.directory.resolve().parts), m.directory.as_posix()),
        )
        member_prefixes = [
            (
                m.name,
                m.directory.resolve().relative_to(resolved_root).as_posix().rstrip("/")
                + "/",
            )
            for m in ordered_members
        ]
        bytes_by_member: dict[str, int] = {m.name: 0 for m in members}
        for rel_path, size in discovered_entries:
            for name, prefix in member_prefixes:
                if prefix == "./" or rel_path.startswith(prefix):
                    bytes_by_member[name] += size
                    break

        package_weights = [(m.name, bytes_by_member[m.name]) for m in members]
        workers = os.cpu_count() or 1
        package_buckets = check_fmt.balance_buckets(
            package_weights, bucket_count=workers
        )
        bucketed_packages = {pkg for bucket in package_buckets for pkg in bucket}
        self.assertEqual(bucketed_packages, member_names)

        cargo_fmt_files: set[str] = set()
        with concurrent.futures.ThreadPoolExecutor(
            max_workers=workers + 1
        ) as executor:
            bucket_futures = [
                (bucket, executor.submit(_run_cargo_fmt_bucket, bucket, REPO_ROOT))
                for bucket in package_buckets
            ]
            meta_future = None
            if preloaded_local_packages is None:
                meta_future = executor.submit(
                    subprocess.run,
                    ["cargo", "metadata", "--format-version", "1", "--locked"],
                    cwd=REPO_ROOT,
                    capture_output=True,
                    text=True,
                    encoding="utf-8",
                    errors="replace",
                    check=False,
                )

            if meta_future is not None:
                meta_proc = meta_future.result()
                self.assertEqual(
                    meta_proc.returncode,
                    0,
                    msg=f"cargo metadata --format-version 1 --locked failed:\n{meta_proc.stdout}\n{meta_proc.stderr}",
                )
                metadata = json.loads(meta_proc.stdout)
                local_packages = {
                    str(pkg["name"])
                    for pkg in metadata.get("packages", [])
                    if pkg.get("source") is None
                }
            else:
                local_packages = preloaded_local_packages

            self.assertEqual(
                member_names,
                local_packages,
                msg=(
                    f"workspace members differ from local path packages: "
                    f"extra={sorted(member_names - local_packages)}; "
                    f"missing={sorted(local_packages - member_names)}"
                ),
            )

            for bucket, future in bucket_futures:
                proc = future.result()
                self.assertEqual(
                    proc.returncode,
                    0,
                    msg=(
                        f"cargo fmt -p {' -p '.join(bucket)} -- --check -v failed:\n"
                        f"{proc.stdout}\n{proc.stderr}"
                    ),
                )
                for line in proc.stdout.splitlines():
                    if line.startswith("Formatting "):
                        cargo_fmt_files.add(
                            _normalize_rustfmt_verbose_path(
                                line[len("Formatting ") :], workspace_root
                            )
                        )

        self.assertEqual(
            discovered,
            cargo_fmt_files,
            msg=(
                f"extra in check_fmt: {sorted(discovered - cargo_fmt_files)}; "
                f"missing from check_fmt: {sorted(cargo_fmt_files - discovered)}"
            ),
        )

    def test_lpt_bucket_balancing(self) -> None:
        files_with_sizes = [
            ("a.rs", 100),
            ("b.rs", 90),
            ("c.rs", 80),
            ("d.rs", 70),
            ("e.rs", 60),
            ("f.rs", 50),
            ("g.rs", 40),
            ("h.rs", 30),
        ]
        buckets = check_fmt.balance_buckets(files_with_sizes, bucket_count=4)
        self.assertEqual(len(buckets), 4)

        size_lookup = dict(files_with_sizes)
        loads = [sum(size_lookup[p] for p in bucket) for bucket in buckets]
        self.assertEqual(loads, [130, 130, 130, 130])
        self.assertEqual(
            sorted(p for bucket in buckets for p in bucket),
            sorted(size_lookup),
        )

    def test_command_line_chunking_respects_24000_char_limit(self) -> None:
        base_cmd = [
            "rustfmt",
            "--edition",
            "2021",
            "--check",
            "--config",
            "skip_children=true",
        ]
        files = [
            f"crates/example-crate/src/module_{idx:04d}/very_long_submodule_filename_{idx:04d}.rs"
            for idx in range(500)
        ]
        chunks = check_fmt.chunk_bucket(
            base_cmd, files, max_cmd_chars=check_fmt.DEFAULT_MAX_CMD_CHARS
        )
        self.assertGreater(len(chunks), 1)
        self.assertEqual([p for chunk in chunks for p in chunk], files)
        for chunk in chunks:
            cmd = base_cmd + chunk
            self.assertLessEqual(
                check_fmt.estimate_command_length(cmd),
                check_fmt.DEFAULT_MAX_CMD_CHARS,
            )

    def test_multi_edition_grouping_and_target_skip(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            root = Path(tmpdir)
            crate_2018 = root / "crates" / "alpha"
            crate_2021 = root / "crates" / "beta"
            crate_2024 = root / "crates" / "gamma"

            for crate_dir in (crate_2018, crate_2021, crate_2024):
                (crate_dir / "src").mkdir(parents=True)
                (crate_dir / "src" / "lib.rs").write_text(
                    "pub fn ok() {}\n", encoding="utf-8"
                )
                # target/ files inside a member directory must be skipped.
                (crate_dir / "target" / "debug").mkdir(parents=True)
                (crate_dir / "target" / "debug" / "generated.rs").write_text(
                    "pub fn   ignored(){}\n", encoding="utf-8"
                )

            members = [
                check_fmt.MemberPackage("alpha", "2018", crate_2018),
                check_fmt.MemberPackage("beta", "2021", crate_2021),
                check_fmt.MemberPackage("gamma", "2024", crate_2024),
            ]
            grouped = check_fmt.discover_rust_files(root, members)
            self.assertEqual(sorted(grouped.keys()), ["2018", "2021", "2024"])
            self.assertEqual(
                [p for p, _ in grouped["2018"]], ["crates/alpha/src/lib.rs"]
            )
            self.assertEqual(
                [p for p, _ in grouped["2021"]], ["crates/beta/src/lib.rs"]
            )
            self.assertEqual(
                [p for p, _ in grouped["2024"]], ["crates/gamma/src/lib.rs"]
            )

            commands = check_fmt.build_rustfmt_commands(grouped, workers=4)
            editions = [cmd[cmd.index("--edition") + 1] for cmd in commands]
            self.assertEqual(editions, ["2018", "2021", "2024"])

    def test_unformatted_temp_file_exits_nonzero_with_diff_output(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            root = Path(tmpdir) / "ws"
            root.mkdir()
            (root / "Cargo.toml").write_text(
                '[workspace]\nresolver = "2"\nmembers = ["crate-a", "crate-b"]\n',
                encoding="utf-8",
            )
            for name, body in (
                ("crate-a", "pub fn clean() -> u32 {\n    42\n}\n"),
                ("crate-b", "pub fn   badly_formatted(  x:u32 )->u32{x+1}\n"),
            ):
                pkg_dir = root / name
                (pkg_dir / "src").mkdir(parents=True)
                (pkg_dir / "Cargo.toml").write_text(
                    f'[package]\nname = "{name}"\nversion = "0.1.0"\nedition = "2021"\n',
                    encoding="utf-8",
                )
                (pkg_dir / "src" / "lib.rs").write_text(body, encoding="utf-8")

            meta_file = self._write_temp_workspace_metadata(
                root, Path(tmpdir) / "cargo-metadata.json"
            )
            rc, stdout, _ = self._run_check_fmt_main(
                ["--workspace-root", str(root), "--metadata-path", str(meta_file), "--workers", "2"]
            )
            self.assertNotEqual(rc, 0)
            self.assertIn("Diff in", stdout)
            self.assertIn("badly_formatted", stdout)

            # Fixing the file causes check_fmt.main to exit 0 with no diff.
            (root / "crate-b" / "src" / "lib.rs").write_text(
                "pub fn badly_formatted(x: u32) -> u32 {\n    x + 1\n}\n",
                encoding="utf-8",
            )
            rc_clean, stdout, _ = self._run_check_fmt_main(
                ["--workspace-root", str(root), "--metadata-path", str(meta_file), "--workers", "2"]
            )
            self.assertEqual(rc_clean, 0)
            self.assertEqual(stdout, "")

    def test_explicit_path_filtering_formats_only_target_file_with_member_edition(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            root = Path(tmpdir) / "ws"
            root.mkdir()
            (root / "Cargo.toml").write_text(
                '[workspace]\nresolver = "2"\nmembers = ["crate-a", "crate-b"]\n',
                encoding="utf-8",
            )
            for name, edition, body in (
                ("crate-a", "2021", "pub fn clean() -> u32 {\n    42\n}\n"),
                ("crate-b", "2021", "pub fn   unformatted(  x:u32 )->u32{x+1}\n"),
            ):
                pkg_dir = root / name
                (pkg_dir / "src").mkdir(parents=True)
                (pkg_dir / "Cargo.toml").write_text(
                    f'[package]\nname = "{name}"\nversion = "0.1.0"\nedition = "{edition}"\n',
                    encoding="utf-8",
                )
                (pkg_dir / "src" / "lib.rs").write_text(body, encoding="utf-8")
            (root / "README.md").write_text("# docs\n", encoding="utf-8")

            meta_file = self._write_temp_workspace_metadata(
                root, Path(tmpdir) / "cargo-metadata.json"
            )
            # Discovery scoped to crate-a/src/lib.rs returns only that file with edition 2021.
            _, scoped = check_fmt.discover_workspace_rust_files(
                root, paths=["crate-a/src/lib.rs", "README.md"], metadata_path=meta_file
            )
            self.assertEqual(list(scoped.keys()), ["2021"])
            self.assertEqual([p for p, _ in scoped["2021"]], ["crate-a/src/lib.rs"])

            # Running CLI scoped to clean crate-a/src/lib.rs passes even though crate-b is unformatted.
            base = ["--workspace-root", str(root), "--metadata-path", str(meta_file)]
            rc_ok, stdout, stderr = self._run_check_fmt_main(
                [*base, "--workers", "2", "crate-a/src/lib.rs"]
            )
            self.assertEqual(rc_ok, 0, stderr)
            self.assertEqual(stdout, "")

            # Directory path scopes to crate-b and catches its formatting diff.
            rc_dir, stdout, _ = self._run_check_fmt_main([*base, "--workers", "2", "crate-b"])
            self.assertNotEqual(rc_dir, 0)
            self.assertIn("unformatted", stdout)

            # Non-existent path exits non-zero cleanly.
            rc_missing, _, stderr = self._run_check_fmt_main(
                [*base, "crate-a/src/does_not_exist.rs"]
            )
            self.assertNotEqual(rc_missing, 0)
            self.assertIn("path not found", stderr)

    def test_repo_single_file_scoped_check_passes_with_edition_2024(self) -> None:
        target = "crates/pqvcs-server-ops/src/lib.rs"
        env_metadata_path = _env_path(ENV_CARGO_METADATA_PATH)
        _, files_by_edition = check_fmt.discover_workspace_rust_files(
            REPO_ROOT, paths=[target], metadata_path=env_metadata_path
        )
        self.assertEqual(list(files_by_edition.keys()), ["2024"])
        self.assertEqual([p for p, _ in files_by_edition["2024"]], [target])

        cmd = [sys.executable, str(SCRIPTS_DIR / "check_fmt.py")]
        if env_metadata_path is not None:
            cmd.extend(["--metadata-path", str(env_metadata_path)])
        cmd.append(target)
        proc = subprocess.run(
            cmd,
            cwd=REPO_ROOT,
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)

    def test_metadata_path_matches_live_workspace_discovery(self) -> None:
        env_metadata_path = _env_path(ENV_CARGO_METADATA_PATH)
        with tempfile.TemporaryDirectory() as tmpdir:
            if env_metadata_path is not None:
                meta_file = env_metadata_path
            else:
                meta_proc = subprocess.run(
                    [
                        "cargo",
                        "metadata",
                        "--locked",
                        "--format-version",
                        "1",
                        "--all-features",
                        "--offline",
                    ],
                    cwd=REPO_ROOT,
                    capture_output=True,
                    text=True,
                    encoding="utf-8",
                    errors="replace",
                    check=False,
                )
                if meta_proc.returncode != 0:
                    meta_proc = subprocess.run(
                        [
                            "cargo",
                            "metadata",
                            "--locked",
                            "--format-version",
                            "1",
                            "--all-features",
                        ],
                        cwd=REPO_ROOT,
                        capture_output=True,
                        text=True,
                        encoding="utf-8",
                        errors="replace",
                        check=False,
                    )
                self.assertEqual(meta_proc.returncode, 0, meta_proc.stderr)
                meta_file = Path(tmpdir) / "cargo-metadata.json"
                meta_file.write_text(meta_proc.stdout, encoding="utf-8")

            live_root, live_files = check_fmt.discover_workspace_rust_files(REPO_ROOT)
            pre_root, pre_files = check_fmt.discover_workspace_rust_files(
                REPO_ROOT, metadata_path=meta_file
            )
            self.assertEqual(pre_root, live_root)
            self.assertEqual(pre_files, live_files)

            stdout_buf = io.StringIO()
            stderr_buf = io.StringIO()
            with (
                contextlib.redirect_stdout(stdout_buf),
                contextlib.redirect_stderr(stderr_buf),
            ):
                rc = check_fmt.main(
                    [
                        "--metadata-path",
                        str(meta_file),
                        "crates/pqvcs-build-firewall/src/lib.rs",
                    ]
                )
            self.assertEqual(rc, 0, stdout_buf.getvalue() + stderr_buf.getvalue())

    def test_metadata_path_rejects_missing_malformed_and_invalid_schema(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            root = Path(tmpdir)
            missing = root / "does-not-exist.json"
            with self.assertRaises(FileNotFoundError):
                check_fmt.load_workspace_packages(root, metadata_path=missing)

            stderr_buf = io.StringIO()
            with contextlib.redirect_stderr(stderr_buf):
                rc_missing = check_fmt.main(["--metadata-path", str(missing)])
            self.assertEqual(rc_missing, 1)
            self.assertIn("check_fmt.py failed:", stderr_buf.getvalue())

            malformed = root / "malformed.json"
            malformed.write_text("{not valid json", encoding="utf-8")
            with self.assertRaises(RuntimeError):
                check_fmt.load_workspace_packages(root, metadata_path=malformed)

            stderr_buf = io.StringIO()
            with contextlib.redirect_stderr(stderr_buf):
                rc_malformed = check_fmt.main(["--metadata-path", str(malformed)])
            self.assertEqual(rc_malformed, 1)
            self.assertIn("invalid cargo metadata JSON", stderr_buf.getvalue())

            incomplete = root / "incomplete.json"
            incomplete.write_text('{"workspace_root": ""}', encoding="utf-8")
            with self.assertRaises(RuntimeError):
                check_fmt.load_workspace_packages(root, metadata_path=incomplete)

            stderr_buf = io.StringIO()
            with contextlib.redirect_stderr(stderr_buf):
                rc_incomplete = check_fmt.main(["--metadata-path", str(incomplete)])
            self.assertEqual(rc_incomplete, 1)
            self.assertIn("invalid cargo metadata JSON", stderr_buf.getvalue())

    def test_unified_parity_mode_passes_writes_receipt_and_fails_on_diff_or_orphan(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            root = Path(tmpdir) / "ws"
            receipt_path = Path(tmpdir) / "fmt-parity.json"
            (root / "crate-a" / "src").mkdir(parents=True)
            (root / "crate-b" / "src").mkdir(parents=True)
            (root / "Cargo.toml").write_text(
                '[workspace]\nresolver = "2"\nmembers = ["crate-a", "crate-b"]\n',
                encoding="utf-8",
            )
            for name in ("crate-a", "crate-b"):
                (root / name / "Cargo.toml").write_text(
                    f'[package]\nname = "{name}"\nversion = "0.1.0"\nedition = "2021"\n',
                    encoding="utf-8",
                )
            (root / "crate-a" / "src" / "lib.rs").write_text(
                "pub mod sub;\n\npub fn clean() -> u32 {\n    sub::val()\n}\n",
                encoding="utf-8",
            )
            (root / "crate-a" / "src" / "sub.rs").write_text(
                "pub fn val() -> u32 {\n    42\n}\n",
                encoding="utf-8",
            )
            (root / "crate-b" / "src" / "lib.rs").write_text(
                "pub fn other() -> u32 {\n    7\n}\n",
                encoding="utf-8",
            )

            meta_file = self._write_temp_workspace_metadata(
                root, Path(tmpdir) / "cargo-metadata.json", include_deps=True
            )
            parity_argv = [
                "--workspace-root",
                str(root),
                "--metadata-path",
                str(meta_file),
                "--workers",
                "2",
                "--verify-parity",
                "--parity-receipt",
                str(receipt_path),
            ]

            # 1. Clean workspace passes and writes a valid receipt.
            rc_ok, stdout, stderr = self._run_check_fmt_main(parity_argv)
            self.assertEqual(rc_ok, 0, stdout + stderr)
            self.assertEqual(stdout, "")
            self.assertTrue(receipt_path.is_file())
            self._validate_parity_receipt(
                receipt_path,
                workspace_root=root,
                member_names={"crate-a", "crate-b"},
                local_packages={"crate-a", "crate-b"},
                discovered={
                    "crate-a/src/lib.rs",
                    "crate-a/src/sub.rs",
                    "crate-b/src/lib.rs",
                },
                metadata_path=meta_file,
            )

            # 2. Unformatted file fails closed and does not leave a stale receipt.
            (root / "crate-b" / "src" / "lib.rs").write_text(
                "pub fn   other()->u32{7}\n",
                encoding="utf-8",
            )
            rc_diff, stdout, _ = self._run_check_fmt_main(parity_argv)
            self.assertNotEqual(rc_diff, 0)
            self.assertIn("Diff in", stdout)
            self.assertFalse(receipt_path.exists())

            # 3. Orphaned .rs file outside any Cargo target root fails parity and writes no receipt.
            (root / "crate-b" / "src" / "lib.rs").write_text(
                "pub fn other() -> u32 {\n    7\n}\n",
                encoding="utf-8",
            )
            (root / "crate-b" / "src" / "orphan.rs").write_text(
                "pub fn orphan() {}\n",
                encoding="utf-8",
            )
            rc_orphan, _, stderr = self._run_check_fmt_main(parity_argv)
            self.assertNotEqual(rc_orphan, 0)
            self.assertIn("extra in check_fmt", stderr)
            self.assertIn("crate-b/src/orphan.rs", stderr)
            self.assertFalse(receipt_path.exists())

    def test_ci_parity_receipt_fails_closed_when_missing_or_invalid(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            root = Path(tmpdir)
            missing = root / "missing-receipt.json"
            with self.assertRaises(AssertionError):
                self._validate_parity_receipt(
                    missing,
                    workspace_root=root,
                    member_names={"a"},
                    local_packages={"a"},
                    discovered={"a/src/lib.rs"},
                    metadata_path=None,
                )

            bad_hash = root / "bad-hash.json"
            bad_hash.write_text(
                json.dumps(
                    {
                        "schema_version": check_fmt.PARITY_RECEIPT_SCHEMA_VERSION,
                        "status": "ok",
                        "workspace_root": str(root.resolve()),
                        "metadata_path": None,
                        "member_count": 1,
                        "local_package_count": 1,
                        "target_root_count": 1,
                        "discovered_file_count": 1,
                        "formatted_file_count": 1,
                        "discovered_files_sha256": "0" * 64,
                    }
                ),
                encoding="utf-8",
            )
            with self.assertRaises(AssertionError):
                self._validate_parity_receipt(
                    bad_hash,
                    workspace_root=root,
                    member_names={"a"},
                    local_packages={"a"},
                    discovered={"a/src/lib.rs"},
                    metadata_path=None,
                )

            with mock.patch.dict(
                os.environ,
                {
                    ENV_FMT_PARITY_RECEIPT: str(missing),
                    ENV_FMT_PARITY_RC_PATH: "",
                },
            ):
                with self.assertRaises(AssertionError):
                    self.test_workspace_discovery_matches_cargo_fmt_verbose_1_to_1()

    def test_resolve_rustfmt_binary_direct_and_fallbacks(self) -> None:
        self.addCleanup(check_fmt._resolve_rustfmt_binary_cached.cache_clear)
        with tempfile.TemporaryDirectory() as tmpdir:
            root = Path(tmpdir)
            sysroot_bin = root / "sysroot-rustfmt"
            sysroot_bin.write_text("#!/bin/sh\n", encoding="utf-8")

            check_fmt._resolve_rustfmt_binary_cached.cache_clear()
            ok_proc = subprocess.CompletedProcess(
                ["rustup", "which", "rustfmt"], 0, stdout=f"{sysroot_bin}\n", stderr=""
            )
            with mock.patch.object(check_fmt.subprocess, "run", return_value=ok_proc) as run_mock:
                self.assertEqual(check_fmt.resolve_rustfmt_binary(root), str(sysroot_bin))
                self.assertEqual(check_fmt.resolve_rustfmt_binary(root), str(sysroot_bin))
                self.assertEqual(run_mock.call_count, 1)

            check_fmt._resolve_rustfmt_binary_cached.cache_clear()
            with (
                mock.patch.object(check_fmt.subprocess, "run", side_effect=FileNotFoundError("rustup")),
                mock.patch.object(check_fmt.shutil, "which", return_value="/usr/bin/rustfmt"),
            ):
                self.assertEqual(check_fmt.resolve_rustfmt_binary(root), "/usr/bin/rustfmt")

            check_fmt._resolve_rustfmt_binary_cached.cache_clear()
            err_proc = subprocess.CompletedProcess(["rustup", "which", "rustfmt"], 1, stdout="", stderr="err")
            with (
                mock.patch.object(check_fmt.subprocess, "run", return_value=err_proc),
                mock.patch.object(check_fmt.shutil, "which", return_value="/usr/local/bin/rustfmt"),
            ):
                self.assertEqual(check_fmt.resolve_rustfmt_binary(root), "/usr/local/bin/rustfmt")

            check_fmt._resolve_rustfmt_binary_cached.cache_clear()
            with (
                mock.patch.object(check_fmt.subprocess, "run", side_effect=OSError("boom")),
                mock.patch.object(check_fmt.shutil, "which", return_value=None),
            ):
                self.assertEqual(check_fmt.resolve_rustfmt_binary(root), "rustfmt")

            cmds = check_fmt.build_rustfmt_commands(
                {"2021": [("crates/a/src/lib.rs", 10)]}, workers=2, rustfmt_bin=str(sysroot_bin)
            )
            self.assertEqual(cmds[0][0], str(sysroot_bin))

    def test_discover_rust_files_symlinks_target_nested_members_and_explicit_paths(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            root = Path(tmpdir) / "ws"
            parent = root / "crates" / "parent"
            nested = parent / "nested"
            outside = Path(tmpdir) / "outside"
            for d in (parent / "src", parent / "target" / "debug", nested / "src", nested / "target" / "release", outside):
                d.mkdir(parents=True)

            parent_lib = parent / "src" / "lib.rs"
            nested_lib = nested / "src" / "lib.rs"
            parent_lib.write_text("pub fn parent() {}\n", encoding="utf-8")
            nested_lib.write_text("pub fn nested() {}\n", encoding="utf-8")
            (parent / "target" / "debug" / "gen.rs").write_text("pub fn g() {}\n", encoding="utf-8")
            (nested / "target" / "release" / "gen.rs").write_text("pub fn g() {}\n", encoding="utf-8")
            (outside / "ext.rs").write_text("pub fn ext() {}\n", encoding="utf-8")

            symlink_supported = True
            try:
                os.symlink(parent, parent / "src" / "loop_dir", target_is_directory=True)
                os.symlink(outside, parent / "src" / "ext_dir", target_is_directory=True)
                os.symlink(parent_lib, parent / "src" / "alias.rs")
            except OSError:
                symlink_supported = False

            members = [
                check_fmt.MemberPackage("parent", "2021", parent),
                check_fmt.MemberPackage("nested", "2024", nested),
            ]
            expected = {
                "2021": [("crates/parent/src/lib.rs", parent_lib.stat().st_size)],
                "2024": [("crates/parent/nested/src/lib.rs", nested_lib.stat().st_size)],
            }
            self.assertEqual(check_fmt.discover_rust_files(root, members), expected)
            self.assertEqual(check_fmt.discover_rust_files(root, members, paths=["crates/parent"]), expected)
            self.assertEqual(
                check_fmt.discover_rust_files(root, members, paths=["crates/parent/nested"]),
                {"2024": expected["2024"]},
            )
            self.assertEqual(
                check_fmt.discover_rust_files(root, members, paths=["crates/parent/src/lib.rs"]),
                {"2021": expected["2021"]},
            )
            if symlink_supported:
                self.assertEqual(
                    check_fmt.discover_rust_files(root, members, paths=["crates/parent/src/alias.rs"]),
                    {"2021": expected["2021"]},
                )

    @unittest.skipIf(os.name == "nt", "POSIX shell stubs require Unix PATH execution")
    def test_pre_commit_fallback_uses_check_fmt_and_resolves_direct_rustfmt(self) -> None:
        sh = check_fmt.shutil.which("sh")
        if not (sh and check_fmt.shutil.which("git") and check_fmt.shutil.which("bash")):
            self.skipTest("sh, bash, and git are required")

        with tempfile.TemporaryDirectory() as tmpdir:
            tmp = Path(tmpdir)
            repo = tmp / "repo"
            repo.mkdir()
            for args in (
                ["init"],
                ["symbolic-ref", "HEAD", "refs/heads/main"],
                ["config", "user.name", "Test"],
                ["config", "user.email", "12345+test@users.noreply.github.com"],
                ["config", "commit.gpgsign", "false"],
            ):
                subprocess.run(["git", "-C", str(repo), *args], check=True, capture_output=True)

            for rel in (".githooks/pre-commit", "scripts/ci-scope.sh", "scripts/cargo-env.sh"):
                dst = repo / rel
                dst.parent.mkdir(parents=True, exist_ok=True)
                check_fmt.shutil.copy2(REPO_ROOT / rel, dst)
            for rel in (
                "scripts/privacy-guard.py",
                "scripts/naming-guard.py",
                "scripts/check-action-pins.py",
                "scripts/automation/run_tests.py",
            ):
                p = repo / rel
                p.parent.mkdir(parents=True, exist_ok=True)
                p.write_text("# stub\n", encoding="utf-8")
            (repo / "scripts" / "m8_lab").mkdir(parents=True, exist_ok=True)
            (repo / "scripts" / "m8_lab" / "test_ok.py").write_text(
                "import unittest\nclass T(unittest.TestCase):\n    def test_ok(self): self.assertTrue(True)\n",
                encoding="utf-8",
            )

            check_fmt_log = tmp / "check_fmt.log"
            (repo / "scripts" / "check_fmt.py").write_text(
                "import os\nfrom pathlib import Path\n"
                "Path(os.environ['TEST_CHECK_FMT_LOG']).write_text('ran\\n', encoding='utf-8')\n",
                encoding="utf-8",
            )
            (repo / "Cargo.toml").write_text(
                '[workspace]\nmembers = ["crates/a"]\n\n[workspace.package]\nedition = "2021"\n', encoding="utf-8"
            )
            (repo / "crates" / "a" / "src").mkdir(parents=True)
            (repo / "crates" / "a" / "Cargo.toml").write_text(
                '[package]\nname = "a"\nversion = "0.1.0"\nedition.workspace = true\n', encoding="utf-8"
            )
            (repo / "crates" / "a" / "src" / "lib.rs").write_text("pub fn ok() {}\n", encoding="utf-8")
            subprocess.run(["git", "-C", str(repo), "add", "."], check=True, capture_output=True)

            bin_dir = tmp / "bin"
            bin_dir.mkdir()
            direct_log, cargo_log = tmp / "direct_rustfmt.log", tmp / "cargo.log"
            direct_bin = tmp / "sysroot_rustfmt"
            direct_bin.write_text("#!/bin/sh\nprintf '%s\\n' \"$*\" >> \"$TEST_DIRECT_RUSTFMT_LOG\"\n", encoding="utf-8")
            direct_bin.chmod(0o755)
            cargo_stub = (
                "#!/bin/sh\n"
                "printf '%s\\n' \"$*\" >> \"$TEST_CARGO_LOG\"\n"
                "case \" $* \" in\n"
                "  *' build '*'pqvcs-build-firewall'*)\n"
                "    tdir=\"${CARGO_TARGET_DIR:-target}/debug\"\n"
                "    mkdir -p \"$tdir\"\n"
                "    printf '#!/bin/sh\\nexit 0\\n' > \"$tdir/pqvcs-build-firewall\"\n"
                "    chmod +x \"$tdir/pqvcs-build-firewall\"\n"
                "    ;;\n"
                "esac\n"
            )
            for name, body in (
                ("cargo", cargo_stub),
                ("cargo-deny", "#!/bin/sh\nexit 0\n"),
                ("rustfmt", "#!/bin/sh\nprintf 'shim-used\\n' >&2\nexit 99\n"),
                ("rustup", f"#!/bin/sh\nprintf '%s\\n' '{direct_bin.as_posix()}'\n"),
            ):
                p = bin_dir / name
                p.write_text(body, encoding="utf-8")
                p.chmod(0o755)

            env = os.environ.copy()
            env.pop("OS", None)
            env["PATH"] = str(bin_dir) + os.pathsep + env.get("PATH", "")
            env["TEST_CHECK_FMT_LOG"] = str(check_fmt_log)
            env["TEST_DIRECT_RUSTFMT_LOG"] = str(direct_log)
            env["TEST_CARGO_LOG"] = str(cargo_log)

            res_fail_open = subprocess.run([sh, ".githooks/pre-commit"], cwd=repo, env=env, capture_output=True, text=True)
            self.assertEqual(res_fail_open.returncode, 0, res_fail_open.stdout + res_fail_open.stderr)
            self.assertTrue(check_fmt_log.is_file())
            self.assertNotIn("fmt --all -- --check", cargo_log.read_text(encoding="utf-8"))

            subprocess.run(["git", "-C", str(repo), "commit", "-m", "init"], check=True, capture_output=True)
            (repo / "crates" / "a" / "src" / "lib.rs").write_text("pub fn ok2() {}\n", encoding="utf-8")
            subprocess.run(["git", "-C", str(repo), "add", "crates/a/src/lib.rs"], check=True, capture_output=True)
            res_direct = subprocess.run([sh, ".githooks/pre-commit"], cwd=repo, env=env, capture_output=True, text=True)
            self.assertEqual(res_direct.returncode, 0, res_direct.stdout + res_direct.stderr)
            self.assertIn("crates/a/src/lib.rs", direct_log.read_text(encoding="utf-8"))

    def test_weight_target_roots_multi_root_mod_attribution_and_shared_modules(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            root = Path(tmpdir)
            base = "crates/multi/tests/integration"
            fixtures = {
                "crates/single/src/lib.rs": ("mod helper;\n", 100),
                "crates/single/src/helper.rs": ("pub fn h() {}\n", 250),
                f"{base}/alpha.rs": ("// mod beta_only;\nmod common;\nmod alpha_only;\n#[cfg(unix)] mod alpha_dir;\nmod inline { mod beta_only; }\n", 10),
                f"{base}/beta.rs": ("pub mod common;\nmod beta_only;\n", 20),
                f"{base}/common.rs": ("pub mod helpers;\n", 300),
                f"{base}/common/helpers.rs": ("pub fn c() {}\n", 400),
                f"{base}/alpha_only.rs": ("pub fn a() {}\n", 500),
                f"{base}/alpha_dir/mod.rs": ("pub mod nested;\n", 600),
                f"{base}/alpha_dir/nested.rs": ("pub fn n() {}\n", 700),
                f"{base}/beta_only.rs": ("pub fn b() {}\n", 800),
                f"{base}/unclaimed.rs": ("pub fn u() {}\n", 900),
            }
            for rel, (content, _size) in fixtures.items():
                p = root / rel
                p.parent.mkdir(parents=True, exist_ok=True)
                p.write_text(content, encoding="utf-8")

            roots_by_ed = {"2024": [f"{base}/alpha.rs", f"{base}/beta.rs", "crates/single/src/lib.rs"]}
            files_by_ed = {"2024": sorted((rel, sz) for rel, (_c, sz) in fixtures.items())}
            weighted = dict(check_fmt.weight_target_roots(roots_by_ed, files_by_ed, workspace_root=root)["2024"])
            self.assertEqual(weighted["crates/single/src/lib.rs"], 100 + 250)
            self.assertEqual(weighted[f"{base}/alpha.rs"], 10 + 300 + 400 + 500 + 600 + 700 + 900)
            self.assertEqual(weighted[f"{base}/beta.rs"], 20 + 300 + 400 + 800)
            fallback = dict(check_fmt.weight_target_roots(roots_by_ed, files_by_ed)["2024"])
            self.assertEqual(fallback[f"{base}/beta.rs"], 20)

    def test_weight_target_roots_pqvcs_cli_integration_distribution(self) -> None:
        meta = check_fmt.load_workspace_metadata(
            REPO_ROOT, metadata_path=_env_path(ENV_CARGO_METADATA_PATH), include_deps=False
        )
        files_by_ed = check_fmt.discover_rust_files(meta.workspace_root, meta.members)
        weighted = {
            rel: weight
            for entries in check_fmt.weight_target_roots(
                meta.target_roots_by_edition, files_by_ed, workspace_root=meta.workspace_root
            ).values()
            for rel, weight in entries
        }
        backend = "crates/pqvcs-cli/tests/integration/backend_integration.rs"
        cli_core = "crates/pqvcs-cli/tests/integration/cli_core_integration.rs"
        fault = "crates/pqvcs-cli/tests/integration/fault_integration.rs"
        self.assertGreater(weighted[cli_core], weighted[backend])
        self.assertGreater(weighted[backend], (REPO_ROOT / backend).stat().st_size)
        self.assertGreater(weighted[fault], (REPO_ROOT / fault).stat().st_size)


if __name__ == "__main__":
    unittest.main()
