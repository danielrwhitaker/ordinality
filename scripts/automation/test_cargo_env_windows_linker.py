import importlib.util
import os
import platform
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]


def _load_aws_lc_prefix_module():
    script = ROOT / "scripts" / "aws-lc-prefix.py"
    spec = importlib.util.spec_from_file_location("aws_lc_prefix_for_cargo_env", script)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def write_executable(path, content):
    with open(path, "w", encoding="utf-8", newline="\n") as handle:
        handle.write(content)
    path.chmod(0o755)
    if os.name == "nt" and content.startswith("#!") and path.suffix == "":
        sh_exe = shutil.which("sh")
        if sh_exe:
            cmd_path = path.with_suffix(".cmd")
            with open(cmd_path, "w", encoding="utf-8", newline="\r\n") as handle:
                handle.write(f'@echo off\n"{sh_exe}" "%~dp0{path.name}" %*\n')


def write_text(path, content):
    path.parent.mkdir(parents=True, exist_ok=True)
    with open(path, "w", encoding="utf-8", newline="\n") as handle:
        handle.write(content)


def shell_path(path):
    return str(path).replace("\\", "/")


@unittest.skipUnless(
    shutil.which("sh"),
    "cargo-env regression tests need sh",
)
class CargoEnvWindowsLinkerTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.tmp_root = Path(self.tmp.name)
        self.sh = shutil.which("sh")

    def make_stub_bin(
        self,
        name,
        *,
        uname_s="MINGW64_NT-10.0",
        with_lld_link=False,
        rustc_script=None,
    ):
        bin_dir = self.tmp_root / name
        bin_dir.mkdir(parents=True, exist_ok=True)
        write_executable(
            bin_dir / "uname",
            f"#!/bin/sh\nif [ \"${{1:-}}\" = \"-m\" ]; then\n  printf 'x86_64\\n'\nelse\n  printf '{uname_s}\\n'\nfi\n",
        )
        if with_lld_link:
            write_executable(bin_dir / "lld-link", "#!/bin/sh\nexit 0\n")
        if rustc_script is not None:
            write_executable(bin_dir / "rustc", rustc_script)
        return bin_dir

    def make_sysroot(self, name, *, with_gcc_ld=False, with_rust_lld=False):
        sysroot = self.tmp_root / name
        bin_dir = sysroot / "lib" / "rustlib" / "x86_64-pc-windows-msvc" / "bin"
        bin_dir.mkdir(parents=True, exist_ok=True)
        if with_gcc_ld:
            write_text(bin_dir / "gcc-ld" / "lld-link.exe", "stub")
        if with_rust_lld:
            write_text(bin_dir / "rust-lld.exe", "stub")
        return sysroot

    def source_cargo_env(self, bin_dir, *, preset_linker=None):
        env = {"PATH": str(bin_dir)}
        if preset_linker is not None:
            env["CARGO_TARGET_X86_64_PC_WINDOWS_MSVC_LINKER"] = preset_linker
        script = (
            "set -eu\n"
            f'. "{shell_path(ROOT / "scripts" / "cargo-env.sh")}"\n'
            'printf \'LINKER=%s\\n\' "${CARGO_TARGET_X86_64_PC_WINDOWS_MSVC_LINKER-<unset>}"\n'
            "if command -v _cargo_env_mold_link_works >/dev/null 2>&1; then\n"
            "  printf 'LEAKED_FN=_cargo_env_mold_link_works\\n'\n"
            "fi\n"
            "printf '===VARS===\\n'\n"
            "set\n"
        )
        result = subprocess.run(
            [self.sh, "-c", script],
            env=env,
            capture_output=True,
            text=True,
        )
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        header, _, vars_dump = result.stdout.partition("===VARS===\n")
        linker = None
        for line in header.splitlines():
            if line.startswith("LINKER="):
                linker = line.split("=", 1)[1]
            self.assertFalse(line.startswith("LEAKED_FN="), f"leaked helper function: {line}")
        leaked_vars = [
            line.split("=", 1)[0]
            for line in vars_dump.splitlines()
            if line.startswith("_cargo_env_")
        ]
        self.assertEqual(leaked_vars, [], f"leaked temporary variables: {leaked_vars}")
        return linker

    def test_preserves_caller_override(self):
        sysroot = self.make_sysroot("sysroot_override", with_gcc_ld=True, with_rust_lld=True)
        bin_dir = self.make_stub_bin(
            "bin_override",
            with_lld_link=True,
            rustc_script=f"#!/bin/sh\nprintf '{shell_path(sysroot)}\\r\\n'\n",
        )
        linker = self.source_cargo_env(bin_dir, preset_linker="custom-linker.exe")
        self.assertEqual(linker, "custom-linker.exe")

    def test_prefers_path_lld_link_over_sysroot(self):
        sysroot = self.make_sysroot("sysroot_path_first", with_gcc_ld=True, with_rust_lld=True)
        bin_dir = self.make_stub_bin(
            "bin_path_first",
            with_lld_link=True,
            rustc_script=f"#!/bin/sh\nprintf '{shell_path(sysroot)}\\r\\n'\n",
        )
        linker = self.source_cargo_env(bin_dir)
        self.assertEqual(linker, "lld-link")

    def test_falls_back_to_sysroot_gcc_ld_lld_link_with_crlf_output(self):
        sysroot = self.make_sysroot("sysroot_gcc_ld", with_gcc_ld=True, with_rust_lld=True)
        bin_dir = self.make_stub_bin(
            "bin_gcc_ld",
            with_lld_link=False,
            rustc_script=f"#!/bin/sh\nprintf '{shell_path(sysroot)}\\r\\n'\n",
        )
        linker = self.source_cargo_env(bin_dir)
        self.assertEqual(
            linker,
            f"{shell_path(sysroot)}/lib/rustlib/x86_64-pc-windows-msvc/bin/gcc-ld/lld-link.exe",
        )

    def test_falls_back_to_sysroot_rust_lld_when_gcc_ld_is_absent(self):
        sysroot = self.make_sysroot("sysroot_rust_lld", with_gcc_ld=False, with_rust_lld=True)
        bin_dir = self.make_stub_bin(
            "bin_rust_lld",
            with_lld_link=False,
            rustc_script=f"#!/bin/sh\nprintf '{shell_path(sysroot)}\\r\\n'\n",
        )
        linker = self.source_cargo_env(bin_dir)
        self.assertEqual(
            linker,
            f"{shell_path(sysroot)}/lib/rustlib/x86_64-pc-windows-msvc/bin/rust-lld.exe",
        )

    def test_noop_when_sysroot_binaries_and_rustc_are_absent_or_failing(self):
        empty_sysroot = self.make_sysroot("sysroot_empty", with_gcc_ld=False, with_rust_lld=False)
        cases = (
            ("missing_binaries", f"#!/bin/sh\nprintf '{shell_path(empty_sysroot)}\\r\\n'\n"),
            ("failing_rustc", "#!/bin/sh\nexit 1\n"),
            ("missing_rustc", None),
        )
        for name, rustc_script in cases:
            with self.subTest(case=name):
                bin_dir = self.make_stub_bin(
                    f"bin_{name}",
                    with_lld_link=False,
                    rustc_script=rustc_script,
                )
                linker = self.source_cargo_env(bin_dir)
                self.assertEqual(linker, "<unset>")

    def _source_aws_lc_cc(self, bin_dir, *, extra_env=None):
        env = {"PATH": f"{bin_dir}:/usr/bin:/bin"}
        if extra_env:
            env.update(extra_env)
        script = (
            "set -eu\n"
            f'. "{shell_path(ROOT / "scripts" / "cargo-env.sh")}"\n'
            'printf \'AWS_LC_SYS_CC=%s\\n\' "${AWS_LC_SYS_CC-<unset>}"\n'
            "if command -v _cargo_env_sccache_live >/dev/null 2>&1; then\n"
            "  printf 'LEAKED_FN=_cargo_env_sccache_live\\n'\n"
            "fi\n"
            "printf '===VARS===\\n'\n"
            "set\n"
        )
        result = subprocess.run(
            [self.sh, "-c", script],
            env=env,
            capture_output=True,
            text=True,
        )
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        header, _, vars_dump = result.stdout.partition("===VARS===\n")
        aws_lc_cc = None
        for line in header.splitlines():
            if line.startswith("AWS_LC_SYS_CC="):
                aws_lc_cc = line.split("=", 1)[1]
            self.assertFalse(line.startswith("LEAKED_FN="), f"leaked helper function: {line}")
        leaked_vars = [
            line.split("=", 1)[0]
            for line in vars_dump.splitlines()
            if line.startswith("_cargo_env_")
        ]
        self.assertEqual(leaked_vars, [], f"leaked temporary variables: {leaked_vars}")
        return aws_lc_cc

    def test_exports_aws_lc_sys_cc_when_sccache_server_is_live(self):
        bin_dir = self.make_stub_bin("bin_sccache_live", uname_s="Linux")
        write_executable(bin_dir / "cc", "#!/bin/sh\nexit 0\n")
        write_executable(
            bin_dir / "sccache",
            '#!/bin/sh\nprintf \'{"effective_cache_mode":"Local"}\\n\'\n',
        )
        self.assertEqual(self._source_aws_lc_cc(bin_dir), "sccache cc")
        self.assertEqual(
            self._source_aws_lc_cc(bin_dir, extra_env={"CC": "clang"}),
            "sccache clang",
        )
        self.assertEqual(
            self._source_aws_lc_cc(bin_dir, extra_env={"CC": "sccache gcc"}),
            "sccache gcc",
        )
        self.assertEqual(
            self._source_aws_lc_cc(bin_dir, extra_env={"AWS_LC_SYS_CC": "clang"}),
            "clang",
        )
        self.assertEqual(
            self._source_aws_lc_cc(bin_dir, extra_env={"AWS_LC_SYS_CC": ""}),
            "",
        )
        self.assertEqual(
            self._source_aws_lc_cc(bin_dir, extra_env={"RUSTC_WRAPPER": ""}),
            "<unset>",
        )

    def test_skips_aws_lc_sys_cc_when_sccache_is_offline(self):
        bin_dir = self.make_stub_bin("bin_sccache_offline", uname_s="Linux")
        write_executable(bin_dir / "cc", "#!/bin/sh\nexit 0\n")
        write_executable(
            bin_dir / "sccache",
            '#!/bin/sh\nprintf \'{"effective_cache_mode":null}\\n\'\n',
        )
        self.assertEqual(self._source_aws_lc_cc(bin_dir), "<unset>")

    def _create_fake_repo_for_prefix(self) -> Path:
        repo = self.tmp_root / "fake_repo"
        if (repo / "Cargo.lock").is_file():
            return repo
        (repo / "scripts").mkdir(parents=True, exist_ok=True)
        shutil.copy2(ROOT / "scripts" / "aws-lc-prefix.py", repo / "scripts" / "aws-lc-prefix.py")
        write_text(
            repo / "Cargo.lock",
            'version = 4\n\n[[package]]\nname = "aws-lc-sys"\nversion = "0.47.0"\n',
        )
        write_text(
            repo / "Cargo.toml",
            "[profile.dev.package.aws-lc-sys]\nopt-level = 1\n",
        )
        write_text(
            repo / ".cargo" / "config.toml",
            '[env]\nAWS_LC_SYS_NO_JITTER_ENTROPY = "1"\n',
        )
        return repo

    def _create_valid_prefix_for_repo(self, prefix_dir: Path) -> Path:
        repo = self._create_fake_repo_for_prefix()
        mod = _load_aws_lc_prefix_module()
        version = "0.47.0"
        target_os = mod.normalize_os(platform.system())
        target_arch = mod.normalize_arch(platform.machine())
        symbol_prefix = mod.symbol_prefix_for_version(version)
        src_archive, _ = mod._archive_filenames(version, target_os)

        target_dir = self.tmp_root / f"prefix_target_{prefix_dir.name}"
        out_dir = target_dir / "debug" / "build" / "aws-lc-sys" / "0123456789abcdef" / "out"
        (out_dir / "include" / "openssl").mkdir(parents=True, exist_ok=True)
        (out_dir / "include" / "openssl" / "base.h").write_text(
            '#define OPENSSL_IS_AWSLC\n#define AWSLC_VERSION_NUMBER_STRING "5.12.0"\n',
            encoding="utf-8",
        )
        (out_dir / src_archive).write_bytes(b"!<arch>\nfake-aws-lc-archive\n")

        cargo_home = self.tmp_root / f"prefix_cargo_home_{prefix_dir.name}"
        bindings_dir = (
            cargo_home / "registry" / "src" / "index.crates.io-test" / f"aws-lc-sys-{version}" / "src"
        )
        bindings_dir.mkdir(parents=True, exist_ok=True)
        (bindings_dir / "universal_crypto.rs").write_text(
            f'extern "C" {{\n    #[link_name = "{symbol_prefix}_CRYPTO_library_init"]\n    pub fn CRYPTO_library_init();\n}}\n',
            encoding="utf-8",
        )
        mod.extract_prefix(
            prefix=prefix_dir,
            target_dir=target_dir,
            profile="debug",
            cargo_lock=repo / "Cargo.lock",
            cargo_home=cargo_home,
            repo_root=repo,
            target_os=target_os,
            target_arch=target_arch,
            build_if_missing=False,
        )
        return prefix_dir.resolve()

    def _source_aws_lc_prefix(self, *, extra_env=None, include_python=True):
        repo = self._create_fake_repo_for_prefix()
        bin_dir = self.tmp_root / f"bin_prefix_{len(list(self.tmp_root.iterdir()))}"
        bin_dir.mkdir(parents=True, exist_ok=True)
        if include_python:
            write_executable(
                bin_dir / "python3",
                f'#!/bin/sh\nexec "{shell_path(sys.executable)}" "$@"\n',
            )
        env = {"PATH": str(bin_dir)}
        if extra_env:
            env.update(extra_env)
        script = (
            "set -eu\n"
            f'. "{shell_path(ROOT / "scripts" / "cargo-env.sh")}"\n'
            'printf \'SYSTEM_DIR=%s\\n\' "${AWS_LC_SYS_SYSTEM_DIR-<unset>}"\n'
            'printf \'STATIC=%s\\n\' "${AWS_LC_SYS_STATIC-<unset>}"\n'
            "printf '===VARS===\\n'\n"
            "set\n"
        )
        result = subprocess.run(
            [self.sh, "-c", script],
            cwd=repo,
            env=env,
            capture_output=True,
            text=True,
        )
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        header, _, vars_dump = result.stdout.partition("===VARS===\n")
        values = {}
        for line in header.splitlines():
            if "=" in line:
                k, v = line.split("=", 1)
                values[k] = v
        leaked_vars = [
            line.split("=", 1)[0]
            for line in vars_dump.splitlines()
            if line.startswith("_cargo_env_")
        ]
        self.assertEqual(leaked_vars, [], f"leaked temporary variables: {leaked_vars}")
        return values.get("SYSTEM_DIR"), values.get("STATIC")

    def test_activates_verified_aws_lc_prefix_and_respects_opt_outs(self):
        fake_home = self.tmp_root / "fake_home"
        default_prefix = self._create_valid_prefix_for_repo(fake_home / ".cache" / "aws-lc-prefix")

        # Activates default ~/.cache/aws-lc-prefix automatically.
        sys_dir, static_val = self._source_aws_lc_prefix(extra_env={"HOME": str(fake_home)})
        self.assertEqual(sys_dir, str(default_prefix))
        self.assertEqual(static_val, "1")

        # Activates custom ORD_AWS_LC_PREFIX_DIR.
        custom_prefix = self._create_valid_prefix_for_repo(self.tmp_root / "custom_prefix")
        sys_dir, static_val = self._source_aws_lc_prefix(
            extra_env={"ORD_AWS_LC_PREFIX_DIR": str(custom_prefix)}
        )
        self.assertEqual(sys_dir, str(custom_prefix))
        self.assertEqual(static_val, "1")

        # ORD_DISABLE_AWS_LC_PREFIX=1 opts out cleanly.
        sys_dir, static_val = self._source_aws_lc_prefix(
            extra_env={"HOME": str(fake_home), "ORD_DISABLE_AWS_LC_PREFIX": "1"}
        )
        self.assertEqual(sys_dir, "<unset>")
        self.assertEqual(static_val, "<unset>")

        # Explicit empty AWS_LC_SYS_SYSTEM_DIR="" opts out cleanly.
        sys_dir, static_val = self._source_aws_lc_prefix(
            extra_env={"HOME": str(fake_home), "AWS_LC_SYS_SYSTEM_DIR": ""}
        )
        self.assertEqual(sys_dir, "")
        self.assertEqual(static_val, "<unset>")

        # AWS_LC_SYS_NO_JITTER_ENTROPY=0 rejects prefix built with 1.
        sys_dir, static_val = self._source_aws_lc_prefix(
            extra_env={"HOME": str(fake_home), "AWS_LC_SYS_NO_JITTER_ENTROPY": "0"}
        )
        self.assertEqual(sys_dir, "<unset>")
        self.assertEqual(static_val, "<unset>")

        # Missing prefix falls back silently.
        sys_dir, static_val = self._source_aws_lc_prefix(
            extra_env={"ORD_AWS_LC_PREFIX_DIR": str(self.tmp_root / "missing_prefix")}
        )
        self.assertEqual(sys_dir, "<unset>")
        self.assertEqual(static_val, "<unset>")

        # Missing Python degrades gracefully.
        sys_dir, static_val = self._source_aws_lc_prefix(
            extra_env={"HOME": str(fake_home)}, include_python=False
        )
        self.assertEqual(sys_dir, "<unset>")
        self.assertEqual(static_val, "<unset>")
