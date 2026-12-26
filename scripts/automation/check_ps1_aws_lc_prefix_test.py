import importlib.util
import json
import os
import platform
import shutil
import subprocess
import textwrap
import unittest
from pathlib import Path

try:
    from scripts.automation.harness_helpers import write_stub_binary as _write_stub_binary
except ModuleNotFoundError:
    from harness_helpers import write_stub_binary as _write_stub_binary

ROOT = Path(__file__).resolve().parents[2]
CHECK_PS1 = ROOT / "scripts" / "check.ps1"


class CheckPs1AwsLcPrefixMixin:
    def test_check_ps1_wires_aws_lc_static_prefix_and_local_seeding(self) -> None:
        text = CHECK_PS1.read_text(encoding="utf-8")
        for needle in (
            "$hadAwsLcSysSystemDir = Test-Path Env:AWS_LC_SYS_SYSTEM_DIR",
            "$hadAwsLcSysStatic = Test-Path Env:AWS_LC_SYS_STATIC",
            '$awsLcPrefixDisabled = ($env:ORD_DISABLE_AWS_LC_PREFIX -eq "1")',
            "$env:ORD_AWS_LC_PREFIX_DIR",
            "--shell-env pwsh",
            "function Invoke-SeedLocalAwsLcPrefix",
            "if ($hadAwsLcSysSystemDir) { $env:AWS_LC_SYS_SYSTEM_DIR = $originalAwsLcSysSystemDir }",
            "if ($hadAwsLcSysStatic) { $env:AWS_LC_SYS_STATIC = $originalAwsLcSysStatic }",
        ):
            self.assertIn(needle, text)
        seed_idx = text.find("function Invoke-SeedLocalAwsLcPrefix")
        seed_end = text.find("$featureArgs = @()", seed_idx)
        self.assertGreater(seed_idx, -1)
        self.assertGreater(seed_end, seed_idx)
        seed_body = text[seed_idx:seed_end]
        self.assertIn("extract", seed_body)
        self.assertNotIn(
            "--build", seed_body, "local post-build seeding must not trigger an extra build"
        )

    @unittest.skipUnless(shutil.which("pwsh"), "pwsh is required to execute scripts/check.ps1")
    def test_check_ps1_activates_aws_lc_prefix_and_respects_opt_outs(self) -> None:
        spec = importlib.util.spec_from_file_location(
            "aws_lc_prefix_ps1_test", ROOT / "scripts" / "aws-lc-prefix.py"
        )
        assert spec is not None and spec.loader is not None
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)

        repo_lock = Path(str(ROOT), "Cargo.lock")
        version = mod.read_aws_lc_sys_version(repo_lock)
        target_os = mod.normalize_os(platform.system())
        target_arch = mod.normalize_arch(platform.machine())
        symbol_prefix = mod.symbol_prefix_for_version(version)
        src_archive, _ = mod._archive_filenames(version, target_os)

        target_dir = self.tmp_root / "ps1_prefix_target"
        out_dir = target_dir / "debug" / "build" / "aws-lc-sys" / "0123456789abcdef" / "out"
        (out_dir / "include" / "openssl").mkdir(parents=True, exist_ok=True)
        (out_dir / "include" / "openssl" / "base.h").write_text(
            '#define OPENSSL_IS_AWSLC\n#define AWSLC_VERSION_NUMBER_STRING "5.12.0"\n',
            encoding="utf-8",
        )
        (out_dir / src_archive).write_bytes(b"!<arch>\nfake-aws-lc-archive\n")

        cargo_home = self.tmp_root / "ps1_prefix_cargo_home"
        bindings_dir = (
            cargo_home / "registry" / "src" / "index.crates.io-test" / f"aws-lc-sys-{version}" / "src"
        )
        bindings_dir.mkdir(parents=True, exist_ok=True)
        (bindings_dir / "universal_crypto.rs").write_text(
            f'extern "C" {{\n    #[link_name = "{symbol_prefix}_CRYPTO_library_init"]\n    pub fn CRYPTO_library_init();\n}}\n',
            encoding="utf-8",
        )
        prefix_dir = self.tmp_root / "ps1_valid_prefix"
        mod.extract_prefix(
            prefix=prefix_dir,
            target_dir=target_dir,
            profile="debug",
            cargo_lock=repo_lock,
            cargo_home=cargo_home,
            repo_root=ROOT,
            target_os=target_os,
            target_arch=target_arch,
            build_if_missing=False,
        )

        bin_dir = self.tmp_root / "ps1_prefix_bin"
        bin_dir.mkdir()
        env_log = self.tmp_root / "ps1_cargo_env.json"
        cargo_stub = textwrap.dedent(
            """\
            import json
            import os
            import sys
            from pathlib import Path

            Path(os.environ["STUB_ENV_LOG"]).write_text(
                json.dumps(
                    {
                        "AWS_LC_SYS_SYSTEM_DIR": os.environ.get("AWS_LC_SYS_SYSTEM_DIR"),
                        "AWS_LC_SYS_STATIC": os.environ.get("AWS_LC_SYS_STATIC"),
                    }
                ),
                encoding="utf-8",
            )
            if len(sys.argv) >= 3 and sys.argv[1] == "nextest" and sys.argv[2] == "run":
                print("Summary [   0.010s] 1 tests run: 1 passed, 0 skipped", file=sys.stderr)
            raise SystemExit(0)
            """
        )
        _write_stub_binary(bin_dir, "cargo", cargo_stub)
        _write_stub_binary(bin_dir, "cargo-nextest", "raise SystemExit(0)\n")

        def run_case(extra_env: dict[str, str]) -> dict[str, str | None]:
            if env_log.exists():
                env_log.unlink()
            env = os.environ.copy()
            env["PATH"] = str(bin_dir) + os.pathsep + env.get("PATH", "")
            env["STUB_ENV_LOG"] = str(env_log)
            env["RUSTC_WRAPPER"] = ""
            env.pop("CI", None)
            env.pop("AWS_LC_SYS_SYSTEM_DIR", None)
            env.pop("AWS_LC_SYS_STATIC", None)
            env.pop("ORD_DISABLE_AWS_LC_PREFIX", None)
            env.pop("AWS_LC_SYS_NO_JITTER_ENTROPY", None)
            env.update(extra_env)
            proc = subprocess.run(
                ["pwsh", "-NoProfile", "-File", str(CHECK_PS1), "-CiPrCore"],
                cwd=ROOT,
                env=env,
                capture_output=True,
                text=True,
            )
            self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
            return json.loads(env_log.read_text(encoding="utf-8"))

        activated = run_case({"ORD_AWS_LC_PREFIX_DIR": str(prefix_dir)})
        self.assertEqual(activated["AWS_LC_SYS_SYSTEM_DIR"], str(prefix_dir.resolve()))
        self.assertEqual(activated["AWS_LC_SYS_STATIC"], "1")

        disabled = run_case(
            {"ORD_AWS_LC_PREFIX_DIR": str(prefix_dir), "ORD_DISABLE_AWS_LC_PREFIX": "1"}
        )
        self.assertIsNone(disabled["AWS_LC_SYS_SYSTEM_DIR"])
        self.assertIsNone(disabled["AWS_LC_SYS_STATIC"])

        jitter_mismatch = run_case(
            {"ORD_AWS_LC_PREFIX_DIR": str(prefix_dir), "AWS_LC_SYS_NO_JITTER_ENTROPY": "0"}
        )
        self.assertIsNone(jitter_mismatch["AWS_LC_SYS_SYSTEM_DIR"])
        self.assertIsNone(jitter_mismatch["AWS_LC_SYS_STATIC"])
