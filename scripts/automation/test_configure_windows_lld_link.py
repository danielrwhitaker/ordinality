import os
import re
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
ACTION_FILE = ROOT / "actions" / "configure-windows-lld-link" / "action.yml"
CHECK_WORKFLOW = ROOT / ".github" / "workflows" / "check.yml"


def _parse_kv(text: str) -> dict[str, str]:
    parsed: dict[str, str] = {}
    for line in text.splitlines():
        line = line.strip()
        if "=" in line:
            key, value = line.split("=", 1)
            parsed[key] = value
    return parsed


class ConfigureWindowsLldLinkActionTest(unittest.TestCase):
    def test_action_contract_and_workflow_wiring(self) -> None:
        action_text = ACTION_FILE.read_text(encoding="utf-8")

        self.assertIn("runs:\n  using: composite\n  steps:\n", action_text)
        steps = re.split(r"(?=^    - name: )", action_text, flags=re.MULTILINE)
        self.assertEqual(
            len(steps) - 1,
            1,
            "expected a single pwsh step in configure-windows-lld-link",
        )
        step_body = steps[1]
        self.assertIn("shell: pwsh", step_body)

        # Verify discovery order: PATH lld-link.exe -> sysroot gcc-ld/lld-link.exe -> sysroot rust-lld.exe.
        path_idx = step_body.find("Get-Command lld-link.exe")
        gcc_ld_idx = step_body.find("'gcc-ld' 'lld-link.exe'")
        rust_lld_idx = step_body.find("'rust-lld.exe'")
        self.assertNotEqual(path_idx, -1)
        self.assertNotEqual(gcc_ld_idx, -1)
        self.assertNotEqual(rust_lld_idx, -1)
        self.assertLess(path_idx, gcc_ld_idx)
        self.assertLess(gcc_ld_idx, rust_lld_idx)

        # Verify env preservation, safe rustc invocation, and optional /DEBUG:NONE flag.
        self.assertIn("CARGO_TARGET_X86_64_PC_WINDOWS_MSVC_LINKER", step_body)
        self.assertIn("CARGO_TARGET_X86_64_PC_WINDOWS_MSVC_RUSTFLAGS", step_body)
        self.assertIn("CARGO_PROFILE_DEV_DEBUG", step_body)
        self.assertIn("-C link-arg=/DEBUG:NONE", step_body)
        self.assertIn("rustc --print sysroot", step_body)
        self.assertIn("PSNativeCommandUseErrorActionPreference = $false", step_body)
        self.assertIn("$global:LASTEXITCODE = 0", step_body)
        self.assertIn("GITHUB_ENV", step_body)

        # Verify check.yml wires all three Windows jobs through the composite action
        # right after Restore packed Cargo registry cache and before Restore target cache.
        workflow_text = CHECK_WORKFLOW.read_text(encoding="utf-8")
        self.assertNotIn("rust-lld.exe", workflow_text)
        self.assertNotIn("Get-Command lld-link.exe", workflow_text)
        for job_name in (
            "windows_build",
            "windows_static",
            "windows_e5",
            "windows_secondary_fault_build",
            "windows_secondary_no_default_build",
        ):
            with self.subTest(job=job_name):
                job_match = re.search(
                    rf"^  {re.escape(job_name)}:\n(.*?)(?=^  [A-Za-z0-9_-]+:\n|\Z)",
                    workflow_text,
                    flags=re.MULTILINE | re.DOTALL,
                )
                self.assertIsNotNone(job_match, f"missing job {job_name} in check.yml")
                assert job_match is not None
                job_body = job_match.group(1)

                rust_cache_idx = job_body.find("      - name: Restore packed Cargo registry cache\n")
                configure_match = re.search(
                    r"^      - name: Configure lld-link\n(?:        if: [^\n]+\n)?        uses: \./actions/configure-windows-lld-link\n",
                    job_body,
                    flags=re.MULTILINE,
                )
                restore_cache_idx = job_body.find("      - name: Restore target cache\n")
                self.assertNotEqual(rust_cache_idx, -1)
                self.assertIsNotNone(configure_match)
                assert configure_match is not None
                configure_idx = configure_match.start()
                self.assertNotEqual(restore_cache_idx, -1)
                self.assertLess(rust_cache_idx, configure_idx)
                self.assertLess(configure_idx, restore_cache_idx)

    @unittest.skipUnless(
        shutil.which("pwsh"),
        "pwsh is required to execute configure-windows-lld-link discovery script",
    )
    def test_pwsh_discovery_order_and_env_handling(self) -> None:
        pwsh_exe = shutil.which("pwsh")
        self.assertIsNotNone(pwsh_exe, "pwsh must be available")
        assert pwsh_exe is not None

        action_text = ACTION_FILE.read_text(encoding="utf-8")
        run_match = re.search(r"      run: \|\n((?:        .*\n|\n)+)", action_text)
        self.assertIsNotNone(run_match, "could not extract pwsh run block from action.yml")
        assert run_match is not None
        script_body = "\n".join(
            line[8:] if line.startswith("        ") else line
            for line in run_match.group(1).splitlines()
        )

        def write_stub(bin_dir: Path, name: str, py_body: str) -> None:
            impl = bin_dir / f"{name}_stub.py"
            impl.write_text(py_body, encoding="utf-8")
            if os.name == "nt":
                wrapper = bin_dir / f"{name}.cmd"
                wrapper.write_text(
                    f'@echo off\r\n"{sys.executable}" "{impl}" %*\r\n',
                    encoding="utf-8",
                )
            else:
                wrapper = bin_dir / name
                wrapper.write_text(
                    f'#!/bin/sh\nexec "{sys.executable}" "{impl}" "$@"\n',
                    encoding="utf-8",
                )
                wrapper.chmod(0o755)

        def run_case(
            case_root: Path,
            *,
            with_path_lld: bool = False,
            with_rustc: bool = True,
            rustc_exit: int = 0,
            with_gcc_ld: bool = False,
            with_rust_lld: bool = False,
            extra_env: dict[str, str] | None = None,
        ) -> tuple[subprocess.CompletedProcess[str], dict[str, str], Path]:
            bin_dir = case_root / "bin"
            bin_dir.mkdir(parents=True, exist_ok=True)
            sysroot = case_root / "sysroot"
            sysroot_bin = sysroot / "lib" / "rustlib" / "x86_64-pc-windows-msvc" / "bin"
            sysroot_bin.mkdir(parents=True, exist_ok=True)
            if with_gcc_ld:
                (sysroot_bin / "gcc-ld").mkdir(parents=True, exist_ok=True)
                (sysroot_bin / "gcc-ld" / "lld-link.exe").write_text("stub", encoding="utf-8")
            if with_rust_lld:
                (sysroot_bin / "rust-lld.exe").write_text("stub", encoding="utf-8")
            if with_path_lld:
                if os.name == "nt":
                    (bin_dir / "lld-link.exe").write_text("stub", encoding="utf-8")
                else:
                    write_stub(bin_dir, "lld-link.exe", "raise SystemExit(0)\n")
            if with_rustc:
                if rustc_exit == 0:
                    write_stub(bin_dir, "rustc", f"print({str(sysroot)!r})\n")
                else:
                    write_stub(bin_dir, "rustc", f"raise SystemExit({rustc_exit})\n")

            github_env = case_root / "github.env"
            github_env.write_text("", encoding="utf-8")
            env = {
                "PATH": str(bin_dir),
                "GITHUB_ENV": str(github_env),
            }
            for key in ("SYSTEMROOT", "WINDIR", "TEMP", "TMP", "HOME", "USERPROFILE"):
                if key in os.environ:
                    env[key] = os.environ[key]
            if extra_env:
                env.update(extra_env)

            script_path = case_root / "configure.ps1"
            script_path.write_text(script_body + "\n", encoding="utf-8")

            proc = subprocess.run(
                [pwsh_exe, "-NoProfile", "-File", str(script_path)],
                env=env,
                capture_output=True,
                text=True,
            )
            parsed_env = _parse_kv(github_env.read_text(encoding="utf-8"))
            return proc, parsed_env, sysroot_bin

        with tempfile.TemporaryDirectory() as tmp:
            tmp_root = Path(tmp)

            # 1. PATH lld-link.exe wins over sysroot candidates.
            proc, env_out, _ = run_case(
                tmp_root / "path_first",
                with_path_lld=True,
                with_gcc_ld=True,
                with_rust_lld=True,
            )
            self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
            self.assertEqual(
                Path(env_out["CARGO_TARGET_X86_64_PC_WINDOWS_MSVC_LINKER"]).resolve(),
                (tmp_root / "path_first" / "bin" / "lld-link.exe").resolve(),
            )

            # 2. gcc-ld/lld-link.exe wins over rust-lld.exe when PATH lacks lld-link.exe.
            proc, env_out, sysroot_bin = run_case(
                tmp_root / "gcc_ld_wins",
                with_path_lld=False,
                with_gcc_ld=True,
                with_rust_lld=True,
            )
            self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
            self.assertEqual(
                Path(env_out["CARGO_TARGET_X86_64_PC_WINDOWS_MSVC_LINKER"]).resolve(),
                (sysroot_bin / "gcc-ld" / "lld-link.exe").resolve(),
            )

            # 3. rust-lld.exe is used when gcc-ld/lld-link.exe is absent.
            proc, env_out, sysroot_bin = run_case(
                tmp_root / "rust_lld_fallback",
                with_path_lld=False,
                with_gcc_ld=False,
                with_rust_lld=True,
            )
            self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
            self.assertEqual(
                Path(env_out["CARGO_TARGET_X86_64_PC_WINDOWS_MSVC_LINKER"]).resolve(),
                (sysroot_bin / "rust-lld.exe").resolve(),
            )

            # 4. Missing rustc, failing rustc, and empty sysroot all succeed without setting linker.
            for name, kwargs in (
                ("missing_rustc", {"with_rustc": False}),
                ("failing_rustc", {"with_rustc": True, "rustc_exit": 1}),
                ("empty_sysroot", {"with_rustc": True}),
            ):
                with self.subTest(fallback_case=name):
                    proc, env_out, _ = run_case(tmp_root / name, **kwargs)
                    self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
                    self.assertNotIn("CARGO_TARGET_X86_64_PC_WINDOWS_MSVC_LINKER", env_out)

            # 5. Pre-set linker is preserved.
            proc, env_out, _ = run_case(
                tmp_root / "preset_linker",
                with_path_lld=True,
                with_gcc_ld=True,
                extra_env={"CARGO_TARGET_X86_64_PC_WINDOWS_MSVC_LINKER": "custom-linker.exe"},
            )
            self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
            self.assertNotIn("CARGO_TARGET_X86_64_PC_WINDOWS_MSVC_LINKER", env_out)

            # 6. CARGO_PROFILE_DEV_DEBUG=0 appends /DEBUG:NONE without clobbering pre-set flags.
            proc, env_out, _ = run_case(
                tmp_root / "debug_none_empty",
                with_gcc_ld=True,
                extra_env={"CARGO_PROFILE_DEV_DEBUG": "0"},
            )
            self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
            self.assertEqual(
                env_out.get("CARGO_TARGET_X86_64_PC_WINDOWS_MSVC_RUSTFLAGS"),
                "-C link-arg=/DEBUG:NONE",
            )

            proc, env_out, _ = run_case(
                tmp_root / "debug_none_append",
                with_gcc_ld=True,
                extra_env={
                    "CARGO_PROFILE_DEV_DEBUG": "0",
                    "CARGO_TARGET_X86_64_PC_WINDOWS_MSVC_RUSTFLAGS": "-C target-feature=+crt-static",
                },
            )
            self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
            self.assertEqual(
                env_out.get("CARGO_TARGET_X86_64_PC_WINDOWS_MSVC_RUSTFLAGS"),
                "-C target-feature=+crt-static -C link-arg=/DEBUG:NONE",
            )

            proc, env_out, _ = run_case(
                tmp_root / "debug_none_preserve_existing",
                with_gcc_ld=True,
                extra_env={
                    "CARGO_PROFILE_DEV_DEBUG": "0",
                    "CARGO_TARGET_X86_64_PC_WINDOWS_MSVC_RUSTFLAGS": "-C link-arg=/DEBUG:FULL",
                },
            )
            self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
            self.assertNotIn("CARGO_TARGET_X86_64_PC_WINDOWS_MSVC_RUSTFLAGS", env_out)


if __name__ == "__main__":
    unittest.main()
