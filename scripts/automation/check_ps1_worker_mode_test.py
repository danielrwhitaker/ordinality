import json
import os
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


class CheckPs1WorkerModeMixin:
    def test_check_ps1_worker_mode_declares_scoped_parallel_static_and_scope_graph_gating(self) -> None:
        text = CHECK_PS1.read_text(encoding="utf-8")
        self.assertIn("ORD_WORKER_CHANGED_FILES_FILE", text)
        self.assertIn("ORD_WORKER_NEEDS_DEPS", text)
        self.assertIn("ORD_WORKER_SKIP_NAMING_GUARD", text)
        self.assertIn("scripts/ci-scope-graph.py --repo-root .", text)
        self.assertIn("scripts/check_fmt.py", text)
        self.assertIn("scripts/naming-guard.py", text)
        self.assertIn("scripts/check-no-path-attrs.py", text)
        self.assertIn("scripts/check-cli-mldsa-cfg.py", text)
        self.assertIn("scripts/check-file-size-ratchet.py", text)
        self.assertIn("scripts/check-wildcard-reexports.py", text)
        self.assertIn("static checks (skipped; no existing changed files)", text)
        self.assertIn("skipped; outside fault closure", text)
        self.assertIn("skipped; outside no_default closure", text)

        worker_start = text.rindex("    if ($Worker) {\n")
        worker_end = text.index('    $runFormat = Test-StepEnabled "Format"', worker_start)
        worker_block = text[worker_start:worker_end]
        self.assertIn("Start-StaticCargoMetadataBg", worker_block)
        self.assertIn("CreateRunspacePool", worker_block)
        self.assertNotIn("Start-Job", worker_block)
        self.assertNotIn("Wait-Job", worker_block)
        self.assertIn('Args = @("--metadata-path", $workerMetadataPath, ".")', worker_block)
        self.assertNotIn("cargo run @cargoWrapperArgs -q --locked -p pqvcs-build-firewall", worker_block)
        self.assertIn("(skipped; already verified by pre-push)", worker_block)
        self.assertLess(
            worker_block.index("BeginInvoke()"),
            worker_block.index('Record-CargoJsonUnits "cargo clippy"'),
            "worker static checks must start before cargo clippy",
        )
        self.assertLess(
            worker_block.index('Record-CargoJsonUnits "cargo clippy"'),
            worker_block.index("EndInvoke("),
            "cargo clippy must run before waiting on worker static runspace pool",
        )
        self.assertLess(
            worker_block.index("EndInvoke("),
            worker_block.index('Step-TestRun "worker: targeted nextest"'),
            "worker static checks must finish and flush before targeted nextest",
        )
        finally_block = text[text.index("} finally {"):]
        self.assertIn("Stop-RunspacePoolHandles $workerPool $workerHandles", finally_block)

    def test_check_ps1_local_pre_clippy_weights_follow_lpt_order_and_overlap_metadata(self) -> None:
        import re

        text = CHECK_PS1.read_text(encoding="utf-8")
        local_start = text.index('    $runFormat = Test-StepEnabled "Format"')
        local_end = text.index("    function Invoke-BinaryConformanceSuites {", local_start)
        local_block = text[local_start:local_end]
        self.assertIn("Start-StaticCargoMetadataBg", local_block)

        weights: dict[str, int] = {}
        for key, weight in re.findall(
            r'\$prefix = Join-Path \$localPreClippyTmpDir "([a-z0-9_]+)".*?Weight = (\d+)',
            local_block,
            flags=re.DOTALL,
        ):
            weights[key] = int(weight)

        expected_keys = {
            "deny",
            "visibility_ratchet",
            "fmt",
            "python_imports",
            "wildcard_reexports",
            "legacy_names",
            "file_size_ratchet",
            "cli_mldsa_cfg",
            "archive_bin_allowlist",
            "no_path_attrs",
            "workspace_manifests",
            "firewall",
        }
        self.assertEqual(set(weights), expected_keys, weights)
        self.assertGreater(weights["deny"], weights["fmt"])
        self.assertGreater(weights["visibility_ratchet"], weights["fmt"])
        self.assertGreater(weights["fmt"], weights["legacy_names"])
        self.assertGreater(weights["python_imports"], weights["legacy_names"])
        self.assertGreater(weights["wildcard_reexports"], weights["legacy_names"])
        self.assertGreater(weights["wildcard_reexports"], weights["firewall"])
        self.assertLessEqual(weights["firewall"], weights["no_path_attrs"])

    @unittest.skipUnless(
        shutil.which("pwsh"),
        "pwsh is required to execute scripts/check.ps1",
    )
    def test_worker_mode_scopes_static_firewall_clippy_and_fails_closed(self) -> None:
        real_cargo = shutil.which("cargo")
        self.assertIsNotNone(real_cargo, "cargo is required for check_fmt.py metadata probe")

        bin_dir = self.tmp_root / "worker_bin"
        bin_dir.mkdir()
        log_path = self.tmp_root / "worker-cargo-invocations.jsonl"
        cargo_stub = textwrap.dedent(
            f"""\
            import json
            import os
            import subprocess
            import sys
            from pathlib import Path

            args = sys.argv[1:]
            if args and args[0] == "metadata":
                res = subprocess.run([{real_cargo!r}, *args])
                raise SystemExit(res.returncode)

            log_file = Path(os.environ["STUB_CARGO_LOG"])
            with log_file.open("a", encoding="utf-8") as handle:
                handle.write(json.dumps(args) + "\\n")

            if args[:1] == ["build"] and "pqvcs-build-firewall" in args:
                debug_dir = Path(os.environ["CARGO_TARGET_DIR"]) / "debug"
                debug_dir.mkdir(parents=True, exist_ok=True)
                if os.name == "nt":
                    import shutil
                    fw_path = debug_dir / "pqvcs-build-firewall.exe"
                    true_exe = shutil.which("true")
                    if not true_exe:
                        git_exe = shutil.which("git")
                        if git_exe:
                            cand = Path(git_exe).resolve().parents[1] / "usr" / "bin" / "true.exe"
                            if cand.is_file():
                                true_exe = str(cand)
                    if true_exe:
                        shutil.copy2(true_exe, fw_path)
                    else:
                        fw_path.write_bytes(b"")
                else:
                    fw_path = debug_dir / "pqvcs-build-firewall"
                    fw_path.write_text("#!/bin/sh\\nexit 0\\n", encoding="utf-8")
                    fw_path.chmod(0o755)
                raise SystemExit(0)

            if args and args[0] == "nextest":
                print("1 passed")
            raise SystemExit(0)
            """
        )
        _write_stub_binary(bin_dir, "cargo", cargo_stub)
        _write_stub_binary(bin_dir, "cargo-nextest", "raise SystemExit(0)\n")

        def run_worker(
            manifest_content: str | None = None,
            needs_deps: str | None = None,
            skip_naming_guard: str | None = None,
        ) -> tuple[subprocess.CompletedProcess[str], list[list[str]]]:
            if log_path.exists():
                log_path.unlink()
            env = os.environ.copy()
            env["PATH"] = str(bin_dir) + os.pathsep + env.get("PATH", "")
            env["STUB_CARGO_LOG"] = str(log_path)
            env["CARGO_TARGET_DIR"] = str(self.tmp_root / "worker_target")
            env["RUSTC_WRAPPER"] = ""
            env.pop("CI", None)
            env.pop("ORD_WORKER_CHANGED_FILES_FILE", None)
            env.pop("ORD_WORKER_NEEDS_DEPS", None)
            env.pop("ORD_WORKER_SKIP_NAMING_GUARD", None)
            if manifest_content is not None:
                manifest_file = self.tmp_root / "ps1-changed-files.txt"
                manifest_file.write_text(manifest_content, encoding="utf-8")
                env["ORD_WORKER_CHANGED_FILES_FILE"] = str(manifest_file)
            if needs_deps is not None:
                env["ORD_WORKER_NEEDS_DEPS"] = needs_deps
            if skip_naming_guard is not None:
                env["ORD_WORKER_SKIP_NAMING_GUARD"] = skip_naming_guard
            proc = subprocess.run(
                [
                    "pwsh",
                    "-NoProfile",
                    "-File",
                    str(CHECK_PS1),
                    "-Worker",
                    "--package",
                    "pqvcs-server-ops",
                ],
                cwd=ROOT,
                env=env,
                capture_output=True,
                text=True,
            )
            invocations = (
                [
                    json.loads(line)
                    for line in log_path.read_text(encoding="utf-8").splitlines()
                    if line.strip()
                ]
                if log_path.exists()
                else []
            )
            return proc, invocations

        # 1. Scoped single-crate edit outside secondary closures.
        proc, calls = run_worker("crates/pqvcs-server-ops/src/lib.rs\n", needs_deps="0")
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        self.assertFalse(any("pqvcs-build-firewall" in c for c in calls), calls)
        self.assertTrue(
            any(
                c[:8]
                == [
                    "clippy",
                    "--locked",
                    "-p",
                    "pqvcs-server-ops",
                    "--lib",
                    "--bins",
                    "--tests",
                    "--examples",
                ]
                for c in calls
            ),
            calls,
        )
        self.assertFalse(any("fault-injection" in c for c in calls), calls)
        self.assertFalse(any("--no-default-features" in c for c in calls), calls)

        # 2. Edit in pqvcs-kernel triggers both secondary Clippy passes (narrowed 3-crate Pass 3).
        proc, calls = run_worker("crates/pqvcs-kernel/src/lib.rs\n", needs_deps="0")
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        self.assertTrue(any("fault-injection" in c for c in calls), calls)
        no_default_calls = [c for c in calls if "--no-default-features" in c]
        self.assertEqual(len(no_default_calls), 1, calls)
        self.assertNotIn("pqvcs-cli", no_default_calls[0])
        self.assertIn("pqvcs-kernel", no_default_calls[0])
        self.assertIn("pqvcs-sign", no_default_calls[0])
        self.assertIn("pqvcs-keystore", no_default_calls[0])

        # 2b. Edit confined to pqvcs-cli skips Pass 3 Clippy while still running fault-injection.
        proc, calls = run_worker("crates/pqvcs-cli/src/main.rs\n", needs_deps="0")
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        self.assertTrue(any("fault-injection" in c for c in calls), calls)
        self.assertFalse(any("--no-default-features" in c for c in calls), calls)

        # 3. Deleted file succeeds without file-not-found errors.
        proc, calls = run_worker("crates/pqvcs-server-ops/src/deleted_file.rs\n", needs_deps="0")
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        self.assertIn("static checks (skipped; no existing changed files)", proc.stdout)

        # 4. Fail-closed on Cargo.toml runs firewall + all three Clippy passes.
        proc, calls = run_worker("Cargo.toml\n", needs_deps="0")
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        self.assertTrue(any("pqvcs-build-firewall" in c for c in calls), calls)
        self.assertTrue(any("--workspace" in c and c[0] == "clippy" for c in calls), calls)
        self.assertTrue(any("fault-injection" in c for c in calls), calls)
        self.assertTrue(any("--no-default-features" in c for c in calls), calls)

        # 5. ORD_WORKER_SKIP_NAMING_GUARD=1 skips scripts/naming-guard.py while still passing.
        proc, _ = run_worker("crates/pqvcs-server-ops/src/lib.rs\n", needs_deps="0", skip_naming_guard="1")
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        self.assertIn("legacy naming guard (skipped; already verified by pre-push)", proc.stdout)
