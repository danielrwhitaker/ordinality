#!/usr/bin/env python3
"""Contract tests for the M7-0.3 offline isolation runner."""

from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import time
import unittest
import unittest.mock
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
RUNNER_PATH = REPO / "scripts" / "m7-offline.py"
DOC_PATH = REPO / "docs" / "m7" / "offline-isolation.md"

from docs.m5 import demo_contract
from docs.m6 import local_baseline
from scripts import m7_offline


def powershell_quote(value: str) -> str:
    return "'" + value.replace("'", "''") + "'"


class FakeEndpoint:
    outside_reachable = True

    def child_connected(self) -> bool:
        return False


class FakeAppContainerEndpoint:
    token = "m7-test"

    def __init__(self, tcp_hits=(), udp_hits=()) -> None:
        self.tcp_hits = set(tcp_hits)
        self.udp_hits = set(udp_hits)

    def appcontainer_controls_ready(self) -> bool:
        return True

    def saw_tcp(self, payload: str) -> bool:
        return payload in self.tcp_hits

    def saw_udp(self, payload: str) -> bool:
        return payload in self.udp_hits


def passing_appcontainer_payload() -> dict:
    return {
        "args": m7_offline.PROBE_ARGS,
        "tcp_primary_connected": False,
        "udp_primary_send_completed": True,
        "tcp_loopback_connected": False,
        "udp_loopback_send_completed": True,
        "input_read_only": True,
        "output_writable": True,
        "spaced_input_path": True,
        "spaced_job_path": True,
        "descendant_payload_present": True,
        "descendant_tcp_primary_connected": False,
        "descendant_udp_primary_send_completed": True,
        "descendant_tcp_loopback_connected": False,
        "descendant_udp_loopback_send_completed": True,
    }


def passing_guest_result() -> dict:
    return {
        "ok": True,
        "isolation": {
            "network_adapter_count": 0,
            "endpoint_direct_connected": False,
            "endpoint_descendant_connected": False,
            "input_read_only": True,
        },
        "child": {"exit_code": m7_offline.PROBE_EXIT},
    }


def probe_stdout() -> bytes:
    payload = {
        "args": m7_offline.PROBE_ARGS,
        "direct_connected": False,
        "descendant_connected": False,
    }
    return (json.dumps(payload) + "\n").encode("utf-8")


class StaticContractTests(unittest.TestCase):
    def test_runner_and_documentation_are_lf_text(self) -> None:
        for path in (RUNNER_PATH, DOC_PATH, Path(__file__)):
            data = path.read_bytes()
            self.assertNotIn(b"\r\n", data, path.as_posix())
            self.assertTrue(data.endswith(b"\n"), path.as_posix())

    def test_runner_is_valid_python(self) -> None:
        compile(RUNNER_PATH.read_text(encoding="utf-8"), str(RUNNER_PATH), "exec")

    def test_embedded_powershell_is_valid_python_string_content(self) -> None:
        for text in (
            m7_offline.GUEST_RUNNER_PS1,
            m7_offline.NETWORK_PROBE_PS1,
            m7_offline.ARGV_PROBE_PS1,
            m7_offline.APPCONTAINER_PROBE_PS1,
            m7_offline.APPCONTAINER_NETWORK_PROBE_PS1,
        ):
            self.assertIn("$", text)
            self.assertNotIn("\r\n", text)

    def test_sandbox_configuration_removes_network_and_makes_input_read_only(self) -> None:
        config = m7_offline.build_wsb_config(Path("C:/host-input"), Path("C:/host-output"))
        self.assertIn("<Networking>Disable</Networking>", config)
        self.assertIn("<SandboxFolder>C:\\m7-offline-input</SandboxFolder>", config)
        self.assertIn("<ReadOnly>true</ReadOnly>", config)
        self.assertIn("<SandboxFolder>C:\\m7-offline-output</SandboxFolder>", config)
        self.assertIn("<ReadOnly>false</ReadOnly>", config)
        self.assertIn("<ClipboardRedirection>Disable</ClipboardRedirection>", config)
        self.assertIn("<PrinterRedirection>Disable</PrinterRedirection>", config)
        self.assertNotIn("<Networking>Enable</Networking>", config)

    def test_documented_contract_names_required_controls(self) -> None:
        text = DOC_PATH.read_text(encoding="utf-8")
        for required in (
            "scripts/m7-offline.py",
            "probe",
            "run",
            "Windows Sandbox",
            "<Networking>Disable</Networking>",
            "without a network adapter",
            "read-only",
            "descendant process",
            "exit status of 17",
            "pass-through",
            "no bare-process fallback",
            "Containers-DisposableClientVM",
            "Windows AppContainer",
            "zero network capabilities",
            "UDP",
            "loopback",
            "ORD_M7_OFFLINE_BACKEND",
            "ORD_M7_OFFLINE_PROBE_RECEIPT",
            "ORD_M7_OFFLINE_PROBE_NONCE",
            "--receipt-out",
            "ORD_M6_OFFLINE_RUNNER",
            "ERR_M7_OFFLINE_*",
        ):
            self.assertIn(required, text)

    def test_linux_backend_uses_mount_namespace_read_only_bootstrap(self) -> None:
        text = (REPO / "scripts" / "m7_offline.py").read_text(encoding="utf-8")
        self.assertIn('"--user", "--map-root-user", "--net", "--mount"', text)
        self.assertIn('"--net", "--mount"', text)
        self.assertIn('mount(["--make-rprivate", "/"])', text)
        self.assertIn('mount(["--bind", root, root])', text)
        self.assertIn('mount(["-o", "remount,bind,ro", root])', text)
        self.assertIn("os.chdir(root)", text)
        self.assertIn("os.setuid(drop_uid)", text)

    def test_no_environment_only_fallback_label_is_present(self) -> None:
        text = (REPO / "scripts" / "m7_offline.py").read_text(encoding="utf-8")
        self.assertNotIn("process-environment-only", text)
        self.assertIn("never falls back", text)


class ProbeValidationTests(unittest.TestCase):
    def test_valid_guest_probe_result_is_accepted(self) -> None:
        checks = m7_offline.validate_windows_probe(passing_guest_result(), probe_stdout(), FakeEndpoint())
        self.assertTrue(all(checks.values()), checks)
        self.assertEqual(
            set(checks),
            {
                "endpoint_reachable_outside",
                "endpoint_unreachable_inside",
                "child_network_denied",
                "descendant_network_denied",
                "no_network_adapter",
                "read_only_inputs",
                "argument_fidelity",
                "exit_propagation",
                "stdout_propagation",
            },
        )

    def test_pass_through_network_result_fails_probe(self) -> None:
        payload = {
            "args": m7_offline.PROBE_ARGS,
            "direct_connected": True,
            "descendant_connected": False,
        }
        stdout = (json.dumps(payload) + "\n").encode("utf-8")
        checks = m7_offline.validate_windows_probe(passing_guest_result(), stdout, FakeEndpoint())
        self.assertFalse(checks["child_network_denied"])
        self.assertFalse(checks["endpoint_unreachable_inside"])
        self.assertFalse(all(checks.values()))

    def test_descendant_network_result_fails_probe(self) -> None:
        payload = {
            "args": m7_offline.PROBE_ARGS,
            "direct_connected": False,
            "descendant_connected": True,
        }
        stdout = (json.dumps(payload) + "\n").encode("utf-8")
        checks = m7_offline.validate_windows_probe(passing_guest_result(), stdout, FakeEndpoint())
        self.assertFalse(checks["descendant_network_denied"])
        self.assertFalse(all(checks.values()))

    def test_network_adapter_result_fails_probe(self) -> None:
        result = passing_guest_result()
        result["isolation"]["network_adapter_count"] = 1
        checks = m7_offline.validate_windows_probe(result, probe_stdout(), FakeEndpoint())
        self.assertFalse(checks["no_network_adapter"])
        self.assertFalse(all(checks.values()))

    def test_writable_input_result_fails_probe(self) -> None:
        result = passing_guest_result()
        result["isolation"]["input_read_only"] = False
        checks = m7_offline.validate_windows_probe(result, probe_stdout(), FakeEndpoint())
        self.assertFalse(checks["read_only_inputs"])
        self.assertFalse(all(checks.values()))

    def test_wrong_arguments_or_exit_fail_probe(self) -> None:
        wrong_stdout = (json.dumps({"args": ["wrong"]}) + "\n").encode("utf-8")
        checks = m7_offline.validate_windows_probe(passing_guest_result(), wrong_stdout, FakeEndpoint())
        self.assertFalse(checks["argument_fidelity"])
        result = passing_guest_result()
        result["child"]["exit_code"] = 0
        checks = m7_offline.validate_windows_probe(result, probe_stdout(), FakeEndpoint())
        self.assertFalse(checks["exit_propagation"])

    def validate_appcontainer(self, payload=None, endpoint=None, exit_code=m7_offline.PROBE_EXIT) -> dict:
        payload = passing_appcontainer_payload() if payload is None else payload
        endpoint = FakeAppContainerEndpoint() if endpoint is None else endpoint
        return m7_offline.validate_appcontainer_probe(payload, b"{}\n", endpoint, exit_code)

    def test_valid_appcontainer_probe_is_accepted(self) -> None:
        checks = self.validate_appcontainer()
        self.assertTrue(all(checks.values()), checks)
        for required in (
            "child_udp_primary_denied",
            "child_udp_loopback_denied",
            "child_tcp_loopback_denied",
            "descendant_zero_network_inherited",
            "output_writable",
            "spaced_paths",
        ):
            self.assertIn(required, checks)

    def test_appcontainer_udp_hit_fails_probe(self) -> None:
        token = m7_offline.appcontainer_probe_token(FakeAppContainerEndpoint(), "direct", "udp-primary")
        checks = self.validate_appcontainer(endpoint=FakeAppContainerEndpoint(udp_hits={token}))
        self.assertFalse(checks["child_udp_primary_denied"])
        self.assertFalse(checks["endpoint_unreachable_inside"])

    def test_appcontainer_pass_through_probe_fails(self) -> None:
        payload = passing_appcontainer_payload()
        payload["tcp_primary_connected"] = True
        checks = self.validate_appcontainer(payload)
        self.assertFalse(checks["child_tcp_primary_denied"])
        self.assertFalse(checks["child_network_denied"])
        self.assertFalse(checks["endpoint_unreachable_inside"])
        self.assertFalse(all(checks.values()))

    def test_appcontainer_loopback_hit_fails_probe(self) -> None:
        token = m7_offline.appcontainer_probe_token(FakeAppContainerEndpoint(), "direct", "tcp-loopback")
        checks = self.validate_appcontainer(endpoint=FakeAppContainerEndpoint(tcp_hits={token}))
        self.assertFalse(checks["loopback_network_denied"])
        self.assertFalse(checks["endpoint_unreachable_inside"])

    def test_appcontainer_missing_or_connected_descendant_fails_probe(self) -> None:
        payload = passing_appcontainer_payload()
        payload["descendant_payload_present"] = False
        checks = self.validate_appcontainer(payload)
        self.assertFalse(checks["descendant_zero_network_inherited"])
        payload = passing_appcontainer_payload()
        payload["descendant_tcp_primary_connected"] = True
        checks = self.validate_appcontainer(payload)
        self.assertFalse(checks["descendant_network_denied"])

    def test_appcontainer_acl_and_process_constants_are_zero_capability_contract(self) -> None:
        self.assertEqual(m7_offline.PROC_THREAD_ATTRIBUTE_SECURITY_CAPABILITIES, 0x20009)
        self.assertNotEqual(m7_offline.APPCONTAINER_WRITE_DENY & m7_offline.FILE_GENERIC_WRITE, 0)
        self.assertNotEqual(m7_offline.APPCONTAINER_READ_EXECUTE & m7_offline.FILE_GENERIC_EXECUTE, 0)

    def test_appcontainer_probes_avoid_powershell_module_cmdlets(self) -> None:
        for name, script in (
            ("APPCONTAINER_PROBE_PS1", m7_offline.APPCONTAINER_PROBE_PS1),
            ("APPCONTAINER_NETWORK_PROBE_PS1", m7_offline.APPCONTAINER_NETWORK_PROBE_PS1),
        ):
            for cmdlet in (
                "ConvertTo-Json",
                "ConvertFrom-Json",
                "Start-Process",
                "Join-Path",
                "Test-Path",
                "Remove-Item",
                "Write-Output",
                "New-Object",
            ):
                with self.subTest(script=name, cmdlet=cmdlet):
                    self.assertNotIn(cmdlet, script)


class HarnessPropagationTests(unittest.TestCase):
    def test_m5_and_m6_harnesses_label_and_prepend_m7_runner(self) -> None:
        runner = 'python "C:\\tools\\m7-offline.py" run'
        command = ["C:\\replay\\ord.exe", "proof", "verify", "proof.ocp", "--json"]
        m5 = demo_contract.ProductionDriver(Path("."), sys.executable, {}, runner)
        m6 = local_baseline.BaselineDriver(Path("."), sys.executable, {}, runner)
        for driver in (m5, m6):
            actual = driver.offline_command(command)
            self.assertEqual(driver.offline_isolation, "m7-offline-runner")
            self.assertEqual(actual[:3], ["python", "C:\\tools\\m7-offline.py", "run"])
            self.assertEqual(actual[3:], command)

    def test_rust_integration_paths_use_shared_isolation_helper(self) -> None:
        export = (REPO / "crates/pqvcs-server-sim/tests/integration/m6_export.rs").read_text(encoding="utf-8")
        journey = (REPO / "crates/pqvcs-server-sim/tests/integration/m6_journey.rs").read_text(encoding="utf-8")
        pilot = (REPO / "crates/pqvcs-server-sim/tests/integration/m6_pilot.rs").read_text(encoding="utf-8")
        self.assertIn("ORD_M6_OFFLINE_RUNNER", export)
        self.assertIn("ORD_M5_OFFLINE_RUNNER", export)
        self.assertIn("ERR_M6_OFFLINE_ISOLATION_UNAVAILABLE", export)
        self.assertIn("verify_in_isolated", export)
        self.assertIn("--offline-runner", journey)
        self.assertIn("offline_runner_setting", journey)
        self.assertIn("verify_in_isolated(directory, object_root, signers)", pilot)
        self.assertNotIn('"process-environment-only-no-network-namespace".to_owned', pilot)

    def test_base_env_preserves_offline_isolation_controls(self) -> None:
        overrides = {
            "ORD_M7_OFFLINE_BACKEND": "auto",
            "ORD_M7_OFFLINE_SUDO": "1",
            "ORD_M7_OFFLINE_PROBE_RECEIPT": "/tmp/ord-m7-probe-receipt.json",
            "ORD_M7_OFFLINE_PROBE_NONCE": "shard-nonce-123",
            "GITHUB_ACTIONS": "true",
        }
        with tempfile.TemporaryDirectory() as temp_name, unittest.mock.patch.dict(os.environ, overrides, clear=False):
            root = Path(temp_name)
            for label, env in (
                ("m5", demo_contract.base_env(root)),
                ("m6", local_baseline.base_env(root)),
            ):
                with self.subTest(harness=label):
                    for key, value in overrides.items():
                        self.assertEqual(env.get(key), value)


class WindowsStagingTests(unittest.TestCase):
    def test_absolute_argument_inside_working_directory_is_translated(self) -> None:
        self.assertEqual(
            m7_offline.translate_windows_argument(r"C:\Replay\proof.ocp", r"C:\Replay"),
            "proof.ocp",
        )
        self.assertEqual(
            m7_offline.translate_windows_argument(r"C:\Replay\nested\proof.ocp", r"C:\Replay"),
            r"nested\proof.ocp",
        )

    def test_absolute_argument_outside_working_directory_fails_closed(self) -> None:
        with self.assertRaises(m7_offline.RunnerFailure) as raised:
            m7_offline.translate_windows_argument(r"C:\Other\proof.ocp", r"C:\Replay")
        self.assertEqual(raised.exception.code, m7_offline.ERR_INPUT)

    def test_windows_short_path_and_extended_prefix_are_canonicalized(self) -> None:
        long_root = r"C:\Users\runner\AppData\Local\Temp\ord-m6-baseline\verifier-only"
        short_arg = r"C:\Users\runner\AppData\Local\Temp\ORD-M6~1\VERIFI~1\copied-proof.ocp"
        long_arg = long_root + r"\copied-proof.ocp"
        extended_arg = "\\\\?\\" + long_arg
        aliases = {
            short_arg: long_arg,
            extended_arg: "\\\\?\\" + long_arg,
            long_root: long_root,
        }
        with (
            unittest.mock.patch.object(m7_offline.os, "name", "nt"),
            unittest.mock.patch.object(m7_offline.os.path, "realpath", side_effect=lambda p: aliases.get(p, p)),
        ):
            self.assertEqual(
                m7_offline.translate_windows_argument(short_arg, long_root),
                "copied-proof.ocp",
            )
            self.assertEqual(
                m7_offline.translate_windows_argument(extended_arg, long_root),
                "copied-proof.ocp",
            )

    def test_windows_run_preflight_failure_surfaces_diagnostic_details(self) -> None:
        fake_result = {
            "ok": False,
            "error": m7_offline.ERR_PROBE,
            "isolation": {
                "probe_exit_code": 1,
                "descendant_payload_present": False,
                "descendant_start_error": "access denied",
                "descendant_exit_code": None,
                "checks": {
                    "read_only_inputs": True,
                    "descendant_network_denied": False,
                },
            },
        }
        fake_stderr = ("x" * 350 + "tail-probe-error").encode("utf-8")

        class FakeEndpoint:
            def __enter__(self) -> "FakeEndpoint":
                return self

            def __exit__(self, *args: object) -> None:
                return None

        with (
            unittest.mock.patch.object(m7_offline, "windows_backend_order", return_value=["appcontainer"]),
            unittest.mock.patch.object(m7_offline, "HarnessEndpoint", return_value=FakeEndpoint()),
            unittest.mock.patch.object(m7_offline, "endpoint_ready_for_backend", return_value=True),
            unittest.mock.patch.object(
                m7_offline,
                "run_windows_backend_job",
                return_value=(fake_result, b"", fake_stderr, "windows-appcontainer"),
            ),
            self.assertRaises(m7_offline.RunnerFailure) as raised,
        ):
            m7_offline.windows_run(["ord.exe", "proof", "verify"], 60)
        error = raised.exception
        self.assertEqual(error.code, m7_offline.ERR_PROBE)
        self.assertEqual(error.field, "run.isolation")
        self.assertIn("descendant_network_denied", error.message)
        self.assertNotIn('"read_only_inputs"', error.message)
        self.assertIn('"descendant_start_error": "access denied"', error.message)
        self.assertIn('"descendant_exit_code": null', error.message)
        self.assertIn('"probe_exit_code": 1', error.message)
        self.assertIn("tail-probe-error", error.message)
        self.assertLess(error.message.count("x"), 300)
        self.assertIsNotNone(error.hint)
        self.assertIn('"descendant_payload_present": false', error.hint or "")

    def test_windows_symlink_escape_outside_working_directory_fails_closed(self) -> None:
        long_root = r"C:\Users\runner\AppData\Local\Temp\ord-m6-baseline\verifier-only"
        link_arg = long_root + r"\escape.ocp"
        outside_target = r"C:\Users\runner\secret.ocp"
        aliases = {
            link_arg: outside_target,
            long_root: long_root,
        }
        with (
            unittest.mock.patch.object(m7_offline.os, "name", "nt"),
            unittest.mock.patch.object(m7_offline.os.path, "realpath", side_effect=lambda p: aliases.get(p, p)),
            self.assertRaises(m7_offline.RunnerFailure) as raised,
        ):
            m7_offline.translate_windows_argument(link_arg, long_root)
        self.assertEqual(raised.exception.code, m7_offline.ERR_INPUT)

    def test_copy_readonly_worktree_rejects_symlinks(self) -> None:
        with tempfile.TemporaryDirectory() as source_name, tempfile.TemporaryDirectory() as parent_name:
            source = Path(source_name)
            target = Path(parent_name) / "copy"
            target.mkdir()
            real = source / "real.txt"
            real.write_text("data", encoding="utf-8")
            link = source / "link.txt"
            try:
                link.symlink_to(real)
            except (OSError, NotImplementedError):
                self.skipTest("symlink creation is unavailable")
            with self.assertRaises(m7_offline.RunnerFailure) as raised:
                m7_offline.copy_readonly_worktree(source, target)
            self.assertEqual(raised.exception.code, m7_offline.ERR_INPUT)

    @unittest.skipUnless(os.name == "nt", "Windows PowerShell is required")
    def test_guest_process_argument_quoting_preserves_probe_arguments(self) -> None:
        powershell = shutil.which("powershell.exe") or shutil.which("powershell")
        if not powershell:
            self.skipTest("Windows PowerShell is unavailable")
        match = re.search(
            r"function Quote-ProcessArgument \{.*?\n\}\n\nfunction Join-ProcessArguments \{.*?\n\}\n",
            m7_offline.GUEST_RUNNER_PS1,
            re.S,
        )
        self.assertIsNotNone(match)
        with tempfile.TemporaryDirectory(prefix="ord-m7-quote-") as temp_name:
            temp = Path(temp_name)
            argv_probe = temp / "argv-probe.ps1"
            stdout_path = temp / "child.out"
            stderr_path = temp / "child.err"
            harness_path = temp / "quote-test.ps1"
            argv_probe_source = m7_offline.ARGV_PROBE_PS1.split("$job =", 1)[0] + (
                "\n$payload = [ordered]@{ count = $ProbeArgs.Count; args = @($ProbeArgs) }\n"
                "$payload | ConvertTo-Json -Compress | Write-Output\nexit 17\n"
            )
            argv_probe.write_text(argv_probe_source, encoding="utf-8", newline="\n")
            args_literal = ",".join(
                [
                    "'-NoProfile'",
                    "'-NonInteractive'",
                    "'-File'",
                    powershell_quote(str(argv_probe)),
                    *[powershell_quote(arg) for arg in m7_offline.PROBE_ARGS],
                ]
            )
            harness = (
                match.group(0)
                + "\n$argsToPass=@("
                + args_literal
                + ")\n$line=Join-ProcessArguments -Arguments $argsToPass\n"
                + "$p=Start-Process -FilePath "
                + powershell_quote(powershell)
                + " -ArgumentList $line -Wait -PassThru -NoNewWindow"
                + " -RedirectStandardOutput "
                + powershell_quote(str(stdout_path))
                + " -RedirectStandardError "
                + powershell_quote(str(stderr_path))
                + "\nWrite-Output \"EXIT=$($p.ExitCode)\"\n"
            )
            harness_path.write_text(harness, encoding="utf-8", newline="\n")
            proc = subprocess.run(
                [powershell, "-NoProfile", "-NonInteractive", "-File", str(harness_path)],
                capture_output=True,
                timeout=30,
            )
            self.assertEqual(proc.returncode, 0, proc.stderr.decode("utf-8", "replace"))
            self.assertIn("EXIT=17", proc.stdout.decode("utf-8", "replace"))
            payload = json.loads(m7_offline.decode_redirected_output(stdout_path.read_bytes()).strip())
            self.assertEqual(payload["args"], m7_offline.PROBE_ARGS)
            for redirected in (stdout_path, stderr_path):
                for _ in range(30):
                    try:
                        with redirected.open("ab"):
                            pass
                        break
                    except PermissionError:
                        time.sleep(0.1)

    @unittest.skipUnless(os.name == "nt", "Windows is required")
    def test_forced_missing_backend_fails_closed_with_json(self) -> None:
        env = dict(os.environ)
        env["ORD_M7_OFFLINE_BACKEND"] = "unavailable"
        proc = subprocess.run(
            [sys.executable, str(RUNNER_PATH), "probe"],
            env=env,
            capture_output=True,
            timeout=15,
        )
        self.assertEqual(proc.returncode, 2)
        payload = json.loads(proc.stdout.decode("utf-8"))
        self.assertFalse(payload["ok"])
        self.assertEqual(payload["code"], "ERR_M7_OFFLINE_ISOLATION_UNAVAILABLE")

    @unittest.skipUnless(os.name == "nt", "Windows PowerShell is required")
    def test_embedded_powershell_has_no_syntax_errors(self) -> None:
        powershell = shutil.which("powershell.exe") or shutil.which("powershell") or shutil.which("pwsh.exe") or shutil.which("pwsh")
        if not powershell:
            self.skipTest("PowerShell is unavailable")
        with tempfile.TemporaryDirectory(prefix="ord-m7-psparse-") as temp_name:
            temp = Path(temp_name)
            scripts = {
                "guest.ps1": m7_offline.GUEST_RUNNER_PS1,
                "network.ps1": m7_offline.NETWORK_PROBE_PS1,
                "argv.ps1": m7_offline.ARGV_PROBE_PS1,
                "appcontainer.ps1": m7_offline.APPCONTAINER_PROBE_PS1,
                "appcontainer-network.ps1": m7_offline.APPCONTAINER_NETWORK_PROBE_PS1,
            }
            paths = []
            for name, text in scripts.items():
                path = temp / name
                path.write_text(text, encoding="utf-8", newline="\n")
                paths.append(path)
            literals = ",".join(powershell_quote(str(path)) for path in paths)
            parse_script = temp / "parse-all.ps1"
            parse_script.write_text(
                "$failed=$false\n"
                + "foreach($path in @("
                + literals
                + ")){ $e=$null; $t=[System.IO.File]::ReadAllText($path);"
                + " [void][System.Management.Automation.Language.Parser]::ParseInput($t,[ref]$null,[ref]$e);"
                + " if($e){ $failed=$true; Write-Error \"syntax error in $path\" } }\n"
                + "if($failed){ exit 1 }\n",
                encoding="utf-8",
                newline="\n",
            )
            proc = subprocess.run(
                [powershell, "-NoProfile", "-NonInteractive", "-File", str(parse_script)],
                capture_output=True,
                timeout=30,
            )
            self.assertEqual(proc.returncode, 0, proc.stderr.decode("utf-8", "replace"))


class ProbeReceiptTests(unittest.TestCase):
    def passing_probe_payload(self, backend: str = "windows-appcontainer") -> dict:
        return {
            "schema": m7_offline.SCHEMA,
            "ok": True,
            "platform": sys.platform,
            "backend": backend,
            "checks": {
                "endpoint_reachable_outside": True,
                "endpoint_unreachable_inside": True,
                "read_only_inputs": True,
            },
            "probe_exit_code": m7_offline.PROBE_EXIT,
        }

    def test_write_and_validate_probe_receipt_roundtrip(self) -> None:
        with tempfile.TemporaryDirectory(prefix="ord-m7-receipt-") as temp_name:
            receipt_path = Path(temp_name) / "probe-receipt.json"
            written = m7_offline.write_probe_receipt(receipt_path, self.passing_probe_payload(), nonce="nonce-abc")
            self.assertTrue(receipt_path.is_file())
            self.assertEqual(written["schema"], m7_offline.RECEIPT_SCHEMA)
            self.assertEqual(written["backend"], "windows-appcontainer")
            self.assertEqual(written["host_identity"], m7_offline.current_host_identity())
            self.assertEqual(written["nonce"], "nonce-abc")

            validated = m7_offline.validate_probe_receipt(
                receipt_path,
                expected_backend="windows-appcontainer",
                expected_nonce="nonce-abc",
            )
            self.assertEqual(validated["nonce"], "nonce-abc")
            self.assertTrue(validated["ok"])

    def test_main_probe_writes_receipt_only_after_passing_probe(self) -> None:
        with tempfile.TemporaryDirectory(prefix="ord-m7-receipt-cli-") as temp_name:
            receipt_path = Path(temp_name) / "cli-receipt.json"
            payload = self.passing_probe_payload()
            probe_fn = "windows_probe" if os.name == "nt" else "linux_probe"
            with (
                unittest.mock.patch.object(m7_offline, probe_fn, return_value=payload),
                unittest.mock.patch.object(m7_offline, "write_json_stdout"),
                unittest.mock.patch.dict(os.environ, {"ORD_M7_OFFLINE_PROBE_NONCE": "shard-nonce-1"}, clear=False),
            ):
                rc = m7_offline.main(["probe", "--receipt-out", str(receipt_path)])
            self.assertEqual(rc, 0)
            saved = json.loads(receipt_path.read_text(encoding="utf-8"))
            self.assertEqual(saved["nonce"], "shard-nonce-1")
            self.assertEqual(saved["backend"], "windows-appcontainer")

            failed_receipt_path = Path(temp_name) / "failed-receipt.json"
            with (
                unittest.mock.patch.object(
                    m7_offline,
                    probe_fn,
                    side_effect=m7_offline.RunnerFailure(m7_offline.ERR_PROBE, "probe.checks", "probe failed"),
                ),
                unittest.mock.patch.object(m7_offline, "write_json_stdout"),
            ):
                rc = m7_offline.main(["probe", "--receipt-out", str(failed_receipt_path)])
            self.assertEqual(rc, 2)
            self.assertFalse(failed_receipt_path.exists())

    def test_tampered_or_mismatched_receipt_fails_closed(self) -> None:
        with tempfile.TemporaryDirectory(prefix="ord-m7-receipt-bad-") as temp_name:
            base = Path(temp_name)
            receipt_path = base / "receipt.json"
            m7_offline.write_probe_receipt(receipt_path, self.passing_probe_payload(), nonce="good-nonce")
            valid_data = json.loads(receipt_path.read_text(encoding="utf-8"))

            mutations = {
                "wrong_backend": {**valid_data, "backend": "windows-sandbox-wsb"},
                "wrong_host": {**valid_data, "host_identity": "other-host|other-user"},
                "wrong_nonce": {**valid_data, "nonce": "other-nonce"},
                "ok_false": {**valid_data, "ok": False},
                "failed_check": {**valid_data, "checks": {**valid_data["checks"], "read_only_inputs": False}},
                "empty_checks": {**valid_data, "checks": {}},
                "expired": {**valid_data, "created_at": time.time() - 7200, "ttl_seconds": 3600},
                "future": {**valid_data, "created_at": time.time() + 600, "ttl_seconds": 3600},
                "excessive_ttl": {**valid_data, "ttl_seconds": m7_offline.MAX_RECEIPT_TTL_SECONDS + 1},
                "wrong_schema": {**valid_data, "schema": "other/schema/v1"},
            }
            for label, mutated in mutations.items():
                with self.subTest(case=label):
                    mutated_path = base / f"{label}.json"
                    mutated_path.write_text(json.dumps(mutated) + "\n", encoding="utf-8")
                    with self.assertRaises(m7_offline.RunnerFailure) as raised:
                        m7_offline.validate_probe_receipt(
                            mutated_path,
                            expected_backend="windows-appcontainer",
                            expected_nonce="good-nonce",
                        )
                    self.assertEqual(raised.exception.code, m7_offline.ERR_PROBE)

            with self.subTest(case="missing_nonce_env"):
                with (
                    unittest.mock.patch.dict(
                        os.environ,
                        {"ORD_M7_OFFLINE_PROBE_RECEIPT": str(receipt_path), "ORD_M7_OFFLINE_PROBE_NONCE": ""},
                        clear=False,
                    ),
                    self.assertRaises(m7_offline.RunnerFailure) as raised,
                ):
                    m7_offline.resolve_appcontainer_probe_receipt()
                self.assertEqual(raised.exception.code, m7_offline.ERR_PROBE)

            with self.subTest(case="malformed_json"):
                bad_json = base / "bad.json"
                bad_json.write_text("{not-json", encoding="utf-8")
                with self.assertRaises(m7_offline.RunnerFailure) as raised:
                    m7_offline.validate_probe_receipt(
                        bad_json,
                        expected_backend="windows-appcontainer",
                        expected_nonce="good-nonce",
                    )
                self.assertEqual(raised.exception.code, m7_offline.ERR_PROBE)

            with self.subTest(case="missing_file"):
                with self.assertRaises(m7_offline.RunnerFailure) as raised:
                    m7_offline.validate_probe_receipt(
                        base / "does-not-exist.json",
                        expected_backend="windows-appcontainer",
                        expected_nonce="good-nonce",
                    )
                self.assertEqual(raised.exception.code, m7_offline.ERR_PROBE)

    def test_run_appcontainer_job_skips_preflight_only_with_valid_receipt(self) -> None:
        with tempfile.TemporaryDirectory(prefix="ord-m7-skip-preflight-") as temp_name:
            temp = Path(temp_name)
            receipt_path = temp / "receipt.json"
            m7_offline.write_probe_receipt(receipt_path, self.passing_probe_payload(), nonce="shard-nonce-ok")

            fake_stage = tempfile.TemporaryDirectory(prefix="ord-m7-fake-stage-")
            stage_root = Path(fake_stage.name)
            input_host = stage_root / "input"
            output_host = stage_root / "output"
            input_host.mkdir()
            output_host.mkdir()
            job = {
                "executable": r"C:\stage\bin\ord.exe",
                "arguments": ["proof", "verify", "change.ocp", "--json"],
                "cwd": str(input_host / "work"),
            }
            launched: list[tuple[str, list[str]]] = []
            isolation_entered = []

            class FakeIsolation:
                def __init__(self, inp: Path, out: Path) -> None:
                    self.profile = "fake-profile"
                    self.inp = inp
                    self.out = out

                def __enter__(self) -> "FakeIsolation":
                    isolation_entered.append((self.inp, self.out))
                    return self

                def __exit__(self, *args: object) -> None:
                    return None

            def fake_launch(profile: object, executable: str, arguments: list[str], cwd: str, stdout_path: Path, stderr_path: Path, timeout: int) -> int:
                del profile, cwd, timeout
                launched.append((executable, list(arguments)))
                stdout_path.write_bytes(b'{"verified":true}\n')
                stderr_path.write_bytes(b"")
                return 0

            with (
                unittest.mock.patch.dict(
                    os.environ,
                    {
                        "ORD_M7_OFFLINE_PROBE_RECEIPT": str(receipt_path),
                        "ORD_M7_OFFLINE_PROBE_NONCE": "shard-nonce-ok",
                    },
                    clear=False,
                ),
                unittest.mock.patch.object(
                    m7_offline,
                    "prepare_appcontainer_stage",
                    return_value=(fake_stage, input_host, output_host, input_host / "runner" / "job.json", job),
                ) as mock_stage,
                unittest.mock.patch.object(m7_offline, "AppContainerIsolation", FakeIsolation),
                unittest.mock.patch.object(m7_offline, "launch_appcontainer_process", side_effect=fake_launch),
                unittest.mock.patch.object(m7_offline, "windows_powershell_path", side_effect=AssertionError("powershell should not be invoked")),
            ):
                result, stdout, stderr, backend = m7_offline.run_appcontainer_job(
                    ["ord.exe", "proof", "verify", "change.ocp", "--json"],
                    endpoint=None,
                    timeout=60,
                    probe_job=False,
                )
            self.assertTrue(result["ok"])
            self.assertEqual(backend, "windows-appcontainer")
            self.assertEqual(result["child"]["exit_code"], 0)
            self.assertTrue(result["isolation"]["probe_receipt_verified"])
            self.assertEqual(stdout, b'{"verified":true}\n')
            self.assertEqual(stderr, b"")
            self.assertEqual(len(isolation_entered), 1)
            self.assertEqual(launched, [(r"C:\stage\bin\ord.exe", ["proof", "verify", "change.ocp", "--json"])])
            self.assertTrue(mock_stage.call_args.kwargs["skip_preflight"])

    def test_run_appcontainer_job_without_receipt_runs_full_powershell_preflight(self) -> None:
        fake_stage = tempfile.TemporaryDirectory(prefix="ord-m7-no-receipt-")
        stage_root = Path(fake_stage.name)
        input_host = stage_root / "input"
        output_host = stage_root / "output"
        input_host.mkdir()
        output_host.mkdir()
        job = {
            "executable": r"C:\stage\bin\ord.exe",
            "arguments": ["proof", "verify", "change.ocp", "--json"],
            "cwd": str(input_host / "work"),
        }
        launched: list[str] = []

        class FakeIsolation:
            def __init__(self, inp: Path, out: Path) -> None:
                del inp, out
                self.profile = "fake-profile"

            def __enter__(self) -> "FakeIsolation":
                return self

            def __exit__(self, *args: object) -> None:
                return None

        def fake_launch(profile: object, executable: str, arguments: list[str], cwd: str, stdout_path: Path, stderr_path: Path, timeout: int) -> int:
            del profile, arguments, cwd, timeout
            launched.append(executable)
            if executable.endswith("powershell.exe"):
                stdout_path.write_bytes(b"{}\n")
                stderr_path.write_bytes(b"preflight failed\n")
                return 1
            raise AssertionError("child executable must not run when preflight fails")

        env_clear = {
            "ORD_M7_OFFLINE_PROBE_RECEIPT": "",
            "ORD_M7_OFFLINE_PROBE_NONCE": "",
        }
        with (
            unittest.mock.patch.dict(os.environ, env_clear, clear=False),
            unittest.mock.patch.object(
                m7_offline,
                "prepare_appcontainer_stage",
                return_value=(fake_stage, input_host, output_host, input_host / "runner" / "job.json", job),
            ),
            unittest.mock.patch.object(m7_offline, "AppContainerIsolation", FakeIsolation),
            unittest.mock.patch.object(m7_offline, "windows_powershell_path", return_value=r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe"),
            unittest.mock.patch.object(m7_offline, "launch_appcontainer_process", side_effect=fake_launch),
        ):
            result, stdout, stderr, backend = m7_offline.run_appcontainer_job(
                ["ord.exe", "proof", "verify", "change.ocp", "--json"],
                endpoint=FakeAppContainerEndpoint(),
                timeout=60,
                probe_job=False,
            )
        self.assertFalse(result["ok"])
        self.assertEqual(result["error"], m7_offline.ERR_PROBE)
        self.assertEqual(backend, "windows-appcontainer")
        self.assertEqual(stdout, b"")
        self.assertIn(b"preflight failed", stderr)
        self.assertEqual(launched, [r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe"])

    def test_windows_run_with_tampered_receipt_fails_closed_before_launching_child(self) -> None:
        with tempfile.TemporaryDirectory(prefix="ord-m7-winrun-bad-") as temp_name:
            receipt_path = Path(temp_name) / "tampered.json"
            receipt_path.write_text('{"schema":"wrong","ok":true}\n', encoding="utf-8")
            with (
                unittest.mock.patch.dict(
                    os.environ,
                    {
                        "ORD_M7_OFFLINE_PROBE_RECEIPT": str(receipt_path),
                        "ORD_M7_OFFLINE_PROBE_NONCE": "nonce-1",
                    },
                    clear=False,
                ),
                unittest.mock.patch.object(m7_offline, "windows_backend_order", return_value=["appcontainer"]),
                unittest.mock.patch.object(m7_offline, "run_windows_backend_job", side_effect=AssertionError("must not launch child")),
                self.assertRaises(m7_offline.RunnerFailure) as raised,
            ):
                m7_offline.windows_run(["ord.exe", "proof", "verify"], 60)
            self.assertEqual(raised.exception.code, m7_offline.ERR_PROBE)
            self.assertEqual(raised.exception.field, "run.probe_receipt")

    def test_check_ps1_wires_shard_probe_receipt_and_cleanup(self) -> None:
        text = (REPO / "scripts" / "check.ps1").read_text(encoding="utf-8")
        self.assertIn("probe --receipt-out $offlineProbeReceiptPath", text)
        self.assertIn("$env:ORD_M7_OFFLINE_PROBE_RECEIPT", text)
        self.assertIn("$env:ORD_M7_OFFLINE_PROBE_NONCE", text)
        self.assertIn("Remove-Item -LiteralPath $offlineProbeReceiptPath", text)

    def test_probe_receipt_validates_under_sanitized_m5_and_m6_base_env(self) -> None:
        with tempfile.TemporaryDirectory(prefix="ord-m7-sanitized-env-") as temp_name:
            root = Path(temp_name)
            m5_root = root / "m5"
            m6_root = root / "m6"
            m5_root.mkdir()
            m6_root.mkdir()
            receipt_path = root / "shard-receipt.json"
            host_env = dict(os.environ)
            host_env.update(
                {
                    "COMPUTERNAME": "FV-AZ123-456",
                    "USERNAME": "runneradmin",
                    "USER": "runneradmin",
                    "ORD_M7_OFFLINE_PROBE_RECEIPT": str(receipt_path),
                    "ORD_M7_OFFLINE_PROBE_NONCE": "shard-nonce-sanitized",
                }
            )
            with unittest.mock.patch.dict(os.environ, host_env, clear=True):
                m7_offline.write_probe_receipt(receipt_path, self.passing_probe_payload())
                sanitized_envs = {
                    "m5": demo_contract.base_env(m5_root),
                    "m6": local_baseline.base_env(m6_root),
                }
            for label, sanitized in sanitized_envs.items():
                with self.subTest(harness=label):
                    self.assertNotIn("COMPUTERNAME", sanitized)
                    self.assertNotIn("USERNAME", sanitized)
                    with unittest.mock.patch.dict(os.environ, sanitized, clear=True):
                        validated = m7_offline.resolve_appcontainer_probe_receipt()
                    self.assertIsNotNone(validated)
                    assert validated is not None
                    self.assertEqual(validated["nonce"], "shard-nonce-sanitized")


@unittest.skipUnless(os.name == "nt", "Windows AppContainer requires Windows")
@unittest.skipUnless(os.environ.get("ORD_M7_LIVE_TEST") == "1", "set ORD_M7_LIVE_TEST=1 for live AppContainer tests")
class AppContainerLiveTests(unittest.TestCase):
    def live_env(self) -> dict[str, str]:
        env = dict(os.environ)
        env["ORD_M7_OFFLINE_BACKEND"] = "appcontainer"
        return env

    def test_live_appcontainer_probe_zero_network_and_descendants(self) -> None:
        proc = subprocess.run(
            [sys.executable, str(RUNNER_PATH), "probe"],
            env=self.live_env(),
            capture_output=True,
            timeout=60,
        )
        self.assertEqual(proc.returncode, 0, proc.stdout.decode("utf-8", "replace") + proc.stderr.decode("utf-8", "replace"))
        payload = json.loads(proc.stdout.decode("utf-8"))
        self.assertEqual(payload["backend"], "windows-appcontainer")
        self.assertEqual(payload["probe_exit_code"], 17)
        for check in (
            "child_tcp_primary_denied",
            "child_udp_primary_denied",
            "child_tcp_loopback_denied",
            "child_udp_loopback_denied",
            "descendant_zero_network_inherited",
            "read_only_inputs",
            "spaced_paths",
        ):
            self.assertTrue(payload["checks"][check], check)

    def test_live_appcontainer_run_propagates_child_output_and_exit(self) -> None:
        with tempfile.TemporaryDirectory(prefix="ord-m7-live-run-") as temp_name:
            proc = subprocess.run(
                [sys.executable, str(RUNNER_PATH), "run", "--", "cmd.exe", "/c", "echo", "m7-live-run"],
                cwd=temp_name,
                env=self.live_env(),
                capture_output=True,
                timeout=60,
            )
        self.assertEqual(proc.returncode, 0, proc.stdout.decode("utf-8", "replace") + proc.stderr.decode("utf-8", "replace"))
        self.assertIn("m7-live-run", proc.stdout.decode("utf-8", "replace"))


if __name__ == "__main__":
    unittest.main()
