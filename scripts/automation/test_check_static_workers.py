import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import textwrap
import unittest
from pathlib import Path

try:
    from scripts.automation.check_static_script_only_test import CheckShCiStaticScriptOnlyMixin
    from scripts.automation.check_static_workers_contract_test import CheckStaticWorkersContractMixin
    from scripts.automation.harness_helpers import write_stub_binary as _write_python_stub_binary
except ModuleNotFoundError:
    from check_static_script_only_test import CheckShCiStaticScriptOnlyMixin
    from check_static_workers_contract_test import CheckStaticWorkersContractMixin
    from harness_helpers import write_stub_binary as _write_python_stub_binary

ROOT = Path(__file__).resolve().parents[2]
CHECK_SH = ROOT / "scripts" / "check.sh"
CHECK_PS1 = ROOT / "scripts" / "check.ps1"


def _write_stub_binary(
    bin_dir: Path,
    name: str,
    python_body: str,
    posix_sh_body: str | None = None,
) -> None:
    if os.name != "nt" and posix_sh_body is not None:
        wrapper = bin_dir / name
        wrapper.write_text(f"#!/bin/sh\n{posix_sh_body}", encoding="utf-8")
        wrapper.chmod(0o755)
        return
    _write_python_stub_binary(bin_dir, name, python_body)


_POSIX_SH_JSON_ESCAPE = textwrap.dedent(
    """\
    json_escape() {
      _s="$1"
      _out=""
      while :; do
        case "$_s" in
          *\\\\*)
            _out="${_out}${_s%%\\\\*}\\\\\\\\"
            _s="${_s#*\\\\}"
            ;;
          *)
            _out="${_out}${_s}"
            break
            ;;
        esac
      done
      _s="$_out"
      _out=""
      while :; do
        case "$_s" in
          *\\"*)
            _out="${_out}${_s%%\\"*}\\\\\\""
            _s="${_s#*\\"}"
            ;;
          *)
            _out="${_out}${_s}"
            break
            ;;
        esac
      done
      _escaped="$_out"
    }

    has_arg() {
      _needle="$1"
      shift
      for _a in "$@"; do
        [ "$_a" = "$_needle" ] && return 0
      done
      return 1
    }

    args_json=""
    sep=""
    for arg in "$@"; do
      json_escape "$arg"
      args_json="${args_json}${sep}\\"${_escaped}\\""
      sep=", "
    done
    """
)


class CheckStaticWorkersContractTest(CheckStaticWorkersContractMixin, unittest.TestCase):
    pass


class CheckShCiStaticBehaviorTest(CheckShCiStaticScriptOnlyMixin, unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.tmp_root = Path(self.tmp.name)

    def _write_executable(self, path: Path, content: str) -> None:
        path.write_text(content, encoding="utf-8")
        path.chmod(0o755)

    def _init_check_sh_repo(self, name: str, with_aux_scripts: bool = False) -> Path:
        repo = self.tmp_root / name
        (repo / "scripts").mkdir(parents=True)
        (repo / ".config").mkdir(parents=True)
        (repo / "docs" / "m8").mkdir(parents=True)
        check_sh_copy = repo / "scripts" / "check.sh"
        shutil.copy2(CHECK_SH, check_sh_copy)
        check_sh_copy.chmod(0o755)
        shutil.copy2(ROOT / ".config" / "nextest-archive-bins.txt", repo / ".config" / "nextest-archive-bins.txt")
        (repo / "scripts" / "cargo-env.sh").write_text("restore_sparse_registry_config() { :; }\n", encoding="utf-8")
        if with_aux_scripts:
            (repo / "scripts" / "experiment-2").mkdir(parents=True)
            self._write_executable(repo / "scripts" / "experiment-2" / "selftest.sh", "#!/usr/bin/env bash\necho 'experiment2 ok'\n")
            self._write_executable(repo / "scripts" / "onramp-action-test.sh", "#!/usr/bin/env bash\necho \"onramp $1 ok\"\n")
            (repo / "docs" / "m8" / "test_stub.py").write_text("# stub static m8 suite\n", encoding="utf-8")
        return repo

    def _prepare_synthetic_repo(self) -> tuple[Path, Path, Path, Path]:
        repo = self._init_check_sh_repo("repo", with_aux_scripts=True)

        bin_dir = self.tmp_root / "bin"
        bin_dir.mkdir()
        target_dir = self.tmp_root / "target"
        py_log = self.tmp_root / "python-invocations.jsonl"

        cargo_stub = textwrap.dedent(
            """\
            import os
            import sys
            from pathlib import Path

            args = sys.argv[1:]
            target_dir = Path(os.environ["CARGO_TARGET_DIR"])
            debug_dir = target_dir / "debug"
            debug_dir.mkdir(parents=True, exist_ok=True)

            if args[:1] == ["build"] and "pqvcs-build-firewall" in args:
                fw = debug_dir / "pqvcs-build-firewall"
                fw.write_text("#!/bin/sh\\necho 'firewall ok'\\n", encoding="utf-8")
                fw.chmod(0o755)
                raise SystemExit(0)

            if args[:1] == ["build"] and "pqvcs-sign" in args:
                sign = debug_dir / "pqvcs-sign"
                sign.write_text("#!/bin/sh\\nexit 0\\n", encoding="utf-8")
                sign.chmod(0o755)
                raise SystemExit(0)

            if args[:1] == ["test"]:
                print("test result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out")
                raise SystemExit(0)

            raise SystemExit(0)
            """
        )

        python_stub = textwrap.dedent(
            """\
            import json
            import os
            import sys
            from pathlib import Path

            args = sys.argv[1:]
            log_file = Path(os.environ["STUB_PYTHON_LOG"])
            entry = {
                "args": args,
                "dont_write_bytecode": os.environ.get("PYTHONDONTWRITEBYTECODE", ""),
                "metadata_path": os.environ.get("ORD_CARGO_METADATA_PATH", ""),
                "parity_receipt": os.environ.get("ORD_FMT_PARITY_RECEIPT", ""),
                "parity_rc_path": os.environ.get("ORD_FMT_PARITY_RC_PATH", ""),
                "wildcard_receipt": os.environ.get("ORD_WILDCARD_REEXPORTS_RECEIPT", ""),
                "wildcard_rc_path": os.environ.get("ORD_WILDCARD_REEXPORTS_RC_PATH", ""),
                "python_imports_receipt": os.environ.get("ORD_PYTHON_IMPORTS_RECEIPT", ""),
                "python_imports_rc_path": os.environ.get("ORD_PYTHON_IMPORTS_RC_PATH", ""),
            }
            with log_file.open("a", encoding="utf-8") as handle:
                handle.write(json.dumps(entry) + "\\n")

            fail_substr = os.environ.get("STUB_FAIL_ARG_SUBSTR", "")
            joined = " ".join(args)
            if fail_substr and fail_substr in joined:
                print(f"simulated failure for: {joined}", file=sys.stderr)
                raise SystemExit(17)

            print(f"stub python ok: {joined}")
            raise SystemExit(0)
            """
        )

        cargo_sh_stub = textwrap.dedent(
            """\
            debug_dir="${CARGO_TARGET_DIR}/debug"
            mkdir -p "$debug_dir"
            if [ "${1:-}" = "build" ]; then
              for arg in "$@"; do
                if [ "$arg" = "pqvcs-build-firewall" ]; then
                  printf '#!/bin/sh\\necho '\\''firewall ok'\\''\\n' > "$debug_dir/pqvcs-build-firewall"
                  chmod 755 "$debug_dir/pqvcs-build-firewall"
                  exit 0
                fi
                if [ "$arg" = "pqvcs-sign" ]; then
                  printf '#!/bin/sh\\nexit 0\\n' > "$debug_dir/pqvcs-sign"
                  chmod 755 "$debug_dir/pqvcs-sign"
                  exit 0
                fi
              done
            fi
            if [ "${1:-}" = "test" ]; then
              printf 'test result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out\\n'
              exit 0
            fi
            exit 0
            """
        )

        python_sh_stub = _POSIX_SH_JSON_ESCAPE + textwrap.dedent(
            """\
            json_escape "${PYTHONDONTWRITEBYTECODE:-}"
            dwb="$_escaped"
            json_escape "${ORD_CARGO_METADATA_PATH:-}"
            meta="$_escaped"
            json_escape "${ORD_FMT_PARITY_RECEIPT:-}"
            receipt="$_escaped"
            json_escape "${ORD_FMT_PARITY_RC_PATH:-}"
            rc_path="$_escaped"
            json_escape "${ORD_WILDCARD_REEXPORTS_RECEIPT:-}"
            wc_receipt="$_escaped"
            json_escape "${ORD_WILDCARD_REEXPORTS_RC_PATH:-}"
            wc_rc_path="$_escaped"
            json_escape "${ORD_PYTHON_IMPORTS_RECEIPT:-}"
            py_receipt="$_escaped"
            json_escape "${ORD_PYTHON_IMPORTS_RC_PATH:-}"
            py_rc_path="$_escaped"

            line="{\\"args\\": [${args_json}], \\"dont_write_bytecode\\": \\"${dwb}\\", \\"metadata_path\\": \\"${meta}\\", \\"parity_receipt\\": \\"${receipt}\\", \\"parity_rc_path\\": \\"${rc_path}\\", \\"wildcard_receipt\\": \\"${wc_receipt}\\", \\"wildcard_rc_path\\": \\"${wc_rc_path}\\", \\"python_imports_receipt\\": \\"${py_receipt}\\", \\"python_imports_rc_path\\": \\"${py_rc_path}\\"}"
            printf '%s\\n' "$line" >> "$STUB_PYTHON_LOG"

            IFS=' '
            joined="$*"
            if [ -n "${STUB_FAIL_ARG_SUBSTR:-}" ]; then
              case "$joined" in
                *"$STUB_FAIL_ARG_SUBSTR"*)
                  printf 'simulated failure for: %s\\n' "$joined" >&2
                  exit 17
                  ;;
              esac
            fi
            printf 'stub python ok: %s\\n' "$joined"
            exit 0
            """
        )

        _write_stub_binary(bin_dir, "cargo", cargo_stub, posix_sh_body=cargo_sh_stub)
        _write_stub_binary(bin_dir, "python3", python_stub, posix_sh_body=python_sh_stub)
        return repo, bin_dir, target_dir, py_log

    @unittest.skipIf(os.name == "nt", "scripts/check.sh requires POSIX bash")
    def test_ci_static_skips_automation_tests_and_propagates_worker_failure_after_flush(self) -> None:
        repo, bin_dir, target_dir, py_log = self._prepare_synthetic_repo()

        def run_ci_static(fail_substr: str = "") -> subprocess.CompletedProcess[str]:
            if py_log.exists():
                py_log.unlink()
            env = os.environ.copy()
            env["PATH"] = f"{bin_dir}{os.pathsep}{env.get('PATH', '')}"
            env["CARGO_TARGET_DIR"] = str(target_dir)
            env["STUB_PYTHON_LOG"] = str(py_log)
            env["STUB_FAIL_ARG_SUBSTR"] = fail_substr
            env.pop("CI", None)
            return subprocess.run(
                ["bash", str(repo / "scripts" / "check.sh"), "--ci-static"],
                cwd=repo,
                env=env,
                capture_output=True,
                text=True,
            )

        ok_proc = run_ci_static()
        self.assertEqual(ok_proc.returncode, 0, ok_proc.stdout + ok_proc.stderr)
        self.assertIn("==> context doc and snapshot drift check", ok_proc.stdout)
        self.assertNotIn("==> automation and snapshot contract tests", ok_proc.stdout)
        self.assertNotIn("==> M8 lab harness unit tests", ok_proc.stdout)
        self.assertIn("Linux CI static checks passed.", ok_proc.stdout)

        records = [
            json.loads(line)
            for line in py_log.read_text(encoding="utf-8").splitlines()
            if line.strip()
        ]
        self.assertFalse(
            any("scripts/automation" in " ".join(r["args"]) and "unittest" in r["args"] for r in records),
            f"unexpected scripts/automation unittest run in --ci-static: {records}",
        )
        self.assertFalse(
            any("scripts/m8-lab" in " ".join(r["args"]) and "unittest" in r["args"] for r in records),
            f"unexpected scripts/m8-lab unittest run in --ci-static: {records}",
        )
        fmt_records = [r for r in records if r["args"][:1] == ["scripts/check_fmt.py"]]
        self.assertEqual(len(fmt_records), 1, fmt_records)
        self.assertIn("--verify-parity", fmt_records[0]["args"])
        self.assertIn("--parity-receipt", fmt_records[0]["args"])
        for script in ("scripts/check-wildcard-reexports.py", "scripts/check-python-imports.py"):
            matched = [r for r in records if r["args"][:1] == [script]]
            self.assertEqual(len(matched), 1, matched)
            self.assertIn("--receipt-path", matched[0]["args"])
        worker_b_records = [r for r in records if r["args"][:1] != ["scripts/check_fmt.py"]]
        self.assertTrue(worker_b_records)
        expected_suffixes = (
            ("metadata_path", "cargo-metadata.json"),
            ("parity_receipt", "fmt-parity.json"),
            ("parity_rc_path", "fmt.rc"),
            ("wildcard_receipt", "wildcard-reexports.json"),
            ("wildcard_rc_path", "wildcard_reexports.rc"),
            ("python_imports_receipt", "python-imports.json"),
            ("python_imports_rc_path", "python_imports.rc"),
        )
        for rec in worker_b_records:
            self.assertEqual(rec["dont_write_bytecode"], "1", f"expected PYTHONDONTWRITEBYTECODE=1: {rec}")
            for field, suffix in expected_suffixes:
                self.assertTrue(rec[field].endswith(suffix), f"expected {field} ending with {suffix}: {rec}")

        # Simulate a non-zero exit in a parallel Worker B step and verify all later
        # steps still flush deterministically before --ci-static exits non-zero.
        fail_proc = run_ci_static(fail_substr="docs/m7")
        self.assertEqual(fail_proc.returncode, 17, fail_proc.stdout + fail_proc.stderr)
        self.assertIn("FAILED: conformance suites (docs/m7)", fail_proc.stdout)
        self.assertIn("==> context doc and snapshot drift check", fail_proc.stdout)
        self.assertIn("==> experiment-2 harness self-test", fail_proc.stdout)
        self.assertIn("==> cargo deny check", fail_proc.stdout)
        self.assertNotIn("Linux CI static checks passed.", fail_proc.stdout)

    @unittest.skipIf(os.name == "nt", "scripts/check.sh requires POSIX bash")
    def test_ci_static_scopes_secondary_clippy_and_fails_closed(self) -> None:
        repo, bin_dir, target_dir, py_log = self._prepare_synthetic_repo()

        def run_sh(extra_args: list[str]) -> subprocess.CompletedProcess[str]:
            env = os.environ.copy()
            env["PATH"] = f"{bin_dir}{os.pathsep}{env.get('PATH', '')}"
            env["CARGO_TARGET_DIR"] = str(target_dir)
            env["STUB_PYTHON_LOG"] = str(py_log)
            env.pop("CI", None)
            return subprocess.run(["bash", str(repo / "scripts" / "check.sh"), "--ci-static", *extra_args], cwd=repo, env=env, capture_output=True, text=True)

        cases = (
            ("omitted_runs_both", [], True, True),
            ("both_false_skips_both", ["--scope-fault", "false", "--scope-no-default", "false"], False, False),
            ("fault_only", ["--scope-fault=true", "--scope-no-default=false"], True, False),
            ("no_default_only", ["--scope-fault=false", "--scope-no-default=true"], False, True),
            ("invalid_and_empty_fail_closed", ["--scope-fault", "bogus", "--scope-no-default", ""], True, True),
        )
        for label, extra_args, expect_fault, expect_no_default in cases:
            with self.subTest(case=label):
                proc = run_sh(extra_args)
                self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
                plain = re.sub(r"\x1b\[[0-9;]*m", "", proc.stdout)
                self.assertIn("==> cargo clippy\n", plain)
                if expect_fault:
                    self.assertIn("==> cargo clippy (fault-injection)\n", plain)
                    self.assertNotIn("outside fault closure", plain)
                else:
                    self.assertIn("==> cargo clippy (fault-injection) (skipped; outside fault closure)", plain)
                if expect_no_default:
                    self.assertIn("==> cargo clippy (no default features)\n", plain)
                    self.assertNotIn("outside no_default closure", plain)
                else:
                    self.assertIn("==> cargo clippy (no default features) (skipped; outside no_default closure)", plain)

        bad_mode = subprocess.run(
            ["bash", str(repo / "scripts" / "check.sh"), "--scope-fault", "false"],
            cwd=repo,
            capture_output=True,
            text=True,
        )
        self.assertEqual(bad_mode.returncode, 2, bad_mode.stdout + bad_mode.stderr)

    @unittest.skipUnless(
        shutil.which("pwsh"),
        "pwsh is required to execute scripts/check.ps1",
    )
    def test_check_ps1_ci_static_scopes_clippy_and_skips_os_independent_workers(self) -> None:
        repo, bin_dir, target_dir, py_log = self._prepare_synthetic_repo()
        check_ps1_copy = repo / "scripts" / "check.ps1"
        shutil.copy2(CHECK_PS1, check_ps1_copy)

        def run_ps1(extra_args: list[str]) -> subprocess.CompletedProcess[str]:
            if py_log.exists():
                py_log.unlink()
            env = os.environ.copy()
            env["PATH"] = f"{bin_dir}{os.pathsep}{env.get('PATH', '')}"
            env["CARGO_TARGET_DIR"] = str(target_dir)
            env["STUB_PYTHON_LOG"] = str(py_log)
            env["RUSTC_WRAPPER"] = ""
            env.pop("CI", None)
            return subprocess.run(
                ["pwsh", "-NoProfile", "-File", str(check_ps1_copy), "-CiStatic", *extra_args],
                cwd=repo,
                env=env,
                capture_output=True,
                text=True,
            )

        for label, extra_args, expect_fault, expect_no_default in (
            ("omitted_runs_both", [], True, True),
            ("both_false_skips_both", ["-ScopeFault", "false", "-ScopeNoDefault", "false"], False, False),
            ("invalid_and_empty_fail_closed", ["-ScopeFault", "bogus", "-ScopeNoDefault", ""], True, True),
        ):
            with self.subTest(case=label):
                proc = run_ps1(extra_args)
                self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
                self.assertIn("Windows CI static checks passed.", proc.stdout)
                self.assertFalse(py_log.exists(), f"expected zero Python worker calls in -CiStatic: {proc.stdout}")
                if expect_fault:
                    self.assertIn("==> cargo clippy (fault-injection)\n", proc.stdout)
                else:
                    self.assertIn("==> cargo clippy (fault-injection) (skipped; outside fault closure)", proc.stdout)
                if expect_no_default:
                    self.assertIn("==> cargo clippy (no default features)\n", proc.stdout)
                else:
                    self.assertIn("==> cargo clippy (no default features) (skipped; outside no_default closure)", proc.stdout)

    @unittest.skipIf(os.name == "nt", "scripts/check.sh requires POSIX bash")
    def test_check_sh_local_mode_shares_metadata_overlaps_checks_and_preserves_compile_only(self) -> None:
        repo, bin_dir, target_dir, py_log = self._prepare_synthetic_repo()
        cargo_log = self.tmp_root / "local-cargo-invocations.jsonl"
        fw_log = self.tmp_root / "local-firewall-invocations.jsonl"

        cargo_stub = textwrap.dedent(
            """\
            import json
            import os
            import sys
            from pathlib import Path

            args = sys.argv[1:]
            log_file = Path(os.environ["STUB_CARGO_LOG"])
            with log_file.open("a", encoding="utf-8") as handle:
                handle.write(json.dumps(args) + "\\n")

            target_dir = Path(os.environ["CARGO_TARGET_DIR"])
            debug_dir = target_dir / "debug"
            debug_dir.mkdir(parents=True, exist_ok=True)

            if args[:1] == ["build"] and "pqvcs-build-firewall" in args:
                fw = debug_dir / "pqvcs-build-firewall"
                fw.write_text(
                    '#!/bin/sh\\n'
                    'printf "%s\\\\n" "$*" >> "$STUB_FW_LOG"\\n'
                    'echo "firewall ok"\\n',
                    encoding="utf-8",
                )
                fw.chmod(0o755)
                raise SystemExit(0)

            if args[:1] == ["build"] and "pqvcs-cli" in args:
                ord_bin = debug_dir / "ord"
                ord_bin.write_text("#!/bin/sh\\nexit 0\\n", encoding="utf-8")
                ord_bin.chmod(0o755)
                raise SystemExit(0)

            if args[:1] == ["build"] and "pqvcs-sign" in args:
                sign = debug_dir / "pqvcs-sign"
                sign.write_text("#!/bin/sh\\nexit 0\\n", encoding="utf-8")
                sign.chmod(0o755)
                raise SystemExit(0)

            if args[:1] == ["metadata"]:
                print(json.dumps({"packages": [{"name": "pqvcs-kernel", "targets": [{"doctest": True}]}]}))
                raise SystemExit(0)

            if args[:1] == ["test"] or args[:1] == ["nextest"]:
                print("test result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out")
                raise SystemExit(0)

            raise SystemExit(0)
            """
        )
        cargo_sh_stub = _POSIX_SH_JSON_ESCAPE + textwrap.dedent(
            """\
            printf '%s\\n' "[${args_json}]" >> "$STUB_CARGO_LOG"

            debug_dir="${CARGO_TARGET_DIR}/debug"
            mkdir -p "$debug_dir"

            if [ "${1:-}" = "build" ]; then
              if has_arg "pqvcs-build-firewall" "$@"; then
                cat <<'EOF' > "$debug_dir/pqvcs-build-firewall"
            #!/bin/sh
            printf "%s\\n" "$*" >> "$STUB_FW_LOG"
            echo "firewall ok"
            EOF
                chmod 755 "$debug_dir/pqvcs-build-firewall"
                exit 0
              fi
              if has_arg "pqvcs-cli" "$@"; then
                printf '#!/bin/sh\\nexit 0\\n' > "$debug_dir/ord"
                chmod 755 "$debug_dir/ord"
                exit 0
              fi
              if has_arg "pqvcs-sign" "$@"; then
                printf '#!/bin/sh\\nexit 0\\n' > "$debug_dir/pqvcs-sign"
                chmod 755 "$debug_dir/pqvcs-sign"
                exit 0
              fi
            fi

            if [ "${1:-}" = "metadata" ]; then
              printf '%s\\n' '{"packages": [{"name": "pqvcs-kernel", "targets": [{"doctest": true}]}]}'
              exit 0
            fi

            if [ "${1:-}" = "test" ] || [ "${1:-}" = "nextest" ]; then
              printf 'test result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out\\n'
              exit 0
            fi

            exit 0
            """
        )
        _write_stub_binary(bin_dir, "cargo", cargo_stub, posix_sh_body=cargo_sh_stub)

        python_stub = textwrap.dedent(
            """\
            import json
            import os
            import sys
            from pathlib import Path

            args = sys.argv[1:]
            if len(args) >= 2 and args[0] == "-c":
                print("pqvcs-kernel")
                raise SystemExit(0)

            log_file = Path(os.environ["STUB_PYTHON_LOG"])
            with log_file.open("a", encoding="utf-8") as handle:
                handle.write(json.dumps({"args": args}) + "\\n")

            fail_substr = os.environ.get("STUB_FAIL_ARG_SUBSTR", "")
            joined = " ".join(args)
            if fail_substr and fail_substr in joined:
                print(f"simulated local failure for: {joined}", file=sys.stderr)
                raise SystemExit(19)

            print(f"stub python ok: {joined}")
            raise SystemExit(0)
            """
        )
        python_sh_stub = (
            textwrap.dedent(
                """\
                if [ "$#" -ge 2 ] && [ "${1:-}" = "-c" ]; then
                  printf 'pqvcs-kernel\\n'
                  exit 0
                fi
                """
            )
            + _POSIX_SH_JSON_ESCAPE
            + textwrap.dedent(
                """\
                printf '%s\\n' "{\\"args\\": [${args_json}]}" >> "$STUB_PYTHON_LOG"

                IFS=' '
                joined="$*"
                if [ -n "${STUB_FAIL_ARG_SUBSTR:-}" ]; then
                  case "$joined" in
                    *"$STUB_FAIL_ARG_SUBSTR"*)
                      printf 'simulated local failure for: %s\\n' "$joined" >&2
                      exit 19
                      ;;
                  esac
                fi
                printf 'stub python ok: %s\\n' "$joined"
                exit 0
                """
            )
        )
        _write_stub_binary(bin_dir, "python3", python_stub, posix_sh_body=python_sh_stub)

        def run_local(extra_args: list[str], fail_substr: str = "") -> tuple[subprocess.CompletedProcess[str], list[list[str]], list[list[str]], list[list[str]]]:
            for p in (cargo_log, fw_log, py_log):
                if p.exists():
                    p.unlink()
            env = os.environ.copy()
            env["PATH"] = f"{bin_dir}{os.pathsep}{env.get('PATH', '')}"
            env["CARGO_TARGET_DIR"] = str(target_dir)
            env["STUB_CARGO_LOG"] = str(cargo_log)
            env["STUB_FW_LOG"] = str(fw_log)
            env["STUB_PYTHON_LOG"] = str(py_log)
            env["STUB_FAIL_ARG_SUBSTR"] = fail_substr
            env.pop("CI", None)
            proc = subprocess.run(
                ["bash", str(repo / "scripts" / "check.sh"), *extra_args],
                cwd=repo,
                env=env,
                capture_output=True,
                text=True,
            )
            cargo_calls = [json.loads(l) for l in cargo_log.read_text(encoding="utf-8").splitlines() if l.strip()] if cargo_log.exists() else []
            fw_calls = [l.split() for l in fw_log.read_text(encoding="utf-8").splitlines() if l.strip()] if fw_log.exists() else []
            py_calls = [json.loads(l)["args"] for l in py_log.read_text(encoding="utf-8").splitlines() if l.strip()] if py_log.exists() else []
            return proc, cargo_calls, fw_calls, py_calls

        # 1. Full local mode: single shared metadata (--all-features) shared across fmt, firewall, and deny.
        ok_proc, cargo_calls, fw_calls, py_calls = run_local([])
        self.assertEqual(ok_proc.returncode, 0, ok_proc.stdout + ok_proc.stderr)
        self.assertIn("All checks passed.", ok_proc.stdout)

        all_feat_meta_calls = [c for c in cargo_calls if c[:1] == ["metadata"] and "--all-features" in c]
        self.assertEqual(len(all_feat_meta_calls), 1, all_feat_meta_calls)

        fmt_calls = [c for c in py_calls if c[:1] == ["scripts/check_fmt.py"]]
        self.assertEqual(len(fmt_calls), 1, fmt_calls)
        self.assertIn("--metadata-path", fmt_calls[0])
        fmt_meta = fmt_calls[0][fmt_calls[0].index("--metadata-path") + 1]

        self.assertEqual(len(fw_calls), 1, fw_calls)
        self.assertIn("--metadata-path", fw_calls[0])
        fw_meta = fw_calls[0][fw_calls[0].index("--metadata-path") + 1]

        deny_calls = [c for c in cargo_calls if c[:1] == ["deny"]]
        self.assertEqual(len(deny_calls), 1, deny_calls)
        self.assertIn("--metadata-path", deny_calls[0])
        deny_meta = deny_calls[0][deny_calls[0].index("--metadata-path") + 1]

        self.assertEqual(fmt_meta, fw_meta)
        self.assertEqual(fw_meta, deny_meta)
        self.assertFalse(Path(fmt_meta).exists(), f"temp metadata dir not cleaned up: {fmt_meta}")

        # 2. --compile-only skips fmt, 3 pre-clippy guards, and cargo deny, but still runs firewall & wildcard guard.
        co_proc, co_cargo, co_fw, co_py = run_local(["--compile-only"])
        self.assertEqual(co_proc.returncode, 0, co_proc.stdout + co_proc.stderr)
        self.assertEqual([c for c in co_cargo if c[:1] == ["deny"]], [], co_cargo)
        self.assertEqual([c for c in co_py if c[:1] == ["scripts/check_fmt.py"]], [], co_py)
        self.assertEqual(len(co_fw), 1, co_fw)
        self.assertIn("--metadata-path", co_fw[0])
        self.assertTrue(any(c[:1] == ["scripts/check-wildcard-reexports.py"] for c in co_py), co_py)

        # 3. Failing background static step reports exact step name and exit code.
        fail_proc, _, _, _ = run_local([], fail_substr="check-no-path-attrs.py")
        self.assertEqual(fail_proc.returncode, 19, fail_proc.stdout + fail_proc.stderr)
        self.assertIn("FAILED: no #[path] attributes", fail_proc.stdout)
        self.assertIn("==> cargo deny check", fail_proc.stdout)
        self.assertNotIn("All checks passed.", fail_proc.stdout)

    @unittest.skipIf(os.name == "nt", "scripts/check.sh requires POSIX bash")
    def test_check_sh_active_units_capture_for_ci_build_static_and_lanes(self) -> None:
        root = self.tmp_root / "active-units"
        repo = self._init_check_sh_repo("active-units/repo", with_aux_scripts=True)
        bin_dir = root / "bin"
        target_dir = root / "target"
        bin_dir.mkdir(parents=True)
        (target_dir / "debug").mkdir(parents=True)
        self._write_executable(target_dir / "debug" / "pqvcs-build-firewall", "#!/usr/bin/env bash\nexit 0\n")

        cargo_log = root / "cargo.jsonl"
        cargo_stub = textwrap.dedent(
            """\
            import json, os, sys
            from pathlib import Path

            args = sys.argv[1:]
            with Path(os.environ["STUB_CARGO_LOG"]).open("a", encoding="utf-8") as h:
                h.write(json.dumps(args) + "\\n")

            if os.environ.get("STUB_FAIL_CLIPPY") == "1" and args[:1] == ["clippy"]:
                print("error[E0001]: simulated clippy diagnostic", file=sys.stderr)
                raise SystemExit(101)

            if args[:2] == ["nextest", "archive"] and "--archive-file" in args:
                p = Path(args[args.index("--archive-file") + 1])
                p.parent.mkdir(parents=True, exist_ok=True)
                p.write_bytes(b"archive")
                raise SystemExit(0)

            if args[:1] == ["metadata"]:
                print(json.dumps({"packages": [{"name": "pqvcs-kernel", "targets": [{"doctest": True}]}]}))
                raise SystemExit(0)

            if "--message-format=json-render-diagnostics" in args:
                tag = args[0]
                rec = {
                    "reason": "compiler-artifact",
                    "fresh": True,
                    "filenames": [f"target/debug/build/{tag}/0123456789abcdef/out/lib{tag}-0123456789abcdef.rlib"],
                }
                print(json.dumps(rec))
                print("rendered diagnostic line", file=sys.stderr)
                if args[:1] == ["test"] and "--doc" in args:
                    print("test result: ok. 2 passed; 0 failed")
                raise SystemExit(0)

            if args[:1] == ["test"] and "-p" in args and "pqvcs-e5-test-adapter" in args:
                print("test result: ok. 3 passed; 0 failed")
            if args[:1] == ["test"] and "-p" in args and "pqvcs-build-firewall" in args:
                print("test result: ok. 7 passed; 0 failed")
            raise SystemExit(0)
            """
        )
        cargo_sh_stub = _POSIX_SH_JSON_ESCAPE + textwrap.dedent(
            """\
            printf '%s\\n' "[${args_json}]" >> "$STUB_CARGO_LOG"

            if [ "${STUB_FAIL_CLIPPY:-}" = "1" ] && [ "${1:-}" = "clippy" ]; then
              printf 'error[E0001]: simulated clippy diagnostic\\n' >&2
              exit 101
            fi

            if [ "${1:-}" = "nextest" ] && [ "${2:-}" = "archive" ]; then
              _prev=""
              for _a in "$@"; do
                if [ "$_prev" = "--archive-file" ]; then
                  mkdir -p "$(dirname "$_a")"
                  printf 'archive' > "$_a"
                  exit 0
                fi
                _prev="$_a"
              done
            fi

            if [ "${1:-}" = "metadata" ]; then
              printf '%s\\n' '{"packages": [{"name": "pqvcs-kernel", "targets": [{"doctest": true}]}]}'
              exit 0
            fi

            if has_arg "--message-format=json-render-diagnostics" "$@"; then
              json_escape "${1:-}"
              tag="$_escaped"
              printf '{"reason": "compiler-artifact", "fresh": true, "filenames": ["target/debug/build/%s/0123456789abcdef/out/lib%s-0123456789abcdef.rlib"]}\\n' "$tag" "$tag"
              printf 'rendered diagnostic line\\n' >&2
              if [ "${1:-}" = "test" ] && has_arg "--doc" "$@"; then
                printf 'test result: ok. 2 passed; 0 failed\\n'
              fi
              exit 0
            fi

            if [ "${1:-}" = "test" ] && has_arg "-p" "$@" && has_arg "pqvcs-e5-test-adapter" "$@"; then
              printf 'test result: ok. 3 passed; 0 failed\\n'
            fi
            if [ "${1:-}" = "test" ] && has_arg "-p" "$@" && has_arg "pqvcs-build-firewall" "$@"; then
              printf 'test result: ok. 7 passed; 0 failed\\n'
            fi
            exit 0
            """
        )
        _write_stub_binary(bin_dir, "cargo", cargo_stub, posix_sh_body=cargo_sh_stub)
        _write_stub_binary(bin_dir, "cargo-nextest", "raise SystemExit(0)\n", posix_sh_body="exit 0\n")
        _write_stub_binary(
            bin_dir,
            "python3",
            "import sys\nif len(sys.argv) >= 2 and sys.argv[1] == '-c':\n    print('pqvcs-kernel')\nraise SystemExit(0)\n",
            posix_sh_body='if [ "${1:-}" = "-c" ]; then\n  printf \'pqvcs-kernel\\n\'\nfi\nexit 0\n',
        )

        def run_sh(sh_args: list[str], extra_env: dict[str, str] | None = None) -> tuple[subprocess.CompletedProcess[str], list[list[str]]]:
            if cargo_log.exists():
                cargo_log.unlink()
            env = os.environ.copy()
            env["PATH"] = f"{bin_dir}{os.pathsep}{env.get('PATH', '')}"
            env["CARGO_TARGET_DIR"] = str(target_dir)
            env["STUB_CARGO_LOG"] = str(cargo_log)
            env.pop("CARGO_ACTIVE_UNITS_FILE", None)
            env.pop("PQVCS_FEATURE_QUALIFICATION_ADAPTER_BIN", None)
            env.pop("PQVCS_E5_TEST_ADAPTER_BIN", None)
            env.pop("PQVCS_SIGN_BIN", None)
            env.pop("ORD_M8_REPLAY_BIN", None)
            env.pop("CI", None)
            if extra_env:
                env.update(extra_env)
            proc = subprocess.run(["bash", str(repo / "scripts" / "check.sh"), *sh_args], cwd=repo, env=env, capture_output=True, text=True)
            calls = [json.loads(l) for l in cargo_log.read_text(encoding="utf-8").splitlines() if l.strip()] if cargo_log.exists() else []
            return proc, calls

        # 1. --ci-build with --active-units-file records workspace and adapter units (doctests moved to --ci-doctests) and excludes adapters from archive/list/workspace units.
        units_build = root / "units-build.jsonl"
        list_json = root / "nextest-list.json"
        proc, calls = run_sh(["--ci-build", "--archive-file", str(root / "a.tar.zst"), "--test-list-json", str(list_json), "--active-units-file", str(units_build)])
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        for ws_call in [c for c in calls if "--workspace" in c]:
            self.assertIn("pqvcs-e5-test-adapter", ws_call, ws_call)
            self.assertIn("pqvcs-feature-qualification-adapter", ws_call, ws_call)
        json_calls = [c for c in calls if "--message-format=json-render-diagnostics" in c]
        self.assertEqual(len(json_calls), 2, calls)
        self.assertEqual(len(units_build.read_text(encoding="utf-8").splitlines()), 2)
        self.assertIn("rendered diagnostic line", proc.stderr)

        # 2. --ci-build with empty --active-units-file skips JSON recording.
        proc_empty, calls_empty = run_sh(["--ci-build", "--archive-file", str(root / "b.tar.zst"), "--active-units-file", ""])
        self.assertEqual(proc_empty.returncode, 0, proc_empty.stdout + proc_empty.stderr)
        self.assertEqual([c for c in calls_empty if "--message-format=json-render-diagnostics" in c], [])

        # 3. --ci-static honors CARGO_ACTIVE_UNITS_FILE for firewall, 5 clippy passes (including https-transport and provenance), sign, adapter crates, and firewall provenance tests.
        units_static = root / "units-static.jsonl"
        proc_st, calls_st = run_sh(["--ci-static"], {"CARGO_ACTIVE_UNITS_FILE": str(units_static)})
        self.assertEqual(proc_st.returncode, 0, proc_st.stdout + proc_st.stderr)
        st_json = [c for c in calls_st if "--message-format=json-render-diagnostics" in c]
        self.assertEqual(len(st_json), 9, st_json)
        self.assertEqual(len(units_static.read_text(encoding="utf-8").splitlines()), 9)
        fw_build_calls = [c for c in calls_st if c[:1] == ["build"] and "pqvcs-build-firewall" in c]
        self.assertEqual(len(fw_build_calls), 1, fw_build_calls)
        self.assertNotIn("--no-default-features", fw_build_calls[0])
        self.assertTrue(
            any(c[:1] == ["clippy"] and "pqvcs-build-firewall" in c and "--features" in c and "provenance" in c for c in calls_st),
            calls_st,
        )
        self.assertTrue(
            any(c[:1] == ["test"] and "pqvcs-build-firewall" in c and "--features" in c and "provenance" in c and "at_c20_provenance" in c for c in calls_st),
            calls_st,
        )

        # 4. Non-zero exit code and stderr diagnostics are preserved on failure.
        proc_fail, _ = run_sh(["--ci-static", "--active-units-file", str(root / "units-fail.jsonl")], {"STUB_FAIL_CLIPPY": "1"})
        self.assertEqual(proc_fail.returncode, 101, proc_fail.stdout + proc_fail.stderr)
        self.assertIn("error[E0001]: simulated clippy diagnostic", proc_fail.stderr)

        # 5. --ci-lane NoDefaultBackend, FaultInjection, and E5 (plus decoupled --ci-doctests stdout split).
        for lane, extra, expected_json_count in (("NoDefaultBackend", ["--evidence-dir", str(root / "ev1")], 2), ("FaultInjection", ["--evidence-dir", str(root / "ev2")], 2), ("E5", [], 3)):
            with self.subTest(lane=lane):
                units_lane = root / f"units-{lane}.jsonl"
                proc_l, calls_l = run_sh(["--ci-lane", lane, *extra, "--active-units-file", str(units_lane)])
                self.assertEqual(proc_l.returncode, 0, proc_l.stdout + proc_l.stderr)
                l_json = [c for c in calls_l if "--message-format=json-render-diagnostics" in c]
                self.assertEqual(len(l_json), expected_json_count, l_json)
                recorded = [json.loads(l) for l in units_lane.read_text(encoding="utf-8").splitlines() if l.strip()]
                self.assertEqual(len(recorded), expected_json_count)
        units_doc = root / "units-doctests.jsonl"
        proc_d, calls_d = run_sh(["--ci-doctests", "--active-units-file", str(units_doc)])
        self.assertEqual(proc_d.returncode, 0, proc_d.stdout + proc_d.stderr)
        self.assertEqual(len([c for c in calls_d if "--message-format=json-render-diagnostics" in c]), 1, calls_d)
        self.assertIn("test result: ok. 2 passed; 0 failed", proc_d.stdout)

    @unittest.skipIf(os.name == "nt", "scripts/check.sh requires POSIX bash")
    def test_ci_lane_e5_with_archive_file_runs_zero_cargo_and_reuses_extracted_ord(self) -> None:
        repo = self._init_check_sh_repo("repo-e5")
        check_sh_copy = repo / "scripts" / "check.sh"
        archive_file = self.tmp_root / "linux-nextest-archive.tar.zst"
        archive_file.write_bytes(b"stub-archive")

        bin_dir = self.tmp_root / "bin-e5"
        bin_dir.mkdir()
        adapter_log = self.tmp_root / "e5-adapter.log"
        m8_log = self.tmp_root / "m8-replay.log"

        # Fail immediately if `cargo` is invoked at all during archive-based E5.
        self._write_executable(bin_dir / "cargo", "#!/bin/sh\necho 'unexpected cargo call' >&2\nexit 99\n")
        self._write_executable(bin_dir / "cargo-nextest", "#!/bin/sh\nexit 0\n")

        adapter_bin = self.tmp_root / "pqvcs-e5-test-adapter"
        self._write_executable(
            adapter_bin,
            textwrap.dedent(
                """\
                #!/usr/bin/env bash
                set -euo pipefail
                printf '%s\\n' "$@" > "$E5_ADAPTER_LOG"
                extract_dir=""
                while [[ $# -gt 0 ]]; do
                  if [[ "$1" == "--extract-to" ]]; then
                    extract_dir="$2"
                    shift 2
                  else
                    shift
                  fi
                done
                mkdir -p "$extract_dir/target/debug"
                printf '#!/bin/sh\\nexit 0\\n' > "$extract_dir/target/debug/ord"
                chmod +x "$extract_dir/target/debug/ord"
                echo "E5 execution verified: stub"
                """
            ),
        )

        self._write_executable(
            bin_dir / "python3",
            textwrap.dedent(
                """\
                #!/usr/bin/env bash
                set -euo pipefail
                printf '%s|%s\\n' "${ORD_M8_REPLAY_BIN:-}" "$*" > "$M8_REPLAY_LOG"
                test -x "${ORD_M8_REPLAY_BIN:-}"
                """
            ),
        )

        env = os.environ.copy()
        env["PATH"] = f"{bin_dir}{os.pathsep}{env.get('PATH', '')}"
        env["CI"] = "true"
        env["PQVCS_E5_TEST_ADAPTER_BIN"] = str(adapter_bin)
        env["E5_ADAPTER_LOG"] = str(adapter_log)
        env["M8_REPLAY_LOG"] = str(m8_log)
        env.pop("ORD_M8_REPLAY_BIN", None)

        proc = subprocess.run(
            ["bash", str(check_sh_copy), "--ci-lane", "E5", "--archive-file", str(archive_file)],
            cwd=repo, env=env,
            capture_output=True,
            text=True,
        )
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        self.assertIn("Linux CI lane E5 checks passed.", proc.stdout)
        self.assertNotIn("==> cargo test --doc", proc.stdout)

        adapter_args = adapter_log.read_text(encoding="utf-8").splitlines()
        for flag in ("--profile", "ci", "--e5-only", "--archive-file", "--extract-to"):
            self.assertIn(flag, adapter_args)
        self.assertEqual(adapter_args[adapter_args.index("--archive-file") + 1], str(archive_file))
        extract_dir = adapter_args[adapter_args.index("--extract-to") + 1]

        m8_record = m8_log.read_text(encoding="utf-8").strip()
        recorded_ord_bin, recorded_py_args = m8_record.split("|", 1)
        self.assertEqual(recorded_ord_bin, f"{extract_dir}/target/debug/ord")
        self.assertIn("docs/m8/test_qualification_cases.py", recorded_py_args)
        self.assertFalse(Path(extract_dir).exists(), f"extract_dir not cleaned up: {extract_dir}")


if __name__ == "__main__":
    unittest.main()
