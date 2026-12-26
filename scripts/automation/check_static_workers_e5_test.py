"""E5 archive-lane behavior test mixin for scripts/automation/test_check_static_workers.py."""

from __future__ import annotations

import os
import shutil
import subprocess
import textwrap
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
CHECK_SH = ROOT / "scripts" / "check.sh"


class CheckStaticWorkersE5Mixin:
    @unittest.skipIf(os.name == "nt", "scripts/check.sh requires POSIX bash")
    def test_ci_lane_e5_with_archive_file_runs_zero_cargo_and_reuses_extracted_ord(self) -> None:
        repo = self.tmp_root / "repo-e5"
        (repo / "scripts").mkdir(parents=True)
        (repo / "docs" / "m8").mkdir(parents=True)
        check_sh_copy = repo / "scripts" / "check.sh"
        shutil.copy2(CHECK_SH, check_sh_copy)
        check_sh_copy.chmod(0o755)
        (repo / "scripts" / "cargo-env.sh").write_text(
            "restore_sparse_registry_config() { :; }\n",
            encoding="utf-8",
        )
        archive_file = self.tmp_root / "linux-nextest-archive.tar.zst"
        archive_file.write_bytes(b"stub-archive")

        bin_dir = self.tmp_root / "bin-e5"
        bin_dir.mkdir()
        adapter_log = self.tmp_root / "e5-adapter.log"
        m8_log = self.tmp_root / "m8-replay.log"

        # Fail immediately if `cargo` is invoked at all during archive-based E5.
        cargo_fail = bin_dir / "cargo"
        cargo_fail.write_text("#!/bin/sh\necho 'unexpected cargo call' >&2\nexit 99\n", encoding="utf-8")
        cargo_fail.chmod(0o755)

        nextest_stub = bin_dir / "cargo-nextest"
        nextest_stub.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
        nextest_stub.chmod(0o755)

        adapter_bin = self.tmp_root / "pqvcs-e5-test-adapter"
        adapter_bin.write_text(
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
            encoding="utf-8",
        )
        adapter_bin.chmod(0o755)

        python_stub = bin_dir / "python3"
        python_stub.write_text(
            textwrap.dedent(
                """\
                #!/usr/bin/env bash
                set -euo pipefail
                printf '%s|%s\\n' "${ORD_M8_REPLAY_BIN:-}" "$*" > "$M8_REPLAY_LOG"
                test -x "${ORD_M8_REPLAY_BIN:-}"
                """
            ),
            encoding="utf-8",
        )
        python_stub.chmod(0o755)

        env = os.environ.copy()
        env["PATH"] = f"{bin_dir}{os.pathsep}{env.get('PATH', '')}"
        env["CI"] = "true"
        env["PQVCS_E5_TEST_ADAPTER_BIN"] = str(adapter_bin)
        env["E5_ADAPTER_LOG"] = str(adapter_log)
        env["M8_REPLAY_LOG"] = str(m8_log)
        env.pop("ORD_M8_REPLAY_BIN", None)

        proc = subprocess.run(
            ["bash", str(check_sh_copy), "--ci-lane", "E5", "--archive-file", str(archive_file)],
            cwd=repo,
            env=env,
            capture_output=True,
            text=True,
        )
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        self.assertIn("Linux CI lane E5 checks passed.", proc.stdout)
        self.assertNotIn("==> cargo test --doc", proc.stdout)

        adapter_args = adapter_log.read_text(encoding="utf-8").splitlines()
        self.assertIn("--profile", adapter_args)
        self.assertIn("ci", adapter_args)
        self.assertIn("--e5-only", adapter_args)
        self.assertIn("--archive-file", adapter_args)
        self.assertEqual(adapter_args[adapter_args.index("--archive-file") + 1], str(archive_file))
        self.assertIn("--extract-to", adapter_args)
        extract_dir = adapter_args[adapter_args.index("--extract-to") + 1]

        m8_record = m8_log.read_text(encoding="utf-8").strip()
        recorded_ord_bin, recorded_py_args = m8_record.split("|", 1)
        self.assertEqual(recorded_ord_bin, f"{extract_dir}/target/debug/ord")
        self.assertIn("docs/m8/test_qualification_cases.py", recorded_py_args)
        self.assertFalse(Path(extract_dir).exists(), f"extract_dir not cleaned up: {extract_dir}")
