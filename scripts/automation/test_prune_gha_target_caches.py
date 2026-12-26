import importlib.util
import io
import json
import os
import shutil
import subprocess
import sys
import tempfile
import threading
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from unittest import mock

try:
    from scripts.automation.harness_helpers import write_executable
except ModuleNotFoundError:
    from harness_helpers import write_executable

ROOT = Path(__file__).resolve().parents[2]
SCRIPT = ROOT / "scripts" / "prune-gha-target-caches.py"
_PRUNE_GHA_MODULE = None


def _load_prune_gha_module():
    global _PRUNE_GHA_MODULE
    if _PRUNE_GHA_MODULE is not None:
        return _PRUNE_GHA_MODULE
    spec = importlib.util.spec_from_file_location("prune_gha_target_caches_mod", SCRIPT)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    _PRUNE_GHA_MODULE = module
    return module


class PruneGhaTargetCachesTest(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.tmp_root = Path(self.tmp.name)

    def make_gh_stub(
        self,
        caches: list[dict],
        not_found_ids: set[int] | None = None,
        fail_ids: set[int] | None = None,
        pr_states: dict[int, str] | None = None,
        pulls_list_response: tuple[int, str, str] | None = None,
    ) -> tuple[dict[str, object], Path]:
        deleted_log = self.tmp_root / "deleted.log"
        deleted_log.write_text("", encoding="utf-8")
        stub_cfg: dict[str, object] = {
            "caches_ndjson": "\n".join(json.dumps(c) for c in caches) + ("\n" if caches else ""),
            "not_found": {str(i) for i in (not_found_ids or set())},
            "fail_ids": {str(i) for i in (fail_ids or set())},
            "pr_states": {str(k): v for k, v in (pr_states or {}).items()},
            "pulls_list_response": pulls_list_response,
            "calls": [],
            "deleted_log": deleted_log,
        }
        return stub_cfg, deleted_log

    def run_script(self, stub_cfg: dict[str, object], *args: str) -> subprocess.CompletedProcess[str]:
        mod = _load_prune_gha_module()
        caches_ndjson = str(stub_cfg["caches_ndjson"])
        not_found: set[str] = stub_cfg["not_found"]  # type: ignore[assignment]
        fail_ids: set[str] = stub_cfg["fail_ids"]  # type: ignore[assignment]
        pr_states: dict[str, str] = stub_cfg["pr_states"]  # type: ignore[assignment]
        pulls_list_response: tuple[int, str, str] | None = stub_cfg.get("pulls_list_response")  # type: ignore[assignment]
        calls: list[list[str]] = stub_cfg["calls"]  # type: ignore[assignment]
        deleted_log: Path = stub_cfg["deleted_log"]  # type: ignore[assignment]
        log_lock = threading.Lock()

        def fake_run(cmd: list[str], **_kwargs: object) -> subprocess.CompletedProcess[str]:
            with log_lock:
                calls.append(list(cmd))
            gh_args = cmd[1:]
            if "--method" in gh_args and "DELETE" in gh_args:
                endpoint = gh_args[-1]
                cache_id = endpoint.rsplit("/", 1)[-1]
                with log_lock:
                    with open(deleted_log, "a", encoding="utf-8") as fh:
                        fh.write(cache_id + "\n")
                if cache_id in not_found:
                    return subprocess.CompletedProcess(cmd, 1, "", "gh: Not Found (HTTP 404)\n")
                if cache_id in fail_ids:
                    return subprocess.CompletedProcess(cmd, 1, "", "gh: Internal Server Error (HTTP 500)\n")
                return subprocess.CompletedProcess(cmd, 0, "", "")
            if any("/pulls?" in a for a in gh_args):
                if pulls_list_response is not None:
                    rc, out, err = pulls_list_response
                    return subprocess.CompletedProcess(cmd, rc, out, err)
                open_nums = [
                    pr_num
                    for pr_num, state in sorted(pr_states.items(), key=lambda item: int(item[0]))
                    if state == "open"
                ]
                out = "\n".join(open_nums) + ("\n" if open_nums else "")
                return subprocess.CompletedProcess(cmd, 0, out, "")
            if any("/pulls/" in a for a in gh_args):
                endpoint = next(a for a in gh_args if "/pulls/" in a)
                pr_num = endpoint.rsplit("/", 1)[-1]
                state = pr_states.get(pr_num, "open")
                if state == "404":
                    return subprocess.CompletedProcess(cmd, 1, "", "gh: Not Found (HTTP 404)\n")
                return subprocess.CompletedProcess(cmd, 0, state + "\n", "")
            return subprocess.CompletedProcess(cmd, 0, caches_ndjson, "")

        stdout_buf = io.StringIO()
        stderr_buf = io.StringIO()
        argv = ["--repo", "danielrwhitaker/ordinality", *args]
        with (
            mock.patch.object(mod.subprocess, "run", side_effect=fake_run),
            redirect_stdout(stdout_buf),
            redirect_stderr(stderr_buf),
        ):
            try:
                rc = int(mod.main(argv))
            except SystemExit as exc:
                rc = exc.code if isinstance(exc.code, int) else (1 if exc.code else 0)
        return subprocess.CompletedProcess(
            args=[str(SCRIPT), *argv],
            returncode=rc,
            stdout=stdout_buf.getvalue(),
            stderr=stderr_buf.getvalue(),
        )

    @unittest.skipUnless(shutil.which("sh"), "CLI smoke test requires POSIX sh")
    def test_cli_subprocess_smoke(self) -> None:
        bin_dir = self.tmp_root / "smoke_bin"
        bin_dir.mkdir(exist_ok=True)
        caches_file = self.tmp_root / "smoke_caches.ndjson"
        deleted_log = self.tmp_root / "smoke_deleted.log"
        deleted_log.write_text("", encoding="utf-8")
        caches = [
            {
                "id": 901,
                "ref": "refs/heads/main",
                "key": "rust-target-build-Linux-X64-tc1-lock1-old",
                "created_at": "2026-12-17T01:00:00Z",
                "last_accessed_at": "2026-12-17T01:00:00Z",
                "size_in_bytes": 10_000_000,
            },
            {
                "id": 902,
                "ref": "refs/heads/main",
                "key": "rust-target-build-Linux-X64-tc1-lock1-new",
                "created_at": "2026-12-18T01:00:00Z",
                "last_accessed_at": "2026-12-18T01:00:00Z",
                "size_in_bytes": 10_000_000,
            },
        ]
        caches_file.write_text(
            "\n".join(json.dumps(c) for c in caches) + "\n",
            encoding="utf-8",
        )
        write_executable(
            bin_dir / "gh",
            f"""#!/bin/sh
set -eu
is_delete=0
last=""
for arg in "$@"; do
    if [ "$arg" = "DELETE" ]; then
        is_delete=1
    fi
    last="$arg"
done
if [ "$is_delete" = "1" ]; then
    printf '%s\\n' "${{last##*/}}" >> "{deleted_log.as_posix()}"
    exit 0
fi
cat "{caches_file.as_posix()}"
""",
            win_cmd_shim=True,
            msys_noglob=True,
        )
        env = os.environ.copy()
        env["PATH"] = str(bin_dir) + os.pathsep + env.get("PATH", "")
        proc = subprocess.run(
            [
                sys.executable,
                str(SCRIPT),
                "--repo",
                "danielrwhitaker/ordinality",
                "--ref",
                "refs/heads/main",
                "--keep",
                "1",
                "--now",
                "2026-12-18T12:00:00Z",
            ],
            env=env,
            capture_output=True,
            text=True,
        )
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        self.assertIn("deleted 1 cache(s).", proc.stdout)
        self.assertEqual(deleted_log.read_text(encoding="utf-8").strip(), "901")

    def test_prunes_older_entries_per_lane_and_preserves_other_caches(self) -> None:
        caches = [
            # Linux build: 3 entries on main (keep newest id=103, delete 101 and 102)
            self._cache_entry(101, "refs/heads/main", "rust-target-build-Linux-X64-tc1-lock1-oldsrc1", "2026-12-16T10:00:00Z", "2026-12-16T10:00:00Z", 100_000_000),
            self._cache_entry(102, "refs/heads/main", "rust-target-build-Linux-X64-tc1-lock1-2026-12-17", "2026-12-17T08:00:00Z", "2026-12-17T09:00:00Z", 120_000_000),
            self._cache_entry(103, "refs/heads/main", "rust-target-build-Linux-X64-tc1-lock2-2026-12-18", "2026-12-18T01:00:00Z", "2026-12-18T01:00:00Z", 110_000_000),
            # Windows FaultTests: 2 entries on main (keep 202, delete 201)
            self._cache_entry(201, "refs/heads/main", "rust-target-FaultTests-Windows-X64-tc1-lock1-2026-12-17", "2026-12-17T08:00:00Z", "2026-12-17T08:00:00Z", 150_000_000),
            self._cache_entry(202, "refs/heads/main", "rust-target-FaultTests-Windows-X64-tc1-lock1-2026-12-18", "2026-12-18T00:05:00Z", "2026-12-18T00:05:00Z", 140_000_000),
            # PR ref rust-target-* must NOT be deleted when pruning refs/heads/main
            self._cache_entry(301, "refs/pull/42/merge", "rust-target-build-Linux-X64-tc1-lock1-2026-12-17", "2026-12-17T01:00:00Z", "2026-12-17T01:00:00Z", 90_000_000),
            # Shared non-rust-target caches must NEVER be deleted
            self._cache_entry(401, "refs/heads/main", "v0-rust-cargo-registry-Linux-X64-tc1-abc", "2026-12-15T00:00:00Z", "2026-12-18T00:00:00Z", 500_000_000),
            self._cache_entry(402, "refs/heads/main", "mold-Linux-X64-3.0.0", "2026-12-15T00:00:00Z", "2026-12-18T00:00:00Z", 20_000_000),
            self._cache_entry(403, "refs/heads/main", "codeql-rust-target-Linux-X64-tc1", "2026-12-15T00:00:00Z", "2026-12-18T00:00:00Z", 300_000_000),
        ]

        env, deleted_log = self.make_gh_stub(caches, pr_states={42: "open"})
        proc = self.run_script(env, "--ref", "refs/heads/main", "--keep", "1", "--now", "2026-12-18T12:00:00Z")
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)

        deleted_ids = [line.strip() for line in deleted_log.read_text(encoding="utf-8").splitlines() if line.strip()]
        self.assertEqual(set(deleted_ids), {"101", "102", "201"})

    def test_dry_run_makes_no_delete_calls_and_404_is_tolerated(self) -> None:
        caches = [
            self._cache_entry(10, "refs/heads/main", "rust-target-static-Linux-X64-tc1-lock1-2026-12-17", "2026-12-17T01:00:00Z", "2026-12-17T01:00:00Z", 50_000_000),
            self._cache_entry(11, "refs/heads/main", "rust-target-static-Linux-X64-tc1-lock1-2026-12-18", "2026-12-18T01:00:00Z", "2026-12-18T01:00:00Z", 50_000_000),
        ]

        env, deleted_log = self.make_gh_stub(caches, not_found_ids={10})

        dry = self.run_script(env, "--dry-run", "--now", "2026-12-18T12:00:00Z")
        self.assertEqual(dry.returncode, 0, dry.stdout + dry.stderr)
        self.assertIn("[dry-run] would delete id=10", dry.stdout)
        self.assertEqual(deleted_log.read_text(encoding="utf-8").strip(), "")

        # Live run tolerates 404 from concurrent deletion.
        live = self.run_script(env, "--now", "2026-12-18T12:00:00Z")
        self.assertEqual(live.returncode, 0, live.stdout + live.stderr)
        self.assertIn("already deleted (404)", live.stdout)
        self.assertEqual(deleted_log.read_text(encoding="utf-8").strip(), "10")

    def test_keep_two_retains_two_newest_content_hashed_entries_per_lane(self) -> None:
        caches = [
            self._cache_entry(501, "refs/heads/main", "rust-target-build-Linux-X64-tc1-lock1-srchash1", "2026-12-18T01:00:00Z", "2026-12-18T01:00:00Z", 140_000_000),
            self._cache_entry(502, "refs/heads/main", "rust-target-build-Linux-X64-tc1-lock1-srchash2", "2026-12-18T02:00:00Z", "2026-12-18T02:00:00Z", 140_000_000),
            self._cache_entry(503, "refs/heads/main", "rust-target-build-Linux-X64-tc1-lock1-srchash3", "2026-12-18T03:00:00Z", "2026-12-18T03:00:00Z", 140_000_000),
            self._cache_entry(601, "refs/heads/main", "rust-target-NoDefaultTests-Windows-X64-tc1-lock1-srchash1", "2026-12-18T01:00:00Z", "2026-12-18T01:00:00Z", 120_000_000),
            self._cache_entry(602, "refs/heads/main", "rust-target-NoDefaultTests-Windows-X64-tc1-lock1-srchash2", "2026-12-18T02:00:00Z", "2026-12-18T02:00:00Z", 120_000_000),
        ]

        env, deleted_log = self.make_gh_stub(caches)
        proc = self.run_script(env, "--ref", "refs/heads/main", "--keep", "2", "--now", "2026-12-18T12:00:00Z")
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)

        deleted_ids = [line.strip() for line in deleted_log.read_text(encoding="utf-8").splitlines() if line.strip()]
        self.assertEqual(deleted_ids, ["501"])

    def test_groups_legacy_three_hash_and_script_versioned_four_hash_keys_in_same_lane(self) -> None:
        tc_hash = "a" * 64
        lock_hash = "b" * 64
        script_hash_v1 = "c" * 64
        script_hash_v2 = "d" * 64
        src_hash_1 = "1" * 64
        src_hash_2 = "2" * 64
        src_hash_3 = "3" * 64

        caches = [
            # Legacy 3-hash entries on Linux build (pre-migration)
            {
                "id": 701,
                "ref": "refs/heads/main",
                "key": f"rust-target-build-Linux-X64-{tc_hash}-{lock_hash}-{src_hash_1}",
                "created_at": "2026-12-19T04:16:00Z",
                "last_accessed_at": "2026-12-19T04:16:00Z",
                "size_in_bytes": 150_000_000,
            },
            {
                "id": 702,
                "ref": "refs/heads/main",
                "key": f"rust-target-build-Linux-X64-{tc_hash}-{lock_hash}-{src_hash_2}",
                "created_at": "2026-12-19T05:16:00Z",
                "last_accessed_at": "2026-12-19T05:16:00Z",
                "size_in_bytes": 150_000_000,
            },
            # New 4-hash script-versioned entries on the same Linux build lane
            {
                "id": 703,
                "ref": "refs/heads/main",
                "key": f"rust-target-build-Linux-X64-{tc_hash}-{lock_hash}-{script_hash_v1}-{src_hash_2}",
                "created_at": "2026-12-19T06:16:00Z",
                "last_accessed_at": "2026-12-19T06:16:00Z",
                "size_in_bytes": 150_000_000,
            },
            {
                "id": 704,
                "ref": "refs/heads/main",
                "key": f"rust-target-build-Linux-X64-{tc_hash}-{lock_hash}-{script_hash_v2}-{src_hash_3}",
                "created_at": "2026-12-19T07:16:00Z",
                "last_accessed_at": "2026-12-19T07:16:00Z",
                "size_in_bytes": 150_000_000,
            },
            # Windows NoDefaultTests: 2 legacy + 1 script-versioned -> keep newest 2 (802, 803), delete 801
            {
                "id": 801,
                "ref": "refs/heads/main",
                "key": f"rust-target-NoDefaultTests-Windows-X64-{tc_hash}-{lock_hash}-{src_hash_1}",
                "created_at": "2026-12-19T04:16:00Z",
                "last_accessed_at": "2026-12-19T04:16:00Z",
                "size_in_bytes": 120_000_000,
            },
            {
                "id": 802,
                "ref": "refs/heads/main",
                "key": f"rust-target-NoDefaultTests-Windows-X64-{tc_hash}-{lock_hash}-{src_hash_2}",
                "created_at": "2026-12-19T05:16:00Z",
                "last_accessed_at": "2026-12-19T05:16:00Z",
                "size_in_bytes": 120_000_000,
            },
            {
                "id": 803,
                "ref": "refs/heads/main",
                "key": f"rust-target-NoDefaultTests-Windows-X64-{tc_hash}-{lock_hash}-{script_hash_v1}-{src_hash_2}",
                "created_at": "2026-12-19T06:16:00Z",
                "last_accessed_at": "2026-12-19T06:16:00Z",
                "size_in_bytes": 120_000_000,
            },
        ]

        env, deleted_log = self.make_gh_stub(caches)
        proc = self.run_script(env, "--ref", "refs/heads/main", "--keep", "2", "--now", "2026-12-19T12:00:00Z")
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)

        deleted_ids = [line.strip() for line in deleted_log.read_text(encoding="utf-8").splitlines() if line.strip()]
        self.assertEqual(set(deleted_ids), {"701", "702", "801"})

    def test_prunes_all_three_families_and_protects_tool_caches(self) -> None:
        caches = [
            # rust-target-* (keep 1002, delete 1001)
            self._cache_entry(1001, "refs/heads/main", "rust-target-build-Linux-X64-tc1-lock1-src1", "2026-12-18T01:00:00Z", "2026-12-18T01:00:00Z", 300_000_000),
            self._cache_entry(1002, "refs/heads/main", "rust-target-build-Linux-X64-tc1-lock1-src2", "2026-12-19T01:00:00Z", "2026-12-19T01:00:00Z", 310_000_000),
            # v0-rust-cargo-registry-Linux-X64-* (keep 1102, delete 1101)
            self._cache_entry(1101, "refs/heads/main", "v0-rust-cargo-registry-Linux-X64-tc1-lock1", "2026-12-17T01:00:00Z", "2026-12-18T01:00:00Z", 140_000_000),
            self._cache_entry(1102, "refs/heads/main", "v0-rust-cargo-registry-Linux-X64-tc2-lock2", "2026-12-19T02:00:00Z", "2026-12-19T02:00:00Z", 145_000_000),
            # v0-rust-cargo-registry-Windows-X64-* (separate OS group; keep 1104, delete 1103)
            self._cache_entry(1103, "refs/heads/main", "v0-rust-cargo-registry-Windows-X64-tc1-lock1", "2026-12-17T01:00:00Z", "2026-12-18T01:00:00Z", 135_000_000),
            self._cache_entry(1104, "refs/heads/main", "v0-rust-cargo-registry-Windows-X64-tc1-lock2", "2026-12-19T02:00:00Z", "2026-12-19T02:00:00Z", 138_000_000),
            # v0-rust-shard-Linux-X64-* (keep 1202, delete 1201)
            self._cache_entry(1201, "refs/heads/main", "v0-rust-shard-Linux-X64-lock1", "2026-12-17T01:00:00Z", "2026-12-17T01:00:00Z", 130_000_000),
            self._cache_entry(1202, "refs/heads/main", "v0-rust-shard-Linux-X64-lock2", "2026-12-18T01:00:00Z", "2026-12-18T01:00:00Z", 132_000_000),
            # v0-rust-codeql-Linux-X64-* (keep 1302, delete 1301)
            self._cache_entry(1301, "refs/heads/main", "v0-rust-codeql-Linux-X64-tc1-lock1", "2026-12-17T01:00:00Z", "2026-12-17T01:00:00Z", 160_000_000),
            self._cache_entry(1302, "refs/heads/main", "v0-rust-codeql-Linux-X64-tc1-lock2", "2026-12-19T03:00:00Z", "2026-12-19T03:00:00Z", 165_000_000),
            # v0-rust-bench-Linux-* without arch token (keep 1402, delete 1401)
            self._cache_entry(1401, "refs/heads/main", "v0-rust-bench-Linux-aaaaaaaa-11111111", "2026-12-17T01:00:00Z", "2026-12-17T01:00:00Z", 120_000_000),
            self._cache_entry(1402, "refs/heads/main", "v0-rust-bench-Linux-bbbbbbbb-22222222", "2026-12-19T04:00:00Z", "2026-12-19T04:00:00Z", 125_000_000),
            # codeql-rust-target-Linux-X64-* (keep 1502, delete 1501)
            self._cache_entry(1501, "refs/heads/main", "codeql-rust-target-Linux-X64-tc1-lock1", "2026-12-17T01:00:00Z", "2026-12-17T01:00:00Z", 350_000_000),
            self._cache_entry(1502, "refs/heads/main", "codeql-rust-target-Linux-X64-tc1-lock2", "2026-12-19T05:00:00Z", "2026-12-19T05:00:00Z", 360_000_000),
            # Pinned tool and toolchain caches must NEVER be deleted
            self._cache_entry(1601, "refs/heads/main", "rust-toolchain-Linux-X64-1.100.1", "2026-12-10T00:00:00Z", "2026-12-19T00:00:00Z", 200_000_000),
            self._cache_entry(1602, "refs/heads/main", "mold-Linux-X64-3.0.0", "2026-12-10T00:00:00Z", "2026-12-19T00:00:00Z", 20_000_000),
            self._cache_entry(1603, "refs/heads/main", "cargo-deny-Linux-X64-0.22.3", "2026-12-10T00:00:00Z", "2026-12-19T00:00:00Z", 15_000_000),
            self._cache_entry(1604, "refs/heads/main", "gitleaks-cache-Linux-X64-8.24.3", "2026-12-10T00:00:00Z", "2026-12-19T00:00:00Z", 10_000_000),
            self._cache_entry(1605, "refs/heads/main", "cargo-nextest-Linux-X64-0.9.152", "2026-12-10T00:00:00Z", "2026-12-19T00:00:00Z", 25_000_000),
        ]

        env, deleted_log = self.make_gh_stub(caches)
        proc = self.run_script(env, "--ref", "refs/heads/main", "--keep", "1", "--now", "2026-12-20T00:00:00Z")
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)

        deleted_ids = [line.strip() for line in deleted_log.read_text(encoding="utf-8").splitlines() if line.strip()]
        self.assertEqual(set(deleted_ids), {"1001", "1101", "1103", "1201", "1301", "1401", "1501"})
        self.assertIn("family=rust-target:", proc.stdout)
        self.assertIn("family=v0-rust:", proc.stdout)
        self.assertIn("family=codeql-rust-target:", proc.stdout)

    def test_prunes_closed_and_inactive_pr_caches_while_preserving_active_prs(self) -> None:
        caches = [
            # Closed PR #457 (recent, but PR is closed -> delete)
            {
                "id": 2001,
                "ref": "refs/pull/457/merge",
                "key": "v0-rust-bench-Linux-aaaaaaaa-11111111",
                "created_at": "2026-12-20T05:00:00Z",
                "last_accessed_at": "2026-12-20T05:00:00Z",
                "size_in_bytes": 120_000_000,
            },
            # Open PR #467 (inactive 5 days > 3d threshold -> delete)
            {
                "id": 2002,
                "ref": "refs/pull/467/merge",
                "key": "v0-rust-bench-Linux-bbbbbbbb-22222222",
                "created_at": "2026-12-14T00:00:00Z",
                "last_accessed_at": "2026-12-15T00:00:00Z",
                "size_in_bytes": 120_000_000,
            },
            # Open PR #468 (active 1 day ago <= 3d threshold -> keep)
            {
                "id": 2003,
                "ref": "refs/pull/468/merge",
                "key": "v0-rust-bench-Linux-cccccccc-33333333",
                "created_at": "2026-12-19T00:00:00Z",
                "last_accessed_at": "2026-12-19T06:00:00Z",
                "size_in_bytes": 120_000_000,
            },
            # Closed PR #469 with tool cache -> delete all keys on closed PR refs
            {
                "id": 2004,
                "ref": "refs/pull/469/merge",
                "key": "mold-Linux-X64-3.0.0",
                "created_at": "2026-12-10T00:00:00Z",
                "last_accessed_at": "2026-12-10T00:00:00Z",
                "size_in_bytes": 20_000_000,
            },
            # Open active PR #468 with tool cache -> keep while PR is open and active
            {
                "id": 2006,
                "ref": "refs/pull/468/merge",
                "key": "cargo-nextest-Linux-X64-0.9.152",
                "created_at": "2026-12-19T00:00:00Z",
                "last_accessed_at": "2026-12-19T12:00:00Z",
                "size_in_bytes": 10_000_000,
            },
            # Non-PR feature branch -> untouched
            {
                "id": 2005,
                "ref": "refs/heads/feature-x",
                "key": "v0-rust-bench-Linux-dddddddd-44444444",
                "created_at": "2026-12-10T00:00:00Z",
                "last_accessed_at": "2026-12-10T00:00:00Z",
                "size_in_bytes": 120_000_000,
            },
        ]

        pr_states = {457: "closed", 467: "open", 468: "open", 469: "closed"}
        env, deleted_log = self.make_gh_stub(caches, pr_states=pr_states)

        # Dry-run flags 2001, 2002, and 2004 without deleting
        dry = self.run_script(env, "--dry-run", "--pr-max-age-days", "3", "--now", "2026-12-20T06:00:00Z")
        self.assertEqual(dry.returncode, 0, dry.stdout + dry.stderr)
        self.assertIn("family=stale-pr:", dry.stdout)
        self.assertIn("[dry-run] would delete id=2001", dry.stdout)
        self.assertIn("[dry-run] would delete id=2002", dry.stdout)
        self.assertIn("[dry-run] would delete id=2004", dry.stdout)
        self.assertNotIn("id=2003", dry.stdout)
        self.assertNotIn("id=2005", dry.stdout)
        self.assertNotIn("id=2006", dry.stdout)
        self.assertEqual(deleted_log.read_text(encoding="utf-8").strip(), "")

        # --no-prune-stale-prs skips PR caches entirely
        no_pr = self.run_script(env, "--no-prune-stale-prs", "--now", "2026-12-20T06:00:00Z")
        self.assertEqual(no_pr.returncode, 0, no_pr.stdout + no_pr.stderr)
        self.assertEqual(deleted_log.read_text(encoding="utf-8").strip(), "")

        # Live run deletes 2001, 2002, and 2004
        live = self.run_script(env, "--pr-max-age-days", "3", "--now", "2026-12-20T06:00:00Z")
        self.assertEqual(live.returncode, 0, live.stdout + live.stderr)
        deleted_ids = [line.strip() for line in deleted_log.read_text(encoding="utf-8").splitlines() if line.strip()]
        self.assertEqual(set(deleted_ids), {"2001", "2002", "2004"})

    def test_inventory_fixture_prunes_stale_pr_tool_caches_and_orphaned_main_families(self) -> None:
        # Matches the 2026-12-21 inventory shape: 9 stale PR cargo-nextest-* entries,
        # 2 orphaned v0-rust-shard-* entries on main, active main caches, and old pinned tool caches on main.
        stale_pr_entries = [
            (3001, 472, "cargo-nextest-Linux-X64-0.9.152"),
            (3002, 472, "cargo-nextest-Windows-X64-0.9.152"),
            (3003, 488, "cargo-nextest-Linux-X64-0.9.152"),
            (3004, 511, "cargo-nextest-Linux-X64-0.9.152"),
            (3005, 511, "cargo-nextest-Windows-X64-0.9.152"),
            (3006, 512, "cargo-nextest-Linux-X64-0.9.152"),
            (3007, 526, "cargo-nextest-Linux-X64-0.9.152"),
            (3008, 526, "cargo-nextest-Windows-X64-0.9.152"),
            (3009, 530, "cargo-nextest-Linux-X64-0.9.152"),
        ]
        caches = [
            {
                "id": cid,
                "ref": f"refs/pull/{pr_num}/merge",
                "key": key,
                "created_at": "2026-12-18T00:00:00Z",
                "last_accessed_at": "2026-12-18T00:00:00Z",
                "size_in_bytes": 10_485_760,
            }
            for cid, pr_num, key in stale_pr_entries
        ]
        caches.extend(
            [
                # Two orphaned v0-rust-shard-* entries on main (> 5 days inactive -> expire)
                {
                    "id": 12462751431,
                    "ref": "refs/heads/main",
                    "key": "v0-rust-shard-Linux-X64-oldlock1",
                    "created_at": "2026-12-14T00:00:00Z",
                    "last_accessed_at": "2026-12-15T00:00:00Z",
                    "size_in_bytes": 68_262_297,
                },
                {
                    "id": 12462766988,
                    "ref": "refs/heads/main",
                    "key": "v0-rust-shard-Windows-X64-oldlock1",
                    "created_at": "2026-12-14T00:00:00Z",
                    "last_accessed_at": "2026-12-15T06:00:00Z",
                    "size_in_bytes": 68_262_297,
                },
                # Active managed cache on main (1 day old -> keep)
                {
                    "id": 4001,
                    "ref": "refs/heads/main",
                    "key": "v0-rust-cargo-registry-Linux-X64-tc1-lock2",
                    "created_at": "2026-12-20T00:00:00Z",
                    "last_accessed_at": "2026-12-20T12:00:00Z",
                    "size_in_bytes": 140_000_000,
                },
                # Old pinned tool caches on main (30 days old -> NEVER delete)
                {
                    "id": 4002,
                    "ref": "refs/heads/main",
                    "key": "cargo-nextest-Linux-X64-0.9.152",
                    "created_at": "2026-11-20T00:00:00Z",
                    "last_accessed_at": "2026-11-20T00:00:00Z",
                    "size_in_bytes": 10_485_760,
                },
                {
                    "id": 4003,
                    "ref": "refs/heads/main",
                    "key": "rust-toolchain-Linux-X64-1.100.1",
                    "created_at": "2026-11-20T00:00:00Z",
                    "last_accessed_at": "2026-11-20T00:00:00Z",
                    "size_in_bytes": 200_000_000,
                },
                {
                    "id": 4004,
                    "ref": "refs/heads/main",
                    "key": "mold-Linux-X64-3.0.0",
                    "created_at": "2026-11-20T00:00:00Z",
                    "last_accessed_at": "2026-11-20T00:00:00Z",
                    "size_in_bytes": 20_000_000,
                },
                {
                    "id": 4005,
                    "ref": "refs/heads/main",
                    "key": "cargo-deny-Linux-X64-0.22.3",
                    "created_at": "2026-11-20T00:00:00Z",
                    "last_accessed_at": "2026-11-20T00:00:00Z",
                    "size_in_bytes": 15_000_000,
                },
                {
                    "id": 4006,
                    "ref": "refs/heads/main",
                    "key": "gitleaks-cache-Linux-X64-8.24.3",
                    "created_at": "2026-11-20T00:00:00Z",
                    "last_accessed_at": "2026-11-20T00:00:00Z",
                    "size_in_bytes": 10_000_000,
                },
            ]
        )

        pr_states = {472: "closed", 488: "closed", 511: "closed", 512: "closed", 526: "closed", 530: "open"}
        env, deleted_log = self.make_gh_stub(caches, pr_states=pr_states)
        now_iso = "2026-12-21T12:00:00Z"

        # Dry-run lists all 9 stale PR tool caches and both expired main shard caches
        dry = self.run_script(env, "--dry-run", "--now", now_iso)
        self.assertEqual(dry.returncode, 0, dry.stdout + dry.stderr)
        self.assertEqual(deleted_log.read_text(encoding="utf-8").strip(), "")
        self.assertIn("family=v0-rust:", dry.stdout)
        self.assertIn("family=stale-pr:", dry.stdout)
        self.assertIn("stale main cache", dry.stdout)
        for expected_id in [cid for cid, _, _ in stale_pr_entries] + [12462751431, 12462766988]:
            self.assertIn(f"[dry-run] would delete id={expected_id}", dry.stdout)
        for protected_id in (4001, 4002, 4003, 4004, 4005, 4006):
            self.assertNotIn(f"id={protected_id}", dry.stdout)

        # Live run deletes all 11 leaked entries and leaves active + pinned main caches untouched
        live = self.run_script(env, "--now", now_iso)
        self.assertEqual(live.returncode, 0, live.stdout + live.stderr)
        deleted_ids = [line.strip() for line in deleted_log.read_text(encoding="utf-8").splitlines() if line.strip()]
        expected_deleted = {str(cid) for cid, _, _ in stale_pr_entries} | {"12462751431", "12462766988"}
        self.assertEqual(set(deleted_ids), expected_deleted)

    def test_main_max_age_days_opt_out_created_at_fallback_and_arg_validation(self) -> None:
        caches = [
            # Orphaned cache with missing last_accessed_at -> falls back to created_at (6 days old)
            {
                "id": 5001,
                "ref": "refs/heads/main",
                "key": "v0-rust-shard-Linux-X64-legacy",
                "created_at": "2026-12-15T00:00:00Z",
                "last_accessed_at": None,
                "size_in_bytes": 50_000_000,
            },
            # Active cache at exactly 5.0 days -> kept (strictly greater than threshold)
            {
                "id": 5002,
                "ref": "refs/heads/main",
                "key": "codeql-rust-target-Linux-X64-tc1",
                "created_at": "2026-12-16T00:00:00Z",
                "last_accessed_at": "2026-12-16T00:00:00Z",
                "size_in_bytes": 50_000_000,
            },
        ]
        env, deleted_log = self.make_gh_stub(caches)
        now_iso = "2026-12-21T00:00:00Z"

        # --main-max-age-days 0 disables main expiration
        opt_out = self.run_script(env, "--main-max-age-days", "0", "--now", now_iso)
        self.assertEqual(opt_out.returncode, 0, opt_out.stdout + opt_out.stderr)
        self.assertEqual(deleted_log.read_text(encoding="utf-8").strip(), "")

        # Default 5-day TTL deletes 5001 via created_at fallback and keeps 5002 at exact boundary
        default_ttl = self.run_script(env, "--now", now_iso)
        self.assertEqual(default_ttl.returncode, 0, default_ttl.stdout + default_ttl.stderr)
        deleted_ids = [line.strip() for line in deleted_log.read_text(encoding="utf-8").splitlines() if line.strip()]
        self.assertEqual(deleted_ids, ["5001"])
        self.assertIn("stale main cache in v0-rust-shard-Linux-X64", default_ttl.stdout)

        # Invalid CLI arguments exit with code 2
        bad_ttl = self.run_script(env, "--main-max-age-days", "-1")
        self.assertEqual(bad_ttl.returncode, 2)
        bad_workers = self.run_script(env, "--max-workers", "0")
        self.assertEqual(bad_workers.returncode, 2)

    def test_concurrent_api_calls_preserve_deterministic_order_404_tolerance_and_error_exit(self) -> None:
        caches = [
            self._cache_entry(6001, "refs/pull/101/merge", "cargo-nextest-Linux-X64-0.9.152", "2026-12-18T00:00:00Z", "2026-12-18T00:00:00Z", 10_000_000),
            self._cache_entry(6002, "refs/pull/102/merge", "mold-Linux-X64-3.0.0", "2026-12-18T00:00:00Z", "2026-12-18T00:00:00Z", 20_000_000),
            self._cache_entry(6003, "refs/pull/103/merge", "cargo-deny-Linux-X64-0.22.3", "2026-12-18T00:00:00Z", "2026-12-18T00:00:00Z", 15_000_000),
            self._cache_entry(6004, "refs/pull/104/merge", "rust-toolchain-Linux-X64-1.100.1", "2026-12-18T00:00:00Z", "2026-12-18T00:00:00Z", 200_000_000),
        ]
        pr_states = {101: "closed", 102: "closed", 103: "closed", 104: "closed"}

        # Concurrent run with 404 on id=6002 succeeds and logs in deterministic PR/id order
        env_404, deleted_log = self.make_gh_stub(caches, not_found_ids={6002}, pr_states=pr_states)
        ok_proc = self.run_script(env_404, "--max-workers", "4", "--now", "2026-12-21T00:00:00Z")
        self.assertEqual(ok_proc.returncode, 0, ok_proc.stdout + ok_proc.stderr)
        deleted_ids = [line.strip() for line in deleted_log.read_text(encoding="utf-8").splitlines() if line.strip()]
        self.assertEqual(set(deleted_ids), {"6001", "6002", "6003", "6004"})
        action_lines = [
            line.strip()
            for line in ok_proc.stdout.splitlines()
            if line.strip().startswith(("deleted id=", "skipped id="))
        ]
        self.assertEqual(len(action_lines), 4)
        self.assertTrue(action_lines[0].startswith("deleted id=6001 "))
        self.assertTrue(action_lines[1].startswith("skipped id=6002 (already deleted (404))"))
        self.assertTrue(action_lines[2].startswith("deleted id=6003 "))
        self.assertTrue(action_lines[3].startswith("deleted id=6004 "))

        # Non-404 error on id=6003 surfaces error on stderr and exits with code 1
        env_err, _ = self.make_gh_stub(caches, not_found_ids={6002}, fail_ids={6003}, pr_states=pr_states)
        err_proc = self.run_script(env_err, "--max-workers", "4", "--now", "2026-12-21T00:00:00Z")
        self.assertEqual(err_proc.returncode, 1, err_proc.stdout + err_proc.stderr)
        self.assertIn("failed to delete cache 6003", err_proc.stderr)

    def _cache_entry(self, cid: int, ref: str, key: str, created: str, accessed: str, size: int) -> dict[str, object]:
        return {"id": cid, "ref": ref, "key": key, "created_at": created, "last_accessed_at": accessed, "size_in_bytes": size}

    def test_daily_bucket_keys_group_by_lane_and_keep_newest_day(self) -> None:
        tc, lock, p1, p2, mf, src = ("a" * 64, "b" * 64, "c" * 64, "d" * 64, "e" * 64, "f" * 64)
        caches = [
            # Linux build: legacy source-hashed entry + two daily-bucket entries -> keep newest day (7003)
            self._cache_entry(7001, "refs/heads/main", f"rust-target-build-Linux-X64-{tc}-{lock}-{p1}-{src}", "2026-12-21T12:00:00Z", "2026-12-21T12:00:00Z", 310_000_000),
            self._cache_entry(7002, "refs/heads/main", f"rust-target-build-Linux-X64-{tc}-{lock}-{p2}-{mf}-2026-12-22", "2026-12-22T01:00:00Z", "2026-12-22T23:00:00Z", 310_000_000),
            self._cache_entry(7003, "refs/heads/main", f"rust-target-build-Linux-X64-{tc}-{lock}-{p2}-{mf}-2026-12-23", "2026-12-23T00:15:00Z", "2026-12-23T00:15:00Z", 310_000_000),
            # Windows NoDefaultTests: two daily-bucket entries -> keep newest day (7102)
            self._cache_entry(7101, "refs/heads/main", f"rust-target-NoDefaultTests-Windows-X64-{tc}-{lock}-{p2}-{mf}-2026-12-22", "2026-12-22T02:00:00Z", "2026-12-22T18:00:00Z", 200_000_000),
            self._cache_entry(7102, "refs/heads/main", f"rust-target-NoDefaultTests-Windows-X64-{tc}-{lock}-{p2}-{mf}-2026-12-23", "2026-12-23T00:20:00Z", "2026-12-23T00:20:00Z", 200_000_000),
        ]
        env, deleted_log = self.make_gh_stub(caches)
        proc = self.run_script(env, "--ref", "refs/heads/main", "--keep", "1", "--now", "2026-12-23T12:00:00Z")
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        deleted_ids = [line.strip() for line in deleted_log.read_text(encoding="utf-8").splitlines() if line.strip()]
        self.assertEqual(set(deleted_ids), {"7001", "7002", "7101"})

    def test_classify_and_prune_action_build_caches(self) -> None:
        mod = _load_prune_gha_module()
        for key, expected_group in (
            ("ord-verify-proof-build-Linux-X64-tc1-lock1-src1", "ord-verify-proof-build-Linux-X64"),
            ("ord-verify-proof-build-macOS-ARM64-tc1-lock1-src1", "ord-verify-proof-build-macOS-ARM64"),
            ("pqvcs-sign-build-Linux-X64-tc1-lock1-src1", "pqvcs-sign-build-Linux-X64"),
            ("pqvcs-build-firewall-Linux-X64-hash1", "pqvcs-build-firewall-Linux-X64"),
        ):
            self.assertEqual(mod.classify_cache_key(key), ("action-build", expected_group))
        for unmanaged in (
            "ord-verify-proof-build-Linux-X64", "pqvcs-sign-build-Linux-X64", "pqvcs-build-firewall-Linux-X64",
            "ord-verify-proof-toolchain-Linux-X64-tc1", "rust-toolchain-Linux-X64-1.100.1", "mold-Linux-X64-3.0.0",
            "cargo-deny-Linux-X64-0.22.3", "gitleaks-cache-Linux-X64-8.24.3", "cargo-nextest-Linux-X64-0.9.152",
        ):
            self.assertIsNone(mod.classify_cache_key(unmanaged), unmanaged)
        self.assertIn("action-build", mod.FAMILY_ORDER)
        self.assertNotIn("ord-verify-proof-toolchain", mod.FAMILY_ORDER)

        caches = [
            # Three ord-verify-proof-build-Linux-X64-* on main -> keep newest (7003), delete 7001 and 7002
            self._cache_entry(7001, "refs/heads/main", "ord-verify-proof-build-Linux-X64-tc1-lock1-src1", "2026-12-19T01:00:00Z", "2026-12-19T01:00:00Z", 69_000_000),
            self._cache_entry(7002, "refs/heads/main", "ord-verify-proof-build-Linux-X64-tc1-lock1-src2", "2026-12-20T01:00:00Z", "2026-12-20T01:00:00Z", 69_000_000),
            self._cache_entry(7003, "refs/heads/main", "ord-verify-proof-build-Linux-X64-tc1-lock1-src3", "2026-12-21T01:00:00Z", "2026-12-21T01:00:00Z", 69_000_000),
            # Two pqvcs-sign-build-Linux-X64-* on main -> keep newest (7012), delete 7011
            self._cache_entry(7011, "refs/heads/main", "pqvcs-sign-build-Linux-X64-tc1-lock1-src1", "2026-12-19T01:00:00Z", "2026-12-19T01:00:00Z", 45_000_000),
            self._cache_entry(7012, "refs/heads/main", "pqvcs-sign-build-Linux-X64-tc1-lock1-src2", "2026-12-21T01:00:00Z", "2026-12-21T01:00:00Z", 45_000_000),
            # Two pqvcs-build-firewall-Linux-X64-* on main -> keep newest (7022), delete 7021
            self._cache_entry(7021, "refs/heads/main", "pqvcs-build-firewall-Linux-X64-hash1", "2026-12-19T01:00:00Z", "2026-12-19T01:00:00Z", 20_000_000),
            self._cache_entry(7022, "refs/heads/main", "pqvcs-build-firewall-Linux-X64-hash2", "2026-12-21T01:00:00Z", "2026-12-21T01:00:00Z", 20_000_000),
            # Single stale pqvcs-sign-build-macOS-ARM64-* (> 5d inactive) -> expired by --main-max-age-days
            self._cache_entry(7031, "refs/heads/main", "pqvcs-sign-build-macOS-ARM64-tc1-lock1-src1", "2026-12-14T01:00:00Z", "2026-12-14T01:00:00Z", 40_000_000),
            # Pinned ord-verify-proof-toolchain-* and rust-toolchain-* on main -> NEVER deleted (even if old)
            self._cache_entry(7101, "refs/heads/main", "ord-verify-proof-toolchain-Linux-X64-tc1", "2026-11-20T01:00:00Z", "2026-11-20T01:00:00Z", 209_000_000),
            self._cache_entry(7102, "refs/heads/main", "ord-verify-proof-toolchain-Linux-X64-tc2", "2026-12-14T01:00:00Z", "2026-12-14T01:00:00Z", 209_000_000),
            self._cache_entry(7301, "refs/heads/main", "rust-toolchain-Linux-X64-1.100.1", "2026-11-20T00:00:00Z", "2026-11-20T00:00:00Z", 209_000_000),
            # Closed PR verify-proof build cache -> deleted as stale-pr
            self._cache_entry(7201, "refs/pull/555/merge", "ord-verify-proof-build-Linux-X64-tc1-lock1-prsrc", "2026-12-21T00:00:00Z", "2026-12-21T00:00:00Z", 69_000_000),
        ]

        env, deleted_log = self.make_gh_stub(caches, pr_states={555: "closed"})
        now_iso = "2026-12-21T12:00:00Z"

        dry = self.run_script(env, "--ref", "refs/heads/main", "--keep", "1", "--dry-run", "--now", now_iso)
        self.assertEqual(dry.returncode, 0, dry.stdout + dry.stderr)
        self.assertIn("family=action-build: keeping 3 (", dry.stdout)
        self.assertIn("pruning 5 (", dry.stdout)
        self.assertIn("family=stale-pr:", dry.stdout)
        self.assertIn("stale main cache in pqvcs-sign-build-macOS-ARM64", dry.stdout)
        for expected_id in (7001, 7002, 7011, 7021, 7031, 7201):
            self.assertIn(f"[dry-run] would delete id={expected_id}", dry.stdout)
        for kept_id in (7003, 7012, 7022, 7101, 7102, 7301):
            self.assertNotIn(f"id={kept_id}", dry.stdout)
        self.assertEqual(deleted_log.read_text(encoding="utf-8").strip(), "")

        live = self.run_script(env, "--ref", "refs/heads/main", "--keep", "1", "--now", now_iso)
        self.assertEqual(live.returncode, 0, live.stdout + live.stderr)
        deleted_ids = [line.strip() for line in deleted_log.read_text(encoding="utf-8").splitlines() if line.strip()]
        self.assertEqual(set(deleted_ids), {"7001", "7002", "7011", "7021", "7031", "7201"})

    def test_classify_and_prune_cargo_deny_advisory_db_caches(self) -> None:
        mod = _load_prune_gha_module()
        for key, expected_group in (
            ("cargo-deny-advisory-db-Linux-X64-2026-12-22", "cargo-deny-advisory-db-Linux-X64"),
            ("cargo-deny-advisory-db-Windows-X64-2026-12-23", "cargo-deny-advisory-db-Windows-X64"),
        ):
            self.assertEqual(mod.classify_cache_key(key), ("cargo-deny-advisory-db", expected_group))
        for unmanaged in ("cargo-deny-advisory-db-Linux-X64", "cargo-deny-Linux-X64-0.22.3", "cargo-deny-Windows-X64-0.22.3"):
            self.assertIsNone(mod.classify_cache_key(unmanaged), unmanaged)
        self.assertIn("cargo-deny-advisory-db", mod.FAMILY_ORDER)

        caches = [
            # Linux daily advisory-db caches -> keep newest (8003), delete 8001 and 8002
            self._cache_entry(8001, "refs/heads/main", "cargo-deny-advisory-db-Linux-X64-2026-12-21", "2026-12-21T01:00:00Z", "2026-12-21T01:00:00Z", 22_000_000),
            self._cache_entry(8002, "refs/heads/main", "cargo-deny-advisory-db-Linux-X64-2026-12-22", "2026-12-22T01:00:00Z", "2026-12-22T01:00:00Z", 22_000_000),
            self._cache_entry(8003, "refs/heads/main", "cargo-deny-advisory-db-Linux-X64-2026-12-23", "2026-12-23T01:00:00Z", "2026-12-23T01:00:00Z", 22_000_000),
            # Windows daily advisory-db caches -> keep newest (8012), delete 8011
            self._cache_entry(8011, "refs/heads/main", "cargo-deny-advisory-db-Windows-X64-2026-12-22", "2026-12-22T01:00:00Z", "2026-12-22T01:00:00Z", 22_000_000),
            self._cache_entry(8012, "refs/heads/main", "cargo-deny-advisory-db-Windows-X64-2026-12-23", "2026-12-23T01:00:00Z", "2026-12-23T01:00:00Z", 22_000_000),
            # Pinned cargo-deny binary caches on main -> NEVER deleted (even if old)
            self._cache_entry(8101, "refs/heads/main", "cargo-deny-Linux-X64-0.22.3", "2026-11-20T01:00:00Z", "2026-11-20T01:00:00Z", 15_000_000),
            self._cache_entry(8102, "refs/heads/main", "cargo-deny-Windows-X64-0.22.3", "2026-11-20T01:00:00Z", "2026-11-20T01:00:00Z", 15_000_000),
        ]
        plan = mod.plan_cache_pruning(caches, target_ref="refs/heads/main", keep=1, now=mod.parse_iso_timestamp("2026-12-23T12:00:00Z"))
        self.assertEqual([entry["id"] for entry in plan.kept], [8003, 8012])
        self.assertEqual({action.entry["id"] for action in plan.to_delete}, {8001, 8002, 8011})
        self.assertTrue(all(action.family == "cargo-deny-advisory-db" for action in plan.to_delete))

        env, deleted_log = self.make_gh_stub(caches)
        live = self.run_script(env, "--ref", "refs/heads/main", "--keep", "1", "--now", "2026-12-23T12:00:00Z")
        self.assertEqual(live.returncode, 0, live.stdout + live.stderr)
        self.assertIn("family=cargo-deny-advisory-db: keeping 2 (", live.stdout)
        deleted_ids = [line.strip() for line in deleted_log.read_text(encoding="utf-8").splitlines() if line.strip()]
        self.assertEqual(set(deleted_ids), {"8001", "8002", "8011"})

    def test_deduplicates_open_pr_managed_caches_and_preserves_age_only_and_closed_pr_pruning(self) -> None:
        mod, s, g, c, t = _load_prune_gha_module(), "pqvcs-sign-build-Linux-X64-release-dist-tc1-lock1-", "rust-target-build-Linux-X64-tc1-lock1-", "sccache-gha-Linux-X64-tc1-", lambda h: f"2026-12-25T0{h}:00:00Z"
        caches = [self._cache_entry(cid, f"refs/pull/{pr}/merge", k, ts, ts, sz) for cid, pr, k, ts, sz in (
            (9001, 610, s + "src1", t(1), 60_000_000), (9002, 610, s + "src2", t(2), 60_000_000), (9003, 610, s + "src3", t(3), 60_000_000), (9011, 610, g + "src1", t(1), 150_000_000),
            (9012, 610, g + "src2", t(4), 150_000_000), (9021, 610, c + "unit1", t(1), 5_000_000), (9022, 610, c + "unit2", t(2), 5_000_000), (9031, 610, "mold-Linux-X64-3.0.0", t(1), 20_000_000),
            (9032, 610, "cargo-nextest-Linux-X64-0.9.152", t(2), 10_000_000), (9041, 611, s + "src1", t(1), 60_000_000), (9042, 611, s + "src2", t(5), 60_000_000),
            (9051, 612, s + "old", "2026-12-20T01:00:00Z", 60_000_000), (9061, 613, s + "closed", t(6), 60_000_000), (9062, 613, c + "closed", t(6), 5_000_000))]
        pr_states = {610: "open", 611: "open", 612: "open", 613: "closed"}
        p1, p2 = (mod.plan_cache_pruning(caches, target_ref="refs/heads/main", keep=k, pr_states=pr_states, pr_max_age_days=3, now=mod.parse_iso_timestamp("2026-12-26T00:00:00Z")) for k in (1, 2))
        self.assertEqual(({e["id"] for e in p1.kept}, {a.entry["id"] for a in p1.to_delete}, {e["id"] for e in p2.kept}, {a.entry["id"] for a in p2.to_delete}), ({9003, 9012, 9021, 9022, 9031, 9032, 9042}, {9001, 9002, 9011, 9041, 9051, 9061, 9062}, {9002, 9003, 9011, 9012, 9021, 9022, 9031, 9032, 9041, 9042}, {9001, 9051, 9061, 9062}))
        reasons = {a.entry["id"]: a.reason for a in p1.to_delete}
        self.assertTrue(all(f in reasons[i] for i, f in ((9001, "superseded on PR #610 in pqvcs-sign-build-Linux-X64"), (9002, "superseded on PR #610 in pqvcs-sign-build-Linux-X64"), (9011, "superseded on PR #610 in rust-target-build-Linux-X64"), (9041, "superseded on PR #611 in pqvcs-sign-build-Linux-X64"), (9051, "inactive PR #612"))) and (reasons[9061], reasons[9062]) == ("closed PR #613", "closed PR #613"))
        env, deleted_log = self.make_gh_stub(caches, pr_states=pr_states)
        live = self.run_script(env, "--ref", "refs/heads/main", "--keep", "1", "--pr-max-age-days", "3", "--now", "2026-12-26T00:00:00Z")
        self.assertEqual((live.returncode, {x.strip() for x in deleted_log.read_text(encoding="utf-8").splitlines() if x.strip()}), (0, {"9001", "9002", "9011", "9041", "9051", "9061", "9062"}))

    def test_classify_and_prune_packed_registry_and_aws_lc_prefix_caches(self) -> None:
        mod = _load_prune_gha_module()
        for key, expected in (
            ("cargo-registry-packed-Windows-X64-tc1-lock1", ("cargo-registry-packed", "cargo-registry-packed-Windows-X64")),
            ("aws-lc-prefix-v1-Linux-X64-0.47.0-abc123", ("aws-lc-prefix", "aws-lc-prefix-Linux-X64")),
            ("aws-lc-prefix-macOS-ARM64-0.47.0-def456", ("aws-lc-prefix", "aws-lc-prefix-macOS-ARM64")),
        ):
            self.assertEqual(mod.classify_cache_key(key), expected)
        for unmanaged in ("playwright-chromium-Linux-X64-1.65.2", "sccache-Linux-X64-0.21.0", "aws-lc-prefix-v1-Linux-X64", "cargo-registry-packed-Windows-X64"):
            self.assertIsNone(mod.classify_cache_key(unmanaged), unmanaged)
        caches = [
            self._cache_entry(9021, "refs/heads/main", "cargo-registry-packed-Windows-X64-tc1-l1", "2026-12-22T01:00:00Z", "2026-12-22T01:00:00Z", 70_000_000),
            self._cache_entry(9022, "refs/heads/main", "cargo-registry-packed-Windows-X64-tc1-l2", "2026-12-23T01:00:00Z", "2026-12-23T01:00:00Z", 70_000_000),
            self._cache_entry(9031, "refs/heads/main", "aws-lc-prefix-v1-Linux-X64-0.46.0-aaa", "2026-12-22T01:00:00Z", "2026-12-22T01:00:00Z", 4_000_000),
            self._cache_entry(9032, "refs/heads/main", "aws-lc-prefix-v2-Linux-X64-0.47.0-bbb", "2026-12-23T01:00:00Z", "2026-12-23T01:00:00Z", 4_000_000),
            self._cache_entry(9041, "refs/heads/main", "aws-lc-prefix-v1-Windows-X64-0.47.0-stale", "2026-12-10T01:00:00Z", "2026-12-10T01:00:00Z", 4_000_000),
            self._cache_entry(9101, "refs/heads/main", "playwright-chromium-Linux-X64-1.65.2", "2026-11-20T01:00:00Z", "2026-11-20T01:00:00Z", 150_000_000),
        ]
        env, deleted_log = self.make_gh_stub(caches)
        dry = self.run_script(env, "--ref", "refs/heads/main", "--keep", "1", "--dry-run", "--now", "2026-12-23T12:00:00Z")
        self.assertEqual(dry.returncode, 0, dry.stdout + dry.stderr)
        for expected in ("family=cargo-registry-packed:", "family=aws-lc-prefix:", "stale main cache in aws-lc-prefix-Windows-X64"):
            self.assertIn(expected, dry.stdout)
        live = self.run_script(env, "--ref", "refs/heads/main", "--keep", "1", "--now", "2026-12-23T12:00:00Z")
        self.assertEqual(live.returncode, 0, live.stdout + live.stderr)
        self.assertEqual({line.strip() for line in deleted_log.read_text(encoding="utf-8").splitlines() if line.strip()}, {"9021", "9031", "9041"})

    def test_classify_and_prune_cargo_registry_packed_caches(self) -> None:
        mod = _load_prune_gha_module()
        platforms = ("Linux-X64", "macOS-ARM64", "Windows-X64")
        for plat in platforms:
            self.assertEqual(mod.classify_cache_key(f"cargo-registry-packed-{plat}-tc1-lock1"), ("cargo-registry-packed", f"cargo-registry-packed-{plat}"))
            self.assertIsNone(mod.classify_cache_key(f"cargo-registry-packed-{plat}"))
        self.assertIn("cargo-registry-packed", mod.FAMILY_ORDER)
        caches = [self._cache_entry(8200 + i * 10 + j, "refs/heads/main", f"cargo-registry-packed-{p}-tc1-lock{j}", f"2026-12-2{j}T01:00:00Z", f"2026-12-2{j}T01:00:00Z", 50_000_000) for i, p in enumerate(platforms) for j in (1, 2)]
        plan = mod.plan_cache_pruning(caches, target_ref="refs/heads/main", keep=1, now=mod.parse_iso_timestamp("2026-12-23T12:00:00Z"))
        self.assertEqual({e["id"] for e in plan.kept}, {8202, 8212, 8222})
        self.assertEqual({a.entry["id"] for a in plan.to_delete}, {8201, 8211, 8221})
        self.assertTrue(all(a.family == "cargo-registry-packed" for a in plan.to_delete))
        env, deleted_log = self.make_gh_stub(caches)
        live = self.run_script(env, "--ref", "refs/heads/main", "--keep", "1", "--now", "2026-12-23T12:00:00Z")
        self.assertEqual(live.returncode, 0, live.stdout + live.stderr)
        self.assertIn("family=cargo-registry-packed: keeping 3 (", live.stdout)
        self.assertEqual(set(deleted_log.read_text(encoding="utf-8").splitlines()), {"8201", "8211", "8221"})

    def test_sccache_classification_budget_eviction_and_pr_cleanup(self) -> None:
        mod, mib = _load_prune_gha_module(), 1024 * 1024
        self.assertEqual(mod.classify_cache_key("sccache/a/b/obj1"), ("sccache-gha", "sccache/"))
        for tool in ("sccache-Linux-X64-0.21.0", "sccache-Windows-X64-0.21.0", "sccache-macOS-ARM64-0.21.0"):
            self.assertIsNone(mod.classify_cache_key(tool), tool)
        caches = [
            self._cache_entry(9001, "refs/heads/main", "sccache/expired", "2026-12-10T00:00:00Z", "2026-12-10T00:00:00Z", 4 * mib),
            self._cache_entry(9002, "refs/heads/main", "sccache/lru", "2026-12-22T00:00:00Z", "2026-12-22T01:00:00Z", 4 * mib),
            self._cache_entry(9003, "refs/heads/main", "sccache/mru", "2026-12-21T00:00:00Z", "2026-12-23T06:00:00Z", 4 * mib),
            self._cache_entry(9004, "refs/heads/main", "sccache-macOS-ARM64-0.21.0", "2026-11-01T00:00:00Z", "2026-11-01T00:00:00Z", 20 * mib),
            self._cache_entry(9005, "refs/pull/1885/merge", "sccache/pr-closed", "2026-12-23T11:00:00Z", "2026-12-23T11:00:00Z", 4 * mib),
            self._cache_entry(9006, "refs/pull/1887/merge", "sccache/pr-open", "2026-12-23T11:55:00Z", "2026-12-23T11:55:00Z", 4 * mib),
            self._cache_entry(9007, "refs/pull/1887/merge", "cargo-nextest-Linux-X64-0.9.152", "2026-12-23T11:55:00Z", "2026-12-23T11:55:00Z", 10 * mib),
        ]
        env, deleted_log = self.make_gh_stub(caches, pr_states={1885: "closed", 1887: "open"})
        self.assertEqual(self.run_script(env, "--sccache-max-mib", "-1").returncode, 2)
        self.assertEqual(self.run_script(env, "--sccache-max-mib", "0", "--now", "2026-12-23T12:00:00Z").returncode, 0)
        self.assertEqual(set(deleted_log.read_text(encoding="utf-8").splitlines()), {"9001", "9005", "9006"})
        deleted_log.write_text("", encoding="utf-8")
        proc = self.run_script(env, "--sccache-max-mib", "5", "--now", "2026-12-23T12:00:00Z")
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        self.assertEqual(set(deleted_log.read_text(encoding="utf-8").splitlines()), {"9001", "9002", "9005", "9006"})

    def test_classify_and_prune_sentry_sidecar_caches(self) -> None:
        mod = _load_prune_gha_module()
        for key, expected_group in (
            ("sentry-sidecar-target-Linux-X64-tc1-lock1-prune1-mf1-2026-12-26", "sentry-sidecar-target-Linux-X64"),
            ("sentry-sidecar-target-Windows-X64-tc1-lock1-src1", "sentry-sidecar-target-Windows-X64"),
            ("sentry-sidecar-cargo-registry-Linux-X64-tc1-lock1", "sentry-sidecar-cargo-registry-Linux-X64"),
            ("sentry-sidecar-cargo-registry-Linux-X64-src-tc1-lock1", "sentry-sidecar-cargo-registry-Linux-X64"),
            ("sentry-sidecar-cargo-registry-Windows-X64-src-tc1-lock1", "sentry-sidecar-cargo-registry-Windows-X64"),
        ):
            self.assertEqual(mod.classify_cache_key(key), ("sentry-sidecar", expected_group))
        for unmanaged in (
            "sentry-sidecar-target-Linux-X64",
            "sentry-sidecar-cargo-registry-Linux-X64",
            "sentry-sidecar-other-Linux-X64-abc",
        ):
            self.assertIsNone(mod.classify_cache_key(unmanaged), unmanaged)
        self.assertIn("sentry-sidecar", mod.FAMILY_ORDER)

        caches = [
            # Linux sidecar target on main -> keep newest (9002), delete superseded (9001)
            self._cache_entry(9001, "refs/heads/main", "sentry-sidecar-target-Linux-X64-tc1-lock1-oldsrc", "2026-12-25T01:00:00Z", "2026-12-25T01:00:00Z", 120_000_000),
            self._cache_entry(9002, "refs/heads/main", "sentry-sidecar-target-Linux-X64-tc1-lock1-prune1-mf1-2026-12-26", "2026-12-26T01:00:00Z", "2026-12-26T01:00:00Z", 115_000_000),
            # Windows sidecar target on main -> keep newest (9012), delete superseded (9011)
            self._cache_entry(9011, "refs/heads/main", "sentry-sidecar-target-Windows-X64-tc1-lock1-oldsrc", "2026-12-25T01:00:00Z", "2026-12-25T01:00:00Z", 130_000_000),
            self._cache_entry(9012, "refs/heads/main", "sentry-sidecar-target-Windows-X64-tc1-lock1-prune1-mf1-2026-12-26", "2026-12-26T01:00:00Z", "2026-12-26T01:00:00Z", 125_000_000),
            # Linux sidecar registry: legacy key + new -src- key group together -> keep newest (9022), delete legacy (9021)
            self._cache_entry(9021, "refs/heads/main", "sentry-sidecar-cargo-registry-Linux-X64-tc1-lock1", "2026-12-25T01:00:00Z", "2026-12-25T01:00:00Z", 26_000_000),
            self._cache_entry(9022, "refs/heads/main", "sentry-sidecar-cargo-registry-Linux-X64-src-tc1-lock1", "2026-12-26T01:00:00Z", "2026-12-26T01:00:00Z", 35_000_000),
            # Windows sidecar registry on main -> keep single newest (9031)
            self._cache_entry(9031, "refs/heads/main", "sentry-sidecar-cargo-registry-Windows-X64-src-tc1-lock1", "2026-12-26T01:00:00Z", "2026-12-26T01:00:00Z", 36_000_000),
            # Stale PR sidecar target caches: closed PR (9101) and inactive open PR > 3d (9102) -> deleted; active open PR (9103) -> kept
            self._cache_entry(9101, "refs/pull/888/merge", "sentry-sidecar-target-Linux-X64-tc1-lock1-pr1", "2026-12-26T00:00:00Z", "2026-12-26T00:00:00Z", 120_000_000),
            self._cache_entry(9102, "refs/pull/889/merge", "sentry-sidecar-target-Windows-X64-tc1-lock1-pr2", "2026-12-20T00:00:00Z", "2026-12-20T00:00:00Z", 120_000_000),
            self._cache_entry(9103, "refs/pull/890/merge", "sentry-sidecar-target-Linux-X64-tc1-lock1-pr3", "2026-12-25T18:00:00Z", "2026-12-25T18:00:00Z", 120_000_000),
        ]
        now_iso = "2026-12-26T12:00:00Z"
        pr_states = {888: "closed", 889: "open", 890: "open"}
        plan = mod.plan_cache_pruning(caches, target_ref="refs/heads/main", keep=1, pr_states=pr_states, now=mod.parse_iso_timestamp(now_iso))
        self.assertEqual({entry["id"] for entry in plan.kept}, {9002, 9012, 9022, 9031, 9103})
        self.assertEqual({action.entry["id"] for action in plan.to_delete}, {9001, 9011, 9021, 9101, 9102})
        self.assertEqual({action.entry["id"] for action in plan.to_delete if action.family == "sentry-sidecar"}, {9001, 9011, 9021})
        self.assertEqual({action.entry["id"] for action in plan.to_delete if action.family == "stale-pr"}, {9101, 9102})

        env, deleted_log = self.make_gh_stub(caches, pr_states=pr_states)
        live = self.run_script(env, "--ref", "refs/heads/main", "--keep", "1", "--now", now_iso)
        self.assertEqual(live.returncode, 0, live.stdout + live.stderr)
        self.assertIn("family=sentry-sidecar: keeping 4 (", live.stdout)
        deleted_ids = [line.strip() for line in deleted_log.read_text(encoding="utf-8").splitlines() if line.strip()]
        self.assertEqual(set(deleted_ids), {"9001", "9011", "9021", "9101", "9102"})

    def test_list_caches_sorts_by_created_at_and_deduplicates_duplicate_ids_under_keep_one(self) -> None:
        mod = _load_prune_gha_module()
        # Simulate pagination overlap: sole main cache 9002 appears twice (second copy has fresher
        # last_accessed_at within 5-day TTL), superseded main cache 9001 appears twice, and closed
        # PR cache 9003 appears twice.
        caches = [
            self._cache_entry(9002, "refs/heads/main", "rust-target-build-Linux-X64-tc1-lock1-new", "2026-12-10T01:00:00Z", "2026-12-12T01:00:00Z", 120_000_000),
            self._cache_entry(9002, "refs/heads/main", "rust-target-build-Linux-X64-tc1-lock1-new", "2026-12-10T01:00:00Z", "2026-12-23T10:00:00Z", 120_000_000),
            self._cache_entry(9001, "refs/heads/main", "rust-target-build-Linux-X64-tc1-lock1-old", "2026-12-09T01:00:00Z", "2026-12-09T01:00:00Z", 110_000_000),
            self._cache_entry(9001, "refs/heads/main", "rust-target-build-Linux-X64-tc1-lock1-old", "2026-12-09T01:00:00Z", "2026-12-09T02:00:00Z", 110_000_000),
            self._cache_entry(9003, "refs/pull/777/merge", "rust-target-build-Linux-X64-tc1-lock1-pr", "2026-12-23T01:00:00Z", "2026-12-23T01:00:00Z", 90_000_000),
            self._cache_entry(9003, "refs/pull/777/merge", "rust-target-build-Linux-X64-tc1-lock1-pr", "2026-12-23T01:00:00Z", "2026-12-23T01:00:00Z", 90_000_000),
        ]

        # Defensive deduplication in plan_cache_pruning() keeps 9002 with its newest last_accessed_at
        # and schedules 9001 and 9003 once each.
        plan = mod.plan_cache_pruning(
            caches,
            target_ref="refs/heads/main",
            keep=1,
            main_max_age_days=5,
            pr_states={777: "closed"},
            now=mod.parse_iso_timestamp("2026-12-23T12:00:00Z"),
        )
        self.assertEqual([entry["id"] for entry in plan.kept], [9002])
        self.assertEqual(plan.kept[0]["last_accessed_at"], "2026-12-23T10:00:00Z")
        self.assertEqual([action.entry["id"] for action in plan.to_delete], [9001, 9003])

        # End-to-end run verifies created_at sort query args and single deletion per duplicate ID.
        stub_cfg, deleted_log = self.make_gh_stub(caches, pr_states={777: "closed"})
        proc = self.run_script(stub_cfg, "--ref", "refs/heads/main", "--keep", "1", "--now", "2026-12-23T12:00:00Z")
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        self.assertIn("found 3 total caches;", proc.stdout)
        deleted_ids = [line.strip() for line in deleted_log.read_text(encoding="utf-8").splitlines() if line.strip()]
        self.assertEqual(sorted(deleted_ids), ["9001", "9003"])
        calls: list[list[str]] = stub_cfg["calls"]  # type: ignore[assignment]
        list_calls = [cmd for cmd in calls if any("/actions/caches?" in arg for arg in cmd)]
        self.assertEqual(len(list_calls), 1)
        self.assertIn(
            "repos/danielrwhitaker/ordinality/actions/caches?per_page=100&sort=created_at&direction=desc",
            list_calls[0],
        )

    def test_fetch_pr_states_batches_open_prs_and_falls_back_on_bulk_failure(self) -> None:
        caches = [
            self._cache_entry(9101, "refs/pull/801/merge", "mold-Linux-X64-3.0.0", "2026-12-23T01:00:00Z", "2026-12-23T01:00:00Z", 10_000_000),
            self._cache_entry(9102, "refs/pull/802/merge", "mold-Linux-X64-3.0.0", "2026-12-23T01:00:00Z", "2026-12-23T01:00:00Z", 10_000_000),
            self._cache_entry(9103, "refs/pull/803/merge", "mold-Linux-X64-3.0.0", "2026-12-23T01:00:00Z", "2026-12-23T01:00:00Z", 10_000_000),
        ]
        pr_states = {801: "open", 802: "closed", 803: "closed"}

        # Normal path: single paginated pulls?state=open call, zero per-PR /pulls/<N> calls.
        bulk_cfg, bulk_deleted = self.make_gh_stub(caches, pr_states=pr_states)
        bulk_proc = self.run_script(bulk_cfg, "--now", "2026-12-23T12:00:00Z")
        self.assertEqual(bulk_proc.returncode, 0, bulk_proc.stdout + bulk_proc.stderr)
        deleted_ids = [line.strip() for line in bulk_deleted.read_text(encoding="utf-8").splitlines() if line.strip()]
        self.assertEqual(set(deleted_ids), {"9102", "9103"})
        bulk_calls: list[list[str]] = bulk_cfg["calls"]  # type: ignore[assignment]
        list_pr_calls = [cmd for cmd in bulk_calls if any("/pulls?" in arg for arg in cmd)]
        per_pr_calls = [cmd for cmd in bulk_calls if any("/pulls/" in arg for arg in cmd)]
        self.assertEqual(len(list_pr_calls), 1)
        self.assertIn("repos/danielrwhitaker/ordinality/pulls?state=open&per_page=100", list_pr_calls[0])
        self.assertIn(".[].number", list_pr_calls[0])
        self.assertEqual(per_pr_calls, [])

        # Fallback path 1: bulk API failure falls back to per-PR lookups and preserves open PR #801.
        fail_cfg, fail_deleted = self.make_gh_stub(
            caches,
            pr_states=pr_states,
            pulls_list_response=(1, "", "gh: Internal Server Error (HTTP 500)\n"),
        )
        fail_proc = self.run_script(fail_cfg, "--now", "2026-12-23T12:00:00Z")
        self.assertEqual(fail_proc.returncode, 0, fail_proc.stdout + fail_proc.stderr)
        fail_deleted_ids = [line.strip() for line in fail_deleted.read_text(encoding="utf-8").splitlines() if line.strip()]
        self.assertEqual(set(fail_deleted_ids), {"9102", "9103"})
        fail_calls: list[list[str]] = fail_cfg["calls"]  # type: ignore[assignment]
        self.assertEqual(len([cmd for cmd in fail_calls if any("/pulls/" in arg for arg in cmd)]), 3)

        # Fallback path 2: unparseable bulk stdout falls back to per-PR lookups and preserves open PR #801.
        bad_cfg, bad_deleted = self.make_gh_stub(
            caches,
            pr_states=pr_states,
            pulls_list_response=(0, "not-a-pr-number\n", ""),
        )
        bad_proc = self.run_script(bad_cfg, "--now", "2026-12-23T12:00:00Z")
        self.assertEqual(bad_proc.returncode, 0, bad_proc.stdout + bad_proc.stderr)
        bad_deleted_ids = [line.strip() for line in bad_deleted.read_text(encoding="utf-8").splitlines() if line.strip()]
        self.assertEqual(set(bad_deleted_ids), {"9102", "9103"})
        bad_calls: list[list[str]] = bad_cfg["calls"]  # type: ignore[assignment]
        self.assertEqual(len([cmd for cmd in bad_calls if any("/pulls/" in arg for arg in cmd)]), 3)


if __name__ == "__main__":
    unittest.main()
