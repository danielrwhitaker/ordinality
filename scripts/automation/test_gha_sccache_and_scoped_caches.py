#!/usr/bin/env python3
"""Tests for GHA sccache enablement, scoped secondary-lane target cache keys,
age-bounded sccache-gha cache pruning, and single-pass nextest archiving."""

from __future__ import annotations

import importlib.util
import json
import os
import re
import shutil
import stat
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
PROBE_SCRIPT = ROOT / "scripts" / "sccache-probe.sh"
PROBE_PS1 = ROOT / "scripts" / "sccache-probe.ps1"
EXPORT_ACTION_JS = ROOT / "actions" / "export-gha-cache-env" / "index.js"
PRUNE_SCRIPT = ROOT / "scripts" / "prune-gha-target-caches.py"
CHECK_WORKFLOW = ROOT / ".github" / "workflows" / "check.yml"
CHECK_SH = ROOT / "scripts" / "check.sh"
GRAPH_HELPER = ROOT / "scripts" / "ci-scope-graph.py"


def _parse_kv(text: str) -> dict[str, str]:
    out: dict[str, str] = {}
    for line in text.splitlines():
        if "=" in line:
            k, v = line.split("=", 1)
            out[k] = v
    return out


def _load_prune_gha_module():
    spec = importlib.util.spec_from_file_location("prune_gha_target_caches_test_mod", PRUNE_SCRIPT)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


def _load_ci_scope_graph_module():
    spec = importlib.util.spec_from_file_location("ci_scope_graph_test_mod", GRAPH_HELPER)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


class GhaSccacheProbeAndActionTest(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.tmp_root = Path(self._tmp.name)

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def _run_probe(
        self,
        stats_json: str,
        *,
        extra_env: dict[str, str] | None = None,
    ) -> tuple[dict[str, str], dict[str, str], subprocess.CompletedProcess[str]]:
        bin_dir = self.tmp_root / "bin"
        bin_dir.mkdir(exist_ok=True)
        sccache = bin_dir / "sccache"
        sccache.write_text(
            f"""#!/usr/bin/env bash
case "${{1:-}}" in
  --start-server) exit 0 ;;
  --show-stats) printf '%s' '{stats_json}'; exit 0 ;;
  *) exit 0 ;;
esac
""",
            encoding="utf-8",
        )
        sccache.chmod(sccache.stat().st_mode | stat.S_IXUSR)

        gh_env_file = self.tmp_root / "github_env"
        gh_out_file = self.tmp_root / "github_output"
        gh_env_file.write_text("", encoding="utf-8")
        gh_out_file.write_text("", encoding="utf-8")

        env = {
            "PATH": f"{bin_dir}:{os.environ.get('PATH', '')}",
            "GITHUB_ENV": str(gh_env_file),
            "GITHUB_OUTPUT": str(gh_out_file),
        }
        if extra_env:
            env.update(extra_env)

        proc = subprocess.run(
            ["bash", str(PROBE_SCRIPT)],
            env=env,
            capture_output=True,
            text=True,
            check=True,
        )
        return (
            _parse_kv(gh_env_file.read_text(encoding="utf-8")),
            _parse_kv(gh_out_file.read_text(encoding="utf-8")),
            proc,
        )

    @unittest.skipUnless(shutil.which("bash"), "requires bash")
    def test_gha_mode_fails_open_when_cache_runtime_env_missing(self) -> None:
        gh_env, gh_out, _ = self._run_probe(
            '{"effective_cache_mode":"GitHub Actions","stats":{"compile_requests":0}}\n',
            extra_env={
                "SCCACHE_GHA_ENABLED": "true",
                "SCCACHE_GHA_CACHE_FROM": "sccache-gha-Linux-X64-tc1",
            },
        )
        self.assertEqual(gh_out.get("enabled"), "false")
        self.assertEqual(gh_env.get("RUSTC_WRAPPER"), "")
        self.assertEqual(gh_env.get("CARGO_BUILD_RUSTC_WRAPPER"), "")
        self.assertEqual(gh_env.get("SCCACHE_GHA_ENABLED"), "")

    @unittest.skipUnless(shutil.which("bash"), "requires bash")
    def test_gha_mode_enables_readonly_on_pr_and_readwrite_on_main(self) -> None:
        pr_env, pr_out, _ = self._run_probe(
            '{"effective_cache_mode":"GitHub Actions","stats":{"compile_requests":0}}\n',
            extra_env={
                "SCCACHE_GHA_ENABLED": "true",
                "SCCACHE_GHA_CACHE_FROM": "sccache-gha-Linux-X64-tc1",
                "SCCACHE_GHA_CACHE_TO": "",
                "ACTIONS_RESULTS_URL": "https://results.example.invalid/",
                "ACTIONS_RUNTIME_TOKEN": "tok",
            },
        )
        self.assertEqual(pr_out.get("enabled"), "true")
        self.assertEqual(pr_env.get("RUSTC_WRAPPER"), "sccache")
        self.assertEqual(pr_env.get("SCCACHE_GHA_ENABLED"), "true")
        self.assertEqual(pr_env.get("SCCACHE_GHA_CACHE_FROM"), "sccache-gha-Linux-X64-tc1")
        self.assertNotIn("SCCACHE_GHA_CACHE_TO", pr_env)
        self.assertNotIn("CC", pr_env)

        main_env, main_out, _ = self._run_probe(
            '{"effective_cache_mode":"GitHub Actions","stats":{"compile_requests":0}}\n',
            extra_env={
                "SCCACHE_GHA_ENABLED": "true",
                "SCCACHE_GHA_CACHE_FROM": "sccache-gha-Linux-X64-tc1",
                "SCCACHE_GHA_CACHE_TO": "sccache-gha-Linux-X64-tc1",
                "ACTIONS_CACHE_URL": "https://cache.example.invalid/",
                "ACTIONS_RUNTIME_TOKEN": "tok",
            },
        )
        self.assertEqual(main_out.get("enabled"), "true")
        self.assertEqual(main_env.get("RUSTC_WRAPPER"), "sccache")
        self.assertEqual(main_env.get("SCCACHE_GHA_CACHE_TO"), "sccache-gha-Linux-X64-tc1")

    @unittest.skipUnless(shutil.which("node"), "requires node")
    def test_export_gha_cache_env_action_masks_token_and_exports_urls(self) -> None:
        github_env = self.tmp_root / "export_github_env"
        github_env.write_text("", encoding="utf-8")
        env = {
            "PATH": os.environ.get("PATH", ""),
            "GITHUB_ENV": str(github_env),
            "ACTIONS_RESULTS_URL": "https://results.example.invalid/",
            "ACTIONS_CACHE_SERVICE_V2": "true",
            "ACTIONS_RUNTIME_TOKEN": "secret-runtime-token",
        }
        res = subprocess.run(
            [shutil.which("node"), str(EXPORT_ACTION_JS)],
            env=env,
            capture_output=True,
            text=True,
            check=True,
        )
        self.assertIn("::add-mask::secret-runtime-token", res.stdout)
        exported = _parse_kv(github_env.read_text(encoding="utf-8"))
        self.assertEqual(exported.get("ACTIONS_RESULTS_URL"), "https://results.example.invalid/")
        self.assertEqual(exported.get("ACTIONS_CACHE_SERVICE_V2"), "true")
        self.assertEqual(exported.get("ACTIONS_RUNTIME_TOKEN"), "secret-runtime-token")
        self.assertNotIn("ACTIONS_CACHE_URL", exported)

    def test_windows_sccache_probe_fails_open_and_clears_wrapper(self) -> None:
        ps1_text = PROBE_PS1.read_text(encoding="utf-8")
        self.assertIn("RUSTC_WRAPPER=", ps1_text)
        self.assertIn("CARGO_BUILD_RUSTC_WRAPPER=", ps1_text)
        self.assertIn("SCCACHE_GHA_ENABLED", ps1_text)
        self.assertIn("ACTIONS_RUNTIME_TOKEN", ps1_text)


class SccacheGhaPruneAndWorkflowContractTest(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.tmp_root = Path(self._tmp.name)

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def test_sccache_gha_uses_age_only_expiry_and_protects_sccache_tool_cache(self) -> None:
        mod = _load_prune_gha_module()
        self.assertEqual(
            mod.classify_cache_key("sccache-gha-Linux-X64-tc1-obj1"),
            ("sccache-gha", "sccache-gha-Linux-X64"),
        )
        self.assertIsNone(mod.classify_cache_key("sccache-Linux-X64-0.21.0"))
        self.assertIsNone(mod.classify_cache_key("sccache-Windows-X64-0.21.0"))

        def entry(cid: int, key: str, ts: str, size: int) -> dict[str, object]:
            return {
                "id": cid,
                "ref": "refs/heads/main",
                "key": key,
                "created_at": ts,
                "last_accessed_at": ts,
                "size_in_bytes": size,
            }

        caches = [
            entry(8001, "sccache-gha-Linux-X64-tc1-unitA", "2026-12-20T01:00:00Z", 5_000_000),
            entry(8002, "sccache-gha-Linux-X64-tc1-unitB", "2026-12-20T02:00:00Z", 5_000_000),
            entry(8003, "sccache-gha-Linux-X64-tc1-unitC", "2026-12-21T01:00:00Z", 5_000_000),
            entry(8004, "sccache-gha-Linux-X64-oldtc-unitOld", "2026-12-10T01:00:00Z", 5_000_000),
            entry(8005, "sccache-Linux-X64-0.21.0", "2026-11-20T00:00:00Z", 20_000_000),
        ]

        caches_file = self.tmp_root / "caches.ndjson"
        caches_file.write_text("\n".join(json.dumps(c) for c in caches) + "\n", encoding="utf-8")
        deleted_log = self.tmp_root / "deleted.log"
        deleted_log.write_text("", encoding="utf-8")
        bin_dir = self.tmp_root / "bin"
        bin_dir.mkdir()
        gh_stub = bin_dir / "gh"
        gh_stub.write_text(
            f"""#!/usr/bin/env bash
set -euo pipefail
if [[ "$*" == *"DELETE"* ]]; then
  for arg in "$@"; do
    if [[ "$arg" == *"/actions/caches/"* ]]; then
      echo "${{arg##*/}}" >> "{deleted_log.as_posix()}"
    fi
  done
  exit 0
fi
cat "{caches_file.as_posix()}"
""",
            encoding="utf-8",
        )
        gh_stub.chmod(gh_stub.stat().st_mode | stat.S_IXUSR)

        env = os.environ.copy()
        env["PATH"] = f"{bin_dir}:{env.get('PATH', '')}"
        live = subprocess.run(
            [
                sys.executable,
                str(PRUNE_SCRIPT),
                "--repo",
                "Ordinality-Labs/ordinality",
                "--ref",
                "refs/heads/main",
                "--keep",
                "1",
                "--now",
                "2026-12-21T12:00:00Z",
            ],
            env=env,
            capture_output=True,
            text=True,
            check=True,
        )
        self.assertEqual(live.returncode, 0, live.stdout + live.stderr)
        deleted_ids = [line.strip() for line in deleted_log.read_text(encoding="utf-8").splitlines() if line.strip()]
        self.assertEqual(deleted_ids, ["8004"])

    def test_check_workflow_enables_gha_sccache_and_single_pass_nextest_archive(self) -> None:
        text = CHECK_WORKFLOW.read_text(encoding="utf-8")
        export_count = text.count("uses: ./actions/export-gha-cache-env")
        self.assertGreaterEqual(export_count, 1)
        self.assertEqual(text.count("SCCACHE_GHA_ENABLED:"), export_count)
        self.assertEqual(text.count("SCCACHE_GHA_CACHE_FROM:"), export_count)
        self.assertEqual(text.count("SCCACHE_GHA_CACHE_TO:"), export_count)
        self.assertNotIn("runner.environment != 'github-hosted' && steps.sccache.outputs.enabled", text)
        self.assertEqual(text.count("run: sccache --show-stats"), export_count)
        self.assertEqual(text.count('RUSTC_WRAPPER: ""'), 2)
        self.assertEqual(text.count("scripts/ci-scope-graph.py --repo-root . --lane-cache-hash"), 5)
        self.assertEqual(text.count("steps.lane_cache_key.outputs.source_hash"), 5)

        def job_body(job_name: str) -> str:
            match = re.search(
                rf"^  {re.escape(job_name)}:\n(.*?)(?=^  [A-Za-z0-9_-]+:\n|\Z)",
                text,
                flags=re.MULTILINE | re.DOTALL,
            )
            self.assertIsNotNone(match, f"missing job {job_name} in check.yml")
            assert match is not None
            return match.group(1)

        linux_static = job_body("linux_static")
        self.assertIn('RUSTC_WRAPPER: ""', linux_static)
        for token in (
            "Cache sccache",
            "Check preinstalled sccache",
            "Install sccache",
            "uses: ./actions/export-gha-cache-env",
            "scripts/sccache-probe.sh",
            "run: sccache --show-stats",
        ):
            self.assertNotIn(token, linux_static)

        windows_static = job_body("windows_static")
        for expected_snippet in (
            "- name: Cache sccache\n        if: runner.environment == 'github-hosted' && needs.scope.outputs.e5 == 'true'",
            "- name: Check preinstalled sccache\n        id: preinstalled_sccache\n        if: runner.environment == 'github-hosted' && needs.scope.outputs.e5 == 'true'",
            "- name: Install sccache\n        if: runner.environment == 'github-hosted' && needs.scope.outputs.e5 == 'true' && steps.preinstalled_sccache.outputs.sccache != 'true'",
            "- name: Export GitHub Actions cache env\n        if: runner.environment == 'github-hosted' && needs.scope.outputs.e5 == 'true'",
            "- name: Configure sccache\n        id: sccache\n        if: needs.scope.outputs.e5 == 'true'",
            "- name: sccache stats\n        if: always() && needs.scope.outputs.e5 == 'true' && steps.sccache.outputs.enabled == 'true'",
        ):
            self.assertIn(expected_snippet, windows_static)

        self.assertGreaterEqual(
            text.count("Get-Command sccache -CommandType Application -ErrorAction SilentlyContinue"),
            1,
        )
        self.assertNotIn("& sccache --version", text)

        check_sh = CHECK_SH.read_text(encoding="utf-8")
        self.assertNotIn("prune_nextest_archive.py", check_sh)
        self.assertIn(
            'cargo nextest archive --archive-file "$archive_file" --zstd-level 1 --locked --workspace "${ci_archive_exclude_args[@]}" ${feature_args[@]+"${feature_args[@]}"}',
            check_sh,
        )
        self.assertNotIn("cargo nextest archive --archive-file \"$archive_file\" --zstd-level 1 --locked --workspace --lib --tests", check_sh)

    def test_lane_cache_hash_is_scoped_to_transitive_crate_closure(self) -> None:
        graph_mod = _load_ci_scope_graph_module()

        def run_hash(repo_dir: Path, lane: str) -> str:
            digest = graph_mod.compute_lane_cache_hash(repo_dir, lane)
            self.assertRegex(digest, r"^[0-9a-f]{64}$")
            return digest

        self.assertEqual(run_hash(ROOT, "NoDefaultBackend"), run_hash(ROOT, "NoDefaultTests"))
        self.assertEqual(run_hash(ROOT, "FaultInjection"), run_hash(ROOT, "FaultTests"))
        self.assertEqual(run_hash(ROOT, "E5"), run_hash(ROOT, "e5"))

        with tempfile.TemporaryDirectory() as tmp:
            ws = Path(tmp) / "lane_hash_ws"
            (ws / "crates").mkdir(parents=True)
            members = [
                "pqvcs-kernel", "pqvcs-sign", "pqvcs-cli-core", "pqvcs-cli-runtime",
                "pqvcs-cli-hosted", "pqvcs-cli-wc", "pqvcs-cli-git", "pqvcs-cli-engine",
                "pqvcs-cli-proof", "pqvcs-cli-rehearse", "pqvcs-cli-agent",
                "pqvcs-cli-inspect", "pqvcs-cli-mutate", "pqvcs-cli", "pqvcs-keystore",
                "pqvcs-e5-test-adapter", "pqvcs-server-admission",
                "pqvcs-server-concealment", "pqvcs-server-foundation", "pqvcs-server-governance",
                "pqvcs-server-hosted", "pqvcs-server-identity", "pqvcs-server-ops",
                "pqvcs-server-proofs", "pqvcs-server-qualification", "pqvcs-unrelated",
            ]
            members_toml = ", ".join(f'"crates/{m}"' for m in members)
            (ws / "Cargo.toml").write_text(
                f'[workspace]\nresolver = "2"\nmembers = [{members_toml}]\n', encoding="utf-8"
            )
            for m in members:
                crate_dir = ws / "crates" / m
                (crate_dir / "src").mkdir(parents=True)
                (crate_dir / "tests").mkdir(parents=True)
                deps = '\n[dependencies]\npqvcs-kernel = { path = "../pqvcs-kernel" }\n' if m == "pqvcs-cli" else ""
                (crate_dir / "Cargo.toml").write_text(
                    f'[package]\nname = "{m}"\nversion = "0.1.0"\nedition = "2021"\n{deps}', encoding="utf-8"
                )
                (crate_dir / "src" / "lib.rs").write_text("pub fn v() -> u32 { 1 }\n", encoding="utf-8")
                (crate_dir / "tests" / "it.rs").write_text("#[test] fn t() {}\n", encoding="utf-8")

            base_fault, base_no_default = run_hash(ws, "FaultInjection"), run_hash(ws, "NoDefaultBackend")
            cli_res = subprocess.run(
                [sys.executable, str(GRAPH_HELPER), "--repo-root", str(ws), "--lane-cache-hash", "FaultInjection"],
                capture_output=True, text=True, check=True,
            )
            self.assertEqual(cli_res.stdout.strip(), base_fault)
            (ws / "crates" / "pqvcs-unrelated" / "src" / "lib.rs").write_text(
                "pub fn v() -> u32 { 2 }\n", encoding="utf-8"
            )
            self.assertEqual(run_hash(ws, "FaultInjection"), base_fault)
            self.assertEqual(run_hash(ws, "NoDefaultBackend"), base_no_default)
            (ws / "crates" / "pqvcs-kernel" / "tests" / "it.rs").write_text("#[test] fn t2() {}\n", encoding="utf-8")
            self.assertEqual(run_hash(ws, "FaultInjection"), base_fault)
            self.assertNotEqual(run_hash(ws, "NoDefaultBackend"), base_no_default)
            (ws / "crates" / "pqvcs-kernel" / "src" / "lib.rs").write_text(
                "pub fn v() -> u32 { 3 }\n", encoding="utf-8"
            )
            self.assertNotEqual(run_hash(ws, "FaultInjection"), base_fault)


if __name__ == "__main__":
    unittest.main()
