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
                "SCCACHE_GHA_RW_MODE": "READ_ONLY",
            },
        )
        self.assertEqual(gh_out.get("enabled"), "false")
        self.assertEqual(gh_env.get("RUSTC_WRAPPER"), "")
        self.assertEqual(gh_env.get("CARGO_BUILD_RUSTC_WRAPPER"), "")
        self.assertEqual(gh_env.get("SCCACHE_GHA_ENABLED"), "")
        self.assertEqual(gh_env.get("SCCACHE_GHA_RW_MODE"), "")

    @unittest.skipUnless(shutil.which("bash"), "requires bash")
    def test_gha_mode_enables_readonly_on_pr_and_readwrite_on_main(self) -> None:
        pr_env, pr_out, _ = self._run_probe(
            '{"effective_cache_mode":"GitHub Actions","stats":{"compile_requests":0}}\n',
            extra_env={
                "SCCACHE_GHA_ENABLED": "true",
                "SCCACHE_GHA_RW_MODE": "READ_ONLY",
                "ACTIONS_RESULTS_URL": "https://results.example.invalid/",
                "ACTIONS_RUNTIME_TOKEN": "tok",
            },
        )
        self.assertEqual(pr_out.get("enabled"), "true")
        self.assertEqual(pr_env.get("RUSTC_WRAPPER"), "sccache")
        self.assertEqual(pr_env.get("SCCACHE_GHA_ENABLED"), "true")
        self.assertEqual(pr_env.get("SCCACHE_GHA_RW_MODE"), "READ_ONLY")
        self.assertNotIn("SCCACHE_GHA_CACHE_FROM", pr_env)
        self.assertNotIn("SCCACHE_GHA_CACHE_TO", pr_env)
        self.assertNotIn("CC", pr_env)

        main_env, main_out, _ = self._run_probe(
            '{"effective_cache_mode":"GitHub Actions","stats":{"compile_requests":0}}\n',
            extra_env={
                "SCCACHE_GHA_ENABLED": "true",
                "SCCACHE_GHA_RW_MODE": "READ_WRITE",
                "ACTIONS_CACHE_URL": "https://cache.example.invalid/",
                "ACTIONS_RUNTIME_TOKEN": "tok",
            },
        )
        self.assertEqual(main_out.get("enabled"), "true")
        self.assertEqual(main_env.get("RUSTC_WRAPPER"), "sccache")
        self.assertEqual(main_env.get("SCCACHE_GHA_ENABLED"), "true")
        self.assertEqual(main_env.get("SCCACHE_GHA_RW_MODE"), "READ_WRITE")

        empty_mode_env, empty_mode_out, _ = self._run_probe(
            '{"effective_cache_mode":"GitHub Actions","stats":{"compile_requests":0}}\n',
            extra_env={
                "SCCACHE_GHA_ENABLED": "true",
                "SCCACHE_GHA_RW_MODE": "",
                "ACTIONS_RESULTS_URL": "https://results.example.invalid/",
                "ACTIONS_RUNTIME_TOKEN": "tok",
            },
        )
        self.assertEqual(empty_mode_out.get("enabled"), "true")
        self.assertEqual(empty_mode_env.get("SCCACHE_GHA_ENABLED"), "true")
        self.assertNotIn("SCCACHE_GHA_RW_MODE", empty_mode_env)

        self_hosted_env, self_hosted_out, _ = self._run_probe(
            '{"effective_cache_mode":"Local","stats":{"compile_requests":0}}\n',
            extra_env={
                "SCCACHE_GHA_ENABLED": "",
                "SCCACHE_GHA_RW_MODE": "",
            },
        )
        self.assertEqual(self_hosted_out.get("enabled"), "true")
        self.assertNotIn("SCCACHE_GHA_ENABLED", self_hosted_env)
        self.assertNotIn("SCCACHE_GHA_RW_MODE", self_hosted_env)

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
        sh_text = PROBE_SCRIPT.read_text(encoding="utf-8")
        self.assertIn("RUSTC_WRAPPER=", ps1_text)
        self.assertIn("CARGO_BUILD_RUSTC_WRAPPER=", ps1_text)
        self.assertIn("SCCACHE_GHA_ENABLED", ps1_text)
        self.assertIn("SCCACHE_GHA_RW_MODE=", ps1_text)
        self.assertIn("ACTIONS_RUNTIME_TOKEN", ps1_text)
        for obsolete in ("SCCACHE_GHA_CACHE_FROM", "SCCACHE_GHA_CACHE_TO"):
            self.assertNotIn(obsolete, ps1_text)
            self.assertNotIn(obsolete, sh_text)


class SccacheGhaPruneAndWorkflowContractTest(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.tmp_root = Path(self._tmp.name)

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def test_sccache_gha_uses_age_only_expiry_and_protects_sccache_tool_cache(self) -> None:
        mod = _load_prune_gha_module()
        self.assertEqual(
            mod.classify_cache_key("sccache/0/a/b/unit1"),
            ("sccache-gha", "sccache/"),
        )
        self.assertEqual(
            mod.classify_cache_key("sccache-gha-Linux-X64-tc1-obj1"),
            ("sccache-gha", "sccache-gha-Linux-X64"),
        )
        self.assertIsNone(mod.classify_cache_key("sccache-Linux-X64-0.21.0"))
        self.assertIsNone(mod.classify_cache_key("sccache-Windows-X64-0.21.0"))
        self.assertIsNone(mod.classify_cache_key("sccache-macOS-ARM64-0.21.0"))

        def entry(cid: int, key: str, ts: str, size: int, *, ref: str = "refs/heads/main", accessed: str | None = None) -> dict[str, object]:
            return {
                "id": cid,
                "ref": ref,
                "key": key,
                "created_at": ts,
                "last_accessed_at": accessed or ts,
                "size_in_bytes": size,
            }

        mib = 1024 * 1024
        caches = [
            entry(8001, "sccache/unitA", "2026-12-20T01:00:00Z", 5 * mib, accessed="2026-12-20T01:00:00Z"),
            entry(8002, "sccache/unitB", "2026-12-20T02:00:00Z", 5 * mib, accessed="2026-12-20T02:00:00Z"),
            entry(8003, "sccache/unitC", "2026-12-21T01:00:00Z", 5 * mib, accessed="2026-12-21T01:00:00Z"),
            entry(8004, "sccache/unitOld", "2026-12-10T01:00:00Z", 5 * mib, accessed="2026-12-10T01:00:00Z"),
            entry(8005, "sccache-Linux-X64-0.21.0", "2026-11-20T00:00:00Z", 20 * mib),
            entry(8006, "sccache-Windows-X64-0.21.0", "2026-11-20T00:00:00Z", 20 * mib),
            entry(8007, "sccache-macOS-ARM64-0.21.0", "2026-11-20T00:00:00Z", 20 * mib),
            entry(8008, "sccache/pr-open-fresh", "2026-12-21T11:55:00Z", 5 * mib, ref="refs/pull/1887/merge"),
            entry(8009, "sccache/pr-merged", "2026-12-21T11:00:00Z", 5 * mib, ref="refs/pull/1885/merge"),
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
if [[ "$*" == *"/pulls/"* ]]; then
  echo "open"
  exit 0
fi
cat "{caches_file.as_posix()}"
""",
            encoding="utf-8",
        )
        gh_stub.chmod(gh_stub.stat().st_mode | stat.S_IXUSR)

        env = os.environ.copy()
        env["PATH"] = f"{bin_dir}:{env.get('PATH', '')}"
        # With --sccache-max-mib 10: 8004 expires by age, 8001 is LRU-evicted to fit 10 MiB (keeping 8002, 8003),
        # 8008 and 8009 are PR sccache/ entries deleted unconditionally, and tool caches 8005-8007 are protected.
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
                "--sccache-max-mib",
                "10",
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
        self.assertEqual(set(deleted_ids), {"8001", "8004", "8008", "8009"})

    def test_check_workflow_enables_gha_sccache_and_single_pass_nextest_archive(self) -> None:
        text = CHECK_WORKFLOW.read_text(encoding="utf-8")
        export_count = text.count("uses: ./actions/export-gha-cache-env")
        self.assertGreaterEqual(export_count, 9)
        self.assertEqual(text.count("SCCACHE_GHA_ENABLED:"), export_count)
        self.assertEqual(text.count("SCCACHE_GHA_RW_MODE:"), export_count)
        self.assertEqual(text.count("SCCACHE_GHA_CACHE_FROM:"), 0)
        self.assertEqual(text.count("SCCACHE_GHA_CACHE_TO:"), 0)
        expected_rw_expr = (
            "SCCACHE_GHA_RW_MODE: ${{ runner.environment == 'github-hosted' && "
            "((github.event_name == 'push' && github.ref == 'refs/heads/main' && 'READ_WRITE') || 'READ_ONLY') || '' }}"
        )
        self.assertEqual(text.count(expected_rw_expr), export_count)
        self.assertNotIn("runner.environment != 'github-hosted' && steps.sccache.outputs.enabled", text)
        self.assertEqual(text.count("run: sccache --show-stats"), export_count)
        self.assertEqual(text.count('RUSTC_WRAPPER: ""'), 3)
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
            "Restore sccache cache",
            "Save sccache cache",
            "Check preinstalled sccache",
            "Install sccache",
            "uses: ./actions/export-gha-cache-env",
            "scripts/sccache-probe.sh",
            "run: sccache --show-stats",
        ):
            self.assertNotIn(token, linux_static)

        windows_static = job_body("windows_static")
        for expected_snippet in (
            "- name: Restore sccache cache\n        id: sccache_cache\n        if: runner.environment == 'github-hosted' && needs.scope.outputs.e5 == 'true'",
            "- name: Check preinstalled sccache\n        id: preinstalled_sccache\n        if: runner.environment == 'github-hosted' && needs.scope.outputs.e5 == 'true'",
            "- name: Install sccache\n        if: runner.environment == 'github-hosted' && needs.scope.outputs.e5 == 'true' && steps.preinstalled_sccache.outputs.sccache != 'true'",
            "- name: Save sccache cache\n        if: runner.environment == 'github-hosted' && needs.scope.outputs.e5 == 'true' && github.event_name == 'push' && github.ref == 'refs/heads/main' && steps.sccache_cache.outputs.cache-hit != 'true'",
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
            'cargo nextest archive --archive-file "$archive_file" --zstd-level 1 --locked --workspace "${ci_archive_exclude_args[@]}" "${ci_archive_target_args[@]}" ${feature_args[@]+"${feature_args[@]}"}',
            check_sh,
        )
        self.assertIn("load_ci_archive_target_args", check_sh)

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
                "pqvcs-kernel", "pqvcs-sign", "pqvcs-cli-core", "pqvcs-cli-bridge-api",
                "pqvcs-cli-runtime",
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

    def test_check_workflow_gates_tool_npm_and_sidecar_cache_saves_to_main(self) -> None:
        text = CHECK_WORKFLOW.read_text(encoding="utf-8")
        cache_sha = "55cc8345863c7cc4c66a329aec7e433d2d1c52a9"
        main_guard = "github.event_name == 'push' && github.ref == 'refs/heads/main'"

        # Verify no combined actions/cache or setup-node cache: npm remains for in-scope caches.
        self.assertNotIn("cache: npm", text)
        for step_match in re.finditer(
            r"^      - name: ([^\n]+)\n((?:        [^\n]*\n)+)",
            text,
            flags=re.MULTILINE,
        ):
            step_name, step_body = step_match.group(1), step_match.group(2)
            if f"uses: actions/cache@{cache_sha}" in step_body:
                for forbidden_prefix in (
                    "playwright-chromium-",
                    "cargo-nextest-",
                    "sccache-",
                    "mold-",
                    "cargo-deny-",
                    "node-cache-",
                    "sentry-sidecar-",
                ):
                    self.assertNotIn(
                        forbidden_prefix,
                        step_body,
                        f"combined actions/cache step {step_name!r} must be split into restore + main-only save",
                    )

        expected_pairs = [
            ("linux_prototype_browser", "Restore Playwright Chromium browser binaries cache", "Save Playwright Chromium browser binaries cache", "playwright_cache"),
            ("linux_pulumi", "Restore npm cache", "Save npm cache", "npm_cache"),
            ("linux_static", "Restore cargo-deny cache", "Save cargo-deny cache", "cargo_deny_cache"),
            ("linux_build", "Restore cargo-nextest cache", "Save cargo-nextest cache", "nextest_cache"),
            ("windows_build", "Restore cargo-nextest cache", "Save cargo-nextest cache", "nextest_cache"),
            ("macos_build", "Restore cargo-nextest cache", "Save cargo-nextest cache", "nextest_cache"),
            ("linux_sentry_sidecar", "Restore cargo-nextest cache", "Save cargo-nextest cache", "nextest_cache"),
            ("windows_sentry_sidecar", "Restore cargo-nextest cache", "Save cargo-nextest cache", "nextest_cache"),
            ("linux_sentry_sidecar", "Restore sidecar Cargo registry cache", "Save sidecar Cargo registry cache", "sidecar_registry_cache"),
            ("linux_sentry_sidecar", "Restore sidecar target cache", "Save sidecar target cache", "sidecar_target_cache"),
            ("windows_sentry_sidecar", "Restore sidecar Cargo registry cache", "Save sidecar Cargo registry cache", "sidecar_registry_cache"),
            ("windows_sentry_sidecar", "Restore sidecar target cache", "Save sidecar target cache", "sidecar_target_cache"),
        ]
        for job in ("linux_build", "linux_secondary", "linux_verify_proof_action", "windows_build", "windows_static", "windows_e5", "windows_secondary_fault_build", "windows_secondary_no_default_build", "windows_pr_core_build", "macos_build", "macos_clippy", "macos_secondary"):
            expected_pairs.append((job, "Restore sccache cache", "Save sccache cache", "sccache_cache"))
        for job in ("linux_build", "linux_static", "linux_secondary", "linux_sign_action", "linux_verify_proof_action"):
            expected_pairs.append((job, "Restore mold cache", "Save mold cache", "mold_cache"))

        for job_name, restore_name, save_name, step_id in expected_pairs:
            with self.subTest(job=job_name, cache_step=save_name):
                job_match = re.search(
                    rf"^  {re.escape(job_name)}:\n(.*?)(?=^  [A-Za-z0-9_-]+:\n|\Z)",
                    text,
                    flags=re.MULTILINE | re.DOTALL,
                )
                self.assertIsNotNone(job_match, f"missing job {job_name}")
                assert job_match is not None
                job_body = job_match.group(1)
                restore_match = re.search(
                    rf"^      - name: {re.escape(restore_name)}\n((?:        [^\n]*\n)+)",
                    job_body,
                    flags=re.MULTILINE,
                )
                save_match = re.search(
                    rf"^      - name: {re.escape(save_name)}\n((?:        [^\n]*\n)+)",
                    job_body,
                    flags=re.MULTILINE,
                )
                self.assertIsNotNone(restore_match, f"{job_name} missing {restore_name}")
                self.assertIsNotNone(save_match, f"{job_name} missing {save_name}")
                assert restore_match is not None and save_match is not None
                self.assertIn(f"id: {step_id}", restore_match.group(1))
                self.assertIn(f"uses: actions/cache/restore@{cache_sha}", restore_match.group(1))
                save_body = save_match.group(1)
                self.assertIn(f"uses: actions/cache/save@{cache_sha}", save_body)
                self.assertIn(main_guard, save_body)
                self.assertIn(f"steps.{step_id}.outputs.cache-hit != 'true'", save_body)
                self.assertIn("continue-on-error: true", save_body)
                self.assertIn(f"key: ${{{{ steps.{step_id}.outputs.cache-primary-key }}}}", save_body)

        mod = _load_prune_gha_module()
        for family in ("sentry-sidecar", "cargo-registry-packed", "aws-lc-prefix"):
            self.assertIn(family, mod.FAMILY_ORDER)
            self.assertNotIn(family, mod.AGE_ONLY_FAMILIES)


if __name__ == "__main__":
    unittest.main()
