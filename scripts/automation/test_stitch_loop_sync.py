"""Offline unit tests for scripts/stitch_loop_sync.py and .github/workflows/stitch-loop-sync.yml."""

from __future__ import annotations

import importlib.util
import io
import json
import os
import subprocess
import sys
import tempfile
import threading
import unittest
import urllib.error
from contextlib import redirect_stderr, redirect_stdout
from email.message import Message
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[2]
SCRIPT_PATH = ROOT / "scripts" / "stitch_loop_sync.py"
WORKFLOW_PATH = ROOT / ".github" / "workflows" / "stitch-loop-sync.yml"

try:
    from scripts.automation import test_workflow_concurrency as wf_concurrency
except ModuleNotFoundError:
    import test_workflow_concurrency as wf_concurrency


def _load_sync_module():
    spec = importlib.util.spec_from_file_location("stitch_loop_sync", SCRIPT_PATH)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


SYNC = _load_sync_module()


def _sample_spannercg() -> dict[str, object]:
    return {
        "repo": "Ordinality-Labs/ordinality",
        "project": "ordinality-spannercg",
        "instance": "spannercg-free",
        "status": "ready",
        "files": 741,
        "nodes": 39700,
        "edges": 195000,
        "references_resolved_pct": 99.2,
    }


def _init_mini_git_repo(base: Path) -> Path:
    base.mkdir(parents=True, exist_ok=True)
    (base / "Cargo.toml").write_text(
        '[workspace]\nresolver = "2"\nmembers = ["crates/pqvcs-kernel"]\n',
        encoding="utf-8",
    )
    (base / "crates" / "pqvcs-kernel").mkdir(parents=True, exist_ok=True)
    (base / "AGENTS.md").write_text("# Agents\n", encoding="utf-8")
    ctx_dir = base / "docs" / "agent-context"
    ctx_dir.mkdir(parents=True, exist_ok=True)
    (ctx_dir / "architecture.md").write_text(
        "# Workspace architecture\n\n## Crates\n\n- `crates/pqvcs-kernel/` - kernel.\n\n## Entry points\n",
        encoding="utf-8",
    )
    (ctx_dir / "conventions.md").write_text("# Conventions\n", encoding="utf-8")

    git_env = {
        **os.environ,
        "GIT_AUTHOR_NAME": "Test Bot",
        "GIT_AUTHOR_EMAIL": "test-bot@users.noreply.github.com",
        "GIT_COMMITTER_NAME": "Test Bot",
        "GIT_COMMITTER_EMAIL": "test-bot@users.noreply.github.com",
    }
    subprocess.run(["git", "init", "-b", "main"], cwd=str(base), check=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    subprocess.run(["git", "add", "."], cwd=str(base), check=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    subprocess.run(
        ["git", "commit", "-m", "initial"],
        cwd=str(base),
        env=git_env,
        check=True,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
    )
    return base


class _FakeHttpResponse:
    def __init__(self, body: dict[str, object]) -> None:
        self._raw = json.dumps(body).encode("utf-8")

    def read(self) -> bytes:
        return self._raw

    def __enter__(self) -> _FakeHttpResponse:
        return self

    def __exit__(self, exc_type, exc, tb) -> None:
        return None


class StitchLoopSyncTest(unittest.TestCase):
    def test_cli_rejects_mutually_exclusive_update_and_dry_run(self) -> None:
        parser = SYNC.build_parser()
        with redirect_stderr(io.StringIO()):
            with self.assertRaises(SystemExit) as ctx:
                parser.parse_args(["--update", "--dry-run"])
        self.assertEqual(ctx.exception.code, 2)

    def test_missing_env_vars_fail_fast_with_actionable_message(self) -> None:
        with self.assertRaises(SYNC.SyncError) as ctx:
            SYNC.validate_required_env({}, dry_run=False, using_spannercg_file=False)
        msg = str(ctx.exception)
        for key in ("SPANNERCG_PROJECT", "SPANNERCG_INSTANCE", "SPANNERCG_REPO_ID", "STITCH_API_KEY"):
            self.assertIn(key, msg)
        self.assertIn("pulumi env run ordinality/dev", msg)

    def test_placeholder_stitch_api_key_rejected_on_update(self) -> None:
        env = {
            "SPANNERCG_PROJECT": "ordinality-spannercg",
            "SPANNERCG_INSTANCE": "spannercg-free",
            "SPANNERCG_REPO_ID": "Ordinality-Labs/ordinality",
            "SPANNERCG_API_URL": "https://spannercg.example/status",
            "STITCH_API_KEY": "PASTE_STITCH_API_KEY_HERE",
        }
        with self.assertRaisesRegex(SYNC.SyncError, "placeholder"):
            SYNC.validate_required_env(env, dry_run=False, using_spannercg_file=False)

    def test_dry_run_with_local_spannercg_json_builds_valid_compact_snapshot_and_telemetry(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            repo = _init_mini_git_repo(tmp_path / "repo")
            cg_file = tmp_path / "spannercg.json"
            cg_file.write_text(json.dumps(_sample_spannercg()), encoding="utf-8")
            snapshot_out = tmp_path / "snapshot.json"
            telemetry_out = tmp_path / "telemetry.json"
            summary_out = tmp_path / "summary.md"

            stdout_buf = io.StringIO()
            stderr_buf = io.StringIO()
            with redirect_stdout(stdout_buf), redirect_stderr(stderr_buf):
                rc, telemetry = SYNC.run_sync(
                    repo_root=repo,
                    dry_run=True,
                    compact=True,
                    env={"PATH": os.environ.get("PATH", "")},
                    spannercg_json=cg_file,
                    snapshot_out=snapshot_out,
                    telemetry_out=telemetry_out,
                    step_summary=summary_out,
                )

            self.assertEqual(rc, 0, stderr_buf.getvalue())
            self.assertEqual(telemetry["status"], "ok")
            self.assertEqual(telemetry["mode"], "dry-run")
            self.assertFalse(telemetry["published"])
            self.assertEqual(telemetry["references_resolved_pct"], 99.2)
            self.assertGreater(telemetry["payload_bytes"], 0)
            self.assertEqual(telemetry["stitch_upload_s"], 0.0)
            self.assertGreaterEqual(telemetry["total_turnaround_s"], 0.0)
            self.assertEqual(len(telemetry["commit_sha"]), 40)

            # Verify compact single-line snapshot JSON conforms to schema.
            raw_snapshot = snapshot_out.read_text(encoding="utf-8")
            self.assertEqual(len(raw_snapshot.splitlines()), 1)
            payload = json.loads(raw_snapshot)
            self.assertEqual(payload["schema"], "ordinality.stitch.snapshot.v1")
            self.assertEqual(payload["spannercg"]["references_resolved_pct"], 99.2)

            # Verify telemetry JSON line on stdout and in --telemetry-out match.
            stdout_telemetry = json.loads(stdout_buf.getvalue().strip())
            file_telemetry = json.loads(telemetry_out.read_text(encoding="utf-8").strip())
            self.assertEqual(stdout_telemetry, file_telemetry)

            # Verify Markdown step summary includes required fields.
            summary_md = summary_out.read_text(encoding="utf-8")
            self.assertIn("Stitch Loop Sync (PASS)", summary_md)
            self.assertIn(telemetry["commit_sha"], summary_md)
            self.assertIn("99.2%", summary_md)
            self.assertIn(str(telemetry["payload_bytes"]), summary_md)

    def test_update_mode_queries_spannercg_publishes_to_stitch_and_redacts_secrets(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            repo = _init_mini_git_repo(tmp_path / "repo")
            telemetry_out = tmp_path / "telemetry.json"
            summary_out = tmp_path / "summary.md"

            secret_key = "stitch-super-secret-value-987654321"
            secret_token = "gcp-bearer-token-abcdef123456"
            env = {
                "PATH": os.environ.get("PATH", ""),
                "SPANNERCG_PROJECT": "ordinality-spannercg",
                "SPANNERCG_INSTANCE": "spannercg-free",
                "SPANNERCG_REPO_ID": "Ordinality-Labs/ordinality",
                "SPANNERCG_API_URL": "https://spannercg.example/v1/status",
                "SPANNERCG_ACCESS_TOKEN": secret_token,
                "STITCH_API_KEY": secret_key,
                "STITCH_API_URL": "https://stitch.example/v1/snapshots",
            }

            calls: list[tuple[str, dict[str, str], bytes | None]] = []

            def fake_urlopen(req, timeout=30.0):
                headers = {k.lower(): v for k, v in req.header_items()}
                calls.append((req.full_url, headers, req.data))
                if req.full_url.startswith("https://spannercg.example"):
                    return _FakeHttpResponse({"spannercg": _sample_spannercg()})
                return _FakeHttpResponse({"status": "accepted"})

            stdout_buf = io.StringIO()
            stderr_buf = io.StringIO()
            with (
                mock.patch("urllib.request.urlopen", side_effect=fake_urlopen),
                redirect_stdout(stdout_buf),
                redirect_stderr(stderr_buf),
            ):
                rc, telemetry = SYNC.run_sync(
                    repo_root=repo,
                    dry_run=False,
                    compact=True,
                    env=env,
                    telemetry_out=telemetry_out,
                    step_summary=summary_out,
                )

            self.assertEqual(rc, 0, stderr_buf.getvalue())
            self.assertTrue(telemetry["published"])
            self.assertEqual(telemetry["mode"], "update")
            self.assertEqual(len(telemetry["commit_sha"]), 40)
            self.assertEqual(len(calls), 2)
            self.assertEqual(calls[0][0], "https://spannercg.example/v1/status")
            self.assertEqual(calls[0][1].get("authorization"), f"Bearer {secret_token}")
            spannercg_req = json.loads((calls[0][2] or b"").decode("utf-8"))
            self.assertEqual(spannercg_req["commit_sha"], telemetry["commit_sha"])
            self.assertEqual(calls[1][0], "https://stitch.example/v1/snapshots")
            self.assertEqual(calls[1][1].get("authorization"), f"Bearer {secret_key}")
            self.assertEqual(
                calls[1][1].get("x-ordinality-commit-sha"),
                telemetry["commit_sha"],
            )

            uploaded_payload = json.loads((calls[1][2] or b"").decode("utf-8"))
            self.assertEqual(uploaded_payload["schema"], "ordinality.stitch.snapshot.v1")

            combined_outputs = (
                stdout_buf.getvalue()
                + stderr_buf.getvalue()
                + telemetry_out.read_text(encoding="utf-8")
                + summary_out.read_text(encoding="utf-8")
            )
            self.assertNotIn(secret_key, combined_outputs)
            self.assertNotIn(secret_token, combined_outputs)

    def test_http_error_redacts_secrets_in_logs_and_telemetry(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            repo = _init_mini_git_repo(tmp_path / "repo")
            cg_file = tmp_path / "spannercg.json"
            cg_file.write_text(json.dumps(_sample_spannercg()), encoding="utf-8")
            telemetry_out = tmp_path / "telemetry.json"
            summary_out = tmp_path / "summary.md"

            secret_key = "stitch-top-secret-leak-check-42"
            env = {
                "PATH": os.environ.get("PATH", ""),
                "SPANNERCG_PROJECT": "ordinality-spannercg",
                "SPANNERCG_INSTANCE": "spannercg-free",
                "SPANNERCG_REPO_ID": "Ordinality-Labs/ordinality",
                "STITCH_API_KEY": secret_key,
                "STITCH_API_URL": "https://stitch.example/v1/snapshots",
            }

            def failing_urlopen(req, timeout=30.0):
                raise urllib.error.HTTPError(
                    req.full_url,
                    401,
                    "Unauthorized",
                    hdrs=None,
                    fp=io.BytesIO(f"rejected key {secret_key}".encode("utf-8")),
                )

            stdout_buf = io.StringIO()
            stderr_buf = io.StringIO()
            with (
                mock.patch("urllib.request.urlopen", side_effect=failing_urlopen),
                redirect_stdout(stdout_buf),
                redirect_stderr(stderr_buf),
            ):
                rc, telemetry = SYNC.run_sync(
                    repo_root=repo,
                    dry_run=False,
                    compact=True,
                    env=env,
                    spannercg_json=cg_file,
                    telemetry_out=telemetry_out,
                    step_summary=summary_out,
                )

            self.assertEqual(rc, 1)
            self.assertEqual(telemetry["status"], "error")
            self.assertFalse(telemetry["published"])
            combined = (
                stdout_buf.getvalue()
                + stderr_buf.getvalue()
                + telemetry_out.read_text(encoding="utf-8")
                + summary_out.read_text(encoding="utf-8")
            )
            self.assertNotIn(secret_key, combined)
            self.assertIn("[REDACTED]", combined)

    def test_unhealthy_spannercg_status_and_forbidden_keys_fail_cleanly(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            repo = _init_mini_git_repo(tmp_path / "repo")
            cg_file = tmp_path / "bad-spannercg.json"
            cg_file.write_text(
                json.dumps({**_sample_spannercg(), "status": "error", "api_key": "never-allowed"}),
                encoding="utf-8",
            )
            summary_out = tmp_path / "summary.md"

            stdout_buf = io.StringIO()
            stderr_buf = io.StringIO()
            with redirect_stdout(stdout_buf), redirect_stderr(stderr_buf):
                rc, telemetry = SYNC.run_sync(
                    repo_root=repo,
                    dry_run=True,
                    compact=True,
                    env={"PATH": os.environ.get("PATH", "")},
                    spannercg_json=cg_file,
                    step_summary=summary_out,
                )

            self.assertEqual(rc, 1)
            self.assertEqual(telemetry["status"], "error")
            self.assertIn("unhealthy", stderr_buf.getvalue())
            self.assertIn("credential field", stderr_buf.getvalue())
            self.assertIn("Stitch Loop Sync (FAIL)", summary_out.read_text(encoding="utf-8"))

    def test_sanitize_subprocess_env_strips_credentials(self) -> None:
        cleaned = SYNC.sanitize_subprocess_env(
            {
                "PATH": "/usr/bin",
                "STITCH_API_KEY": "secret-1",
                "SPANNERCG_ACCESS_TOKEN": "secret-2",
                "MY_CUSTOM_PASSWORD": "secret-3",
                "SPANNERCG_PROJECT": "ordinality-spannercg",
            }
        )
        self.assertEqual(cleaned["PATH"], "/usr/bin")
        self.assertEqual(cleaned["SPANNERCG_PROJECT"], "ordinality-spannercg")
        self.assertNotIn("STITCH_API_KEY", cleaned)
        self.assertNotIn("SPANNERCG_ACCESS_TOKEN", cleaned)
        self.assertNotIn("MY_CUSTOM_PASSWORD", cleaned)

    def test_import_does_not_eagerly_load_urllib_request(self) -> None:
        code = (
            "import importlib.util, sys\n"
            f"spec = importlib.util.spec_from_file_location('stitch_loop_sync', {str(SCRIPT_PATH)!r})\n"
            "mod = importlib.util.module_from_spec(spec)\n"
            "spec.loader.exec_module(mod)\n"
            "assert 'urllib.request' not in sys.modules, 'urllib.request should be lazily imported'\n"
            "assert 'urllib.error' not in sys.modules, 'urllib.error should be lazily imported'\n"
        )
        proc = subprocess.run(
            [sys.executable, "-c", code],
            cwd=str(ROOT),
            check=False,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )
        self.assertEqual(proc.returncode, 0, proc.stderr or proc.stdout)

    def test_offline_dry_run_builds_in_process_and_reuses_head_full(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            repo = _init_mini_git_repo(tmp_path / "repo")
            cg_file = tmp_path / "spannercg.json"
            cg_file.write_text(json.dumps(_sample_spannercg()), encoding="utf-8")

            spawned_cmds: list[list[str]] = []
            real_run = subprocess.run

            def spy_run(cmd, *args, **kwargs):
                spawned_cmds.append([str(part) for part in cmd])
                return real_run(cmd, *args, **kwargs)

            stdout_buf = io.StringIO()
            stderr_buf = io.StringIO()
            with (
                mock.patch.object(subprocess, "run", side_effect=spy_run),
                mock.patch.object(
                    SYNC,
                    "resolve_commit_sha",
                    side_effect=AssertionError("offline dry-run should reuse head_full"),
                ),
                redirect_stdout(stdout_buf),
                redirect_stderr(stderr_buf),
            ):
                rc, telemetry = SYNC.run_sync(
                    repo_root=repo,
                    dry_run=True,
                    compact=True,
                    env={"PATH": os.environ.get("PATH", "")},
                    spannercg_json=cg_file,
                )

            self.assertEqual(rc, 0, stderr_buf.getvalue())
            self.assertEqual(len(telemetry["commit_sha"]), 40)
            for cmd in spawned_cmds:
                self.assertFalse(
                    any("stitch_snapshot.py" in part for part in cmd),
                    f"unexpected stitch_snapshot.py subprocess: {cmd}",
                )
                self.assertNotEqual(
                    cmd[:3],
                    ["git", "rev-parse", "HEAD"],
                    f"unexpected git rev-parse HEAD subprocess: {cmd}",
                )

    def test_explicit_commit_sha_overrides_snapshot_head_full(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            repo = _init_mini_git_repo(tmp_path / "repo")
            cg_file = tmp_path / "spannercg.json"
            cg_file.write_text(json.dumps(_sample_spannercg()), encoding="utf-8")
            override_sha = "0123456789abcdef0123456789abcdef01234567"

            stdout_buf = io.StringIO()
            stderr_buf = io.StringIO()
            with redirect_stdout(stdout_buf), redirect_stderr(stderr_buf):
                rc, telemetry = SYNC.run_sync(
                    repo_root=repo,
                    dry_run=True,
                    compact=True,
                    env={"PATH": os.environ.get("PATH", "")},
                    spannercg_json=cg_file,
                    commit_sha=override_sha,
                )

            self.assertEqual(rc, 0, stderr_buf.getvalue())
            self.assertEqual(telemetry["commit_sha"], override_sha)

    def test_empty_head_full_falls_back_to_resolve_commit_sha(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            repo = _init_mini_git_repo(tmp_path / "repo")
            cg_file = tmp_path / "spannercg.json"
            cg_file.write_text(json.dumps(_sample_spannercg()), encoding="utf-8")
            fallback_sha = "fedcba9876543210fedcba9876543210fedcba98"

            fake_payload = {
                "schema": "ordinality.stitch.snapshot.v1",
                "git": {"branch": "main", "head": "", "head_full": ""},
            }
            stdout_buf = io.StringIO()
            stderr_buf = io.StringIO()
            with (
                mock.patch.object(SYNC.stitch_snapshot, "build_snapshot", return_value=fake_payload),
                mock.patch.object(SYNC, "resolve_commit_sha", return_value=fallback_sha) as mock_resolve,
                redirect_stdout(stdout_buf),
                redirect_stderr(stderr_buf),
            ):
                rc, telemetry = SYNC.run_sync(
                    repo_root=repo,
                    dry_run=True,
                    compact=True,
                    env={"PATH": os.environ.get("PATH", "")},
                    spannercg_json=cg_file,
                )

            self.assertEqual(rc, 0, stderr_buf.getvalue())
            self.assertEqual(telemetry["commit_sha"], fallback_sha)
            mock_resolve.assert_called_once_with(repo)

    def test_build_snapshot_error_redacts_secrets(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            repo = _init_mini_git_repo(tmp_path / "repo")
            cg_file = tmp_path / "spannercg.json"
            cg_file.write_text(json.dumps(_sample_spannercg()), encoding="utf-8")
            secret_key = "stitch-build-error-secret-999"

            stdout_buf = io.StringIO()
            stderr_buf = io.StringIO()
            with (
                mock.patch.object(
                    SYNC.stitch_snapshot,
                    "build_snapshot",
                    side_effect=ValueError(f"leaked {secret_key}"),
                ),
                redirect_stdout(stdout_buf),
                redirect_stderr(stderr_buf),
            ):
                rc, telemetry = SYNC.run_sync(
                    repo_root=repo,
                    dry_run=True,
                    compact=True,
                    env={"PATH": os.environ.get("PATH", ""), "STITCH_API_KEY": secret_key},
                    spannercg_json=cg_file,
                )

            self.assertEqual(rc, 1)
            self.assertEqual(telemetry["status"], "error")
            combined = stdout_buf.getvalue() + stderr_buf.getvalue()
            self.assertNotIn(secret_key, combined)
            self.assertIn("[REDACTED]", combined)

    def test_workflow_triggers_permissions_and_concurrency_contract(self) -> None:
        self.assertTrue(WORKFLOW_PATH.is_file(), "missing .github/workflows/stitch-loop-sync.yml")
        text = WORKFLOW_PATH.read_text(encoding="utf-8")

        triggers = wf_concurrency.extract_on_triggers(text)
        self.assertIn("push", triggers)
        self.assertTrue(wf_concurrency.trigger_targets_main(triggers["push"]))
        self.assertIn("schedule", triggers)
        self.assertIn("workflow_dispatch", triggers)
        self.assertNotIn("pull_request", triggers)

        # Must pass repository main-push concurrency safety contract.
        self.assertEqual(
            wf_concurrency.check_workflow_main_push_safety(WORKFLOW_PATH.name, text),
            [],
        )

        # Single consolidated job with one checkout and offline preflight before live sync.
        self.assertEqual(text.count("uses: actions/checkout@"), 1)
        preflight_pos = text.find("python3 scripts/automation/stitch_snapshot.py check")
        live_sync_pos = text.find("python3 scripts/stitch_loop_sync.py")
        self.assertNotEqual(preflight_pos, -1, "expected offline stitch_snapshot.py check step")
        self.assertNotEqual(live_sync_pos, -1, "expected live stitch_loop_sync.py step")
        self.assertLess(preflight_pos, live_sync_pos)

        # Job-level concurrency coalesces idempotent main updates with cancel-in-progress: true.
        configs = wf_concurrency.extract_concurrency_configs(text)
        job_configs = [c for c in configs if c.scope.startswith("job:")]
        self.assertEqual(len(job_configs), 1, "expected single job-level concurrency block")
        self.assertEqual(job_configs[0].cancel_in_progress, "true")
        self.assertEqual(job_configs[0].group, "stitch-loop-sync-${{ github.ref }}")

        # Top-level least-privilege permission, job-level OIDC permission, and fork gate.
        self.assertIn("permissions:\n  contents: read\n", text)
        self.assertIn("id-token: write", text)
        self.assertIn("github.repository == 'Ordinality-Labs/ordinality'", text)
        self.assertIn("scripts/stitch_loop_sync.py", text)
        self.assertEqual(
            text.count("SPANNERCG_IGNORE_FILE: ${{ vars.SPANNERCG_IGNORE_FILE || '.spannercgignore' }}"),
            1,
            "live sync job must forward SPANNERCG_IGNORE_FILE",
        )

        # Unified SPANNERCG_API_URL lookup (secrets || vars) and explicit skip diagnostics.
        self.assertIn("secrets.SPANNERCG_API_URL != '' || vars.SPANNERCG_API_URL != ''", text)
        self.assertIn("secrets.SPANNERCG_API_URL || vars.SPANNERCG_API_URL", text)
        self.assertIn("::warning::", text)
        self.assertIn("$GITHUB_STEP_SUMMARY", text)

    def test_pulumi_esc_dev_env_satisfies_dry_run_required_env(self) -> None:
        esc_path = ROOT / "infra" / "pulumi" / "esc" / "ordinality-dev.yaml"
        self.assertTrue(esc_path.is_file(), "missing infra/pulumi/esc/ordinality-dev.yaml")
        env_vars: dict[str, str] = {}
        in_env_vars = False
        for line in esc_path.read_text(encoding="utf-8").splitlines():
            if line.strip() == "environmentVariables:":
                in_env_vars = True
                continue
            if in_env_vars:
                if line and not line.startswith("    "):
                    break
                stripped = line.strip()
                if not stripped or stripped.startswith("#") or ":" not in stripped:
                    continue
                key, raw_val = stripped.split(":", 1)
                env_vars[key.strip()] = raw_val.strip().strip('"').strip("'")

        self.assertTrue(
            env_vars.get("SPANNERCG_API_URL"),
            "infra/pulumi/esc/ordinality-dev.yaml must define SPANNERCG_API_URL",
        )
        config = SYNC.validate_required_env(env_vars, dry_run=True, using_spannercg_file=False)
        self.assertEqual(config["SPANNERCG_PROJECT"], "ordinality-spannercg")
        self.assertEqual(config["SPANNERCG_INSTANCE"], "spannercg-free")
        self.assertEqual(config["SPANNERCG_REPO_ID"], "Ordinality-Labs/ordinality")

    def test_run_sync_overlaps_spannercg_fetch_and_local_build_then_merges(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            repo = _init_mini_git_repo(tmp_path / "repo")
            snapshot_out = tmp_path / "snapshot.json"
            telemetry_out = tmp_path / "telemetry.json"
            summary_out = tmp_path / "summary.md"

            head_sha = SYNC.resolve_commit_sha(repo)
            barrier = threading.Barrier(2, timeout=5.0)
            real_build_snapshot = SYNC.stitch_snapshot.build_snapshot

            def overlapped_fetch(**kwargs):
                barrier.wait()
                return {**_sample_spannercg(), "commit_sha": head_sha}

            def overlapped_build(*args, **kwargs):
                self.assertIsNone(kwargs.get("spannercg"))
                self.assertIs(kwargs.get("require_spannercg"), False)
                barrier.wait()
                return real_build_snapshot(*args, **kwargs)

            stdout_buf = io.StringIO()
            stderr_buf = io.StringIO()
            with (
                mock.patch.object(SYNC, "fetch_spannercg_status", side_effect=overlapped_fetch),
                mock.patch.object(SYNC.stitch_snapshot, "build_snapshot", side_effect=overlapped_build),
                redirect_stdout(stdout_buf),
                redirect_stderr(stderr_buf),
            ):
                rc, telemetry = SYNC.run_sync(
                    repo_root=repo,
                    dry_run=True,
                    compact=True,
                    env={
                        "PATH": os.environ.get("PATH", ""),
                        "SPANNERCG_PROJECT": "ordinality-spannercg",
                        "SPANNERCG_INSTANCE": "spannercg-free",
                        "SPANNERCG_REPO_ID": "Ordinality-Labs/ordinality",
                        "SPANNERCG_API_URL": "https://spannercg.example/v1/status",
                    },
                    snapshot_out=snapshot_out,
                    telemetry_out=telemetry_out,
                    step_summary=summary_out,
                )

            self.assertEqual(rc, 0, stderr_buf.getvalue())
            self.assertEqual(telemetry["status"], "ok")
            self.assertGreaterEqual(telemetry["overlap_wall_s"], 0.0)
            self.assertGreaterEqual(telemetry["snapshot_validate_s"], 0.0)
            self.assertEqual(telemetry["http_retries"], 0)
            merged = json.loads(snapshot_out.read_text(encoding="utf-8"))
            self.assertEqual(merged["spannercg"]["commit_sha"], head_sha)
            summary_md = summary_out.read_text(encoding="utf-8")
            self.assertIn("overlap=", summary_md)
            self.assertIn("HTTP Retries", summary_md)

    def test_run_sync_fails_when_either_overlapped_branch_errors(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            repo = _init_mini_git_repo(tmp_path / "repo")
            cg_file = tmp_path / "spannercg.json"
            cg_file.write_text(json.dumps(_sample_spannercg()), encoding="utf-8")
            base_env = {"PATH": os.environ.get("PATH", "")}

            # Branch 1 failure: SpannerCG fetch raises SyncError.
            stderr_cg = io.StringIO()
            with (
                mock.patch.object(
                    SYNC, "fetch_spannercg_status", side_effect=SYNC.SyncError("cg branch boom")
                ),
                redirect_stdout(io.StringIO()),
                redirect_stderr(stderr_cg),
            ):
                rc_cg, tel_cg = SYNC.run_sync(
                    repo_root=repo, dry_run=True, compact=True, env=base_env, spannercg_json=cg_file
                )
            self.assertEqual(rc_cg, 1)
            self.assertEqual(tel_cg["status"], "error")
            self.assertIn("cg branch boom", stderr_cg.getvalue())

            # Branch 2 failure: local snapshot build raises ValueError.
            stderr_build = io.StringIO()
            with (
                mock.patch.object(
                    SYNC.stitch_snapshot, "build_snapshot", side_effect=ValueError("build branch boom")
                ),
                redirect_stdout(io.StringIO()),
                redirect_stderr(stderr_build),
            ):
                rc_build, tel_build = SYNC.run_sync(
                    repo_root=repo, dry_run=True, compact=True, env=base_env, spannercg_json=cg_file
                )
            self.assertEqual(rc_build, 1)
            self.assertEqual(tel_build["status"], "error")
            self.assertIn("build branch boom", stderr_build.getvalue())

    def test_http_json_request_retries_429_5xx_and_urlerror_with_retry_after_and_redaction(
        self,
    ) -> None:
        secret = "retry-secret-token-xyz"
        hdrs_429 = Message()
        hdrs_429["Retry-After"] = "2.5"
        hdrs_huge = Message()
        hdrs_huge["Retry-After"] = "999"

        responses: list[object] = [
            urllib.error.HTTPError(
                "https://api.example/status",
                429,
                "Too Many Requests",
                hdrs=hdrs_429,
                fp=io.BytesIO(f"rate limit {secret}".encode("utf-8")),
            ),
            urllib.error.HTTPError(
                "https://api.example/status",
                503,
                "Service Unavailable",
                hdrs=hdrs_huge,
                fp=io.BytesIO(f"upstream busy {secret}".encode("utf-8")),
            ),
            urllib.error.URLError(f"timed out for {secret}"),
            _FakeHttpResponse({"ok": True}),
        ]
        slept: list[float] = []
        retry_count = 0

        def fake_urlopen(req, timeout=30.0):
            nxt = responses.pop(0)
            if isinstance(nxt, Exception):
                raise nxt
            return nxt

        def on_retry() -> None:
            nonlocal retry_count
            retry_count += 1

        stderr_buf = io.StringIO()
        with (
            mock.patch("urllib.request.urlopen", side_effect=fake_urlopen),
            redirect_stderr(stderr_buf),
        ):
            result = SYNC._http_json_request(
                "https://api.example/status",
                payload=b"{}",
                secrets=[secret],
                max_retries=3,
                retry_base_delay=0.5,
                retry_max_delay=10.0,
                on_retry=on_retry,
                sleep_fn=slept.append,
            )

        self.assertEqual(result, {"ok": True})
        self.assertEqual(retry_count, 3)
        self.assertEqual(len(slept), 3)
        self.assertEqual(slept[0], 2.5)
        self.assertEqual(slept[1], 10.0)
        self.assertGreater(slept[2], 0.0)
        self.assertLessEqual(slept[2], 10.0)
        self.assertNotIn(secret, stderr_buf.getvalue())
        self.assertIn("[REDACTED]", stderr_buf.getvalue())

        # Exhausting retries on 500 raises redacted SyncError after 1 + max_retries attempts.
        calls_500 = 0

        def always_500(req, timeout=30.0):
            nonlocal calls_500
            calls_500 += 1
            raise urllib.error.HTTPError(
                req.full_url,
                500,
                "Internal Server Error",
                hdrs=None,
                fp=io.BytesIO(f"server crash {secret}".encode("utf-8")),
            )

        slept_500: list[float] = []
        with (
            mock.patch("urllib.request.urlopen", side_effect=always_500),
            redirect_stderr(io.StringIO()),
        ):
            with self.assertRaises(SYNC.SyncError) as ctx_500:
                SYNC._http_json_request(
                    "https://api.example/status",
                    secrets=[secret],
                    max_retries=2,
                    sleep_fn=slept_500.append,
                )
        self.assertEqual(calls_500, 3)
        self.assertEqual(len(slept_500), 2)
        self.assertNotIn(secret, str(ctx_500.exception))
        self.assertIn("[REDACTED]", str(ctx_500.exception))

    def test_http_json_request_fails_immediately_on_non_retryable_4xx(self) -> None:
        canary = "test-redaction-value-0000"
        for status_code in (400, 403):
            calls = 0
            slept: list[float] = []

            def fail_4xx(req, timeout=30.0, code=status_code):
                nonlocal calls
                calls += 1
                raise urllib.error.HTTPError(
                    req.full_url,
                    code,
                    "Client Error",
                    hdrs=None,
                    fp=io.BytesIO(f"denied {canary}".encode("utf-8")),
                )

            with (
                mock.patch("urllib.request.urlopen", side_effect=fail_4xx),
                redirect_stderr(io.StringIO()),
            ):
                with self.assertRaises(SYNC.SyncError) as ctx:
                    SYNC._http_json_request(
                        "https://api.example/status",
                        secrets=[canary],
                        max_retries=3,
                        sleep_fn=slept.append,
                    )
            self.assertEqual(calls, 1, f"HTTP {status_code} must not be retried")
            self.assertEqual(slept, [])
            self.assertNotIn(canary, str(ctx.exception))
            self.assertIn("[REDACTED]", str(ctx.exception))

    def test_mismatched_commit_sha_and_stale_status_fail_validation(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            repo = _init_mini_git_repo(tmp_path / "repo")
            base_env = {"PATH": os.environ.get("PATH", "")}

            # Mismatched commit_sha fails with actionable stale index message.
            stale_sha_file = tmp_path / "stale-sha.json"
            stale_sha_file.write_text(
                json.dumps({**_sample_spannercg(), "commit_sha": "0" * 40}),
                encoding="utf-8",
            )
            stderr_sha = io.StringIO()
            with redirect_stdout(io.StringIO()), redirect_stderr(stderr_sha):
                rc_sha, tel_sha = SYNC.run_sync(
                    repo_root=repo,
                    dry_run=True,
                    compact=True,
                    env=base_env,
                    spannercg_json=stale_sha_file,
                )
            self.assertEqual(rc_sha, 1)
            self.assertEqual(tel_sha["status"], "error")
            self.assertIn("commit_sha mismatch", stderr_sha.getvalue())

            # Non-ready / stale status fails validation.
            for bad_status in ("stale", "indexing", "pending"):
                bad_file = tmp_path / f"status-{bad_status}.json"
                bad_file.write_text(
                    json.dumps({**_sample_spannercg(), "status": bad_status}),
                    encoding="utf-8",
                )
                stderr_st = io.StringIO()
                with redirect_stdout(io.StringIO()), redirect_stderr(stderr_st):
                    rc_st, _ = SYNC.run_sync(
                        repo_root=repo,
                        dry_run=True,
                        compact=True,
                        env=base_env,
                        spannercg_json=bad_file,
                    )
                self.assertEqual(rc_st, 1)
                self.assertIn("non-ready", stderr_st.getvalue())

    def test_spannercg_ignore_file_validated_and_included_in_post_payload(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            repo = _init_mini_git_repo(tmp_path / "repo")
            (repo / ".spannercgignore").write_text(
                "# Comment line\n\nCargo.lock\ndocs/**/*.json\n  # Indented comment\n.github/badges/**\n",
                encoding="utf-8",
            )
            outside = tmp_path / "outside.ignore"
            outside.write_text("*.log\n", encoding="utf-8")

            # Valid tracked ignore file is sent in POST payload without comments/blanks.
            captured_bodies: list[dict[str, object]] = []

            def fake_urlopen(req, timeout=30.0):
                captured_bodies.append(json.loads((req.data or b"{}").decode("utf-8")))
                return _FakeHttpResponse({"spannercg": _sample_spannercg()})

            env = {
                "SPANNERCG_PROJECT": "ordinality-spannercg",
                "SPANNERCG_INSTANCE": "spannercg-free",
                "SPANNERCG_REPO_ID": "Ordinality-Labs/ordinality",
                "SPANNERCG_API_URL": "https://spannercg.example/v1/status",
                "SPANNERCG_IGNORE_FILE": ".spannercgignore",
            }
            with mock.patch("urllib.request.urlopen", side_effect=fake_urlopen):
                SYNC.fetch_spannercg_status(
                    spannercg_json_path=None,
                    env=env,
                    commit_sha="a" * 40,
                    dry_run=True,
                    timeout=5.0,
                    secrets=[],
                    repo_root=repo,
                )

            self.assertEqual(len(captured_bodies), 1)
            self.assertEqual(captured_bodies[0]["ignore_file"], ".spannercgignore")
            self.assertEqual(
                captured_bodies[0]["ignore_patterns"],
                ["Cargo.lock", "docs/**/*.json", ".github/badges/**"],
            )

            # Path traversal and outside absolute paths are rejected.
            for bad_path in ("../outside.ignore", str(outside)):
                with self.assertRaisesRegex(SYNC.SyncError, "must stay inside repository root"):
                    SYNC.load_spannercg_ignore_file(repo, {"SPANNERCG_IGNORE_FILE": bad_path})

            # Missing file inside repo root is rejected.
            with self.assertRaisesRegex(SYNC.SyncError, "not found"):
                SYNC.load_spannercg_ignore_file(repo, {"SPANNERCG_IGNORE_FILE": ".does-not-exist"})


if __name__ == "__main__":
    unittest.main()
