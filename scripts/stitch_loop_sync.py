#!/usr/bin/env python3
"""Orchestrate SpannerCG status checks, Stitch snapshot assembly, and publishing.

Delegates all offline crate, doc-hash, and `ordinality.stitch.snapshot.v1`
validation logic to `scripts/automation/stitch_snapshot.py` while keeping
credentials and network I/O isolated to this runner.

Usage:
    python3 scripts/stitch_loop_sync.py --dry-run [--spannercg-json PATH]
    python3 scripts/stitch_loop_sync.py --update [--compact] [--telemetry-out PATH]
"""

from __future__ import annotations

import argparse
import concurrent.futures
import json
import math
import os
import random
import subprocess
import sys
import tempfile
import threading
import time
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any, Callable, Mapping, Sequence

REPO_ROOT = Path(__file__).resolve().parents[1]
AUTOMATION_DIR = REPO_ROOT / "scripts" / "automation"

try:
    from scripts.automation import stitch_snapshot
except ModuleNotFoundError:
    try:
        from automation import stitch_snapshot
    except ModuleNotFoundError:
        import stitch_snapshot

TELEMETRY_SCHEMA = "ordinality.stitch.sync.telemetry.v1"
DEFAULT_STITCH_API_URL = "https://stitch.googleapis.com/v1/snapshots"
DEFAULT_TIMEOUT_SECONDS = 30.0
DEFAULT_MAX_RETRIES = 3
DEFAULT_RETRY_BASE_DELAY_S = 0.5
DEFAULT_RETRY_MAX_DELAY_S = 15.0
RETRYABLE_HTTP_STATUSES = frozenset({429})
PLACEHOLDER_API_KEYS = frozenset({"PASTE_STITCH_API_KEY_HERE", "YOUR_STITCH_API_KEY"})
REQUIRED_SPANNERCG_ENV = (
    "SPANNERCG_PROJECT",
    "SPANNERCG_INSTANCE",
    "SPANNERCG_REPO_ID",
)
SENSITIVE_ENV_KEYS = frozenset(
    {
        "STITCH_API_KEY",
        "SPANNERCG_ACCESS_TOKEN",
        "GOOGLE_OAUTH_ACCESS_TOKEN",
        "ACTIONS_ID_TOKEN_REQUEST_TOKEN",
        "GITHUB_TOKEN",
    }
)


class SyncError(RuntimeError):
    """Actionable failure during SpannerCG sync, snapshot build, or Stitch publish."""


def collect_secret_values(
    env: Mapping[str, str],
    extra_secrets: tuple[str, ...] = (),
) -> list[str]:
    """Collect non-empty secret values to redact from logs and diagnostics."""
    secrets: list[str] = []
    for key in sorted(SENSITIVE_ENV_KEYS):
        val = env.get(key, "").strip()
        if val:
            secrets.append(val)
    for key, val in env.items():
        lowered = key.lower()
        if any(tok in lowered for tok in stitch_snapshot.FORBIDDEN_SPANNERCG_KEYS):
            cleaned = val.strip()
            if cleaned and cleaned not in secrets:
                secrets.append(cleaned)
    for val in extra_secrets:
        cleaned = val.strip()
        if cleaned and cleaned not in secrets:
            secrets.append(cleaned)
    return sorted(set(secrets), key=len, reverse=True)


def redact_secrets(text: str, secrets: Sequence[str]) -> str:
    """Replace any secret literal in `text` with `[REDACTED]`."""
    redacted = text
    for secret in secrets:
        if secret:
            redacted = redacted.replace(secret, "[REDACTED]")
    return redacted


def _snapshot_secrets(
    secrets: Sequence[str] | None,
    secrets_lock: threading.Lock | None = None,
) -> tuple[str, ...]:
    if not secrets:
        return ()
    if secrets_lock is not None:
        with secrets_lock:
            return tuple(sorted({s for s in secrets if s}, key=len, reverse=True))
    return tuple(sorted({s for s in secrets if s}, key=len, reverse=True))


def _add_secret(
    secrets: list[str],
    value: str,
    secrets_lock: threading.Lock | None = None,
) -> None:
    cleaned = value.strip()
    if not cleaned:
        return
    if secrets_lock is not None:
        with secrets_lock:
            if cleaned not in secrets:
                secrets.append(cleaned)
    elif cleaned not in secrets:
        secrets.append(cleaned)


def sanitize_subprocess_env(env: Mapping[str, str]) -> dict[str, str]:
    """Strip credential variables before invoking offline `stitch_snapshot.py`."""
    clean: dict[str, str] = {}
    for key, val in env.items():
        if key in SENSITIVE_ENV_KEYS:
            continue
        lowered = key.lower()
        if any(tok in lowered for tok in stitch_snapshot.FORBIDDEN_SPANNERCG_KEYS):
            continue
        clean[key] = val
    return clean


def resolve_commit_sha(repo_root: Path, explicit_sha: str | None = None) -> str:
    if explicit_sha and explicit_sha.strip():
        return explicit_sha.strip()
    proc = subprocess.run(
        ["git", "rev-parse", "HEAD"],
        cwd=str(repo_root),
        check=False,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    if proc.returncode != 0 or not proc.stdout.strip():
        raise SyncError(
            f"failed to resolve HEAD commit SHA in {repo_root}: {proc.stderr.strip()}"
        )
    return proc.stdout.strip()


def validate_required_env(
    env: Mapping[str, str],
    *,
    dry_run: bool,
    using_spannercg_file: bool,
) -> dict[str, str]:
    """Validate required environment variables and fail fast with actionable guidance."""
    missing: list[str] = []
    config: dict[str, str] = {}

    for key in REQUIRED_SPANNERCG_ENV:
        val = env.get(key, "").strip()
        config[key] = val
        if not using_spannercg_file and not val:
            missing.append(key)

    stitch_key = env.get("STITCH_API_KEY", "").strip()
    if not dry_run:
        if not stitch_key:
            missing.append("STITCH_API_KEY")
        elif stitch_key in PLACEHOLDER_API_KEYS:
            raise SyncError(
                "STITCH_API_KEY is still set to a placeholder value; configure a real "
                "secret in Pulumi ESC (infra/pulumi/esc/ordinality-dev.yaml) or GitHub "
                "Actions secrets before running --update."
            )
    config["STITCH_API_KEY"] = stitch_key

    if missing:
        raise SyncError(
            "missing required environment variable(s): "
            + ", ".join(missing)
            + ". Run via `pulumi env run ordinality/dev -- python3 scripts/stitch_loop_sync.py "
            + ("--dry-run`" if dry_run else "--update`")
            + " or export them in CI (see infra/pulumi/README.md)."
        )

    if not using_spannercg_file and not env.get("SPANNERCG_API_URL", "").strip():
        raise SyncError(
            "missing SPANNERCG_API_URL for live SpannerCG status query. "
            "Set SPANNERCG_API_URL or pass --spannercg-json <path> for offline verification."
        )

    return config


def _is_retryable_http_status(code: int) -> bool:
    return code in RETRYABLE_HTTP_STATUSES or 500 <= code < 600


def _parse_retry_after(headers: Any, max_delay: float) -> float | None:
    if headers is None:
        return None
    raw = headers.get("Retry-After")
    if raw is None:
        return None
    try:
        parsed = float(str(raw).strip())
    except (TypeError, ValueError):
        return None
    if not math.isfinite(parsed) or parsed < 0:
        return None
    return min(parsed, max_delay)


def _compute_retry_delay(
    attempt: int,
    *,
    base_delay: float,
    max_delay: float,
    headers: Any = None,
) -> float:
    retry_after = _parse_retry_after(headers, max_delay)
    if retry_after is not None:
        return retry_after
    capped = min(base_delay * (2**attempt), max_delay)
    return min(max_delay, capped * (0.5 + 0.5 * random.random()))


def _http_json_request(
    url: str,
    *,
    payload: bytes | None = None,
    headers: Mapping[str, str] | None = None,
    method: str = "POST",
    timeout: float = DEFAULT_TIMEOUT_SECONDS,
    secrets: Sequence[str] | None = None,
    secrets_lock: threading.Lock | None = None,
    max_retries: int = DEFAULT_MAX_RETRIES,
    retry_base_delay: float = DEFAULT_RETRY_BASE_DELAY_S,
    retry_max_delay: float = DEFAULT_RETRY_MAX_DELAY_S,
    on_retry: Callable[[], None] | None = None,
    sleep_fn: Callable[[float], None] | None = None,
) -> dict[str, Any]:
    req_headers = {"Accept": "application/json", "User-Agent": "ordinality-stitch-loop-sync/1"}
    if payload is not None:
        req_headers["Content-Type"] = "application/json"
    if headers:
        req_headers.update(headers)
    retries = max(0, max_retries)
    sleeper = sleep_fn if sleep_fn is not None else time.sleep
    raw = ""

    for attempt in range(retries + 1):
        req = urllib.request.Request(url, data=payload, headers=req_headers, method=method)
        try:
            with urllib.request.urlopen(req, timeout=timeout) as resp:
                raw = resp.read().decode("utf-8")
            break
        except urllib.error.HTTPError as exc:
            body = ""
            try:
                body = exc.read().decode("utf-8", errors="replace").strip()
            except Exception:
                body = ""
            detail = f" ({body[:240]})" if body else ""
            secret_snapshot = _snapshot_secrets(secrets, secrets_lock)
            err_msg = redact_secrets(f"HTTP {exc.code} from {url}{detail}", secret_snapshot)
            if attempt < retries and _is_retryable_http_status(exc.code):
                delay = _compute_retry_delay(
                    attempt,
                    base_delay=retry_base_delay,
                    max_delay=retry_max_delay,
                    headers=getattr(exc, "headers", None),
                )
                if on_retry is not None:
                    on_retry()
                sys.stderr.write(
                    redact_secrets(
                        f"warning: transient {err_msg}; retrying ({attempt + 1}/{retries}) in {delay:.2f}s\n",
                        secret_snapshot,
                    )
                )
                sleeper(delay)
                continue
            raise SyncError(err_msg) from None
        except urllib.error.URLError as exc:
            secret_snapshot = _snapshot_secrets(secrets, secrets_lock)
            err_msg = redact_secrets(
                f"network error contacting {url}: {exc.reason}", secret_snapshot
            )
            if attempt < retries:
                delay = _compute_retry_delay(
                    attempt,
                    base_delay=retry_base_delay,
                    max_delay=retry_max_delay,
                )
                if on_retry is not None:
                    on_retry()
                sys.stderr.write(
                    redact_secrets(
                        f"warning: transient {err_msg}; retrying ({attempt + 1}/{retries}) in {delay:.2f}s\n",
                        secret_snapshot,
                    )
                )
                sleeper(delay)
                continue
            raise SyncError(err_msg) from None

    if not raw.strip():
        return {}
    secret_snapshot = _snapshot_secrets(secrets, secrets_lock)
    try:
        parsed = json.loads(raw)
    except json.JSONDecodeError as exc:
        raise SyncError(
            redact_secrets(f"invalid JSON response from {url}: {exc.msg}", secret_snapshot)
        ) from None
    if not isinstance(parsed, dict):
        raise SyncError(redact_secrets(f"expected JSON object response from {url}", secret_snapshot))
    return parsed


def _exchange_github_oidc_for_gcp_token(
    env: Mapping[str, str],
    *,
    timeout: float,
    secrets: list[str],
    secrets_lock: threading.Lock | None = None,
    max_retries: int = DEFAULT_MAX_RETRIES,
    on_retry: Callable[[], None] | None = None,
) -> str | None:
    """Exchange GitHub Actions OIDC JWT for a short-lived GCP access token if configured."""
    wif_provider = env.get("GCP_WIF_PROVIDER", "").strip()
    service_account = env.get("GCP_WIF_SERVICE_ACCOUNT", "").strip()
    req_url = env.get("ACTIONS_ID_TOKEN_REQUEST_URL", "").strip()
    req_token = env.get("ACTIONS_ID_TOKEN_REQUEST_TOKEN", "").strip()
    if not (wif_provider and service_account and req_url and req_token):
        return None

    audience = f"https://iam.googleapis.com/{wif_provider.lstrip('/')}"
    sep = "&" if "?" in req_url else "?"
    oidc_resp = _http_json_request(
        f"{req_url}{sep}audience={urllib.request.quote(audience, safe='')}",
        payload=None,
        headers={"Authorization": f"Bearer {req_token}"},
        method="GET",
        timeout=timeout,
        secrets=secrets,
        secrets_lock=secrets_lock,
        max_retries=max_retries,
        on_retry=on_retry,
    )
    subject_token = str(oidc_resp.get("value", "")).strip()
    if not subject_token:
        raise SyncError("GitHub OIDC endpoint returned an empty token")
    _add_secret(secrets, subject_token, secrets_lock)

    sts_body = json.dumps(
        {
            "audience": f"//iam.googleapis.com/{wif_provider.lstrip('/')}",
            "grantType": "urn:ietf:params:oauth:grant-type:token-exchange",
            "requestedTokenType": "urn:ietf:params:oauth:token-type:access_token",
            "scope": "https://www.googleapis.com/auth/cloud-platform",
            "subjectTokenType": "urn:ietf:params:oauth:token-type:jwt",
            "subjectToken": subject_token,
        }
    ).encode("utf-8")
    sts_resp = _http_json_request(
        "https://sts.googleapis.com/v1/token",
        payload=sts_body,
        timeout=timeout,
        secrets=secrets,
        secrets_lock=secrets_lock,
        max_retries=max_retries,
        on_retry=on_retry,
    )
    fed_token = str(sts_resp.get("access_token", "")).strip()
    if not fed_token:
        raise SyncError("GCP STS token exchange returned no access_token")
    _add_secret(secrets, fed_token, secrets_lock)

    iam_url = (
        f"https://iamcredentials.googleapis.com/v1/projects/-/serviceAccounts/"
        f"{service_account}:generateAccessToken"
    )
    iam_body = json.dumps(
        {"scope": ["https://www.googleapis.com/auth/cloud-platform"]}
    ).encode("utf-8")
    iam_resp = _http_json_request(
        iam_url,
        payload=iam_body,
        headers={"Authorization": f"Bearer {fed_token}"},
        timeout=timeout,
        secrets=secrets,
        secrets_lock=secrets_lock,
        max_retries=max_retries,
        on_retry=on_retry,
    )
    access_token = str(iam_resp.get("accessToken", "")).strip()
    if not access_token:
        raise SyncError("GCP IAM Credentials API returned no accessToken")
    _add_secret(secrets, access_token, secrets_lock)
    return access_token


def load_spannercg_ignore_file(
    repo_root: Path,
    env: Mapping[str, str],
) -> tuple[str, list[str]] | None:
    """Validate and load `SPANNERCG_IGNORE_FILE` from `repo_root` when configured."""
    raw_path = env.get("SPANNERCG_IGNORE_FILE", "").strip()
    if not raw_path:
        return None
    resolved_root = repo_root.resolve()
    candidate = (resolved_root / raw_path).resolve()
    try:
        rel_path = candidate.relative_to(resolved_root)
    except ValueError:
        raise SyncError(
            f"SPANNERCG_IGNORE_FILE must stay inside repository root ({resolved_root}): {raw_path!r}"
        ) from None
    if candidate == resolved_root or not candidate.is_file():
        raise SyncError(f"SPANNERCG_IGNORE_FILE not found: {raw_path!r}")
    patterns = [
        line.strip()
        for line in candidate.read_text(encoding="utf-8").splitlines()
        if line.strip() and not line.strip().startswith("#")
    ]
    return rel_path.as_posix(), patterns


def fetch_spannercg_status(
    *,
    spannercg_json_path: Path | None,
    env: Mapping[str, str],
    commit_sha: str,
    dry_run: bool,
    timeout: float,
    secrets: list[str],
    repo_root: Path = REPO_ROOT,
    secrets_lock: threading.Lock | None = None,
    max_retries: int = DEFAULT_MAX_RETRIES,
    on_retry: Callable[[], None] | None = None,
) -> dict[str, Any]:
    """Load SpannerCG status from a local file or query the live SpannerCG endpoint."""
    if spannercg_json_path is not None:
        if not spannercg_json_path.is_file():
            raise SyncError(f"SpannerCG status file not found: {spannercg_json_path}")
        try:
            data = json.loads(spannercg_json_path.read_text(encoding="utf-8"))
        except json.JSONDecodeError as exc:
            raise SyncError(
                f"invalid JSON in {spannercg_json_path}: {exc.msg}"
            ) from None
        if not isinstance(data, dict):
            raise SyncError(f"SpannerCG status file must contain a JSON object: {spannercg_json_path}")
        return data

    ignore_spec = load_spannercg_ignore_file(repo_root, env)
    api_url = env["SPANNERCG_API_URL"].strip()
    headers: dict[str, str] = {}
    token = (
        env.get("SPANNERCG_ACCESS_TOKEN", "").strip()
        or env.get("GOOGLE_OAUTH_ACCESS_TOKEN", "").strip()
    )
    if not token:
        token = (
            _exchange_github_oidc_for_gcp_token(
                env,
                timeout=timeout,
                secrets=secrets,
                secrets_lock=secrets_lock,
                max_retries=max_retries,
                on_retry=on_retry,
            )
            or ""
        )
    if token:
        headers["Authorization"] = f"Bearer {token}"

    payload_dict: dict[str, Any] = {
        "project": env["SPANNERCG_PROJECT"].strip(),
        "instance": env["SPANNERCG_INSTANCE"].strip(),
        "repo": env["SPANNERCG_REPO_ID"].strip(),
        "commit_sha": commit_sha,
        "mode": "dry-run" if dry_run else "update",
    }
    if ignore_spec is not None:
        ignore_rel_path, ignore_patterns = ignore_spec
        payload_dict["ignore_file"] = ignore_rel_path
        payload_dict["ignore_patterns"] = ignore_patterns

    request_body = json.dumps(payload_dict).encode("utf-8")
    response = _http_json_request(
        api_url,
        payload=request_body,
        headers=headers,
        method="POST",
        timeout=timeout,
        secrets=secrets,
        secrets_lock=secrets_lock,
        max_retries=max_retries,
        on_retry=on_retry,
    )
    if isinstance(response.get("spannercg"), dict):
        return response["spannercg"]
    return response


def extract_references_resolved_pct(spannercg: Mapping[str, Any]) -> float | int | None:
    if spannercg.get("references_resolved_pct") is not None:
        val = spannercg.get("references_resolved_pct")
        if isinstance(val, (int, float)) and not isinstance(val, bool):
            return val
    stats = spannercg.get("stats")
    if isinstance(stats, Mapping):
        val = stats.get("references_resolved_pct")
        if isinstance(val, (int, float)) and not isinstance(val, bool):
            return val
    return None


def _run_stitch_snapshot(
    args: list[str],
    *,
    repo_root: Path,
    env: Mapping[str, str],
    secrets: Sequence[str],
) -> None:
    snapshot_script = repo_root / "scripts" / "automation" / "stitch_snapshot.py"
    if not snapshot_script.is_file():
        snapshot_script = AUTOMATION_DIR / "stitch_snapshot.py"
    cmd = [sys.executable, str(snapshot_script), *args]
    proc = subprocess.run(
        cmd,
        cwd=str(repo_root),
        env=sanitize_subprocess_env(env),
        check=False,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    if proc.returncode != 0:
        detail = (proc.stderr or proc.stdout).strip()
        raise SyncError(
            redact_secrets(
                f"stitch_snapshot.py {' '.join(args[:1])} failed (exit {proc.returncode}): {detail}",
                secrets,
            )
        )


def publish_snapshot_to_stitch(
    snapshot_bytes: bytes,
    *,
    api_url: str,
    api_key: str,
    commit_sha: str,
    timeout: float,
    secrets: Sequence[str],
    secrets_lock: threading.Lock | None = None,
    max_retries: int = DEFAULT_MAX_RETRIES,
    on_retry: Callable[[], None] | None = None,
) -> dict[str, Any]:
    """Upload the validated compact snapshot payload to Stitch."""
    headers = {
        "Authorization": f"Bearer {api_key}",
        "X-Ordinality-Commit-Sha": commit_sha,
    }
    return _http_json_request(
        api_url,
        payload=snapshot_bytes,
        headers=headers,
        method="POST",
        timeout=timeout,
        secrets=secrets,
        secrets_lock=secrets_lock,
        max_retries=max_retries,
        on_retry=on_retry,
    )


def render_step_summary(telemetry: Mapping[str, Any]) -> str:
    """Render a concise Markdown summary suitable for `$GITHUB_STEP_SUMMARY`."""
    status = str(telemetry.get("status", "unknown"))
    badge = "PASS" if status == "ok" else "FAIL"
    lines = [
        f"## Stitch Loop Sync ({badge})",
        "",
        "| Field | Value |",
        "| --- | --- |",
        f"| Mode | `{telemetry.get('mode', 'unknown')}` |",
        f"| Commit SHA | `{telemetry.get('commit_sha', 'unknown')}` |",
        f"| Published | `{telemetry.get('published', False)}` |",
        f"| SpannerCG Status | `{telemetry.get('spannercg_status', 'unknown')}` |",
        f"| References Resolved | `{telemetry.get('references_resolved_pct', 'n/a')}%` |",
        f"| Snapshot Bytes | `{telemetry.get('payload_bytes', 0)}` |",
        f"| HTTP Retries | `{telemetry.get('http_retries', 0)}` |",
        f"| Total Turnaround | `{telemetry.get('total_turnaround_s', 0.0):.3f}s` |",
        (
            f"| Phase Timings | overlap=`{telemetry.get('overlap_wall_s', 0.0):.3f}s` "
            f"(spannercg=`{telemetry.get('spannercg_s', 0.0):.3f}s`, "
            f"build=`{telemetry.get('snapshot_build_s', 0.0):.3f}s`), "
            f"validate=`{telemetry.get('snapshot_validate_s', 0.0):.3f}s`, "
            f"upload=`{telemetry.get('stitch_upload_s', 0.0):.3f}s` |"
        ),
    ]
    if telemetry.get("error"):
        lines.extend(["", f"**Error:** {telemetry['error']}"])
    return "\n".join(lines) + "\n"


def _write_telemetry_and_summary(
    telemetry: dict[str, Any],
    *,
    telemetry_out: Path | None,
    step_summary: Path | None,
    secrets: Sequence[str],
) -> None:
    line = redact_secrets(json.dumps(telemetry, separators=(",", ":")), secrets)
    if telemetry_out is not None:
        telemetry_out.parent.mkdir(parents=True, exist_ok=True)
        telemetry_out.write_text(line + "\n", encoding="utf-8")
    if step_summary is not None:
        step_summary.parent.mkdir(parents=True, exist_ok=True)
        summary_md = redact_secrets(render_step_summary(telemetry), secrets)
        with step_summary.open("a", encoding="utf-8") as handle:
            handle.write(summary_md)
    sys.stdout.write(line + "\n")


def run_sync(
    *,
    repo_root: Path,
    dry_run: bool,
    compact: bool,
    env: Mapping[str, str],
    spannercg_json: Path | None = None,
    snapshot_out: Path | None = None,
    telemetry_out: Path | None = None,
    step_summary: Path | None = None,
    commit_sha: str | None = None,
    ord_bin: str | None = None,
    allow_dirty: bool = False,
    timeout: float = DEFAULT_TIMEOUT_SECONDS,
    max_retries: int = DEFAULT_MAX_RETRIES,
) -> tuple[int, dict[str, Any]]:
    t_total_start = time.monotonic()
    secrets = collect_secret_values(env)
    secrets_lock = threading.Lock()
    retry_lock = threading.Lock()
    mode = "dry-run" if dry_run else "update"

    telemetry: dict[str, Any] = {
        "schema": TELEMETRY_SCHEMA,
        "mode": mode,
        "status": "error",
        "commit_sha": commit_sha or "",
        "repo": env.get("SPANNERCG_REPO_ID", "").strip() or None,
        "project": env.get("SPANNERCG_PROJECT", "").strip() or None,
        "instance": env.get("SPANNERCG_INSTANCE", "").strip() or None,
        "published": False,
        "compact": compact,
        "payload_bytes": 0,
        "references_resolved_pct": None,
        "spannercg_status": None,
        "spannercg_s": 0.0,
        "snapshot_build_s": 0.0,
        "snapshot_validate_s": 0.0,
        "overlap_wall_s": 0.0,
        "stitch_upload_s": 0.0,
        "http_retries": 0,
        "total_turnaround_s": 0.0,
    }

    def record_retry() -> None:
        with retry_lock:
            telemetry["http_retries"] += 1

    try:
        config = validate_required_env(
            env,
            dry_run=dry_run,
            using_spannercg_file=spannercg_json is not None,
        )
        resolved_sha = resolve_commit_sha(repo_root, explicit_sha=commit_sha)
        telemetry["commit_sha"] = resolved_sha

        with tempfile.TemporaryDirectory(prefix="stitch-loop-sync-") as tmp_dir:
            tmp_path = Path(tmp_dir)
            target_snapshot = snapshot_out if snapshot_out is not None else (tmp_path / "snapshot.json")
            if snapshot_out is not None:
                target_snapshot.parent.mkdir(parents=True, exist_ok=True)

            build_args = [
                "build",
                "--repo-root",
                str(repo_root),
                "--allow-missing-spannercg",
                "--output",
                str(target_snapshot),
            ]
            if compact:
                build_args.append("--compact")
            if allow_dirty:
                build_args.append("--allow-dirty")
            if ord_bin:
                build_args.extend(["--ord-bin", ord_bin])

            build_secrets = _snapshot_secrets(secrets, secrets_lock)

            def _fetch_cg_branch() -> tuple[dict[str, Any], float]:
                t0 = time.monotonic()
                data = fetch_spannercg_status(
                    spannercg_json_path=spannercg_json,
                    env=env,
                    commit_sha=resolved_sha,
                    dry_run=dry_run,
                    timeout=timeout,
                    secrets=secrets,
                    repo_root=repo_root,
                    secrets_lock=secrets_lock,
                    max_retries=max_retries,
                    on_retry=record_retry,
                )
                return data, round(time.monotonic() - t0, 4)

            def _build_local_branch() -> float:
                t0 = time.monotonic()
                _run_stitch_snapshot(build_args, repo_root=repo_root, env=env, secrets=build_secrets)
                return round(time.monotonic() - t0, 4)

            t_overlap_start = time.monotonic()
            cg_error: BaseException | None = None
            build_error: BaseException | None = None
            spannercg_data: dict[str, Any] | None = None
            with concurrent.futures.ThreadPoolExecutor(max_workers=2) as pool:
                cg_future = pool.submit(_fetch_cg_branch)
                build_future = pool.submit(_build_local_branch)
                try:
                    spannercg_data, telemetry["spannercg_s"] = cg_future.result()
                except BaseException as exc:
                    cg_error = exc
                try:
                    telemetry["snapshot_build_s"] = build_future.result()
                except BaseException as exc:
                    build_error = exc
            telemetry["overlap_wall_s"] = round(time.monotonic() - t_overlap_start, 4)

            if cg_error is not None:
                raise cg_error
            if build_error is not None:
                raise build_error
            assert spannercg_data is not None

            telemetry["repo"] = spannercg_data.get("repo") or telemetry["repo"]
            telemetry["project"] = spannercg_data.get("project") or telemetry["project"]
            telemetry["instance"] = spannercg_data.get("instance") or telemetry["instance"]
            telemetry["spannercg_status"] = spannercg_data.get("status")
            telemetry["references_resolved_pct"] = extract_references_resolved_pct(spannercg_data)

            cg_errors = stitch_snapshot.validate_spannercg_block(
                spannercg_data,
                expected_commit_sha=resolved_sha,
            )
            if cg_errors:
                raise SyncError(
                    "SpannerCG status validation failed: " + "; ".join(cg_errors)
                )

            snapshot_payload = json.loads(target_snapshot.read_text(encoding="utf-8"))
            snapshot_payload["spannercg"] = spannercg_data
            rendered = (
                json.dumps(snapshot_payload, separators=(",", ":"))
                if compact
                else json.dumps(snapshot_payload, indent=2)
            ) + "\n"
            target_snapshot.write_text(rendered, encoding="utf-8")

            t_validate_start = time.monotonic()
            validate_args = [
                "validate",
                str(target_snapshot),
                "--repo-root",
                str(repo_root),
            ]
            if allow_dirty:
                validate_args.append("--allow-dirty")
            _run_stitch_snapshot(
                validate_args,
                repo_root=repo_root,
                env=env,
                secrets=_snapshot_secrets(secrets, secrets_lock),
            )
            telemetry["snapshot_validate_s"] = round(time.monotonic() - t_validate_start, 4)

            snapshot_bytes = target_snapshot.read_bytes()
            telemetry["payload_bytes"] = len(snapshot_bytes)

            if not dry_run:
                t_upload_start = time.monotonic()
                stitch_url = env.get("STITCH_API_URL", "").strip() or DEFAULT_STITCH_API_URL
                publish_snapshot_to_stitch(
                    snapshot_bytes,
                    api_url=stitch_url,
                    api_key=config["STITCH_API_KEY"],
                    commit_sha=resolved_sha,
                    timeout=timeout,
                    secrets=secrets,
                    secrets_lock=secrets_lock,
                    max_retries=max_retries,
                    on_retry=record_retry,
                )
                telemetry["stitch_upload_s"] = round(time.monotonic() - t_upload_start, 4)
                telemetry["published"] = True

        telemetry["status"] = "ok"
        telemetry["total_turnaround_s"] = round(time.monotonic() - t_total_start, 4)
        _write_telemetry_and_summary(
            telemetry,
            telemetry_out=telemetry_out,
            step_summary=step_summary,
            secrets=_snapshot_secrets(secrets, secrets_lock),
        )
        return 0, telemetry
    except SyncError as exc:
        final_secrets = _snapshot_secrets(secrets, secrets_lock)
        safe_err = redact_secrets(str(exc), final_secrets)
        telemetry["status"] = "error"
        telemetry["error"] = safe_err
        telemetry["total_turnaround_s"] = round(time.monotonic() - t_total_start, 4)
        sys.stderr.write(f"error: {safe_err}\n")
        _write_telemetry_and_summary(
            telemetry,
            telemetry_out=telemetry_out,
            step_summary=step_summary,
            secrets=final_secrets,
        )
        return 1, telemetry


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description=(
            "Orchestrate SpannerCG status checks, offline stitch_snapshot.py "
            "build/validate, and Stitch Loop snapshot publishing."
        )
    )
    mode_group = parser.add_mutually_exclusive_group()
    mode_group.add_argument(
        "--update",
        action="store_true",
        help="Validate SpannerCG status, build snapshot, and publish to Stitch.",
    )
    mode_group.add_argument(
        "--dry-run",
        action="store_true",
        help="Validate SpannerCG status and build/validate snapshot without publishing (default).",
    )
    parser.add_argument(
        "--compact",
        action=argparse.BooleanOptionalAction,
        default=True,
        help="Build compact single-line snapshot JSON (default: --compact).",
    )
    parser.add_argument(
        "--telemetry-out",
        type=Path,
        default=None,
        help="Write structured timing and health JSON to this path.",
    )
    parser.add_argument(
        "--step-summary",
        type=Path,
        default=None,
        help="Append a Markdown summary table to this path (e.g. $GITHUB_STEP_SUMMARY).",
    )
    parser.add_argument(
        "--spannercg-json",
        type=Path,
        default=None,
        help="Optional local SpannerCG status JSON file (skips live SpannerCG query).",
    )
    parser.add_argument(
        "--snapshot-out",
        type=Path,
        default=None,
        help="Optional output path for the built snapshot JSON.",
    )
    parser.add_argument(
        "--repo-root",
        type=Path,
        default=REPO_ROOT,
        help="Repository root directory.",
    )
    parser.add_argument(
        "--commit-sha",
        type=str,
        default=None,
        help="Target commit SHA (defaults to git HEAD).",
    )
    parser.add_argument(
        "--ord-bin",
        type=str,
        default=None,
        help="Optional path to the ord binary forwarded to stitch_snapshot.py.",
    )
    parser.add_argument(
        "--allow-dirty",
        action="store_true",
        help="Allow building a snapshot from a dirty working tree (local debugging only).",
    )
    parser.add_argument(
        "--timeout",
        type=float,
        default=DEFAULT_TIMEOUT_SECONDS,
        help="HTTP timeout in seconds for SpannerCG and Stitch requests.",
    )
    parser.add_argument(
        "--max-retries",
        type=int,
        default=DEFAULT_MAX_RETRIES,
        help="Maximum retry attempts for transient HTTP 429/5xx and network errors.",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    dry_run = not args.update
    rc, _ = run_sync(
        repo_root=args.repo_root.resolve(),
        dry_run=dry_run,
        compact=args.compact,
        env=os.environ,
        spannercg_json=args.spannercg_json,
        snapshot_out=args.snapshot_out,
        telemetry_out=args.telemetry_out,
        step_summary=args.step_summary,
        commit_sha=args.commit_sha,
        ord_bin=args.ord_bin,
        allow_dirty=args.allow_dirty,
        timeout=args.timeout,
        max_retries=args.max_retries,
    )
    return rc


if __name__ == "__main__":
    raise SystemExit(main())
