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
import json
import os
import subprocess
import sys
import time
from pathlib import Path
from typing import Any, Mapping

REPO_ROOT = Path(__file__).resolve().parents[1]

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


def redact_secrets(text: str, secrets: list[str]) -> str:
    """Replace any secret literal in `text` with `[REDACTED]`."""
    redacted = text
    for secret in secrets:
        if secret:
            redacted = redacted.replace(secret, "[REDACTED]")
    return redacted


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


def _http_json_request(
    url: str,
    *,
    payload: bytes | None = None,
    headers: Mapping[str, str] | None = None,
    method: str = "POST",
    timeout: float = DEFAULT_TIMEOUT_SECONDS,
    secrets: list[str] | None = None,
) -> dict[str, Any]:
    import urllib.error
    import urllib.request

    req_headers = {"Accept": "application/json", "User-Agent": "ordinality-stitch-loop-sync/1"}
    if payload is not None:
        req_headers["Content-Type"] = "application/json"
    if headers:
        req_headers.update(headers)
    req = urllib.request.Request(url, data=payload, headers=req_headers, method=method)
    secret_list = secrets or []
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            raw = resp.read().decode("utf-8")
    except urllib.error.HTTPError as exc:
        body = ""
        try:
            body = exc.read().decode("utf-8", errors="replace").strip()
        except Exception:
            body = ""
        detail = f" ({body[:240]})" if body else ""
        raise SyncError(
            redact_secrets(f"HTTP {exc.code} from {url}{detail}", secret_list)
        ) from None
    except urllib.error.URLError as exc:
        raise SyncError(
            redact_secrets(f"network error contacting {url}: {exc.reason}", secret_list)
        ) from None

    if not raw.strip():
        return {}
    try:
        parsed = json.loads(raw)
    except json.JSONDecodeError as exc:
        raise SyncError(
            redact_secrets(f"invalid JSON response from {url}: {exc.msg}", secret_list)
        ) from None
    if not isinstance(parsed, dict):
        raise SyncError(f"expected JSON object response from {url}")
    return parsed


def _exchange_github_oidc_for_gcp_token(
    env: Mapping[str, str],
    *,
    timeout: float,
    secrets: list[str],
) -> str | None:
    """Exchange GitHub Actions OIDC JWT for a short-lived GCP access token if configured."""
    wif_provider = env.get("GCP_WIF_PROVIDER", "").strip()
    service_account = env.get("GCP_WIF_SERVICE_ACCOUNT", "").strip()
    req_url = env.get("ACTIONS_ID_TOKEN_REQUEST_URL", "").strip()
    req_token = env.get("ACTIONS_ID_TOKEN_REQUEST_TOKEN", "").strip()
    if not (wif_provider and service_account and req_url and req_token):
        return None

    from urllib.parse import quote

    audience = f"https://iam.googleapis.com/{wif_provider.lstrip('/')}"
    sep = "&" if "?" in req_url else "?"
    oidc_resp = _http_json_request(
        f"{req_url}{sep}audience={quote(audience, safe='')}",
        payload=None,
        headers={"Authorization": f"Bearer {req_token}"},
        method="GET",
        timeout=timeout,
        secrets=secrets,
    )
    subject_token = str(oidc_resp.get("value", "")).strip()
    if not subject_token:
        raise SyncError("GitHub OIDC endpoint returned an empty token")
    secrets.append(subject_token)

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
    )
    fed_token = str(sts_resp.get("access_token", "")).strip()
    if not fed_token:
        raise SyncError("GCP STS token exchange returned no access_token")
    secrets.append(fed_token)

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
    )
    access_token = str(iam_resp.get("accessToken", "")).strip()
    if not access_token:
        raise SyncError("GCP IAM Credentials API returned no accessToken")
    secrets.append(access_token)
    return access_token


def fetch_spannercg_status(
    *,
    spannercg_json_path: Path | None,
    env: Mapping[str, str],
    commit_sha: str,
    dry_run: bool,
    timeout: float,
    secrets: list[str],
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

    api_url = env["SPANNERCG_API_URL"].strip()
    headers: dict[str, str] = {}
    token = (
        env.get("SPANNERCG_ACCESS_TOKEN", "").strip()
        or env.get("GOOGLE_OAUTH_ACCESS_TOKEN", "").strip()
    )
    if not token:
        token = _exchange_github_oidc_for_gcp_token(env, timeout=timeout, secrets=secrets) or ""
    if token:
        headers["Authorization"] = f"Bearer {token}"

    request_body = json.dumps(
        {
            "project": env["SPANNERCG_PROJECT"].strip(),
            "instance": env["SPANNERCG_INSTANCE"].strip(),
            "repo": env["SPANNERCG_REPO_ID"].strip(),
            "commit_sha": commit_sha,
            "mode": "dry-run" if dry_run else "update",
        }
    ).encode("utf-8")
    response = _http_json_request(
        api_url,
        payload=request_body,
        headers=headers,
        method="POST",
        timeout=timeout,
        secrets=secrets,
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


def publish_snapshot_to_stitch(
    snapshot_bytes: bytes,
    *,
    api_url: str,
    api_key: str,
    commit_sha: str,
    timeout: float,
    secrets: list[str],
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
        f"| Total Turnaround | `{telemetry.get('total_turnaround_s', 0.0):.3f}s` |",
        (
            f"| Phase Timings | spannercg=`{telemetry.get('spannercg_s', 0.0):.3f}s`, "
            f"build=`{telemetry.get('snapshot_build_s', 0.0):.3f}s`, "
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
    secrets: list[str],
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
) -> tuple[int, dict[str, Any]]:
    t_total_start = time.monotonic()
    secrets = collect_secret_values(env)
    mode = "dry-run" if dry_run else "update"

    explicit_sha = commit_sha.strip() if commit_sha and commit_sha.strip() else ""

    telemetry: dict[str, Any] = {
        "schema": TELEMETRY_SCHEMA,
        "mode": mode,
        "status": "error",
        "commit_sha": explicit_sha,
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
        "stitch_upload_s": 0.0,
        "total_turnaround_s": 0.0,
    }

    try:
        config = validate_required_env(
            env,
            dry_run=dry_run,
            using_spannercg_file=spannercg_json is not None,
        )
        if explicit_sha:
            resolved_sha = explicit_sha
        elif spannercg_json is None:
            resolved_sha = resolve_commit_sha(repo_root)
        else:
            resolved_sha = ""
        if resolved_sha:
            telemetry["commit_sha"] = resolved_sha

        t_cg_start = time.monotonic()
        spannercg_data = fetch_spannercg_status(
            spannercg_json_path=spannercg_json,
            env=env,
            commit_sha=resolved_sha,
            dry_run=dry_run,
            timeout=timeout,
            secrets=secrets,
        )
        telemetry["spannercg_s"] = round(time.monotonic() - t_cg_start, 4)

        telemetry["repo"] = spannercg_data.get("repo") or telemetry["repo"]
        telemetry["project"] = spannercg_data.get("project") or telemetry["project"]
        telemetry["instance"] = spannercg_data.get("instance") or telemetry["instance"]
        telemetry["spannercg_status"] = spannercg_data.get("status")
        telemetry["references_resolved_pct"] = extract_references_resolved_pct(spannercg_data)

        cg_errors = stitch_snapshot.validate_spannercg_block(spannercg_data)
        if cg_errors:
            raise SyncError(
                "SpannerCG status validation failed: " + "; ".join(cg_errors)
            )

        t_build_start = time.monotonic()
        try:
            payload = stitch_snapshot.build_snapshot(
                repo_root,
                spannercg=spannercg_data,
                ord_bin=ord_bin,
                require_clean=not allow_dirty,
                require_spannercg=True,
                compact=compact,
            )
        except (ValueError, subprocess.CalledProcessError, OSError) as exc:
            detail = str(exc)
            if isinstance(exc, subprocess.CalledProcessError) and exc.stderr:
                detail = f"{detail}: {exc.stderr.strip()}"
            raise SyncError(
                redact_secrets(f"snapshot build failed: {detail}", secrets)
            ) from None

        if not resolved_sha:
            head_full = str((payload.get("git") or {}).get("head_full") or "").strip()
            resolved_sha = head_full if head_full else resolve_commit_sha(repo_root)
            telemetry["commit_sha"] = resolved_sha

        rendered = (
            json.dumps(payload, separators=(",", ":"))
            if compact
            else json.dumps(payload, indent=2)
        ) + "\n"
        snapshot_bytes = rendered.encode("utf-8")
        if snapshot_out is not None:
            snapshot_out.parent.mkdir(parents=True, exist_ok=True)
            snapshot_out.write_bytes(snapshot_bytes)
        telemetry["snapshot_build_s"] = round(time.monotonic() - t_build_start, 4)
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
            )
            telemetry["stitch_upload_s"] = round(time.monotonic() - t_upload_start, 4)
            telemetry["published"] = True

        telemetry["status"] = "ok"
        telemetry["total_turnaround_s"] = round(time.monotonic() - t_total_start, 4)
        _write_telemetry_and_summary(
            telemetry,
            telemetry_out=telemetry_out,
            step_summary=step_summary,
            secrets=secrets,
        )
        return 0, telemetry
    except SyncError as exc:
        safe_err = redact_secrets(str(exc), secrets)
        telemetry["status"] = "error"
        telemetry["error"] = safe_err
        telemetry["total_turnaround_s"] = round(time.monotonic() - t_total_start, 4)
        sys.stderr.write(f"error: {safe_err}\n")
        _write_telemetry_and_summary(
            telemetry,
            telemetry_out=telemetry_out,
            step_summary=step_summary,
            secrets=secrets,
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
    )
    return rc


if __name__ == "__main__":
    raise SystemExit(main())
