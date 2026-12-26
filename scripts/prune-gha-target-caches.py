#!/usr/bin/env python3
"""Prune superseded GitHub Actions cache entries on `main` and stale PR refs.

Queries the GitHub Actions Caches API via `gh api`, groups managed entries on
the target git ref (default: `refs/heads/main`) across managed cache families:
  - `rust-target-<lane>-<os>-<arch>-*`
  - `v0-rust-<prefix>-<os>[-<arch>]-*` (`cargo-registry`, `shard`, `codeql`, `bench`)
  - `cargo-registry-packed-<os>-<arch>-*`
  - `codeql-rust-target-<os>-<arch>-*`
  - `action-build`: `ord-verify-proof-build-<os>-<arch>-*`, `pqvcs-sign-build-<os>-<arch>-*`,
    and `pqvcs-build-firewall-<os>-<arch>-*`
  - `cargo-deny-advisory-db-<os>-<arch>-*`
  - `sentry-sidecar`: `sentry-sidecar-target-<os>-<arch>-*` and
    `sentry-sidecar-cargo-registry-<os>-<arch>-*`
  - `aws-lc-prefix-[v<N>-]<os>-<arch>-*`
  - `sccache-gha-<os>-<arch>-*` (age-only expiration)

Keeps the newest `--keep` entry/entries per lane or prefix (default: 1),
deletes all older superseded entries, and expires retained managed entries on
the target ref whose `last_accessed_at` (falling back to `created_at`) exceeds
`--main-max-age-days` (default: 5; 0 to disable). Also prunes all cache keys
(including tool/toolchain caches) on `refs/pull/*/merge` when their pull
request is closed or exceeds the configurable inactivity threshold
(`--pr-max-age-days`, default: 3), and deduplicates active managed non-age-only
cache families on open pull requests to the newest `--keep` entry/entries per
`(pr_number, family, group_key)`.

Pinned tool and toolchain caches (`ord-verify-proof-toolchain-*`,
`rust-toolchain-*`, `playwright-chromium-*`, `sccache-*`, `mold-*`,
`cargo-deny-<os>-<arch>-<version>`, `gitleaks-cache-*`, `cargo-nextest-*`)
on `refs/heads/main` are never modified.

Usage:
    python3 scripts/prune-gha-target-caches.py [--repo OWNER/REPO] [--ref refs/heads/main] [--keep 1] [--main-max-age-days 5] [--sccache-max-mib 2560] [--pr-max-age-days 3] [--max-workers 4] [--dry-run]
"""

from __future__ import annotations

import argparse
import json
import os
import re
import shutil
import subprocess
import sys
from collections import defaultdict
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from typing import Any

LANE_KEY_RE = re.compile(r"^(rust-target-[^-]+-[^-]+-[^-]+)-")
V0_RUST_KEY_RE = re.compile(
    r"^(v0-rust-.+?-(?:Linux|Windows|macOS)(?:-(?:X64|X86|ARM64|ARM))?)-",
    re.IGNORECASE,
)
CARGO_REGISTRY_PACKED_KEY_RE = re.compile(r"^(cargo-registry-packed-[^-]+-[^-]+)-")
CODEQL_TARGET_KEY_RE = re.compile(r"^(codeql-rust-target-[^-]+-[^-]+)-")
ACTION_BUILD_KEY_RE = re.compile(
    r"^((?:ord-verify-proof-build|pqvcs-sign-build|pqvcs-build-firewall)-[^-]+-[^-]+)-"
)
ADVISORY_DB_KEY_RE = re.compile(r"^(cargo-deny-advisory-db-[^-]+-[^-]+)-")
SENTRY_SIDECAR_KEY_RE = re.compile(
    r"^(sentry-sidecar-(?:target|cargo-registry)-[^-]+-[^-]+)-"
)
AWS_LC_PREFIX_KEY_RE = re.compile(
    r"^aws-lc-prefix-(?:v\d+-)?((?:Linux|Windows|macOS)-[^-]+)-",
    re.IGNORECASE,
)
SCCACHE_GHA_KEY_RE = re.compile(r"^(sccache-gha-[^-]+-[^-]+)-")
PR_REF_RE = re.compile(r"^refs/pull/(\d+)/merge$")

# Cache families that store many distinct compilation-unit entries under one prefix
# and must be expired by inactivity age rather than `--keep N`.
AGE_ONLY_FAMILIES = frozenset({"sccache-gha"})

FAMILY_ORDER = (
    "rust-target",
    "v0-rust",
    "cargo-registry-packed",
    "codeql-rust-target",
    "action-build",
    "cargo-deny-advisory-db",
    "sentry-sidecar",
    "aws-lc-prefix",
    "sccache-gha",
    "stale-pr",
)


@dataclass(frozen=True)
class PruneAction:
    entry: dict[str, Any]
    family: str
    reason: str


@dataclass(frozen=True)
class FamilyStats:
    kept_count: int = 0
    kept_bytes: int = 0
    delete_count: int = 0
    delete_bytes: int = 0


@dataclass(frozen=True)
class PrunePlan:
    kept: list[dict[str, Any]]
    to_delete: list[PruneAction]
    family_stats: dict[str, FamilyStats]


def extract_lane_key(cache_key: str) -> str | None:
    """Extract `rust-target-<lane>-<os>-<arch>` from a full target cache key."""
    match = LANE_KEY_RE.match(cache_key)
    return match.group(1) if match else None


def classify_cache_key(cache_key: str) -> tuple[str, str] | None:
    """Classify a managed cache key into `(family, group_key)` or `None`.

    Returns `None` for unmanaged keys such as pinned tool/toolchain caches
    (`ord-verify-proof-toolchain-*`, `rust-toolchain-*`, `mold-*`,
    `cargo-deny-*`, `gitleaks-cache-*`, `cargo-nextest-*`).
    """
    if cache_key.startswith("rust-target-"):
        match = LANE_KEY_RE.match(cache_key)
        return ("rust-target", match.group(1)) if match else None
    if cache_key.startswith("v0-rust-"):
        match = V0_RUST_KEY_RE.match(cache_key)
        return ("v0-rust", match.group(1)) if match else None
    if cache_key.startswith("cargo-registry-packed-"):
        match = CARGO_REGISTRY_PACKED_KEY_RE.match(cache_key)
        return ("cargo-registry-packed", match.group(1)) if match else None
    if cache_key.startswith("codeql-rust-target-"):
        match = CODEQL_TARGET_KEY_RE.match(cache_key)
        return ("codeql-rust-target", match.group(1)) if match else None
    if cache_key.startswith(("ord-verify-proof-build-", "pqvcs-sign-build-", "pqvcs-build-firewall-")):
        match = ACTION_BUILD_KEY_RE.match(cache_key)
        return ("action-build", match.group(1)) if match else None
    if cache_key.startswith("cargo-deny-advisory-db-"):
        match = ADVISORY_DB_KEY_RE.match(cache_key)
        return ("cargo-deny-advisory-db", match.group(1)) if match else None
    if cache_key.startswith(("sentry-sidecar-target-", "sentry-sidecar-cargo-registry-")):
        match = SENTRY_SIDECAR_KEY_RE.match(cache_key)
        return ("sentry-sidecar", match.group(1)) if match else None
    if cache_key.startswith("aws-lc-prefix-"):
        match = AWS_LC_PREFIX_KEY_RE.match(cache_key)
        return ("aws-lc-prefix", f"aws-lc-prefix-{match.group(1)}") if match else None
    if cache_key.startswith("sccache/"):
        return ("sccache-gha", "sccache/")
    if cache_key.startswith("sccache-gha-"):
        match = SCCACHE_GHA_KEY_RE.match(cache_key)
        return ("sccache-gha", match.group(1)) if match else None
    return None


def extract_pr_number(ref: Any) -> int | None:
    """Extract the pull request number from `refs/pull/<N>/merge`, if matching."""
    if not isinstance(ref, str):
        return None
    match = PR_REF_RE.match(ref)
    return int(match.group(1)) if match else None


def parse_iso_timestamp(raw: Any) -> datetime | None:
    """Parse an ISO-8601 UTC timestamp string into an aware `datetime`."""
    if not isinstance(raw, str) or not raw.strip():
        return None
    text = raw.strip()
    if text.endswith("Z"):
        text = text[:-1] + "+00:00"
    try:
        parsed = datetime.fromisoformat(text)
    except ValueError:
        return None
    if parsed.tzinfo is None:
        return parsed.replace(tzinfo=timezone.utc)
    return parsed.astimezone(timezone.utc)


def _entry_sort_key(entry: dict[str, Any]) -> tuple[str, str, int]:
    return (
        str(entry.get("created_at") or ""),
        str(entry.get("last_accessed_at") or ""),
        int(entry.get("id") or 0),
    )


def _lru_sort_key(entry: dict[str, Any]) -> tuple[datetime, datetime, int]:
    epoch_min = datetime.min.replace(tzinfo=timezone.utc)
    created = parse_iso_timestamp(entry.get("created_at")) or epoch_min
    last_activity = parse_iso_timestamp(entry.get("last_accessed_at")) or created
    return (last_activity, created, int(entry.get("id") or 0))


def _dedupe_caches_by_id(caches: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Deduplicate cache records by integer `id`, keeping the highest `_entry_sort_key()`."""
    by_id: dict[int, int] = {}
    deduped: list[dict[str, Any]] = []
    for entry in caches:
        raw_id = entry.get("id")
        if raw_id is None or isinstance(raw_id, bool):
            deduped.append(entry)
            continue
        try:
            cache_id = int(raw_id)
        except (TypeError, ValueError):
            deduped.append(entry)
            continue
        existing_idx = by_id.get(cache_id)
        if existing_idx is None:
            by_id[cache_id] = len(deduped)
            deduped.append(entry)
        elif _entry_sort_key(entry) > _entry_sort_key(deduped[existing_idx]):
            deduped[existing_idx] = entry
    return deduped


def plan_cache_pruning(
    caches: list[dict[str, Any]],
    *,
    target_ref: str = "refs/heads/main",
    keep: int = 1,
    main_max_age_days: int = 5,
    sccache_max_mib: int = 2560,
    pr_states: dict[int, str | None] | None = None,
    pr_max_age_days: int = 3,
    prune_stale_prs: bool = True,
    now: datetime | None = None,
) -> PrunePlan:
    """Partition managed caches on `target_ref` and all caches on stale PR refs into a plan."""
    current_time = now if now is not None else datetime.now(timezone.utc)
    if current_time.tzinfo is None:
        current_time = current_time.replace(tzinfo=timezone.utc)
    main_max_age = timedelta(days=main_max_age_days) if main_max_age_days > 0 else None
    max_age = timedelta(days=pr_max_age_days)
    states = pr_states or {}

    by_group: dict[tuple[str, str], list[dict[str, Any]]] = defaultdict(list)
    pr_entries: list[tuple[int, dict[str, Any]]] = []

    for entry in _dedupe_caches_by_id(caches):
        key = entry.get("key")
        ref = entry.get("ref")
        if not isinstance(key, str):
            continue
        if target_ref and ref != target_ref:
            if prune_stale_prs:
                pr_number = extract_pr_number(ref)
                if pr_number is not None:
                    pr_entries.append((pr_number, entry))
            continue
        classified = classify_cache_key(key)
        if classified is None:
            continue
        family, group_key = classified
        by_group[(family, group_key)].append(entry)

    kept: list[dict[str, Any]] = []
    to_delete: list[PruneAction] = []
    retained_sccache: list[tuple[str, dict[str, Any]]] = []
    stats_accum: dict[str, list[int]] = {
        family: [0, 0, 0, 0] for family in FAMILY_ORDER
    }

    for family, group_key in sorted(by_group):
        entries = sorted(by_group[(family, group_key)], key=_entry_sort_key, reverse=True)
        if family in AGE_ONLY_FAMILIES:
            group_kept = entries
            group_delete = []
        else:
            group_kept = entries[:keep]
            group_delete = entries[keep:]
        for entry in group_kept:
            size_bytes = int(entry.get("size_in_bytes") or 0)
            expired_reason: str | None = None
            if main_max_age is not None:
                last_activity = parse_iso_timestamp(entry.get("last_accessed_at")) or parse_iso_timestamp(
                    entry.get("created_at")
                )
                if last_activity is not None and (current_time - last_activity) > main_max_age:
                    age_days = (current_time - last_activity).total_seconds() / 86400.0
                    expired_reason = (
                        f"stale main cache in {group_key} ({age_days:.1f}d > {main_max_age_days}d)"
                    )
            if expired_reason is not None:
                to_delete.append(PruneAction(entry=entry, family=family, reason=expired_reason))
                stats_accum[family][2] += 1
                stats_accum[family][3] += size_bytes
            elif family == "sccache-gha":
                retained_sccache.append((group_key, entry))
            else:
                kept.append(entry)
                stats_accum[family][0] += 1
                stats_accum[family][1] += size_bytes
        for entry in group_delete:
            to_delete.append(PruneAction(entry=entry, family=family, reason=f"superseded in {group_key}"))
            stats_accum[family][2] += 1
            stats_accum[family][3] += int(entry.get("size_in_bytes") or 0)

    if retained_sccache:
        sccache_budget_bytes = sccache_max_mib * 1024 * 1024 if sccache_max_mib > 0 else None
        total_sccache_bytes = sum(int(entry.get("size_in_bytes") or 0) for _, entry in retained_sccache)
        evicted_objs: set[int] = set()
        if sccache_budget_bytes is not None and total_sccache_bytes > sccache_budget_bytes:
            for group_key, entry in sorted(retained_sccache, key=lambda item: _lru_sort_key(item[1])):
                if total_sccache_bytes <= sccache_budget_bytes:
                    break
                size_bytes = int(entry.get("size_in_bytes") or 0)
                total_sccache_bytes -= size_bytes
                evicted_objs.add(id(entry))
                to_delete.append(
                    PruneAction(
                        entry=entry,
                        family="sccache-gha",
                        reason=f"sccache budget exceeded in {group_key} (> {sccache_max_mib} MiB)",
                    )
                )
                stats_accum["sccache-gha"][2] += 1
                stats_accum["sccache-gha"][3] += size_bytes
        for _, entry in retained_sccache:
            if id(entry) in evicted_objs:
                continue
            size_bytes = int(entry.get("size_in_bytes") or 0)
            kept.append(entry)
            stats_accum["sccache-gha"][0] += 1
            stats_accum["sccache-gha"][1] += size_bytes

    if prune_stale_prs:
        pr_entries.sort(key=lambda item: (item[0], _entry_sort_key(item[1])))
        open_pr_managed_groups: dict[tuple[int, str, str], list[dict[str, Any]]] = defaultdict(list)
        for pr_number, entry in pr_entries:
            key = entry.get("key")
            state = states.get(pr_number)
            reason: str | None = None
            if isinstance(key, str) and key.startswith("sccache/"):
                reason = f"PR sccache entry on PR #{pr_number}"
            elif state == "closed":
                reason = f"closed PR #{pr_number}"
            else:
                last_activity = parse_iso_timestamp(entry.get("last_accessed_at")) or parse_iso_timestamp(
                    entry.get("created_at")
                )
                if last_activity is not None and (current_time - last_activity) > max_age:
                    age_days = (current_time - last_activity).total_seconds() / 86400.0
                    reason = f"inactive PR #{pr_number} ({age_days:.1f}d > {pr_max_age_days}d)"

            size_bytes = int(entry.get("size_in_bytes") or 0)
            if reason is not None:
                to_delete.append(PruneAction(entry=entry, family="stale-pr", reason=reason))
                stats_accum["stale-pr"][2] += 1
                stats_accum["stale-pr"][3] += size_bytes
                continue

            classified = classify_cache_key(str(entry["key"]))
            if classified is not None and classified[0] not in AGE_ONLY_FAMILIES:
                family, group_key = classified
                open_pr_managed_groups[(pr_number, family, group_key)].append(entry)
            else:
                kept.append(entry)
                stats_accum["stale-pr"][0] += 1
                stats_accum["stale-pr"][1] += size_bytes

        for pr_number, family, group_key in sorted(open_pr_managed_groups):
            entries = sorted(
                open_pr_managed_groups[(pr_number, family, group_key)],
                key=_entry_sort_key,
                reverse=True,
            )
            group_kept = entries[:keep]
            group_delete = entries[keep:]
            for entry in group_kept:
                kept.append(entry)
                stats_accum["stale-pr"][0] += 1
                stats_accum["stale-pr"][1] += int(entry.get("size_in_bytes") or 0)
            for entry in group_delete:
                to_delete.append(
                    PruneAction(
                        entry=entry,
                        family="stale-pr",
                        reason=f"superseded on PR #{pr_number} in {group_key}",
                    )
                )
                stats_accum["stale-pr"][2] += 1
                stats_accum["stale-pr"][3] += int(entry.get("size_in_bytes") or 0)

    family_stats = {
        family: FamilyStats(
            kept_count=vals[0],
            kept_bytes=vals[1],
            delete_count=vals[2],
            delete_bytes=vals[3],
        )
        for family, vals in stats_accum.items()
        if vals[0] > 0 or vals[2] > 0
    }
    return PrunePlan(kept=kept, to_delete=to_delete, family_stats=family_stats)


def select_superseded_caches(
    caches: list[dict[str, Any]],
    *,
    target_ref: str = "refs/heads/main",
    keep: int = 1,
    main_max_age_days: int = 5,
    sccache_max_mib: int = 2560,
    pr_states: dict[int, str | None] | None = None,
    pr_max_age_days: int = 3,
    prune_stale_prs: bool = True,
    now: datetime | None = None,
) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    """Partition matching managed caches into `(kept, to_delete)`."""
    plan = plan_cache_pruning(
        caches,
        target_ref=target_ref,
        keep=keep,
        main_max_age_days=main_max_age_days,
        sccache_max_mib=sccache_max_mib,
        pr_states=pr_states,
        pr_max_age_days=pr_max_age_days,
        prune_stale_prs=prune_stale_prs,
        now=now,
    )
    return plan.kept, [action.entry for action in plan.to_delete]


def _gh_bin() -> str:
    return shutil.which("gh") or "gh"


def list_caches(repo: str) -> list[dict[str, Any]]:
    proc = subprocess.run(
        [
            _gh_bin(),
            "api",
            "--paginate",
            f"repos/{repo}/actions/caches?per_page=100&sort=created_at&direction=desc",
            "--jq",
            ".actions_caches[]",
        ],
        capture_output=True,
        text=True,
        check=False,
    )
    if proc.returncode != 0:
        err = proc.stderr.strip() or proc.stdout.strip()
        raise RuntimeError(f"failed to list caches for {repo}: {err}")

    caches: list[dict[str, Any]] = []
    for line in proc.stdout.splitlines():
        line = line.strip()
        if not line:
            continue
        caches.append(json.loads(line))
    return _dedupe_caches_by_id(caches)


def list_open_pr_numbers(repo: str) -> set[int] | None:
    """List open pull request numbers in one paginated call, or `None` on failure."""
    proc = subprocess.run(
        [
            _gh_bin(),
            "api",
            "--paginate",
            f"repos/{repo}/pulls?state=open&per_page=100",
            "--jq",
            ".[].number",
        ],
        capture_output=True,
        text=True,
        check=False,
    )
    if proc.returncode != 0:
        return None
    open_prs: set[int] = set()
    for raw_line in proc.stdout.splitlines():
        line = raw_line.strip()
        if not line:
            continue
        try:
            pr_num = int(line)
        except ValueError:
            return None
        if pr_num <= 0:
            return None
        open_prs.add(pr_num)
    return open_prs


def get_pr_state(repo: str, pr_number: int) -> str | None:
    """Query GitHub API for pull request state (`open`, `closed`, or `None` on unknown)."""
    proc = subprocess.run(
        [
            _gh_bin(),
            "api",
            f"repos/{repo}/pulls/{pr_number}",
            "--jq",
            ".state",
        ],
        capture_output=True,
        text=True,
        check=False,
    )
    if proc.returncode != 0:
        err = proc.stderr.strip() or proc.stdout.strip()
        if "404" in err or "Not Found" in err:
            return "closed"
        return None
    state = proc.stdout.strip().lower()
    if state in ("open", "closed"):
        return state
    return None


def fetch_pr_states(
    repo: str,
    pr_numbers: list[int],
    *,
    max_workers: int = 4,
) -> dict[int, str | None]:
    """Fetch pull request states in bulk, falling back to per-PR lookups on failure."""
    if not pr_numbers:
        return {}
    open_prs = list_open_pr_numbers(repo)
    if open_prs is not None:
        return {pr_num: ("open" if pr_num in open_prs else "closed") for pr_num in pr_numbers}
    worker_count = min(max(1, max_workers), len(pr_numbers))
    if worker_count == 1:
        return {pr_num: get_pr_state(repo, pr_num) for pr_num in pr_numbers}
    with ThreadPoolExecutor(max_workers=worker_count) as executor:
        futures = {pr_num: executor.submit(get_pr_state, repo, pr_num) for pr_num in pr_numbers}
        return {pr_num: futures[pr_num].result() for pr_num in pr_numbers}


def delete_cache(repo: str, cache_id: int) -> tuple[bool, str]:
    proc = subprocess.run(
        [
            _gh_bin(),
            "api",
            "--method",
            "DELETE",
            f"repos/{repo}/actions/caches/{cache_id}",
        ],
        capture_output=True,
        text=True,
        check=False,
    )
    if proc.returncode == 0:
        return True, ""
    err = proc.stderr.strip() or proc.stdout.strip()
    if "404" in err or "Not Found" in err:
        return False, "already deleted (404)"
    raise RuntimeError(f"failed to delete cache {cache_id} in {repo}: {err}")


def _delete_cache_result(repo: str, cache_id: int) -> tuple[bool, str, str | None]:
    """Delete a cache entry and return `(deleted, skip_reason, error_message)`."""
    try:
        ok, reason = delete_cache(repo, cache_id)
        return ok, reason, None
    except RuntimeError as exc:
        return False, "", str(exc)


def main(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(
        description=(
            "Delete superseded or stale rust-target-*, v0-rust-*, cargo-registry-packed-*, "
            "codeql-rust-target-*, ord-verify-proof-build-*, pqvcs-sign-build-*, "
            "pqvcs-build-firewall-*, cargo-deny-advisory-db-*, sentry-sidecar-target-*, "
            "sentry-sidecar-cargo-registry-*, aws-lc-prefix-*, and sccache-gha-* GitHub Actions "
            "caches on main, plus all caches on stale PR refs."
        )
    )
    parser.add_argument(
        "--repo",
        default=os.environ.get("GH_REPO") or os.environ.get("GITHUB_REPOSITORY") or "",
        help="GitHub repository in OWNER/REPO format (defaults to GH_REPO or GITHUB_REPOSITORY).",
    )
    parser.add_argument(
        "--ref",
        default="refs/heads/main",
        help="Git ref whose managed caches should be pruned (default: refs/heads/main).",
    )
    parser.add_argument(
        "--keep",
        type=int,
        default=1,
        help="Number of newest cache entries to retain per lane/prefix (default: 1).",
    )
    parser.add_argument(
        "--main-max-age-days",
        type=int,
        default=5,
        help="Delete managed target-ref caches inactive longer than this many days (0 to disable; default: 5).",
    )
    parser.add_argument(
        "--sccache-max-mib",
        type=int,
        default=2560,
        help="Maximum retained MiB for target-ref sccache/ caches after age expiry (0 to disable; default: 2560).",
    )
    parser.add_argument(
        "--pr-max-age-days",
        type=int,
        default=3,
        help="Delete open PR caches inactive longer than this many days (default: 3).",
    )
    parser.add_argument(
        "--max-workers",
        type=int,
        default=4,
        help="Maximum concurrent gh api worker threads for PR lookups and deletions (default: 4).",
    )
    parser.add_argument(
        "--no-prune-stale-prs",
        action="store_true",
        help="Disable pruning of closed or inactive refs/pull/*/merge caches.",
    )
    parser.add_argument(
        "--now",
        default="",
        help="Optional ISO-8601 UTC timestamp override for inactivity checks (testing).",
    )
    parser.add_argument(
        "--dry-run",
        action="store_true",
        help="Print planned deletions without calling DELETE.",
    )
    args = parser.parse_args(argv)

    if not args.repo:
        print(
            "prune-gha-target-caches: error: --repo or GITHUB_REPOSITORY is required.",
            file=sys.stderr,
        )
        return 2
    if args.keep < 1:
        print("prune-gha-target-caches: error: --keep must be >= 1.", file=sys.stderr)
        return 2
    if args.main_max_age_days < 0:
        print("prune-gha-target-caches: error: --main-max-age-days must be >= 0.", file=sys.stderr)
        return 2
    if args.sccache_max_mib < 0:
        print("prune-gha-target-caches: error: --sccache-max-mib must be >= 0.", file=sys.stderr)
        return 2
    if args.pr_max_age_days < 0:
        print("prune-gha-target-caches: error: --pr-max-age-days must be >= 0.", file=sys.stderr)
        return 2
    if args.max_workers < 1:
        print("prune-gha-target-caches: error: --max-workers must be >= 1.", file=sys.stderr)
        return 2

    now_dt: datetime | None = None
    if args.now:
        now_dt = parse_iso_timestamp(args.now)
        if now_dt is None:
            print(f"prune-gha-target-caches: error: invalid --now timestamp: {args.now}", file=sys.stderr)
            return 2

    try:
        caches = list_caches(args.repo)
    except RuntimeError as exc:
        print(f"prune-gha-target-caches: error: {exc}", file=sys.stderr)
        return 1

    prune_stale_prs = not args.no_prune_stale_prs
    pr_states: dict[int, str | None] = {}
    if prune_stale_prs and args.ref:
        pr_numbers = sorted(
            {
                pr_num
                for entry in caches
                if isinstance(entry.get("key"), str)
                and not entry["key"].startswith("sccache/")
                and entry.get("ref") != args.ref
                and (pr_num := extract_pr_number(entry.get("ref"))) is not None
            }
        )
        pr_states = fetch_pr_states(args.repo, pr_numbers, max_workers=args.max_workers)

    plan = plan_cache_pruning(
        caches,
        target_ref=args.ref,
        keep=args.keep,
        main_max_age_days=args.main_max_age_days,
        sccache_max_mib=args.sccache_max_mib,
        pr_states=pr_states,
        pr_max_age_days=args.pr_max_age_days,
        prune_stale_prs=prune_stale_prs,
        now=now_dt,
    )
    kept_bytes = sum(int(c.get("size_in_bytes") or 0) for c in plan.kept)
    delete_bytes = sum(int(a.entry.get("size_in_bytes") or 0) for a in plan.to_delete)

    print(
        f"prune-gha-target-caches: found {len(caches)} total caches; "
        f"keeping {len(plan.kept)} ({kept_bytes / (1024 * 1024):.1f} MiB) and "
        f"pruning {len(plan.to_delete)} ({delete_bytes / (1024 * 1024):.1f} MiB) "
        f"managed entries on {args.ref}"
        + (" and stale PR refs." if prune_stale_prs else ".")
    )
    for family in FAMILY_ORDER:
        stats = plan.family_stats.get(family)
        if stats is None:
            continue
        print(
            f"  family={family}: keeping {stats.kept_count} ({stats.kept_bytes / (1024 * 1024):.1f} MiB), "
            f"pruning {stats.delete_count} ({stats.delete_bytes / (1024 * 1024):.1f} MiB)"
        )

    if args.dry_run:
        for action in plan.to_delete:
            entry = action.entry
            cache_id = int(entry["id"])
            key = entry.get("key", "<unknown>")
            ref = entry.get("ref", "<unknown>")
            size_mib = int(entry.get("size_in_bytes") or 0) / (1024 * 1024)
            print(
                f"  [dry-run] would delete id={cache_id} ({size_mib:.1f} MiB) "
                f"family={action.family} ref={ref} reason={action.reason!r} key={key}"
            )
        return 0

    deleted = 0
    skipped = 0
    errors: list[str] = []
    if plan.to_delete:
        worker_count = min(args.max_workers, len(plan.to_delete))
        if worker_count == 1:
            results = [
                (action, _delete_cache_result(args.repo, int(action.entry["id"])))
                for action in plan.to_delete
            ]
        else:
            with ThreadPoolExecutor(max_workers=worker_count) as executor:
                submitted = [
                    (action, executor.submit(_delete_cache_result, args.repo, int(action.entry["id"])))
                    for action in plan.to_delete
                ]
                results = [(action, future.result()) for action, future in submitted]

        for action, (ok, reason, error_msg) in results:
            entry = action.entry
            cache_id = int(entry["id"])
            key = entry.get("key", "<unknown>")
            ref = entry.get("ref", "<unknown>")
            size_mib = int(entry.get("size_in_bytes") or 0) / (1024 * 1024)
            if error_msg is not None:
                errors.append(error_msg)
                print(f"prune-gha-target-caches: error: {error_msg}", file=sys.stderr)
            elif ok:
                deleted += 1
                print(
                    f"  deleted id={cache_id} ({size_mib:.1f} MiB) "
                    f"family={action.family} ref={ref} reason={action.reason!r} key={key}"
                )
            else:
                skipped += 1
                print(
                    f"  skipped id={cache_id} ({reason}) "
                    f"family={action.family} ref={ref} key={key}"
                )

    if errors:
        return 1

    print(
        f"prune-gha-target-caches: deleted {deleted} cache(s)"
        + (f" ({skipped} already removed)" if skipped else "")
        + "."
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
