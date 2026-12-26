#!/usr/bin/env python3
"""Scan repository paths and file contents for post-migration legacy naming
regressions using a committed ratchet baseline.

Modes:
    python3 scripts/naming-guard.py [path ...]
        Default tracked-tree mode (for CI and `.githooks/pre-push`): scans
        tracked paths and text file contents in HEAD against the committed
        baseline manifest (`scripts/naming-guard-baseline.json`). When one or
        more positional paths are supplied (used by worker-scoped checks in
        `scripts/check.sh` and `scripts/check.ps1`), scans only those files.

    python3 scripts/naming-guard.py --staged
        Staged mode (for `.githooks/pre-commit`): scans staged paths and staged
        blob contents from the active Git index (preserving `GIT_INDEX_FILE`
        for partial commits).

    python3 scripts/naming-guard.py --rev-range <range> [--rev-range <range> ...]
        Revision-range mode (for `.githooks/pre-push`): scans added, copied,
        modified, or renamed paths from each `<range>` by reading blobs from
        the range tip via `git cat-file --batch` (falling back to full tracked
        mode if any range fails to resolve or `--strict-baseline` is passed).

    python3 scripts/naming-guard.py --strict-baseline
        Fails if any baseline entry exceeds the current file match count or
        references a deleted file.

    python3 scripts/naming-guard.py --update-baseline
        Updates the baseline manifest by lowering reduced counts and removing
        cleaned-up or deleted files. Refuses to raise existing counts or add
        new files when a baseline manifest already exists.
"""

from __future__ import annotations

import argparse
import json
import re
import sys
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

try:
    from scripts.guard_git import (
        collect_deleted_paths,
        collect_diff_targets,
        git_run,
        list_staged_files,
        list_tracked_files,
        normalize_rel_path,
        read_commit_blob,
        read_commit_blobs_batch,
        read_staged_blob,
        resolve_range_tip,
        resolve_repo_root,
    )
except ModuleNotFoundError:
    from guard_git import (
        collect_deleted_paths,
        collect_diff_targets,
        git_run,
        list_staged_files,
        list_tracked_files,
        normalize_rel_path,
        read_commit_blob,
        read_commit_blobs_batch,
        read_staged_blob,
        resolve_range_tip,
        resolve_repo_root,
    )

DEFAULT_BASELINE_REL_PATH = "scripts/naming-guard-baseline.json"
SELF_PATHS = frozenset(
    {
        "scripts/naming-guard.py",
        "scripts/naming_guard.py",
        DEFAULT_BASELINE_REL_PATH,
    }
)
SCHEMA_VERSION = 1
MAX_REPORTED_ERRORS = 50
MAX_REPORTED_STALE = 25

# Build legacy tokens dynamically so this guard script contains no literal
# legacy identifiers and remains self-clean.
_LEGACY_LOWER = "s" + "or"
_LEGACY_UPPER = "S" + "OR"
_LEGACY_CAMEL = "S" + "or"
_BRAND_PRIMARY = "succ" + "essor[- ]+ord" + "inal"
_BRAND_LABS = "ordinality" + "labs"
_LEGACY_LOWER_BYTES = _LEGACY_LOWER.encode("ascii")
_BRAND_SUCC_LOWER = "succ" + "essor"
_BRAND_SUCC_BYTES = _BRAND_SUCC_LOWER.encode("ascii")
_BRAND_LABS_BYTES = _BRAND_LABS.encode("ascii")

BRAND_TOKEN_RE = re.compile(
    rf"(?P<successor_ordinal>{_BRAND_PRIMARY})"
    rf"|(?P<legacy_org>{_BRAND_LABS})",
    re.IGNORECASE,
)

# Zero-tolerance wire-format tokens (never allowed in the ratchet baseline).
WIRE_TOKEN_RE = re.compile(
    rf"(?P<refs_legacy>refs/{_LEGACY_LOWER}(?:/|(?![A-Za-z0-9_])))"
    rf"|(?P<legacy_change>{_LEGACY_LOWER}[-_]change)"
    rf"|(?P<dot_legacy>\.{_LEGACY_LOWER}(?:-init-|-tmp-|(?![A-Za-z0-9_])))"
    rf"|(?P<legacy_alias>{_LEGACY_UPPER}~)",
    re.IGNORECASE,
)

# Ratchetable legacy identifier tokens.
LEGACY_TOKEN_RE = re.compile(
    rf"(?P<legacy_token>(?<![A-Za-z0-9]){_LEGACY_LOWER}(?![A-Za-z0-9]))",
    re.IGNORECASE,
)

# Case-sensitive CamelCase legacy identifier rule (avoids English words like
# SortOrder, Source, Cursor, advisory, processor, sponsor, sensor).
CAMEL_LEGACY_RE = re.compile(
    rf"(?P<legacy_camel>(?<![A-Z]){_LEGACY_CAMEL}(?![a-z]))",
)

REPLACEMENT_HINTS: dict[str, str] = {
    "successor_ordinal": "ordinality / Ordinality",
    "legacy_org": "Ordinality-Labs/ordinality / Ordinality",
    "refs_legacy": "refs/ord/",
    "legacy_change": "ord-change",
    "dot_legacy": ".ord",
    "legacy_alias": "ORD~",
    "legacy_token": "ord",
    "legacy_camel": "Ord",
}


@dataclass(frozen=True)
class TokenHit:
    line: int
    token: str
    kind: str

    @property
    def replacement(self) -> str:
        return REPLACEMENT_HINTS[self.kind]


@dataclass(frozen=True)
class ContentScan:
    brand_hits: tuple[TokenHit, ...]
    wire_hits: tuple[TokenHit, ...]
    legacy_hits: tuple[TokenHit, ...]


@dataclass(frozen=True)
class BrandExemption:
    count: int
    reason: str


LegacyExemption = BrandExemption


@dataclass(frozen=True)
class BaselineManifest:
    exists: bool
    files: dict[str, int]
    brand_exemptions: dict[str, BrandExemption]
    legacy_exemptions: dict[str, LegacyExemption] = field(default_factory=dict)


def is_binary_content(raw: bytes) -> bool:
    return b"\x00" in raw


def _spans_overlap(start: int, end: int, spans: list[tuple[int, int]]) -> bool:
    return any(start < other_end and end > other_start for other_start, other_end in spans)


def check_path(rel_path: str) -> list[str]:
    normalized = normalize_rel_path(rel_path)
    errors: list[str] = []
    for match in BRAND_TOKEN_RE.finditer(normalized):
        kind = match.lastgroup or "successor_ordinal"
        errors.append(
            f"forbidden legacy brand token '{match.group(0)}' in path {normalized} "
            f"(use '{REPLACEMENT_HINTS[kind]}' instead)"
        )
    occupied_spans: list[tuple[int, int]] = []
    for match in WIRE_TOKEN_RE.finditer(normalized):
        occupied_spans.append(match.span())
        kind = match.lastgroup or "dot_legacy"
        errors.append(
            f"forbidden legacy wire token '{match.group(0)}' in path {normalized} "
            f"(use '{REPLACEMENT_HINTS[kind]}' instead)"
        )
    for match in LEGACY_TOKEN_RE.finditer(normalized):
        if _spans_overlap(match.start(), match.end(), occupied_spans):
            continue
        occupied_spans.append(match.span())
        kind = match.lastgroup or "legacy_token"
        errors.append(
            f"forbidden legacy token '{match.group(0)}' in path {normalized} "
            f"(use '{REPLACEMENT_HINTS[kind]}' instead)"
        )
    for match in CAMEL_LEGACY_RE.finditer(normalized):
        if _spans_overlap(match.start(), match.end(), occupied_spans):
            continue
        occupied_spans.append(match.span())
        kind = match.lastgroup or "legacy_camel"
        errors.append(
            f"forbidden legacy token '{match.group(0)}' in path {normalized} "
            f"(use '{REPLACEMENT_HINTS[kind]}' instead)"
        )
    return errors


def scan_content(rel_path: str, raw: bytes) -> ContentScan:
    normalized = normalize_rel_path(rel_path)
    if normalized in SELF_PATHS:
        return ContentScan(brand_hits=(), wire_hits=(), legacy_hits=())
    if is_binary_content(raw):
        return ContentScan(brand_hits=(), wire_hits=(), legacy_hits=())

    raw_lower = raw.lower()
    if (
        _LEGACY_LOWER_BYTES not in raw_lower
        and _BRAND_SUCC_BYTES not in raw_lower
        and _BRAND_LABS_BYTES not in raw_lower
    ):
        return ContentScan(brand_hits=(), wire_hits=(), legacy_hits=())

    text = raw.decode("utf-8", errors="ignore")
    brand_hits: list[TokenHit] = []
    wire_hits: list[TokenHit] = []
    legacy_hits: list[TokenHit] = []
    for line_no, line in enumerate(text.splitlines(), 1):
        line_lower = line.lower()
        has_brand = _BRAND_SUCC_LOWER in line_lower or _BRAND_LABS in line_lower
        has_legacy = _LEGACY_LOWER in line_lower
        if not has_brand and not has_legacy:
            continue
        if has_brand:
            for match in BRAND_TOKEN_RE.finditer(line):
                brand_hits.append(
                    TokenHit(
                        line=line_no,
                        token=match.group(0),
                        kind=match.lastgroup or "successor_ordinal",
                    )
                )
        if not has_legacy:
            continue
        occupied_spans: list[tuple[int, int]] = []
        for match in WIRE_TOKEN_RE.finditer(line):
            occupied_spans.append(match.span())
            wire_hits.append(
                TokenHit(
                    line=line_no,
                    token=match.group(0),
                    kind=match.lastgroup or "dot_legacy",
                )
            )
        for match in LEGACY_TOKEN_RE.finditer(line):
            if _spans_overlap(match.start(), match.end(), occupied_spans):
                continue
            occupied_spans.append(match.span())
            legacy_hits.append(
                TokenHit(
                    line=line_no,
                    token=match.group(0),
                    kind=match.lastgroup or "legacy_token",
                )
            )
        for match in CAMEL_LEGACY_RE.finditer(line):
            if _spans_overlap(match.start(), match.end(), occupied_spans):
                continue
            occupied_spans.append(match.span())
            legacy_hits.append(
                TokenHit(
                    line=line_no,
                    token=match.group(0),
                    kind=match.lastgroup or "legacy_camel",
                )
            )
    return ContentScan(
        brand_hits=tuple(brand_hits),
        wire_hits=tuple(wire_hits),
        legacy_hits=tuple(legacy_hits),
    )


def _parse_exemptions(
    data: dict[str, Any],
    key: str,
    source_label: str,
) -> dict[str, BrandExemption]:
    raw_exemptions = data.get(key, {})
    if not isinstance(raw_exemptions, dict):
        raise ValueError(
            f"invalid baseline manifest {source_label}: {key!r} must be an object"
        )

    exemptions: dict[str, BrandExemption] = {}
    for path_key, entry in raw_exemptions.items():
        if not isinstance(path_key, str) or not isinstance(entry, dict):
            raise ValueError(
                f"invalid {key} entry in {source_label}: {path_key!r}"
            )
        count = entry.get("count")
        reason = entry.get("reason")
        if (
            not isinstance(count, int)
            or isinstance(count, bool)
            or count <= 0
            or not isinstance(reason, str)
            or not reason.strip()
        ):
            raise ValueError(
                f"invalid {key} entry in {source_label} for {path_key!r}: "
                "expected positive integer 'count' and non-empty 'reason'"
            )
        exemptions[normalize_rel_path(path_key)] = BrandExemption(
            count=count,
            reason=reason.strip(),
        )
    return exemptions


def parse_baseline_json(raw: bytes, source_label: str) -> BaselineManifest:
    try:
        data = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise ValueError(f"invalid baseline manifest {source_label}: {exc}") from exc

    if not isinstance(data, dict):
        raise ValueError(f"invalid baseline manifest {source_label}: expected JSON object")

    raw_files = data.get("files", {})
    if not isinstance(raw_files, dict):
        raise ValueError(f"invalid baseline manifest {source_label}: 'files' must be an object")

    files: dict[str, int] = {}
    for path_key, count in raw_files.items():
        if not isinstance(path_key, str) or not isinstance(count, int) or isinstance(count, bool) or count <= 0:
            raise ValueError(
                f"invalid baseline entry in {source_label}: {path_key!r} -> {count!r} "
                "(expected non-empty path and positive integer count)"
            )
        files[normalize_rel_path(path_key)] = count

    brand_exemptions = _parse_exemptions(data, "brand_exemptions", source_label)
    legacy_exemptions = _parse_exemptions(data, "legacy_exemptions", source_label)

    overlap = sorted(set(files) & set(legacy_exemptions))
    if overlap:
        raise ValueError(
            f"invalid baseline manifest {source_label}: path(s) cannot appear in both "
            f"'files' and 'legacy_exemptions': {', '.join(overlap)}"
        )

    return BaselineManifest(
        exists=True,
        files=files,
        brand_exemptions=brand_exemptions,
        legacy_exemptions=legacy_exemptions,
    )


def load_baseline(
    repo_root: Path,
    baseline_arg: str | None = None,
    *,
    staged: bool = False,
) -> tuple[Path, BaselineManifest]:
    if baseline_arg is not None:
        candidate = Path(baseline_arg)
        baseline_path = candidate if candidate.is_absolute() else repo_root / candidate
        if not baseline_path.is_file():
            raise ValueError(f"baseline manifest not found: {baseline_path}")
        return baseline_path, parse_baseline_json(baseline_path.read_bytes(), str(baseline_path))

    baseline_path = repo_root / DEFAULT_BASELINE_REL_PATH
    if staged:
        staged_raw = read_staged_blob(repo_root, DEFAULT_BASELINE_REL_PATH)
        if staged_raw is not None:
            return baseline_path, parse_baseline_json(
                staged_raw, f":{DEFAULT_BASELINE_REL_PATH}"
            )

    if baseline_path.is_file():
        return baseline_path, parse_baseline_json(
            baseline_path.read_bytes(), str(baseline_path)
        )

    return baseline_path, BaselineManifest(
        exists=False,
        files={},
        brand_exemptions={},
        legacy_exemptions={},
    )


def serialize_baseline(
    files: dict[str, int],
    brand_exemptions: dict[str, BrandExemption],
    legacy_exemptions: dict[str, LegacyExemption] | None = None,
) -> str:
    payload: dict[str, Any] = {
        "schema_version": SCHEMA_VERSION,
        "description": (
            "Ratchet baseline for remaining post-migration legacy naming references. "
            "Counts may only decrease as legacy files are cleaned up."
        ),
        "brand_exemptions": {
            path: {
                "count": exemption.count,
                "reason": exemption.reason,
            }
            for path, exemption in sorted(brand_exemptions.items())
        },
        "legacy_exemptions": {
            path: {
                "count": exemption.count,
                "reason": exemption.reason,
            }
            for path, exemption in sorted((legacy_exemptions or {}).items())
        },
        "files": {path: files[path] for path in sorted(files)},
    }
    return json.dumps(payload, indent=2) + "\n"


def evaluate_file_scan(
    rel_path: str,
    scan: ContentScan,
    baseline: BaselineManifest,
) -> tuple[list[str], list[str]]:
    errors: list[str] = []
    stale: list[str] = []

    exemption = baseline.brand_exemptions.get(rel_path)
    allowed_brand = exemption.count if exemption is not None else 0
    actual_brand = len(scan.brand_hits)
    if actual_brand > allowed_brand:
        for hit in scan.brand_hits:
            errors.append(
                f"{rel_path}:{hit.line}: forbidden legacy brand token '{hit.token}' "
                f"(use '{hit.replacement}' instead)"
            )
    elif actual_brand < allowed_brand:
        stale.append(
            f"{rel_path}: brand exemption allows {allowed_brand}, found {actual_brand}"
        )

    for hit in scan.wire_hits:
        errors.append(
            f"{rel_path}:{hit.line}: forbidden legacy wire token '{hit.token}' "
            f"(use '{hit.replacement}' instead)"
        )

    legacy_exemption = baseline.legacy_exemptions.get(rel_path)
    actual_legacy = len(scan.legacy_hits)
    if legacy_exemption is not None:
        allowed_legacy = legacy_exemption.count
        if actual_legacy > allowed_legacy:
            errors.append(
                f"{rel_path}: legacy naming matches increased from legacy exemption "
                f"{allowed_legacy} to {actual_legacy}"
            )
            for hit in scan.legacy_hits:
                errors.append(
                    f"  {rel_path}:{hit.line}: forbidden legacy token '{hit.token}' "
                    f"(use '{hit.replacement}' instead)"
                )
        elif actual_legacy < allowed_legacy:
            stale.append(
                f"{rel_path}: legacy exemption allows {allowed_legacy}, found {actual_legacy}"
            )
    else:
        allowed_legacy = baseline.files.get(rel_path, 0)
        if actual_legacy > allowed_legacy:
            if allowed_legacy == 0:
                header = (
                    f"{rel_path}: found {actual_legacy} forbidden legacy naming match(es) "
                    "(not in ratchet baseline)"
                )
            else:
                header = (
                    f"{rel_path}: legacy naming matches increased from baseline {allowed_legacy} "
                    f"to {actual_legacy}"
                )
            errors.append(header)
            for hit in scan.legacy_hits:
                errors.append(
                    f"  {rel_path}:{hit.line}: forbidden legacy token '{hit.token}' "
                    f"(use '{hit.replacement}' instead)"
                )
        elif actual_legacy < allowed_legacy:
            stale.append(
                f"{rel_path}: baseline allows {allowed_legacy}, found {actual_legacy}"
            )

    return errors, stale


def run_staged(
    repo_root: Path,
    baseline: BaselineManifest,
) -> tuple[int, list[str], list[str]]:
    errors: list[str] = []
    stale: list[str] = []
    files = list_staged_files(repo_root, normalize=normalize_rel_path)
    for rel_path in files:
        errors.extend(check_path(rel_path))
    for rel_path in files:
        if rel_path in SELF_PATHS:
            continue
        raw = read_staged_blob(repo_root, rel_path)
        if raw is None:
            continue
        scan = scan_content(rel_path, raw)
        file_errors, file_stale = evaluate_file_scan(rel_path, scan, baseline)
        errors.extend(file_errors)
        stale.extend(file_stale)
    return len(files), errors, stale


def run_rev_ranges(
    repo_root: Path,
    rev_ranges: list[str],
    baseline: BaselineManifest,
) -> tuple[int, list[str], list[str]] | None:
    targets = collect_diff_targets(repo_root, rev_ranges)
    if targets is None:
        return None
    deleted_paths = collect_deleted_paths(repo_root, rev_ranges)
    if deleted_paths is None:
        return None

    errors: list[str] = []
    stale: list[str] = []
    checked_paths: set[str] = set()
    for _, rel_path in targets:
        if rel_path in checked_paths:
            continue
        checked_paths.add(rel_path)
        errors.extend(check_path(rel_path))

    blob_targets = [
        (tip_sha, rel_path)
        for tip_sha, rel_path in targets
        if rel_path not in SELF_PATHS
    ]
    blobs = read_commit_blobs_batch(repo_root, blob_targets)
    for key in blob_targets:
        raw = blobs.get(key)
        if raw is None:
            continue
        _, rel_path = key
        scan = scan_content(rel_path, raw)
        file_errors, file_stale = evaluate_file_scan(rel_path, scan, baseline)
        errors.extend(file_errors)
        stale.extend(file_stale)

    for rel_path in sorted(deleted_paths):
        count = baseline.files.get(rel_path)
        if count is not None:
            stale.append(
                f"{rel_path}: baseline allows {count}, but file is no longer tracked"
            )
        exemption = baseline.brand_exemptions.get(rel_path)
        if exemption is not None:
            stale.append(
                f"{rel_path}: brand exemption allows {exemption.count}, "
                "but file is no longer tracked"
            )
        legacy_exemption = baseline.legacy_exemptions.get(rel_path)
        if legacy_exemption is not None:
            stale.append(
                f"{rel_path}: legacy exemption allows {legacy_exemption.count}, "
                "but file is no longer tracked"
            )

    return len(targets), errors, stale


def resolve_target_path(repo_root: Path, raw_path: str) -> tuple[Path, str]:
    candidate = Path(raw_path)
    if candidate.is_absolute():
        file_path = candidate
    else:
        cwd_candidate = Path.cwd() / candidate
        file_path = cwd_candidate if cwd_candidate.exists() else repo_root / candidate
    try:
        rel_path = file_path.resolve().relative_to(repo_root.resolve()).as_posix()
    except ValueError:
        rel_path = normalize_rel_path(raw_path)
        while rel_path.startswith("./"):
            rel_path = rel_path[2:]
    return file_path, rel_path


def run_paths(
    repo_root: Path,
    raw_paths: list[str],
    baseline: BaselineManifest,
) -> tuple[int, list[str], list[str]]:
    errors: list[str] = []
    stale: list[str] = []
    resolved: list[tuple[Path, str]] = [
        resolve_target_path(repo_root, raw_path) for raw_path in raw_paths
    ]
    for _, rel_path in resolved:
        errors.extend(check_path(rel_path))
    for file_path, rel_path in resolved:
        if rel_path in SELF_PATHS:
            continue
        try:
            raw = file_path.read_bytes()
        except OSError as exc:
            errors.append(f"{rel_path}: unable to read file: {exc}")
            continue
        scan = scan_content(rel_path, raw)
        file_errors, file_stale = evaluate_file_scan(rel_path, scan, baseline)
        errors.extend(file_errors)
        stale.extend(file_stale)
    return len(resolved), errors, stale


def run_tracked(
    repo_root: Path,
    baseline: BaselineManifest,
) -> tuple[int, list[str], list[str]]:
    errors: list[str] = []
    stale: list[str] = []
    files = list_tracked_files(repo_root)
    tracked_set = set(files)

    for rel_path in files:
        errors.extend(check_path(rel_path))
    for rel_path in files:
        if rel_path in SELF_PATHS:
            continue
        try:
            raw = (repo_root / rel_path).read_bytes()
        except OSError:
            continue
        scan = scan_content(rel_path, raw)
        file_errors, file_stale = evaluate_file_scan(rel_path, scan, baseline)
        errors.extend(file_errors)
        stale.extend(file_stale)

    for rel_path, count in sorted(baseline.files.items()):
        if rel_path not in tracked_set:
            stale.append(
                f"{rel_path}: baseline allows {count}, but file is no longer tracked"
            )
    for rel_path, exemption in sorted(baseline.brand_exemptions.items()):
        if rel_path not in tracked_set:
            stale.append(
                f"{rel_path}: brand exemption allows {exemption.count}, "
                "but file is no longer tracked"
            )
    for rel_path, exemption in sorted(baseline.legacy_exemptions.items()):
        if rel_path not in tracked_set:
            stale.append(
                f"{rel_path}: legacy exemption allows {exemption.count}, "
                "but file is no longer tracked"
            )

    return len(files), errors, stale


def update_baseline(
    repo_root: Path,
    baseline_path: Path,
    existing: BaselineManifest,
) -> tuple[
    int,
    list[str],
    dict[str, int],
    dict[str, BrandExemption],
    dict[str, LegacyExemption],
]:
    errors: list[str] = []
    files = list_tracked_files(repo_root)
    new_files: dict[str, int] = {}
    new_brand_exemptions: dict[str, BrandExemption] = {}
    new_legacy_exemptions: dict[str, LegacyExemption] = {}

    for rel_path in files:
        errors.extend(check_path(rel_path))
    for rel_path in files:
        if rel_path in SELF_PATHS:
            continue
        try:
            raw = (repo_root / rel_path).read_bytes()
        except OSError:
            continue
        scan = scan_content(rel_path, raw)

        actual_brand = len(scan.brand_hits)
        exemption = existing.brand_exemptions.get(rel_path)
        allowed_brand = exemption.count if exemption is not None else 0
        if actual_brand > allowed_brand:
            for hit in scan.brand_hits:
                errors.append(
                    f"{rel_path}:{hit.line}: forbidden legacy brand token '{hit.token}' "
                    f"(use '{hit.replacement}' instead)"
                )
        elif actual_brand > 0 and exemption is not None:
            new_brand_exemptions[rel_path] = BrandExemption(
                count=actual_brand,
                reason=exemption.reason,
            )

        for hit in scan.wire_hits:
            errors.append(
                f"{rel_path}:{hit.line}: forbidden legacy wire token '{hit.token}' "
                f"(use '{hit.replacement}' instead)"
            )

        actual_legacy = len(scan.legacy_hits)
        legacy_exemption = existing.legacy_exemptions.get(rel_path)
        if legacy_exemption is not None:
            if actual_legacy > legacy_exemption.count:
                errors.append(
                    f"{rel_path}: cannot ratchet legacy exemption upward "
                    f"(existing legacy exemption allows {legacy_exemption.count}, found {actual_legacy})"
                )
                continue
            if actual_legacy > 0:
                new_legacy_exemptions[rel_path] = LegacyExemption(
                    count=actual_legacy,
                    reason=legacy_exemption.reason,
                )
        elif actual_legacy > 0:
            if existing.exists:
                allowed_legacy = existing.files.get(rel_path, 0)
                if actual_legacy > allowed_legacy:
                    errors.append(
                        f"{rel_path}: cannot ratchet baseline upward "
                        f"(existing baseline allows {allowed_legacy}, found {actual_legacy})"
                    )
                    continue
            new_files[rel_path] = actual_legacy

    if errors:
        return len(files), errors, new_files, new_brand_exemptions, new_legacy_exemptions

    baseline_path.parent.mkdir(parents=True, exist_ok=True)
    with open(baseline_path, "w", encoding="utf-8", newline="\n") as handle:
        handle.write(
            serialize_baseline(new_files, new_brand_exemptions, new_legacy_exemptions)
        )

    return len(files), [], new_files, new_brand_exemptions, new_legacy_exemptions


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description=(
            "Check tracked or staged files for post-migration legacy naming "
            "regressions against the ratchet baseline."
        )
    )
    parser.add_argument(
        "--staged",
        action="store_true",
        help="Inspect staged index paths and staged blob contents (preserves GIT_INDEX_FILE).",
    )
    parser.add_argument(
        "--rev-range",
        action="append",
        default=[],
        metavar="RANGE",
        help=(
            "Git revision range to scan (may be specified multiple times). "
            "Scans added, copied, modified, or renamed files from each range tip "
            "(falls back to full tracked scan if any range fails to resolve or "
            "--strict-baseline is passed)."
        ),
    )
    parser.add_argument(
        "--update-baseline",
        action="store_true",
        help=(
            "Refresh the ratchet baseline manifest by lowering reduced counts and "
            "removing cleaned-up files (refuses to raise counts on an existing baseline)."
        ),
    )
    parser.add_argument(
        "--strict-baseline",
        action="store_true",
        help="Fail if any baseline entry exceeds the current file match count or is orphaned.",
    )
    parser.add_argument(
        "--baseline",
        default=None,
        metavar="PATH",
        help=f"Path to baseline JSON manifest (default: {DEFAULT_BASELINE_REL_PATH}).",
    )
    parser.add_argument(
        "paths",
        nargs="*",
        metavar="PATH",
        help="Optional file paths to scan instead of all tracked files.",
    )
    args = parser.parse_args(argv)
    if args.staged and args.update_baseline:
        parser.error("--staged cannot be combined with --update-baseline")
    if args.staged and args.rev_range:
        parser.error("--staged cannot be combined with --rev-range")
    if args.rev_range and args.update_baseline:
        parser.error("--rev-range cannot be combined with --update-baseline")
    if args.strict_baseline and args.update_baseline:
        parser.error("--strict-baseline cannot be combined with --update-baseline")
    if args.paths and args.staged:
        parser.error("positional paths cannot be combined with --staged")
    if args.paths and args.rev_range:
        parser.error("positional paths cannot be combined with --rev-range")
    if args.paths and args.update_baseline:
        parser.error("positional paths cannot be combined with --update-baseline")
    return args


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv)
    repo_root = resolve_repo_root()

    try:
        baseline_path, baseline = load_baseline(
            repo_root,
            args.baseline,
            staged=args.staged,
        )
    except ValueError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 1

    if args.update_baseline:
        (
            checked_count,
            errors,
            new_files,
            new_brand_exemptions,
            new_legacy_exemptions,
        ) = update_baseline(repo_root, baseline_path, baseline)
        if errors:
            for err in errors[:MAX_REPORTED_ERRORS]:
                print(f"ERROR: {err}", file=sys.stderr)
            if len(errors) > MAX_REPORTED_ERRORS:
                print(
                    f"ERROR: ... and {len(errors) - MAX_REPORTED_ERRORS} more error(s).",
                    file=sys.stderr,
                )
            return 1
        total_matches = sum(new_files.values())
        print(
            f"Updated naming guard baseline at {baseline_path} "
            f"({checked_count} tracked files scanned; {len(new_files)} baseline files, "
            f"{total_matches} legacy matches, {len(new_brand_exemptions)} brand exemption(s), "
            f"{len(new_legacy_exemptions)} legacy exemption(s))."
        )
        return 0

    if args.staged:
        checked_count, errors, stale = run_staged(repo_root, baseline)
        scope_label = "staged"
    elif args.paths:
        checked_count, errors, stale = run_paths(repo_root, args.paths, baseline)
        scope_label = "specified"
    elif args.rev_range and not args.strict_baseline:
        rev_result = run_rev_ranges(repo_root, args.rev_range, baseline)
        if rev_result is not None:
            checked_count, errors, stale = rev_result
            scope_label = "changed"
        else:
            checked_count, errors, stale = run_tracked(repo_root, baseline)
            scope_label = "tracked"
    else:
        checked_count, errors, stale = run_tracked(repo_root, baseline)
        scope_label = "tracked"

    if errors:
        for err in errors[:MAX_REPORTED_ERRORS]:
            print(f"ERROR: {err}", file=sys.stderr)
        if len(errors) > MAX_REPORTED_ERRORS:
            print(
                f"ERROR: ... and {len(errors) - MAX_REPORTED_ERRORS} more error(s).",
                file=sys.stderr,
            )
        return 1

    if stale:
        strict_stale = args.strict_baseline or bool(args.rev_range)
        stream = sys.stderr if strict_stale else sys.stdout
        prefix = "ERROR" if strict_stale else "NOTICE"
        for note in stale[:MAX_REPORTED_STALE]:
            print(f"{prefix}: stale baseline entry: {note}", file=stream)
        if len(stale) > MAX_REPORTED_STALE:
            print(
                f"{prefix}: ... and {len(stale) - MAX_REPORTED_STALE} more stale baseline entry(ies).",
                file=stream,
            )
        print(
            f"{prefix}: run `python3 scripts/naming-guard.py --update-baseline` to ratchet the baseline down.",
            file=stream,
        )
        if strict_stale:
            return 1

    print(f"Naming guard passed ({checked_count} {scope_label} files checked).")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
