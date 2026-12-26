#!/usr/bin/env python3
"""Shared stdlib-only validation, JSON, digest, and secret-scanning helpers.

This module is the single authoritative home for M7 and M8 qualification
validation primitives, duplicate-key-rejecting JSON loading, SHA-384 digest
helpers, secret-detection rules, and coded path errors.
"""

from __future__ import annotations

import copy
import hashlib
import json
import re
from pathlib import Path
from typing import Any, Callable

SHA384_RE = re.compile(r"^sha384:[0-9a-f]{96}$")

SENSITIVE_KEY_NAMES = {
    "password",
    "passwd",
    "secret",
    "token",
    "apikey",
    "privatekey",
    "accesskey",
    "accesstoken",
    "sessionkey",
    "cookie",
    "authorization",
    "bearer",
}
SENSITIVE_KEY_SUFFIXES = (
    "password",
    "passwd",
    "secret",
    "token",
    "apikey",
    "privatekey",
    "accesskey",
    "accesstoken",
    "sessionkey",
    "cookie",
    "authorization",
    "bearer",
)
SECRET_VALUE_PATTERNS = (
    re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----"),
    re.compile(
        r"\b(?:password|passwd|secret|token|api[_-]?key|access[_-]?key|session[_-]?key)\s*[:=]\s*[^\s,;]+",
        re.IGNORECASE,
    ),
    re.compile(r"\bBearer\s+[A-Za-z0-9._~+/=-]{16,}\b", re.IGNORECASE),
    re.compile(
        r"\b(?:xox[baprs]-[A-Za-z0-9-]{10,}|ghp_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}|glpat-[A-Za-z0-9_-]{15,}|sk-[A-Za-z0-9_-]{20,}|AKIA[0-9A-Z]{16})\b"
    ),
    re.compile(r"\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b"),
)


class CodedPathError(Exception):
    """Base error carrying a deterministic error code, message, and JSON path."""

    def __init__(self, code: str, message: str, path: str = "$"):
        super().__init__(f"{code}: {message} at {path}")
        self.code = code
        self.message = message
        self.path = path


def expect_condition(errors: list[str], condition: bool, message: str) -> None:
    """Append ``message`` to ``errors`` when ``condition`` is false."""
    if not condition:
        errors.append(message)


class HarnessFailure(Exception):
    """A deterministic, redacted harness validation failure."""

    def __init__(self, code: str, message: str, path: str = "$", schema: str = ""):
        super().__init__(message)
        self.code = code
        self.message = message
        self.path = path
        self.schema = schema

    def as_json(self, error_schema: str | None = None) -> dict[str, Any]:
        schema = error_schema
        if schema is None:
            if self.schema:
                schema = self.schema
            elif self.code.startswith("ERR_M8_"):
                schema = "pqvcs/m8-check-error/v1"
            else:
                schema = "pqvcs/m7-qualification-error/v1"
        return {
            "schema": schema,
            "error": {
                "code": self.code,
                "message": self.message,
                "path": self.path,
            },
        }


def fail(code: str, message: str, path: str = "$") -> None:
    raise HarnessFailure(code, message, path)


def require_object(value: Any, path: str, code: str = "ERR_VALIDATION") -> dict[str, Any]:
    if not isinstance(value, dict):
        fail(code, "expected an object", path)
    return value


def require_array(value: Any, path: str, code: str = "ERR_VALIDATION") -> list[Any]:
    if not isinstance(value, list):
        fail(code, "expected an array", path)
    return value


def require_string(value: Any, path: str, code: str = "ERR_VALIDATION") -> str:
    if not isinstance(value, str) or not value:
        fail(code, "expected a non-empty string", path)
    return value


def require_bool(value: Any, path: str, code: str = "ERR_VALIDATION") -> bool:
    if not isinstance(value, bool):
        fail(code, "expected a boolean", path)
    return value


def require_int(value: Any, path: str, minimum: int = 0, code: str = "ERR_VALIDATION") -> int:
    if isinstance(value, bool) or not isinstance(value, int) or value < minimum:
        fail(code, f"expected an integer >= {minimum}", path)
    return value


def require_keys(obj: dict[str, Any], required: set[str], path: str, code: str = "ERR_VALIDATION") -> None:
    for key in sorted(required - set(obj)):
        fail(code, "required field is missing", f"{path}.{key}")


def reject_unknown_keys(obj: dict[str, Any], allowed: set[str], path: str, code: str = "ERR_VALIDATION") -> None:
    unknown = sorted(set(obj) - allowed)
    if unknown:
        fail(code, "unknown field in versioned object", f"{path}.{unknown[0]}")


def require_exact_keys(obj: dict[str, Any], keys: set[str], path: str, code: str = "ERR_VALIDATION") -> None:
    require_keys(obj, keys, path, code)
    reject_unknown_keys(obj, keys, path, code)


def require_digest(value: Any, path: str, code: str = "ERR_VALIDATION") -> str:
    text = require_string(value, path, code)
    if not SHA384_RE.fullmatch(text):
        fail(code, "expected sha384:<96 lowercase hex digits>", path)
    return text


def _json_object_no_duplicates(pairs: list[tuple[str, Any]], path: str, code: str) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            fail(code, "duplicate JSON object key", f"{path}.{key}")
        result[key] = value
    return result


def load_json_file(path: Path, code: str) -> Any:
    try:
        text = path.read_text(encoding="utf-8")
    except OSError:
        fail(code, "required JSON file is missing or unreadable", str(path))
    try:
        return json.loads(
            text,
            object_pairs_hook=lambda pairs: _json_object_no_duplicates(pairs, str(path), code),
            parse_constant=lambda constant: fail(
                code, "non-standard JSON numeric constant", f"{str(path)}:{constant}"
            ),
        )
    except HarnessFailure:
        raise
    except (json.JSONDecodeError, RecursionError, ValueError):
        fail(code, "invalid or unsupported JSON syntax", str(path))


def sha384_bytes(data: bytes) -> str:
    return "sha384:" + hashlib.sha384(data).hexdigest()


def sha384_file(path: Path) -> str:
    return sha384_bytes(path.read_bytes())


def sha384_json(value: Any) -> str:
    encoded = json.dumps(value, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return sha384_bytes(encoded)


def _compact_key(key: str) -> str:
    return re.sub(r"[^a-z0-9]", "", key.lower())


def _key_is_sensitive(key: str) -> bool:
    compact = _compact_key(key)
    if compact.endswith(("ref", "refs", "reference", "references", "digest", "digests", "hash", "id", "ids")):
        return False
    if compact in SENSITIVE_KEY_NAMES:
        return True
    return any(compact.endswith(suffix) for suffix in SENSITIVE_KEY_SUFFIXES)


def scan_for_secrets(value: Any, path: str = "$", *, secret_error_code: str = "ERR_SECRET_IN_OUTPUT") -> None:
    """Fail closed on raw secret-shaped keys or values in harness output."""
    pending = [(value, path)]
    while pending:
        current, current_path = pending.pop()
        if isinstance(current, dict):
            for key, child in current.items():
                key_text = str(key)
                child_path = f"{current_path}.{key_text}"
                if _key_is_sensitive(key_text) and child not in (None, "", [], {}):
                    fail(secret_error_code, "secret-shaped field must not appear in output", child_path)
                pending.append((child, child_path))
            continue
        if isinstance(current, list):
            for index, child in enumerate(current):
                pending.append((child, f"{current_path}[{index}]"))
            continue
        if isinstance(current, str):
            for pattern in SECRET_VALUE_PATTERNS:
                if pattern.search(current):
                    fail(secret_error_code, "secret-shaped literal must not appear in output", current_path)


def safe_error_json(
    error: HarnessFailure,
    *,
    error_schema: str,
    secret_error_code: str,
    m8_error_schema: str | None = None,
) -> dict[str, Any]:
    """Return a deterministic error object without echoing secret-shaped path text."""
    schema = m8_error_schema if (m8_error_schema and error.code.startswith("ERR_M8_")) else error_schema
    result = error.as_json(error_schema=schema)
    try:
        scan_for_secrets(result, "$", secret_error_code=secret_error_code)
    except HarnessFailure:
        result["error"]["message"] = "validation failure detail redacted"
        result["error"]["path"] = "$"
        scan_for_secrets(result, "$", secret_error_code=secret_error_code)
    return result


def bind_validators(
    *,
    default_code: str,
    error_schema: str,
    secret_error_code: str,
    m8_error_schema: str | None = None,
) -> dict[str, Any]:
    """Return domain-bound validation and redaction callables preserving positional ``code``."""

    def _require_object(value: Any, path: str, code: str = default_code) -> dict[str, Any]:
        return require_object(value, path, code)

    def _require_array(value: Any, path: str, code: str = default_code) -> list[Any]:
        return require_array(value, path, code)

    def _require_string(value: Any, path: str, code: str = default_code) -> str:
        return require_string(value, path, code)

    def _require_bool(value: Any, path: str, code: str = default_code) -> bool:
        return require_bool(value, path, code)

    def _require_int(value: Any, path: str, minimum: int = 0, code: str = default_code) -> int:
        return require_int(value, path, minimum, code)

    def _require_keys(obj: dict[str, Any], required: set[str], path: str, code: str = default_code) -> None:
        require_keys(obj, required, path, code)

    def _reject_unknown_keys(obj: dict[str, Any], allowed: set[str], path: str, code: str = default_code) -> None:
        reject_unknown_keys(obj, allowed, path, code)

    def _require_exact_keys(obj: dict[str, Any], keys: set[str], path: str, code: str = default_code) -> None:
        require_exact_keys(obj, keys, path, code)

    def _require_digest(value: Any, path: str, code: str = default_code) -> str:
        return require_digest(value, path, code)

    def _scan_for_secrets(value: Any, path: str = "$") -> None:
        scan_for_secrets(value, path, secret_error_code=secret_error_code)

    def _safe_error_json(error: HarnessFailure) -> dict[str, Any]:
        return safe_error_json(
            error,
            error_schema=error_schema,
            secret_error_code=secret_error_code,
            m8_error_schema=m8_error_schema,
        )

    return {
        "require_object": _require_object,
        "require_array": _require_array,
        "require_string": _require_string,
        "require_bool": _require_bool,
        "require_int": _require_int,
        "require_keys": _require_keys,
        "reject_unknown_keys": _reject_unknown_keys,
        "require_exact_keys": _require_exact_keys,
        "require_digest": _require_digest,
        "scan_for_secrets": _scan_for_secrets,
        "safe_error_json": _safe_error_json,
    }


def extract_m7_case_ids(m7_manifest: dict[str, Any], code: str) -> set[str]:
    return {
        require_string(m7_case.get("caseId"), "$.m7Baseline.cases[].caseId", code)
        for m7_case in require_array(m7_manifest.get("cases"), "$.m7Baseline.cases", code)
    }


def file_stat_key(path: Path) -> tuple[str, int, int] | None:
    try:
        st = path.stat()
    except OSError:
        return None
    return (str(path.resolve()), st.st_mtime_ns, st.st_size)


def paths_stat_key(paths: tuple[Path, ...]) -> tuple[tuple[str, int, int], ...] | None:
    keys: list[tuple[str, int, int]] = []
    for path in paths:
        key = file_stat_key(path)
        if key is None:
            return None
        keys.append(key)
    return tuple(keys)


def load_cached_m8_bundle(
    module: Any,
    check_path: Path,
    registry_path: Path,
    loader: Callable[[], dict[str, Any]],
    cache: dict[str, Any],
) -> dict[str, Any]:
    if cache.get("module") is module and cache.get("registry_path") == registry_path:
        tracked = cache.get("paths")
        if tracked is not None:
            current_key = paths_stat_key(tracked)
            if current_key is not None and current_key == cache.get("key"):
                return copy.deepcopy(cache["bundle"])
    cache.clear()
    bundle = loader()
    fragment_paths = tuple(module.REPO / ref["path"] for ref in bundle["registry"]["caseFragments"])
    tracked_paths = (
        check_path,
        registry_path,
        module.EVIDENCE_SCHEMA_PATH,
        module.M7_MANIFEST_PATH,
        module.TOPOLOGY_CONTRACT_PATH,
        module.TASKS_PATH,
        module.REPO / "docs" / "m8" / "test_qualification_cases.py",
        *fragment_paths,
    )
    new_key = paths_stat_key(tracked_paths)
    if new_key is not None:
        cache.update(
            {
                "module": module,
                "registry_path": registry_path,
                "paths": tracked_paths,
                "key": new_key,
                "bundle": copy.deepcopy(bundle),
            }
        )
    return bundle
