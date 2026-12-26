"""Pure-stdlib helpers for agent navigation hygiene checks (hooks, .ignore, and guides)."""

from __future__ import annotations

import fnmatch
import re
from pathlib import Path
from typing import Any, Sequence

HYGIENE_SCAN_DIRS: tuple[str, ...] = ("docs", "artifacts", "supply-chain")
DATA_PAYLOAD_EXTENSIONS = frozenset({".json", ".toml"})
SPANNERCG_IGNORE_FILE_RE = re.compile(r"^\s*SPANNERCG_IGNORE_FILE\s*:\s*(.*?)\s*$")

TOOL_HOOK_EVENTS = frozenset({"pretooluse", "posttooluse", "preinvocation"})
UNSCOPED_MATCHERS = frozenset({"", "*", ".*"})
WINDOWS_ONLY_SHELL_TOKENS = ("cmd.exe", "where.exe", "%systemroot%")
HOOK_COMMAND_KEYS = ("command", "bash")
MAX_UNIGNORED_DOCS_BYTES = 200 * 1024
MAX_UNIGNORED_DOCS_DIR_BYTES = 640 * 1024
MAX_UNIGNORED_DATA_PAYLOAD_BYTES = 16 * 1024

REQUIRED_COPILOT_LIFECYCLE_HOOKS = (
    "agentStop",
    "errorOccurred",
    "sessionEnd",
    "sessionStart",
    "subagentStart",
    "subagentStop",
    "userPromptSubmitted",
)

REQUIRED_CLAUDE_LIFECYCLE_HOOKS = (
    "SessionStart",
    "SessionEnd",
    "Stop",
    "PostToolUse",
)
CLAUDE_EDIT_MATCHER_TOKENS = frozenset({"Edit", "Write", "MultiEdit", "NotebookEdit"})
MAX_CLAUDE_EDIT_HOOK_TIMEOUT = 10
MAX_CLAUDE_SESSION_START_TIMEOUT = 10
MAX_CLAUDE_COMMAND_HOOK_TIMEOUT = 120

FORBIDDEN_STREAM_GUIDE_PHRASES: tuple[str, ...] = (
    "ask to run them outside it",
    "ask to run it outside the sandbox",
    "don't try it there first",
    "proposing the prefix",
    "proposing the command prefix",
    "at the start of a task, run `entire stream list",
    "before editing files, run `entire stream list",
)
FORBIDDEN_AGENT_GUIDE_PHRASES: tuple[str, ...] = (
    "for that query only",
    "one failure does not retire the tool",
    "run it before deciding the task does not need it",
)


def _iter_hook_maps(payload: Any) -> list[dict[str, Any]]:
    maps: list[dict[str, Any]] = []
    if not isinstance(payload, dict):
        return maps
    for key in ("hooks", "entire"):
        candidate = payload.get(key)
        if isinstance(candidate, dict):
            maps.append(candidate)
    if not maps:
        maps.append(payload)
    return maps


def find_unscoped_tool_hooks(payload: dict[str, Any], source: str) -> list[str]:
    """Return violation messages for any unscoped preToolUse/postToolUse/preInvocation entries."""
    violations: list[str] = []
    for hook_map in _iter_hook_maps(payload):
        for event_name, entries in hook_map.items():
            if not isinstance(event_name, str) or event_name.lower() not in TOOL_HOOK_EVENTS:
                continue
            if not isinstance(entries, list):
                violations.append(
                    f"{source}: {event_name!r} must be a list of hook entries, got {type(entries).__name__}"
                )
                continue
            for idx, entry in enumerate(entries):
                if not isinstance(entry, dict):
                    violations.append(
                        f"{source}: {event_name}[{idx}] must be an object with an explicit matcher"
                    )
                    continue
                matcher = entry.get("matcher")
                if not isinstance(matcher, str) or matcher.strip() in UNSCOPED_MATCHERS:
                    violations.append(
                        f"{source}: {event_name}[{idx}] defines an unscoped tool hook "
                        f"(matcher={matcher!r})"
                    )
    return violations


def _iter_hook_commands(payload: dict[str, Any]) -> list[tuple[str, str]]:
    """Return (location, command_text) pairs for all hook commands in payload."""
    commands: list[tuple[str, str]] = []
    for hook_map in _iter_hook_maps(payload):
        for event_name, entries in hook_map.items():
            if not isinstance(event_name, str) or not isinstance(entries, list):
                continue
            for idx, entry in enumerate(entries):
                if not isinstance(entry, dict):
                    continue
                for key in HOOK_COMMAND_KEYS:
                    value = entry.get(key)
                    if isinstance(value, str):
                        commands.append((f"{event_name}[{idx}].{key}", value))
                nested = entry.get("hooks")
                if isinstance(nested, list):
                    for nested_idx, nested_entry in enumerate(nested):
                        if not isinstance(nested_entry, dict):
                            continue
                        for key in HOOK_COMMAND_KEYS:
                            value = nested_entry.get(key)
                            if isinstance(value, str):
                                commands.append(
                                    (f"{event_name}[{idx}].hooks[{nested_idx}].{key}", value)
                                )
    return commands


def find_windows_only_hook_commands(payload: dict[str, Any], source: str) -> list[str]:
    """Return violation messages for any hook commands using Windows-only shell tokens."""
    violations: list[str] = []
    for location, command in _iter_hook_commands(payload):
        lowered = command.lower()
        matched_tokens = [token for token in WINDOWS_ONLY_SHELL_TOKENS if token in lowered]
        if matched_tokens:
            tokens_str = ", ".join(matched_tokens)
            violations.append(
                f"{source}: {location} uses Windows-only shell token(s) ({tokens_str}): {command!r}"
            )
    return violations


def parse_ignore_patterns(text: str) -> list[str]:
    """Parse non-empty, non-comment patterns from a .ignore file."""
    patterns: list[str] = []
    for raw_line in text.splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        patterns.append(line)
    return patterns


def _glob_to_regex(pattern: str) -> re.Pattern[str]:
    """Translate a gitignore/ripgrep glob pattern to an anchored regex."""
    parts: list[str] = ["^"]
    idx = 0
    length = len(pattern)
    while idx < length:
        if pattern.startswith("**/", idx):
            parts.append("(?:.*/)?")
            idx += 3
        elif pattern.startswith("**", idx):
            parts.append(".*")
            idx += 2
        elif pattern[idx] == "*":
            parts.append("[^/]*")
            idx += 1
        elif pattern[idx] == "?":
            parts.append("[^/]")
            idx += 1
        else:
            parts.append(re.escape(pattern[idx]))
            idx += 1
    parts.append("$")
    return re.compile("".join(parts))


def _match_single_pattern(rel_path: str, pattern: str) -> bool:
    normalized_path = rel_path.replace("\\", "/").lstrip("/")
    pat = pattern.strip().lstrip("/")
    if not pat:
        return False

    if pat.endswith("/**"):
        prefix = pat[:-3].rstrip("/")
        return normalized_path == prefix or normalized_path.startswith(prefix + "/")

    if pat.endswith("/"):
        prefix = pat.rstrip("/")
        return normalized_path == prefix or normalized_path.startswith(prefix + "/")

    if "/" not in pat:
        basename = normalized_path.rsplit("/", 1)[-1]
        return fnmatch.fnmatchcase(normalized_path, pat) or fnmatch.fnmatchcase(basename, pat)

    return _glob_to_regex(pat).match(normalized_path) is not None


def is_ignored_by_patterns(rel_path: str, patterns: Sequence[str]) -> bool:
    """Evaluate .ignore patterns in order (gitignore/ripgrep last-match-wins semantics)."""
    ignored = False
    for raw_pattern in patterns:
        negated = raw_pattern.startswith("!")
        pattern = raw_pattern[1:] if negated else raw_pattern
        if _match_single_pattern(rel_path, pattern):
            ignored = not negated
    return ignored


def find_missing_spannercg_patterns(
    ignore_patterns: Sequence[str],
    spannercg_patterns: Sequence[str],
) -> list[str]:
    """Return patterns from .ignore that are absent from the SpannerCG exclusion file."""
    spannercg_set = set(spannercg_patterns)
    return [pattern for pattern in ignore_patterns if pattern not in spannercg_set]


def parse_esc_spannercg_ignore_file(esc_text: str) -> str | None:
    """Extract SPANNERCG_IGNORE_FILE from Pulumi ESC YAML without external dependencies."""
    for raw_line in esc_text.splitlines():
        stripped = raw_line.lstrip()
        if not stripped or stripped.startswith("#"):
            continue
        match = SPANNERCG_IGNORE_FILE_RE.match(raw_line)
        if match:
            value = match.group(1).strip()
            if len(value) >= 2 and value[0] == value[-1] and value[0] in {"'", '"'}:
                value = value[1:-1].strip()
            else:
                value = value.split("#", 1)[0].strip()
            return value
    return None


def find_large_unignored_data_files(
    repo_root: Path,
    patterns: Sequence[str],
    *,
    scan_dirs: Sequence[str] = HYGIENE_SCAN_DIRS,
    max_bytes: int = MAX_UNIGNORED_DOCS_BYTES,
    max_data_bytes: int = MAX_UNIGNORED_DATA_PAYLOAD_BYTES,
) -> list[tuple[str, int]]:
    """Return sorted (rel_path, size_bytes) for unignored files exceeding size thresholds.

    Files under scan_dirs with .json or .toml extensions are checked against
    max_data_bytes; all other files are checked against max_bytes.
    """
    offenders: list[tuple[str, int]] = []
    for scan_dir in scan_dirs:
        root_dir = repo_root / scan_dir
        if not root_dir.is_dir():
            continue
        for path in sorted(root_dir.rglob("*")):
            if not path.is_file():
                continue
            rel_path = path.relative_to(repo_root).as_posix()
            if is_ignored_by_patterns(rel_path, patterns):
                continue
            size = path.stat().st_size
            limit = max_data_bytes if path.suffix.lower() in DATA_PAYLOAD_EXTENSIONS else max_bytes
            if size > limit:
                offenders.append((rel_path, size))
    return sorted(offenders)


def find_large_unignored_docs(
    repo_root: Path,
    patterns: Sequence[str],
    max_bytes: int = MAX_UNIGNORED_DOCS_BYTES,
) -> list[tuple[str, int]]:
    """Return sorted (rel_path, size_bytes) pairs for docs/ files exceeding max_bytes."""
    return find_large_unignored_data_files(
        repo_root,
        patterns,
        scan_dirs=("docs",),
        max_bytes=max_bytes,
        max_data_bytes=max_bytes,
    )


def find_large_unignored_docs_dirs(
    repo_root: Path,
    patterns: Sequence[str],
    max_dir_bytes: int = MAX_UNIGNORED_DOCS_DIR_BYTES,
) -> list[tuple[str, int]]:
    """Return sorted (dir_rel_path, total_bytes) for docs/ subtrees exceeding max_dir_bytes.

    Aggregates all unignored files under each immediate docs/<subdir> subtree (and
    files directly under docs/) so static asset trees cannot slip past the per-file
    threshold by splitting across many files under MAX_UNIGNORED_DOCS_BYTES.
    """
    docs_dir = repo_root / "docs"
    if not docs_dir.is_dir():
        return []
    dir_totals: dict[str, int] = {}
    for path in sorted(docs_dir.rglob("*")):
        if not path.is_file():
            continue
        rel_path = path.relative_to(repo_root).as_posix()
        if is_ignored_by_patterns(rel_path, patterns):
            continue
        parts = rel_path.split("/")
        bucket = "/".join(parts[:2]) if len(parts) > 2 else "docs"
        dir_totals[bucket] = dir_totals.get(bucket, 0) + path.stat().st_size
    return sorted(
        (dir_path, total)
        for dir_path, total in dir_totals.items()
        if total > max_dir_bytes
    )


def _is_valid_bounded_timeout(value: Any, max_seconds: int) -> bool:
    return (
        isinstance(value, (int, float))
        and not isinstance(value, bool)
        and 0 < value <= max_seconds
    )


def find_claude_hook_hygiene_violations(payload: dict[str, Any], source: str) -> list[str]:
    """Validate .claude/settings.json edit hooks are async and every command hook is bounded."""
    violations: list[str] = []
    hooks_map = payload.get("hooks")
    if not isinstance(hooks_map, dict):
        return [f"{source}: top-level 'hooks' must be an object"]

    for event in REQUIRED_CLAUDE_LIFECYCLE_HOOKS:
        entries = hooks_map.get(event)
        if not isinstance(entries, list) or not entries:
            violations.append(f"{source}: missing required lifecycle hook event {event!r}")

    saw_edit_pretool_hook = False
    for event_name, entries in hooks_map.items():
        if not isinstance(event_name, str) or not isinstance(entries, list):
            continue
        for idx, entry in enumerate(entries):
            if not isinstance(entry, dict):
                continue
            matcher = entry.get("matcher")
            matcher_tokens = (
                {tok.strip() for tok in matcher.split("|") if tok.strip()}
                if isinstance(matcher, str)
                else set()
            )
            is_edit_pretool = event_name == "PreToolUse" and bool(
                matcher_tokens & CLAUDE_EDIT_MATCHER_TOKENS
            )
            nested = entry.get("hooks")
            hook_items: list[tuple[str, dict[str, Any]]] = []
            if isinstance(nested, list):
                for n_idx, nested_entry in enumerate(nested):
                    if isinstance(nested_entry, dict):
                        hook_items.append((f"{event_name}[{idx}].hooks[{n_idx}]", nested_entry))
            elif entry.get("type") == "command" or any(k in entry for k in HOOK_COMMAND_KEYS):
                hook_items.append((f"{event_name}[{idx}]", entry))

            for loc, hook in hook_items:
                is_command = hook.get("type") == "command" or any(
                    isinstance(hook.get(k), str) for k in HOOK_COMMAND_KEYS
                )
                if not is_command:
                    continue
                timeout = hook.get("timeout")
                if not _is_valid_bounded_timeout(timeout, MAX_CLAUDE_COMMAND_HOOK_TIMEOUT):
                    violations.append(
                        f"{source}: {loc} must set a bounded positive numeric 'timeout' "
                        f"<= {MAX_CLAUDE_COMMAND_HOOK_TIMEOUT}s (got {timeout!r})"
                    )
                if event_name == "SessionStart" and not _is_valid_bounded_timeout(
                    timeout, MAX_CLAUDE_SESSION_START_TIMEOUT
                ):
                    violations.append(
                        f"{source}: {loc} SessionStart timeout must be <= "
                        f"{MAX_CLAUDE_SESSION_START_TIMEOUT}s (got {timeout!r})"
                    )
                if is_edit_pretool:
                    saw_edit_pretool_hook = True
                    if hook.get("async") is not True:
                        violations.append(
                            f"{source}: {loc} edit PreToolUse hook must set 'async': true "
                            f"(got {hook.get('async')!r})"
                        )
                    if not _is_valid_bounded_timeout(timeout, MAX_CLAUDE_EDIT_HOOK_TIMEOUT):
                        violations.append(
                            f"{source}: {loc} edit PreToolUse timeout must be <= "
                            f"{MAX_CLAUDE_EDIT_HOOK_TIMEOUT}s (got {timeout!r})"
                        )

    if not saw_edit_pretool_hook:
        violations.append(
            f"{source}: expected a PreToolUse hook matching Edit|Write|MultiEdit|NotebookEdit"
        )
    return violations


def find_entire_guide_hygiene_violations(guide_texts: dict[str, str]) -> list[str]:
    """Validate Entire guides are capability-gated and allow session retirement on failure."""
    violations: list[str] = []
    for rel_path, text in guide_texts.items():
        normalized = " ".join(text.lower().split())
        if rel_path == ".entire/agent-guide.md":
            forbidden = FORBIDDEN_AGENT_GUIDE_PHRASES
        else:
            forbidden = FORBIDDEN_STREAM_GUIDE_PHRASES
        for phrase in forbidden:
            if phrase in normalized:
                violations.append(
                    f"{rel_path}: contains forbidden sandbox-blocking or no-retire phrase {phrase!r}"
                )
        if (
            rel_path == "CLAUDE.md"
            and "@agents.md" in normalized
            and "entire-stream" not in normalized
            and "entire stream" not in normalized
        ):
            continue
        if "path" not in normalized or "retire" not in normalized:
            violations.append(
                f"{rel_path}: must document PATH capability gating and session retirement on failure"
            )
    return violations


def _extract_markdown_section(text: str, heading: str) -> str:
    """Return the body lines under an exact `## ...` Markdown heading."""
    in_section = False
    collected: list[str] = []
    for line in text.splitlines():
        stripped = line.strip()
        if stripped.startswith("## "):
            if in_section:
                break
            in_section = stripped == heading
            continue
        if in_section:
            collected.append(line)
    return "\n".join(collected)


def find_zero_download_orientation_violations(agents_text: str) -> list[str]:
    """Validate AGENTS.md retains the zero-download orientation rule under `## Hard rules`."""
    hard_rules = _extract_markdown_section(agents_text, "## Hard rules")
    if not hard_rules.strip():
        return ["AGENTS.md: missing '## Hard rules' section"]

    normalized = " ".join(hard_rules.lower().split())
    violations: list[str] = []
    required_snippets = (
        ("bare `cargo`", "warning against bare `cargo` commands during read-only orientation"),
        ("rust-toolchain.toml", "reference to pinned toolchain in rust-toolchain.toml"),
        ("cargo.toml", "zero-download primary path via Cargo.toml"),
        (
            "docs/agent-context/architecture.md",
            "zero-download primary path via docs/agent-context/architecture.md",
        ),
        (
            "scripts/automation/stitch_snapshot.py workspace-map",
            "offline workspace-map fast path",
        ),
        (
            "rustup_toolchain=stable cargo metadata --no-deps --format-version 1",
            "optional RUSTUP_TOOLCHAIN=stable cargo metadata fallback",
        ),
    )
    for snippet, description in required_snippets:
        if snippet not in normalized:
            violations.append(
                f"AGENTS.md (## Hard rules): missing {description} (expected {snippet!r})"
            )
    return violations
