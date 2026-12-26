"""Pure-stdlib hook and Entire-guide hygiene helpers for test_agent_navigation_hygiene."""

from __future__ import annotations

from typing import Any

TOOL_HOOK_EVENTS = frozenset({"pretooluse", "posttooluse", "preinvocation"})
UNSCOPED_MATCHERS = frozenset({"", "*", ".*"})
WINDOWS_ONLY_SHELL_TOKENS = ("cmd.exe", "where.exe", "%systemroot%")
HOOK_COMMAND_KEYS = ("command", "bash")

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
