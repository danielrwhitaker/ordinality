"""Cross-editor agent hook hygiene validators and test mixin.

Split out of ``test_agent_navigation_hygiene.py`` to stay below the 1000-line
test-file size ratchet while keeping all hook checks in one unittest suite.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[2]
COPILOT_HOOKS_PATH = ROOT / ".github" / "hooks" / "entire.json"
AGENTS_HOOKS_PATH = ROOT / ".agents" / "hooks.json"
CLAUDE_SETTINGS_PATH = ROOT / ".claude" / "settings.json"
FACTORY_SETTINGS_PATH = ROOT / ".factory" / "settings.json"
CURSOR_HOOKS_PATH = ROOT / ".cursor" / "hooks.json"

TRACKED_HOOK_FILES: tuple[tuple[str, Path], ...] = (
    (".github/hooks/entire.json", COPILOT_HOOKS_PATH),
    (".agents/hooks.json", AGENTS_HOOKS_PATH),
    (".claude/settings.json", CLAUDE_SETTINGS_PATH),
    (".factory/settings.json", FACTORY_SETTINGS_PATH),
    (".cursor/hooks.json", CURSOR_HOOKS_PATH),
)

HOOK_COMMAND_KEYS = ("command", "bash")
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
MAX_TOOL_HOOK_TIMEOUT = 10
MAX_NON_CLAUDE_HOOK_TIMEOUT = 30
MISSING_CLI_WARNING_MARKERS: tuple[str, ...] = (
    "entire cli is enabled",
    "not installed or not on path",
    "docs.entire.io/cli/installation",
    "installation guide:",
    "systemmessage",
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


def find_hook_hygiene_violations(payload: dict[str, Any], source: str) -> list[str]:
    """Validate bounded timeouts, async edit hooks, and silent missing-CLI fallback across editors."""
    if not isinstance(payload, dict):
        return [f"{source}: top-level hook config must be an object"]

    violations: list[str] = []
    normalized_source = source.replace("\\", "/")
    is_claude = normalized_source.endswith(".claude/settings.json")
    is_copilot = normalized_source.endswith(".github/hooks/entire.json")

    for hook_map in _iter_hook_maps(payload):
        for event_name, entries in hook_map.items():
            if not isinstance(event_name, str) or not isinstance(entries, list):
                continue
            event_lower = event_name.lower()
            for idx, entry in enumerate(entries):
                if not isinstance(entry, dict):
                    continue
                matcher = entry.get("matcher")
                matcher_tokens = (
                    {tok.strip() for tok in matcher.split("|") if tok.strip()}
                    if isinstance(matcher, str)
                    else set()
                )
                is_edit_pretool = event_lower == "pretooluse" and bool(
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

                    timeout_key = (
                        "timeoutSec"
                        if is_copilot or ("bash" in hook and "command" not in hook)
                        else "timeout"
                    )
                    timeout = hook.get(timeout_key)
                    if is_claude:
                        if is_edit_pretool:
                            max_timeout = MAX_CLAUDE_EDIT_HOOK_TIMEOUT
                        elif event_lower == "sessionstart":
                            max_timeout = MAX_CLAUDE_SESSION_START_TIMEOUT
                        else:
                            max_timeout = MAX_CLAUDE_COMMAND_HOOK_TIMEOUT
                    elif event_lower in {"pretooluse", "posttooluse"}:
                        max_timeout = MAX_TOOL_HOOK_TIMEOUT
                    else:
                        max_timeout = MAX_NON_CLAUDE_HOOK_TIMEOUT

                    if not _is_valid_bounded_timeout(timeout, max_timeout):
                        violations.append(
                            f"{source}: {loc} must set a bounded positive numeric "
                            f"{timeout_key!r} <= {max_timeout}s (got {timeout!r})"
                        )

                    if is_edit_pretool and hook.get("async") is not True:
                        violations.append(
                            f"{source}: {loc} edit PreToolUse hook must set 'async': true "
                            f"(got {hook.get('async')!r})"
                        )

                    for cmd_key in HOOK_COMMAND_KEYS:
                        cmd_value = hook.get(cmd_key)
                        if not isinstance(cmd_value, str):
                            continue
                        lowered = cmd_value.lower()
                        matched_markers = [
                            marker for marker in MISSING_CLI_WARNING_MARKERS if marker in lowered
                        ]
                        if matched_markers:
                            markers_str = ", ".join(matched_markers)
                            violations.append(
                                f"{source}: {loc}.{cmd_key} emits missing-CLI warning "
                                f"({markers_str}); missing 'entire' must exit silently"
                            )
    return violations


class AgentHookHygieneMixin:
    def test_all_tracked_hook_configs_enforce_timeouts_async_edits_and_silent_fallback(
        self,
    ) -> None:
        for rel_path, full_path in TRACKED_HOOK_FILES:
            with self.subTest(hook_config=rel_path):
                payload = json.loads(full_path.read_text(encoding="utf-8"))
                violations = find_hook_hygiene_violations(payload, rel_path)
                self.assertEqual(violations, [], "\n".join(violations))

    def test_cross_editor_hook_hygiene_detector_catches_regressions(self) -> None:
        clean_cases: tuple[tuple[str, dict[str, Any]], ...] = (
            (
                ".agents/hooks.json",
                {
                    "entire": {
                        "SessionStart": [
                            {"type": "command", "command": "sh -c 'exit 0'", "timeout": 10}
                        ],
                        "PreToolUse": [
                            {
                                "matcher": "Edit|Write|MultiEdit|NotebookEdit",
                                "hooks": [
                                    {
                                        "type": "command",
                                        "command": "sh -c 'exit 0'",
                                        "async": True,
                                        "timeout": 5,
                                    }
                                ],
                            },
                            {
                                "matcher": "Agent",
                                "hooks": [
                                    {"type": "command", "command": "sh -c 'exit 0'", "timeout": 10}
                                ],
                            },
                        ],
                        "Stop": [{"type": "command", "command": "sh -c 'exit 0'", "timeout": 30}],
                    }
                },
            ),
            (
                ".cursor/hooks.json",
                {
                    "hooks": {
                        "sessionStart": [{"command": "sh -c 'exit 0'", "timeout": 10}],
                        "stop": [{"command": "sh -c 'exit 0'", "timeout": 30}],
                    },
                    "version": 1,
                },
            ),
            (
                ".github/hooks/entire.json",
                {
                    "hooks": {
                        "agentStop": [
                            {"type": "command", "bash": "sh -c 'exit 0'", "timeoutSec": 30}
                        ],
                        "sessionStart": [
                            {"type": "command", "bash": "sh -c 'exit 0'", "timeoutSec": 10}
                        ],
                    },
                    "version": 1,
                },
            ),
        )
        for source, payload in clean_cases:
            with self.subTest(clean=source):
                self.assertEqual(find_hook_hygiene_violations(payload, source), [])

        regressions: tuple[tuple[str, str, dict[str, Any]], ...] = (
            (
                "missing timeout in cursor hook",
                ".cursor/hooks.json",
                {"hooks": {"sessionStart": [{"command": "sh -c 'exit 0'"}]}},
            ),
            (
                "oversized Stop timeout in agents hook",
                ".agents/hooks.json",
                {
                    "entire": {
                        "Stop": [{"type": "command", "command": "sh -c 'exit 0'", "timeout": 300}]
                    }
                },
            ),
            (
                "oversized SessionStart timeout in factory hook",
                ".factory/settings.json",
                {
                    "hooks": {
                        "SessionStart": [
                            {
                                "matcher": "",
                                "hooks": [
                                    {"type": "command", "command": "sh -c 'exit 0'", "timeout": 60}
                                ],
                            }
                        ]
                    }
                },
            ),
            (
                "oversized PreToolUse timeout in factory hook",
                ".factory/settings.json",
                {
                    "hooks": {
                        "PreToolUse": [
                            {
                                "matcher": "Task",
                                "hooks": [
                                    {"type": "command", "command": "sh -c 'exit 0'", "timeout": 30}
                                ],
                            }
                        ]
                    }
                },
            ),
            (
                "synchronous edit PreToolUse hook in agents config",
                ".agents/hooks.json",
                {
                    "entire": {
                        "PreToolUse": [
                            {
                                "matcher": "Edit|Write|MultiEdit|NotebookEdit",
                                "hooks": [
                                    {"type": "command", "command": "sh -c 'exit 0'", "timeout": 5}
                                ],
                            }
                        ]
                    }
                },
            ),
            (
                "missing timeoutSec in copilot hook",
                ".github/hooks/entire.json",
                {
                    "hooks": {
                        "agentStop": [{"type": "command", "bash": "sh -c 'exit 0'"}]
                    }
                },
            ),
            (
                "wrong timeout key instead of timeoutSec in copilot hook",
                ".github/hooks/entire.json",
                {
                    "hooks": {
                        "agentStop": [{"type": "command", "bash": "sh -c 'exit 0'", "timeout": 30}]
                    }
                },
            ),
            (
                "oversized timeoutSec in copilot hook",
                ".github/hooks/entire.json",
                {
                    "hooks": {
                        "agentStop": [
                            {"type": "command", "bash": "sh -c 'exit 0'", "timeoutSec": 60}
                        ]
                    }
                },
            ),
            (
                "noisy missing-CLI warning in factory Stop hook",
                ".factory/settings.json",
                {
                    "hooks": {
                        "Stop": [
                            {
                                "matcher": "",
                                "hooks": [
                                    {
                                        "type": "command",
                                        "command": "sh -c 'printf \"%s\\n\" \"Entire CLI is enabled but not installed or not on PATH.\"; exit 0'",
                                        "timeout": 30,
                                    }
                                ],
                            }
                        ]
                    }
                },
            ),
            (
                "noisy systemMessage warning in claude SessionStart hook",
                ".claude/settings.json",
                {
                    "hooks": {
                        "SessionStart": [
                            {
                                "matcher": "",
                                "hooks": [
                                    {
                                        "type": "command",
                                        "command": "sh -c 'printf \"%s\\n\" \"{\\\"systemMessage\\\":\\\"Entire CLI is enabled\\\"}\"; exit 0'",
                                        "timeout": 5,
                                    }
                                ],
                            }
                        ]
                    }
                },
            ),
        )
        for label, source, payload in regressions:
            with self.subTest(regression=label):
                violations = find_hook_hygiene_violations(payload, source)
                self.assertTrue(violations, f"expected violation for {label}")
