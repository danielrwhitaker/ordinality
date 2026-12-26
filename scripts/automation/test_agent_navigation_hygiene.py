"""Regression tests for agent navigation hygiene (tool hooks and .ignore rules).

Pure-stdlib checks so `python3 scripts/automation/run_tests.py`, `scripts/check.sh`,
and `scripts/check.ps1` run identically without `rg` or third-party dependencies.
"""

from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path
from typing import Any, Sequence

try:
    from scripts.automation.agent_navigation_hygiene_support import (
        CLAUDE_EDIT_MATCHER_TOKENS,
        DATA_PAYLOAD_EXTENSIONS,
        HOOK_COMMAND_KEYS,
        HYGIENE_SCAN_DIRS,
        MAX_CLAUDE_COMMAND_HOOK_TIMEOUT,
        MAX_CLAUDE_EDIT_HOOK_TIMEOUT,
        MAX_CLAUDE_SESSION_START_TIMEOUT,
        MAX_UNIGNORED_DATA_PAYLOAD_BYTES,
        MAX_UNIGNORED_DOCS_BYTES,
        REQUIRED_CLAUDE_LIFECYCLE_HOOKS,
        SPANNERCG_IGNORE_FILE_RE,
        TOOL_HOOK_EVENTS,
        UNSCOPED_MATCHERS,
        WINDOWS_ONLY_SHELL_TOKENS,
        find_claude_hook_hygiene_violations,
        find_large_unignored_data_files,
        find_missing_spannercg_patterns,
        find_unscoped_tool_hooks,
        find_windows_only_hook_commands,
        is_ignored_by_patterns,
        parse_esc_spannercg_ignore_file,
        parse_ignore_patterns,
    )
except ModuleNotFoundError:
    from agent_navigation_hygiene_support import (
        CLAUDE_EDIT_MATCHER_TOKENS,
        DATA_PAYLOAD_EXTENSIONS,
        HOOK_COMMAND_KEYS,
        HYGIENE_SCAN_DIRS,
        MAX_CLAUDE_COMMAND_HOOK_TIMEOUT,
        MAX_CLAUDE_EDIT_HOOK_TIMEOUT,
        MAX_CLAUDE_SESSION_START_TIMEOUT,
        MAX_UNIGNORED_DATA_PAYLOAD_BYTES,
        MAX_UNIGNORED_DOCS_BYTES,
        REQUIRED_CLAUDE_LIFECYCLE_HOOKS,
        SPANNERCG_IGNORE_FILE_RE,
        TOOL_HOOK_EVENTS,
        UNSCOPED_MATCHERS,
        WINDOWS_ONLY_SHELL_TOKENS,
        find_claude_hook_hygiene_violations,
        find_large_unignored_data_files,
        find_missing_spannercg_patterns,
        find_unscoped_tool_hooks,
        find_windows_only_hook_commands,
        is_ignored_by_patterns,
        parse_esc_spannercg_ignore_file,
        parse_ignore_patterns,
    )

ROOT = Path(__file__).resolve().parents[2]
COPILOT_HOOKS_PATH = ROOT / ".github" / "hooks" / "entire.json"
AGENTS_HOOKS_PATH = ROOT / ".agents" / "hooks.json"
CLAUDE_SETTINGS_PATH = ROOT / ".claude" / "settings.json"
FACTORY_SETTINGS_PATH = ROOT / ".factory" / "settings.json"
CURSOR_HOOKS_PATH = ROOT / ".cursor" / "hooks.json"
IGNORE_PATH = ROOT / ".ignore"
SPANNERCG_IGNORE_PATH = ROOT / ".spannercgignore"
PULUMI_ESC_DEV_PATH = ROOT / "infra" / "pulumi" / "esc" / "ordinality-dev.yaml"
DOCS_DIR = ROOT / "docs"
AGENTS_MD_PATH = ROOT / "AGENTS.md"
CLAUDE_MD_PATH = ROOT / "CLAUDE.md"
ENTIRE_STREAM_GUIDE_PATH = ROOT / ".entire" / "stream-guide.md"
ENTIRE_AGENT_GUIDE_PATH = ROOT / ".entire" / "agent-guide.md"

TRACKED_HOOK_FILES: tuple[tuple[str, Path], ...] = (
    (".github/hooks/entire.json", COPILOT_HOOKS_PATH),
    (".agents/hooks.json", AGENTS_HOOKS_PATH),
    (".claude/settings.json", CLAUDE_SETTINGS_PATH),
    (".factory/settings.json", FACTORY_SETTINGS_PATH),
    (".cursor/hooks.json", CURSOR_HOOKS_PATH),
)

REQUIRED_COPILOT_LIFECYCLE_HOOKS = (
    "agentStop",
    "errorOccurred",
    "sessionEnd",
    "sessionStart",
    "subagentStart",
    "subagentStop",
    "userPromptSubmitted",
)

ENTIRE_STREAM_GUIDE_FILES: tuple[tuple[str, Path], ...] = (
    ("AGENTS.md", AGENTS_MD_PATH),
    ("CLAUDE.md", CLAUDE_MD_PATH),
    (".entire/stream-guide.md", ENTIRE_STREAM_GUIDE_PATH),
)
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

REQUIRED_IGNORE_ENTRIES = (
    "docs/m7/wire-vectors/manifest.json",
    "docs/m4/df09-vectors/manifest.json",
    "docs/m4/approved-wire-table.json",
    "docs/m5/proof-fixtures/**",
    "docs/m7/roster-transition-vectors/**",
    "docs/m8/compatibility-vectors/manifest.json",
    "docs/m8/compatibility-manifest.json",
    "docs/m8/case-fragments/**",
    "docs/m7/qualification-case-manifest.json",
    "docs/m9/corpus/**",
    "crates/pqvcs-kernel/vectors/**",
    "Cargo.lock",
    "sidecars/sentry-telemetry/Cargo.lock",
    "infra/pulumi/package-lock.json",
    "infra/pulumi/policy/package-lock.json",
    "docs/**/*.json",
    "artifacts/**/*.schema.json",
    "supply-chain/approved-graph.toml",
)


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


class AgentNavigationHygieneTest(unittest.TestCase):
    def test_tracked_hook_configs_have_no_unscoped_tool_hooks(self) -> None:
        for rel_path, full_path in TRACKED_HOOK_FILES:
            with self.subTest(hook_config=rel_path):
                payload = json.loads(full_path.read_text(encoding="utf-8"))
                violations = find_unscoped_tool_hooks(payload, rel_path)
                self.assertEqual(violations, [], "\n".join(violations))

    def test_tracked_hook_configs_have_no_windows_only_commands(self) -> None:
        for rel_path, full_path in TRACKED_HOOK_FILES:
            with self.subTest(hook_config=rel_path):
                payload = json.loads(full_path.read_text(encoding="utf-8"))
                violations = find_windows_only_hook_commands(payload, rel_path)
                self.assertEqual(violations, [], "\n".join(violations))

    def test_copilot_hooks_preserve_session_and_subagent_lifecycle_hooks(self) -> None:
        payload = json.loads(COPILOT_HOOKS_PATH.read_text(encoding="utf-8"))
        hooks = payload.get("hooks", {})
        self.assertIsInstance(hooks, dict)
        for event in REQUIRED_COPILOT_LIFECYCLE_HOOKS:
            with self.subTest(event=event):
                self.assertIn(event, hooks)
                self.assertIsInstance(hooks[event], list)
                self.assertGreater(len(hooks[event]), 0)

    def test_unscoped_tool_hook_detector_catches_regressions(self) -> None:
        unscoped_payloads = (
            {
                "hooks": {
                    "preToolUse": [
                        {"type": "command", "bash": "sh -c 'exit 0'"},
                    ]
                }
            },
            {
                "hooks": {
                    "postToolUse": [
                        {"matcher": "", "hooks": [{"type": "command", "command": "echo hi"}]},
                    ]
                }
            },
            {
                "entire": {
                    "PreToolUse": [
                        {"matcher": "*", "hooks": [{"type": "command", "command": "echo hi"}]},
                    ]
                }
            },
            {
                "hooks": {
                    "PostToolUse": [
                        {"matcher": ".*", "hooks": [{"type": "command", "command": "echo hi"}]},
                    ]
                }
            },
            {
                "entire": {
                    "PreInvocation": [
                        {"type": "command", "command": "sh -c 'exit 0'"},
                    ]
                }
            },
            {
                "entire": {
                    "PreInvocation": [
                        {"matcher": "", "hooks": [{"type": "command", "command": "sh -c 'exit 0'"}]},
                    ]
                }
            },
            {
                "hooks": {
                    "preInvocation": [
                        {"matcher": "*", "hooks": [{"type": "command", "command": "sh -c 'exit 0'"}]},
                    ]
                }
            },
        )
        for payload in unscoped_payloads:
            with self.subTest(payload=payload):
                violations = find_unscoped_tool_hooks(payload, "synthetic.json")
                self.assertTrue(violations, f"expected violation for {payload!r}")

        scoped_payload = {
            "hooks": {
                "PreToolUse": [
                    {
                        "matcher": "Edit|Write|MultiEdit|NotebookEdit",
                        "hooks": [{"type": "command", "command": "echo ok"}],
                    }
                ],
                "PostToolUse": [
                    {
                        "matcher": "Agent",
                        "hooks": [{"type": "command", "command": "echo ok"}],
                    }
                ],
                "PreInvocation": [
                    {
                        "matcher": "Edit|Write",
                        "hooks": [{"type": "command", "command": "echo ok"}],
                    }
                ],
                "SessionStart": [
                    {
                        "matcher": "",
                        "hooks": [{"type": "command", "command": "echo ok"}],
                    }
                ],
            }
        }
        self.assertEqual(find_unscoped_tool_hooks(scoped_payload, "scoped.json"), [])

        windows_only_payloads = (
            {
                "entire": {
                    "SessionStart": [
                        {
                            "type": "command",
                            "command": "set NoDefaultCurrentDirectoryInExePath=1& pushd %SystemRoot%& where.exe entire >nul 2>nul",
                        }
                    ]
                }
            },
            {
                "hooks": {
                    "PreToolUse": [
                        {
                            "matcher": "Task",
                            "hooks": [
                                {
                                    "type": "command",
                                    "command": "%SystemRoot%\\System32\\cmd.exe /d /s /c \"echo hi\"",
                                }
                            ],
                        }
                    ]
                }
            },
            {
                "hooks": {
                    "agentStop": [
                        {
                            "type": "command",
                            "bash": "where.exe entire",
                        }
                    ]
                }
            },
            {
                "hooks": {
                    "Stop": [
                        {
                            "matcher": "",
                            "hooks": [
                                {
                                    "type": "command",
                                    "command": "cmd.exe /c exit 0",
                                }
                            ],
                        }
                    ]
                }
            },
        )
        for payload in windows_only_payloads:
            with self.subTest(windows_payload=payload):
                violations = find_windows_only_hook_commands(payload, "synthetic-windows.json")
                self.assertTrue(violations, f"expected Windows-only violation for {payload!r}")

        portable_payload = {
            "hooks": {
                "SessionStart": [
                    {
                        "matcher": "",
                        "hooks": [
                            {
                                "type": "command",
                                "command": "sh -c 'if ! command -v entire >/dev/null 2>&1; then exit 0; fi; exec entire hooks factoryai-droid session-start'",
                            }
                        ],
                    }
                ],
                "agentStop": [
                    {
                        "type": "command",
                        "bash": "sh -c 'if ! command -v entire >/dev/null 2>&1; then exit 0; fi; exec entire hooks copilot-cli agent-stop'",
                    }
                ],
            }
        }
        self.assertEqual(find_windows_only_hook_commands(portable_payload, "portable.json"), [])

    def test_ignore_excludes_corpus_fixtures_vectors_and_lockfiles(self) -> None:
        patterns = parse_ignore_patterns(IGNORE_PATH.read_text(encoding="utf-8"))
        for entry in REQUIRED_IGNORE_ENTRIES:
            with self.subTest(required_pattern=entry):
                self.assertIn(
                    entry,
                    patterns,
                    f".ignore must include {entry!r}",
                )

        expected_ignored_paths = (
            "docs/m9/corpus/thin.bundle",
            "docs/m9/corpus/manifest.json",
            "docs/m4/approved-wire-table.json",
            "docs/m5/proof-fixtures/sample.json",
            "docs/m7/roster-transition-vectors/manifest.json",
            "docs/m7/roster-transition-vectors/vector-01.bin",
            "docs/m8/case-fragments/fragment.json",
            "docs/m7/audit-m6-evidence.json",
            "docs/m8/integration-port-registration-map.json",
            "docs/m8/audit-wire-evidence/matrix.stdout.json",
            "artifacts/independent-acceptance/independent-acceptance-packet.schema.json",
            "supply-chain/approved-graph.toml",
            "crates/pqvcs-kernel/vectors/sample.bin",
            "Cargo.lock",
            "sidecars/sentry-telemetry/Cargo.lock",
            "infra/pulumi/package-lock.json",
            "infra/pulumi/policy/package-lock.json",
        )
        for rel_path in expected_ignored_paths:
            with self.subTest(ignored_path=rel_path):
                self.assertTrue(
                    is_ignored_by_patterns(rel_path, patterns),
                    f"expected {rel_path!r} to be excluded by .ignore",
                )

        expected_searchable_paths = (
            "docs/m9/corpus_tool.py",
            "docs/m4/approved-wire-table.md",
            "docs/m8/independent_reader.py",
            "artifacts/independent-acceptance/README.md",
            "scripts/automation/run_tests.py",
        )
        for rel_path in expected_searchable_paths:
            with self.subTest(searchable_path=rel_path):
                self.assertFalse(
                    is_ignored_by_patterns(rel_path, patterns),
                    f"expected {rel_path!r} to remain searchable by default",
                )

    def test_spannercgignore_mirrors_all_ignore_patterns(self) -> None:
        self.assertTrue(
            SPANNERCG_IGNORE_PATH.is_file(),
            "expected tracked .spannercgignore file at repository root",
        )
        ignore_patterns = parse_ignore_patterns(IGNORE_PATH.read_text(encoding="utf-8"))
        spannercg_patterns = parse_ignore_patterns(
            SPANNERCG_IGNORE_PATH.read_text(encoding="utf-8")
        )
        missing = find_missing_spannercg_patterns(ignore_patterns, spannercg_patterns)
        self.assertEqual(
            missing,
            [],
            ".spannercgignore is missing patterns present in .ignore:\n"
            + "\n".join(f"  {pattern}" for pattern in missing),
        )

    def test_spannercgignore_parity_helper_catches_drift(self) -> None:
        self.assertEqual(
            find_missing_spannercg_patterns(
                ["Cargo.lock", "docs/**/*.json"],
                ["Cargo.lock", "docs/**/*.json", ".github/badges/**"],
            ),
            [],
        )
        self.assertEqual(
            find_missing_spannercg_patterns(
                ["Cargo.lock", "docs/**/*.json", "supply-chain/approved-graph.toml"],
                ["Cargo.lock"],
            ),
            ["docs/**/*.json", "supply-chain/approved-graph.toml"],
        )

    def test_pulumi_esc_references_spannercgignore(self) -> None:
        self.assertTrue(
            PULUMI_ESC_DEV_PATH.is_file(),
            "expected infra/pulumi/esc/ordinality-dev.yaml to exist",
        )
        configured = parse_esc_spannercg_ignore_file(
            PULUMI_ESC_DEV_PATH.read_text(encoding="utf-8")
        )
        self.assertEqual(
            configured,
            ".spannercgignore",
            "infra/pulumi/esc/ordinality-dev.yaml must set SPANNERCG_IGNORE_FILE to '.spannercgignore'",
        )
        self.assertTrue(
            (ROOT / configured).is_file(),
            f"configured SPANNERCG_IGNORE_FILE {configured!r} does not exist",
        )

    def test_no_large_unignored_corpus_bundles_under_docs(self) -> None:
        self.assertTrue(DOCS_DIR.is_dir(), "expected docs/ directory to exist")
        patterns = parse_ignore_patterns(IGNORE_PATH.read_text(encoding="utf-8"))
        offenders = find_large_unignored_docs(ROOT, patterns)
        self.assertEqual(
            offenders,
            [],
            "found unignored files over 200 KiB under docs/:\n"
            + "\n".join(f"  {path} ({size} bytes)" for path, size in offenders),
        )

    def test_no_unignored_data_payloads_under_docs_artifacts_and_supply_chain(self) -> None:
        for scan_dir in HYGIENE_SCAN_DIRS:
            self.assertTrue(
                (ROOT / scan_dir).is_dir(),
                f"expected {scan_dir}/ directory to exist",
            )
        patterns = parse_ignore_patterns(IGNORE_PATH.read_text(encoding="utf-8"))
        offenders = find_large_unignored_data_files(ROOT, patterns)
        self.assertEqual(
            offenders,
            [],
            "found unignored payloads exceeding hygiene thresholds under "
            "docs/, artifacts/, or supply-chain/:\n"
            + "\n".join(f"  {path} ({size} bytes)" for path, size in offenders),
        )

    def test_large_unignored_data_files_flags_json_and_toml_across_scanned_dirs(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_root = Path(tmp)
            oversized = b"x" * (MAX_UNIGNORED_DATA_PAYLOAD_BYTES + 1)
            for rel in (
                "docs/m10/audit-summary.json",
                "artifacts/new-gate/packet.schema.json",
                "supply-chain/new-graph.toml",
            ):
                target = tmp_root / rel
                target.parent.mkdir(parents=True, exist_ok=True)
                target.write_bytes(oversized)

            # A Markdown doc above 16 KiB but below 200 KiB must remain allowed.
            doc = tmp_root / "docs" / "m10" / "design.md"
            doc.write_bytes(b"a" * (MAX_UNIGNORED_DATA_PAYLOAD_BYTES + 1024))

            offenders = find_large_unignored_data_files(tmp_root, [])
            self.assertEqual(
                offenders,
                [
                    ("artifacts/new-gate/packet.schema.json", len(oversized)),
                    ("docs/m10/audit-summary.json", len(oversized)),
                    ("supply-chain/new-graph.toml", len(oversized)),
                ],
            )

            self.assertEqual(
                find_large_unignored_data_files(
                    tmp_root,
                    [
                        "docs/**/*.json",
                        "artifacts/**/*.schema.json",
                        "supply-chain/new-graph.toml",
                    ],
                ),
                [],
            )

    def test_glob_matching_handles_double_star_and_single_star_semantics(self) -> None:
        self.assertTrue(is_ignored_by_patterns("docs/top.json", ["docs/**/*.json"]))
        self.assertTrue(is_ignored_by_patterns("docs/m7/audit.json", ["docs/**/*.json"]))
        self.assertTrue(is_ignored_by_patterns("docs/m8/a/b.json", ["docs/**/*.json"]))
        self.assertFalse(is_ignored_by_patterns("docs/m8/a/b.md", ["docs/**/*.json"]))
        self.assertTrue(is_ignored_by_patterns("docs/top.json", ["docs/*.json"]))
        self.assertFalse(is_ignored_by_patterns("docs/m7/audit.json", ["docs/*.json"]))
        self.assertFalse(
            is_ignored_by_patterns(
                "docs/m7/keep.json",
                ["docs/**/*.json", "!docs/m7/keep.json"],
            )
        )

    def test_large_unignored_docs_check_flags_unignored_bundles(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_root = Path(tmp)
            bundle = tmp_root / "docs" / "m10" / "corpus" / "giant.bundle"
            bundle.parent.mkdir(parents=True)
            bundle.write_bytes(b"x" * (MAX_UNIGNORED_DOCS_BYTES + 1))

            offenders = find_large_unignored_docs(tmp_root, ["docs/m9/corpus/**"])
            self.assertEqual(
                offenders,
                [("docs/m10/corpus/giant.bundle", MAX_UNIGNORED_DOCS_BYTES + 1)],
            )

            self.assertEqual(
                find_large_unignored_docs(tmp_root, ["docs/m10/corpus/**"]),
                [],
            )

    def test_claude_settings_edit_hooks_are_async_and_all_hooks_have_bounded_timeouts(self) -> None:
        payload = json.loads(CLAUDE_SETTINGS_PATH.read_text(encoding="utf-8"))
        violations = find_claude_hook_hygiene_violations(payload, ".claude/settings.json")
        self.assertEqual(violations, [], "\n".join(violations))

    def test_claude_hook_hygiene_detector_catches_regressions(self) -> None:
        base_payload: dict[str, Any] = {
            "hooks": {
                "PostToolUse": [
                    {
                        "matcher": "Bash",
                        "hooks": [
                            {
                                "type": "command",
                                "command": "sh -c 'exit 0'",
                                "async": True,
                                "timeout": 10,
                            }
                        ],
                    }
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
                    }
                ],
                "SessionStart": [
                    {
                        "matcher": "",
                        "hooks": [{"type": "command", "command": "sh -c 'exit 0'", "timeout": 5}],
                    }
                ],
                "SessionEnd": [
                    {
                        "matcher": "",
                        "hooks": [{"type": "command", "command": "sh -c 'exit 0'", "timeout": 10}],
                    }
                ],
                "Stop": [
                    {
                        "matcher": "",
                        "hooks": [{"type": "command", "command": "sh -c 'exit 0'", "timeout": 120}],
                    }
                ],
            }
        }
        self.assertEqual(find_claude_hook_hygiene_violations(base_payload, "clean.json"), [])

        regressions: list[tuple[str, dict[str, Any]]] = []

        sync_edit = json.loads(json.dumps(base_payload))
        del sync_edit["hooks"]["PreToolUse"][0]["hooks"][0]["async"]
        regressions.append(("synchronous edit hook", sync_edit))

        slow_edit = json.loads(json.dumps(base_payload))
        slow_edit["hooks"]["PreToolUse"][0]["hooks"][0]["timeout"] = 30
        regressions.append(("excessive edit timeout", slow_edit))

        unbounded_session_end = json.loads(json.dumps(base_payload))
        del unbounded_session_end["hooks"]["SessionEnd"][0]["hooks"][0]["timeout"]
        regressions.append(("unbounded SessionEnd", unbounded_session_end))

        slow_session_start = json.loads(json.dumps(base_payload))
        slow_session_start["hooks"]["SessionStart"][0]["hooks"][0]["timeout"] = 30
        regressions.append(("slow SessionStart", slow_session_start))

        unbounded_bash = json.loads(json.dumps(base_payload))
        del unbounded_bash["hooks"]["PostToolUse"][0]["hooks"][0]["timeout"]
        regressions.append(("unbounded PostToolUse Bash", unbounded_bash))

        missing_stop = json.loads(json.dumps(base_payload))
        del missing_stop["hooks"]["Stop"]
        regressions.append(("missing Stop lifecycle hook", missing_stop))

        for label, payload in regressions:
            with self.subTest(regression=label):
                violations = find_claude_hook_hygiene_violations(payload, f"{label}.json")
                self.assertTrue(violations, f"expected violation for {label}")

    def test_entire_guides_are_capability_gated_and_allow_session_retirement(self) -> None:
        guide_texts = {
            rel_path: path.read_text(encoding="utf-8")
            for rel_path, path in ENTIRE_STREAM_GUIDE_FILES
        }
        guide_texts[".entire/agent-guide.md"] = ENTIRE_AGENT_GUIDE_PATH.read_text(encoding="utf-8")
        violations = find_entire_guide_hygiene_violations(guide_texts)
        self.assertEqual(violations, [], "\n".join(violations))

    def test_entire_guide_hygiene_detector_catches_regressions(self) -> None:
        synthetic_regressions = (
            (
                "AGENTS.md init-agents overwrite",
                {
                    "AGENTS.md": (
                        "At the start of a task, run `entire stream list --live --json`.\n"
                        "In a sandbox they fail: ask to run them\noutside it from the start, "
                        "proposing the prefix `entire stream list --live`."
                    )
                },
            ),
            (
                "CLAUDE.md init-agents overwrite",
                {
                    "CLAUDE.md": (
                        "Before editing files, run `entire stream list --live --touching`.\n"
                        "ask to run them outside it from the start."
                    )
                },
            ),
            (
                "stream-guide.md unsandboxed request",
                {
                    ".entire/stream-guide.md": (
                        "Don't try it there first: ask to run it\noutside the sandbox from the start."
                    )
                },
            ),
            (
                "agent-guide.md no-retire regression",
                {
                    ".entire/agent-guide.md": (
                        "Run it before deciding the task does not need it.\n"
                        "Fall back FOR THAT QUERY ONLY. One failure does not retire the tool."
                    )
                },
            ),
            (
                "missing PATH/retire guidance",
                {
                    "AGENTS.md": "Run entire stream list when helpful.",
                },
            ),
        )
        for label, guide_texts in synthetic_regressions:
            with self.subTest(regression=label):
                violations = find_entire_guide_hygiene_violations(guide_texts)
                self.assertTrue(violations, f"expected violation for {label}")

        self.assertEqual(
            find_entire_guide_hygiene_violations(
                {
                    "CLAUDE.md": (
                        "Follow [AGENTS.md](AGENTS.md) (@AGENTS.md) for all repository workflow rules."
                    )
                }
            ),
            [],
        )

    def test_agents_md_retains_zero_download_orientation_rule(self) -> None:
        violations = find_zero_download_orientation_violations(
            AGENTS_MD_PATH.read_text(encoding="utf-8")
        )
        self.assertEqual(violations, [], "\n".join(violations))

    def test_zero_download_orientation_detector_catches_regressions(self) -> None:
        valid_agents = (
            "## Hard rules\n\n"
            "- **Zero-download orientation:** avoid bare `cargo` during read-only orientation "
            "because `rust-toolchain.toml` pins a toolchain. Read `Cargo.toml` and "
            "`docs/agent-context/architecture.md`, run "
            "`python3 scripts/automation/stitch_snapshot.py workspace-map`, or run "
            "`RUSTUP_TOOLCHAIN=stable cargo metadata --no-deps --format-version 1`.\n\n"
            "## Checks & hooks\n"
        )
        self.assertEqual(find_zero_download_orientation_violations(valid_agents), [])

        regressions = (
            ("missing Hard rules heading", "# Agents\nNo hard rules section.\n"),
            (
                "missing bare cargo warning",
                valid_agents.replace("bare `cargo`", "slow commands"),
            ),
            (
                "missing workspace-map fast path",
                valid_agents.replace("scripts/automation/stitch_snapshot.py workspace-map", "ls crates"),
            ),
            (
                "missing architecture.md reference",
                valid_agents.replace("docs/agent-context/architecture.md", "README.md"),
            ),
            (
                "missing RUSTUP_TOOLCHAIN=stable fallback",
                valid_agents.replace(
                    "RUSTUP_TOOLCHAIN=stable cargo metadata --no-deps --format-version 1",
                    "cargo metadata",
                ),
            ),
            (
                "rule moved outside Hard rules",
                "## Hard rules\n\n- Local hygiene.\n\n## Notes\n\n" + valid_agents.split("\n\n", 1)[1],
            ),
        )
        for label, synthetic_text in regressions:
            with self.subTest(regression=label):
                violations = find_zero_download_orientation_violations(synthetic_text)
                self.assertTrue(violations, f"expected violation for {label}")


if __name__ == "__main__":
    unittest.main()
