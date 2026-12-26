import re
import sys
import unittest
from dataclasses import dataclass
from pathlib import Path
from typing import Any

try:
    from scripts.automation.harness_helpers import extract_indented_block, strip_yaml_scalar
except ModuleNotFoundError:
    from harness_helpers import extract_indented_block, strip_yaml_scalar

ROOT = Path(__file__).resolve().parents[2]
WORKFLOWS_DIR = ROOT / ".github" / "workflows"

PR_HEAVY_WORKFLOWS = (
    "check.yml",
    "repro.yml",
    "bencher.yml",
    "gitleaks.yml",
    "privacy-guard.yml",
)

# Workflows whose job-level concurrency on `push` to `main` is explicitly
# allowlisted to coalesce stale runs (`cancel-in-progress: true`) because the
# job publishes idempotent latest-commit snapshots.
MAIN_PUSH_COALESCING_ALLOWLIST: frozenset[str] = frozenset(
    {
        "stitch-loop-sync.yml",
    }
)

EXPR_PATTERN = re.compile(r"\$\{\{(.*?)\}\}", re.DOTALL)
TOKEN_PATTERN = re.compile(
    r"""
    \s*(?:
        (?P<LPAREN>\() |
        (?P<RPAREN>\)) |
        (?P<EQ>==) |
        (?P<NE>!=) |
        (?P<AND>&&) |
        (?P<OR>\|\|) |
        (?P<NOT>!) |
        (?P<STRING>'(?:''|[^'])*'|"(?:\\.|[^"])*") |
        (?P<IDENT>[A-Za-z_][A-Za-z0-9_.-]*)
    )
    """,
    re.VERBOSE,
)


@dataclass(frozen=True)
class ConcurrencyConfig:
    scope: str
    group: str | None
    cancel_in_progress: str | None


def extract_concurrency_configs(text: str) -> list[ConcurrencyConfig]:
    """Extract top-level and job-level concurrency blocks from a workflow YAML."""
    lines = text.splitlines()
    configs: list[ConcurrencyConfig] = []

    def parse_concurrency_at(block_lines: list[str], idx: int, indent: int, scope: str) -> None:
        line = block_lines[idx]
        after_colon = line.split(":", 1)[1].strip()
        if after_colon and not after_colon.startswith("#"):
            # Shorthand form: `concurrency: group-name` (cancel-in-progress defaults to false)
            configs.append(
                ConcurrencyConfig(
                    scope=scope,
                    group=strip_yaml_scalar(after_colon),
                    cancel_in_progress=None,
                )
            )
            return

        sub_block = extract_indented_block(block_lines, idx, indent)
        group_val: str | None = None
        cancel_val: str | None = None
        for sub_line in sub_block:
            stripped = sub_line.strip()
            if not stripped or stripped.startswith("#"):
                continue
            key_match = re.match(r"^\s*(group|cancel-in-progress):\s*(?P<value>.+?)\s*$", sub_line)
            if not key_match:
                continue
            key = key_match.group(1)
            val = strip_yaml_scalar(key_match.group("value"))
            if key == "group":
                group_val = val
            elif key == "cancel-in-progress":
                cancel_val = val
        configs.append(
            ConcurrencyConfig(
                scope=scope,
                group=group_val,
                cancel_in_progress=cancel_val,
            )
        )

    # Top-level concurrency
    for idx, line in enumerate(lines):
        if re.match(r"^concurrency:\s*", line):
            parse_concurrency_at(lines, idx, 0, "workflow")

    # Job-level concurrency
    jobs_idx = None
    for idx, line in enumerate(lines):
        if re.match(r"^jobs:\s*(?:#.*)?$", line):
            jobs_idx = idx
            break
    if jobs_idx is not None:
        jobs_block = extract_indented_block(lines, jobs_idx, 0)
        for idx, line in enumerate(jobs_block):
            job_match = re.match(r"^  (?P<job_id>[A-Za-z0-9_-]+):\s*(?:#.*)?$", line)
            if not job_match:
                continue
            job_id = job_match.group("job_id")
            job_block = extract_indented_block(jobs_block, idx, 2)
            for j_idx, j_line in enumerate(job_block):
                if re.match(r"^    concurrency:\s*", j_line):
                    parse_concurrency_at(job_block, j_idx, 4, f"job:{job_id}")

    return configs


def extract_on_triggers(text: str) -> dict[str, list[str]]:
    """Return mapping of trigger event names under top-level `on:` to their indented blocks."""
    lines = text.splitlines()
    for idx, line in enumerate(lines):
        inline_list = re.match(r"^on:\s*\[(?P<items>[^\]]*)\]\s*(?:#.*)?$", line)
        if inline_list:
            return {
                strip_yaml_scalar(item): []
                for item in inline_list.group("items").split(",")
                if item.strip()
            }
        inline_scalar = re.match(r"^on:\s*(?P<event>[A-Za-z0-9_]+)\s*(?:#.*)?$", line)
        if inline_scalar:
            return {inline_scalar.group("event"): []}
        if re.match(r"^on:\s*(?:#.*)?$", line):
            on_block = extract_indented_block(lines, idx, 0)
            triggers: dict[str, list[str]] = {}
            for sub_idx, sub_line in enumerate(on_block):
                match = re.match(r"^  (?P<event>[A-Za-z0-9_]+):\s*(?:#.*)?$", sub_line)
                if match:
                    event = match.group("event")
                    triggers[event] = extract_indented_block(on_block, sub_idx, 2)
            return triggers
    return {}


def trigger_targets_main(trigger_block: list[str]) -> bool:
    """Return True if a push/pull_request trigger block can run on branch `main`."""
    inline_re = re.compile(r"^\s+branches:\s*\[(?P<items>[^\]]*)\]\s*(?:#.*)?$")
    block_re = re.compile(r"^(?P<indent>\s+)branches:\s*(?:#.*)?$")
    for idx, line in enumerate(trigger_block):
        inline_match = inline_re.match(line)
        if inline_match:
            branches = [
                strip_yaml_scalar(item)
                for item in inline_match.group("items").split(",")
                if item.strip()
            ]
            return "main" in branches or "*" in branches or "**" in branches
        block_match = block_re.match(line)
        if block_match:
            branches_block = extract_indented_block(
                trigger_block, idx, len(block_match.group("indent"))
            )
            branches = [
                strip_yaml_scalar(item_line.strip()[2:])
                for item_line in branches_block
                if item_line.strip().startswith("- ")
            ]
            return "main" in branches or "*" in branches or "**" in branches
    # No branches filter means all branches (including main) match.
    return True


def _tokenize_gha_expr(expr: str) -> list[tuple[str, str]]:
    tokens: list[tuple[str, str]] = []
    pos = 0
    while pos < len(expr):
        if expr[pos].isspace():
            pos += 1
            continue
        match = TOKEN_PATTERN.match(expr, pos)
        if not match:
            raise ValueError(f"Unsupported token in GitHub Actions expression: {expr[pos:]!r}")
        kind = match.lastgroup
        assert kind is not None
        tokens.append((kind, match.group(kind)))
        pos = match.end()
    return tokens


class _GhaExprParser:
    def __init__(self, tokens: list[tuple[str, str]], context: dict[str, Any]) -> None:
        self.tokens = tokens
        self.pos = 0
        self.context = context

    def peek(self) -> tuple[str, str] | None:
        return self.tokens[self.pos] if self.pos < len(self.tokens) else None

    def consume(self, expected: str | None = None) -> tuple[str, str]:
        tok = self.peek()
        if tok is None:
            raise ValueError("Unexpected end of GitHub Actions expression")
        if expected is not None and tok[0] != expected:
            raise ValueError(f"Expected {expected}, got {tok}")
        self.pos += 1
        return tok

    def parse(self) -> Any:
        val = self.parse_or()
        if self.peek() is not None:
            raise ValueError(f"Unexpected trailing token: {self.peek()}")
        return val

    def parse_or(self) -> Any:
        left = self.parse_and()
        while (tok := self.peek()) is not None and tok[0] == "OR":
            self.consume("OR")
            right = self.parse_and()
            left = left if bool(left) else right
        return left

    def parse_and(self) -> Any:
        left = self.parse_equality()
        while (tok := self.peek()) is not None and tok[0] == "AND":
            self.consume("AND")
            right = self.parse_equality()
            left = right if bool(left) else left
        return left

    def parse_equality(self) -> Any:
        left = self.parse_unary()
        while (tok := self.peek()) is not None and tok[0] in ("EQ", "NE"):
            op = self.consume()[0]
            right = self.parse_unary()
            left = (left == right) if op == "EQ" else (left != right)
        return left

    def parse_unary(self) -> Any:
        tok = self.peek()
        if tok is not None and tok[0] == "NOT":
            self.consume("NOT")
            return not bool(self.parse_unary())
        return self.parse_primary()

    def parse_primary(self) -> Any:
        tok = self.consume()
        kind, text = tok
        if kind == "LPAREN":
            val = self.parse_or()
            self.consume("RPAREN")
            return val
        if kind == "STRING":
            if text[0] == "'":
                return text[1:-1].replace("''", "'")
            return text[1:-1]
        if kind == "IDENT":
            lower = text.lower()
            if lower == "true":
                return True
            if lower == "false":
                return False
            if lower == "null":
                return None
            if text in self.context:
                return self.context[text]
            if text.startswith("github.event."):
                return None
            raise ValueError(f"Unknown identifier in expression: {text!r}")
        raise ValueError(f"Unexpected token in expression: {tok}")


def eval_gha_expr(expr: str, context: dict[str, Any]) -> Any:
    tokens = _tokenize_gha_expr(expr)
    return _GhaExprParser(tokens, context).parse()


def eval_cancel_in_progress(raw: str | None, context: dict[str, Any]) -> bool:
    if raw is None:
        return False
    stripped = raw.strip()
    lower = stripped.lower()
    if lower == "true":
        return True
    if lower == "false":
        return False
    full_match = re.fullmatch(r"\$\{\{(.*)\}\}", stripped, re.DOTALL)
    if full_match:
        return bool(eval_gha_expr(full_match.group(1), context))
    raise ValueError(f"Unsupported cancel-in-progress value: {raw!r}")


def eval_group(raw: str | None, context: dict[str, Any]) -> str | None:
    if raw is None:
        return None

    def replace_expr(match: re.Match[str]) -> str:
        val = eval_gha_expr(match.group(1), context)
        return "" if val is None else str(val)

    return EXPR_PATTERN.sub(replace_expr, raw)


def check_workflow_main_push_safety(workflow_name: str, text: str) -> list[str]:
    """Return a list of contract violation messages for main push concurrency."""
    violations: list[str] = []
    triggers = extract_on_triggers(text)
    configs = extract_concurrency_configs(text)

    main_push_run_a = {
        "github.event_name": "push",
        "github.ref": "refs/heads/main",
        "github.run_id": "1001",
        "github.workflow": workflow_name,
        "github.event.action": None,
        "github.event.pull_request.draft": None,
        "github.event.label.name": None,
    }
    main_push_run_b = {
        "github.event_name": "push",
        "github.ref": "refs/heads/main",
        "github.run_id": "1002",
        "github.workflow": workflow_name,
        "github.event.action": None,
        "github.event.pull_request.draft": None,
        "github.event.label.name": None,
    }

    allow_main_coalescing = workflow_name in MAIN_PUSH_COALESCING_ALLOWLIST

    for config in configs:
        cancels_main = eval_cancel_in_progress(config.cancel_in_progress, main_push_run_a)
        if cancels_main and not (allow_main_coalescing and config.scope.startswith("job:")):
            violations.append(
                f"{workflow_name} ({config.scope}): cancel-in-progress evaluates to true "
                f"for push events on refs/heads/main ({config.cancel_in_progress!r})"
            )

    if "push" in triggers and trigger_targets_main(triggers["push"]):
        workflow_configs = [c for c in configs if c.scope == "workflow"]
        for config in workflow_configs:
            group_a = eval_group(config.group, main_push_run_a)
            group_b = eval_group(config.group, main_push_run_b)
            if group_a is not None and group_a == group_b:
                violations.append(
                    f"{workflow_name} ({config.scope}): push events on refs/heads/main share "
                    f"the same concurrency group {group_a!r} instead of scoping by github.run_id"
                )

    return violations


class WorkflowConcurrencyContractTest(unittest.TestCase):
    def test_all_workflows_never_cancel_main_push_runs(self) -> None:
        workflow_files = sorted(WORKFLOWS_DIR.glob("*.yml"))
        self.assertTrue(workflow_files, "expected workflow files under .github/workflows/")

        for workflow_path in workflow_files:
            with self.subTest(workflow=workflow_path.name):
                text = workflow_path.read_text(encoding="utf-8")
                violations = check_workflow_main_push_safety(workflow_path.name, text)
                self.assertEqual(
                    violations,
                    [],
                    "\n".join(violations),
                )

    def test_pr_heavy_workflows_group_by_ref_and_cancel_superseded_prs(self) -> None:
        pr_run_a = {
            "github.event_name": "pull_request",
            "github.ref": "refs/pull/42/merge",
            "github.run_id": "2001",
            "github.event.action": "synchronize",
            "github.event.pull_request.draft": False,
            "github.event.label.name": None,
        }
        pr_run_b = {
            "github.event_name": "pull_request",
            "github.ref": "refs/pull/42/merge",
            "github.run_id": "2002",
            "github.event.action": "synchronize",
            "github.event.pull_request.draft": False,
            "github.event.label.name": None,
        }
        pr_other = {
            "github.event_name": "pull_request",
            "github.ref": "refs/pull/99/merge",
            "github.run_id": "2003",
            "github.event.action": "synchronize",
            "github.event.pull_request.draft": False,
            "github.event.label.name": None,
        }

        for filename in PR_HEAVY_WORKFLOWS:
            workflow_path = WORKFLOWS_DIR / filename
            with self.subTest(workflow=filename):
                text = workflow_path.read_text(encoding="utf-8")
                triggers = extract_on_triggers(text)
                self.assertIn(
                    "pull_request",
                    triggers,
                    f"{filename}: expected pull_request trigger",
                )
                workflow_configs = [
                    c for c in extract_concurrency_configs(text) if c.scope == "workflow"
                ]
                self.assertEqual(
                    len(workflow_configs),
                    1,
                    f"{filename}: expected exactly one top-level concurrency block",
                )
                config = workflow_configs[0]

                self.assertTrue(
                    eval_cancel_in_progress(config.cancel_in_progress, pr_run_a),
                    f"{filename}: pull_request runs must enable cancel-in-progress",
                )
                group_a = eval_group(config.group, pr_run_a)
                group_b = eval_group(config.group, pr_run_b)
                group_other = eval_group(config.group, pr_other)

                self.assertIsNotNone(group_a, f"{filename}: concurrency.group must be set")
                self.assertEqual(
                    group_a,
                    group_b,
                    f"{filename}: pull_request runs on the same ref must share a concurrency group",
                )
                self.assertIn(
                    "refs/pull/42/merge",
                    group_a or "",
                    f"{filename}: pull_request concurrency group must include github.ref",
                )
                self.assertNotEqual(
                    group_a,
                    group_other,
                    f"{filename}: different pull_request refs must use distinct concurrency groups",
                )

    def test_opt_in_labeled_workflows_isolate_unrelated_and_draft_label_events(self) -> None:
        cases = (
            ("check.yml", "check", "full-ci"),
            ("repro.yml", "repro", "run-repro"),
            ("bencher.yml", "bencher", "run-bench"),
        )
        for filename, prefix, target_label in cases:
            workflow_path = WORKFLOWS_DIR / filename
            with self.subTest(workflow=filename):
                text = workflow_path.read_text(encoding="utf-8")
                workflow_configs = [
                    c for c in extract_concurrency_configs(text) if c.scope == "workflow"
                ]
                self.assertEqual(len(workflow_configs), 1)
                config = workflow_configs[0]

                active_sync = {
                    "github.event_name": "pull_request",
                    "github.ref": "refs/pull/42/merge",
                    "github.run_id": "4001",
                    "github.event.action": "synchronize",
                    "github.event.pull_request.draft": False,
                    "github.event.label.name": None,
                }
                target_labeled = {
                    "github.event_name": "pull_request",
                    "github.ref": "refs/pull/42/merge",
                    "github.run_id": "4002",
                    "github.event.action": "labeled",
                    "github.event.pull_request.draft": False,
                    "github.event.label.name": target_label,
                }
                unrelated_labeled = {
                    "github.event_name": "pull_request",
                    "github.ref": "refs/pull/42/merge",
                    "github.run_id": "4003",
                    "github.event.action": "labeled",
                    "github.event.pull_request.draft": False,
                    "github.event.label.name": "hold",
                }
                draft_target_labeled = {
                    "github.event_name": "pull_request",
                    "github.ref": "refs/pull/42/merge",
                    "github.run_id": "4004",
                    "github.event.action": "labeled",
                    "github.event.pull_request.draft": True,
                    "github.event.label.name": target_label,
                }

                sync_group = eval_group(config.group, active_sync)
                self.assertEqual(sync_group, f"{prefix}-refs/pull/42/merge")
                self.assertEqual(eval_group(config.group, target_labeled), sync_group)
                self.assertEqual(eval_group(config.group, unrelated_labeled), f"{prefix}-4003")
                self.assertNotEqual(eval_group(config.group, unrelated_labeled), sync_group)
                self.assertEqual(eval_group(config.group, draft_target_labeled), f"{prefix}-4004")
                self.assertNotEqual(eval_group(config.group, draft_target_labeled), sync_group)

    def test_codeql_scopes_non_pr_events_by_run_id_without_cancellation(self) -> None:
        codeql_path = WORKFLOWS_DIR / "codeql.yml"
        text = codeql_path.read_text(encoding="utf-8")
        workflow_configs = [
            c for c in extract_concurrency_configs(text) if c.scope == "workflow"
        ]
        self.assertEqual(len(workflow_configs), 1)
        config = workflow_configs[0]

        for event_name in ("push", "schedule", "workflow_dispatch"):
            with self.subTest(event_name=event_name):
                ctx_a = {
                    "github.event_name": event_name,
                    "github.ref": "refs/heads/main",
                    "github.run_id": "3001",
                }
                ctx_b = {
                    "github.event_name": event_name,
                    "github.ref": "refs/heads/main",
                    "github.run_id": "3002",
                }
                self.assertFalse(eval_cancel_in_progress(config.cancel_in_progress, ctx_a))
                self.assertEqual(eval_group(config.group, ctx_a), "codeql-3001")
                self.assertEqual(eval_group(config.group, ctx_b), "codeql-3002")

    def test_contract_detects_main_push_cancellation_regressions(self) -> None:
        regressed_expr = (
            "name: Regressed\n"
            "on:\n"
            "  push:\n"
            "    branches: [main]\n"
            "  pull_request:\n"
            "concurrency:\n"
            "  group: demo-${{ (github.event_name == 'pull_request' || "
            "(github.event_name == 'push' && github.ref == 'refs/heads/main')) "
            "&& github.ref || github.run_id }}\n"
            "  cancel-in-progress: ${{ github.event_name == 'pull_request' || "
            "(github.event_name == 'push' && github.ref == 'refs/heads/main') }}\n"
        )
        violations = check_workflow_main_push_safety("regressed.yml", regressed_expr)
        joined = "\n".join(violations)
        self.assertIn("regressed.yml", joined)
        self.assertIn("cancel-in-progress evaluates to true", joined)
        self.assertIn("share the same concurrency group", joined)

        always_cancel = (
            "name: AlwaysCancel\n"
            "on:\n"
            "  push:\n"
            "    branches: [main]\n"
            "concurrency:\n"
            "  group: demo-${{ github.ref }}\n"
            "  cancel-in-progress: true\n"
        )
        violations = check_workflow_main_push_safety("always-cancel.yml", always_cancel)
        self.assertTrue(any("always-cancel.yml" in v for v in violations))

        safe_shorthand = (
            "name: Shorthand\n"
            "on:\n"
            "  schedule:\n"
            "    - cron: '0 0 * * *'\n"
            "concurrency: demo-${{ github.ref }}\n"
        )
        self.assertEqual(
            check_workflow_main_push_safety("shorthand.yml", safe_shorthand),
            [],
        )

        job_level_coalesce = (
            "name: Coalesce\n"
            "on:\n"
            "  push:\n"
            "    branches: [main]\n"
            "jobs:\n"
            "  sync:\n"
            "    concurrency:\n"
            "      group: stitch-loop-sync-${{ github.ref }}\n"
            "      cancel-in-progress: true\n"
        )
        self.assertEqual(
            check_workflow_main_push_safety("stitch-loop-sync.yml", job_level_coalesce),
            [],
        )
        non_allowlisted_violations = check_workflow_main_push_safety(
            "other-sync.yml", job_level_coalesce
        )
        self.assertTrue(
            any("cancel-in-progress evaluates to true" in v for v in non_allowlisted_violations)
        )


if __name__ == "__main__":
    unittest.main()
