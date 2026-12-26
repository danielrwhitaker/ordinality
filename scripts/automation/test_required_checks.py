import http.server
import io
import json
import os
import re
import subprocess
import sys
import threading
import unittest
import urllib.parse
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from unittest import mock

AUTOMATION_DIR = Path(__file__).resolve().parent

try:
    from scripts.automation import ruleset_sync
    from scripts.automation.harness_helpers import extract_indented_block, strip_yaml_scalar
    from scripts.automation.ruleset_sync import EXPECTED_REQUIRED_CHECKS
except ModuleNotFoundError:
    from harness_helpers import extract_indented_block, strip_yaml_scalar
    import ruleset_sync
    from ruleset_sync import EXPECTED_REQUIRED_CHECKS

ROOT = Path(__file__).resolve().parents[2]
MERGIFY_CONFIG = ROOT / ".mergify.yml"
CHECK_WORKFLOW = ROOT / ".github" / "workflows" / "check.yml"
REPRO_WORKFLOW = ROOT / ".github" / "workflows" / "repro.yml"
BENCHER_WORKFLOW = ROOT / ".github" / "workflows" / "bencher.yml"
GITLEAKS_WORKFLOW = ROOT / ".github" / "workflows" / "gitleaks.yml"
PRIVACY_GUARD_WORKFLOW = ROOT / ".github" / "workflows" / "privacy-guard.yml"
RULESET_DRIFT_WORKFLOW = ROOT / ".github" / "workflows" / "ruleset-drift.yml"


def extract_mergify_conditions(text: str, section_name: str) -> list[str]:
    lines = text.splitlines()
    pattern = re.compile(rf"^(?P<indent>\s*){re.escape(section_name)}:\s*(?:#.*)?$")
    for idx, line in enumerate(lines):
        match = pattern.match(line)
        if not match:
            continue
        header_indent = len(match.group("indent"))
        block = extract_indented_block(lines, idx, header_indent)
        items: list[str] = []
        for item_line in block:
            stripped = item_line.strip()
            if not stripped or stripped.startswith("#"):
                continue
            if stripped.startswith("- "):
                items.append(strip_yaml_scalar(stripped[2:]))
        return items
    raise AssertionError(f"missing {section_name} section in .mergify.yml")


def extract_mergify_check_names(conditions: list[str]) -> list[str]:
    prefix = "check-success="
    return [cond[len(prefix) :] for cond in conditions if cond.startswith(prefix)]


def extract_workflow_job_ids(text: str) -> list[str]:
    lines = text.splitlines()
    jobs_idx = None
    for idx, line in enumerate(lines):
        if re.match(r"^jobs:\s*(?:#.*)?$", line):
            jobs_idx = idx
            break
    if jobs_idx is None:
        raise AssertionError("missing top-level jobs: section in workflow")

    jobs_block = extract_indented_block(lines, jobs_idx, 0)
    job_pattern = re.compile(r"^  (?P<job_id>[A-Za-z0-9_-]+):\s*(?:#.*)?$")
    job_ids: list[str] = []
    for line in jobs_block:
        match = job_pattern.match(line)
        if match:
            job_ids.append(match.group("job_id"))
    return job_ids


def extract_workflow_job_block(text: str, job_id: str) -> list[str]:
    lines = text.splitlines()
    jobs_idx = None
    for idx, line in enumerate(lines):
        if re.match(r"^jobs:\s*(?:#.*)?$", line):
            jobs_idx = idx
            break
    if jobs_idx is None:
        raise AssertionError("missing top-level jobs: section in workflow")

    jobs_block = extract_indented_block(lines, jobs_idx, 0)
    job_pattern = re.compile(rf"^(?P<indent> +){re.escape(job_id)}:\s*(?:#.*)?$")
    for idx, line in enumerate(jobs_block):
        match = job_pattern.match(line)
        if not match:
            continue
        indent = len(match.group("indent"))
        if indent != 2:
            continue
        return extract_indented_block(jobs_block, idx, indent)
    raise AssertionError(f"missing job {job_id!r} in workflow")


def extract_job_property(job_block: list[str], key: str) -> str | None:
    pattern = re.compile(rf"^    {re.escape(key)}:\s*(?P<value>.+?)\s*$")
    for line in job_block:
        match = pattern.match(line)
        if match:
            return strip_yaml_scalar(match.group("value"))
    return None


def extract_trigger_block(text: str, trigger_name: str) -> list[str]:
    lines = text.splitlines()
    on_idx = None
    for idx, line in enumerate(lines):
        if re.match(r"^on:\s*(?:#.*)?$", line):
            on_idx = idx
            break
    if on_idx is None:
        raise AssertionError("missing top-level on: section in workflow")

    on_block = extract_indented_block(lines, on_idx, 0)
    trigger_pattern = re.compile(
        rf"^(?P<indent> +){re.escape(trigger_name)}:\s*(?:#.*)?$"
    )
    for idx, line in enumerate(on_block):
        match = trigger_pattern.match(line)
        if not match:
            continue
        return extract_indented_block(on_block, idx, len(match.group("indent")))
    raise AssertionError(f"missing {trigger_name} trigger under on:")


def extract_pull_request_trigger_block(text: str) -> list[str]:
    return extract_trigger_block(text, "pull_request")


def extract_trigger_paths(trigger_block: list[str]) -> list[str]:
    inline_re = re.compile(r"^\s+paths:\s*\[(?P<items>[^\]]*)\]\s*(?:#.*)?$")
    block_re = re.compile(r"^(?P<indent>\s+)paths:\s*(?:#.*)?$")
    for idx, line in enumerate(trigger_block):
        inline_match = inline_re.match(line)
        if inline_match:
            return [
                strip_yaml_scalar(item)
                for item in inline_match.group("items").split(",")
                if item.strip()
            ]
        block_match = block_re.match(line)
        if block_match:
            paths_block = extract_indented_block(
                trigger_block, idx, len(block_match.group("indent"))
            )
            paths: list[str] = []
            for item_line in paths_block:
                stripped = item_line.strip()
                if stripped.startswith("- "):
                    paths.append(strip_yaml_scalar(stripped[2:]))
            return paths
    return []


def extract_trigger_branches(pr_block: list[str]) -> list[str]:
    inline_re = re.compile(r"^\s+branches:\s*\[(?P<items>[^\]]*)\]\s*(?:#.*)?$")
    block_re = re.compile(r"^(?P<indent>\s+)branches:\s*(?:#.*)?$")
    for idx, line in enumerate(pr_block):
        inline_match = inline_re.match(line)
        if inline_match:
            return [
                strip_yaml_scalar(item)
                for item in inline_match.group("items").split(",")
                if item.strip()
            ]
        block_match = block_re.match(line)
        if block_match:
            branches_block = extract_indented_block(
                pr_block, idx, len(block_match.group("indent"))
            )
            branches: list[str] = []
            for item_line in branches_block:
                stripped = item_line.strip()
                if stripped.startswith("- "):
                    branches.append(strip_yaml_scalar(stripped[2:]))
            return branches
    return []


def extract_trigger_types(pr_block: list[str]) -> list[str]:
    inline_re = re.compile(r"^\s+types:\s*\[(?P<items>[^\]]*)\]\s*(?:#.*)?$")
    block_re = re.compile(r"^(?P<indent>\s+)types:\s*(?:#.*)?$")
    for idx, line in enumerate(pr_block):
        inline_match = inline_re.match(line)
        if inline_match:
            return [
                strip_yaml_scalar(item)
                for item in inline_match.group("items").split(",")
                if item.strip()
            ]
        block_match = block_re.match(line)
        if block_match:
            types_block = extract_indented_block(
                pr_block, idx, len(block_match.group("indent"))
            )
            types: list[str] = []
            for item_line in types_block:
                stripped = item_line.strip()
                if stripped.startswith("- "):
                    types.append(strip_yaml_scalar(stripped[2:]))
            return types
    return []


def has_path_filters(pr_block: list[str]) -> bool:
    for line in pr_block:
        if re.match(r"^\s+paths(?:-ignore)?:\s*", line):
            return True
    return False


class RequiredChecksContractTest(unittest.TestCase):
    def test_mergify_requires_all_four_checks_on_main(self) -> None:
        mergify_text = MERGIFY_CONFIG.read_text(encoding="utf-8")
        queue_conditions = extract_mergify_conditions(mergify_text, "queue_conditions")
        merge_conditions = extract_mergify_conditions(mergify_text, "merge_conditions")

        self.assertIn("base=main", queue_conditions)
        self.assertEqual(
            extract_mergify_check_names(queue_conditions),
            list(EXPECTED_REQUIRED_CHECKS),
        )
        self.assertEqual(
            extract_mergify_check_names(merge_conditions),
            list(EXPECTED_REQUIRED_CHECKS),
        )

    def test_workflow_job_names_match_mergify(self) -> None:
        mergify_text = MERGIFY_CONFIG.read_text(encoding="utf-8")
        mergify_checks = set(
            extract_mergify_check_names(
                extract_mergify_conditions(mergify_text, "merge_conditions")
            )
        )

        check_text = CHECK_WORKFLOW.read_text(encoding="utf-8")
        gitleaks_text = GITLEAKS_WORKFLOW.read_text(encoding="utf-8")
        privacy_text = PRIVACY_GUARD_WORKFLOW.read_text(encoding="utf-8")

        workflow_job_names = {
            extract_job_property(extract_workflow_job_block(check_text, "linux"), "name"),
            extract_job_property(extract_workflow_job_block(check_text, "windows"), "name"),
            extract_job_property(extract_workflow_job_block(gitleaks_text, "gitleaks"), "name"),
            extract_job_property(
                extract_workflow_job_block(privacy_text, "privacy-guard"), "name"
            ),
        }

        self.assertEqual(workflow_job_names, set(EXPECTED_REQUIRED_CHECKS))
        self.assertEqual(workflow_job_names, mergify_checks)

    def test_security_workflows_run_unconditionally_on_pull_requests_to_main(self) -> None:
        security_workflows = (
            (GITLEAKS_WORKFLOW, "gitleaks", "Gitleaks secret scan"),
            (PRIVACY_GUARD_WORKFLOW, "privacy-guard", "Privacy & hygiene guard"),
        )

        for workflow_path, job_id, expected_name in security_workflows:
            with self.subTest(workflow=workflow_path.name):
                text = workflow_path.read_text(encoding="utf-8")
                pr_block = extract_pull_request_trigger_block(text)
                branches = extract_trigger_branches(pr_block)
                self.assertIn(
                    "main",
                    branches,
                    f"{workflow_path.name} pull_request trigger must target main",
                )
                self.assertFalse(
                    has_path_filters(pr_block),
                    f"{workflow_path.name} pull_request trigger must not use paths/paths-ignore filters",
                )

                job_block = extract_workflow_job_block(text, job_id)
                self.assertEqual(extract_job_property(job_block, "name"), expected_name)
                self.assertIsNone(
                    extract_job_property(job_block, "if"),
                    f"{workflow_path.name} job {job_id!r} must not have a job-level if condition",
                )

    def test_label_triggered_workflows_include_labeled_and_guard_jobs(self) -> None:
        check_text = CHECK_WORKFLOW.read_text(encoding="utf-8")
        check_pr_types = extract_trigger_types(extract_pull_request_trigger_block(check_text))
        self.assertIn("labeled", check_pr_types)
        check_labeled_guard = (
            "github.event_name != 'pull_request' || "
            "github.event.action != 'labeled' || "
            "(github.event.pull_request.draft == false && github.event.label.name == 'full-ci')"
        )
        scope_block = extract_workflow_job_block(check_text, "scope")
        self.assertEqual(
            extract_job_property(scope_block, "if"),
            check_labeled_guard,
            "check.yml job 'scope' must guard labeled events on 'full-ci' and non-draft PRs while remaining unconditional on non-labeled events",
        )
        macos_block = extract_workflow_job_block(check_text, "macos")
        self.assertEqual(
            extract_job_property(macos_block, "if"),
            f"always() && ({check_labeled_guard})",
            "check.yml non-required gate job 'macos' must skip unrelated and draft labeled events instead of failing on skipped scope",
        )
        for job_id, expected_check_name in (("linux", "check (linux)"), ("windows", "check (windows)")):
            job_block = extract_workflow_job_block(check_text, job_id)
            self.assertEqual(
                extract_job_property(job_block, "if"),
                "always()",
                f"check.yml job {job_id!r} must remain unconditional on labeled events so Mergify check-success never sees skipped",
            )
            job_text = "\n".join(job_block)
            self.assertIn("checks: read", job_text)
            self.assertIn("contents: read", job_text)
            for expected_env in (
                "EVENT_ACTION: ${{ github.event.action }}",
                "IS_DRAFT: ${{ github.event.pull_request.draft }}",
                "LABEL_NAME: ${{ github.event.label.name }}",
                "HEAD_SHA: ${{ github.event.pull_request.head.sha }}",
                "GH_REPO: ${{ github.repository }}",
                "GITHUB_TOKEN: ${{ github.token }}",
                "GITHUB_API_URL: ${{ github.api_url }}",
                "CURRENT_RUN_ID: ${{ github.run_id }}",
                f"CHECK_NAME: {expected_check_name}",
            ):
                self.assertIn(expected_env, job_text)

        opt_in_workflows = (
            (REPRO_WORKFLOW, "build", "run-repro"),
            (BENCHER_WORKFLOW, "bench", "run-bench"),
        )
        for workflow_path, job_id, label in opt_in_workflows:
            with self.subTest(workflow=workflow_path.name):
                text = workflow_path.read_text(encoding="utf-8")
                pr_types = extract_trigger_types(extract_pull_request_trigger_block(text))
                self.assertIn(
                    "labeled",
                    pr_types,
                    f"{workflow_path.name} pull_request.types must include labeled",
                )
                job_block = extract_workflow_job_block(text, job_id)
                expected_if = (
                    "github.event_name != 'pull_request' || "
                    "(github.event.pull_request.draft == false && "
                    f"((github.event.action == 'labeled' && github.event.label.name == '{label}') || "
                    f"(github.event.action != 'labeled' && contains(github.event.pull_request.labels.*.name, '{label}'))))"
                )
                self.assertEqual(
                    extract_job_property(job_block, "if"),
                    expected_if,
                    f"{workflow_path.name} job {job_id!r} must guard labeled events on {label!r} and non-draft PRs",
                )

    def test_gitleaks_workflow_scopes_pull_request_and_push_scans(self) -> None:
        text = GITLEAKS_WORKFLOW.read_text(encoding="utf-8")
        job_block = "\n".join(extract_workflow_job_block(text, "gitleaks"))

        self.assertIn("PR_BASE_SHA: ${{ github.event.pull_request.base.sha }}", job_block)
        self.assertIn("PR_HEAD_SHA: ${{ github.event.pull_request.head.sha }}", job_block)
        self.assertIn("PUSH_BEFORE_SHA: ${{ github.event.before }}", job_block)
        self.assertIn("PUSH_HEAD_SHA: ${{ github.sha }}", job_block)

        self.assertIn('if [ "${EVENT_NAME}" = "pull_request" ]; then', job_block)
        self.assertIn('args+=(--log-opts "${PR_BASE_SHA}..${PR_HEAD_SHA}")', job_block)

        self.assertIn('elif [ "${EVENT_NAME}" = "push" ]; then', job_block)
        self.assertIn("0000000000000000000000000000000000000000", job_block)
        self.assertIn('git cat-file -e "${PUSH_BEFORE_SHA}^{commit}"', job_block)
        self.assertIn('args+=(--log-opts "${PUSH_BEFORE_SHA}..${PUSH_HEAD_SHA}")', job_block)
        self.assertNotIn('EVENT_NAME}" = "workflow_dispatch"', job_block)

    def test_target_cache_jobs_use_daily_bucket_and_hash_unit_pruner(self) -> None:
        check_text = CHECK_WORKFLOW.read_text(encoding="utf-8")
        key_re = re.compile(r"^\s+key:\s*(?P<value>rust-target-.+?)\s*$")
        restore_re = re.compile(r"^\s+(?P<value>rust-target-.+?)\s*$")
        pruner_hash = "hashFiles('scripts/prune-target-cache.py', 'scripts/prune_target_cache_units.py')"
        manifest_hash = "hashFiles('Cargo.toml', 'crates/**/Cargo.toml')"
        bucket_expr = "${{ needs.scope.outputs.cache_bucket }}"

        scope_block = "\n".join(extract_workflow_job_block(check_text, "scope"))
        self.assertIn(
            "cache_bucket: ${{ steps.cache_bucket.outputs.date }}",
            scope_block,
            "scope job must expose cache_bucket output",
        )
        self.assertIn(
            "date -u +%Y-%m-%d",
            scope_block,
            "scope job must compute UTC YYYY-MM-DD cache bucket",
        )

        checked_jobs: set[str] = set()
        for job_id in extract_workflow_job_ids(check_text):
            job_block = extract_workflow_job_block(check_text, job_id)
            primary_keys = [
                strip_yaml_scalar(match.group("value"))
                for line in job_block
                if (match := key_re.match(line))
            ]
            has_cache_miss_save_gate = any(
                "steps.target_cache.outputs.cache-hit != 'true'" in line
                for line in job_block
            )
            if not primary_keys or not has_cache_miss_save_gate:
                continue

            checked_jobs.add(job_id)
            restore_entries: list[str] = []
            in_restore_keys = False
            restore_indent = 0
            for line in job_block:
                stripped = line.strip()
                if stripped.startswith("restore-keys:"):
                    in_restore_keys = True
                    restore_indent = len(line) - len(line.lstrip(" "))
                    continue
                if in_restore_keys:
                    if not stripped:
                        continue
                    indent = len(line) - len(line.lstrip(" "))
                    if indent <= restore_indent:
                        in_restore_keys = False
                        continue
                    if match := restore_re.match(line):
                        restore_entries.append(match.group("value"))

            self.assertTrue(
                restore_entries,
                f"{CHECK_WORKFLOW.name} job {job_id!r} must define rust-target-* restore-keys",
            )
            self.assertIn(
                pruner_hash,
                restore_entries[0],
                f"{CHECK_WORKFLOW.name} job {job_id!r} first restore-key must hash both pruner scripts: {restore_entries[0]}",
            )

            job_text = "\n".join(job_block)
            for key_value in primary_keys:
                with self.subTest(job_id=job_id):
                    self.assertNotIn(
                        "'crates/**/*.rs'",
                        key_value,
                        f"{CHECK_WORKFLOW.name} job {job_id!r} must not hash 'crates/**/*.rs' in its primary key: {key_value}",
                    )
                    self.assertIn(
                        bucket_expr,
                        key_value,
                        f"{CHECK_WORKFLOW.name} job {job_id!r} must include the shared UTC cache bucket in its primary key: {key_value}",
                    )
                    self.assertIn(
                        pruner_hash,
                        key_value,
                        f"{CHECK_WORKFLOW.name} job {job_id!r} must hash both pruner scripts in its primary key: {key_value}",
                    )
                    if job_id in {
                        "linux_secondary",
                        "windows_e5",
                        "windows_secondary_fault_build",
                        "windows_secondary_no_default_build",
                        "macos_secondary",
                    }:
                        self.assertIn(
                            "steps.lane_cache_key.outputs.source_hash",
                            key_value,
                            f"{CHECK_WORKFLOW.name} job {job_id!r} must scope its primary "
                            f"rust-target-* cache key to steps.lane_cache_key.outputs.source_hash: {key_value}",
                        )
                        self.assertIn(
                            "scripts/ci-scope-graph.py --repo-root . --lane-cache-hash",
                            job_text,
                            f"{CHECK_WORKFLOW.name} job {job_id!r} must compute lane_cache_key "
                            f"via scripts/ci-scope-graph.py --lane-cache-hash",
                        )
                    else:
                        self.assertIn(
                            manifest_hash,
                            key_value,
                            f"{CHECK_WORKFLOW.name} job {job_id!r} must hash Cargo manifests in its primary key: {key_value}",
                        )

        expected_jobs = {
            "linux_build",
            "linux_static",
            "linux_secondary",
            "windows_build",
            "windows_static",
            "windows_e5",
            "windows_secondary_fault_build",
            "windows_secondary_no_default_build",
            "macos_build",
            "macos_clippy",
            "macos_secondary",
        }
        self.assertTrue(
            expected_jobs.issubset(checked_jobs),
            f"expected all target-cache jobs {sorted(expected_jobs)} to be checked, "
            f"got {sorted(checked_jobs)}",
        )

        bencher_text = BENCHER_WORKFLOW.read_text(encoding="utf-8")
        self.assertGreaterEqual(
            bencher_text.count("'scripts/prune_target_cache_units.py'"),
            2,
            "bencher.yml push and pull_request path triggers must include scripts/prune_target_cache_units.py",
        )
        bench_block = extract_workflow_job_block(bencher_text, "bench")
        bench_keys = [
            strip_yaml_scalar(match.group("value"))
            for line in bench_block
            if (match := key_re.match(line))
        ]
        self.assertEqual(len(bench_keys), 1)
        self.assertIn(pruner_hash, bench_keys[0])
        bench_restores = [
            match.group("value")
            for line in bench_block
            if (match := restore_re.match(line)) and not line.strip().startswith("key:")
        ]
        self.assertTrue(bench_restores)
        self.assertIn(pruner_hash, bench_restores[0])

    def test_parsers_detect_filters_and_branch_styles(self) -> None:
        block_list_workflow = (
            "name: Demo\n"
            "on:\n"
            "  pull_request:\n"
            "    branches:\n"
            "      - 'main'\n"
            "    paths:\n"
            "      - 'crates/**'\n"
            "jobs:\n"
            "  demo:\n"
            "    name: Demo check\n"
            "    if: github.event.pull_request.draft == false\n"
        )
        pr_block = extract_pull_request_trigger_block(block_list_workflow)
        self.assertEqual(extract_trigger_branches(pr_block), ["main"])
        self.assertTrue(has_path_filters(pr_block))

        job_block = extract_workflow_job_block(block_list_workflow, "demo")
        self.assertEqual(extract_job_property(job_block, "name"), "Demo check")
        self.assertEqual(
            extract_job_property(job_block, "if"),
            "github.event.pull_request.draft == false",
        )


def _sample_compliant_ruleset() -> dict:
    return {
        "id": ruleset_sync.DEFAULT_RULESET_ID,
        "node_id": "RRS_example",
        "name": "main",
        "target": "branch",
        "source_type": "Repository",
        "source": ruleset_sync.DEFAULT_REPO,
        "enforcement": "active",
        "bypass_actors": [
            {
                "actor_id": 5,
                "actor_type": "RepositoryRole",
                "bypass_mode": "always",
            }
        ],
        "conditions": {
            "ref_name": {
                "include": ["~DEFAULT_BRANCH"],
                "exclude": [],
            }
        },
        "rules": [
            {"type": "deletion"},
            {"type": "non_fast_forward"},
            {
                "type": "required_status_checks",
                "parameters": {
                    "strict_required_status_checks_policy": False,
                    "do_not_enforce_on_create": False,
                    "required_status_checks": [
                        {
                            "context": name,
                            "integration_id": ruleset_sync.GITHUB_ACTIONS_INTEGRATION_ID,
                        }
                        for name in EXPECTED_REQUIRED_CHECKS
                    ],
                },
            },
        ],
        "_links": {"self": {"href": "https://api.github.com/repos/danielrwhitaker/ordinality/rulesets/29454572"}},
        "created_at": "2026-01-01T00:00:00Z",
        "updated_at": "2026-12-20T00:00:00Z",
    }


class RulesetSyncContractTest(unittest.TestCase):
    def test_compliant_ruleset_has_no_drift(self) -> None:
        ruleset = _sample_compliant_ruleset()
        self.assertEqual(ruleset_sync.find_ruleset_drift(ruleset), [])

    def test_drift_detected_when_strict_status_checks_policy_is_enabled(self) -> None:
        for bad_value in (True, None):
            with self.subTest(strict_policy=bad_value):
                drifted = _sample_compliant_ruleset()
                drifted["rules"][2]["parameters"][
                    "strict_required_status_checks_policy"
                ] = bad_value
                drift = ruleset_sync.find_ruleset_drift(drifted)
                joined = "\n".join(drift)
                self.assertIn("strict_required_status_checks_policy", joined)
                self.assertIn("expected False", joined)
                self.assertIn(f"got {bad_value!r}", joined)

        missing = _sample_compliant_ruleset()
        del missing["rules"][2]["parameters"]["strict_required_status_checks_policy"]
        drift = ruleset_sync.find_ruleset_drift(missing)
        joined = "\n".join(drift)
        self.assertIn("strict_required_status_checks_policy", joined)
        self.assertIn("expected False, got None", joined)

    def test_drift_detected_for_missing_checks_and_missing_integration_id(self) -> None:
        drifted = _sample_compliant_ruleset()
        drifted["rules"][2]["parameters"]["required_status_checks"] = [
            {"context": "check (linux)"},
            {"context": "check (windows)", "integration_id": None},
        ]

        drift = ruleset_sync.find_ruleset_drift(drifted)
        joined = "\n".join(drift)
        self.assertIn("check (linux)", joined)
        self.assertIn("check (windows)", joined)
        self.assertIn("integration_id=None", joined)
        self.assertIn("missing check 'Gitleaks secret scan'", joined)
        self.assertIn("missing check 'Privacy & hygiene guard'", joined)

    def test_drift_detected_for_wrong_integration_id_and_extra_checks(self) -> None:
        drifted = _sample_compliant_ruleset()
        drifted["rules"][2]["parameters"]["required_status_checks"][0]["integration_id"] = 99999
        drifted["rules"][2]["parameters"]["required_status_checks"].append(
            {"context": "CodeQL", "integration_id": 15368}
        )

        drift = ruleset_sync.find_ruleset_drift(drifted)
        joined = "\n".join(drift)
        self.assertIn("integration_id=99999", joined)
        self.assertIn("unexpected check 'CodeQL'", joined)

    def test_drift_detected_for_enforcement_target_and_non_check_rules(self) -> None:
        drifted = _sample_compliant_ruleset()
        drifted["enforcement"] = "evaluate"
        drifted["conditions"]["ref_name"]["include"] = ["refs/heads/release"]
        drifted["rules"] = [drifted["rules"][2]]

        drift = ruleset_sync.find_ruleset_drift(drifted)
        joined = "\n".join(drift)
        self.assertIn("enforcement", joined)
        self.assertIn("~DEFAULT_BRANCH", joined)
        self.assertIn("missing required rule type 'deletion'", joined)
        self.assertIn("missing required rule type 'non_fast_forward'", joined)

    def test_build_payload_updates_checks_and_preserves_non_check_rules(self) -> None:
        live = _sample_compliant_ruleset()
        live["enforcement"] = "evaluate"
        live["conditions"]["ref_name"]["include"] = ["refs/heads/main"]
        live["rules"] = [
            {"type": "deletion"},
            {"type": "non_fast_forward"},
            {"type": "required_linear_history"},
            {
                "type": "required_status_checks",
                "parameters": {
                    "strict_required_status_checks_policy": True,
                    "do_not_enforce_on_create": True,
                    "required_status_checks": [
                        {"context": "check (linux)"},
                        {"context": "check (windows)"},
                    ],
                },
            },
        ]

        payload = ruleset_sync.build_ruleset_update_payload(live)

        # Read-only response keys are omitted from PUT payload
        for readonly_key in ("id", "node_id", "source_type", "source", "_links", "created_at", "updated_at"):
            self.assertNotIn(readonly_key, payload)

        self.assertEqual(payload["name"], "main")
        self.assertEqual(payload["target"], "branch")
        self.assertEqual(payload["enforcement"], "active")
        self.assertEqual(payload["bypass_actors"], live["bypass_actors"])
        self.assertIn("~DEFAULT_BRANCH", payload["conditions"]["ref_name"]["include"])

        rule_types = [r["type"] for r in payload["rules"]]
        self.assertIn("deletion", rule_types)
        self.assertIn("non_fast_forward", rule_types)
        self.assertIn("required_linear_history", rule_types)

        status_rule = next(r for r in payload["rules"] if r["type"] == "required_status_checks")
        self.assertFalse(status_rule["parameters"]["strict_required_status_checks_policy"])
        self.assertTrue(status_rule["parameters"]["do_not_enforce_on_create"])
        self.assertEqual(
            status_rule["parameters"]["required_status_checks"],
            [
                {"context": "check (linux)", "integration_id": 15368},
                {"context": "check (windows)", "integration_id": 15368},
                {"context": "Gitleaks secret scan", "integration_id": 15368},
                {"context": "Privacy & hygiene guard", "integration_id": 15368},
            ],
        )
        # Resulting payload satisfies drift check
        self.assertEqual(ruleset_sync.find_ruleset_drift(payload), [])

    def test_build_payload_creates_loose_status_checks_rule_when_missing(self) -> None:
        live = _sample_compliant_ruleset()
        live["rules"] = [
            {"type": "deletion"},
            {"type": "non_fast_forward"},
        ]
        payload = ruleset_sync.build_ruleset_update_payload(live)
        status_rule = next(
            r for r in payload["rules"] if r["type"] == "required_status_checks"
        )
        self.assertIs(
            status_rule["parameters"]["strict_required_status_checks_policy"], False
        )
        self.assertEqual(ruleset_sync.find_ruleset_drift(payload), [])

    def test_cli_verify_fails_clearly_when_required_token_env_missing(self) -> None:
        stderr = io.StringIO()
        with mock.patch.dict(os.environ, {}, clear=True):
            with redirect_stderr(stderr):
                exit_code = ruleset_sync.main(
                    ["--verify", "--token-env", "RULESET_AUDIT_TOKEN"]
                )

        self.assertEqual(exit_code, 1)
        output = stderr.getvalue()
        self.assertIn("RULESET_AUDIT_TOKEN", output)
        self.assertIn("administration: read", output)

    def test_cli_verify_reports_drift_and_repair_command(self) -> None:
        drifted = _sample_compliant_ruleset()
        drifted["rules"][2]["parameters"]["strict_required_status_checks_policy"] = True
        drifted["rules"][2]["parameters"]["required_status_checks"] = [
            {"context": "check (linux)"},
            {"context": "check (windows)"},
        ]
        stderr = io.StringIO()
        with (
            mock.patch.dict(os.environ, {"RULESET_AUDIT_TOKEN": "test-token"}, clear=True),
            mock.patch.object(ruleset_sync, "github_ruleset_request", return_value=drifted),
            redirect_stderr(stderr),
        ):
            exit_code = ruleset_sync.main(
                ["--verify", "--token-env", "RULESET_AUDIT_TOKEN"]
            )

        self.assertEqual(exit_code, 1)
        output = stderr.getvalue()
        self.assertIn("strict_required_status_checks_policy", output)
        self.assertIn("Expected strict_required_status_checks_policy: False", output)
        self.assertIn("Gitleaks secret scan", output)
        self.assertIn("Privacy & hygiene guard", output)
        self.assertIn("python3 scripts/automation/ruleset_sync.py --apply", output)

    def test_cli_verify_passes_for_compliant_ruleset(self) -> None:
        compliant = _sample_compliant_ruleset()
        stdout = io.StringIO()
        with (
            mock.patch.dict(os.environ, {"RULESET_AUDIT_TOKEN": "test-token"}, clear=True),
            mock.patch.object(ruleset_sync, "github_ruleset_request", return_value=compliant),
            redirect_stdout(stdout),
        ):
            exit_code = ruleset_sync.main(
                ["--verify", "--token-env", "RULESET_AUDIT_TOKEN"]
            )

        self.assertEqual(exit_code, 0)
        self.assertIn("matches contract", stdout.getvalue())
        self.assertIn("strict_required_status_checks_policy=False", stdout.getvalue())

    def test_cli_apply_sends_put_payload_and_verifies_result(self) -> None:
        drifted = _sample_compliant_ruleset()
        drifted["rules"][2]["parameters"]["strict_required_status_checks_policy"] = True
        drifted["rules"][2]["parameters"]["required_status_checks"] = [
            {"context": "check (linux)"},
            {"context": "check (windows)"},
        ]
        updated = _sample_compliant_ruleset()
        captured_calls: list[tuple[str, dict | None]] = []

        def fake_request(method, **kwargs):
            captured_calls.append((method, kwargs.get("payload")))
            return drifted if method == "GET" else updated

        stdout = io.StringIO()
        with (
            mock.patch.dict(os.environ, {"GH_TOKEN": "write-token"}, clear=True),
            mock.patch.object(ruleset_sync, "github_ruleset_request", side_effect=fake_request),
            redirect_stdout(stdout),
        ):
            exit_code = ruleset_sync.main(["--apply"])

        self.assertEqual(exit_code, 0)
        self.assertEqual([method for method, _ in captured_calls], ["GET", "PUT"])
        put_payload = captured_calls[1][1]
        self.assertIsNotNone(put_payload)
        self.assertEqual(ruleset_sync.find_ruleset_drift(put_payload), [])
        self.assertIn("strict_required_status_checks_policy=False", stdout.getvalue())

    def test_check_gate_jobs_preserve_prior_status_on_unrelated_labeled_events(self) -> None:
        check_text = CHECK_WORKFLOW.read_text(encoding="utf-8")

        def extract_gate_script(job_id: str, step_name: str) -> str:
            job_text = "\n".join(extract_workflow_job_block(check_text, job_id))
            match = re.search(
                rf"^      - name: {re.escape(step_name)}\n.*?^        run: \|\n(.*?)(?=^      - |\Z)",
                job_text,
                flags=re.MULTILINE | re.DOTALL,
            )
            self.assertIsNotNone(match, f"missing gate step {step_name!r} in {job_id}")
            assert match is not None
            return "\n".join(
                line[10:] if line.startswith(" " * 10) else line
                for line in match.group(1).splitlines()
            )

        state: dict[str, object] = {"status": 200, "check_runs": [], "requests": []}

        class Handler(http.server.BaseHTTPRequestHandler):
            def do_GET(self) -> None:
                reqs = state["requests"]
                assert isinstance(reqs, list)
                reqs.append((self.path, self.headers.get("Authorization")))
                status = int(state["status"])  # type: ignore[arg-type]
                body = json.dumps({"check_runs": state["check_runs"]}).encode("utf-8")
                self.send_response(status)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def log_message(self, format: str, *args: object) -> None:
                return

        server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            api_url = f"http://127.0.0.1:{server.server_port}"
            gate_specs = (
                ("linux", "Require Linux checks to pass", "check (linux)"),
                ("windows", "Require Windows checks to pass", "check (windows)"),
            )
            for job_id, step_name, check_name in gate_specs:
                script = extract_gate_script(job_id, step_name)
                base_env = {
                    "PATH": os.environ.get("PATH", ""),
                    "EVENT_NAME": "pull_request",
                    "EVENT_ACTION": "labeled",
                    "IS_DRAFT": "false",
                    "LABEL_NAME": "queued",
                    "HEAD_SHA": "deadbeef1234",
                    "GH_REPO": "Ordinality-Labs/ordinality",
                    "GITHUB_TOKEN": "test-token",
                    "GITHUB_API_URL": api_url,
                    "CURRENT_RUN_ID": "9999",
                    "CHECK_NAME": check_name,
                    "SCOPE_RESULT": "skipped",
                }
                def _cr(
                    cid: int,
                    conclusion: str | None,
                    completed_at: str | None,
                    run_id: int = 8888,
                    status: str = "completed",
                    app_id: int = 15368,
                ) -> dict[str, object]:
                    return {
                        "id": cid, "name": check_name, "status": status, "conclusion": conclusion,
                        "completed_at": completed_at,
                        "details_url": f"https://github.com/Ordinality-Labs/ordinality/actions/runs/{run_id}/job/{cid}",
                        "app": {"id": app_id},
                    }

                cases = (
                    ("prior_success_preserved", base_env, 200, [
                        _cr(101, "success", "2026-12-26T15:04:00Z"),
                        _cr(102, None, None, run_id=9999, status="in_progress"),
                    ], 0, True),
                    ("prior_skipped_ignored_in_favor_of_earlier_success", base_env, 200, [
                        _cr(101, "success", "2026-12-26T15:04:00Z"),
                        _cr(102, "skipped", "2026-12-26T15:05:00Z", run_id=8889),
                    ], 0, True),
                    ("prior_failure_fails_closed", {**base_env, "LABEL_NAME": "hold"}, 200, [
                        _cr(103, "failure", "2026-12-26T15:04:00Z"),
                    ], 1, True),
                    ("spoofed_non_gha_app_ignored", base_env, 200, [
                        _cr(104, "failure", "2026-12-26T15:04:00Z"),
                        _cr(105, "success", "2026-12-26T15:05:00Z", app_id=99999),
                    ], 1, True),
                    ("only_current_run_fails_closed", base_env, 200, [
                        _cr(106, None, None, run_id=9999, status="in_progress"),
                    ], 1, True),
                    ("api_error_fails_closed", base_env, 500, [], 1, True),
                    ("draft_labeled_skips_without_api_call", {**base_env, "IS_DRAFT": "true", "LABEL_NAME": "full-ci"}, 200, [], 0, False),
                )
                for case_name, env, status, check_runs, expected_rc, expect_api in cases:
                    with self.subTest(job=job_id, case=case_name):
                        state["status"] = status
                        state["check_runs"] = check_runs
                        state["requests"] = []
                        proc = subprocess.run(
                            ["bash", "-c", script],
                            env=env,
                            capture_output=True,
                            text=True,
                            check=False,
                        )
                        self.assertEqual(
                            proc.returncode,
                            expected_rc,
                            f"{job_id}/{case_name}: stdout={proc.stdout!r} stderr={proc.stderr!r}",
                        )
                        reqs = state["requests"]
                        assert isinstance(reqs, list)
                        if expect_api:
                            self.assertEqual(len(reqs), 1)
                            req_path, auth_header = reqs[0]
                            self.assertEqual(auth_header, "Bearer test-token")
                            parsed = urllib.parse.urlsplit(req_path)
                            self.assertEqual(
                                parsed.path,
                                "/repos/Ordinality-Labs/ordinality/commits/deadbeef1234/check-runs",
                            )
                            qs = urllib.parse.parse_qs(parsed.query)
                            self.assertEqual(qs.get("check_name"), [check_name])
                            self.assertEqual(qs.get("filter"), ["all"])
                        else:
                            self.assertEqual(reqs, [])
        finally:
            server.shutdown()
            server.server_close()

    def test_ruleset_drift_workflow_is_read_only_and_uses_audit_token(self) -> None:
        text = RULESET_DRIFT_WORKFLOW.read_text(encoding="utf-8")
        push_block = extract_trigger_block(text, "push")
        self.assertEqual(extract_trigger_branches(push_block), ["main"])
        self.assertEqual(
            extract_trigger_paths(push_block),
            [
                "scripts/automation/ruleset_sync.py",
                ".github/workflows/ruleset-drift.yml",
                ".mergify.yml",
                ".github/workflows/check.yml",
                ".github/workflows/gitleaks.yml",
                ".github/workflows/privacy-guard.yml",
            ],
        )
        self.assertIn("schedule:", text)
        self.assertIn("workflow_dispatch:", text)
        self.assertIn("contents: read", text)
        self.assertNotIn("administration: write", text)
        self.assertNotIn("--apply", text)
        self.assertIn("secrets.RULESET_AUDIT_TOKEN", text)
        self.assertIn(
            "python3 scripts/automation/ruleset_sync.py --verify --token-env RULESET_AUDIT_TOKEN",
            text,
        )


if __name__ == "__main__":
    unittest.main()
