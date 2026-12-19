import re
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
MERGIFY_CONFIG = ROOT / ".mergify.yml"
CHECK_WORKFLOW = ROOT / ".github" / "workflows" / "check.yml"
GITLEAKS_WORKFLOW = ROOT / ".github" / "workflows" / "gitleaks.yml"
PRIVACY_GUARD_WORKFLOW = ROOT / ".github" / "workflows" / "privacy-guard.yml"

EXPECTED_REQUIRED_CHECKS = (
    "check (linux)",
    "check (windows)",
    "Gitleaks secret scan",
    "Privacy & hygiene guard",
)


def strip_yaml_scalar(raw: str) -> str:
    value = raw.strip()
    if len(value) >= 2 and value[0] == value[-1] and value[0] in ("'", '"'):
        return value[1:-1]
    if " #" in value:
        value = value.split(" #", 1)[0].rstrip()
    return value


def extract_indented_block(lines: list[str], header_index: int, header_indent: int) -> list[str]:
    block: list[str] = []
    for line in lines[header_index + 1 :]:
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            block.append(line)
            continue
        indent = len(line) - len(line.lstrip(" "))
        if indent <= header_indent:
            break
        block.append(line)
    return block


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


def extract_pull_request_trigger_block(text: str) -> list[str]:
    lines = text.splitlines()
    on_idx = None
    for idx, line in enumerate(lines):
        if re.match(r"^on:\s*(?:#.*)?$", line):
            on_idx = idx
            break
    if on_idx is None:
        raise AssertionError("missing top-level on: section in workflow")

    on_block = extract_indented_block(lines, on_idx, 0)
    pr_pattern = re.compile(r"^(?P<indent> +)pull_request:\s*(?:#.*)?$")
    for idx, line in enumerate(on_block):
        match = pr_pattern.match(line)
        if not match:
            continue
        return extract_indented_block(on_block, idx, len(match.group("indent")))
    raise AssertionError("missing pull_request trigger under on:")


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


if __name__ == "__main__":
    unittest.main()
