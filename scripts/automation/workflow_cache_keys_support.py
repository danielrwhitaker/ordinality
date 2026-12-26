import re
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
EXPECTED_ACTIONS_CACHE_SHA = "55cc8345863c7cc4c66a329aec7e433d2d1c52a9"
EXPECTED_ACTIONS_CACHE_VERSION = "v6.1.0"


def assert_mtime_restore_contract(test_case: unittest.TestCase) -> None:
    """Verify mtime restore steps are gated on cache-matched-key and use cmd on Windows."""
    check_text = (ROOT / ".github" / "workflows" / "check.yml").read_text(encoding="utf-8")
    windows_jobs = {
        "windows_build", "windows_static", "windows_e5", "windows_pr_core_build",
        "windows_secondary_fault_build", "windows_secondary_no_default_build",
    }
    target_cache_jobs = (
        "linux_build",
        "linux_static",
        "linux_secondary",
        "linux_verify_proof_action",
        "windows_build",
        "windows_static",
        "windows_e5",
        "windows_pr_core_build",
        "windows_secondary_fault_build",
        "windows_secondary_no_default_build",
        "macos_build",
        "macos_clippy",
        "macos_secondary",
    )
    for job_name in target_cache_jobs:
        with test_case.subTest(workflow="check.yml", job=job_name):
            match = re.search(
                rf"^  {re.escape(job_name)}:\n(.*?)(?=^  [A-Za-z0-9_-]+:\n|\Z)",
                check_text,
                flags=re.MULTILINE | re.DOTALL,
            )
            test_case.assertIsNotNone(match, f"missing job {job_name} in check.yml")
            assert match is not None
            step_match = re.search(
                r"^      - name: Restore source mtimes from target cache\n((?:        [^\n]*\n)+)",
                match.group(1),
                flags=re.MULTILINE,
            )
            test_case.assertIsNotNone(step_match, f"missing mtime restore step in {job_name}")
            assert step_match is not None
            step_body = step_match.group(1)
            expected_mtime_if = (
                "if: runner.environment == 'github-hosted' && steps.target_cache.outputs.cache-matched-key != ''"
            )
            if job_name == "linux_static":
                expected_mtime_if = (
                    "if: needs.scope.outputs.linux_rust == 'true' && runner.environment == 'github-hosted' && steps.target_cache.outputs.cache-matched-key != ''"
                )
            test_case.assertIn(expected_mtime_if, step_body)
            if job_name in windows_jobs:
                test_case.assertIn("shell: cmd", step_body)
                test_case.assertNotIn("shell: pwsh", step_body)
                test_case.assertIn(
                    "run: python scripts/prune-target-cache.py --restore-mtimes --target target",
                    step_body,
                )
            else:
                test_case.assertIn(
                    "run: python3 scripts/prune-target-cache.py --restore-mtimes --target target",
                    step_body,
                )

    bencher_text = (ROOT / ".github" / "workflows" / "bencher.yml").read_text(encoding="utf-8")
    bencher_step = re.search(
        r"^      - name: Restore source mtimes from target cache\n((?:        [^\n]*\n)+)",
        bencher_text,
        flags=re.MULTILINE,
    )
    test_case.assertIsNotNone(bencher_step, "missing mtime restore step in bencher.yml")
    assert bencher_step is not None
    test_case.assertIn(
        "if: steps.target_cache.outputs.cache-matched-key != ''",
        bencher_step.group(1),
    )
    test_case.assertIn(
        "run: python3 scripts/prune-target-cache.py --restore-mtimes --target target",
        bencher_step.group(1),
    )


def assert_secondary_jobs_restore_cargo_nextest_cache(
    test_case: unittest.TestCase,
) -> None:
    check_path = ROOT / ".github" / "workflows" / "check.yml"
    workflow_text = check_path.read_text(encoding="utf-8")
    expected_restore_step = (
        "      - name: Restore cargo-nextest cache\n"
        "        if: runner.environment == 'github-hosted'\n"
        f"        uses: actions/cache/restore@{EXPECTED_ACTIONS_CACHE_SHA} # {EXPECTED_ACTIONS_CACHE_VERSION}\n"
        "        with:\n"
        "          path: ~/.cargo/bin/cargo-nextest*\n"
        "          key: cargo-nextest-${{ runner.os }}-${{ runner.arch }}-0.9.152\n"
        "      - name: Check preinstalled cargo-nextest\n"
    )
    for job_name in (
        "linux_secondary", "windows_e5", "windows_secondary_fault_build", "windows_secondary_no_default_build",
    ):
        with test_case.subTest(nextest_restore_job=job_name):
            match = re.search(
                rf"^  {re.escape(job_name)}:\n(.*?)(?=^  [A-Za-z0-9_-]+:\n|\Z)",
                workflow_text,
                flags=re.MULTILINE | re.DOTALL,
            )
            test_case.assertIsNotNone(match, f"missing job {job_name} in check.yml")
            assert match is not None
            body = match.group(1)
            test_case.assertIn(expected_restore_step, body)
            test_case.assertNotIn("- name: Cache cargo-nextest", body)


def assert_macos_job_caches_cargo_nextest_dual_paths_main_only(
    test_case: unittest.TestCase,
) -> None:
    check_path = ROOT / ".github" / "workflows" / "check.yml"
    workflow_text = check_path.read_text(encoding="utf-8")
    match = re.search(
        r"^  macos_build:\n(.*?)(?=^  [A-Za-z0-9_-]+:\n|\Z)",
        workflow_text,
        flags=re.MULTILINE | re.DOTALL,
    )
    test_case.assertIsNotNone(match, "missing job macos_build in check.yml")
    assert match is not None
    body = match.group(1)

    expected_block = (
        "      - name: Restore cargo-nextest cache\n"
        "        id: nextest_cache\n"
        "        if: runner.environment == 'github-hosted'\n"
        f"        uses: actions/cache/restore@{EXPECTED_ACTIONS_CACHE_SHA} # {EXPECTED_ACTIONS_CACHE_VERSION}\n"
        "        with:\n"
        "          path: |\n"
        "            ~/.cargo/bin/cargo-nextest*\n"
        "            ~/.install-action/bin/cargo-nextest*\n"
        "          key: cargo-nextest-${{ runner.os }}-${{ runner.arch }}-0.9.152\n"
        "      - name: Check preinstalled cargo-nextest\n"
        "        id: preinstalled\n"
        "        run: |\n"
        '          for candidate_dir in "$HOME/.cargo/bin" "$HOME/.install-action/bin"; do\n'
        '            if [[ -x "$candidate_dir/cargo-nextest" ]]; then\n'
        '              export PATH="$candidate_dir:$PATH"\n'
        '              echo "$candidate_dir" >> "$GITHUB_PATH"\n'
        "              break\n"
        "            fi\n"
        "          done\n"
        '          if [[ "$(cargo nextest --version 2>/dev/null)" == "cargo-nextest 0.9.152"* ]]; then\n'
        '            echo "nextest=true" >> "$GITHUB_OUTPUT"\n'
        "          fi\n"
        "      - name: Install cargo-nextest\n"
        "        if: steps.preinstalled.outputs.nextest != 'true'\n"
        "        uses: taiki-e/install-action@8ec25d6ca4de8cb6c8261af8377a9b9bab4fa112 # v2\n"
        "        with:\n"
        "          tool: nextest@0.9.152\n"
        "      - name: Save cargo-nextest cache\n"
        "        if: runner.environment == 'github-hosted' && github.event_name == 'push' && github.ref == 'refs/heads/main' && steps.nextest_cache.outputs.cache-hit != 'true'\n"
        f"        uses: actions/cache/save@{EXPECTED_ACTIONS_CACHE_SHA} # {EXPECTED_ACTIONS_CACHE_VERSION}\n"
        "        continue-on-error: true\n"
        "        with:\n"
        "          path: |\n"
        "            ~/.cargo/bin/cargo-nextest*\n"
        "            ~/.install-action/bin/cargo-nextest*\n"
        "          key: ${{ steps.nextest_cache.outputs.cache-primary-key }}\n"
    )
    test_case.assertIn(expected_block, body)
    test_case.assertNotIn("- name: Cache cargo-nextest", body)
