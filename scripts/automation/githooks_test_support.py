"""Shared filesystem, git, and hook-template helpers for test_githooks.py."""

from __future__ import annotations

import atexit
import os
import shutil
import sys
import tempfile
from pathlib import Path

try:
    from scripts.automation.harness_helpers import (
        git,
        write_executable as _write_executable,
        write_text,
    )
except ModuleNotFoundError:
    from harness_helpers import (
        git,
        write_executable as _write_executable,
        write_text,
    )

ROOT = Path(__file__).resolve().parents[2]
_TEMPLATE_CACHE: tuple[tempfile.TemporaryDirectory[str], Path, str, Path, str] | None = None
_TEMPLATE_CACHE_PID: int | None = None
_CLEANUP_REGISTERED_PID: int | None = None


def cleanup_template_cache() -> None:
    global _TEMPLATE_CACHE, _TEMPLATE_CACHE_PID
    cache = _TEMPLATE_CACHE
    if cache is None or _TEMPLATE_CACHE_PID != os.getpid():
        return
    _TEMPLATE_CACHE = None
    _TEMPLATE_CACHE_PID = None
    try:
        cache[0].cleanup()
    except FileNotFoundError:
        pass
    except OSError:
        shutil.rmtree(cache[0].name, ignore_errors=True)


def get_template_fixture(
    noreply_email: str,
    pinned_sha: str,
) -> tuple[tempfile.TemporaryDirectory[str], Path, str, Path, str]:
    global _TEMPLATE_CACHE, _TEMPLATE_CACHE_PID, _CLEANUP_REGISTERED_PID
    pid = os.getpid()
    if (
        _TEMPLATE_CACHE is not None
        and _TEMPLATE_CACHE_PID == pid
        and _TEMPLATE_CACHE[1].exists()
        and _TEMPLATE_CACHE[3].exists()
    ):
        return _TEMPLATE_CACHE

    template_tmp = tempfile.TemporaryDirectory()
    template_root = Path(template_tmp.name)

    rename_repo = template_root / "rename_repo"
    rename_repo.mkdir()
    git(rename_repo, "init")
    git(rename_repo, "symbolic-ref", "HEAD", "refs/heads/main")
    git(rename_repo, "config", "user.name", "Hook Test")
    git(rename_repo, "config", "user.email", noreply_email)
    git(rename_repo, "config", "commit.gpgsign", "false")
    git(rename_repo, "config", "diff.renames", "true")
    with open(rename_repo / "deny.toml", "w", encoding="utf-8", newline="\n") as handle:
        handle.write("[graph]\nall-features = true\n")
    git(rename_repo, "add", "deny.toml")
    git(rename_repo, "commit", "-m", "initial policy")
    rename_old_sha = git(rename_repo, "rev-parse", "HEAD")
    (rename_repo / "docs").mkdir()
    git(rename_repo, "mv", "deny.toml", "docs/deny.md")

    hook_repo = template_root / "hook_repo"
    hook_repo.mkdir()
    git(hook_repo, "init")
    git(hook_repo, "symbolic-ref", "HEAD", "refs/heads/main")
    git(hook_repo, "config", "user.name", "Hook Test")
    git(hook_repo, "config", "user.email", noreply_email)
    git(hook_repo, "config", "commit.gpgsign", "false")
    copy_hook_support_into(hook_repo)
    write_text(
        hook_repo / ".github" / "workflows" / "sample.yml",
        f"name: sample\njobs:\n  t:\n    steps:\n      - uses: actions/checkout@{pinned_sha}\n",
    )
    write_text(
        hook_repo / "scripts" / "automation" / "test_sample.py",
        "import unittest\n\n\nclass SampleTest(unittest.TestCase):\n    def test_ok(self):\n        self.assertTrue(True)\n",
    )
    write_executable(
        hook_repo / "scripts" / "check.sh",
        "#!/usr/bin/env bash\n"
        "if [ -n \"${GIT_DIR:-}\" ] || [ -n \"${GIT_WORK_TREE:-}\" ] || [ -n \"${GIT_INDEX_FILE:-}\" ]; then\n"
        "  printf 'git environment leaked\\n' >&2\n"
        "  exit 99\n"
        "fi\n"
        "printf 'ran\\n' >> \"$HOOK_TEST_CHECK_LOG\"\n",
    )
    git(hook_repo, "add", ".")
    git(hook_repo, "commit", "-m", "initial")
    hook_head_sha = git(hook_repo, "rev-parse", "HEAD")

    _TEMPLATE_CACHE = (template_tmp, rename_repo, rename_old_sha, hook_repo, hook_head_sha)
    _TEMPLATE_CACHE_PID = pid
    if _CLEANUP_REGISTERED_PID != pid:
        atexit.register(cleanup_template_cache)
        _CLEANUP_REGISTERED_PID = pid
    return _TEMPLATE_CACHE


def write_executable(path: Path, content: str) -> None:
    _write_executable(path, content, win_cmd_shim=True)


def link_tool(found: str, target: Path) -> None:
    if target.exists():
        return
    if os.name == "nt":
        write_executable(target, f'#!/bin/sh\nexec "{shell_path(found)}" "$@"\n')
    else:
        os.symlink(found, target)


def shell_path(path: Path | str) -> str:
    return str(path).replace("\\", "/")


def copy_hook_support_into(
    repo: Path,
    *,
    real_privacy_guard: bool = False,
    real_naming_guard: bool = False,
    real_action_pins: bool = False,
    real_automation_runner: bool = False,
    real_m8_lab: bool = False,
) -> None:
    for relative in (
        ".githooks/pre-commit",
        ".githooks/pre-push",
        "scripts/ci-scope.sh",
        "scripts/cargo-env.sh",
    ):
        source = ROOT / relative
        target = repo / relative
        target.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(source, target)

    if real_privacy_guard or real_naming_guard:
        guard_git_target = repo / "scripts" / "guard_git.py"
        guard_git_target.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(ROOT / "scripts" / "guard_git.py", guard_git_target)

    for relative, use_real in (
        ("scripts/privacy-guard.py", real_privacy_guard),
        ("scripts/naming-guard.py", real_naming_guard),
        ("scripts/check-action-pins.py", real_action_pins),
        ("scripts/automation/run_tests.py", real_automation_runner),
        ("scripts/check-cli-docs-coverage.py", False),
        ("docs/prototypes/prototype_audit.py", False),
    ):
        target = repo / relative
        if use_real:
            target.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(ROOT / relative, target)
            impl_name = Path(relative).stem.replace("-", "_") + ".py"
            impl_source = (ROOT / relative).with_name(impl_name)
            if impl_source != (ROOT / relative) and impl_source.is_file():
                shutil.copy2(impl_source, target.with_name(impl_name))
        else:
            write_text(target, "# no-op test stub\n")

    write_text(
        repo / "scripts" / "test_doc_honesty.py",
        "import unittest\n\n\nclass StubDocHonestyTest(unittest.TestCase):\n    def test_ok(self):\n        self.assertTrue(True)\n",
    )

    write_text(repo / "scripts" / "m8_lab" / ".gitkeep", "")
    if real_m8_lab:
        write_text(
            repo / "scripts" / "m8_lab" / "test_sample.py",
            "import unittest\n\n\nclass SampleM8LabTest(unittest.TestCase):\n    def test_ok(self):\n        self.assertEqual(1 + 1, 2)\n",
        )


def cargo_stub_script(
    *,
    log_env: str = "HOOK_TEST_CARGO_LOG",
    check_git_env: bool = False,
    real_cargo_metadata: str | None = None,
    nextest_ok: bool = False,
) -> str:
    lines = ["#!/usr/bin/env bash" if real_cargo_metadata else "#!/bin/sh"]
    if check_git_env:
        lines.extend(
            [
                'if [ -n "${GIT_DIR:-}" ] || [ -n "${GIT_WORK_TREE:-}" ] || [ -n "${GIT_INDEX_FILE:-}" ]; then',
                "  printf 'git environment leaked into cargo\\n' >&2",
                "  exit 98",
                "fi",
            ]
        )
    if real_cargo_metadata:
        lines.extend(
            [
                'if [ "${1:-}" = "metadata" ]; then',
                f'  exec "{shell_path(real_cargo_metadata)}" "$@"',
                "fi",
            ]
        )
    lines.extend(
        [
            f'printf \'%s\\n\' "$*" >> "${log_env}"',
            'if [ "${1:-}" = "build" ]; then',
            '  case " $* " in',
            "    *' pqvcs-build-firewall '*)",
            '      _tdir="${CARGO_TARGET_DIR:-target}/debug"',
            '      mkdir -p "$_tdir"',
            f'      printf \'#!/bin/sh\\nprintf "firewall %%s\\\\n" "$*" >> "${log_env}"\\nexit 0\\n\' > "$_tdir/pqvcs-build-firewall"',
            '      chmod 755 "$_tdir/pqvcs-build-firewall"',
            '      cp "$_tdir/pqvcs-build-firewall" "$_tdir/pqvcs-build-firewall.exe" 2>/dev/null || true',
            "      ;;",
            "  esac",
            "fi",
        ]
    )
    if nextest_ok:
        lines.extend(['if [ "${1:-}" = "nextest" ]; then', "  printf '1 passed\\n'", "fi"])
    lines.append("exit 0")
    return "\n".join(lines) + "\n"


def assert_shared_deps_metadata(test_case, log_text: str, expected_prefix: str) -> None:
    lines = [line.strip() for line in log_text.splitlines() if line.strip()]
    metadata_lines = [line for line in lines if line.startswith("metadata ")]
    test_case.assertEqual(len(metadata_lines), 1, f"expected 1 cargo metadata call, got: {lines}")
    test_case.assertIn("--locked --format-version 1 --all-features", metadata_lines[0])

    fw_run_lines = [line for line in lines if "run -q --locked -p pqvcs-build-firewall" in line]
    fw_bin_lines = [line for line in lines if line.startswith("firewall ")]
    if fw_bin_lines:
        fw_build_lines = [
            line for line in lines
            if line.startswith("build ") and "pqvcs-build-firewall" in line
        ]
        test_case.assertEqual(len(fw_build_lines), 1, f"expected 1 firewall build call, got: {lines}")
        test_case.assertEqual(len(fw_bin_lines), 1, f"expected 1 direct firewall call, got: {lines}")
        fw_tokens = fw_bin_lines[0].split()
    else:
        test_case.assertEqual(len(fw_run_lines), 1, f"expected 1 firewall call, got: {lines}")
        fw_tokens = fw_run_lines[0].split()
    test_case.assertIn("--metadata-path", fw_tokens, fw_tokens)
    fw_meta = fw_tokens[fw_tokens.index("--metadata-path") + 1]

    deny_lines = [line for line in lines if line.startswith("deny ")]
    test_case.assertEqual(len(deny_lines), 1, f"expected 1 cargo deny call, got: {lines}")
    test_case.assertIn("--locked --all-features check", deny_lines[0])
    deny_tokens = deny_lines[0].split()
    test_case.assertIn("--metadata-path", deny_tokens, deny_lines[0])
    deny_meta = deny_tokens[deny_tokens.index("--metadata-path") + 1]

    test_case.assertEqual(fw_meta, deny_meta, f"firewall and deny must share metadata path: {lines}")
    test_case.assertIn(expected_prefix, Path(fw_meta).name)
    test_case.assertFalse(Path(fw_meta).exists(), f"temporary metadata file was not cleaned up: {fw_meta}")
