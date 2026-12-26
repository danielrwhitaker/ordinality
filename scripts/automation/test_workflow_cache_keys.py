import re
import unittest
from dataclasses import dataclass
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
SCAN_DIRS = (
    ROOT / ".github" / "workflows",
    ROOT / ".github" / "actions",
    ROOT / "actions",
)

CANONICAL_PACKED_REGISTRY_KEY = (
    "cargo-registry-packed-${{ runner.os }}-${{ runner.arch }}-"
    "${{ hashFiles('rust-toolchain.toml') }}-${{ hashFiles('Cargo.lock') }}"
)
CANONICAL_PACKED_REGISTRY_RESTORE_KEYS = (
    "cargo-registry-packed-${{ runner.os }}-${{ runner.arch }}-${{ hashFiles('rust-toolchain.toml') }}-\n"
    "cargo-registry-packed-${{ runner.os }}-${{ runner.arch }}-"
)
CARGO_REGISTRY_CACHE_ACTION = "./actions/cargo-registry-cache"
CARGO_REGISTRY_CACHE_ACTION_FILE = "actions/cargo-registry-cache/action.yml"
EXPECTED_ACTIONS_CACHE_SHA = "55cc8345863c7cc4c66a329aec7e433d2d1c52a9"
EXPECTED_ACTIONS_CACHE_VERSION = "v6.1.0"

SECONDARY_READONLY_RUST_CACHE_FILES = (
    ".github/workflows/bencher.yml",
    ".github/workflows/nightly.yml",
    ".github/workflows/repro.yml",
    ".github/workflows/codeql.yml",
    "actions/compare-repro-records/action.yml",
)


@dataclass(frozen=True)
class StepInfo:
    line_no: int
    name: str | None
    uses_raw: str | None
    with_inputs: dict[str, str]
    run: str | None


def iter_workflow_and_action_files(dirs: tuple[Path, ...] = SCAN_DIRS) -> list[Path]:
    files: list[Path] = []
    for base in dirs:
        if not base.is_dir():
            continue
        for pattern in ("*.yml", "*.yaml"):
            files.extend(p for p in base.rglob(pattern) if p.is_file())
    return sorted(set(files))


def strip_yaml_scalar(raw: str) -> str:
    value = raw.strip()
    if len(value) >= 2 and value[0] == value[-1] and value[0] in ("'", '"'):
        return value[1:-1]
    if " #" in value:
        value = value.split(" #", 1)[0].rstrip()
    return value


def extract_indented_block(lines: list[str], start_idx: int, base_indent: int) -> list[str]:
    block: list[str] = []
    for line in lines[start_idx + 1 :]:
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            block.append(line)
            continue
        indent = len(line) - len(line.lstrip(" "))
        if indent <= base_indent:
            break
        block.append(line)
    return block


def extract_steps(text: str) -> list[StepInfo]:
    """Extract step blocks under every `steps:` sequence in a workflow or action YAML."""
    lines = text.splitlines()
    steps: list[StepInfo] = []

    idx = 0
    while idx < len(lines):
        line = lines[idx]
        steps_match = re.match(r"^(?P<indent> *)steps:\s*(?:#.*)?$", line)
        if not steps_match:
            idx += 1
            continue

        steps_indent = len(steps_match.group("indent"))
        block_lines = extract_indented_block(lines, idx, steps_indent)
        block_start_line = idx + 2  # 1-indexed line number of block_lines[0]

        # Determine indentation of `- ` list items directly under this `steps:` key.
        item_indent: int | None = None
        for b_line in block_lines:
            stripped = b_line.strip()
            if not stripped or stripped.startswith("#"):
                continue
            item_indent = len(b_line) - len(b_line.lstrip(" "))
            break

        if item_indent is None:
            idx += 1
            continue

        item_prefix = " " * item_indent + "- "
        b_idx = 0
        while b_idx < len(block_lines):
            b_line = block_lines[b_idx]
            if not b_line.startswith(item_prefix):
                b_idx += 1
                continue

            step_start_line = block_start_line + b_idx
            step_lines = [b_line]
            b_idx += 1
            while b_idx < len(block_lines):
                nxt = block_lines[b_idx]
                stripped = nxt.strip()
                if stripped and not stripped.startswith("#"):
                    nxt_indent = len(nxt) - len(nxt.lstrip(" "))
                    if nxt_indent <= item_indent:
                        break
                step_lines.append(nxt)
                b_idx += 1

            steps.append(_parse_step(step_lines, step_start_line, item_indent))

        idx += 1 + len(block_lines)

    return steps


def _parse_step(step_lines: list[str], start_line: int, item_indent: int) -> StepInfo:
    field_indent = item_indent + 2
    normalized: list[str] = []
    for i, raw in enumerate(step_lines):
        if i == 0:
            # Replace leading `- ` with two spaces so all top-level step keys align.
            normalized.append(" " * field_indent + raw[field_indent:])
        else:
            normalized.append(raw)

    name: str | None = None
    uses_raw: str | None = None
    with_inputs: dict[str, str] = {}
    run_val: str | None = None

    i = 0
    while i < len(normalized):
        line = normalized[i]
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            i += 1
            continue
        indent = len(line) - len(line.lstrip(" "))
        if indent != field_indent:
            i += 1
            continue

        key_match = re.match(r"^ *(?P<key>[A-Za-z0-9_-]+):(?P<rest>.*)$", line)
        if not key_match:
            i += 1
            continue

        key = key_match.group("key")
        rest = key_match.group("rest").strip()
        if key == "name":
            name = strip_yaml_scalar(rest)
        elif key == "uses":
            uses_raw = rest
        elif key == "run":
            if rest in ("|", "|-", "|+", ">", ">-", ">+"):
                run_block = extract_indented_block(normalized, i, field_indent)
                run_val = "\n".join(line.strip() for line in run_block if line.strip())
                i += 1 + len(run_block)
                continue
            run_val = strip_yaml_scalar(rest)
        elif key == "with":
            with_block = extract_indented_block(normalized, i, field_indent)
            w_idx = 0
            while w_idx < len(with_block):
                w_line = with_block[w_idx]
                w_stripped = w_line.strip()
                if not w_stripped or w_stripped.startswith("#"):
                    w_idx += 1
                    continue
                w_indent = len(w_line) - len(w_line.lstrip(" "))
                w_match = re.match(r"^ *(?P<wkey>[A-Za-z0-9_-]+):(?P<wrest>.*)$", w_line)
                if w_match:
                    wkey = w_match.group("wkey")
                    wrest = w_match.group("wrest").strip()
                    if wrest in ("|", "|-", "|+", ">", ">-", ">+"):
                        sub_block = extract_indented_block(with_block, w_idx, w_indent)
                        with_inputs[wkey] = "\n".join(
                            s.strip() for s in sub_block if s.strip()
                        )
                        w_idx += 1 + len(sub_block)
                        continue
                    with_inputs[wkey] = strip_yaml_scalar(wrest)
                w_idx += 1
            i += 1 + len(with_block)
            continue

        i += 1

    return StepInfo(
        line_no=start_line,
        name=name,
        uses_raw=uses_raw,
        with_inputs=with_inputs,
        run=run_val,
    )


def validate_cache_steps(rel_path: str, text: str) -> list[str]:
    """Return a list of cache key / pin contract violations for a YAML file."""
    violations: list[str] = []
    for step in extract_steps(text):
        if not step.uses_raw:
            continue
        uses_ref = strip_yaml_scalar(step.uses_raw)
        label = f"{rel_path}:{step.line_no}" + (f" ({step.name})" if step.name else "")

        if uses_ref.startswith("Swatinem/rust-cache"):
            violations.append(
                f"{label}: direct Swatinem/rust-cache usage is disallowed; "
                f"use {CARGO_REGISTRY_CACHE_ACTION} instead"
            )

        if uses_ref == CARGO_REGISTRY_CACHE_ACTION:
            if rel_path in SECONDARY_READONLY_RUST_CACHE_FILES:
                save_input = step.with_inputs.get("save")
                if save_input is not None and save_input != "false":
                    violations.append(
                        f"{label}: secondary workflow {CARGO_REGISTRY_CACHE_ACTION} must stay "
                        f"read-only (omit save or set save: false), got {save_input!r}"
                    )

        if re.match(r"^actions/cache(?:/(?:restore|save))?@", uses_ref):
            pin_sha = uses_ref.split("@", 1)[1]
            if pin_sha != EXPECTED_ACTIONS_CACHE_SHA:
                violations.append(
                    f"{label}: actions/cache must pin {EXPECTED_ACTIONS_CACHE_SHA} "
                    f"({EXPECTED_ACTIONS_CACHE_VERSION}), got {step.uses_raw!r}"
                )
            elif f"# {EXPECTED_ACTIONS_CACHE_VERSION}" not in step.uses_raw:
                violations.append(
                    f"{label}: actions/cache pin must include '# {EXPECTED_ACTIONS_CACHE_VERSION}' "
                    f"comment, got {step.uses_raw!r}"
                )

    return violations


def assert_cargo_registry_cache_contract(test_case: unittest.TestCase) -> None:
    """Verify actions/cargo-registry-cache/action.yml and all consumer call sites."""
    action_path = ROOT / "actions" / "cargo-registry-cache" / "action.yml"
    action_text = action_path.read_text(encoding="utf-8")

    test_case.assertIn("using: composite", action_text)
    test_case.assertRegex(
        action_text,
        r"(?m)^inputs:\n\s+save:\n(?:[^\n]*\n)*?\s+required:\s*false\n\s+default:\s*[\"']false[\"']",
    )
    test_case.assertNotIn("Swatinem/rust-cache", action_text)
    test_case.assertIn("if: runner.environment == 'github-hosted' && inputs.save == 'true'", action_text)
    test_case.assertIn("if: runner.environment == 'github-hosted' && inputs.save != 'true'", action_text)

    action_steps = extract_steps(action_text)
    test_case.assertEqual(len(action_steps), 2, "expected save and restore-only steps in cargo-registry-cache")
    expected_uses = [
        f"actions/cache@{EXPECTED_ACTIONS_CACHE_SHA} # {EXPECTED_ACTIONS_CACHE_VERSION}",
        f"actions/cache/restore@{EXPECTED_ACTIONS_CACHE_SHA} # {EXPECTED_ACTIONS_CACHE_VERSION}",
    ]
    for step, want_uses in zip(action_steps, expected_uses, strict=True):
        test_case.assertEqual(step.uses_raw, want_uses)
        cache_path = step.with_inputs.get("path", "")
        test_case.assertIn("~/.cargo/registry/cache", cache_path)
        test_case.assertIn("~/.cargo/registry/index", cache_path)
        test_case.assertIn("~/.cargo/git/db", cache_path)
        test_case.assertNotIn("~/.cargo/registry/src", cache_path)
        test_case.assertNotIn("~/.cargo/bin", cache_path)
        test_case.assertEqual(step.with_inputs.get("key"), CANONICAL_PACKED_REGISTRY_KEY)
        test_case.assertEqual(step.with_inputs.get("restore-keys"), CANONICAL_PACKED_REGISTRY_RESTORE_KEYS)

    shared_action_counts: dict[str, int] = {}
    texts_by_rel: dict[str, str] = {}
    for yaml_path in iter_workflow_and_action_files():
        rel = yaml_path.relative_to(ROOT).as_posix()
        text = yaml_path.read_text(encoding="utf-8")
        texts_by_rel[rel] = text
        test_case.assertNotIn(
            "Swatinem/rust-cache",
            text,
            f"{rel} bypasses {CARGO_REGISTRY_CACHE_ACTION} by calling Swatinem/rust-cache directly",
        )
        count = len(re.findall(r"uses:\s*\./actions/cargo-registry-cache\b", text))
        if count:
            shared_action_counts[rel] = count

    test_case.assertEqual(
        shared_action_counts,
        {
            ".github/workflows/check.yml": 9,
            ".github/workflows/codeql.yml": 1,
            ".github/workflows/preview-release.yml": 3,
            ".github/workflows/nightly.yml": 2,
            ".github/workflows/bencher.yml": 1,
            "actions/compare-repro-records/action.yml": 1,
        },
    )

    check_text = texts_by_rel[".github/workflows/check.yml"]
    save_producers = {"linux_static", "macos_build"}
    readonly_consumers = {
        "linux_conformance_static",
        "linux_build",
        "linux_secondary",
        "linux_sign_action",
        "linux_verify_proof_action",
        "macos_clippy",
        "macos_secondary",
    }
    for job_name in sorted(save_producers | readonly_consumers):
        with test_case.subTest(check_job=job_name):
            job_match = re.search(
                rf"^  {re.escape(job_name)}:\n(.*?)(?=^  [A-Za-z0-9_-]+:\n|\Z)",
                check_text,
                flags=re.MULTILINE | re.DOTALL,
            )
            test_case.assertIsNotNone(job_match, f"missing job {job_name} in check.yml")
            assert job_match is not None
            step_match = re.search(
                r"      - name: Cache Cargo registry and tools\n(.*?)(?=      - |\Z)",
                job_match.group(1),
                flags=re.DOTALL,
            )
            test_case.assertIsNotNone(step_match, f"missing cargo-registry-cache step in {job_name}")
            assert step_match is not None
            step_body = step_match.group(1)
            test_case.assertIn(f"uses: {CARGO_REGISTRY_CACHE_ACTION}", step_body)
            if job_name in save_producers:
                test_case.assertIn(
                    "save: ${{ github.event_name == 'push' && github.ref == 'refs/heads/main' }}",
                    step_body,
                )
            else:
                test_case.assertNotIn("save:", step_body)

    compare_action = texts_by_rel["actions/compare-repro-records/action.yml"]
    test_case.assertIn(
        "    - name: Restore Cargo registry cache\n"
        "      if: steps.firewall_cache.outputs.cache-hit != 'true'\n"
        f"      uses: {CARGO_REGISTRY_CACHE_ACTION}",
        compare_action,
    )

    bencher_text = texts_by_rel[".github/workflows/bencher.yml"]
    test_case.assertEqual(
        bencher_text.count("'actions/cargo-registry-cache/**'"),
        2,
        ".github/workflows/bencher.yml must list 'actions/cargo-registry-cache/**' in both push.paths and pull_request.paths",
    )

    repro_text = texts_by_rel[".github/workflows/repro.yml"]
    test_case.assertEqual(
        repro_text.count("'actions/cargo-registry-cache/**'"),
        0,
        ".github/workflows/repro.yml must not list 'actions/cargo-registry-cache/**' after migrating to packed Windows registry cache",
    )


class WorkflowCacheKeysTest(unittest.TestCase):
    def test_cargo_registry_cache_action_and_consumer_contract(self) -> None:
        assert_cargo_registry_cache_contract(self)

    def test_all_workflows_and_actions_use_canonical_rust_cache_and_actions_cache_v6_1_0(
        self,
    ) -> None:
        yaml_files = iter_workflow_and_action_files()
        self.assertTrue(yaml_files, "expected workflow/action YAML files to scan")

        rust_cache_steps = 0
        cargo_registry_cache_steps = 0
        actions_cache_steps = 0
        all_violations: list[str] = []

        for path in yaml_files:
            rel_path = path.relative_to(ROOT).as_posix()
            text = path.read_text(encoding="utf-8")
            for step in extract_steps(text):
                if not step.uses_raw:
                    continue
                uses_ref = strip_yaml_scalar(step.uses_raw)
                if uses_ref.startswith("Swatinem/rust-cache"):
                    rust_cache_steps += 1
                if uses_ref == CARGO_REGISTRY_CACHE_ACTION:
                    cargo_registry_cache_steps += 1
                if re.match(r"^actions/cache(?:/(?:restore|save))?@", uses_ref):
                    actions_cache_steps += 1
            all_violations.extend(validate_cache_steps(rel_path, text))

        self.assertEqual(rust_cache_steps, 0, "expected no Swatinem/rust-cache steps across repo")
        self.assertGreaterEqual(
            cargo_registry_cache_steps,
            9,
            "expected ./actions/cargo-registry-cache steps across repo",
        )
        self.assertGreaterEqual(actions_cache_steps, 30, "expected actions/cache steps across repo")
        self.assertEqual(all_violations, [], "\n".join(all_violations))

    def test_windows_check_jobs_use_packed_cargo_registry_actions_cache(self) -> None:
        check_path = ROOT / ".github" / "workflows" / "check.yml"
        text = check_path.read_text(encoding="utf-8")

        for job_name in (
            "windows_build", "windows_static", "windows_e5", "windows_pr_core",
            "windows_secondary_fault_build", "windows_secondary_no_default_build",
        ):
            with self.subTest(job=job_name):
                job_match = re.search(
                    rf"^  {re.escape(job_name)}:\n(.*?)(?=^  [A-Za-z0-9_-]+:\n|\Z)",
                    text,
                    flags=re.MULTILINE | re.DOTALL,
                )
                self.assertIsNotNone(job_match, f"missing job {job_name} in check.yml")
                assert job_match is not None
                job_body = job_match.group(1)
                self.assertNotIn("Swatinem/rust-cache", job_body)
                self.assertNotIn(CARGO_REGISTRY_CACHE_ACTION, job_body)
                steps = extract_steps(job_body)
                restore_steps = [
                    s for s in steps if s.name == "Restore packed Cargo registry cache"
                ]
                self.assertEqual(len(restore_steps), 1, f"{job_name} missing packed registry restore step")
                restore_step = restore_steps[0]
                self.assertTrue(
                    restore_step.uses_raw and restore_step.uses_raw.startswith("actions/cache/restore@"),
                    f"{job_name} must use actions/cache/restore",
                )
                cache_path = restore_step.with_inputs.get("path", "")
                self.assertIn("~/.cargo/registry/cache", cache_path)
                self.assertIn("~/.cargo/registry/index", cache_path)
                self.assertIn("~/.cargo/git/db", cache_path)
                self.assertNotIn("~/.cargo/registry/src", cache_path)

                save_steps = [
                    s for s in steps if s.name == "Save packed Cargo registry cache"
                ]
                if job_name == "windows_static":
                    self.assertEqual(len(save_steps), 1, "windows_static must save packed registry cache on main")
                    save_path = save_steps[0].with_inputs.get("path", "")
                    self.assertIn("~/.cargo/registry/cache", save_path)
                    self.assertIn("~/.cargo/registry/index", save_path)
                    self.assertIn("~/.cargo/git/db", save_path)
                    self.assertNotIn("~/.cargo/registry/src", save_path)
                else:
                    self.assertEqual(save_steps, [], f"{job_name} must not save packed registry cache")

    def test_repro_workflow_uses_readonly_windows_packed_cargo_registry_cache(self) -> None:
        repro_path = ROOT / ".github" / "workflows" / "repro.yml"
        text = repro_path.read_text(encoding="utf-8")

        self.assertNotIn("Swatinem/rust-cache", text)
        self.assertNotIn(CARGO_REGISTRY_CACHE_ACTION, text)
        self.assertNotIn("'actions/cargo-registry-cache/**'", text)
        self.assertEqual(text.count("'scripts/repro-record.ps1'"), 2)
        self.assertEqual(text.count("'.github/workflows/repro.yml'"), 2)

        steps = extract_steps(text)
        restore_steps = [
            s for s in steps if s.name == "Restore packed Cargo registry cache"
        ]
        self.assertEqual(len(restore_steps), 1, "repro.yml missing packed registry restore step")
        restore_step = restore_steps[0]
        self.assertEqual(
            restore_step.uses_raw,
            f"actions/cache/restore@{EXPECTED_ACTIONS_CACHE_SHA} # {EXPECTED_ACTIONS_CACHE_VERSION}",
        )
        cache_path = restore_step.with_inputs.get("path", "")
        self.assertIn("~/.cargo/registry/cache", cache_path)
        self.assertIn("~/.cargo/registry/index", cache_path)
        self.assertIn("~/.cargo/git/db", cache_path)
        self.assertNotIn("~/.cargo/registry/src", cache_path)
        self.assertEqual(
            restore_step.with_inputs.get("key"),
            "cargo-registry-packed-${{ runner.os }}-${{ runner.arch }}-"
            "${{ hashFiles('rust-toolchain.toml') }}-${{ hashFiles('Cargo.lock') }}",
        )
        self.assertEqual(
            restore_step.with_inputs.get("restore-keys"),
            "cargo-registry-packed-${{ runner.os }}-${{ runner.arch }}-"
            "${{ hashFiles('rust-toolchain.toml') }}-\n"
            "cargo-registry-packed-${{ runner.os }}-${{ runner.arch }}-",
        )

        save_steps = [
            s
            for s in steps
            if s.uses_raw and strip_yaml_scalar(s.uses_raw).startswith("actions/cache/save@")
        ]
        self.assertEqual(save_steps, [], "repro.yml must stay a read-only packed registry cache consumer")

    def test_secondary_and_windows_jobs_cache_nextest_precompute_list_and_gate_build_cache_save(
        self,
    ) -> None:
        check_path = ROOT / ".github" / "workflows" / "check.yml"
        workflow_text = check_path.read_text(encoding="utf-8")

        def job_body(job_name: str) -> str:
            match = re.search(
                rf"^  {re.escape(job_name)}:\n(.*?)(?=^  [A-Za-z0-9_-]+:\n|\Z)",
                workflow_text,
                flags=re.MULTILINE | re.DOTALL,
            )
            self.assertIsNotNone(match, f"missing job {job_name} in check.yml")
            assert match is not None
            return match.group(1)

        assert_secondary_jobs_restore_cargo_nextest_cache(self)
        assert_macos_job_caches_cargo_nextest_dual_paths_main_only(self)

        windows_static = job_body("windows_static")
        self.assertNotIn("cargo-nextest", windows_static)

        windows_build = job_body("windows_build")
        self.assertIn(
            '-TestListJson "$env:RUNNER_TEMP\\windows-nextest-list.json"',
            windows_build,
        )
        self.assertIn("${{ runner.temp }}/windows-nextest-list.json", windows_build)
        self.assertIn("id: prune_target_cache", windows_build)
        self.assertIn(
            "hashFiles('scripts/prune-target-cache.py', 'scripts/prune_target_cache_units.py')",
            windows_build,
        )
        self.assertIn(
            "steps.prune_target_cache.outputs.should_save == 'true'",
            windows_build,
        )

        windows_shard = job_body("windows_shard")
        self.assertIn(
            '-TestListJson "$env:RUNNER_TEMP\\windows-nextest-list.json"',
            windows_shard,
        )
        self.assertIn(
            '-JunitOutput "$env:RUNNER_TEMP\\windows-shard-${{ matrix.shard }}-junit.xml"',
            windows_shard,
        )
        self.assertIn(
            "name: windows-shard-junit-${{ matrix.shard }}",
            windows_shard,
        )
        self.assertIn(
            "if: always() && github.event_name == 'push' && github.ref == 'refs/heads/main'",
            windows_shard,
        )

    def test_codeql_prunes_rust_target_cache_and_hashes_prune_script(self) -> None:
        codeql_path = ROOT / ".github" / "workflows" / "codeql.yml"
        text = codeql_path.read_text(encoding="utf-8")
        steps = extract_steps(text)

        restore_steps = [
            s for s in steps if s.name == "Restore CodeQL Rust extraction target cache"
        ]
        self.assertEqual(len(restore_steps), 1)
        target_key = restore_steps[0].with_inputs.get("key", "")
        self.assertIn("hashFiles('scripts/prune-target-cache.py')", target_key)

        restore_mtimes_idx = next(
            (
                i
                for i, s in enumerate(steps)
                if s.run
                and "scripts/prune-target-cache.py" in s.run
                and "--restore-mtimes" in s.run
                and "codeql-rust-target" in s.run
                and "--repo ." in s.run
            ),
            None,
        )
        prepare_idx = next(
            (
                i
                for i, s in enumerate(steps)
                if s.run
                and "scripts/prune-target-cache.py" in s.run
                and "--prepare" in s.run
                and "codeql-rust-target" in s.run
            ),
            None,
        )
        analyze_idx = next(
            (
                i
                for i, s in enumerate(steps)
                if s.uses_raw
                and strip_yaml_scalar(s.uses_raw).startswith("github/codeql-action/analyze@")
                and s.with_inputs.get("category") == "/language:rust"
            ),
            None,
        )
        prune_idx = next(
            (
                i
                for i, s in enumerate(steps)
                if s.run
                and "scripts/prune-target-cache.py" in s.run
                and "--restore-mtimes" not in s.run
                and "--prepare" not in s.run
                and "codeql-rust-target" in s.run
                and "--repo ." in s.run
            ),
            None,
        )
        save_idx = next(
            (
                i
                for i, s in enumerate(steps)
                if s.name == "Save CodeQL Rust extraction target cache"
            ),
            None,
        )

        self.assertIsNotNone(restore_mtimes_idx, "codeql.yml missing --restore-mtimes step")
        self.assertIsNotNone(prepare_idx, "codeql.yml missing --prepare step")
        self.assertIsNotNone(analyze_idx, "codeql.yml missing Rust CodeQL analyze step")
        self.assertIsNotNone(prune_idx, "codeql.yml missing target cache prune step")
        self.assertIsNotNone(save_idx, "codeql.yml missing Save CodeQL Rust extraction target cache step")
        assert (
            restore_mtimes_idx is not None
            and prepare_idx is not None
            and analyze_idx is not None
            and prune_idx is not None
            and save_idx is not None
        )
        self.assertLess(restore_mtimes_idx, analyze_idx)
        self.assertLess(prepare_idx, analyze_idx)
        self.assertLess(analyze_idx, prune_idx)
        self.assertLess(prune_idx, save_idx)

    def test_validator_catches_drifted_rust_cache_and_old_actions_cache_pins(self) -> None:
        drifted_yaml = (
            "jobs:\n"
            "  demo:\n"
            "    steps:\n"
            "      - name: Bad rust-cache\n"
            "        uses: Swatinem/rust-cache@d1527c8f67ef9af357290475d4af4b0fab8f12e0 # v2.9.3\n"
            "        with:\n"
            "          shared-key: cargo-registry-${{ runner.os }}-${{ runner.arch }}-${{ hashFiles('rust-toolchain.toml') }}\n"
            "          workspaces: |\n"
            "            .\n"
            "            sidecars/sentry-telemetry\n"
            "          save-if: true\n"
            "      - name: Bad shared action save\n"
            "        uses: ./actions/cargo-registry-cache\n"
            "        with:\n"
            "          save: true\n"
            "      - name: Old actions/cache\n"
            "        uses: actions/cache/restore@caa296126883cff596d87d8935842f9db880ef25 # v5.1.0\n"
            "        with:\n"
            "          path: target\n"
            "          key: demo\n"
        )
        violations = validate_cache_steps(".github/workflows/bencher.yml", drifted_yaml)
        joined = "\n".join(violations)
        self.assertIn("direct Swatinem/rust-cache usage is disallowed", joined)
        self.assertIn("must stay read-only", joined)
        self.assertIn(EXPECTED_ACTIONS_CACHE_SHA, joined)

    def test_verify_proof_action_hashes_pqvcs_cli_closure_and_checks_local_stamp(self) -> None:
        by_rel = {p.relative_to(ROOT).as_posix(): p for p in iter_workflow_and_action_files()}
        action_path = by_rel["actions/verify-proof/action.yml"]
        text = action_path.read_text(encoding="utf-8")
        for crate_dir in (
            "crates/pqvcs-cli",
            "crates/pqvcs-cli-agent",
            "crates/pqvcs-cli-core",
            "crates/pqvcs-cli-engine",
            "crates/pqvcs-cli-git",
            "crates/pqvcs-cli-hosted",
            "crates/pqvcs-cli-inspect",
            "crates/pqvcs-cli-mutate",
            "crates/pqvcs-cli-proof",
            "crates/pqvcs-cli-rehearse",
            "crates/pqvcs-cli-runtime",
            "crates/pqvcs-cli-wc",
            "crates/pqvcs-kernel",
            "crates/pqvcs-keystore",
            "crates/pqvcs-path-guard",
            "crates/pqvcs-wire",
            "crates/pqvcs-wire-proofs",
            "crates/pqvcs-server-error",
        ):
            self.assertIn(crate_dir, text)
        self.assertIn("local-bin-hit=", text)
        self.assertIn("steps.cache_keys.outputs.local-bin-hit != 'true'", text)
        self.assertIn("ord.cache-stamp", text)
        prefix = "ord-verify-proof-build-${{ runner.os }}-${{ runner.arch }}-release-dist-"
        for expected in (
            "~/.cargo/registry/index",
            "~/.cargo/registry/cache",
            "~/.cargo/git/db",
            "${{ runner.temp }}/ord-verify-proof-target",
            prefix + "${{ steps.cache_keys.outputs.toolchain-hash }}-${{ steps.cache_keys.outputs.cargo-lock-hash }}-",
            prefix + "${{ steps.cache_keys.outputs.toolchain-hash }}-",
        ):
            self.assertIn(expected, text)
        self.assertIn("-path 'crates/*/tests'", text)
        self.assertIn("-path 'crates/*/benches'", text)
        self.assertIn("-path 'crates/*/examples'", text)
        self.assertIn("-prune -o", text)

    def test_sign_action_hashes_pqvcs_sign_closure_and_checks_local_stamp(self) -> None:
        by_rel = {p.relative_to(ROOT).as_posix(): p for p in iter_workflow_and_action_files()}
        text = by_rel["actions/sign/action.yml"].read_text(encoding="utf-8")
        self.assertNotIn("find Cargo.toml crates -type f", text)
        for token in (
            "crates/pqvcs-sign", "crates/pqvcs-keystore", "crates/pqvcs-kernel", "crates/pqvcs-path-guard",
            "local-bin-hit=", "steps.cache_keys.outputs.local-bin-hit != 'true'",
            "pqvcs-sign.cache-stamp", "key: pqvcs-sign-build-", "restore-keys: |\n          pqvcs-sign-build-",
        ):
            self.assertIn(token, text)

    def test_verify_proof_action_resolves_windows_ord_exe_cache_path(self) -> None:
        by_rel = {p.relative_to(ROOT).as_posix(): p for p in iter_workflow_and_action_files()}
        action_path = by_rel["actions/verify-proof/action.yml"]
        steps = {step.name: step for step in extract_steps(action_path.read_text(encoding="utf-8"))}

        cache_keys_step = steps.get("Resolve cache keys and toolchain path")
        self.assertIsNotNone(cache_keys_step)
        assert cache_keys_step is not None and cache_keys_step.run is not None
        self.assertIn('bin_name="ord"', cache_keys_step.run)
        self.assertIn('if [[ "${RUNNER_OS:-}" == "Windows" ]]; then', cache_keys_step.run)
        self.assertIn('bin_name="ord.exe"', cache_keys_step.run)
        self.assertIn('bin="$target/release-dist/$bin_name"', cache_keys_step.run)
        self.assertIn('echo "bin-name=$bin_name"', cache_keys_step.run)

        expected_target = "${{ runner.temp }}/ord-verify-proof-target"
        for step_name in ("Restore pqvcs-cli build cache", "Save pqvcs-cli build cache"):
            step = steps.get(step_name)
            self.assertIsNotNone(step, f"missing step {step_name!r}")
            assert step is not None
            cache_path = step.with_inputs.get("path", "")
            self.assertIn(expected_target, cache_path)
            self.assertNotIn("release-dist/ord", cache_path)
            self.assertNotIn("*", cache_path)

        build_step = steps.get("Build ord (pqvcs-cli, from source)")
        self.assertIsNotNone(build_step)
        assert build_step is not None and build_step.run is not None
        self.assertIn('if [[ ! -x "$bin" && -x "${bin}.exe" ]]; then', build_step.run)

    def test_action_smoke_jobs_configure_caches_mold_and_opt_in_sign_cache(self) -> None:
        by_rel = {p.relative_to(ROOT).as_posix(): p for p in iter_workflow_and_action_files()}
        check_text = (ROOT / ".github" / "workflows" / "check.yml").read_text(encoding="utf-8")
        for job_name in ("linux_sign_action", "linux_verify_proof_action"):
            match = re.search(rf"^  {re.escape(job_name)}:\n(.*?)(?=^  [A-Za-z0-9_-]+:\n|\Z)", check_text, flags=re.MULTILINE | re.DOTALL)
            self.assertIsNotNone(match, f"missing job {job_name} in check.yml")
            assert match is not None
            body = match.group(1)
            self.assertIn("CARGO_INCREMENTAL: 0", body)
            self.assertIn("CARGO_PROFILE_DEV_DEBUG: 0", body)
            self.assertNotIn("Swatinem/rust-cache", body)
            self.assertIn(f"uses: {CARGO_REGISTRY_CACHE_ACTION}", body)
            self.assertIn("key: mold-${{ runner.os }}-${{ runner.arch }}-3.0.0", body)
            self.assertIn("CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_RUSTFLAGS=-C link-arg=-fuse-ld=mold", body)
            self.assertIn('build-from-source: "true"', body)
            if job_name == "linux_sign_action":
                self.assertIn('cache: "true"', body)
                self.assertNotIn("key: rust-target-build-${{ runner.os }}-${{ runner.arch }}-", body)
                self.assertNotIn("python3 scripts/prune-target-cache.py --restore-mtimes --target target", body)
            else:
                self.assertIn(f"uses: actions/cache/restore@{EXPECTED_ACTIONS_CACHE_SHA}", body)
                self.assertIn("key: rust-target-build-${{ runner.os }}-${{ runner.arch }}-", body)
                self.assertIn("python3 scripts/prune-target-cache.py --restore-mtimes --target target", body)

        sign_action_text = by_rel["actions/sign/action.yml"].read_text(encoding="utf-8")
        cache_block = re.search(r"  cache:\n(?:    .*\n)+", sign_action_text)
        self.assertIsNotNone(cache_block)
        assert cache_block is not None
        self.assertIn('default: "false"', cache_block.group(0))

    def test_mtime_restore_steps_gated_on_cache_match_and_windows_cmd(self) -> None:
        assert_mtime_restore_contract(self)

    def test_sentry_sidecar_jobs_restore_mtimes_cache_registry_src_and_gate_saves_to_main(
        self,
    ) -> None:
        check_text = (ROOT / ".github" / "workflows" / "check.yml").read_text(encoding="utf-8")
        for job_name in ("linux_sentry_sidecar", "windows_sentry_sidecar"):
            with self.subTest(job=job_name):
                match = re.search(
                    rf"^  {re.escape(job_name)}:\n(.*?)(?=^  [A-Za-z0-9_-]+:\n|\Z)",
                    check_text,
                    flags=re.MULTILINE | re.DOTALL,
                )
                self.assertIsNotNone(match, f"missing job {job_name} in check.yml")
                assert match is not None
                body = match.group(1)
                steps = extract_steps(body)

                reg_restore = [s for s in steps if s.name == "Restore sidecar Cargo registry cache"]
                reg_save = [s for s in steps if s.name == "Save sidecar Cargo registry cache"]
                self.assertEqual(len(reg_restore), 1)
                self.assertEqual(len(reg_save), 1)
                self.assertTrue(reg_restore[0].uses_raw and reg_restore[0].uses_raw.startswith("actions/cache/restore@"))
                self.assertTrue(reg_save[0].uses_raw and reg_save[0].uses_raw.startswith("actions/cache/save@"))
                self.assertIn("~/.cargo/registry/src", reg_restore[0].with_inputs.get("path", ""))
                self.assertIn("~/.cargo/registry/src", reg_save[0].with_inputs.get("path", ""))
                self.assertIn("-src-${{ hashFiles('rust-toolchain.toml') }}", reg_restore[0].with_inputs.get("key", ""))
                self.assertEqual(
                    reg_save[0].with_inputs.get("key"),
                    "${{ steps.sidecar_registry_cache.outputs.cache-primary-key }}",
                )

                tgt_restore = [s for s in steps if s.name == "Restore sidecar target cache"]
                tgt_save = [s for s in steps if s.name == "Save sidecar target cache"]
                self.assertEqual(len(tgt_restore), 1)
                self.assertEqual(len(tgt_save), 1)
                self.assertTrue(tgt_restore[0].uses_raw and tgt_restore[0].uses_raw.startswith("actions/cache/restore@"))
                self.assertTrue(tgt_save[0].uses_raw and tgt_save[0].uses_raw.startswith("actions/cache/save@"))
                tgt_key = tgt_restore[0].with_inputs.get("key", "")
                self.assertIn("hashFiles('scripts/prune-target-cache.py', 'scripts/prune_target_cache_units.py')", tgt_key)
                self.assertIn("hashFiles('sidecars/sentry-telemetry/Cargo.toml')", tgt_key)
                self.assertIn("needs.scope.outputs.cache_bucket", tgt_key)
                self.assertNotIn("src/**/*.rs", tgt_key)
                self.assertEqual(
                    tgt_save[0].with_inputs.get("key"),
                    "${{ steps.sidecar_target_cache.outputs.cache-primary-key }}",
                )

                self.assertIn(
                    "if: steps.sidecar_target_cache.outputs.cache-matched-key != ''",
                    body,
                )
                self.assertIn(
                    "if: github.event_name == 'push' && github.ref == 'refs/heads/main' && steps.sidecar_registry_cache.outputs.cache-hit != 'true'",
                    body,
                )
                self.assertIn(
                    "if: github.event_name == 'push' && github.ref == 'refs/heads/main' && steps.sidecar_target_cache.outputs.cache-hit != 'true'",
                    body,
                )
                self.assertIn("--restore-mtimes --target sidecars/sentry-telemetry/target --repo .", body)
                self.assertIn("--prepare --target sidecars/sentry-telemetry/target --marker", body)
                if job_name == "windows_sentry_sidecar":
                    self.assertIn("--max-age-days 1", body)
                    self.assertIn("shell: cmd", body)
                else:
                    self.assertNotIn("--max-age-days 1", body)


def assert_mtime_restore_contract(test_case: unittest.TestCase) -> None:
    """Verify mtime restore steps are gated on cache-matched-key and use cmd on Windows."""
    check_text = (ROOT / ".github" / "workflows" / "check.yml").read_text(encoding="utf-8")
    windows_jobs = {
        "windows_build", "windows_static", "windows_e5", "windows_pr_core",
        "windows_secondary_fault_build", "windows_secondary_no_default_build",
    }
    target_cache_jobs = (
        "linux_build",
        "linux_static",
        "linux_secondary",
        "windows_build",
        "windows_static",
        "windows_e5",
        "windows_pr_core",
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
            test_case.assertIn(
                "if: runner.environment == 'github-hosted' && steps.target_cache.outputs.cache-matched-key != ''",
                step_body,
            )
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
    bencher_step = re.search(r"^      - name: Restore source mtimes from target cache\n((?:        [^\n]*\n)+)", bencher_text, flags=re.MULTILINE)
    test_case.assertIsNotNone(bencher_step, "missing mtime restore step in bencher.yml")
    assert bencher_step is not None
    test_case.assertIn("if: steps.target_cache.outputs.cache-matched-key != ''", bencher_step.group(1))
    test_case.assertIn("run: python3 scripts/prune-target-cache.py --restore-mtimes --target target", bencher_step.group(1))


def assert_secondary_jobs_restore_cargo_nextest_cache(test_case: unittest.TestCase) -> None:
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
    for job_name in ("linux_secondary", "windows_e5", "windows_secondary_fault_build", "windows_secondary_no_default_build"):
        with test_case.subTest(nextest_restore_job=job_name):
            match = re.search(rf"^  {re.escape(job_name)}:\n(.*?)(?=^  [A-Za-z0-9_-]+:\n|\Z)", workflow_text, flags=re.MULTILINE | re.DOTALL)
            test_case.assertIsNotNone(match, f"missing job {job_name} in check.yml")
            assert match is not None
            body = match.group(1)
            test_case.assertIn(expected_restore_step, body)
            test_case.assertNotIn("- name: Cache cargo-nextest", body)


def assert_macos_job_caches_cargo_nextest_dual_paths_main_only(test_case: unittest.TestCase) -> None:
    check_path = ROOT / ".github" / "workflows" / "check.yml"
    workflow_text = check_path.read_text(encoding="utf-8")
    match = re.search(r"^  macos_build:\n(.*?)(?=^  [A-Za-z0-9_-]+:\n|\Z)", workflow_text, flags=re.MULTILINE | re.DOTALL)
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
        "        with:\n"
        "          path: |\n"
        "            ~/.cargo/bin/cargo-nextest*\n"
        "            ~/.install-action/bin/cargo-nextest*\n"
        "          key: ${{ steps.nextest_cache.outputs.cache-primary-key }}\n"
    )
    test_case.assertIn(expected_block, body)
    test_case.assertNotIn("- name: Cache cargo-nextest", body)


if __name__ == "__main__":
    unittest.main()
