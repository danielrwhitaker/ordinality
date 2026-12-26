import importlib.util
import re
import sys
import tempfile
import unittest
from pathlib import Path
from types import ModuleType

ROOT = Path(__file__).resolve().parents[2]
REPRO_WORKFLOW = ROOT / ".github" / "workflows" / "repro.yml"
CI_SCOPE_GRAPH = ROOT / "scripts" / "ci-scope-graph.py"

REPRO_ROOTS = ("pqvcs-cli", "pqvcs-sign")
REQUIRED_EXCLUSIONS = (
    "!crates/*/tests/**",
    "!crates/*/examples/**",
    "!crates/*/benches/**",
)


def _load_ci_scope_graph() -> ModuleType:
    spec = importlib.util.spec_from_file_location("ci_scope_graph_repro_test", CI_SCOPE_GRAPH)
    if spec is None or spec.loader is None:
        raise RuntimeError(f"Failed to load module spec from {CI_SCOPE_GRAPH}")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _strip_yaml_scalar(raw: str) -> str:
    value = raw.strip()
    if len(value) >= 2 and value[0] == value[-1] and value[0] in ("'", '"'):
        return value[1:-1]
    if " #" in value:
        value = value.split(" #", 1)[0].rstrip()
    return value


def _extract_indented_block(lines: list[str], header_index: int, header_indent: int) -> list[str]:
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


def extract_trigger_paths(workflow_text: str) -> dict[str, list[str]]:
    """Extract `paths:` lists under `on.push` and `on.pull_request`."""
    lines = workflow_text.splitlines()
    on_block: list[str] | None = None
    for idx, line in enumerate(lines):
        if re.match(r"^on:\s*(?:#.*)?$", line):
            on_block = _extract_indented_block(lines, idx, 0)
            break

    if on_block is None:
        return {}

    triggers: dict[str, list[str]] = {}
    for idx, line in enumerate(on_block):
        event_match = re.match(r"^  (?P<event>[A-Za-z0-9_]+):\s*(?:#.*)?$", line)
        if not event_match:
            continue
        event = event_match.group("event")
        event_block = _extract_indented_block(on_block, idx, 2)
        for sub_idx, sub_line in enumerate(event_block):
            inline_match = re.match(r"^\s+paths:\s*\[(?P<items>[^\]]*)\]\s*(?:#.*)?$", sub_line)
            if inline_match:
                triggers[event] = [
                    _strip_yaml_scalar(item)
                    for item in inline_match.group("items").split(",")
                    if item.strip()
                ]
                break
            block_match = re.match(r"^(?P<indent>\s+)paths:\s*(?:#.*)?$", sub_line)
            if block_match:
                paths_block = _extract_indented_block(
                    event_block, sub_idx, len(block_match.group("indent"))
                )
                triggers[event] = [
                    _strip_yaml_scalar(item_line.strip()[2:])
                    for item_line in paths_block
                    if item_line.strip().startswith("- ")
                ]
                break

    return triggers


def compute_repro_closure_paths(
    repo_root: Path,
    roots: tuple[str, ...] = REPRO_ROOTS,
) -> tuple[frozenset[str], set[str]]:
    """Return (closure_packages, required_crate_glob_paths) excluding dev-dependencies."""
    graph_mod = _load_ci_scope_graph()
    member_dir_to_pkg, closures = graph_mod.load_workspace_closures(
        repo_root,
        roots=roots,
        include_root_dev=False,
    )
    root_pkgs, non_root_deps = closures["custom"]
    closure_pkgs = root_pkgs | non_root_deps
    pkg_to_member_dir = {pkg: member_dir for member_dir, pkg in member_dir_to_pkg.items()}
    required_paths = {f"{pkg_to_member_dir[pkg]}/**" for pkg in closure_pkgs}
    return closure_pkgs, required_paths


def find_missing_repro_paths(
    workflow_text: str,
    repo_root: Path,
    roots: tuple[str, ...] = REPRO_ROOTS,
) -> dict[str, list[str]]:
    """Return missing `crates/<crate>/**` entries per trigger (`push`, `pull_request`)."""
    _, required_paths = compute_repro_closure_paths(repo_root, roots=roots)
    trigger_paths = extract_trigger_paths(workflow_text)
    missing: dict[str, list[str]] = {}
    for event in ("push", "pull_request"):
        configured = set(trigger_paths.get(event, ()))
        absent = sorted(required_paths - configured)
        if absent:
            missing[event] = absent
    return missing


def _write_manifest(path: Path, content: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(content, encoding="utf-8")


class ReproWorkflowPathsTest(unittest.TestCase):
    def test_repro_workflow_push_and_pull_request_paths_are_identical(self) -> None:
        text = REPRO_WORKFLOW.read_text(encoding="utf-8")
        triggers = extract_trigger_paths(text)

        self.assertIn("push", triggers, ".github/workflows/repro.yml must define on.push.paths")
        self.assertIn(
            "pull_request",
            triggers,
            ".github/workflows/repro.yml must define on.pull_request.paths",
        )
        self.assertEqual(
            triggers["push"],
            triggers["pull_request"],
            "on.push.paths and on.pull_request.paths in .github/workflows/repro.yml must stay identical",
        )
        for exclusion in REQUIRED_EXCLUSIONS:
            self.assertIn(
                exclusion,
                triggers["push"],
                f"Expected exclusion {exclusion!r} in .github/workflows/repro.yml",
            )

    def test_repro_workflow_covers_non_dev_closure_of_cli_and_sign(self) -> None:
        closure_pkgs, required_paths = compute_repro_closure_paths(ROOT)
        self.assertNotIn(
            "pqvcs-dev-feature-unify",
            closure_pkgs,
            "dev-dependencies must be excluded from the repro workflow closure",
        )
        self.assertEqual(
            closure_pkgs,
            frozenset(
                {
                    "pqvcs-cli",
                    "pqvcs-cli-agent",
                    "pqvcs-cli-core",
                    "pqvcs-cli-engine",
                    "pqvcs-cli-git",
                    "pqvcs-cli-hosted",
                    "pqvcs-cli-inspect",
                    "pqvcs-cli-mutate",
                    "pqvcs-cli-proof",
                    "pqvcs-cli-rehearse",
                    "pqvcs-cli-runtime",
                    "pqvcs-cli-wc",
                    "pqvcs-hosted-client",
                    "pqvcs-hosted-net",
                    "pqvcs-kernel",
                    "pqvcs-kernel-primitives",
                    "pqvcs-keystore",
                    "pqvcs-path-guard",
                    "pqvcs-proof-verifier",
                    "pqvcs-server-error",
                    "pqvcs-sign",
                    "pqvcs-wire",
                    "pqvcs-wire-proofs",
                }
            ),
        )

        text = REPRO_WORKFLOW.read_text(encoding="utf-8")
        missing = find_missing_repro_paths(text, ROOT)
        self.assertEqual(
            missing,
            {},
            ".github/workflows/repro.yml is missing required workspace crate paths "
            f"for {REPRO_ROOTS}: {missing} (required: {sorted(required_paths)})",
        )

    def test_drift_check_fails_when_any_closure_crate_is_omitted(self) -> None:
        text = REPRO_WORKFLOW.read_text(encoding="utf-8")
        _, required_paths = compute_repro_closure_paths(ROOT)

        for crate_path in sorted(required_paths):
            with self.subTest(omitted_path=crate_path):
                mutated_lines = [
                    line for line in text.splitlines() if f"'{crate_path}'" not in line
                ]
                mutated_text = "\n".join(mutated_lines) + "\n"
                missing = find_missing_repro_paths(mutated_text, ROOT)
                self.assertEqual(
                    missing,
                    {
                        "push": [crate_path],
                        "pull_request": [crate_path],
                    },
                )

    def test_closure_excludes_dev_dependencies_and_tracks_transitive_deps(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp)
            _write_manifest(
                repo / "Cargo.toml",
                """[workspace]
members = [
  "crates/pqvcs-cli",
  "crates/pqvcs-sign",
  "crates/pqvcs-mid",
  "crates/pqvcs-leaf",
  "crates/pqvcs-dev-only",
  "crates/pqvcs-unrelated",
]

[workspace.dependencies]
pqvcs-dev-only = { path = "crates/pqvcs-dev-only" }
""",
            )
            _write_manifest(
                repo / "crates" / "pqvcs-cli" / "Cargo.toml",
                """[package]
name = "pqvcs-cli"
version = "0.1.0"

[dependencies]
pqvcs-mid = { path = "../pqvcs-mid" }

[dev-dependencies]
pqvcs-dev-only.workspace = true
""",
            )
            _write_manifest(
                repo / "crates" / "pqvcs-sign" / "Cargo.toml",
                """[package]
name = "pqvcs-sign"
version = "0.1.0"

[dependencies]
pqvcs-leaf = { path = "../pqvcs-leaf" }
""",
            )
            _write_manifest(
                repo / "crates" / "pqvcs-mid" / "Cargo.toml",
                """[package]
name = "pqvcs-mid"
version = "0.1.0"

[dependencies]
pqvcs-leaf = { path = "../pqvcs-leaf" }
""",
            )
            _write_manifest(
                repo / "crates" / "pqvcs-leaf" / "Cargo.toml",
                """[package]
name = "pqvcs-leaf"
version = "0.1.0"
""",
            )
            _write_manifest(
                repo / "crates" / "pqvcs-dev-only" / "Cargo.toml",
                """[package]
name = "pqvcs-dev-only"
version = "0.1.0"
""",
            )
            _write_manifest(
                repo / "crates" / "pqvcs-unrelated" / "Cargo.toml",
                """[package]
name = "pqvcs-unrelated"
version = "0.1.0"
""",
            )

            closure_pkgs, required_paths = compute_repro_closure_paths(repo)
            self.assertEqual(
                closure_pkgs,
                frozenset({"pqvcs-cli", "pqvcs-sign", "pqvcs-mid", "pqvcs-leaf"}),
            )
            self.assertEqual(
                required_paths,
                {
                    "crates/pqvcs-cli/**",
                    "crates/pqvcs-sign/**",
                    "crates/pqvcs-mid/**",
                    "crates/pqvcs-leaf/**",
                },
            )

            workflow = """name: repro
on:
  push:
    branches: [main]
    paths:
      - 'crates/pqvcs-cli/**'
      - 'crates/pqvcs-sign/**'
      - 'crates/pqvcs-mid/**'
  pull_request:
    branches: [main]
    paths:
      - 'crates/pqvcs-cli/**'
      - 'crates/pqvcs-sign/**'
      - 'crates/pqvcs-mid/**'
"""
            self.assertEqual(
                find_missing_repro_paths(workflow, repo),
                {
                    "push": ["crates/pqvcs-leaf/**"],
                    "pull_request": ["crates/pqvcs-leaf/**"],
                },
            )

    def test_run_tests_maps_repro_workflow_and_manifests_to_this_module(self) -> None:
        automation_dir = ROOT / "scripts" / "automation"
        try:
            from scripts.automation import run_tests
        except ModuleNotFoundError:
            import run_tests

        discovered = run_tests.discover_test_modules(automation_dir)
        for path in (
            ".github/workflows/repro.yml",
            "Cargo.toml",
            "scripts/ci-scope-graph.py",
            "crates/pqvcs-cli/Cargo.toml",
            "crates/pqvcs-sign/Cargo.toml",
        ):
            with self.subTest(path=path):
                selected = run_tests.select_modules_for_paths([path], discovered)
                self.assertIn("test_repro_paths", selected)


if __name__ == "__main__":
    unittest.main()
