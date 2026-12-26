import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
GRAPH_HELPER = ROOT / "scripts" / "ci-scope-graph.py"


class CiScopeWorkerPlanMixin:
    def _run_worker_plan(self, paths_text: str) -> list[str]:
        proc = subprocess.run(
            [sys.executable, str(GRAPH_HELPER), "--repo-root", str(ROOT), "--worker-plan"],
            input=paths_text,
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        return [line.rstrip("\r") for line in proc.stdout.splitlines()]

    def test_worker_plan_scoped_crate_and_allowlist_files(self) -> None:
        # 1. Scoped single-crate edit + non-Rust allowlist file outside fault/no_default closures.
        scoped_lines = self._run_worker_plan(
            "./crates/pqvcs-server-ops/src/lib.rs\n"
            "crates/pqvcs-server-ops/src/lib.rs\n"
            "README.md\n"
        )
        self.assertIn("fault=false", scoped_lines)
        self.assertIn("no_default=false", scoped_lines)
        self.assertIn("e5=true", scoped_lines)
        self.assertIn("FAIL_CLOSED=0", scoped_lines)
        self.assertEqual(
            [ln for ln in scoped_lines if ln.startswith("CRATE=")],
            ["CRATE=pqvcs-server-ops"],
        )
        self.assertEqual(
            [ln for ln in scoped_lines if ln.startswith("EXISTING=")],
            ["EXISTING=README.md", "EXISTING=crates/pqvcs-server-ops/src/lib.rs"],
        )
        self.assertEqual(
            [ln for ln in scoped_lines if ln.startswith("WILDCARD=")],
            ["WILDCARD=crates/pqvcs-server-ops/src/lib.rs"],
        )

        # 2. Scoped edit inside fault and no_default closures.
        kernel_lines = self._run_worker_plan("crates/pqvcs-kernel/src/lib.rs\n")
        self.assertIn("fault=true", kernel_lines)
        self.assertIn("no_default=true", kernel_lines)
        self.assertIn("e5=false", kernel_lines)
        self.assertIn("FAIL_CLOSED=0", kernel_lines)
        self.assertEqual(
            [ln for ln in kernel_lines if ln.startswith("CRATE=")],
            ["CRATE=pqvcs-kernel"],
        )
        self.assertEqual(
            [ln for ln in kernel_lines if ln.startswith("EXISTING=")],
            ["EXISTING=crates/pqvcs-kernel/src/lib.rs"],
        )
        self.assertEqual(
            [ln for ln in kernel_lines if ln.startswith("WILDCARD=")],
            ["WILDCARD=crates/pqvcs-kernel/src/lib.rs"],
        )

    def test_worker_plan_deleted_file_keeps_crate_without_existing_or_wildcard(self) -> None:
        deleted_lines = self._run_worker_plan(
            "crates/pqvcs-server-ops/src/deleted_file_does_not_exist.rs\n"
        )
        self.assertIn("fault=false", deleted_lines)
        self.assertIn("no_default=false", deleted_lines)
        self.assertIn("FAIL_CLOSED=0", deleted_lines)
        self.assertEqual(
            [ln for ln in deleted_lines if ln.startswith("CRATE=")],
            ["CRATE=pqvcs-server-ops"],
        )
        self.assertEqual([ln for ln in deleted_lines if ln.startswith("EXISTING=")], [])
        self.assertEqual([ln for ln in deleted_lines if ln.startswith("WILDCARD=")], [])

    def test_worker_plan_fail_closed_inputs(self) -> None:
        for label, payload in (
            ("empty", ""),
            ("fail_closed_pattern", "Cargo.toml\n"),
            ("unknown_path", "unclassified/top_level_file.txt\n"),
            ("unknown_crate", "crates/does-not-exist/src/lib.rs\n"),
        ):
            with self.subTest(case=label):
                fc_lines = self._run_worker_plan(payload)
                self.assertIn("fault=true", fc_lines)
                self.assertIn("no_default=true", fc_lines)
                self.assertIn("e5=true", fc_lines)
                self.assertIn("FAIL_CLOSED=1", fc_lines)
                self.assertEqual([ln for ln in fc_lines if ln.startswith("CRATE=")], [])
                self.assertEqual([ln for ln in fc_lines if ln.startswith("EXISTING=")], [])
                self.assertEqual([ln for ln in fc_lines if ln.startswith("WILDCARD=")], [])

    def test_worker_plan_single_crate_fixtures_and_non_rust_files(self) -> None:
        # 1. docs/onramp/format.md scopes to pqvcs-sign (no_default=true only, FAIL_CLOSED=0).
        format_lines = self._run_worker_plan("docs/onramp/format.md\n")
        self.assertIn("fault=false", format_lines)
        self.assertIn("no_default=true", format_lines)
        self.assertIn("e5=false", format_lines)
        self.assertIn("doctest=false", format_lines)
        self.assertIn("FAIL_CLOSED=0", format_lines)
        self.assertIn("CLIPPY_NO_DEFAULT=1", format_lines)
        self.assertEqual(
            [ln for ln in format_lines if ln.startswith("CRATE=")],
            ["CRATE=pqvcs-sign"],
        )
        self.assertEqual(
            [ln for ln in format_lines if ln.startswith("EXISTING=")],
            ["EXISTING=docs/onramp/format.md"],
        )
        self.assertEqual([ln for ln in format_lines if ln.startswith("WILDCARD=")], [])

        # 2. artifacts/*/*.schema.json scopes to pqvcs-evidence-gate-adapter (all secondary lanes false, FAIL_CLOSED=0).
        schema_path = "artifacts/m5-handoff/m5-handoff-packet.schema.json"
        schema_lines = self._run_worker_plan(f"{schema_path}\n")
        self.assertIn("fault=false", schema_lines)
        self.assertIn("no_default=false", schema_lines)
        self.assertIn("e5=false", schema_lines)
        self.assertIn("doctest=false", schema_lines)
        self.assertIn("FAIL_CLOSED=0", schema_lines)
        self.assertIn("CLIPPY_NO_DEFAULT=0", schema_lines)
        self.assertEqual(
            [ln for ln in schema_lines if ln.startswith("CRATE=")],
            ["CRATE=pqvcs-evidence-gate-adapter"],
        )
        self.assertEqual(
            [ln for ln in schema_lines if ln.startswith("EXISTING=")],
            [f"EXISTING={schema_path}"],
        )
        self.assertEqual([ln for ln in schema_lines if ln.startswith("WILDCARD=")], [])

        # 3. All 11 non-Rust files resolve with FAIL_CLOSED=0 and no crates.
        non_rust_paths = (
            "deploy/appliance/.env.example",
            "deploy/appliance/Dockerfile",
            "deploy/appliance/README.md",
            "deploy/appliance/docker-compose.yml",
            "packaging/homebrew/ordinality.rb.tmpl",
            "pyproject.toml",
            "scripts/__init__.py",
            "scripts/render-homebrew-formula.py",
            "scripts/fetch-release-binary.sh",
            "scripts/test_preview_release.py",
            "scripts/test_release_distribution.py",
            "actions/fetch-preview-binary.sh",
        )
        non_rust_lines = self._run_worker_plan("\n".join(non_rust_paths) + "\n")
        self.assertIn("fault=false", non_rust_lines)
        self.assertIn("no_default=false", non_rust_lines)
        self.assertIn("e5=false", non_rust_lines)
        self.assertIn("doctest=false", non_rust_lines)
        self.assertIn("FAIL_CLOSED=0", non_rust_lines)
        self.assertEqual([ln for ln in non_rust_lines if ln.startswith("CRATE=")], [])

        # 4. Missing mapped fixture crate manifest fails closed.
        missing_root = ROOT / "scripts" / "automation"
        plan = self._ci_scope_graph.compute_worker_plan(
            missing_root, ["docs/onramp/format.md"]
        )
        self.assertTrue(plan.fail_closed)
        self.assertEqual(plan.crates, ())