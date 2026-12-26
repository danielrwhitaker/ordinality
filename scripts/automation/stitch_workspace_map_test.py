"""Offline unit tests for the stitch_snapshot workspace-map fast path."""

from __future__ import annotations

import io
import json
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path

try:
    from scripts.automation import stitch_snapshot
except ModuleNotFoundError:
    import stitch_snapshot

ROOT = Path(__file__).resolve().parents[2]


class StitchWorkspaceMapTest(unittest.TestCase):
    def test_fast_cli_parser_supports_workspace_map(self) -> None:
        parsed = stitch_snapshot._fast_parse_args(
            ["workspace-map", "--repo-root", "/tmp/repo", "--compact"]
        )
        self.assertIsNotNone(parsed)
        assert parsed is not None
        self.assertEqual(parsed.command, "workspace-map")
        self.assertEqual(parsed.repo_root, Path("/tmp/repo"))
        self.assertTrue(parsed.compact)
        self.assertIsNone(stitch_snapshot._fast_parse_args(["workspace-map", "--help"]))

    def test_workspace_map_live_repo_parity_and_compact_cli(self) -> None:
        expected_crates = stitch_snapshot.parse_workspace_crates(ROOT)
        pretty_buf = io.StringIO()
        with redirect_stdout(pretty_buf):
            rc_pretty = stitch_snapshot.main(["workspace-map", "--repo-root", str(ROOT)])
        compact_buf = io.StringIO()
        with redirect_stdout(compact_buf):
            rc_compact = stitch_snapshot.main(
                ["workspace-map", "--repo-root", str(ROOT), "--compact"]
            )

        self.assertEqual(rc_pretty, 0)
        self.assertEqual(rc_compact, 0)
        pretty_out = pretty_buf.getvalue()
        compact_out = compact_buf.getvalue()
        self.assertEqual(len(compact_out.splitlines()), 1)
        self.assertNotIn(": ", compact_out)
        self.assertNotIn(", ", compact_out)
        self.assertLess(len(compact_out), len(pretty_out))

        payload = json.loads(pretty_out)
        self.assertEqual(payload, json.loads(compact_out))
        self.assertEqual(payload["schema"], stitch_snapshot.WORKSPACE_MAP_SCHEMA)
        self.assertEqual(payload["crateCount"], len(expected_crates))
        self.assertEqual([c["name"] for c in payload["crates"]], expected_crates)

        by_name = {c["name"]: c for c in payload["crates"]}
        self.assertEqual(by_name["pqvcs-kernel"]["path"], "crates/pqvcs-kernel")
        self.assertIn("pqvcs-path-guard", by_name["pqvcs-kernel"]["dependencies"])
        self.assertEqual(by_name["pqvcs-cli"]["path"], "crates/pqvcs-cli")
        self.assertIn("pqvcs-cli-core", by_name["pqvcs-cli"]["dependencies"])
        for entry in payload["crates"]:
            self.assertTrue(entry["path"].startswith("crates/"))
            self.assertEqual(entry["dependencies"], sorted(entry["dependencies"]))
            self.assertEqual(entry["devDependencies"], sorted(entry["devDependencies"]))
            self.assertEqual(entry["buildDependencies"], sorted(entry["buildDependencies"]))

    def test_workspace_map_resolves_workspace_and_target_path_deps_and_fails_closed(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp) / "repo"
            (repo / "crates" / "alpha").mkdir(parents=True)
            (repo / "crates" / "beta").mkdir(parents=True)
            (repo / "crates" / "gamma").mkdir(parents=True)
            (repo / "Cargo.toml").write_text(
                '[workspace]\nmembers = ["crates/alpha", "crates/beta", "crates/gamma"]\n\n'
                '[workspace.dependencies]\nalpha = { path = "crates/alpha" }\n'
                'serde = "=1.0.0"\n',
                encoding="utf-8",
            )
            (repo / "crates" / "alpha" / "Cargo.toml").write_text(
                '[package]\nname = "alpha"\nversion = "0.1.0"\n',
                encoding="utf-8",
            )
            (repo / "crates" / "beta" / "Cargo.toml").write_text(
                '[package]\nname = "beta"\nversion = "0.1.0"\n\n'
                '[dependencies]\nalpha.workspace = true\nserde.workspace = true\n\n'
                '[dev-dependencies]\ngamma = { path = "../gamma" }\n\n'
                '[target.\'cfg(unix)\'.build-dependencies]\nalpha = { path = "../alpha" }\n',
                encoding="utf-8",
            )
            (repo / "crates" / "gamma" / "Cargo.toml").write_text(
                '[package]\nname = "gamma"\nversion = "0.1.0"\n',
                encoding="utf-8",
            )

            ws_map = stitch_snapshot.build_workspace_map(repo)
            self.assertEqual(ws_map["crateCount"], 3)
            beta = {c["name"]: c for c in ws_map["crates"]}["beta"]
            self.assertEqual(beta["path"], "crates/beta")
            self.assertEqual(beta["dependencies"], ["alpha"])
            self.assertEqual(beta["devDependencies"], ["gamma"])
            self.assertEqual(beta["buildDependencies"], ["alpha"])

            # Member outside crates/ must fail closed.
            (repo / "sidecars" / "delta").mkdir(parents=True)
            (repo / "sidecars" / "delta" / "Cargo.toml").write_text(
                '[package]\nname = "delta"\nversion = "0.1.0"\n',
                encoding="utf-8",
            )
            (repo / "Cargo.toml").write_text(
                '[workspace]\nmembers = ["crates/alpha", "sidecars/delta"]\n',
                encoding="utf-8",
            )
            err_buf = io.StringIO()
            with redirect_stderr(err_buf):
                rc = stitch_snapshot.main(["workspace-map", "--repo-root", str(repo)])
            self.assertEqual(rc, 1)
            self.assertIn("outside 'crates/'", err_buf.getvalue())

            # Path dependency resolving outside crates/ must fail closed.
            (repo / "Cargo.toml").write_text(
                '[workspace]\nmembers = ["crates/alpha", "crates/beta"]\n',
                encoding="utf-8",
            )
            (repo / "crates" / "beta" / "Cargo.toml").write_text(
                '[package]\nname = "beta"\nversion = "0.1.0"\n\n'
                '[dependencies]\ndelta = { path = "../../sidecars/delta" }\n',
                encoding="utf-8",
            )
            err_buf2 = io.StringIO()
            with redirect_stderr(err_buf2):
                rc2 = stitch_snapshot.main(["workspace-map", "--repo-root", str(repo)])
            self.assertEqual(rc2, 1)
            self.assertIn("outside workspace 'crates/' members", err_buf2.getvalue())
