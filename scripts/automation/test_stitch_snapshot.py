"""Offline unit tests for scripts/automation/stitch_snapshot.py."""

from __future__ import annotations

import io
import json
import sys
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path
from unittest import mock

AUTOMATION_DIR = Path(__file__).resolve().parent

try:
    from scripts.automation import stitch_snapshot
    from scripts.automation.stitch_workspace_map_test import StitchWorkspaceMapTest
except ModuleNotFoundError:
    import stitch_snapshot
    from stitch_workspace_map_test import StitchWorkspaceMapTest

ROOT = Path(__file__).resolve().parents[2]


def _sample_spannercg() -> dict[str, object]:
    return {
        "repo": "Ordinality-Labs/ordinality",
        "project": "ordinality-spannercg",
        "instance": "spannercg-free",
        "status": "ready",
        "files": 741,
        "nodes": 39700,
        "edges": 195000,
        "references_resolved_pct": 99.2,
    }


def _sample_ord_cli(*, status_ok: bool = True) -> dict[str, object]:
    status_envelope: dict[str, object]
    if status_ok:
        status_envelope = {
            "schema": "ordinality.cli.v1",
            "command": "status",
            "ok": True,
            "data": {
                "working_copy": "ord-change:abcd1234",
                "working_copy_prefix": "ord-chan",
                "parent": None,
                "parent_prefix": None,
                "changes": [],
                "conflicts": [],
                "unmaterialized_paths": [],
                "pending_paths": [],
                "too_large": [],
                "rescues": [],
                "portability_warnings": [],
                "git": None,
                "warnings": [],
            },
        }
    else:
        status_envelope = {
            "schema": "ordinality.cli.v1",
            "command": "status",
            "ok": False,
            "error": {
                "kind": "no_repository",
                "message": "not in an ord repository",
            },
        }
    return {
        "available": True,
        "binary": "target/debug/ord",
        "version": {
            "schema": "ordinality.cli.v1",
            "command": "version",
            "ok": True,
            "data": {
                "product": "Ordinality",
                "binary": "ord",
                "version": "0.1.0",
                "package": "pqvcs-cli",
            },
        },
        "status": status_envelope,
    }


def _create_mini_repo(base: Path, crates: list[str], doc_crates: list[str]) -> Path:
    base.mkdir(parents=True, exist_ok=True)
    members = ", ".join(f'"crates/{name}"' for name in crates)
    (base / "Cargo.toml").write_text(
        f"[workspace]\nresolver = \"2\"\nmembers = [{members}]\n",
        encoding="utf-8",
    )
    for name in crates:
        (base / "crates" / name).mkdir(parents=True, exist_ok=True)
    (base / "AGENTS.md").write_text("# Agents\n", encoding="utf-8")
    ctx_dir = base / "docs" / "agent-context"
    ctx_dir.mkdir(parents=True, exist_ok=True)
    crate_lines = "\n".join(f"- `crates/{name}/` - {name}." for name in doc_crates)
    (ctx_dir / "architecture.md").write_text(
        f"# Workspace architecture\n\n## Crates\n\n{crate_lines}\n\n## Entry points\n",
        encoding="utf-8",
    )
    (ctx_dir / "conventions.md").write_text("# Conventions\n", encoding="utf-8")
    return base


class StitchSnapshotTest(unittest.TestCase):
    def test_live_repo_crates_and_architecture_doc_match(self) -> None:
        crates = stitch_snapshot.parse_workspace_crates(ROOT)
        self.assertEqual(len(crates), 49)
        self.assertIn("pqvcs-path-guard", crates)
        self.assertIn("pqvcs-kernel-test-support", crates)
        self.assertIn("pqvcs-cli-core", crates)
        self.assertIn("pqvcs-cli-runtime", crates)
        self.assertIn("pqvcs-cli-hosted", crates)
        self.assertIn("pqvcs-cli-wc", crates)
        self.assertIn("pqvcs-cli-git", crates)
        self.assertIn("pqvcs-cli-engine", crates)
        self.assertIn("pqvcs-cli-proof", crates)
        self.assertIn("pqvcs-cli-rehearse", crates)
        self.assertIn("pqvcs-cli-agent", crates)
        self.assertIn("pqvcs-cli-inspect", crates)
        self.assertIn("pqvcs-cli-mutate", crates)
        self.assertIn("pqvcs-cli-test-support", crates)
        self.assertIn("pqvcs-hosted-client", crates)
        self.assertIn("pqvcs-proof-verifier", crates)
        self.assertIn("pqvcs-m8-production-adapter", crates)
        self.assertIn("pqvcs-m8-production-service", crates)
        self.assertIn("pqvcs-wire", crates)
        self.assertIn("pqvcs-wire-proofs", crates)
        self.assertIn("pqvcs-wire-test-support", crates)
        self.assertIn("pqvcs-sign-test-support", crates)
        self.assertIn("pqvcs-server-sim-test-support", crates)
        self.assertIn("pqvcs-test-git-shim", crates)
        self.assertIn("pqvcs-nextest-adapter-common", crates)
        self.assertIn("pqvcs-server-hosted-types", crates)
        self.assertIn("pqvcs-server-proofs", crates)
        self.assertEqual(stitch_snapshot.check_context_doc_drift(ROOT), [])
        self.assertEqual(stitch_snapshot.run_offline_check(ROOT), [])

    def test_snapshot_assembly_succeeds_with_clean_tree_and_spannercg(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo = _create_mini_repo(
                Path(tmp),
                ["pqvcs-kernel", "pqvcs-wire"],
                ["pqvcs-kernel", "pqvcs-wire"],
            )
            clean_git = {
                "branch": "main",
                "head": "2290fcf0",
                "head_full": "2" * 40,
                "dirty_count": 0,
                "dirty_sample": [],
                "recent_commits": ["2290fcf0 test commit"],
            }
            with (
                mock.patch.object(stitch_snapshot, "collect_git_state", return_value=clean_git),
                mock.patch.object(
                    stitch_snapshot, "collect_ord_cli", return_value=_sample_ord_cli()
                ),
            ):
                payload = stitch_snapshot.build_snapshot(repo, spannercg=_sample_spannercg())

            self.assertEqual(payload["schema"], "ordinality.stitch.snapshot.v1")
            self.assertEqual(payload["crates"], ["pqvcs-kernel", "pqvcs-wire"])
            self.assertEqual(payload["git"]["dirty_count"], 0)
            self.assertEqual(payload["spannercg"]["project"], "ordinality-spannercg")
            self.assertTrue(payload["ordCli"]["status"]["ok"])
            self.assertIn("AGENTS.md", payload["docHashes"])
            self.assertIn("docs/agent-context/architecture.md", payload["docHashes"])

    def test_build_snapshot_rejects_dirty_working_tree(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo = _create_mini_repo(Path(tmp), ["pqvcs-kernel"], ["pqvcs-kernel"])
            dirty_git = {
                "branch": "main",
                "head": "b49b5f2a",
                "head_full": "b" * 40,
                "dirty_count": 3,
                "dirty_sample": ["M  Cargo.toml", "M  AGENTS.md", "?? tmp.txt"],
                "recent_commits": [],
            }
            with (
                mock.patch.object(stitch_snapshot, "collect_git_state", return_value=dirty_git),
                mock.patch.object(
                    stitch_snapshot, "collect_ord_cli", return_value=_sample_ord_cli()
                ),
            ):
                with self.assertRaisesRegex(ValueError, "working tree is dirty"):
                    stitch_snapshot.build_snapshot(repo, spannercg=_sample_spannercg())

    def test_build_snapshot_rejects_missing_or_invalid_spannercg(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo = _create_mini_repo(Path(tmp), ["pqvcs-kernel"], ["pqvcs-kernel"])
            clean_git = {
                "branch": "main",
                "head": "2290fcf0",
                "head_full": "2" * 40,
                "dirty_count": 0,
                "dirty_sample": [],
                "recent_commits": [],
            }
            with (
                mock.patch.object(stitch_snapshot, "collect_git_state", return_value=clean_git),
                mock.patch.object(
                    stitch_snapshot, "collect_ord_cli", return_value=_sample_ord_cli()
                ),
            ):
                with self.assertRaisesRegex(ValueError, "spannercg block is missing or empty"):
                    stitch_snapshot.build_snapshot(repo, spannercg=None)

        bad_errors = stitch_snapshot.validate_spannercg_block(
            {"repo": "Ordinality-Labs/ordinality", "project": "p", "status": "error"}
        )
        self.assertTrue(any("unhealthy" in e for e in bad_errors), bad_errors)
        self.assertTrue(any("positive integer" in e for e in bad_errors), bad_errors)

        cred_errors = stitch_snapshot.validate_spannercg_block(
            {**_sample_spannercg(), "api_key": "never-store-this"}
        )
        self.assertTrue(any("credential field" in e for e in cred_errors), cred_errors)

    def test_ord_cli_status_rejects_clap_argument_error_string(self) -> None:
        errors = stitch_snapshot.validate_ord_cli_envelope(
            "error: unexpected argument '--json' found\n\nUsage: ord status\n",
            "status",
        )
        self.assertTrue(errors)
        self.assertIn("invalid CLI JSON", errors[0])

    def test_context_doc_drift_detects_missing_crate_and_hash_changes(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo = _create_mini_repo(
                Path(tmp),
                ["pqvcs-kernel", "pqvcs-wire", "pqvcs-nextest-adapter-common"],
                ["pqvcs-kernel"],
            )
            drift = stitch_snapshot.check_context_doc_drift(repo)
            self.assertEqual(len(drift), 1)
            self.assertIn("pqvcs-wire", drift[0])
            self.assertIn("pqvcs-nextest-adapter-common", drift[0])

            # Fix architecture.md, capture hashes, then mutate AGENTS.md to test hash drift.
            _create_mini_repo(
                Path(tmp),
                ["pqvcs-kernel", "pqvcs-wire", "pqvcs-nextest-adapter-common"],
                ["pqvcs-kernel", "pqvcs-wire", "pqvcs-nextest-adapter-common"],
            )
            baseline_hashes = stitch_snapshot.collect_doc_hashes(repo)
            self.assertEqual(
                stitch_snapshot.check_context_doc_drift(repo, expected_hashes=baseline_hashes),
                [],
            )

            (repo / "AGENTS.md").write_text("# Agents\nUpdated guidance.\n", encoding="utf-8")
            hash_drift = stitch_snapshot.check_context_doc_drift(
                repo, expected_hashes=baseline_hashes
            )
            self.assertEqual(len(hash_drift), 1)
            self.assertIn("AGENTS.md", hash_drift[0])

    def test_cli_validate_subcommand_accepts_valid_snapshot_file(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            repo = _create_mini_repo(tmp_path / "repo", ["pqvcs-kernel"], ["pqvcs-kernel"])
            snapshot_file = tmp_path / "snapshot.json"
            payload = {
                "schema": "ordinality.stitch.snapshot.v1",
                "collectedAt": "2026-12-21T16:55:16+00:00",
                "repo": "ordinality",
                "git": {"branch": "main", "head": "2290fcf0", "dirty_count": 0},
                "crates": ["pqvcs-kernel"],
                "docHashes": stitch_snapshot.collect_doc_hashes(repo),
                "ordCli": _sample_ord_cli(status_ok=False),
                "spannercg": _sample_spannercg(),
            }
            snapshot_file.write_text(json.dumps(payload), encoding="utf-8")
            rc = stitch_snapshot.main(
                ["validate", str(snapshot_file), "--repo-root", str(repo)]
            )
            self.assertEqual(rc, 0)

    def test_validate_spannercg_references_resolved_pct(self) -> None:
        base = _sample_spannercg()
        self.assertEqual(stitch_snapshot.validate_spannercg_block(base), [])

        # Missing references_resolved_pct must fail.
        missing = dict(base)
        del missing["references_resolved_pct"]
        errors = stitch_snapshot.validate_spannercg_block(missing)
        self.assertTrue(any("references_resolved_pct" in e for e in errors), errors)

        # Invalid values: 0, 0.0, negative, > 100, booleans, non-numbers, non-finite.
        for bad_val in (0, 0.0, -1, -0.5, 100.01, 101, True, False, "99.2", float("nan"), float("inf")):
            candidate = {**base, "references_resolved_pct": bad_val}
            errors = stitch_snapshot.validate_spannercg_block(candidate)
            self.assertTrue(
                any("references_resolved_pct" in e for e in errors),
                f"expected error for references_resolved_pct={bad_val!r}, got {errors}",
            )

        # Valid values at top level (int and float, up to 100).
        for good_val in (1, 0.1, 99.5, 100, 100.0):
            candidate = {**base, "references_resolved_pct": good_val}
            self.assertEqual(stitch_snapshot.validate_spannercg_block(candidate), [])

        # Valid value nested under stats.
        nested = {
            "repo": "Ordinality-Labs/ordinality",
            "project": "ordinality-spannercg",
            "status": "ready",
            "stats": {
                "files": 741,
                "nodes": 39700,
                "edges": 195000,
                "references_resolved_pct": 98.5,
            },
        }
        self.assertEqual(stitch_snapshot.validate_spannercg_block(nested), [])

    def test_cli_build_compact_outputs_single_line_json(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            repo = _create_mini_repo(tmp_path / "repo", ["pqvcs-kernel"], ["pqvcs-kernel"])
            spannercg_file = tmp_path / "spannercg.json"
            spannercg_file.write_text(json.dumps(_sample_spannercg()), encoding="utf-8")
            clean_git = {
                "branch": "main",
                "head": "2290fcf0",
                "head_full": "2" * 40,
                "dirty_count": 0,
                "dirty_sample": [],
                "recent_commits": ["2290fcf0 test commit"],
            }
            with (
                mock.patch.object(stitch_snapshot, "collect_git_state", return_value=clean_git),
                mock.patch.object(
                    stitch_snapshot, "collect_ord_cli", return_value=_sample_ord_cli()
                ),
            ):
                compact_buf = io.StringIO()
                with redirect_stdout(compact_buf):
                    rc_compact = stitch_snapshot.main(
                        [
                            "build",
                            "--repo-root",
                            str(repo),
                            "--spannercg-json",
                            str(spannercg_file),
                            "--compact",
                        ]
                    )
                pretty_buf = io.StringIO()
                with redirect_stdout(pretty_buf):
                    rc_pretty = stitch_snapshot.main(
                        [
                            "build",
                            "--repo-root",
                            str(repo),
                            "--spannercg-json",
                            str(spannercg_file),
                        ]
                    )

            self.assertEqual(rc_compact, 0)
            self.assertEqual(rc_pretty, 0)
            compact_out = compact_buf.getvalue()
            pretty_out = pretty_buf.getvalue()
            self.assertEqual(len(compact_out.splitlines()), 1)
            self.assertNotIn(": ", compact_out)
            self.assertNotIn(", ", compact_out)
            self.assertLess(len(compact_out), len(pretty_out))
            self.assertEqual(json.loads(compact_out)["schema"], "ordinality.stitch.snapshot.v1")
            self.assertEqual(json.loads(pretty_out)["schema"], "ordinality.stitch.snapshot.v1")

    def test_context_doc_drift_detects_broken_links_and_brace_paths(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo = _create_mini_repo(Path(tmp), ["pqvcs-kernel"], ["pqvcs-kernel"])
            src_dir = repo / "crates" / "pqvcs-kernel" / "src"
            src_dir.mkdir(parents=True, exist_ok=True)
            (src_dir / "alpha.rs").write_text("// alpha\n", encoding="utf-8")
            (src_dir / "beta.rs").write_text("// beta\n", encoding="utf-8")
            (repo / "docs" / "guide.md").write_text("# Guide\n", encoding="utf-8")

            map_doc = repo / "docs" / "agent-context" / "map.md"
            map_doc.write_text(
                "# Map\n\n"
                "See [guide](../guide.md) and `crates/pqvcs-kernel/src/{alpha,beta}.rs`.\n",
                encoding="utf-8",
            )
            self.assertEqual(stitch_snapshot.check_context_doc_drift(repo), [])

            # Break both a relative link and a brace-expanded backticked path.
            map_doc.write_text(
                "# Map\n\n"
                "See [missing](../missing.md) and `crates/pqvcs-kernel/src/{alpha,deleted}.rs`.\n",
                encoding="utf-8",
            )
            drift = stitch_snapshot.check_context_doc_drift(repo)
            self.assertEqual(len(drift), 2, drift)
            self.assertTrue(any("../missing.md" in err for err in drift), drift)
            self.assertTrue(
                any("crates/pqvcs-kernel/src/deleted.rs" in err for err in drift), drift
            )

    def test_collect_git_state_uses_at_most_two_subprocesses_and_matches_porcelain_v1(
        self,
    ) -> None:
        import subprocess

        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp)
            git_env = {
                "GIT_AUTHOR_NAME": "Test User",
                "GIT_AUTHOR_EMAIL": "test@example.com",
                "GIT_COMMITTER_NAME": "Test User",
                "GIT_COMMITTER_EMAIL": "test@example.com",
            }

            def run_git(*args: str) -> str:
                return subprocess.run(
                    ["git", *args],
                    cwd=str(repo),
                    check=True,
                    stdout=subprocess.PIPE,
                    stderr=subprocess.PIPE,
                    text=True,
                    env=git_env,
                ).stdout

            run_git("init", "-b", "main")
            (repo / "a.txt").write_text("alpha\n", encoding="utf-8")
            (repo / "b.txt").write_text("beta\n", encoding="utf-8")
            run_git("add", ".")
            run_git("commit", "-m", "initial commit")
            for idx in range(1, 7):
                (repo / "a.txt").write_text(f"alpha {idx}\n", encoding="utf-8")
                run_git("add", "a.txt")
                run_git("commit", "-m", f"commit {idx}")

            # Clean state: verify <= 2 git subprocesses and exact field parity.
            real_start_git = stitch_snapshot._start_git
            with mock.patch.object(stitch_snapshot, "_start_git", wraps=real_start_git) as git_spy:
                state = stitch_snapshot.collect_git_state(repo, recent_commits=5)
                self.assertEqual(git_spy.call_count, 2)

            self.assertEqual(state["branch"], "main")
            expected_full = run_git("rev-parse", "HEAD").strip()
            self.assertEqual(state["head_full"], expected_full)
            self.assertEqual(state["head"], expected_full[:8])
            self.assertEqual(state["dirty_count"], 0)
            self.assertEqual(state["dirty_sample"], [])
            self.assertEqual(len(state["recent_commits"]), 5)

            # recent_commits=0 should spawn only 1 git subprocess.
            with mock.patch.object(stitch_snapshot, "_start_git", wraps=real_start_git) as git_spy:
                state_no_log = stitch_snapshot.collect_git_state(repo, recent_commits=0)
                self.assertEqual(git_spy.call_count, 1)
            self.assertEqual(state_no_log["recent_commits"], [])

            # Dirty state: modified unstaged, staged rename, and untracked file.
            (repo / "a.txt").write_text("modified unstaged\n", encoding="utf-8")
            run_git("mv", "b.txt", "b_renamed.txt")
            (repo / "untracked.txt").write_text("new\n", encoding="utf-8")

            expected_v1 = [
                line
                for line in run_git("status", "--porcelain=v1").splitlines()
                if line.strip()
            ]
            dirty_state = stitch_snapshot.collect_git_state(repo, recent_commits=5)
            self.assertEqual(dirty_state["dirty_count"], len(expected_v1))
            self.assertEqual(dirty_state["dirty_sample"], expected_v1)

            # Detached HEAD should normalize branch to "HEAD".
            run_git("reset", "--hard", "HEAD")
            (repo / "untracked.txt").unlink()
            run_git("checkout", "--detach", "HEAD")
            detached_state = stitch_snapshot.collect_git_state(repo, recent_commits=2)
            self.assertEqual(detached_state["branch"], "HEAD")
            self.assertEqual(len(detached_state["recent_commits"]), 2)

    def test_index_directories_batches_git_ls_files_and_falls_back_on_non_git_dir(self) -> None:
        rel_dirs = tuple(rel_dir for _, rel_dir in stitch_snapshot.SNAPSHOT_INDEX_DIRS)

        # On a Git checkout (ROOT), _index_directories uses one batched git ls-files call.
        real_git = stitch_snapshot._git
        with mock.patch.object(stitch_snapshot, "_git", wraps=real_git) as git_spy:
            full_indexes = stitch_snapshot._index_directories(ROOT, rel_dirs, include_sample=True)
            self.assertEqual(git_spy.call_count, 1)
            self.assertEqual(git_spy.call_args.args[1], "ls-files")

        for rel_dir in rel_dirs:
            self.assertGreater(full_indexes[rel_dir]["count"], 0)
            self.assertIn("sample", full_indexes[rel_dir])
            self.assertLessEqual(len(full_indexes[rel_dir]["sample"]), 20)

        with mock.patch.object(stitch_snapshot, "_git", wraps=real_git) as git_spy:
            compact_indexes = stitch_snapshot._index_directories(
                ROOT, rel_dirs, include_sample=False
            )
            self.assertEqual(git_spy.call_count, 1)

        for rel_dir in rel_dirs:
            self.assertEqual(compact_indexes[rel_dir]["count"], full_indexes[rel_dir]["count"])
            self.assertNotIn("sample", compact_indexes[rel_dir])

        # On a non-Git temporary directory, falls back cleanly to Path.rglob("*") without calling git.
        with tempfile.TemporaryDirectory() as tmp:
            repo = _create_mini_repo(Path(tmp), ["pqvcs-kernel"], ["pqvcs-kernel"])
            (repo / "scripts").mkdir(parents=True, exist_ok=True)
            (repo / "scripts" / "check.sh").write_text("#!/bin/sh\n", encoding="utf-8")

            with mock.patch.object(stitch_snapshot, "_git", wraps=real_git) as git_spy:
                fallback_full = stitch_snapshot._index_directories(
                    repo, rel_dirs, include_sample=True
                )
                fallback_compact = stitch_snapshot._index_directories(
                    repo, rel_dirs, include_sample=False
                )
                self.assertEqual(git_spy.call_count, 0)

            self.assertEqual(fallback_full["docs"]["count"], 2)
            self.assertEqual(
                fallback_full["docs"]["sample"],
                ["docs/agent-context/architecture.md", "docs/agent-context/conventions.md"],
            )
            self.assertEqual(fallback_full["scripts"], {"count": 1, "sample": ["scripts/check.sh"]})
            self.assertEqual(fallback_full["artifacts"], {"count": 0, "sample": []})
            self.assertEqual(fallback_compact["docs"], {"count": 2})
            self.assertEqual(fallback_compact["scripts"], {"count": 1})
            self.assertEqual(fallback_compact["artifacts"], {"count": 0})

    def test_single_pass_validation_parses_crates_and_hashes_docs_once(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo = _create_mini_repo(Path(tmp), ["pqvcs-kernel", "pqvcs-wire"], ["pqvcs-kernel", "pqvcs-wire"])
            clean_git = {
                "branch": "main",
                "head": "2290fcf0",
                "head_full": "2" * 40,
                "dirty_count": 0,
                "dirty_sample": [],
                "recent_commits": ["2290fcf0 test commit"],
            }
            real_parse = stitch_snapshot.parse_workspace_crates
            real_hashes = stitch_snapshot.collect_doc_hashes

            with (
                mock.patch.object(stitch_snapshot, "collect_git_state", return_value=clean_git),
                mock.patch.object(
                    stitch_snapshot, "collect_ord_cli", return_value=_sample_ord_cli()
                ),
                mock.patch.object(
                    stitch_snapshot, "parse_workspace_crates", wraps=real_parse
                ) as parse_spy,
                mock.patch.object(
                    stitch_snapshot, "collect_doc_hashes", wraps=real_hashes
                ) as hash_spy,
            ):
                stitch_snapshot.build_snapshot(repo, spannercg=_sample_spannercg(), compact=True)
                self.assertEqual(parse_spy.call_count, 1)
                self.assertEqual(hash_spy.call_count, 1)

            with (
                mock.patch.object(
                    stitch_snapshot, "parse_workspace_crates", wraps=real_parse
                ) as parse_spy,
                mock.patch.object(
                    stitch_snapshot, "collect_doc_hashes", wraps=real_hashes
                ) as hash_spy,
            ):
                errors = stitch_snapshot.run_offline_check(repo)
                self.assertEqual(errors, [])
                self.assertEqual(parse_spy.call_count, 1)
                self.assertEqual(hash_spy.call_count, 1)

    def test_compact_payload_trims_lists_while_non_compact_preserves_full_fields(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            repo = _create_mini_repo(tmp_path / "repo", ["pqvcs-kernel"], ["pqvcs-kernel"])
            spannercg_file = tmp_path / "spannercg.json"
            spannercg_file.write_text(json.dumps(_sample_spannercg()), encoding="utf-8")

            twenty_commits = [f"{idx:08x} commit {idx}" for idx in range(20)]

            def fake_git(_repo_root: Path, *, recent_commits: int = 20) -> dict[str, object]:
                return {
                    "branch": "main",
                    "head": "2290fcf0",
                    "head_full": "2" * 40,
                    "dirty_count": 0,
                    "dirty_sample": [],
                    "recent_commits": twenty_commits[:recent_commits],
                }

            with (
                mock.patch.object(stitch_snapshot, "collect_git_state", side_effect=fake_git),
                mock.patch.object(
                    stitch_snapshot, "collect_ord_cli", return_value=_sample_ord_cli()
                ),
            ):
                compact_buf = io.StringIO()
                with redirect_stdout(compact_buf):
                    rc_compact = stitch_snapshot.main(
                        [
                            "build",
                            "--repo-root",
                            str(repo),
                            "--spannercg-json",
                            str(spannercg_file),
                            "--compact",
                        ]
                    )
                custom_buf = io.StringIO()
                with redirect_stdout(custom_buf):
                    rc_custom = stitch_snapshot.main(
                        [
                            "build",
                            "--repo-root",
                            str(repo),
                            "--spannercg-json",
                            str(spannercg_file),
                            "--compact",
                            "--recent-commits",
                            "2",
                        ]
                    )
                full_buf = io.StringIO()
                with redirect_stdout(full_buf):
                    rc_full = stitch_snapshot.main(
                        [
                            "build",
                            "--repo-root",
                            str(repo),
                            "--spannercg-json",
                            str(spannercg_file),
                        ]
                    )

            self.assertEqual(rc_compact, 0)
            self.assertEqual(rc_custom, 0)
            self.assertEqual(rc_full, 0)

            compact_payload = json.loads(compact_buf.getvalue())
            custom_payload = json.loads(custom_buf.getvalue())
            full_payload = json.loads(full_buf.getvalue())

            self.assertEqual(len(compact_payload["git"]["recent_commits"]), 5)
            self.assertEqual(len(custom_payload["git"]["recent_commits"]), 2)
            self.assertEqual(len(full_payload["git"]["recent_commits"]), 20)

            for index_key, _ in stitch_snapshot.SNAPSHOT_INDEX_DIRS:
                self.assertIn("count", compact_payload[index_key])
                self.assertNotIn("sample", compact_payload[index_key])
                self.assertIn("count", full_payload[index_key])
                self.assertIn("sample", full_payload[index_key])

            # Both compact and full payloads pass validate_snapshot.
            self.assertEqual(
                stitch_snapshot.validate_snapshot(compact_payload, repo_root=repo), []
            )
            self.assertEqual(
                stitch_snapshot.validate_snapshot(full_payload, repo_root=repo), []
            )

    def test_live_repo_compact_snapshot_is_under_3500_bytes_and_validates(self) -> None:
        payload = stitch_snapshot.build_snapshot(
            ROOT,
            spannercg=_sample_spannercg(),
            require_clean=False,
            compact=True,
        )
        rendered = json.dumps(payload, separators=(",", ":")) + "\n"
        self.assertLess(len(rendered.encode("utf-8")), 3500)
        self.assertLessEqual(len(payload["git"]["recent_commits"]), 5)
        for index_key, _ in stitch_snapshot.SNAPSHOT_INDEX_DIRS:
            self.assertIn("count", payload[index_key])
            self.assertNotIn("sample", payload[index_key])
        self.assertEqual(
            stitch_snapshot.validate_snapshot(payload, repo_root=ROOT, require_clean=False),
            [],
        )

    def test_live_repo_compact_build_median_latency_under_80ms(self) -> None:
        import os
        import statistics
        import time

        if os.name == "nt":
            self.skipTest("Windows process creation latency exceeds POSIX 80 ms target")
        # Warmup once so OS filesystem/git caches are hot.
        stitch_snapshot.build_snapshot(
            ROOT, spannercg=_sample_spannercg(), require_clean=False, compact=True
        )
        samples_ms: list[float] = []
        for _ in range(5):
            t0 = time.perf_counter()
            stitch_snapshot.build_snapshot(
                ROOT, spannercg=_sample_spannercg(), require_clean=False, compact=True
            )
            samples_ms.append((time.perf_counter() - t0) * 1000.0)
        median_ms = statistics.median(samples_ms)
        self.assertLess(
            median_ms,
            80.0,
            f"compact build_snapshot median {median_ms:.1f} ms exceeded 80 ms target (samples={samples_ms})",
        )

    def test_module_import_defers_heavy_stdlib_modules(self) -> None:
        import subprocess

        probe = (
            "import sys; "
            "import scripts.automation.stitch_snapshot; "
            "loaded = [m for m in ('argparse', 'shutil', 'tomllib', 'typing', 'hashlib', 'json', 'datetime') if m in sys.modules]; "
            "print(','.join(loaded))"
        )
        proc = subprocess.run(
            [sys.executable, "-c", probe],
            cwd=str(ROOT),
            check=True,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )
        self.assertEqual(proc.stdout.strip(), "")

    def test_collect_git_state_handles_unborn_head_without_failing(self) -> None:
        import subprocess

        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp)
            subprocess.run(
                ["git", "init", "-b", "main"],
                cwd=str(repo),
                check=True,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
            )
            state = stitch_snapshot.collect_git_state(repo, recent_commits=5)
            self.assertEqual(state["branch"], "main")
            self.assertEqual(state["head"], "")
            self.assertEqual(state["head_full"], "")
            self.assertEqual(state["recent_commits"], [])

    def test_fast_cli_parser_matches_argparse_and_falls_back_on_help_or_errors(self) -> None:
        parsed_build = stitch_snapshot._fast_parse_args(
            [
                "build",
                "--repo-root=/tmp/repo",
                "--spannercg-json",
                "/tmp/cg.json",
                "--ord-bin",
                "/tmp/ord",
                "--allow-dirty",
                "--allow-missing-spannercg",
                "--compact",
                "--recent-commits=3",
                "--output",
                "/tmp/out.json",
            ]
        )
        self.assertIsNotNone(parsed_build)
        assert parsed_build is not None
        self.assertEqual(parsed_build.command, "build")
        self.assertEqual(parsed_build.repo_root, Path("/tmp/repo"))
        self.assertEqual(parsed_build.spannercg_json, Path("/tmp/cg.json"))
        self.assertEqual(parsed_build.ord_bin, "/tmp/ord")
        self.assertTrue(parsed_build.allow_dirty)
        self.assertTrue(parsed_build.allow_missing_spannercg)
        self.assertTrue(parsed_build.compact)
        self.assertEqual(parsed_build.recent_commits, 3)
        self.assertEqual(parsed_build.output, Path("/tmp/out.json"))

        parsed_val = stitch_snapshot._fast_parse_args(
            ["validate", "--allow-dirty", "/tmp/snap.json", "--repo-root", "/tmp/repo"]
        )
        self.assertIsNotNone(parsed_val)
        assert parsed_val is not None
        self.assertEqual(parsed_val.snapshot, Path("/tmp/snap.json"))
        self.assertEqual(parsed_val.repo_root, Path("/tmp/repo"))
        self.assertTrue(parsed_val.allow_dirty)

        for fallback_argv in (
            [],
            ["--help"],
            ["build", "-h"],
            ["build", "--recent-commits", "not-an-int"],
            ["build", "--unknown-flag"],
            ["validate"],
        ):
            self.assertIsNone(stitch_snapshot._fast_parse_args(fallback_argv), fallback_argv)

    def test_resolve_ord_binary_scans_path_and_collect_ord_cli_runs_concurrently(self) -> None:
        import os

        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            repo = tmp_path / "repo"
            repo.mkdir()
            bin_dir = tmp_path / "bin"
            bin_dir.mkdir()
            fake_ord = bin_dir / ("ord.cmd" if os.name == "nt" else "ord")
            if os.name == "nt":
                self.skipTest("POSIX executable script test")
            fake_ord.write_text(
                "#!/bin/sh\n"
                'if [ "$1" = "version" ]; then\n'
                '  printf \'{"schema":"ordinality.cli.v1","command":"version","ok":true,"data":{"version":"0.1.0"}}\\n\'\n'
                "else\n"
                '  printf \'{"schema":"ordinality.cli.v1","command":"status","ok":false,"error":{"kind":"no_repository","message":"no repo"}}\\n\' >&2\n'
                "  exit 1\n"
                "fi\n",
                encoding="utf-8",
            )
            fake_ord.chmod(0o755)
            with mock.patch.dict(os.environ, {"PATH": str(bin_dir)}):
                self.assertEqual(stitch_snapshot.resolve_ord_binary(repo), str(fake_ord))
                result = stitch_snapshot.collect_ord_cli(repo)
            self.assertTrue(result["available"])
            self.assertEqual(result["binary"], "ord")
            self.assertTrue(result["version"]["ok"])
            self.assertFalse(result["status"]["ok"])
            self.assertEqual(result["status"]["error"]["kind"], "no_repository")

    def test_parse_workspace_crates_falls_back_to_tomllib_for_single_quoted_members(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp)
            (repo / "Cargo.toml").write_text(
                "[workspace]\nmembers = ['crates/pqvcs-kernel', 'crates/pqvcs-wire']\n",
                encoding="utf-8",
            )
            self.assertEqual(
                stitch_snapshot.parse_workspace_crates(repo),
                ["pqvcs-kernel", "pqvcs-wire"],
            )

    def test_validate_spannercg_rejects_retired_repo_slug(self) -> None:
        for retired_slug in ("danielrwhitaker/ordinality", "DanielRWhitaker/Ordinality"):
            errors = stitch_snapshot.validate_spannercg_block(
                {**_sample_spannercg(), "repo": retired_slug}
            )
            self.assertTrue(
                any("retired repository slug" in err for err in errors),
                f"expected retired slug error for {retired_slug!r}, got {errors}",
            )
            self.assertTrue(
                any("Ordinality-Labs/ordinality" in err for err in errors),
                f"expected canonical slug hint for {retired_slug!r}, got {errors}",
            )

    def test_run_offline_check_validates_pulumi_esc_spannercg_repo_when_present(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo = _create_mini_repo(Path(tmp), ["pqvcs-kernel"], ["pqvcs-kernel"])
            # Skips cleanly when infra/pulumi/esc/ordinality-dev.yaml is absent.
            self.assertEqual(stitch_snapshot.run_offline_check(repo), [])

            esc_file = repo / "infra" / "pulumi" / "esc" / "ordinality-dev.yaml"
            esc_file.parent.mkdir(parents=True, exist_ok=True)
            esc_file.write_text(
                'values:\n  environmentVariables:\n    SPANNERCG_REPO_ID: "danielrwhitaker/ordinality"\n',
                encoding="utf-8",
            )
            retired_errors = stitch_snapshot.run_offline_check(repo)
            self.assertTrue(
                any("retired repository slug" in err for err in retired_errors),
                retired_errors,
            )

            esc_file.write_text(
                'values:\n  environmentVariables:\n    SPANNERCG_REPO_ID: "Ordinality-Labs/ordinality"\n',
                encoding="utf-8",
            )
            self.assertEqual(stitch_snapshot.run_offline_check(repo), [])

    def test_context_doc_drift_validates_pqvcs_crate_tokens_and_globs(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            crates = ["pqvcs-kernel", "pqvcs-sign", "pqvcs-server-ops", "pqvcs-server-proofs"]
            repo = _create_mini_repo(Path(tmp), crates, crates)
            conventions = repo / "docs" / "agent-context" / "conventions.md"
            conventions.write_text(
                "# Conventions\n\n"
                "Valid tokens: `pqvcs-kernel`, `pqvcs-sign/`, `pqvcs-server-*`, and `pqvcs-sign.exe`.\n",
                encoding="utf-8",
            )
            self.assertEqual(stitch_snapshot.check_context_doc_drift(repo), [])

            conventions.write_text(
                "# Conventions\n\n"
                "Stale tokens: `pqvcs-server-core`, `pqvcs-deleted/`, and `pqvcs-missing-*`.\n",
                encoding="utf-8",
            )
            drift = stitch_snapshot.check_context_doc_drift(repo)
            self.assertEqual(len(drift), 3, drift)
            self.assertTrue(any("pqvcs-server-core" in err for err in drift), drift)
            self.assertTrue(any("pqvcs-deleted" in err for err in drift), drift)
            self.assertTrue(any("pqvcs-missing-*" in err for err in drift), drift)

    def test_context_doc_drift_detects_duplicate_at_includes(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo = _create_mini_repo(Path(tmp), ["pqvcs-kernel"], ["pqvcs-kernel"])
            (repo / "AGENTS.md").write_text(
                "@.entire/agent-guide.md\n\n# Agents\n\n@.entire/stream-guide.md\n",
                encoding="utf-8",
            )
            (repo / "CLAUDE.md").write_text(
                "Follow [AGENTS.md](AGENTS.md) (@AGENTS.md).\n",
                encoding="utf-8",
            )
            self.assertEqual(stitch_snapshot.check_context_doc_drift(repo), [])

            # Re-inserting Entire includes in CLAUDE.md duplicates AGENTS.md includes.
            (repo / "CLAUDE.md").write_text(
                "@.entire/agent-guide.md\n"
                "Follow [AGENTS.md](AGENTS.md) (@AGENTS.md).\n"
                "@.entire/stream-guide.md\n",
                encoding="utf-8",
            )
            drift = stitch_snapshot.check_context_doc_drift(repo)
            self.assertEqual(len(drift), 2, drift)
            self.assertTrue(any(".entire/agent-guide.md" in err for err in drift), drift)
            self.assertTrue(any(".entire/stream-guide.md" in err for err in drift), drift)

            # Duplicate include within a single file is also caught.
            (repo / "CLAUDE.md").write_text(
                "Follow [AGENTS.md](AGENTS.md) (@AGENTS.md).\n@./AGENTS.md\n",
                encoding="utf-8",
            )
            within_file_drift = stitch_snapshot.check_context_doc_drift(repo)
            self.assertEqual(len(within_file_drift), 1, within_file_drift)
            self.assertIn("AGENTS.md", within_file_drift[0])

    def test_validate_spannercg_block_checks_ready_status_and_commit_sha(self) -> None:
        base = _sample_spannercg()
        sha = "a" * 40
        self.assertEqual(
            stitch_snapshot.validate_spannercg_block(
                {**base, "commit_sha": sha}, expected_commit_sha=sha
            ),
            [],
        )

        mismatch_errors = stitch_snapshot.validate_spannercg_block(
            {**base, "commit_sha": "b" * 40}, expected_commit_sha=sha
        )
        self.assertTrue(any("commit_sha mismatch" in e for e in mismatch_errors), mismatch_errors)

        for status in ("stale", "indexing", "pending", "queued"):
            status_errors = stitch_snapshot.validate_spannercg_block({**base, "status": status})
            self.assertTrue(any("non-ready" in e for e in status_errors), status_errors)


__all__ = ["StitchSnapshotTest", "StitchWorkspaceMapTest"]


if __name__ == "__main__":
    unittest.main()
