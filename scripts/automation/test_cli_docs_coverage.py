"""Unit tests for scripts/check-cli-docs-coverage.py."""

from __future__ import annotations

import importlib.util
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
SCRIPT_PATH = ROOT / "scripts" / "check-cli-docs-coverage.py"


def load_module():
    spec = importlib.util.spec_from_file_location("check_cli_docs_coverage", SCRIPT_PATH)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def make_readme(
    *,
    commands: tuple[str, ...],
    count: int | None = None,
    guide_links: tuple[str, ...] = ("guide.md",),
) -> str:
    stated = len(commands) if count is None else count
    lines = [
        "# Readme",
        "",
        "## Command reference",
        "",
        f"The `ord` CLI ships {stated} local commands.",
        "",
        "| Command | Description |",
        "| --- | --- |",
    ]
    for cmd in commands:
        lines.append(f"| `ord {cmd}` | Description for {cmd}. |")
    lines.append("")
    for link in guide_links:
        lines.append(f"- [Guide]({link})")
    lines.append("")
    return "\n".join(lines)


class CliDocsCoverageTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.mod = load_module()

    def test_repo_passes_with_full_coverage(self) -> None:
        (
            cli_commands,
            documented,
            visible_surface,
            hidden_commands,
            errors,
        ) = self.mod.check_coverage_details()
        self.assertEqual(errors, [], f"unexpected coverage errors: {errors}")
        self.assertEqual(len(cli_commands), 48)
        self.assertIn("bisect", cli_commands)
        self.assertIn("clone", cli_commands)
        self.assertIn("pr", cli_commands)
        self.assertIn("pull", cli_commands)
        self.assertIn("tag", cli_commands)
        self.assertIn("workspace", cli_commands)
        for cmd in cli_commands:
            self.assertIn(cmd, documented)

        self.assertEqual(len(visible_surface), 46)
        self.assertEqual(hidden_commands, {"hosted", "rehearse"})
        self.assertNotIn("hosted", visible_surface)
        self.assertNotIn("rehearse", visible_surface)
        for cmd in (
            "diff",
            "show",
            "range-diff",
            "branch",
            "switch",
            "stash",
            "describe",
            "squash",
            "split",
            "abandon",
            "shelve",
            "redo",
            "apply",
            "gc",
            "doctor",
            "provenance",
            "completions",
            "bugreport",
            "workspace",
        ):
            self.assertIn(cmd, visible_surface)
        self.assertEqual(
            visible_surface["branch"], ["list", "create", "set", "delete"]
        )
        self.assertEqual(
            visible_surface["stash"], ["push", "pop", "list", "drop"]
        )
        self.assertEqual(
            visible_surface["shelve"],
            ["push", "list", "show", "apply", "pop", "drop"],
        )
        self.assertEqual(
            visible_surface["op"], ["log", "show", "diff", "restore"]
        )
        self.assertEqual(
            visible_surface["agent"], ["list", "show", "diff", "policy", "close"]
        )
        self.assertEqual(
            visible_surface["git"],
            [
                "colocate",
                "sync",
                "clone",
                "fetch",
                "pull",
                "push",
                "lfs",
                "submodule",
                "mapping",
            ],
        )
        self.assertEqual(
            visible_surface["file"], ["annotate", "show", "list", "search"]
        )

    def test_fails_when_documented_heading_removed(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_root = Path(tmp)
            main_rs = tmp_root / "main.rs"
            main_rs.write_text(
                "enum Command {\n    Init(InitArgs),\n    Status,\n}\n",
                encoding="utf-8",
            )
            guide = tmp_root / "guide.md"
            guide.write_text(
                "# Guide\n\n### `ord init`\n\nCreates a repo.\n",
                encoding="utf-8",
            )
            readme = tmp_root / "README.md"
            readme.write_text(
                make_readme(commands=("init", "status")),
                encoding="utf-8",
            )

            _, _, errors = self.mod.check_coverage(
                main_rs=main_rs,
                guides=(guide,),
                readme=readme,
                root=tmp_root,
            )
            self.assertEqual(len(errors), 1)
            self.assertIn("ord status", errors[0])
            self.assertIn("guide.md", errors[0])

    def test_fails_when_new_undocumented_command_added(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_root = Path(tmp)
            main_rs = tmp_root / "main.rs"
            main_rs.write_text(
                "enum Command {\n"
                "    Init(InitArgs),\n"
                "    /// Brand new command\n"
                "    FutureFeature(FutureArgs),\n"
                "}\n",
                encoding="utf-8",
            )
            guide = tmp_root / "guide.md"
            guide.write_text("# Guide\n\n### `ord init`\n", encoding="utf-8")
            readme = tmp_root / "README.md"
            readme.write_text(
                make_readme(commands=("init",), count=2),
                encoding="utf-8",
            )

            _, _, errors = self.mod.check_coverage(
                main_rs=main_rs,
                guides=(guide,),
                readme=readme,
                root=tmp_root,
            )
            self.assertEqual(len(errors), 2)
            self.assertTrue(any("ord future-feature" in e and "guide.md" in e for e in errors))
            self.assertTrue(any("ord future-feature" in e and "README.md" in e for e in errors))

    def test_fails_when_guide_not_linked_from_readme(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_root = Path(tmp)
            main_rs = tmp_root / "main.rs"
            main_rs.write_text("enum Command {\n    Init,\n}\n", encoding="utf-8")
            guide = tmp_root / "guide.md"
            guide.write_text("# Guide\n\n### `ord init`\n", encoding="utf-8")
            readme = tmp_root / "README.md"
            readme.write_text(
                make_readme(commands=("init",), guide_links=()),
                encoding="utf-8",
            )

            _, _, errors = self.mod.check_coverage(
                main_rs=main_rs,
                guides=(guide,),
                readme=readme,
                root=tmp_root,
            )
            self.assertEqual(len(errors), 1)
            self.assertIn("guide.md", errors[0])
            self.assertIn("README.md", errors[0])

    def test_fails_when_readme_omits_visible_command_or_has_stale_count(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_root = Path(tmp)
            main_rs = tmp_root / "main.rs"
            main_rs.write_text(
                "enum Command {\n    Init,\n    Diff,\n}\n",
                encoding="utf-8",
            )
            guide = tmp_root / "guide.md"
            guide.write_text(
                "# Guide\n\n### `ord init`\n\n### `ord diff`\n",
                encoding="utf-8",
            )
            readme = tmp_root / "README.md"
            readme.write_text(
                make_readme(commands=("init",), count=1),
                encoding="utf-8",
            )

            _, _, errors = self.mod.check_coverage(
                main_rs=main_rs,
                guides=(guide,),
                readme=readme,
                root=tmp_root,
            )
            self.assertEqual(len(errors), 2)
            self.assertTrue(any("states 1 local commands" in e for e in errors))
            self.assertTrue(any("ord diff" in e and "missing" in e for e in errors))

    def test_fails_when_readme_command_table_entry_missing(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_root = Path(tmp)
            main_rs = tmp_root / "main.rs"
            main_rs.write_text(
                "enum Command {\n    Init(InitArgs),\n    Status,\n}\n",
                encoding="utf-8",
            )
            guide = tmp_root / "guide.md"
            guide.write_text(
                "# Guide\n\n### `ord init`\n\n### `ord status`\n",
                encoding="utf-8",
            )
            readme = tmp_root / "README.md"
            readme.write_text(
                make_readme(commands=("init",), count=2),
                encoding="utf-8",
            )

            _, _, errors = self.mod.check_coverage(
                main_rs=main_rs,
                guides=(guide,),
                readme=readme,
                root=tmp_root,
            )
            self.assertEqual(len(errors), 1)
            self.assertIn("ord status", errors[0])
            self.assertIn("README.md", errors[0])

    def test_fails_when_readme_stale_command_entry_present(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_root = Path(tmp)
            main_rs = tmp_root / "main.rs"
            main_rs.write_text("enum Command {\n    Init,\n}\n", encoding="utf-8")
            guide = tmp_root / "guide.md"
            guide.write_text("# Guide\n\n### `ord init`\n", encoding="utf-8")
            readme = tmp_root / "README.md"
            readme.write_text(
                make_readme(commands=("init", "removed-cmd"), count=1),
                encoding="utf-8",
            )

            _, _, errors = self.mod.check_coverage(
                main_rs=main_rs,
                guides=(guide,),
                readme=readme,
                root=tmp_root,
            )
            self.assertEqual(len(errors), 1)
            self.assertIn("ord removed-cmd", errors[0])
            self.assertIn("README.md", errors[0])

    def test_fails_when_readme_command_count_is_stale(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_root = Path(tmp)
            main_rs = tmp_root / "main.rs"
            main_rs.write_text(
                "enum Command {\n    Init(InitArgs),\n    Status,\n}\n",
                encoding="utf-8",
            )
            guide = tmp_root / "guide.md"
            guide.write_text(
                "# Guide\n\n### `ord init`\n\n### `ord status`\n",
                encoding="utf-8",
            )
            readme = tmp_root / "README.md"
            readme.write_text(
                make_readme(commands=("init", "status"), count=5),
                encoding="utf-8",
            )

            _, _, errors = self.mod.check_coverage(
                main_rs=main_rs,
                guides=(guide,),
                readme=readme,
                root=tmp_root,
            )
            self.assertEqual(len(errors), 1)
            self.assertIn("5", errors[0])
            self.assertIn("2", errors[0])
            self.assertIn("README.md", errors[0])

    def test_fails_when_readme_lists_hidden_or_removed_command(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_root = Path(tmp)
            main_rs = tmp_root / "main.rs"
            main_rs.write_text(
                "enum Command {\n"
                "    Init,\n"
                "    #[command(subcommand, hide = true)]\n"
                "    Hosted(Box<HostedCommand>),\n"
                "}\n",
                encoding="utf-8",
            )
            guide = tmp_root / "guide.md"
            guide.write_text(
                "# Guide\n\n### `ord init`\n\n### `ord hosted`\n",
                encoding="utf-8",
            )
            readme = tmp_root / "README.md"
            readme.write_text(
                make_readme(commands=("init", "hosted", "legacy"), count=1),
                encoding="utf-8",
            )

            _, _, errors = self.mod.check_coverage(
                main_rs=main_rs,
                guides=(guide,),
                readme=readme,
                root=tmp_root,
            )
            self.assertEqual(len(errors), 2)
            self.assertTrue(any("Hidden preview command `ord hosted`" in e for e in errors))
            self.assertTrue(any("removed or unknown command `ord legacy`" in e for e in errors))

    def test_fails_when_readme_missing_command_reference_section(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_root = Path(tmp)
            main_rs = tmp_root / "main.rs"
            main_rs.write_text("enum Command {\n    Init,\n}\n", encoding="utf-8")
            guide = tmp_root / "guide.md"
            guide.write_text("# Guide\n\n### `ord init`\n", encoding="utf-8")
            readme = tmp_root / "README.md"
            readme.write_text("# Readme\n\n- [Guide](guide.md)\n", encoding="utf-8")

            _, _, errors = self.mod.check_coverage(
                main_rs=main_rs,
                guides=(guide,),
                readme=readme,
                root=tmp_root,
            )
            self.assertEqual(len(errors), 1)
            self.assertIn("Command reference", errors[0])

    def test_fails_when_readme_subcommands_drift(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_root = Path(tmp)
            main_rs = tmp_root / "main.rs"
            main_rs.write_text(
                "enum Command {\n"
                "    #[command(subcommand)]\n"
                "    Git(GitCommand),\n"
                "    Agent(AgentArgs),\n"
                "}\n"
                "enum GitCommand {\n"
                "    Sync,\n"
                "    Fetch(FetchArgs),\n"
                "}\n"
                "struct AgentArgs {\n"
                "    #[command(subcommand)]\n"
                "    pub subcommand: Option<AgentCommand>,\n"
                "}\n"
                "enum AgentCommand {\n"
                "    List,\n"
                "    Diff,\n"
                "}\n",
                encoding="utf-8",
            )
            guide = tmp_root / "guide.md"
            guide.write_text(
                "# Guide\n\n### `ord git`\n\n### `ord agent`\n",
                encoding="utf-8",
            )
            readme = tmp_root / "README.md"
            readme.write_text(
                "## Command reference\n\n"
                "The `ord` CLI ships 2 local commands.\n\n"
                "| Command | Description |\n"
                "| --- | --- |\n"
                "| `ord git` | Git bridge (`sync`, `bogus`). |\n"
                "| `ord agent` | Agent runs (`list`). |\n\n"
                "## Docs\n\n- [Guide](guide.md)\n",
                encoding="utf-8",
            )

            _, _, errors = self.mod.check_coverage(
                main_rs=main_rs,
                guides=(guide,),
                readme=readme,
                root=tmp_root,
            )
            self.assertEqual(len(errors), 3)
            self.assertTrue(any("ord git fetch" in e and "missing" in e for e in errors))
            self.assertTrue(any("ord git bogus" in e and "unknown" in e for e in errors))
            self.assertTrue(any("ord agent diff" in e and "missing" in e for e in errors))

    def test_readme_parser_tolerates_spacing_and_backticked_arguments(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_root = Path(tmp)
            main_rs = tmp_root / "main.rs"
            main_rs.write_text(
                "enum Command {\n"
                "    Init(InitArgs),\n"
                '    #[command(name = "range-diff")]\n'
                "    RangeDiff(RangeDiffArgs),\n"
                "}\n",
                encoding="utf-8",
            )
            guide = tmp_root / "guide.md"
            guide.write_text(
                "# Guide\n\n### `ord init`\n\n### `ord range-diff`\n",
                encoding="utf-8",
            )
            readme = tmp_root / "README.md"
            readme.write_text(
                "# Readme\n\n"
                "## Command reference\n\n"
                "The `ord` CLI ships 2 local commands.\n\n"
                "### Group A\n\n"
                "| Command | Description |\n"
                "| --- | --- |\n"
                "|   `ord init [DIR]`   | Create a repo. |\n"
                "|  `ord range-diff <A> <B>` | Compare ranges. |\n\n"
                "## Docs\n\n"
                "- [Guide](guide.md)\n",
                encoding="utf-8",
            )

            _, _, errors = self.mod.check_coverage(
                main_rs=main_rs,
                guides=(guide,),
                readme=readme,
                root=tmp_root,
            )
            self.assertEqual(errors, [])

    def test_fails_when_public_action_readme_not_linked(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_root = Path(tmp)
            main_rs = tmp_root / "main.rs"
            main_rs.write_text("enum Command {\n    Init,\n}\n", encoding="utf-8")
            guide = tmp_root / "guide.md"
            guide.write_text("# Guide\n\n### `ord init`\n", encoding="utf-8")
            action_dir = tmp_root / "actions" / "verify-proof"
            action_dir.mkdir(parents=True)
            (action_dir / "README.md").write_text("# Verify Proof\n", encoding="utf-8")
            readme = tmp_root / "README.md"
            readme.write_text(
                make_readme(commands=("init",)),
                encoding="utf-8",
            )

            _, _, errors = self.mod.check_coverage(
                main_rs=main_rs,
                guides=(guide,),
                readme=readme,
                root=tmp_root,
            )
            self.assertEqual(len(errors), 1)
            self.assertIn("actions/verify-proof/README.md", errors[0])
            self.assertIn("README.md", errors[0])

    def test_strip_rust_comments_preserves_strings_newlines_and_nested_blocks(self) -> None:
        source = (
            'const A: &str = "keep // and /* inside */ \\"quote\\""; // line comment\n'
            "/* outer /* nested\n"
            "   comment */ still outer\n"
            "*/\n"
            'const B: &str = "slash\\\\"; // trailing\n'
            "enum Command { Init }\n"
        )
        stripped = self.mod.strip_rust_comments(source)
        self.assertEqual(
            stripped,
            'const A: &str = "keep // and /* inside */ \\"quote\\""; \n'
            "\n"
            "\n"
            "\n"
            'const B: &str = "slash\\\\"; \n'
            "enum Command { Init }\n",
        )
        self.assertEqual(stripped.count("\n"), source.count("\n"))

    def test_strip_rust_comments_fast_path_and_block_fallback(self) -> None:
        plain = 'const URL: &str = "https://example.com";\nfn main() {}\n'
        self.assertEqual(self.mod.strip_rust_comments(plain), plain)

        no_comments = "struct Args { pub verbose: bool }\n"
        self.assertEqual(self.mod.strip_rust_comments(no_comments), no_comments)

        line_comments = (
            'let url = "https://example.com/a//b"; // trailing comment\n'
            'let escaped = "quote \\" // still string \\\\"; // real comment\n'
            "/// doc comment\n"
            "fn ok() {}\n"
        )
        self.assertEqual(
            self.mod.strip_rust_comments(line_comments),
            (
                'let url = "https://example.com/a//b"; \n'
                'let escaped = "quote \\" // still string \\\\"; \n'
                "\n"
                "fn ok() {}\n"
            ),
        )

        nested_block = (
            "enum Command {\n"
            "    /* outer comment\n"
            "       /* nested block\n"
            "          comment */\n"
            "       still outer */\n"
            '    /* trailing */ Init, // keep newline\n'
            '    Status, // "/* not a block"\n'
            "}\n"
        )
        self.assertEqual(
            self.mod.strip_rust_comments(nested_block),
            (
                "enum Command {\n"
                "    \n"
                "\n"
                "\n"
                "\n"
                "     Init, \n"
                "    Status, \n"
                "}\n"
            ),
        )

        block_token_in_string = (
            'let glob = "crates/*/*.rs"; // trailing\n'
            "let x = 1;\n"
        )
        self.assertEqual(
            self.mod.strip_rust_comments(block_token_in_string),
            'let glob = "crates/*/*.rs"; \nlet x = 1;\n',
        )

    def test_extract_visible_cli_surface_indexes_multi_file_structs_and_enums(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            commands_dir = Path(tmp) / "commands"
            commands_dir.mkdir()

            main_rs_text = (
                "enum Command {\n"
                "    Branch(BranchArgs),\n"
                "    #[command(subcommand)]\n"
                "    Git(GitCommand),\n"
                "    #[command(hide = true)]\n"
                "    Internal(InternalArgs),\n"
                "}\n"
                "enum GitCommand {\n"
                "    Sync,\n"
                "    #[command(hide = true)]\n"
                "    Debug,\n"
                "}\n"
            )
            # Earlier sorted file contains a helper struct with the same name
            # (without #[command(subcommand)]) and a shadowing GitCommand enum.
            (commands_dir / "a_helper.rs").write_text(
                "struct BranchArgs {\n"
                "    pub dry_run: bool,\n"
                "}\n"
                "enum GitCommand {\n"
                "    WrongShadow,\n"
                "}\n"
                "enum BranchCommand {\n"
                "    List,\n"
                "    Create,\n"
                "}\n",
                encoding="utf-8",
            )
            # Later sorted file contains the real args struct with #[command(subcommand)]
            # and a later duplicate BranchCommand enum that must not override a_helper.rs.
            (commands_dir / "z_branch.rs").write_text(
                "struct BranchArgs {\n"
                "    #[command(subcommand)]\n"
                "    pub command: BranchCommand,\n"
                "}\n"
                "enum BranchCommand {\n"
                "    Shadowed,\n"
                "}\n",
                encoding="utf-8",
            )

            visible_surface, hidden_commands = self.mod.extract_visible_cli_surface(
                main_rs_text,
                commands_dir=commands_dir,
            )
            self.assertEqual(hidden_commands, {"internal"})
            self.assertEqual(
                visible_surface,
                {
                    "branch": ["list", "create"],
                    "git": ["sync"],
                },
            )


if __name__ == "__main__":
    unittest.main()
