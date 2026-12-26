#!/usr/bin/env python3
"""Verify that:
1. Every top-level `ord` Command variant in `crates/pqvcs-cli/src/cli.rs` has a
   command-reference section in the public user guides,
2. `README.md` links to every public user guide and every public GitHub Action
   README (`actions/*/README.md`), and
3. `README.md`'s `## Command reference` section matches 100% of visible
   (non-hidden) top-level `ord` commands, their count, and their visible
   subcommands.

Usage:
    python3 scripts/check-cli-docs-coverage.py
"""

from __future__ import annotations

import re
import sys
from collections.abc import Sequence
from pathlib import Path
from typing import NamedTuple

ROOT = Path(__file__).resolve().parents[1]
CLI_MAIN = ROOT / "crates" / "pqvcs-cli" / "src" / "cli.rs"
CLI_DISPATCH = ROOT / "crates" / "pqvcs-cli" / "src" / "cli" / "dispatch.rs"
CLI_COMMANDS_DIR = ROOT / "crates" / "pqvcs-cli" / "src" / "commands"
README = ROOT / "README.md"
USER_GUIDES: tuple[Path, ...] = (
    ROOT / "docs" / "m2" / "README.md",
    ROOT / "docs" / "m3" / "README.md",
    ROOT / "docs" / "guides" / "agent-workflows.md",
    ROOT / "docs" / "guides" / "integration-and-conflicts.md",
    ROOT / "docs" / "guides" / "proofs-and-hosted.md",
)

# Matches Markdown headings like:
#   ### `ord status`
#   ### `ord git <colocate | sync | mapping>`
#   ## `ord rebase ...`
COMMAND_HEADING_RE = re.compile(
    r"^#{2,4}\s+`ord\s+([a-z][a-z0-9-]*)(?:\s|`)[^\n]*$",
    re.MULTILINE,
)

# Matches #[command(..., name = "custom-name", ...)]
COMMAND_NAME_ATTR_RE = re.compile(r'#\[command\([^]]*\bname\s*=\s*"([^"]+)"')
# Matches #[command(..., hide = true, ...)]
COMMAND_HIDE_ATTR_RE = re.compile(r"#\[command\([^]]*\bhide\s*=\s*true\b")
# Matches #[command(..., subcommand, ...)]
COMMAND_SUBCOMMAND_ATTR_RE = re.compile(r"#\[command\([^]]*\bsubcommand\b")

# Matches the `## Command reference` section heading in README.md.
README_COMMAND_REF_HEADING_RE = re.compile(
    r"^##\s+Command reference\s*$",
    re.MULTILINE,
)
# Matches the next level-2 Markdown heading after `## Command reference`.
README_NEXT_H2_RE = re.compile(r"^##\s+", re.MULTILINE)
# Matches a stated command count in the `## Command reference` intro paragraph
# (e.g. "The `ord` CLI ships 37 local commands...").
README_COMMAND_COUNT_RE = re.compile(
    r"\b(\d+)\s+(?:local\s+|top-level\s+|built-in\s+|shipped\s+)?commands\b",
    re.IGNORECASE,
)
# Matches a Markdown table row whose first column contains a backticked `ord <cmd>`
# (tolerating extra whitespace and optional arguments inside the backticks) and captures
# the description column.
README_TABLE_ROW_RE = re.compile(
    r"^\|\s*`ord\s+([a-z][a-z0-9-]*)(?:\s+[^`]*)?`\s*\|\s*(.*?)\s*\|$",
    re.MULTILINE,
)
PAREN_GROUP_RE = re.compile(r"\(([^()]*)\)")
BACKTICK_SUBCMD_RE = re.compile(r"`([a-z][a-z0-9-]*)`")
LINE_COMMENT_OR_STRING_RE = re.compile(r'("(?:\\[\s\S]|[^"\\])*(?:"|$))|//[^\n]*')
STRUCT_DECL_RE = re.compile(r"\bstruct\s+([A-Za-z_][A-Za-z0-9_]*)\s*\{")
ENUM_DECL_RE = re.compile(r"\benum\s+([A-Za-z_][A-Za-z0-9_]*)\s*\{")


class CliVariant(NamedTuple):
    name: str
    hidden: bool
    is_subcommand: bool
    payload_type: str | None


class CoverageResult(NamedTuple):
    cli_commands: list[str]
    documented: dict[str, list[str]]
    visible_surface: dict[str, list[str]]
    hidden_commands: set[str]
    errors: list[str]


_RUST_OUTSIDE_RE = re.compile(r'"(?:\\.|[^"\\])*(?:"|$)|//[^\n]*|/\*', re.DOTALL)
_RUST_BLOCK_DELIM_RE = re.compile(r"/\*|\*/")


def strip_rust_comments(source: str) -> str:
    """Remove // line comments and /* ... */ block comments while preserving newlines."""
    if "/*" not in source:
        if "//" not in source:
            return source
        return LINE_COMMENT_OR_STRING_RE.sub(r"\1", source)

    out: list[str] = []
    pos = 0
    n = len(source)
    while pos < n:
        match = _RUST_OUTSIDE_RE.search(source, pos)
        if match is None:
            out.append(source[pos:])
            break
        tok = match.group(0)
        if tok[0] == '"':
            out.append(source[pos : match.end()])
            pos = match.end()
            continue
        if tok == "/*":
            out.append(source[pos : match.start()])
            depth = 1
            scan = match.end()
            while scan < n and depth > 0:
                delim = _RUST_BLOCK_DELIM_RE.search(source, scan)
                if delim is None:
                    nl_count = source.count("\n", scan, n)
                    if nl_count:
                        out.append("\n" * nl_count)
                    scan = n
                    break
                nl_count = source.count("\n", scan, delim.start())
                if nl_count:
                    out.append("\n" * nl_count)
                if delim.group(0) == "/*":
                    depth += 1
                else:
                    depth -= 1
                scan = delim.end()
            pos = scan
            continue
        out.append(source[pos : match.start()])
        pos = match.end()
    return "".join(out)


def pascal_to_kebab(name: str) -> str:
    """Convert a Rust enum variant name (PascalCase) to clap's default kebab-case."""
    step1 = re.sub(r"(.)([A-Z][a-z]+)", r"\1-\2", name)
    return re.sub(r"([a-z0-9])([A-Z])", r"\1-\2", step1).lower()


def _unwrap_rust_type(raw_type: str) -> str | None:
    """Unwrap Box<T>/Option<T> and module paths to return the core type identifier."""
    t = raw_type.strip()
    while True:
        match = re.match(r"^(?:Option|Box)\s*<\s*(.+)\s*>$", t)
        if not match:
            break
        t = match.group(1).strip()
    t = t.split("::")[-1].strip()
    ident = re.match(r"^([A-Z][A-Za-z0-9_]*)$", t)
    return ident.group(1) if ident else None


def _extract_braced_body(stripped: str, open_brace_end: int, context: str) -> str:
    depth = 1
    i = open_brace_end
    while i < len(stripped) and depth > 0:
        if stripped[i] == "{":
            depth += 1
        elif stripped[i] == "}":
            depth -= 1
        i += 1
    if depth != 0:
        raise ValueError(f"unclosed braces while parsing `{context}`")
    return stripped[open_brace_end : i - 1]


def _split_top_level_entries(body: str) -> list[str]:
    entries: list[str] = []
    buf: list[str] = []
    paren_depth = 0
    bracket_depth = 0
    brace_depth = 0
    for ch in body:
        if ch == "(":
            paren_depth += 1
        elif ch == ")":
            paren_depth -= 1
        elif ch == "[":
            bracket_depth += 1
        elif ch == "]":
            bracket_depth -= 1
        elif ch == "{":
            brace_depth += 1
        elif ch == "}":
            brace_depth -= 1
        if ch == "," and paren_depth == 0 and bracket_depth == 0 and brace_depth == 0:
            entries.append("".join(buf))
            buf = []
        else:
            buf.append(ch)
    if "".join(buf).strip():
        entries.append("".join(buf))
    return entries


def _strip_leading_attrs(text: str) -> tuple[str, str]:
    """Return (leading_attrs_slice, remainder_after_attrs)."""
    pos = 0
    while pos < len(text):
        while pos < len(text) and text[pos].isspace():
            pos += 1
        if text[pos : pos + 2] == "#[":
            b_depth = 0
            pos += 1
            while pos < len(text):
                if text[pos] == "[":
                    b_depth += 1
                elif text[pos] == "]":
                    b_depth -= 1
                    if b_depth == 0:
                        pos += 1
                        break
                pos += 1
        else:
            break
    return text[:pos], text[pos:]


def _extract_enum_variants_at(
    stripped: str, open_brace_end: int, enum_name: str
) -> list[CliVariant]:
    body = _extract_braced_body(stripped, open_brace_end, f"enum {enum_name}")
    variants: list[CliVariant] = []

    for entry in _split_top_level_entries(body):
        text = entry.strip()
        if not text:
            continue
        attrs, rest = _strip_leading_attrs(text)
        attr_match = COMMAND_NAME_ATTR_RE.search(attrs)
        custom_name = attr_match.group(1) if attr_match else None
        hidden = bool(COMMAND_HIDE_ATTR_RE.search(attrs))
        is_subcommand = bool(COMMAND_SUBCOMMAND_ATTR_RE.search(attrs))

        ident_match = re.match(r"([A-Z][A-Za-z0-9_]*)", rest)
        if not ident_match:
            raise ValueError(f"could not parse variant name from entry: {text!r}")
        variant = ident_match.group(1)
        cmd_name = custom_name or pascal_to_kebab(variant)

        after_ident = rest[ident_match.end() :].strip()
        payload_type: str | None = None
        if after_ident.startswith("(") and after_ident.endswith(")"):
            payload_type = _unwrap_rust_type(after_ident[1:-1])

        variants.append(
            CliVariant(
                name=cmd_name,
                hidden=hidden,
                is_subcommand=is_subcommand,
                payload_type=payload_type,
            )
        )

    if not variants:
        raise ValueError(f"found zero variants in `enum {enum_name}`")
    return variants


def extract_enum_variants(
    source: str, enum_name: str, *, already_stripped: bool = False
) -> list[CliVariant]:
    """Extract all clap subcommand variants from `enum <enum_name>` in Rust source."""
    stripped = source if already_stripped else strip_rust_comments(source)
    match = re.search(rf"\benum\s+{re.escape(enum_name)}\s*\{{", stripped)
    if not match:
        raise ValueError(f"could not locate `enum {enum_name} {{`")
    return _extract_enum_variants_at(stripped, match.end(), enum_name)


def extract_cli_commands(main_rs_text: str) -> list[str]:
    """Extract all top-level clap `enum Command` subcommand names from cli.rs."""
    return [v.name for v in extract_enum_variants(main_rs_text, "Command")]


def _extract_struct_subcommand_enum(
    struct_index: dict[str, list[tuple[str, int]]], struct_name: str
) -> str | None:
    """If `struct <struct_name>` has a `#[command(subcommand)]` field, return its enum type."""
    for stripped, open_brace_end in struct_index.get(struct_name, ()):
        body = _extract_braced_body(stripped, open_brace_end, f"struct {struct_name}")
        for entry in _split_top_level_entries(body):
            text = entry.strip()
            if not text:
                continue
            attrs, rest = _strip_leading_attrs(text)
            if not COMMAND_SUBCOMMAND_ATTR_RE.search(attrs):
                continue
            colon_idx = rest.find(":")
            if colon_idx != -1:
                return _unwrap_rust_type(rest[colon_idx + 1 :])
    return None


def _extract_enum_from_sources(
    enum_index: dict[str, tuple[str, int]], enum_name: str
) -> list[CliVariant] | None:
    location = enum_index.get(enum_name)
    if location is None:
        return None
    stripped, open_brace_end = location
    return _extract_enum_variants_at(stripped, open_brace_end, enum_name)


def discover_cli_command_dirs(root: Path = ROOT) -> tuple[Path, ...]:
    """Return sorted CLI source directories containing clap command/subcommand definitions."""
    crates_dir = root / "crates"
    dirs: list[Path] = []
    primary = crates_dir / "pqvcs-cli" / "src" / "commands"
    if primary.is_dir():
        dirs.append(primary)
    for crate_dir in sorted(crates_dir.glob("pqvcs-cli-*")):
        commands_sub = crate_dir / "src" / "commands"
        if commands_sub.is_dir():
            dirs.append(commands_sub)
        elif crate_dir.name == "pqvcs-cli-hosted":
            src_dir = crate_dir / "src"
            if src_dir.is_dir():
                dirs.append(src_dir)
    return tuple(dirs)


def _resolve_command_source_dirs(
    commands_dir: Path | Sequence[Path] | None,
) -> tuple[Path, ...]:
    if commands_dir is None:
        return ()
    if isinstance(commands_dir, Path):
        if commands_dir.resolve() == CLI_COMMANDS_DIR.resolve():
            return discover_cli_command_dirs(ROOT)
        return (commands_dir,)
    return tuple(commands_dir)


def _extract_dispatch_metadata(dispatch_text: str) -> tuple[set[str], set[str]]:
    """Extract (hidden_cmd_names, group_cmd_names) from `cli/dispatch.rs`."""
    stripped = strip_rust_comments(dispatch_text)
    hidden_cmds: set[str] = set()
    group_cmds: set[str] = set()

    about_match = re.search(r"\bfn\s+apply_about\b[^{]*\{", stripped)
    if about_match:
        about_body = _extract_braced_body(stripped, about_match.end(), "fn apply_about")
        for arm in re.split(r"\bSelf::", about_body)[1:]:
            ident_match = re.match(r"([A-Z][A-Za-z0-9_]*)\s*=>", arm)
            if ident_match and ".hide(true)" in arm:
                hidden_cmds.add(pascal_to_kebab(ident_match.group(1)))

    group_match = re.search(r"\bfn\s+is_group\b[^{]*\{", stripped)
    if group_match:
        group_body = _extract_braced_body(stripped, group_match.end(), "fn is_group")
        for ident in re.findall(r"\bSelf::([A-Z][A-Za-z0-9_]*)\b", group_body):
            group_cmds.add(pascal_to_kebab(ident))

    return hidden_cmds, group_cmds


def extract_visible_cli_surface(
    main_rs_text: str,
    commands_dir: Path | Sequence[Path] | None = None,
    dispatch_rs_text: str | None = None,
) -> tuple[dict[str, list[str]], set[str]]:
    """Return (visible_cmd -> visible_subcommands, hidden_top_commands)."""
    stripped_main = strip_rust_comments(main_rs_text)
    variants = extract_enum_variants(stripped_main, "Command", already_stripped=True)
    stripped_sources: list[str] = [stripped_main]
    for source_dir in _resolve_command_source_dirs(commands_dir):
        if source_dir.is_dir():
            for rs_file in sorted(source_dir.rglob("*.rs")):
                stripped_sources.append(strip_rust_comments(rs_file.read_text(encoding="utf-8")))

    dispatch_hidden: set[str] = set()
    dispatch_groups: set[str] = set()
    if dispatch_rs_text is not None:
        dispatch_hidden, dispatch_groups = _extract_dispatch_metadata(dispatch_rs_text)
    elif (
        isinstance(commands_dir, Path)
        and commands_dir.resolve() == CLI_COMMANDS_DIR.resolve()
        and CLI_DISPATCH.is_file()
    ):
        dispatch_hidden, dispatch_groups = _extract_dispatch_metadata(
            CLI_DISPATCH.read_text(encoding="utf-8")
        )

    struct_index: dict[str, list[tuple[str, int]]] = {}
    enum_index: dict[str, tuple[str, int]] = {}
    for stripped in stripped_sources:
        for match in STRUCT_DECL_RE.finditer(stripped):
            struct_index.setdefault(match.group(1), []).append((stripped, match.end()))
        for match in ENUM_DECL_RE.finditer(stripped):
            enum_index.setdefault(match.group(1), (stripped, match.end()))

    visible_surface: dict[str, list[str]] = {}
    hidden_commands: set[str] = set()

    for variant in variants:
        if variant.hidden or variant.name in dispatch_hidden:
            hidden_commands.add(variant.name)
            continue
        sub_enum_name: str | None = None
        if (variant.is_subcommand or variant.name in dispatch_groups) and variant.payload_type:
            sub_enum_name = variant.payload_type
        elif variant.payload_type:
            sub_enum_name = _extract_struct_subcommand_enum(
                struct_index, variant.payload_type
            )

        subcommands: list[str] = []
        if sub_enum_name is not None:
            sub_variants = _extract_enum_from_sources(enum_index, sub_enum_name)
            if sub_variants is not None:
                subcommands = [sv.name for sv in sub_variants if not sv.hidden]
        visible_surface[variant.name] = subcommands

    return visible_surface, hidden_commands


def extract_readme_command_reference(
    readme_text: str,
) -> tuple[int | None, dict[str, str], list[str]]:
    """Parse `## Command reference` in README.md -> (stated_count, cmd -> desc, errors)."""
    heading = README_COMMAND_REF_HEADING_RE.search(readme_text)
    if not heading:
        return None, {}, ["README.md is missing a `## Command reference` section."]

    after_heading = readme_text[heading.end() :]
    next_h2 = README_NEXT_H2_RE.search(after_heading)
    section = after_heading[: next_h2.start()] if next_h2 else after_heading

    # Extract any stated count from the intro paragraph before the first subsection or table.
    intro_lines: list[str] = []
    for line in section.splitlines():
        stripped = line.lstrip()
        if stripped.startswith("###") or stripped.startswith("|"):
            break
        intro_lines.append(line)
    intro_text = "\n".join(intro_lines)
    count_match = README_COMMAND_COUNT_RE.search(intro_text)
    stated_count = int(count_match.group(1)) if count_match else None

    commands: dict[str, str] = {}
    errors: list[str] = []
    for match in README_TABLE_ROW_RE.finditer(section):
        cmd = match.group(1)
        desc = match.group(2).strip()
        if cmd in commands:
            errors.append(f"Duplicate `ord {cmd}` row in README.md `## Command reference`.")
        commands[cmd] = desc

    return stated_count, commands, errors


def extract_readme_subcommands(description: str) -> list[str]:
    """Extract backticked subcommand names from a README command description row."""
    subcmd_lists: list[list[str]] = []
    for group in PAREN_GROUP_RE.finditer(description):
        tokens = BACKTICK_SUBCMD_RE.findall(group.group(1))
        if tokens:
            subcmd_lists.append(tokens)
    if not subcmd_lists:
        return []
    return subcmd_lists[-1]


def extract_documented_commands(guide_paths: tuple[Path, ...], root: Path = ROOT) -> dict[str, list[str]]:
    """Return mapping of command name -> list of relative guide paths containing a heading."""
    documented: dict[str, list[str]] = {}
    for guide in guide_paths:
        content = guide.read_text(encoding="utf-8")
        try:
            rel = guide.resolve().relative_to(root.resolve()).as_posix()
        except ValueError:
            rel = guide.as_posix()
        for match in COMMAND_HEADING_RE.finditer(content):
            cmd = match.group(1)
            documented.setdefault(cmd, [])
            if rel not in documented[cmd]:
                documented[cmd].append(rel)
    return documented


def discover_action_readmes(root: Path = ROOT) -> tuple[Path, ...]:
    """Return sorted public GitHub Action README paths under `actions/*/README.md`."""
    actions_dir = root / "actions"
    if not actions_dir.is_dir():
        return ()
    return tuple(sorted(actions_dir.glob("*/README.md")))


def check_coverage_details(
    main_rs: Path = CLI_MAIN,
    guides: tuple[Path, ...] = USER_GUIDES,
    readme: Path = README,
    root: Path = ROOT,
    commands_dir: Path | Sequence[Path] | None = None,
    action_readmes: tuple[Path, ...] | None = None,
) -> CoverageResult:
    """Return (cli_commands, documented_map, visible_surface, hidden_commands, errors)."""
    errors: list[str] = []
    if not main_rs.is_file():
        return CoverageResult(
            [], {}, {}, set(), [f"CLI source not found: {main_rs.as_posix()}"]
        )

    missing_guides = [g for g in guides if not g.is_file()]
    for guide in missing_guides:
        errors.append(f"Expected public user guide is missing: {guide.as_posix()}")

    main_rs_text = main_rs.read_text(encoding="utf-8")
    cli_commands = extract_cli_commands(main_rs_text)
    resolved_commands_dir = (
        commands_dir
        if commands_dir is not None
        else (
            CLI_COMMANDS_DIR
            if main_rs.resolve() == CLI_MAIN.resolve()
            else main_rs.parent / "commands"
        )
    )
    visible_surface, hidden_commands = extract_visible_cli_surface(
        main_rs_text,
        commands_dir=resolved_commands_dir,
    )

    present_guides = tuple(g for g in guides if g.is_file())
    documented = extract_documented_commands(present_guides, root=root)

    guide_list = ", ".join(
        g.resolve().relative_to(root.resolve()).as_posix()
        if g.exists()
        else g.as_posix()
        for g in guides
    )

    for cmd in cli_commands:
        if cmd not in documented:
            errors.append(
                f"Undocumented top-level `ord {cmd}` command: add a `### `ord {cmd} ...`` "
                f"section to the appropriate user guide ({guide_list})."
            )

    if readme.is_file():
        readme_text = readme.read_text(encoding="utf-8")
        for guide in present_guides:
            rel = guide.resolve().relative_to(root.resolve()).as_posix()
            if f"({rel})" not in readme_text:
                errors.append(
                    f"Public user guide `{rel}` is not linked from README.md."
                )

        stated_count, readme_commands, parse_errors = extract_readme_command_reference(
            readme_text
        )
        errors.extend(parse_errors)

        if not parse_errors:
            expected_count = len(visible_surface)
            if stated_count is None:
                errors.append(
                    f"README.md `## Command reference` must state the visible command count "
                    f"(expected {expected_count} local commands)."
                )
            elif stated_count != expected_count:
                errors.append(
                    f"README.md states {stated_count} local commands, but cli.rs exposes "
                    f"{expected_count} visible top-level commands."
                )

            for cmd in visible_surface:
                if cmd not in readme_commands:
                    errors.append(
                        f"Visible top-level command `ord {cmd}` is missing from README.md "
                        f"`## Command reference` tables."
                    )

            for cmd in readme_commands:
                if cmd not in visible_surface:
                    if cmd in hidden_commands:
                        errors.append(
                            f"Hidden preview command `ord {cmd}` must not appear in the primary "
                            f"README.md `## Command reference` tables."
                        )
                    else:
                        errors.append(
                            f"README.md `## Command reference` lists removed or unknown command "
                            f"`ord {cmd}`."
                        )

            for cmd, visible_subs in visible_surface.items():
                if not visible_subs or cmd not in readme_commands:
                    continue
                documented_subs = extract_readme_subcommands(readme_commands[cmd])
                for sub in visible_subs:
                    if sub not in documented_subs:
                        errors.append(
                            f"Visible subcommand `ord {cmd} {sub}` is missing from the "
                            f"`ord {cmd}` row in README.md `## Command reference`."
                        )
                for sub in documented_subs:
                    if sub not in visible_subs:
                        errors.append(
                            f"README.md `ord {cmd}` row lists removed or unknown subcommand "
                            f"`ord {cmd} {sub}`."
                        )

        resolved_action_readmes = (
            discover_action_readmes(root) if action_readmes is None else action_readmes
        )
        for action_readme in resolved_action_readmes:
            if not action_readme.is_file():
                errors.append(
                    f"Expected public GitHub Action README is missing: {action_readme.as_posix()}"
                )
                continue
            rel = action_readme.resolve().relative_to(root.resolve()).as_posix()
            if f"({rel})" not in readme_text:
                errors.append(
                    f"Public GitHub Action README `{rel}` is not linked from README.md."
                )
    else:
        errors.append(f"README not found: {readme.as_posix()}")

    return CoverageResult(
        cli_commands=cli_commands,
        documented=documented,
        visible_surface=visible_surface,
        hidden_commands=hidden_commands,
        errors=errors,
    )


def check_coverage(
    main_rs: Path = CLI_MAIN,
    guides: tuple[Path, ...] = USER_GUIDES,
    readme: Path = README,
    root: Path = ROOT,
    commands_dir: Path | Sequence[Path] | None = None,
    action_readmes: tuple[Path, ...] | None = None,
) -> tuple[list[str], dict[str, list[str]], list[str]]:
    """Return (cli_commands, documented_map, errors)."""
    result = check_coverage_details(
        main_rs=main_rs,
        guides=guides,
        readme=readme,
        root=root,
        commands_dir=commands_dir,
        action_readmes=action_readmes,
    )
    return result.cli_commands, result.documented, result.errors


def main() -> int:
    result = check_coverage_details()
    if result.errors:
        print("CLI documentation coverage check FAILED:", file=sys.stderr)
        for err in result.errors:
            print(f"  - {err}", file=sys.stderr)
        return 1

    covered = sum(1 for cmd in result.cli_commands if cmd in result.documented)
    action_count = len(discover_action_readmes())
    print(
        f"CLI documentation coverage OK: {covered}/{len(result.cli_commands)} top-level `ord` commands "
        f"documented across {len(USER_GUIDES)} public user guides; "
        f"{len(result.visible_surface)}/{len(result.visible_surface)} visible commands and subcommands "
        f"verified in README.md and {action_count} public action READMEs linked."
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
