#!/usr/bin/env python3
"""Recursive crypto-honesty and `ord` CLI syntax audit helpers for Ordinality prototypes.

Sourced directly from:
  - `crates/pqvcs-build-firewall/src/firewall.rs` (`is_secondary_crypto`)
  - `crates/pqvcs-cli/src/cli.rs` and the split `crates/pqvcs-cli*/src` command crates (`clap` definitions)
"""

from __future__ import annotations

from collections.abc import Sequence
from dataclasses import dataclass
from pathlib import Path
import re
import shlex

PROTOTYPE_DIR = Path(__file__).resolve().parent
REPO_ROOT = PROTOTYPE_DIR.parent.parent
README_MD = REPO_ROOT / "README.md"
FIREWALL_RS = REPO_ROOT / "crates" / "pqvcs-build-firewall" / "src" / "firewall.rs"

try:
    from docs.prototypes.prototype_live_audit import (
        audit_live_prototype_execution,
        extract_tryit_installer_invocations,
        extract_tryit_quickstart_sequences,
    )
except ModuleNotFoundError:
    from prototype_live_audit import (  # type: ignore[import-not-found,no-redef]
        audit_live_prototype_execution,
        extract_tryit_installer_invocations,
        extract_tryit_quickstart_sequences,
    )
CLI_RS = REPO_ROOT / "crates" / "pqvcs-cli" / "src" / "cli.rs"
CLI_COMMANDS_DIR = REPO_ROOT / "crates" / "pqvcs-cli" / "src" / "commands"
CLI_COMMAND_DIRS: tuple[Path, ...] = (
    CLI_COMMANDS_DIR,
    REPO_ROOT / "crates" / "pqvcs-cli-agent" / "src" / "commands",
    REPO_ROOT / "crates" / "pqvcs-cli-engine" / "src" / "commands",
    REPO_ROOT / "crates" / "pqvcs-cli-hosted" / "src",
    REPO_ROOT / "crates" / "pqvcs-cli-inspect" / "src" / "commands",
    REPO_ROOT / "crates" / "pqvcs-cli-mutate" / "src" / "commands",
    REPO_ROOT / "crates" / "pqvcs-cli-proof" / "src" / "commands",
    REPO_ROOT / "crates" / "pqvcs-cli-rehearse" / "src" / "commands",
)

PROTOTYPE_TEXT_EXTENSIONS = (".html", ".js", ".css", ".md")
CLI_SCAN_EXTENSIONS = (".html", ".js", ".md")

HOME_STAGING_PATTERNS = (
    ("git_stage_hunk_label", re.compile(r"\b(?:Un)?Stage\s+Hunk\b", re.IGNORECASE)),
    ("git_stage_checkbox", re.compile(r"(?:data-)?stage-checkbox(?:-target)?", re.IGNORECASE)),
    ("git_staged_counter", re.compile(r"\bstaged-counter\b", re.IGNORECASE)),
    ("git_staged_term", re.compile(r"\b(?:un)?staged\b", re.IGNORECASE)),
)

# Shipped Ordinality primitives (ML-DSA-87 + ECDSA P-384 + SHA-384 via aws-lc-rs) and
# generic short English tokens from firewall.rs crate names that are not secondary crypto claims in prose.
_FIREWALL_TOKEN_EXCLUSIONS = frozenset({
    "ml-dsa",
    "ecdsa",
    "p384",
    "idea",
    "ring",
    "des",
    "ctr",
    "cbc",
    "ecb",
    "ofb",
    "boring",
})

_EXTRA_FORBIDDEN_CRYPTO_PATTERNS = (
    ("forbidden_crypto_blake3_prefix", re.compile(r"(?<![a-zA-Z0-9_-])blake3:", re.IGNORECASE)),
    ("forbidden_crypto_b3_prefix", re.compile(r"(?<![a-zA-Z0-9_-])b3:[0-9a-f]{4,}", re.IGNORECASE)),
)

_NON_COMMAND_ORD_SECOND_TOKENS = frozenset({
    "is", "are", "was", "were", "will", "can", "could", "does", "do", "has", "have",
    "in", "on", "to", "for", "with", "and", "or", "the", "a", "an", "of", "at", "by", "from",
    "binary", "cli", "command", "commands", "verb", "verbs", "workflow", "workflows",
    "prototype", "prototypes", "repository", "repositories", "repo", "operation", "operations",
    "output", "outputs", "snapshot", "snapshots", "working", "local", "proofs", "receipt",
    "change", "changes", "tree", "graph", "bridge", "colocation", "colocated", "syntax",
    "unknown-cmd",
})


def collect_prototype_files(
    prototype_dir: Path,
    extensions: tuple[str, ...] = PROTOTYPE_TEXT_EXTENSIONS,
) -> list[Path]:
    """Recursively collect non-Python prototype asset files under prototype_dir."""
    if not prototype_dir.is_dir():
        return []
    files = [
        path
        for path in prototype_dir.rglob("*")
        if path.is_file() and path.suffix.lower() in extensions
    ]
    return sorted(files, key=lambda path: path.relative_to(prototype_dir).as_posix())


def _strip_rust_comments(text: str) -> str:
    text = re.sub(r"/\*.*?\*/", "", text, flags=re.DOTALL)
    text = re.sub(r"//[^\n]*", "", text)
    return text


def _extract_brace_block(text: str, start_brace_idx: int) -> str:
    depth = 0
    for idx in range(start_brace_idx, len(text)):
        ch = text[idx]
        if ch == "{":
            depth += 1
        elif ch == "}":
            depth -= 1
            if depth == 0:
                return text[start_brace_idx + 1 : idx]
    return ""


def _pascal_to_kebab(name: str) -> str:
    s1 = re.sub(r"(.)([A-Z][a-z]+)", r"\1-\2", name)
    return re.sub(r"([a-z0-9])([A-Z])", r"\1-\2", s1).lower()


def load_forbidden_crypto_tokens(firewall_path: Path = FIREWALL_RS) -> list[str]:
    """Parse forbidden secondary crypto tokens from crates/pqvcs-build-firewall/src/firewall.rs."""
    if not firewall_path.exists():
        raise FileNotFoundError(f"Build firewall source not found: {firewall_path}")
    text = _strip_rust_comments(firewall_path.read_text(encoding="utf-8"))
    fn_match = re.search(r"fn\s+is_secondary_crypto\s*\([^)]*\)\s*->\s*bool\s*\{", text)
    if not fn_match:
        raise ValueError(f"Could not locate fn is_secondary_crypto in {firewall_path}")
    body = _extract_brace_block(text, fn_match.end() - 1)
    tokens: list[str] = []
    seen: set[str] = set()
    for match in re.finditer(r'"([a-zA-Z0-9_-]+)"', body):
        token = match.group(1).lower()
        if token in _FIREWALL_TOKEN_EXCLUSIONS or token in seen:
            continue
        seen.add(token)
        tokens.append(token)
    return tokens


def audit_forbidden_crypto(
    prototype_dir: Path = PROTOTYPE_DIR,
    firewall_path: Path = FIREWALL_RS,
) -> dict[str, object]:
    """Recursively scan prototype assets for forbidden secondary crypto identifiers."""
    tokens = load_forbidden_crypto_tokens(firewall_path)
    token_set = frozenset(tokens)
    sorted_tokens = sorted(tokens, key=len, reverse=True)
    branches = [
        r"(?P<blake3_prefix>blake3:)",
        r"(?P<b3_prefix>b3:[0-9a-f]{4,})",
    ]
    if sorted_tokens:
        token_alt = "|".join(re.escape(token) for token in sorted_tokens)
        branches.append(rf"(?P<token>{token_alt})(?![a-zA-Z0-9_-])")
    use_word_boundary = all(token[0] != "-" for token in sorted_tokens)
    prefix = r"\b" if use_word_boundary else r"(?<![a-zA-Z0-9_-])"
    combined_pattern = re.compile(
        rf"{prefix}(?:{'|'.join(branches)})",
        re.IGNORECASE,
    )

    ident_token_re = re.compile(r"[a-z0-9_-]+")

    violations: list[dict[str, object]] = []
    scanned_files: list[str] = []
    for path in collect_prototype_files(prototype_dir, PROTOTYPE_TEXT_EXTENSIONS):
        rel = path.relative_to(prototype_dir).as_posix()
        scanned_files.append(rel)
        text = path.read_text(encoding="utf-8")
        lowered = text.lower()
        if (
            "blake3:" not in lowered
            and "b3:" not in lowered
            and not (token_set and token_set.intersection(ident_token_re.findall(lowered)))
        ):
            continue
        line_no = 1
        prev_pos = 0
        for match in combined_pattern.finditer(text):
            start = match.start()
            if use_word_boundary and start > 0 and text[start - 1] == "-":
                continue
            line_no += text.count("\n", prev_pos, start)
            prev_pos = start
            group = match.lastgroup
            matched_text = match.group(0)
            if group == "blake3_prefix":
                if "blake3" in token_set:
                    violations.append(
                        {
                            "file": rel,
                            "line": line_no,
                            "rule": "forbidden_crypto_blake3",
                            "match": matched_text[:-1],
                        }
                    )
                violations.append(
                    {
                        "file": rel,
                        "line": line_no,
                        "rule": "forbidden_crypto_blake3_prefix",
                        "match": matched_text,
                    }
                )
            elif group == "b3_prefix":
                violations.append(
                    {
                        "file": rel,
                        "line": line_no,
                        "rule": "forbidden_crypto_b3_prefix",
                        "match": matched_text,
                    }
                )
            else:
                violations.append(
                    {
                        "file": rel,
                        "line": line_no,
                        "rule": f"forbidden_crypto_{matched_text.lower()}",
                        "match": matched_text,
                    }
                )

    return {
        "passed": len(violations) == 0,
        "scanned_file_count": len(scanned_files),
        "token_count": len(tokens),
        "violation_count": len(violations),
        "violations": violations,
    }


@dataclass
class _StructSpec:
    flags: dict[str, bool]  # flag string ("--foo" or "-f") -> takes_value
    has_positional: bool
    positional_requires: str | None
    subcommand_enum: str | None
    flattened_structs: list[str]


@dataclass
class CommandSpec:
    name: str
    flags: dict[str, bool]  # "--flag" / "-f" -> takes_value
    has_positional: bool
    positional_requires: str | None
    subcommands: dict[str, "CommandSpec"]


_STRUCT_DEF_RE = re.compile(r"\b(?:pub(?:\([^)]*\))?\s+)?struct\s+([A-Z][A-Za-z0-9_]*)\s*\{")
_ENUM_DEF_RE = re.compile(r"\b(?:pub(?:\([^)]*\))?\s+)?enum\s+([A-Z][A-Za-z0-9_]*)\s*\{")
_FIELD_DECL_RE = re.compile(
    r"^(?:pub(?:\([^)]*\))?\s+)?(?:r#)?([a-zA-Z_][a-zA-Z0-9_]*)\s*:\s*(.+)$",
    re.DOTALL,
)
_WHITESPACE_RE = re.compile(r"\s+")
_CMD_SUBCOMMAND_RE = re.compile(r"#\[command\([^)]*\bsubcommand\b")
_CMD_FLATTEN_RE = re.compile(r"#\[command\([^)]*\bflatten\b")
_CMD_NAME_RE = re.compile(r'#\[command\([^)]*\bname\s*=\s*"([^"]+)"')
_CMD_ALIAS_RE = re.compile(r'#\[command\([^)]*\b(?:visible_)?alias\s*=\s*"([^"]+)"')
_SUBCMD_TYPE_RE = re.compile(r"(?:Option\s*<\s*)?(?:Box\s*<\s*)?([A-Z][A-Za-z0-9_]*)")
_BOX_TYPE_RE = re.compile(r"(?:Box\s*<\s*)?([A-Z][A-Za-z0-9_]*)")
_IDENT_TYPE_RE = re.compile(r"([A-Z][A-Za-z0-9_]*)")
_ARG_ATTR_RE = re.compile(r"#\[arg\((.*?)\)\]", flags=re.DOTALL)
_ARG_LONG_VAL_RE = re.compile(r'\blong\s*=\s*"([^"]+)"')
_ARG_LONG_FLAG_RE = re.compile(r'(?<![a-zA-Z0-9_])long(?![a-zA-Z0-9_="])')
_ARG_ALIAS_RE = re.compile(r'\b(?:visible_)?alias\s*=\s*"([^"]+)"')
_ARG_SHORT_VAL_RE = re.compile(r"\bshort\s*=\s*'([^'])'")
_ARG_SHORT_FLAG_RE = re.compile(r"(?<![a-zA-Z0-9_])short(?![a-zA-Z0-9_='])")
_ARG_BOOL_ACTION_RE = re.compile(r"ArgAction::(?:SetTrue|SetFalse|Count)")
_ARG_REQUIRES_RE = re.compile(r'\brequires\s*=\s*"([^"]+)"')
_VARIANT_DECL_RE = re.compile(r"^([A-Z][A-Za-z0-9_]*)\s*(?:\(([^)]*)\)|\{.*\})?$", re.DOTALL)


def _parse_rust_structs_and_enums(
    cli_rs: Path,
    commands_dir: Path | Sequence[Path],
) -> tuple[dict[str, _StructSpec], dict[str, dict[str, tuple[str | None, bool]]]]:
    """Parse clap Parser/Args structs and Subcommand enums from the CLI crates."""
    dirs = (commands_dir,) if isinstance(commands_dir, Path) else tuple(commands_dir)
    rust_files = [cli_rs]
    for directory in dirs:
        if directory.is_dir():
            rust_files.extend(sorted(directory.rglob("*.rs")))
    structs: dict[str, _StructSpec] = {}
    enums: dict[str, dict[str, tuple[str | None, bool]]] = {}

    for rs_path in rust_files:
        if not rs_path.exists():
            continue
        text = _strip_rust_comments(rs_path.read_text(encoding="utf-8"))

        for sm in _STRUCT_DEF_RE.finditer(text):
            struct_name = sm.group(1)
            body = _extract_brace_block(text, sm.end() - 1)
            flags: dict[str, bool] = {}
            has_positional = False
            positional_requires: str | None = None
            subcommand_enum: str | None = None
            flattened: list[str] = []

            attrs: list[str] = []
            idx = 0
            n = len(body)
            while idx < n:
                while idx < n and body[idx].isspace():
                    idx += 1
                if idx >= n:
                    break
                if body.startswith("#[", idx):
                    depth = 0
                    start = idx
                    while idx < n:
                        if body[idx] == "[":
                            depth += 1
                        elif body[idx] == "]":
                            depth -= 1
                            if depth == 0:
                                idx += 1
                                break
                        idx += 1
                    attrs.append(body[start:idx])
                    continue

                start = idx
                angle = 0
                paren = 0
                while idx < n:
                    ch = body[idx]
                    if ch == "<":
                        angle += 1
                    elif ch == ">":
                        angle = max(0, angle - 1)
                    elif ch == "(":
                        paren += 1
                    elif ch == ")":
                        paren = max(0, paren - 1)
                    elif ch == "," and angle == 0 and paren == 0:
                        idx += 1
                        break
                    idx += 1
                field_decl = body[start:idx].strip().rstrip(",").strip()
                attr_blob = "\n".join(attrs)
                attrs = []

                fm = _FIELD_DECL_RE.match(field_decl)
                if not fm:
                    continue
                field_name = fm.group(1)
                field_type = _WHITESPACE_RE.sub(" ", fm.group(2).strip())

                if "subcommand" in attr_blob and _CMD_SUBCOMMAND_RE.search(attr_blob):
                    tm = _SUBCMD_TYPE_RE.search(field_type)
                    if tm:
                        subcommand_enum = tm.group(1)
                    continue

                if "flatten" in attr_blob and _CMD_FLATTEN_RE.search(attr_blob):
                    tm = _IDENT_TYPE_RE.search(field_type)
                    if tm:
                        flattened.append(tm.group(1))
                    continue

                arg_attrs = _ARG_ATTR_RE.findall(attr_blob) if "#[arg(" in attr_blob else []
                combined_arg = ", ".join(arg_attrs)

                longs: set[str] = set()
                shorts: set[str] = set()

                if combined_arg:
                    for lm in _ARG_LONG_VAL_RE.finditer(combined_arg):
                        longs.add("--" + lm.group(1))
                    if _ARG_LONG_FLAG_RE.search(combined_arg):
                        longs.add("--" + field_name.replace("_", "-"))

                    for am in _ARG_ALIAS_RE.finditer(combined_arg):
                        alias = am.group(1)
                        longs.add("--" + alias if not alias.startswith("-") else alias)

                    for shm in _ARG_SHORT_VAL_RE.finditer(combined_arg):
                        shorts.add("-" + shm.group(1))
                    if _ARG_SHORT_FLAG_RE.search(combined_arg):
                        shorts.add("-" + field_name[0])

                is_bool_action = bool(
                    (combined_arg and _ARG_BOOL_ACTION_RE.search(combined_arg))
                    or field_type == "bool"
                )
                takes_value = not is_bool_action

                if longs or shorts:
                    for flag in longs | shorts:
                        flags[flag] = takes_value
                else:
                    has_positional = True
                    if combined_arg:
                        req_match = _ARG_REQUIRES_RE.search(combined_arg)
                        if req_match:
                            positional_requires = "--" + req_match.group(1).replace("_", "-")

            structs[struct_name] = _StructSpec(
                flags=flags,
                has_positional=has_positional,
                positional_requires=positional_requires,
                subcommand_enum=subcommand_enum,
                flattened_structs=flattened,
            )

        for em in _ENUM_DEF_RE.finditer(text):
            enum_name = em.group(1)
            body = _extract_brace_block(text, em.end() - 1)
            variants: dict[str, tuple[str | None, bool]] = {}

            attrs = []
            idx = 0
            n = len(body)
            while idx < n:
                while idx < n and body[idx].isspace():
                    idx += 1
                if idx >= n:
                    break
                if body.startswith("#[", idx):
                    depth = 0
                    start = idx
                    while idx < n:
                        if body[idx] == "[":
                            depth += 1
                        elif body[idx] == "]":
                            depth -= 1
                            if depth == 0:
                                idx += 1
                                break
                        idx += 1
                    attrs.append(body[start:idx])
                    continue

                start = idx
                paren = 0
                brace = 0
                while idx < n:
                    ch = body[idx]
                    if ch == "(":
                        paren += 1
                    elif ch == ")":
                        paren = max(0, paren - 1)
                    elif ch == "{":
                        brace += 1
                    elif ch == "}":
                        brace = max(0, brace - 1)
                    elif ch == "," and paren == 0 and brace == 0:
                        idx += 1
                        break
                    idx += 1
                variant_decl = body[start:idx].strip().rstrip(",").strip()
                attr_blob = "\n".join(attrs)
                attrs = []

                vm = _VARIANT_DECL_RE.match(variant_decl)
                if not vm:
                    continue
                variant_ident = vm.group(1)
                payload_raw = (vm.group(2) or "").strip()

                name_override = _CMD_NAME_RE.search(attr_blob) if attr_blob else None
                cmd_name = name_override.group(1) if name_override else _pascal_to_kebab(variant_ident)
                is_subcmd = bool(attr_blob and _CMD_SUBCOMMAND_RE.search(attr_blob))

                payload_type: str | None = None
                if payload_raw:
                    pm = _BOX_TYPE_RE.search(payload_raw)
                    if pm:
                        payload_type = pm.group(1)

                variants[cmd_name] = (payload_type, is_subcmd)
                if attr_blob and "alias" in attr_blob:
                    for am in _CMD_ALIAS_RE.finditer(attr_blob):
                        variants[am.group(1)] = (payload_type, is_subcmd)

            if variants:
                enums[enum_name] = variants

    return structs, enums


def _extract_dispatch_metadata(dispatch_rs: Path) -> tuple[set[str], dict[str, list[str]]]:
    """Extract (group_cmd_names, cmd_name -> aliases) from `crates/pqvcs-cli/src/cli/dispatch.rs`."""
    if not dispatch_rs.is_file():
        return set(), {}
    text = _strip_rust_comments(dispatch_rs.read_text(encoding="utf-8"))
    group_cmds: set[str] = set()
    aliases: dict[str, list[str]] = {}

    group_match = re.search(r"\bfn\s+is_group\b[^{]*\{", text)
    if group_match:
        group_body = _extract_brace_block(text, group_match.end() - 1)
        for ident in re.findall(r"\bSelf::([A-Z][A-Za-z0-9_]*)\b", group_body):
            group_cmds.add(_pascal_to_kebab(ident))

    about_match = re.search(r"\bfn\s+apply_about\b[^{]*\{", text)
    if about_match:
        about_body = _extract_brace_block(text, about_match.end() - 1)
        for arm in re.split(r"\bSelf::", about_body)[1:]:
            ident_match = re.match(r"([A-Z][A-Za-z0-9_]*)\s*=>", arm)
            if not ident_match:
                continue
            cmd_name = _pascal_to_kebab(ident_match.group(1))
            found = re.findall(r'\.(?:visible_)?alias\(\s*"([^"]+)"\s*\)', arm)
            if found:
                aliases[cmd_name] = found

    return group_cmds, aliases


def load_ord_cli_schema(
    cli_rs: Path = CLI_RS,
    commands_dir: Path | Sequence[Path] = CLI_COMMAND_DIRS,
) -> tuple[dict[str, bool], dict[str, CommandSpec]]:
    """Build the authoritative `ord` CLI schema from the CLI crates."""
    if not cli_rs.exists():
        raise FileNotFoundError(f"CLI definition not found: {cli_rs}")
    structs, enums = _parse_rust_structs_and_enums(cli_rs, commands_dir)
    dispatch_groups, dispatch_aliases = _extract_dispatch_metadata(cli_rs.parent / "cli" / "dispatch.rs")

    def resolve_struct(
        struct_name: str, seen: set[str] | None = None
    ) -> tuple[dict[str, bool], bool, str | None, str | None]:
        visited = set() if seen is None else set(seen)
        if struct_name in visited or struct_name not in structs:
            return {}, False, None, None
        visited.add(struct_name)
        spec = structs[struct_name]
        merged_flags = dict(spec.flags)
        has_pos = spec.has_positional
        pos_req = spec.positional_requires
        sub_enum = spec.subcommand_enum
        for flat in spec.flattened_structs:
            fflags, fpos, fpos_req, fsub = resolve_struct(flat, visited)
            merged_flags.update(fflags)
            has_pos = has_pos or fpos
            if pos_req is None:
                pos_req = fpos_req
            if sub_enum is None:
                sub_enum = fsub
        return merged_flags, has_pos, pos_req, sub_enum

    global_flags: dict[str, bool] = {"-h": False, "--help": False, "-V": False, "--version": False}
    if "Cli" in structs:
        cli_flags, _, _, _ = resolve_struct("Cli")
        global_flags.update(cli_flags)
    if "GlobalArgs" in structs:
        global_arg_flags, _, _, _ = resolve_struct("GlobalArgs")
        global_flags.update(global_arg_flags)

    def build_enum_commands(enum_name: str, seen_enums: set[str] | None = None) -> dict[str, CommandSpec]:
        visited = set() if seen_enums is None else set(seen_enums)
        if enum_name in visited or enum_name not in enums:
            return {}
        visited.add(enum_name)
        result: dict[str, CommandSpec] = {}
        is_top_command = enum_name == "Command"
        for cmd_name, (payload_type, is_subcmd) in enums[enum_name].items():
            effective_subcmd = is_subcmd or (is_top_command and cmd_name in dispatch_groups)
            if payload_type is None:
                spec = CommandSpec(
                    name=cmd_name, flags={}, has_positional=False, positional_requires=None, subcommands={}
                )
            elif effective_subcmd and payload_type in enums:
                spec = CommandSpec(
                    name=cmd_name,
                    flags={},
                    has_positional=False,
                    positional_requires=None,
                    subcommands=build_enum_commands(payload_type, visited),
                )
            elif payload_type in structs:
                sflags, spos, spos_req, ssub = resolve_struct(payload_type)
                subcmds = build_enum_commands(ssub, visited) if ssub else {}
                spec = CommandSpec(
                    name=cmd_name,
                    flags=sflags,
                    has_positional=spos,
                    positional_requires=spos_req,
                    subcommands=subcmds,
                )
            else:
                spec = CommandSpec(
                    name=cmd_name, flags={}, has_positional=True, positional_requires=None, subcommands={}
                )
            result[cmd_name] = spec
            if is_top_command:
                for alias in dispatch_aliases.get(cmd_name, ()):
                    result[alias] = spec
        return result

    return global_flags, build_enum_commands("Command")


def extract_ord_commands_from_text(path: Path, text: str) -> list[tuple[int, str]]:
    """Extract `ord ...` CLI invocations from HTML, JS, or Markdown prototype files."""
    ext = path.suffix.lower()
    extracted: list[tuple[int, str]] = []
    seen: set[tuple[int, str]] = set()

    def record(line_no: int, raw: str) -> None:
        cleaned = raw.strip()
        cleaned = re.sub(r"^\$\s*", "", cleaned)
        cleaned = cleaned.replace("&amp;", "&").replace("&lt;", "<").replace("&gt;", ">").replace("&quot;", '"')
        cleaned = re.sub(r"\$\{[^}]+\}", "PLACEHOLDER", cleaned)
        for segment in re.split(r"\s*(?:&&|;|\|)\s*", cleaned):
            seg = segment.strip()
            if not re.match(r"^ord\s+", seg):
                continue
            seg = seg.rstrip(".,;:)").strip()
            if seg.endswith("'") and seg.count("'") % 2 == 1:
                seg = seg[:-1].strip()
            if seg.endswith('"') and seg.count('"') % 2 == 1:
                seg = seg[:-1].strip()
            parts = seg.split()
            if len(parts) < 2:
                continue
            second = parts[1].lower()
            if second in _NON_COMMAND_ORD_SECOND_TOKENS:
                continue
            if re.search(r"\bexited\s+\d+\b", seg):
                continue
            if second.startswith("<") or second.startswith("..."):
                continue
            key = (line_no, seg)
            if key not in seen:
                seen.add(key)
                extracted.append(key)

    def _unescape_js(raw: str) -> str:
        out: list[str] = []
        idx = 0
        length = len(raw)
        while idx < length:
            ch = raw[idx]
            if ch == "\\" and idx + 1 < length:
                nxt = raw[idx + 1]
                if nxt == "n":
                    out.append("\n")
                elif nxt == "r":
                    out.append("\r")
                elif nxt == "t":
                    out.append("\t")
                elif nxt in ("'", '"', "`", "\\"):
                    out.append(nxt)
                else:
                    out.append("\\")
                    out.append(nxt)
                idx += 2
            else:
                out.append(ch)
                idx += 1
        return "".join(out)

    if ext == ".html":
        for m in re.finditer(r"""data-(?:ord-|quick-)?(?:cmd|command)\s*=\s*(["'])([^"']+)\1""", text):
            line_no = text.count("\n", 0, m.start()) + 1
            record(line_no, m.group(2))
        for m in re.finditer(r"""\bplaceholder\s*=\s*(["'])([^"']+)\1""", text, flags=re.IGNORECASE):
            line_no = text.count("\n", 0, m.start()) + 1
            placeholder_val = m.group(2)
            for frag in re.split(r"[,()]+", placeholder_val):
                cleaned_frag = re.sub(r"^(?:e\.g\.|for\s+example:?)\s*", "", frag.strip(), flags=re.IGNORECASE)
                cleaned_frag = re.sub(r"\.\.\.$", "", cleaned_frag).strip()
                if re.match(r"^(?:\$\s*)?ord\s+", cleaned_frag):
                    record(line_no, cleaned_frag)
        for m in re.finditer(r"<(code|pre)\b[^>]*>(.*?)</\1>", text, flags=re.DOTALL | re.IGNORECASE):
            base_line = text.count("\n", 0, m.start()) + 1
            inner = re.sub(r"<[^>]+>", "", m.group(2))
            for offset, line in enumerate(inner.splitlines()):
                stripped = line.strip()
                if re.match(r"^(?:\$\s*)?ord\s+", stripped):
                    record(base_line + offset, stripped)
        js_lit_re = re.compile(r"""'((?:[^'\\\n]|\\.)*)'|"((?:[^"\\\n]|\\.)*)"|`((?:[^`\\]|\\.)*)`""")
        for sm in re.finditer(r"<script\b[^>]*>(.*?)</script>", text, flags=re.DOTALL | re.IGNORECASE):
            script_base = text.count("\n", 0, sm.start()) + 1
            script_body = sm.group(1)
            for lm in js_lit_re.finditer(script_body):
                raw_lit = lm.group(1) if lm.group(1) is not None else (lm.group(2) if lm.group(2) is not None else lm.group(3))
                if not raw_lit or "ord " not in raw_lit:
                    continue
                lit_line = script_base + script_body.count("\n", 0, lm.start())
                decoded = _unescape_js(raw_lit)
                if "<" in decoded and ">" in decoded:
                    decoded = re.sub(r"</(?:div|p|pre|li|tr)>|<br\s*/?>", "\n", decoded, flags=re.IGNORECASE)
                    decoded = re.sub(r"<[^>]+>", "", decoded)
                for offset, sub_line in enumerate(decoded.splitlines()):
                    stripped = sub_line.strip()
                    if re.match(r"^(?:\$\s*)?ord\s+", stripped) or re.search(r"(?:&&|;)\s*ord\s+", stripped):
                        record(lit_line + (offset if "\n" in raw_lit else 0), stripped)

    elif ext == ".js":
        for line_no, line in enumerate(text.splitlines(), start=1):
            for lm in re.finditer(r"""(['"`])(ord\s+[^'"`\n\\]+)\1""", line):
                candidate = lm.group(2)
                after = line[lm.end() :].lstrip()
                before = line[: lm.start()].rstrip()
                tokens_so_far = candidate.split()
                ends_with_flag = bool(tokens_so_far and tokens_so_far[-1].startswith("-"))
                if candidate.endswith(" ") and (
                    after.startswith("+")
                    or (ends_with_flag and (before.endswith("indexOf(") or before.endswith("startsWith(")))
                ):
                    candidate = candidate + "PLACEHOLDER"
                record(line_no, candidate)

    elif ext == ".md":
        in_fence = False
        for line_no, line in enumerate(text.splitlines(), start=1):
            stripped = line.strip()
            if stripped.startswith("```"):
                in_fence = not in_fence
                continue
            if in_fence:
                if re.match(r"^(?:\$\s*)?ord\s+", stripped):
                    record(line_no, stripped)
            else:
                for bm in re.finditer(r"`([^`\n]+)`", line):
                    inner = bm.group(1).strip()
                    if re.match(r"^(?:\$\s*)?ord\s+", inner):
                        record(line_no, inner)

    return extracted


def validate_ord_command(
    command: str,
    global_flags: dict[str, bool],
    commands: dict[str, CommandSpec],
) -> str | None:
    """Validate a single `ord ...` invocation against the parsed CLI schema. Returns error string or None."""
    try:
        tokens = shlex.split(command)
    except ValueError:
        tokens = command.split()

    if not tokens or tokens[0] != "ord":
        return None
    args = tokens[1:]
    if not args:
        return None

    idx = 0
    while idx < len(args) and args[idx].startswith("-"):
        tok = args[idx]
        if tok in ("-h", "--help", "-V", "--version"):
            return None
        flag_name = tok.split("=", 1)[0]
        if flag_name not in global_flags:
            return f"unknown global flag `{flag_name}` in `{command}`"
        takes_value = global_flags[flag_name]
        if takes_value and "=" not in tok:
            if idx + 1 >= len(args):
                return f"global flag `{flag_name}` requires a value in `{command}`"
            idx += 2
        else:
            idx += 1

    if idx >= len(args):
        return None

    sub_name = args[idx]
    if sub_name not in commands:
        return f"unknown `ord` subcommand `{sub_name}` in `{command}`"
    spec = commands[sub_name]
    idx += 1

    if spec.subcommands and idx < len(args) and not args[idx].startswith("-"):
        child_name = args[idx]
        if child_name not in spec.subcommands:
            return f"unknown `{sub_name}` subcommand `{child_name}` in `{command}`"
        spec = spec.subcommands[child_name]
        idx += 1
    elif spec.subcommands and not spec.flags and not spec.has_positional:
        if idx < len(args) and args[idx] not in ("-h", "--help"):
            return f"missing `{sub_name}` subcommand before `{args[idx]}` in `{command}`"

    allowed_flags = dict(global_flags)
    allowed_flags.update(spec.flags)
    seen_flags: set[str] = set()
    positionals: list[str] = []

    while idx < len(args):
        tok = args[idx]
        if tok == "--":
            break
        if tok.startswith("--"):
            flag_name = tok.split("=", 1)[0]
            if flag_name not in allowed_flags:
                return f"unknown flag `{flag_name}` for `ord {sub_name}` in `{command}`"
            seen_flags.add(flag_name)
            takes_value = allowed_flags[flag_name]
            if takes_value and "=" not in tok:
                if idx + 1 >= len(args) or args[idx + 1] == "--":
                    return f"flag `{flag_name}` requires a value in `{command}`"
                idx += 2
            else:
                idx += 1
        elif tok.startswith("-") and len(tok) > 1:
            flag_name = tok[:2]
            if flag_name not in allowed_flags:
                return f"unknown short flag `{flag_name}` for `ord {sub_name}` in `{command}`"
            seen_flags.add(flag_name)
            takes_value = allowed_flags[flag_name]
            if takes_value and len(tok) == 2:
                if idx + 1 >= len(args) or args[idx + 1] == "--":
                    return f"flag `{flag_name}` requires a value in `{command}`"
                idx += 2
            else:
                idx += 1
        else:
            if spec.subcommands and tok in spec.subcommands:
                spec = spec.subcommands[tok]
                allowed_flags = dict(global_flags)
                allowed_flags.update(spec.flags)
                idx += 1
                continue
            if not spec.has_positional:
                return f"unexpected positional argument `{tok}` for `ord {sub_name}` in `{command}`"
            positionals.append(tok)
            idx += 1

    if positionals and spec.positional_requires and spec.positional_requires not in seen_flags:
        return (
            f"positional argument `{positionals[0]}` for `ord {sub_name}` requires "
            f"`{spec.positional_requires}` in `{command}`"
        )

    return None


def github_heading_slugs(markdown_text: str) -> set[str]:
    """Generate GitHub-style heading anchor slugs from a Markdown document."""
    slugs: set[str] = set()
    counts: dict[str, int] = {}
    in_fence = False
    for line in markdown_text.splitlines():
        stripped = line.strip()
        if stripped.startswith("```") or stripped.startswith("~~~"):
            in_fence = not in_fence
            continue
        if in_fence:
            continue
        match = re.match(r"^#{1,6}\s+(.+?)\s*#*\s*$", line)
        if not match:
            continue
        heading = match.group(1)
        heading = re.sub(r"!\[([^\]]*)\]\([^)]+\)", r"\1", heading)
        heading = re.sub(r"\[([^\]]+)\]\([^)]+\)", r"\1", heading)
        heading = re.sub(r"`([^`]+)`", r"\1", heading)
        heading = re.sub(r"<[^>]+>", "", heading)
        heading = heading.strip().lower()
        slug = re.sub(r"[^\w\s-]", "", heading, flags=re.UNICODE)
        slug = slug.replace(" ", "-")
        if not slug:
            continue
        seen_count = counts.get(slug, 0)
        counts[slug] = seen_count + 1
        final_slug = slug if seen_count == 0 else f"{slug}-{seen_count}"
        slugs.add(final_slug)
    return slugs


_README_ANCHOR_URL_RE = re.compile(
    r"https://github\.com/Ordinality-Labs/ordinality(?:/blob/[^#\"'\s)]+/README\.md)?#([A-Za-z0-9_.-]+)"
)


def audit_readme_anchors(
    prototype_dir: Path = PROTOTYPE_DIR,
    readme_path: Path = README_MD,
) -> dict[str, object]:
    """Validate GitHub README.md fragment links in prototype files against real README headings."""
    if not readme_path.exists():
        raise FileNotFoundError(f"README not found for anchor audit: {readme_path}")
    valid_slugs = github_heading_slugs(readme_path.read_text(encoding="utf-8"))
    errors: list[dict[str, object]] = []
    checked_count = 0

    for path in collect_prototype_files(prototype_dir, CLI_SCAN_EXTENSIONS):
        rel = path.relative_to(prototype_dir).as_posix()
        text = path.read_text(encoding="utf-8")
        for m in _README_ANCHOR_URL_RE.finditer(text):
            checked_count += 1
            slug = m.group(1)
            if slug.lower() not in valid_slugs:
                line_no = text.count("\n", 0, m.start()) + 1
                errors.append(
                    {
                        "file": rel,
                        "line": line_no,
                        "anchor": slug,
                        "url": m.group(0),
                        "error": f"dead README.md anchor `#{slug}` in `{m.group(0)}`",
                    }
                )

    return {
        "passed": len(errors) == 0,
        "checked_anchor_count": checked_count,
        "error_count": len(errors),
        "errors": errors,
    }


def audit_cli_commands(
    prototype_dir: Path = PROTOTYPE_DIR,
    cli_rs: Path = CLI_RS,
    commands_dir: Path | Sequence[Path] = CLI_COMMAND_DIRS,
    exec_ord_bin: Path | None = None,
    repo_root: Path = REPO_ROOT,
) -> dict[str, object]:
    """Extract and validate all `ord` CLI invocations recursively across prototype files."""
    global_flags, commands = load_ord_cli_schema(cli_rs, commands_dir)
    errors: list[dict[str, object]] = []
    checked_count = 0

    for path in collect_prototype_files(prototype_dir, CLI_SCAN_EXTENSIONS):
        rel = path.relative_to(prototype_dir).as_posix()
        text = path.read_text(encoding="utf-8")
        for line_no, cmd in extract_ord_commands_from_text(path, text):
            checked_count += 1
            err = validate_ord_command(cmd, global_flags, commands)
            if err is not None:
                errors.append(
                    {
                        "file": rel,
                        "line": line_no,
                        "command": cmd,
                        "error": err,
                    }
                )

    live_report: dict[str, object] | None = None
    if exec_ord_bin is not None:
        live_report = audit_live_prototype_execution(
            exec_ord_bin,
            prototype_dir=prototype_dir,
            repo_root=repo_root,
        )
        errors.extend(live_report["errors"])  # type: ignore[arg-type]

    report: dict[str, object] = {
        "passed": len(errors) == 0,
        "checked_command_count": checked_count,
        "error_count": len(errors),
        "errors": errors,
    }
    if live_report is not None:
        report["live_execution"] = live_report
    return report
