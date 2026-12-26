#!/usr/bin/env python3
"""Enforce a per-crate unreferenced `pub` visibility ratchet on unpublished workspace crates.

Usage:
    python3 scripts/check-visibility-ratchet.py
    python3 scripts/check-visibility-ratchet.py --report
    python3 scripts/check-visibility-ratchet.py --check-slack
    python3 scripts/check-visibility-ratchet.py --tighten-baseline
    python3 scripts/check-visibility-ratchet.py --write-baseline

Fails when:
  - any unpublished workspace library crate has more unreferenced `pub` items
    than its recorded baseline budget (new crates default to a budget of 0), or
  - with `--check-slack`, any baseline crate is missing from the workspace or
    its recorded `unreferenced_pub` budget exceeds the current count by more
    than `--slack-tolerance` (default 0).

Items referenced only by a crate's own `tests/`, `benches/`, or `examples/`
directories are tracked separately under `own_test_only_pub` and do not block
builds so teams can tighten them in later passes.
"""

from __future__ import annotations

import argparse
import concurrent.futures
import json
import multiprocessing
import os
import re
import sys
import tomllib
from dataclasses import dataclass, field
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
DEFAULT_BASELINE = ROOT / "scripts" / "visibility-ratchet-baseline.json"
TEST_CFG_RE = re.compile(r"^cfg\s*\(\s*(?:test|all\s*\(\s*test\b)")
TIGHTEN_HINT = (
    "Run 'python3 scripts/check-visibility-ratchet.py --tighten-baseline' "
    "to lower per-crate caps and prune stale baseline entries."
)
_ITEM_KEYWORDS = frozenset({"mod", "fn", "struct", "enum", "trait", "type", "const", "static"})
_FN_MODIFIERS = frozenset({"async", "const", "unsafe", "extern"})

# Single-pass scanner that strips comments and string/char literals while capturing identifiers.
_IDENT_STRIP_RE = re.compile(
    r"//[^\n]*"
    r'|/\*[\s\S]*?\*/'
    r'|[bc]?r(#*)"[\s\S]*?"\1'
    r'|[bc]?"(?:\\.|[^"\\])*"'
    r"|b?'(?:\\.|[^'\\])'"
    r"|(?P<ident>[A-Za-z_][A-Za-z0-9_]*)"
)


@dataclass(frozen=True)
class PubItem:
    kind: str
    name: str
    rel_path: str
    lineno: int


@dataclass
class CrateInfo:
    name: str
    ident: str
    root_dir: Path
    lib_rs: Path | None
    bin_paths: set[Path] = field(default_factory=set)
    unpublished: bool = True


@dataclass
class CrateAudit:
    name: str
    total_pub: int = 0
    external_pub: int = 0
    own_test_only_pub: int = 0
    unreferenced_pub: int = 0
    unreferenced_items: list[PubItem] = field(default_factory=list)


@dataclass
class RatchetResult:
    audits: dict[str, CrateAudit] = field(default_factory=dict)
    violations: list[str] = field(default_factory=list)
    slack_violations: list[str] = field(default_factory=list)

    @property
    def all_violations(self) -> list[str]:
        return [*self.violations, *self.slack_violations]


def _load_toml(path: Path) -> dict:
    with path.open("rb") as handle:
        data = tomllib.load(handle)
    if not isinstance(data, dict):
        raise ValueError(f"Expected TOML table in {path}")
    return data


def _is_unpublished(pkg_table: dict, workspace_publish: bool) -> bool:
    publish = pkg_table.get("publish")
    if publish is None:
        return not workspace_publish
    if isinstance(publish, bool):
        return not publish
    if isinstance(publish, list):
        return len(publish) == 0
    if isinstance(publish, dict) and publish.get("workspace") is True:
        return not workspace_publish
    return False


def discover_workspace_crates(root: Path) -> list[CrateInfo]:
    """Discover all workspace member crates from the root Cargo.toml."""
    root_manifest = _load_toml(root / "Cargo.toml")
    workspace = root_manifest.get("workspace", {})
    ws_pkg = workspace.get("package", {})
    ws_publish_raw = ws_pkg.get("publish", True)
    workspace_publish = bool(ws_publish_raw) if isinstance(ws_publish_raw, bool) else bool(ws_publish_raw)

    members = workspace.get("members", [])
    crates: list[CrateInfo] = []
    for member in members:
        crate_dir = (root / member).resolve()
        manifest_path = crate_dir / "Cargo.toml"
        if not manifest_path.is_file():
            continue
        manifest = _load_toml(manifest_path)
        pkg = manifest.get("package", {})
        name = pkg.get("name")
        if not isinstance(name, str):
            continue

        lib_cfg = manifest.get("lib", {})
        if isinstance(lib_cfg, dict) and isinstance(lib_cfg.get("path"), str):
            lib_candidate = (crate_dir / lib_cfg["path"]).resolve()
        else:
            lib_candidate = (crate_dir / "src" / "lib.rs").resolve()
        lib_rs = lib_candidate if lib_candidate.is_file() else None

        bin_paths: set[Path] = set()
        default_main = (crate_dir / "src" / "main.rs").resolve()
        if default_main.is_file():
            bin_paths.add(default_main)
        src_bin_dir = crate_dir / "src" / "bin"
        if src_bin_dir.is_dir():
            for child in src_bin_dir.rglob("*.rs"):
                if child.is_file():
                    bin_paths.add(child.resolve())
        for bin_entry in manifest.get("bin", []):
            if isinstance(bin_entry, dict) and isinstance(bin_entry.get("path"), str):
                bp = (crate_dir / bin_entry["path"]).resolve()
                if bp.is_file():
                    bin_paths.add(bp)

        crates.append(
            CrateInfo(
                name=name,
                ident=name.replace("-", "_"),
                root_dir=crate_dir,
                lib_rs=lib_rs,
                bin_paths=bin_paths,
                unpublished=_is_unpublished(pkg, workspace_publish),
            )
        )

    crates.sort(key=lambda c: c.name)
    return crates


_FAST_TOKEN_RE = re.compile(
    r"(?P<ws>[ \t\r\n]+)"
    r"|(?P<lcomment>//[^\n]*)"
    r"|(?P<bcomment>/\*[\s\S]*?\*/)"
    r'|(?P<rawstr>[bc]?r(?P<hashes>#*)"[\s\S]*?"(?P=hashes))'
    r'|(?P<str>[bc]?"(?:\\[\s\S]|[^"\\])*")'
    r"|(?P<char>b?'(?:\\(?:x[0-9a-fA-F]{2}|u\{[0-9a-fA-F_]+\}|[^\n])|[^\\\n'])')"
    r"|(?P<iattr>#!\[[^\[\]]*\])"
    r"|(?P<attr>#\[[^\[\]]*\])"
    r"|(?P<ident>[A-Za-z_][A-Za-z0-9_]*)"
    r"|(?P<dcolon>::)"
    r"|(?P<fallback>#!?\[)"
    r"|(?P<punct>.)"
)


def _tokenize_rust_fallback(source: str) -> list[tuple[str, str, int]]:
    """Exact character-by-character fallback for nested comments or bracketed attributes."""
    tokens: list[tuple[str, str, int]] = []
    n = len(source)
    i = 0
    line = 1

    while i < n:
        ch = source[i]

        if ch in " \t\r\n":
            if ch == "\n":
                line += 1
            i += 1
            continue

        if ch == "/" and i + 1 < n and source[i + 1] == "/":
            i += 2
            while i < n and source[i] != "\n":
                i += 1
            continue

        if ch == "/" and i + 1 < n and source[i + 1] == "*":
            depth = 1
            i += 2
            while i < n and depth > 0:
                if source[i] == "\n":
                    line += 1
                    i += 1
                elif source[i] == "/" and i + 1 < n and source[i + 1] == "*":
                    depth += 1
                    i += 2
                elif source[i] == "*" and i + 1 < n and source[i + 1] == "/":
                    depth -= 1
                    i += 2
                else:
                    i += 1
            continue

        raw_prefix = 0
        if ch == "r":
            raw_prefix = 1
        elif ch in ("b", "c") and i + 1 < n and source[i + 1] == "r":
            raw_prefix = 2
        if raw_prefix:
            j = i + raw_prefix
            hashes = 0
            while j < n and source[j] == "#":
                hashes += 1
                j += 1
            if j < n and source[j] == '"':
                i = j + 1
                end_seq = '"' + ("#" * hashes)
                while i < n:
                    if source.startswith(end_seq, i):
                        i += len(end_seq)
                        break
                    if source[i] == "\n":
                        line += 1
                    i += 1
                continue

        if ch == '"' or (ch in ("b", "c") and i + 1 < n and source[i + 1] == '"'):
            i += 1 if ch == '"' else 2
            while i < n:
                if source[i] == "\\":
                    if i + 1 < n and source[i + 1] == "\n":
                        line += 1
                    i += 2
                    continue
                if source[i] == '"':
                    i += 1
                    break
                if source[i] == "\n":
                    line += 1
                i += 1
            continue

        if ch == "'" or (ch == "b" and i + 1 < n and source[i + 1] == "'"):
            start = i + (1 if ch == "'" else 2)
            if start < n:
                if source[start] == "\\":
                    j = start + 2
                    while j < n and source[j] not in ("'", "\n"):
                        j += 1
                    if j < n and source[j] == "'":
                        i = j + 1
                        continue
                elif start + 1 < n and source[start] != "\n" and source[start + 1] == "'":
                    i = start + 2
                    continue

        if ch == "#" and i + 1 < n and source[i + 1] == "[":
            attr_line = line
            i += 2
            depth = 1
            buf: list[str] = []
            while i < n and depth > 0:
                c = source[i]
                if c == "\n":
                    line += 1
                if c == "[":
                    depth += 1
                    buf.append(c)
                elif c == "]":
                    depth -= 1
                    if depth > 0:
                        buf.append(c)
                else:
                    buf.append(c)
                i += 1
            tokens.append(("ATTR", "".join(buf).strip(), attr_line))
            continue

        if ch == "#" and i + 1 < n and source[i + 1] == "!" and i + 2 < n and source[i + 2] == "[":
            i += 3
            depth = 1
            while i < n and depth > 0:
                if source[i] == "\n":
                    line += 1
                elif source[i] == "[":
                    depth += 1
                elif source[i] == "]":
                    depth -= 1
                i += 1
            continue

        if ch.isalpha() or ch == "_":
            start_line = line
            j = i + 1
            while j < n and (source[j].isalnum() or source[j] == "_"):
                j += 1
            tokens.append(("IDENT", source[i:j], start_line))
            i = j
            continue

        if ch == ":" and i + 1 < n and source[i + 1] == ":":
            tokens.append(("PUNCT", "::", line))
            i += 2
            continue

        tokens.append(("PUNCT", ch, line))
        i += 1

    return tokens


_STRUCTURAL_TOKEN_RE = re.compile(
    r"//[^\n]*"
    r"|(?P<bcomment>/\*[\s\S]*?\*/)"
    r'|[bc]?r(#*)"[\s\S]*?"\1'
    r'|[bc]?"(?:\\[\s\S]|[^"\\])*"'
    r"|b?'(?:\\(?:x[0-9a-fA-F]{2}|u\{[0-9a-fA-F_]+\}|[^\n])|[^\\\n'])'"
    r"|#!\[[^\[\]]*\]"
    r"|(?P<attr>#\[[^\[\]]*\])"
    r"|(?P<ident>[A-Za-z_][A-Za-z0-9_]*)"
    r"|(?P<punct>[{}()\[\];,])"
    r"|(?P<fallback>#!?\[)"
)


def _tokenize_rust_structural(source: str) -> list[tuple[str, str, int]]:
    """Tokenize only structural tokens needed for `pub`-item collection with lazy `pub` line numbers."""
    tokens: list[tuple[str, str, int]] = []
    append = tokens.append
    for match in _STRUCTURAL_TOKEN_RE.finditer(source):
        kind = match.lastgroup
        if kind is None:
            continue
        if kind == "ident":
            text = match.group(0)
            append(("IDENT", text, source.count("\n", 0, match.start()) + 1 if text == "pub" else 0))
        elif kind == "punct":
            append(("PUNCT", match.group(0), 0))
        elif kind == "attr":
            append(("ATTR", match.group(0)[2:-1].strip(), 0))
        elif kind == "bcomment":
            if "/*" in match.group(0)[2:]:
                return _tokenize_rust_fallback(source)
        elif kind == "fallback":
            return _tokenize_rust_fallback(source)
    return tokens


def tokenize_rust(source: str) -> list[tuple[str, str, int]]:
    """Tokenize Rust source while skipping comments and string/char literals."""
    tokens: list[tuple[str, str, int]] = []
    append = tokens.append
    line = 1
    for match in _FAST_TOKEN_RE.finditer(source):
        kind = match.lastgroup
        if kind == "ident":
            append(("IDENT", match.group(0), line))
        elif kind == "punct":
            append(("PUNCT", match.group(0), line))
        elif kind == "dcolon":
            append(("PUNCT", "::", line))
        elif kind == "ws":
            text = match.group(0)
            if "\n" in text:
                line += text.count("\n")
        elif kind == "attr":
            text = match.group(0)
            append(("ATTR", text[2:-1].strip(), line))
            if "\n" in text:
                line += text.count("\n")
        elif kind == "bcomment":
            text = match.group(0)
            if "/*" in text[2:]:
                return _tokenize_rust_fallback(source)
            if "\n" in text:
                line += text.count("\n")
        elif kind == "fallback":
            return _tokenize_rust_fallback(source)
        elif kind == "lcomment" or kind == "char":
            continue
        else:
            text = match.group(0)
            if "\n" in text:
                line += text.count("\n")
    return tokens


def _skip_balanced(tokens: list[tuple[str, str, int]], idx: int, open_ch: str, close_ch: str) -> int:
    depth = 1
    idx += 1
    n = len(tokens)
    while idx < n and depth > 0:
        tok = tokens[idx]
        if tok[0] == "PUNCT":
            v = tok[1]
            if v == open_ch:
                depth += 1
            elif v == close_ch:
                depth -= 1
        idx += 1
    return idx


def _skip_item(tokens: list[tuple[str, str, int]], idx: int) -> int:
    n = len(tokens)
    while idx < n and tokens[idx][0] == "ATTR":
        idx += 1
    while idx < n:
        kind, val, _ = tokens[idx]
        if kind == "PUNCT":
            if val == ";":
                return idx + 1
            if val == "{":
                return _skip_balanced(tokens, idx, "{", "}")
            if val == "(":
                idx = _skip_balanced(tokens, idx, "(", ")")
                continue
            if val == "[":
                idx = _skip_balanced(tokens, idx, "[", "]")
                continue
        idx += 1
    return idx


def _parse_use_names(tokens: list[tuple[str, str, int]], start: int, end: int, parent: str | None = None) -> list[str]:
    """Extract exported identifier names from a `pub use ...;` token slice."""
    names: list[str] = []
    i = start
    last_ident: str | None = None

    while i < end:
        kind, val, _ = tokens[i]
        if kind == "IDENT":
            if val == "as" and i + 1 < end and tokens[i + 1][0] == "IDENT":
                alias = tokens[i + 1][1]
                if alias != "_":
                    names.append(alias)
                last_ident = None
                i += 2
                continue
            last_ident = val
            i += 1
            continue
        if kind == "PUNCT" and val == "{":
            close_idx = _skip_balanced(tokens, i, "{", "}")
            names.extend(_parse_use_names(tokens, i + 1, close_idx - 1, parent=last_ident))
            last_ident = None
            i = close_idx
            continue
        if kind == "PUNCT" and val == ",":
            if last_ident == "self" and parent and parent != "_":
                names.append(parent)
            elif last_ident and last_ident not in ("self", "super", "crate", "_"):
                names.append(last_ident)
            last_ident = None
            i += 1
            continue
        i += 1

    if last_ident == "self" and parent and parent != "_":
        names.append(parent)
    elif last_ident and last_ident not in ("self", "super", "crate", "_"):
        names.append(last_ident)
    return names


def _resolve_child_mod(current_file: Path, mod_name: str, is_root_mod: bool) -> Path | None:
    """Resolve `mod <mod_name>;` from `current_file` using standard Rust module layout."""
    if is_root_mod or current_file.name in ("lib.rs", "mod.rs"):
        base_dir = current_file.parent
    else:
        base_dir = current_file.parent / current_file.stem
    direct = base_dir / f"{mod_name}.rs"
    if direct.is_file():
        return direct
    nested = base_dir / mod_name / "mod.rs"
    if nested.is_file():
        return nested
    return None


def _is_test_filename(path: Path) -> bool:
    return path.name == "tests.rs" or path.name.endswith("_tests.rs") or "tests" in path.parts


def _collect_pub_items_from_tokens(
    tokens: list[tuple[str, str, int]],
    start: int,
    end: int,
    current_file: Path,
    rel_path: str,
    is_root_mod: bool,
    items: list[PubItem],
    visited_files: set[Path],
    root: Path,
    file_texts: dict[Path, str] | None = None,
) -> None:
    """Collect module-level unrestricted `pub` items from a token range."""
    i = start
    while i < end:
        kind, val, lineno = tokens[i]

        if kind == "ATTR" and TEST_CFG_RE.match(val):
            i = _skip_item(tokens, i + 1)
            continue

        # Skip block bodies of non-pub items (e.g. impl, fn, struct, mod) at module level.
        if kind == "PUNCT" and val == "{":
            i = _skip_balanced(tokens, i, "{", "}")
            continue

        if kind == "IDENT" and val == "pub":
            j = i + 1
            # Restricted visibility: pub(crate), pub(super), pub(in ...)
            if j < end and tokens[j][0] == "PUNCT" and tokens[j][1] == "(":
                i = _skip_item(tokens, _skip_balanced(tokens, j, "(", ")"))
                continue

            if j >= end:
                break

            # `pub use ...;`
            if tokens[j][0] == "IDENT" and tokens[j][1] == "use":
                k = j + 1
                while k < end and not (tokens[k][0] == "PUNCT" and tokens[k][1] == ";"):
                    if tokens[k][0] == "PUNCT" and tokens[k][1] == "{":
                        k = _skip_balanced(tokens, k, "{", "}")
                        continue
                    k += 1
                for exported in _parse_use_names(tokens, j + 1, k):
                    items.append(PubItem("use", exported, rel_path, lineno))
                i = k + 1
                continue

            # Skip optional qualifiers: async / const / unsafe / extern [abi] / default
            k = j
            while k < end and tokens[k][0] == "IDENT" and tokens[k][1] in _FN_MODIFIERS:
                if tokens[k][1] == "const" and k + 1 < end and tokens[k + 1][0] == "IDENT" and tokens[k + 1][1] not in ("fn", "unsafe", "extern"):
                    break
                k += 1

            if k < end and tokens[k][0] == "IDENT" and tokens[k][1] in _ITEM_KEYWORDS:
                item_kind = tokens[k][1]
                name_idx = k + 1
                if item_kind == "static" and name_idx < end and tokens[name_idx] == ("IDENT", "mut", tokens[name_idx][2]):
                    name_idx += 1
                if name_idx < end and tokens[name_idx][0] == "IDENT":
                    item_name = tokens[name_idx][1]
                    items.append(PubItem(item_kind, item_name, rel_path, lineno))

                    if item_kind == "mod":
                        after = name_idx + 1
                        if after < end and tokens[after][0] == "PUNCT" and tokens[after][1] == ";":
                            child = _resolve_child_mod(current_file, item_name, is_root_mod)
                            if child is not None and child not in visited_files and not _is_test_filename(child):
                                visited_files.add(child)
                                child_text = file_texts.get(child) if file_texts is not None else None
                                if child_text is None:
                                    child_text = child.read_text(encoding="utf-8")
                                if "pub" not in child_text:
                                    continue
                                child_tokens = _tokenize_rust_structural(child_text)
                                try:
                                    child_rel = child.relative_to(root).as_posix()
                                except ValueError:
                                    child_rel = child.as_posix()
                                _collect_pub_items_from_tokens(
                                    child_tokens, 0, len(child_tokens), child, child_rel,
                                    False, items, visited_files, root, file_texts,
                                )
                            i = after + 1
                            continue
                        if after < end and tokens[after][0] == "PUNCT" and tokens[after][1] == "{":
                            close_idx = _skip_balanced(tokens, after, "{", "}")
                            _collect_pub_items_from_tokens(
                                tokens, after + 1, close_idx - 1, current_file, rel_path,
                                False, items, visited_files, root,
                            )
                            i = close_idx
                            continue

                    i = _skip_item(tokens, name_idx + 1)
                    continue

        i += 1


def collect_crate_pub_items(
    root: Path,
    crate: CrateInfo,
    file_texts: dict[Path, str] | None = None,
) -> list[PubItem]:
    """Collect all module-level unrestricted `pub` items reachable from `crate.lib_rs`."""
    if crate.lib_rs is None or not crate.lib_rs.is_file():
        return []
    visited: set[Path] = {crate.lib_rs}
    items: list[PubItem] = []
    lib_text = file_texts.get(crate.lib_rs) if file_texts is not None else None
    if lib_text is None:
        lib_text = crate.lib_rs.read_text(encoding="utf-8")
    if "pub" not in lib_text:
        return []
    tokens = _tokenize_rust_structural(lib_text)
    try:
        rel = crate.lib_rs.relative_to(root).as_posix()
    except ValueError:
        rel = crate.lib_rs.as_posix()
    _collect_pub_items_from_tokens(
        tokens, 0, len(tokens), crate.lib_rs, rel, True, items, visited, root, file_texts,
    )
    return items


def extract_identifiers(source: str) -> set[str]:
    """Extract identifier tokens from Rust source while ignoring comments and literals."""
    return {ident for _, ident in _IDENT_STRIP_RE.findall(source) if ident}


def _collect_rs_files(directory: Path) -> list[Path]:
    if not directory.is_dir():
        return []
    return sorted(p for p in directory.rglob("*.rs") if p.is_file())


def _default_jobs() -> int:
    return min(os.cpu_count() or 1, 8)


def _get_mp_context() -> multiprocessing.context.BaseContext | None:
    methods = multiprocessing.get_all_start_methods()
    if "fork" in methods:
        return multiprocessing.get_context("fork")
    if "spawn" in methods and __name__ == "__main__":
        return multiprocessing.get_context("spawn")
    return None


def _scan_crate(
    args: tuple[Path, CrateInfo],
) -> tuple[str, list[set[str]], list[set[str]], list[set[str]], list[PubItem]]:
    """Scan one crate's Rust files and collect its `pub` items in a worker process."""
    resolved_root, crate = args
    bin_set = crate.bin_paths
    lib_list: list[set[str]] = []
    test_list: list[set[str]] = []
    bin_list: list[set[str]] = []
    cache_src = crate.unpublished and crate.lib_rs is not None
    file_texts: dict[Path, str] = {}

    for rs_file in _collect_rs_files(crate.root_dir / "src"):
        text = rs_file.read_text(encoding="utf-8", errors="ignore")
        if cache_src:
            file_texts[rs_file] = text
        idents = extract_identifiers(text)
        (bin_list if rs_file in bin_set else lib_list).append(idents)

    for subdir in ("tests", "benches", "examples"):
        for rs_file in _collect_rs_files(crate.root_dir / subdir):
            idents = extract_identifiers(rs_file.read_text(encoding="utf-8", errors="ignore"))
            (bin_list if rs_file in bin_set else test_list).append(idents)

    pub_items = collect_crate_pub_items(resolved_root, crate, file_texts) if cache_src else []
    return crate.name, lib_list, test_list, bin_list, pub_items


def audit_workspace(root: Path, jobs: int | None = None) -> dict[str, CrateAudit]:
    """Audit all unpublished workspace library crates for unreferenced `pub` items."""
    resolved_root = root.resolve()
    crates = discover_workspace_crates(resolved_root)
    workers = _default_jobs() if jobs is None else max(1, jobs)

    scan_results: list[tuple[str, list[set[str]], list[set[str]], list[set[str]], list[PubItem]]] | None = None
    mp_ctx = _get_mp_context() if (workers > 1 and len(crates) >= 4) else None
    if mp_ctx is not None:
        try:
            with concurrent.futures.ProcessPoolExecutor(
                max_workers=min(workers, len(crates)), mp_context=mp_ctx
            ) as executor:
                scan_results = list(executor.map(_scan_crate, [(resolved_root, c) for c in crates]))
        except (OSError, PermissionError):
            scan_results = None
    if scan_results is None:
        scan_results = [_scan_crate((resolved_root, c)) for c in crates]

    crate_lib_idents: dict[str, list[set[str]]] = {}
    crate_own_test_idents: dict[str, list[set[str]]] = {}
    crate_own_bin_idents: dict[str, list[set[str]]] = {}
    crate_pub_items: dict[str, list[PubItem]] = {}
    for crate_name, lib_list, test_list, bin_list, pub_items in scan_results:
        crate_lib_idents[crate_name] = lib_list
        crate_own_test_idents[crate_name] = test_list
        crate_own_bin_idents[crate_name] = bin_list
        crate_pub_items[crate_name] = pub_items

    root_example_idents = [
        extract_identifiers(p.read_text(encoding="utf-8", errors="ignore"))
        for p in _collect_rs_files(resolved_root / "examples")
    ]

    audits: dict[str, CrateAudit] = {}
    for crate in crates:
        if not crate.unpublished or crate.lib_rs is None:
            continue
        pub_items = crate_pub_items[crate.name]

        ext_idents: set[str] = set()
        for other in crates:
            if other.name == crate.name:
                continue
            for file_idents in (
                crate_lib_idents[other.name] + crate_own_test_idents[other.name] + crate_own_bin_idents[other.name]
            ):
                if crate.ident in file_idents:
                    ext_idents.update(file_idents)
        for file_idents in crate_own_bin_idents[crate.name] + root_example_idents:
            if crate.ident in file_idents:
                ext_idents.update(file_idents)

        own_test_idents: set[str] = set()
        for file_idents in crate_own_test_idents[crate.name]:
            if crate.ident in file_idents:
                own_test_idents.update(file_idents)

        audit = CrateAudit(name=crate.name, total_pub=len(pub_items))
        for item in pub_items:
            if item.name in ext_idents:
                audit.external_pub += 1
            elif item.name in own_test_idents:
                audit.own_test_only_pub += 1
            else:
                audit.unreferenced_pub += 1
                audit.unreferenced_items.append(item)

        audits[crate.name] = audit

    return audits


def load_baseline(path: Path) -> dict[str, dict[str, int]]:
    raw = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(raw, dict):
        raise ValueError(f"Baseline {path} must be a JSON object")
    crates_raw = raw.get("crates")
    if not isinstance(crates_raw, dict):
        raise ValueError(f"Baseline {path} 'crates' must be a JSON object")
    parsed: dict[str, dict[str, int]] = {}
    for crate_name, entry in crates_raw.items():
        if not isinstance(crate_name, str) or not isinstance(entry, dict):
            raise ValueError(f"Invalid crate entry in {path}: {crate_name!r}")
        unref = entry.get("unreferenced_pub")
        own_test = entry.get("own_test_only_pub", 0)
        if not isinstance(unref, int) or isinstance(unref, bool) or unref < 0:
            raise ValueError(f"Invalid unreferenced_pub for {crate_name} in {path}: {unref!r}")
        if not isinstance(own_test, int) or isinstance(own_test, bool) or own_test < 0:
            raise ValueError(f"Invalid own_test_only_pub for {crate_name} in {path}: {own_test!r}")
        parsed[crate_name] = {"unreferenced_pub": unref, "own_test_only_pub": own_test}
    return parsed


def _save_baseline(baseline_path: Path, crates: dict[str, dict[str, int]]) -> None:
    payload = {"schema_version": 1, "crates": dict(sorted(crates.items()))}
    baseline_path.parent.mkdir(parents=True, exist_ok=True)
    baseline_path.write_text(json.dumps(payload, indent=2, sort_keys=False) + "\n", encoding="utf-8", newline="\n")


def write_baseline(root: Path, baseline_path: Path, jobs: int | None = None) -> int:
    audits = audit_workspace(root, jobs=jobs)
    entries = {
        name: {"unreferenced_pub": a.unreferenced_pub, "own_test_only_pub": a.own_test_only_pub}
        for name, a in sorted(audits.items())
    }
    _save_baseline(baseline_path, entries)
    total_unref = sum(a.unreferenced_pub for a in audits.values())
    total_own = sum(a.own_test_only_pub for a in audits.values())
    print(
        f"Wrote visibility ratchet baseline to {baseline_path} "
        f"({len(entries)} unpublished crates; {total_unref} unreferenced pub, "
        f"{total_own} own-test-only pub)."
    )
    return 0


def tighten_baseline(root: Path, baseline_path: Path, jobs: int | None = None) -> int:
    """Lower existing per-crate unreferenced_pub caps and prune stale crates without ever raising caps."""
    existing = load_baseline(baseline_path)
    audits = audit_workspace(root, jobs=jobs)
    updated: dict[str, dict[str, int]] = {}
    removed = 0
    lowered = 0
    slack_removed = 0

    for name, entry in sorted(existing.items()):
        if name not in audits:
            removed += 1
            continue
        cur = audits[name]
        old_cap = entry["unreferenced_pub"]
        new_cap = min(old_cap, cur.unreferenced_pub)
        if new_cap < old_cap:
            lowered += 1
            slack_removed += old_cap - new_cap
        updated[name] = {"unreferenced_pub": new_cap, "own_test_only_pub": cur.own_test_only_pub}

    _save_baseline(baseline_path, updated)
    print(
        f"Tightened visibility ratchet baseline at {baseline_path}: "
        f"removed {removed} stale crate(s), lowered {lowered} cap(s) "
        f"(-{slack_removed} unreferenced pub slack); {len(updated)} crate entries remain."
    )
    return 0


def check_ratchet(
    root: Path, baseline_path: Path, check_slack: bool = False,
    slack_tolerance: int = 0, jobs: int | None = None,
) -> RatchetResult:
    """Check all unpublished workspace library crates against the visibility ratchet baseline."""
    baseline = load_baseline(baseline_path)
    audits = audit_workspace(root, jobs=jobs)
    result = RatchetResult(audits=audits)

    for name, audit in sorted(audits.items()):
        if name not in baseline:
            if audit.unreferenced_pub > 0:
                samples = ", ".join(
                    f"{it.kind} {it.name} ({it.rel_path}:{it.lineno})"
                    for it in audit.unreferenced_items[:5]
                )
                result.violations.append(
                    f"{name}: {audit.unreferenced_pub} unreferenced `pub` item(s) in new unpublished crate "
                    f"(budget 0; narrow to `pub(crate)` or private). Sample: {samples}"
                )
            continue

        cap = baseline[name]["unreferenced_pub"]
        if audit.unreferenced_pub > cap:
            samples = ", ".join(
                f"{it.kind} {it.name} ({it.rel_path}:{it.lineno})"
                for it in audit.unreferenced_items[:5]
            )
            result.violations.append(
                f"{name}: {audit.unreferenced_pub} unreferenced `pub` item(s) exceeds baseline cap of {cap} "
                f"(+{audit.unreferenced_pub - cap}; narrow new internal items to `pub(crate)`). Sample: {samples}"
            )

    if check_slack:
        for name, entry in sorted(baseline.items()):
            if name not in audits:
                result.slack_violations.append(
                    f"{name}: stale baseline entry no longer matches an unpublished workspace library crate"
                )
                continue
            cap = entry["unreferenced_pub"]
            cur = audits[name].unreferenced_pub
            if cap - cur > slack_tolerance:
                result.slack_violations.append(
                    f"{name}: baseline cap {cap} exceeds current {cur} unreferenced `pub` item(s) by {cap - cur} "
                    f"(slack tolerance {slack_tolerance})"
                )

    return result


def parse_args(argv: list[str]) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", type=Path, default=ROOT, help="Repository root to scan.")
    parser.add_argument(
        "--baseline", type=Path, default=None,
        help="Path to baseline JSON (defaults to <root>/scripts/visibility-ratchet-baseline.json).",
    )
    parser.add_argument(
        "--check-slack", action="store_true",
        help="Fail if any baseline entry is stale or has unused slack above --slack-tolerance.",
    )
    parser.add_argument(
        "--slack-tolerance", type=int, default=0,
        help="Maximum allowed slack per crate when --check-slack is enabled (default: 0).",
    )
    parser.add_argument(
        "--tighten-baseline", action="store_true",
        help="Lower existing per-crate caps and remove stale entries without ever raising caps.",
    )
    parser.add_argument(
        "--write-baseline", action="store_true",
        help="Regenerate the baseline JSON from current workspace counts.",
    )
    parser.add_argument("--report", action="store_true", help="Print per-crate visibility breakdown.")
    parser.add_argument(
        "--jobs", type=int, default=_default_jobs(),
        help="Number of worker processes for per-crate scanning (default: min(cpu_count, 8); 1 for serial).",
    )
    return parser.parse_args(argv)


def main(argv: list[str]) -> int:
    args = parse_args(argv)
    root = args.root.resolve()
    baseline_path = (
        args.baseline.resolve() if args.baseline is not None else (root / "scripts" / "visibility-ratchet-baseline.json")
    )

    if args.slack_tolerance < 0:
        print("ERROR: --slack-tolerance must be >= 0.", file=sys.stderr)
        return 2
    if args.jobs < 1:
        print("ERROR: --jobs must be >= 1.", file=sys.stderr)
        return 2
    if args.write_baseline and args.tighten_baseline:
        print("ERROR: --write-baseline and --tighten-baseline cannot be combined.", file=sys.stderr)
        return 2

    if args.write_baseline:
        return write_baseline(root, baseline_path, jobs=args.jobs)

    if args.tighten_baseline:
        if not baseline_path.is_file():
            print(f"ERROR: visibility ratchet baseline not found: {baseline_path}", file=sys.stderr)
            return 1
        try:
            return tighten_baseline(root, baseline_path, jobs=args.jobs)
        except (OSError, ValueError, json.JSONDecodeError) as exc:
            print(f"ERROR: failed to tighten visibility ratchet baseline: {exc}", file=sys.stderr)
            return 1

    if not baseline_path.is_file():
        print(f"ERROR: visibility ratchet baseline not found: {baseline_path}", file=sys.stderr)
        return 1

    try:
        result = check_ratchet(
            root, baseline_path, check_slack=args.check_slack,
            slack_tolerance=args.slack_tolerance, jobs=args.jobs,
        )
    except (OSError, ValueError, json.JSONDecodeError) as exc:
        print(f"ERROR: failed to run visibility ratchet: {exc}", file=sys.stderr)
        return 1

    if args.report:
        for name, audit in sorted(result.audits.items(), key=lambda kv: (-kv[1].unreferenced_pub, kv[0])):
            print(
                f"{name:36s} total={audit.total_pub:4d} ext={audit.external_pub:4d} "
                f"own_test={audit.own_test_only_pub:4d} unref={audit.unreferenced_pub:4d}"
            )

    all_violations = result.all_violations
    if all_violations:
        for err in all_violations:
            print(f"ERROR: {err}", file=sys.stderr)
        if result.slack_violations:
            print(f"HINT: {TIGHTEN_HINT}", file=sys.stderr)
        print(
            f"Visibility ratchet failed with {len(all_violations)} violation(s) "
            f"across {len(result.audits)} unpublished crates.",
            file=sys.stderr,
        )
        return 1

    total_unref = sum(a.unreferenced_pub for a in result.audits.values())
    total_own = sum(a.own_test_only_pub for a in result.audits.values())
    print(
        f"Visibility ratchet passed ({len(result.audits)} unpublished crates checked; "
        f"{total_unref} unreferenced pub within baseline, {total_own} own-test-only pub tracked)."
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
