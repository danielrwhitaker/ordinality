"""Unit tests for scripts/check-no-path-attrs.py."""

from __future__ import annotations

import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from scripts import check_no_path_attrs as _check_no_path_attrs

REPO_ROOT = Path(__file__).resolve().parents[2]
SCRIPT_PATH = REPO_ROOT / "scripts" / "check-no-path-attrs.py"


def load_checker_module():
    return _check_no_path_attrs


class CheckNoPathAttrsTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.mod = load_checker_module()

    def _check_source(self, source: str) -> list[str]:
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "sample.rs"
            path.write_text(source, encoding="utf-8")
            return self.mod.check_file(path)

    def test_repo_tree_passes_no_path_attrs_check(self) -> None:
        result = subprocess.run(
            [sys.executable, "-S", str(SCRIPT_PATH)],
            cwd=REPO_ROOT,
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(
            result.returncode,
            0,
            f"check-no-path-attrs failed on repo tree:\nstdout={result.stdout}\nstderr={result.stderr}",
        )
        self.assertIn("ok: scanned", result.stdout)

    def test_detects_path_attr_after_double_quote_char_literal(self) -> None:
        source = (
            "fn strip_comment(c: char) -> bool {\n"
            "    c == '\"'\n"
            "}\n"
            "\n"
            "#[cfg(test)]\n"
            "#[path = \"ignore_tests.rs\"]\n"
            "mod tests;\n"
        )
        violations = self._check_source(source)
        self.assertEqual(len(violations), 1)
        self.assertIn(":6: disallowed #[path = ...] attribute", violations[0])

    def test_detects_path_attr_after_double_quote_byte_literal(self) -> None:
        source = (
            "fn is_quote(b: u8) -> bool {\n"
            "    b == b'\"'\n"
            "}\n"
            "\n"
            "#[path = \"other.rs\"]\n"
            "mod other;\n"
        )
        violations = self._check_source(source)
        self.assertEqual(len(violations), 1)
        self.assertIn(":5: disallowed #[path = ...] attribute", violations[0])

    def test_handles_escaped_char_and_byte_literals(self) -> None:
        source = (
            "fn escapes(c: char, b: u8) -> bool {\n"
            "    let a = c == '\\'' || c == '\\\"' || c == '\\\\';\n"
            "    let x = c == '\\x22' || c == '\\u{22}' || c == '\\u{10FFFF}';\n"
            "    let y = b == b'\\'' || b == b'\\\"' || b == b'\\\\' || b == b'\\x22';\n"
            "    a || x || y\n"
            "}\n"
            "#[path = \"escaped.rs\"]\n"
            "mod escaped;\n"
        )
        violations = self._check_source(source)
        self.assertEqual(len(violations), 1)
        self.assertIn(":7: disallowed #[path = ...] attribute", violations[0])

    def test_lifetimes_and_loop_labels_do_not_hide_path_attr(self) -> None:
        source = (
            "struct Holder<'a> {\n"
            "    data: &'a str,\n"
            "    name: &'static str,\n"
            "}\n"
            "\n"
            "fn run<'a, 'b: 'a>(h: Holder<'a>) -> &'a str {\n"
            "    'outer: loop {\n"
            "        if h.data.starts_with('\"') {\n"
            "            break 'outer h.data;\n"
            "        }\n"
            "        break 'outer h.name;\n"
            "    }\n"
            "}\n"
            "\n"
            "#[path = \"after_lifetimes.rs\"]\n"
            "mod after_lifetimes;\n"
        )
        violations = self._check_source(source)
        self.assertEqual(len(violations), 1)
        self.assertIn(":15: disallowed #[path = ...] attribute", violations[0])

    def test_ignores_comments_and_strings_including_raw_strings(self) -> None:
        source = (
            "// #[path = \"line_comment.rs\"]\n"
            "/* outer /* nested #[path = \"block_comment.rs\"] */ still comment */\n"
            "const S1: &str = \"#[path = \\\"string.rs\\\"]\";\n"
            "const S2: &str = r\"#[path = \"raw0.rs\"]\";\n"
            "const S3: &str = r#\"#[path = \"raw1.rs\"]\"#;\n"
            "const S4: &[u8] = br#\"#[path = \"braw.rs\"]\"#;\n"
            "const S5: &core::ffi::CStr = cr#\"#[path = \"craw.rs\"]\"#;\n"
            "const C: char = '\"';\n"
            "const B: u8 = b'\"';\n"
            "fn ok<'a>(s: &'a str) -> &'a str { s }\n"
        )
        violations = self._check_source(source)
        self.assertEqual(violations, [])

    def test_detects_inner_path_attr_and_whitespace_variants(self) -> None:
        source = (
            "#![path = \"inner.rs\"]\n"
            "# [ path = \"spaced.rs\" ]\n"
            "mod spaced;\n"
        )
        violations = self._check_source(source)
        self.assertEqual(len(violations), 2)
        self.assertIn(":1: disallowed #[path = ...] attribute", violations[0])
        self.assertIn(":2: disallowed #[path = ...] attribute", violations[1])

    def test_strip_preserves_line_count_and_code_after_char_literal(self) -> None:
        source = (
            "let q = '\"';\n"
            "let bq = b'\"';\n"
            "let keep = 42;\n"
        )
        stripped = self.mod.strip_comments_and_strings(source)
        self.assertEqual(stripped.count("\n"), source.count("\n"))
        self.assertIn("let keep = 42;", stripped)


if __name__ == "__main__":
    unittest.main()
