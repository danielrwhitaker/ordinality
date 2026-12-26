import importlib.util
import tempfile
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[2]
NO_PATH_SCRIPT = ROOT / "scripts" / "check-no-path-attrs.py"
WILDCARD_SCRIPT = ROOT / "scripts" / "check-wildcard-reexports.py"


def _load_module(name: str, script_path: Path):
    spec = importlib.util.spec_from_file_location(name, script_path)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


NO_PATH = _load_module("check_no_path_attrs", NO_PATH_SCRIPT)
WILDCARD = _load_module("check_wildcard_reexports", WILDCARD_SCRIPT)


def _write_rs(root: Path, rel: str, content: str) -> Path:
    path = root / rel
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(content, encoding="utf-8")
    return path


class CheckNoPathAttrsPrefilterTest(unittest.TestCase):
    def test_skips_stripper_when_no_candidate(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            rs = _write_rs(
                Path(temp),
                "crates/demo/src/lib.rs",
                '#[derive(Debug)]\npub fn load(path: &str) -> bool { path == "ok" }\n',
            )
            with mock.patch.object(
                NO_PATH,
                "strip_comments_and_strings",
                side_effect=AssertionError("stripper should not run when pre-filter rejects"),
            ):
                self.assertEqual(NO_PATH.check_file(rs), [])

    def test_detects_standard_inner_multiline_and_embedded_comment_path_attrs(self) -> None:
        cases = [
            ('standard', '#[path = "other.rs"]\nmod other;\n'),
            ('inner', '#![path = "inner.rs"]\n'),
            ('multiline_line_comment', '# // c1\n[ // c2\n path // c3\n = "x.rs"]\nmod x;\n'),
            ('embedded_block_comment', '#[/*c*/ path = "x.rs"]\nmod x;\n'),
            ('nested_block_comment', '#[/* outer /* inner */ outer */ path = "x.rs"]\nmod x;\n'),
            ('comment_before_bracket', '#/*c*/[path = "x.rs"]\nmod x;\n'),
            ('comment_before_equals', '#[path /*c*/ = "x.rs"]\nmod x;\n'),
        ]
        with tempfile.TemporaryDirectory() as temp:
            for name, source in cases:
                with self.subTest(case=name):
                    rs = _write_rs(Path(temp), f"{name}.rs", source)
                    violations = NO_PATH.check_file(rs)
                    self.assertEqual(len(violations), 1, f"{name}: {violations}")
                    self.assertIn("disallowed #[path = ...] attribute", violations[0])

    def test_ignores_path_attrs_in_comments_strings_and_raw_strings(self) -> None:
        source = (
            '// #[path = "comment.rs"]\n'
            '/* #[path = "block.rs"] */\n'
            'const A: &str = "#[path = \\"str.rs\\"]";\n'
            'const B: &str = r#"#[path = "raw.rs"]"#;\n'
            'const C: &[u8] = br##"#[path = "braw.rs"]"##;\n'
        )
        with tempfile.TemporaryDirectory() as temp:
            rs = _write_rs(Path(temp), "clean.rs", source)
            self.assertEqual(NO_PATH.check_file(rs), [])

    def test_prefilter_parity_with_unfiltered_scan(self) -> None:
        samples = [
            ("clean_code", '#[derive(Debug)]\npub fn load(path: &str) -> bool { path == "ok" }\n'),
            ("standard", '#[path = "other.rs"]\nmod other;\n'),
            ("inner", '#![path = "inner.rs"]\n'),
            ("line_comment_interleaved", '# // c1\n[ // c2\n path // c3\n = "x.rs"]\nmod x;\n'),
            ("nested_block_comment", '#[/* outer /* inner */ outer */ path = "x.rs"]\nmod x;\n'),
            ("comment_before_equals", '#[path /*c*/ = "x.rs"]\nmod x;\n'),
            (
                "comments_and_raw_strings_only",
                '// #[path = "a.rs"]\n/* #[path = "b.rs"] */\nconst S: &str = r#"#[path = "c.rs"]"#;\n',
            ),
        ]
        with tempfile.TemporaryDirectory() as temp:
            for name, source in samples:
                with self.subTest(case=name):
                    rs = _write_rs(Path(temp), f"parity_{name}.rs", source)
                    with_prefilter = NO_PATH.check_file(rs)
                    with mock.patch.object(NO_PATH, "has_path_attr_candidate", return_value=True):
                        without_prefilter = NO_PATH.check_file(rs)
                    self.assertEqual(with_prefilter, without_prefilter)


class CheckWildcardReexportsPrefilterTest(unittest.TestCase):
    def test_skips_tokenizer_for_named_pub_use_without_wildcards(self) -> None:
        source = (
            "pub use crate::foo::Bar;\n"
            "pub(crate) use crate::baz::{Alpha, Beta};\n"
            "\n"
            "#[cfg(test)]\n"
            "mod tests {\n"
            "    use super::Item;\n"
            "}\n"
        )
        with tempfile.TemporaryDirectory() as temp:
            rs = _write_rs(Path(temp), "crates/demo/src/lib.rs", source)
            with mock.patch.object(
                WILDCARD,
                "tokenize_rust",
                side_effect=AssertionError("tokenizer should not run when pre-filter rejects"),
            ):
                self.assertEqual(WILDCARD.check_file(rs), [])

    def test_detects_non_public_production_wildcards_and_inner_cfg_test(self) -> None:
        cases = [
            ("super_glob_in_prod", "use super::*;\n", 1, "disallowed in production code"),
            ("nested_glob_in_prod", "use crate::a::b::*;\n", 1, "disallowed in production code"),
            (
                "prod_glob_before_cfg_test",
                "use super::*;\n#[cfg(test)]\nmod tests {\n    use super::*;\n}\n",
                1,
                ":1:",
            ),
            (
                "inner_cfg_test_allows_super_and_proptest",
                "#![cfg(test)]\nuse super::*;\nuse proptest::prelude::*;\n",
                0,
                "",
            ),
            (
                "inner_cfg_test_rejects_super_super",
                "#![cfg(test)]\nuse super::super::*;\n",
                1,
                "disallowed in test code",
            ),
        ]
        with tempfile.TemporaryDirectory() as temp:
            for name, source, expected_count, needle in cases:
                with self.subTest(case=name):
                    rs = _write_rs(Path(temp), f"crates/demo/src/{name}.rs", source)
                    errors = WILDCARD.check_file(rs)
                    self.assertEqual(len(errors), expected_count, f"{name}: {errors}")
                    if needle:
                        self.assertIn(needle, errors[0])

    def test_detects_wildcard_reexports_across_multiline_and_comments(self) -> None:
        cases = [
            ("simple", "pub use foo::*;\n"),
            ("pub_crate", "pub(crate) use foo::bar::*;\n"),
            ("multiline_group", "pub(crate) use foo::{\n    bar::*\n};\n"),
            ("block_comment_between_pub_and_use", "pub /* c */ use foo::*;\n"),
            ("nested_comment_between_pub_and_use", "pub /* a /* b */ c */ use foo::*;\n"),
            ("comment_in_visibility", "pub(/* ) */ crate) // line\n use foo::*;\n"),
            ("semicolon_in_comment", "pub use foo::/* ; */ *;\n"),
            ("semicolon_in_line_comment", "pub use foo:: // ;\n    *;\n"),
        ]
        with tempfile.TemporaryDirectory() as temp:
            for name, source in cases:
                with self.subTest(case=name):
                    rs = _write_rs(Path(temp), f"{name}.rs", source)
                    errors = WILDCARD.check_file(rs)
                    self.assertEqual(len(errors), 1, f"{name}: {errors}")
                    self.assertIn("wildcard re-export", errors[0])

    def test_prefilter_conservatively_matches_multiline_brace_star(self) -> None:
        source = "pub(crate) use foo::{\n * \n};\n"
        self.assertTrue(WILDCARD.has_wildcard_reexport_candidate(source))
        self.assertTrue(WILDCARD.has_wildcard_candidate(source, in_test=False))

    def test_skips_tokenizer_when_comments_mention_use_and_only_allowlisted_globs_exist(
        self,
    ) -> None:
        cases = [
            (
                "comments_with_use_and_no_glob",
                "crates/demo/src/tests.rs",
                "// We use pointers like *const u8 here.\n"
                "/* Also use `x * y` in tests; */\n"
                "fn mul(a: usize, b: usize) -> usize { a * b }\n",
            ),
            (
                "comments_with_use_and_standalone_allowlisted_globs_in_test_file",
                "crates/demo/src/tests.rs",
                "// We use helper logic with *x here.\n"
                "pub fn deref(x: &usize) -> usize { *x }\n"
                "// Note: we use allowlisted wildcard imports in this test module.\n"
                "use super::*;\n"
                "use proptest::prelude::*;\n",
            ),
        ]
        with tempfile.TemporaryDirectory() as temp:
            for name, rel, source in cases:
                with self.subTest(case=name):
                    rs = _write_rs(Path(temp), rel, source)
                    with mock.patch.object(
                        WILDCARD,
                        "tokenize_rust",
                        side_effect=AssertionError(
                            "tokenizer should not run when pre-filter rejects"
                        ),
                    ):
                        self.assertEqual(WILDCARD.check_file(rs), [])

    def test_prefilter_parity_for_test_globs_comments_and_multiline_statements(self) -> None:
        samples = [
            (
                "super_super_glob_not_skipped",
                "crates/demo/src/tests.rs",
                "use super::*;\nuse super::super::*;\n",
            ),
            (
                "same_line_mixed_globs",
                "crates/demo/src/tests.rs",
                "use super::*; use other::*;\n",
            ),
            (
                "multiline_glob_with_comment",
                "crates/demo/src/tests.rs",
                "use other:: // comment\n    *;\n",
            ),
            (
                "block_comment_before_star",
                "crates/demo/src/tests.rs",
                "use other::/* c */*;\n",
            ),
            (
                "pub_multiline_before_allowlisted_use",
                "crates/demo/src/tests.rs",
                "pub\nuse super::*;\n",
            ),
            (
                "multiline_brace_pub_use",
                "crates/demo/src/lib.rs",
                "pub(crate) use foo::{\n * \n};\n",
            ),
            (
                "comments_only_use_word",
                "crates/demo/src/tests.rs",
                "// use foo::bar;\nuse super::*;\n",
            ),
            (
                "prod_super_wildcard_not_skipped",
                "crates/demo/src/helper.rs",
                "use super::*;\n",
            ),
            (
                "prod_super_wildcard_before_cfg_test_not_skipped",
                "crates/demo/src/helper_with_tests.rs",
                "use super::*;\n#[cfg(test)]\nmod tests {\n    use super::*;\n}\n",
            ),
            (
                "inner_cfg_test_parity",
                "crates/demo/src/prop_helper.rs",
                "#![cfg(test)]\nuse super::*;\nuse proptest::prelude::*;\n",
            ),
        ]
        with tempfile.TemporaryDirectory() as temp:
            for name, rel, source in samples:
                with self.subTest(case=name):
                    rs = _write_rs(Path(temp), f"{name}/{rel}", source)
                    with_prefilter = WILDCARD.check_file(rs)
                    with mock.patch.object(
                        WILDCARD, "has_wildcard_candidate", return_value=True
                    ):
                        without_prefilter = WILDCARD.check_file(rs)
                    self.assertEqual(with_prefilter, without_prefilter)

    def test_ignores_wildcard_reexports_in_cfg_test_comments_and_raw_strings(self) -> None:
        source = (
            "// pub use foo::*;\n"
            "/* pub(crate) use bar::*; */\n"
            'const S: &str = r#"pub use baz::*;"#;\n'
            "#[cfg(test)]\n"
            "mod tests {\n"
            "    use super::*;\n"
            "    use proptest::prelude::*;\n"
            "}\n"
        )
        with tempfile.TemporaryDirectory() as temp:
            rs = _write_rs(Path(temp), "clean.rs", source)
            self.assertEqual(WILDCARD.check_file(rs), [])

            disallowed = _write_rs(
                Path(temp),
                "bad_test_reexport.rs",
                "#[cfg(test)]\npub use test_only::*;\n",
            )
            errors = WILDCARD.check_file(disallowed)
            self.assertEqual(len(errors), 1)
            self.assertIn("disallowed in test code", errors[0])


if __name__ == "__main__":
    unittest.main()
