"""Unit tests for scripts/check-visibility-ratchet.py."""

from __future__ import annotations

import importlib.util
import json
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

REPO_ROOT = Path(__file__).resolve().parents[2]
SCRIPT_PATH = REPO_ROOT / "scripts" / "check-visibility-ratchet.py"


def _load_module():
    spec = importlib.util.spec_from_file_location("check_visibility_ratchet", SCRIPT_PATH)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


MOD = _load_module()


def _write(path: Path, content: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(content, encoding="utf-8", newline="\n")


class VisibilityRatchetTests(unittest.TestCase):
    def _make_workspace(self, tmp: Path) -> Path:
        _write(
            tmp / "Cargo.toml",
            """[workspace]
resolver = "2"
members = ["crates/alpha", "crates/beta"]

[workspace.package]
version = "0.1.0"
edition = "2021"
publish = false
""",
        )
        _write(
            tmp / "crates/alpha/Cargo.toml",
            """[package]
name = "alpha"
version.workspace = true
edition.workspace = true
publish.workspace = true
""",
        )
        _write(
            tmp / "crates/alpha/src/lib.rs",
            """pub mod used_mod;
pub mod test_only_mod;
pub(crate) mod internal_mod;

pub fn external_api() {}
pub fn own_test_helper() {}
pub fn unreferenced_fn() {}
""",
        )
        _write(
            tmp / "crates/alpha/src/used_mod.rs",
            """pub fn called_by_beta() {}
""",
        )
        _write(
            tmp / "crates/alpha/src/test_only_mod.rs",
            """pub fn called_by_alpha_tests() {}
""",
        )
        _write(
            tmp / "crates/alpha/src/internal_mod.rs",
            """pub fn hidden_inside_pub_crate_mod() {}
""",
        )
        _write(
            tmp / "crates/alpha/tests/integration.rs",
            """#[test]
fn uses_test_only_exports() {
    alpha::test_only_mod::called_by_alpha_tests();
    alpha::own_test_helper();
}
""",
        )
        _write(
            tmp / "crates/beta/Cargo.toml",
            """[package]
name = "beta"
version.workspace = true
edition.workspace = true
publish.workspace = true
""",
        )
        _write(
            tmp / "crates/beta/src/lib.rs",
            """pub fn entry() {
    alpha::external_api();
    alpha::used_mod::called_by_beta();
}
""",
        )
        return tmp

    def test_audit_classifies_external_own_test_and_unreferenced(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = self._make_workspace(Path(td))
            audits = MOD.audit_workspace(root)
            alpha = audits["alpha"]
            # External: used_mod, external_api, called_by_beta (3)
            self.assertEqual(alpha.external_pub, 3)
            # Own test only: test_only_mod, own_test_helper, called_by_alpha_tests (3)
            self.assertEqual(alpha.own_test_only_pub, 3)
            # Unreferenced: unreferenced_fn (1); hidden_inside_pub_crate_mod is not reachable
            self.assertEqual(alpha.unreferenced_pub, 1)
            self.assertEqual([it.name for it in alpha.unreferenced_items], ["unreferenced_fn"])

    def test_adding_unreferenced_pub_mod_fails_ratchet(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = self._make_workspace(Path(td))
            baseline = root / "scripts" / "visibility-ratchet-baseline.json"
            self.assertEqual(MOD.write_baseline(root, baseline), 0)
            self.assertEqual(MOD.main(["--root", str(root), "--baseline", str(baseline)]), 0)

            # Adding an unreferenced `pub mod` must fail the ratchet.
            lib_rs = root / "crates/alpha/src/lib.rs"
            lib_rs.write_text(
                lib_rs.read_text(encoding="utf-8") + "\npub mod stray_mod;\n",
                encoding="utf-8",
            )
            _write(root / "crates/alpha/src/stray_mod.rs", "pub fn unused() {}\n")

            result = MOD.check_ratchet(root, baseline)
            self.assertTrue(result.violations)
            self.assertIn("alpha", result.violations[0])
            self.assertEqual(MOD.main(["--root", str(root), "--baseline", str(baseline)]), 1)

    def test_own_test_only_pub_does_not_block_build(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = self._make_workspace(Path(td))
            baseline = root / "scripts" / "visibility-ratchet-baseline.json"
            self.assertEqual(MOD.write_baseline(root, baseline), 0)

            # Adding a pub fn referenced by alpha/tests/ does not increase unreferenced_pub.
            lib_rs = root / "crates/alpha/src/lib.rs"
            lib_rs.write_text(
                lib_rs.read_text(encoding="utf-8") + "\npub fn another_test_helper() {}\n",
                encoding="utf-8",
            )
            test_rs = root / "crates/alpha/tests/integration.rs"
            test_rs.write_text(
                test_rs.read_text(encoding="utf-8")
                + "\n#[test]\nfn uses_another() { alpha::another_test_helper(); }\n",
                encoding="utf-8",
            )
            result = MOD.check_ratchet(root, baseline)
            self.assertEqual(result.violations, [])
            self.assertEqual(result.audits["alpha"].own_test_only_pub, 4)

    def test_tighten_baseline_lowers_caps_and_check_slack_detects_slack(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = self._make_workspace(Path(td))
            baseline = root / "scripts" / "visibility-ratchet-baseline.json"
            self.assertEqual(MOD.write_baseline(root, baseline), 0)

            # Narrow unreferenced_fn to pub(crate) fn.
            lib_rs = root / "crates/alpha/src/lib.rs"
            lib_rs.write_text(
                lib_rs.read_text(encoding="utf-8").replace(
                    "pub fn unreferenced_fn() {}", "pub(crate) fn unreferenced_fn() {}"
                ),
                encoding="utf-8",
            )
            slack_result = MOD.check_ratchet(root, baseline, check_slack=True, slack_tolerance=0)
            self.assertEqual(slack_result.violations, [])
            self.assertEqual(len(slack_result.slack_violations), 1)

            self.assertEqual(MOD.tighten_baseline(root, baseline), 0)
            data = json.loads(baseline.read_text(encoding="utf-8"))
            self.assertEqual(data["crates"]["alpha"]["unreferenced_pub"], 0)
            self.assertEqual(
                MOD.check_ratchet(root, baseline, check_slack=True, slack_tolerance=0).all_violations,
                [],
            )

    def _make_multi_crate_workspace(self, tmp: Path) -> Path:
        self._make_workspace(tmp)
        _write(
            tmp / "Cargo.toml",
            """[workspace]
resolver = "2"
members = ["crates/alpha", "crates/beta", "crates/gamma", "crates/delta"]

[workspace.package]
version = "0.1.0"
edition = "2021"
publish = false
""",
        )
        _write(
            tmp / "crates/gamma/Cargo.toml",
            """[package]
name = "gamma"
version.workspace = true
edition.workspace = true
publish.workspace = true
""",
        )
        _write(
            tmp / "crates/gamma/src/lib.rs",
            """/* outer /* pub fn commented_out() {} */ still comment */
#[cfg_attr(all(), doc = "bracket[nested]")]
pub fn after_nested_attr() {}

pub mod inline_mod {
    pub fn inline_used() {}
    pub fn inline_unused() {}
    pub(crate) fn inline_internal() {}
}

#[cfg(test)]
mod unit_tests {
    pub fn hidden_in_cfg_test() {}
}

pub const fn const_api() -> usize { 1 + 2 }
pub use inline_mod::{inline_used as reexported_used};
""",
        )
        _write(
            tmp / "crates/delta/Cargo.toml",
            """[package]
name = "delta"
version.workspace = true
edition.workspace = true
publish.workspace = true
""",
        )
        _write(
            tmp / "crates/delta/src/lib.rs",
            """pub fn call_gamma() -> usize {
    gamma::after_nested_attr();
    gamma::inline_mod::inline_used();
    gamma::const_api()
}
""",
        )
        return tmp

    def test_parallel_and_serial_audit_parity(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = self._make_multi_crate_workspace(Path(td))
            serial = MOD.audit_workspace(root, jobs=1)
            parallel = MOD.audit_workspace(root, jobs=2)
            self.assertEqual(list(serial.keys()), list(parallel.keys()))
            self.assertEqual(serial, parallel)

            gamma = parallel["gamma"]
            self.assertEqual(gamma.external_pub, 4)  # after_nested_attr, inline_mod, inline_used, const_api
            self.assertEqual(gamma.unreferenced_pub, 2)  # inline_unused, reexported_used
            self.assertEqual(
                [(it.kind, it.name, it.lineno) for it in gamma.unreferenced_items],
                [
                    ("fn", "inline_unused", 7),
                    ("use", "reexported_used", 17),
                ],
            )

    def test_structural_tokenizer_matches_full_tokenizer_and_fallbacks(self) -> None:
        samples = [
            (
                "nested_block_comment",
                "/* outer /* pub fn fake() {} */ still */\npub fn real() {}\n",
                [("fn", "real", 2)],
            ),
            (
                "nested_attribute",
                '#[cfg_attr(all(), doc = "a[b]")]\npub struct Kept;\n',
                [("struct", "Kept", 2)],
            ),
            (
                "inline_mod_and_literals",
                (
                    'const S: &str = "pub fn fake_str() {}";\n'
                    'const R: &str = r#"pub fn fake_raw() {}"#;\n'
                    "pub mod outer {\n"
                    "    pub fn inner() {}\n"
                    "    pub(crate) fn hidden() {}\n"
                    "}\n"
                    "#[cfg(test)]\n"
                    "pub fn skipped_test_fn() {}\n"
                    "pub static mut GLOBAL_COUNTER: usize = 0;\n"
                ),
                [
                    ("mod", "outer", 3),
                    ("fn", "inner", 4),
                    ("static", "GLOBAL_COUNTER", 9),
                ],
            ),
        ]
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            for name, src, expected in samples:
                with self.subTest(case=name):
                    lib_rs = root / "crates" / name / "src" / "lib.rs"
                    _write(lib_rs, src)
                    crate = MOD.CrateInfo(
                        name=name,
                        ident=name,
                        root_dir=root / "crates" / name,
                        lib_rs=lib_rs,
                    )
                    structural_items = MOD.collect_crate_pub_items(root, crate)
                    with mock.patch.object(MOD, "_tokenize_rust_structural", side_effect=MOD.tokenize_rust):
                        full_items = MOD.collect_crate_pub_items(root, crate)
                    self.assertEqual(structural_items, full_items)
                    self.assertEqual(
                        [(it.kind, it.name, it.lineno) for it in structural_items],
                        expected,
                    )

    def test_multiprocessing_falls_back_on_permission_error_and_non_main_spawn(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = self._make_multi_crate_workspace(Path(td))
            serial = MOD.audit_workspace(root, jobs=1)

            with mock.patch.object(
                MOD.concurrent.futures,
                "ProcessPoolExecutor",
                side_effect=PermissionError("sem_open denied"),
            ):
                self.assertEqual(MOD.audit_workspace(root, jobs=2), serial)

            with mock.patch.object(
                MOD.multiprocessing,
                "get_all_start_methods",
                return_value=["spawn"],
            ):
                self.assertIsNone(MOD._get_mp_context())
                self.assertEqual(MOD.audit_workspace(root, jobs=2), serial)

    def test_cli_jobs_flag_validation_and_serial_mode(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = self._make_multi_crate_workspace(Path(td))
            baseline = root / "scripts" / "visibility-ratchet-baseline.json"
            self.assertEqual(MOD.write_baseline(root, baseline, jobs=1), 0)
            self.assertEqual(
                MOD.main(["--root", str(root), "--baseline", str(baseline), "--jobs", "1"]),
                0,
            )
            self.assertEqual(
                MOD.main(["--root", str(root), "--baseline", str(baseline), "--jobs", "0"]),
                2,
            )


if __name__ == "__main__":
    unittest.main()
