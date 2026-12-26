use pqvcs_build_firewall::license::license_expression_is_approved;

fn approved() -> std::collections::BTreeSet<String> {
    ["Apache-2.0", "MIT", "ISC", "Unicode-3.0"]
        .into_iter()
        .map(str::to_owned)
        .collect()
}

#[test]
fn spdx_and_or_and_legacy_slash_are_evaluated() {
    let approved = approved();
    assert!(license_expression_is_approved(
        "MIT OR Apache-2.0",
        &approved
    ));
    assert!(license_expression_is_approved("MIT/Apache-2.0", &approved));
    assert!(license_expression_is_approved(
        "ISC AND (Apache-2.0 OR ISC)",
        &approved
    ));
    assert!(!license_expression_is_approved(
        "GPL-3.0-only OR MIT AND GPL-3.0-only",
        &approved
    ));
    assert!(license_expression_is_approved(
        "GPL-3.0-only OR MIT",
        &approved
    ));
}

#[test]
fn exceptions_are_not_approved_unless_an_or_branch_is() {
    let approved = approved();
    assert!(!license_expression_is_approved(
        "Apache-2.0 WITH LLVM-exception",
        &approved
    ));
    assert!(license_expression_is_approved(
        "Apache-2.0 WITH LLVM-exception OR Apache-2.0",
        &approved
    ));
}
