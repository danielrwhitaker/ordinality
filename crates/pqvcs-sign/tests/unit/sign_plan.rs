use pqvcs_sign::sign_plan::shell_quote;

#[test]
fn shell_quoting() {
    assert_eq!(shell_quote("v1.0"), "v1.0");
    assert_eq!(
        shell_quote("dist/app-1.0.tar.gz.pqsig"),
        "dist/app-1.0.tar.gz.pqsig"
    );
    assert_eq!(shell_quote(""), "''");
    assert_eq!(shell_quote("a b"), "'a b'");
    assert_eq!(shell_quote("it's"), r"'it'\''s'");
    assert_eq!(shell_quote("$(rm -rf /)"), "'$(rm -rf /)'");
}
