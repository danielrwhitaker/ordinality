use pqvcs_build_firewall::lockfile::parse_cargo_lock;
use pqvcs_build_firewall::QualificationRefusal;

#[test]
fn parses_package_pins_edges_and_multiline_arrays() {
    let input = "version = 4\n\n[[package]]\nname = \"root\"\nversion = \"0.1.0\"\ndependencies = [\n \"hex\",\n]\n\n[[package]]\nname = \"hex\"\nversion = \"0.4.3\"\nsource = \"registry+https://github.com/rust-lang/crates.io-index\"\nchecksum = \"abc\"\n";
    let parsed = parse_cargo_lock(input).unwrap();
    let root = ("root".to_owned(), "0.1.0".to_owned());
    let hex = ("hex".to_owned(), "0.4.3".to_owned());
    assert_eq!(
        parsed.packages.get(&hex).unwrap().checksum.as_deref(),
        Some("abc")
    );
    assert!(parsed
        .packages
        .get(&root)
        .unwrap()
        .dependencies
        .contains(&hex));
}

#[test]
fn rejects_duplicate_package_entries() {
    let one = "name = \"a\"\nversion = \"1\"\n";
    let input = format!("version = 4\n[[package]]\n{one}\n[[package]]\n{one}");
    assert!(matches!(
        parse_cargo_lock(&input),
        Err(QualificationRefusal::DuplicateLockedPackage { .. })
    ));
}

#[test]
fn rejects_unknown_and_duplicate_dependency_edges() {
    let unknown =
        "version = 4\n[[package]]\nname = \"a\"\nversion = \"1\"\ndependencies = [\"missing\"]\n";
    assert!(parse_cargo_lock(unknown).is_err());
    let duplicate = "version = 4\n[[package]]\nname = \"a\"\nversion = \"1\"\ndependencies = [\"b\", \"b\"]\n[[package]]\nname = \"b\"\nversion = \"1\"\n";
    assert!(matches!(
        parse_cargo_lock(duplicate),
        Err(QualificationRefusal::MalformedLock { kind, .. })
            if kind == "duplicate dependency edge"
    ));
}

#[test]
fn resolves_versioned_dependency_specs() {
    let input = "version = 4\n[[package]]\nname = \"a\"\nversion = \"1\"\ndependencies = [\"b 2.0\"]\n[[package]]\nname = \"b\"\nversion = \"1.0\"\n[[package]]\nname = \"b\"\nversion = \"2.0\"\n";
    let parsed = parse_cargo_lock(input).unwrap();
    let a = ("a".to_owned(), "1".to_owned());
    let b2 = ("b".to_owned(), "2.0".to_owned());
    assert!(parsed.packages.get(&a).unwrap().dependencies.contains(&b2));
}
