use pqvcs_build_firewall::policy::parse_deny_license_allowlist;
use pqvcs_build_firewall::policy::{parse_approved_policy, CRATES_IO_REGISTRY};

fn policy() -> String {
    let checksum = "a".repeat(64);
    format!(
        "schema_version = 1\nregistry = \"{CRATES_IO_REGISTRY}\"\napproved_licenses = [\"Apache-2.0\"]\nsecondary_crypto = [\"sha2\"]\n\n[[crypto_provider]]\nname = \"aws-lc-rs\"\nversion = \"1.19.0\"\n\n[[crypto_provider]]\nname = \"aws-lc-sys\"\nversion = \"0.47.0\"\n\n[[package]]\nname = \"hex\"\nversion = \"0.4.3\"\nkind = \"registry\"\nchecksum = \"{checksum}\"\nlicense = \"Apache-2.0\"\nfeatures = []\n"
    )
}

#[test]
fn parses_the_strict_policy_shape() {
    let parsed = parse_approved_policy(&policy()).unwrap();
    assert_eq!(parsed.packages.len(), 1);
    assert_eq!(parsed.crypto_providers.len(), 2);
}

#[test]
fn rejects_missing_registry_checksums_and_unknown_sections() {
    let missing_checksum = policy().replace("checksum = \"", "license = \"MIT\"\nchecksum = \"");
    assert!(parse_approved_policy(&missing_checksum).is_err());
    assert!(parse_approved_policy("[unknown]\n").is_err());
}

#[test]
fn extracts_multiline_deny_license_allowlist() {
    let input = "[licenses]\nallow = [\n  \"Apache-2.0\",\n  \"MIT\", # comment\n]\n[licenses.private]\nignore = true\n";
    let parsed = parse_deny_license_allowlist(input).unwrap();
    assert!(parsed.contains("Apache-2.0"));
    assert!(parsed.contains("MIT"));
}
