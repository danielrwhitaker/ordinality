use pqvcs_cli_engine::commands::shelve_store::validate_shelf_name;
use pqvcs_cli_engine::commands::shelve_store::ShelfManifest;
use pqvcs_kernel::hash::ObjectId;
use std::path::Path;

use pqvcs_kernel::hash::HashAlgorithm;

fn sample_id(byte: u8) -> ObjectId {
    ObjectId::from_digest(HashAlgorithm::Sha384, &[byte; 48]).expect("valid sha384 digest")
}

#[test]
fn shelf_name_validation_accepts_safe_names_and_rejects_unsafe() {
    for ok in ["wip", "feature-wip", "fix_123", "a.b-c_1"] {
        assert!(validate_shelf_name(ok).is_ok(), "should accept {ok}");
    }
    for bad in [
        "",
        "-flag",
        ".hidden",
        "trailing.",
        "trailing ",
        "a/b",
        "a\\b",
        "a..b",
        "..",
        "CON",
        "con.txt",
        "NUL",
        "com1",
        "LPT9.json",
        "bad space",
        "bad:char",
    ] {
        assert!(validate_shelf_name(bad).is_err(), "should reject {bad:?}");
    }
}

#[test]
fn manifest_encodes_canonically_with_sorted_keys_and_lf() {
    let manifest = ShelfManifest {
        name: "feature-wip".to_owned(),
        message: Some("auth refactor".to_owned()),
        created_at: 1_700_000_000_000,
        base_tree: sample_id(0x11),
        shelf_tree: sample_id(0x22),
        paths: Some(vec!["src/auth.rs".to_owned()]),
    };
    let encoded = manifest.encode();
    assert!(encoded.ends_with('\n'));
    assert!(!encoded.contains("\r\n"));
    assert_eq!(encoded.matches('\n').count(), 1);
    let base_pos = encoded.find("\"base_tree\"").expect("base_tree");
    let created_pos = encoded.find("\"created_at\"").expect("created_at");
    let msg_pos = encoded.find("\"message\"").expect("message");
    let name_pos = encoded.find("\"name\"").expect("name");
    let paths_pos = encoded.find("\"paths\"").expect("paths");
    let schema_pos = encoded.find("\"schema\"").expect("schema");
    let shelf_pos = encoded.find("\"shelf_tree\"").expect("shelf_tree");
    assert!(base_pos < created_pos);
    assert!(created_pos < msg_pos);
    assert!(msg_pos < name_pos);
    assert!(name_pos < paths_pos);
    assert!(paths_pos < schema_pos);
    assert!(schema_pos < shelf_pos);

    let decoded = ShelfManifest::decode(
        encoded.as_bytes(),
        Path::new(".ord/shelves/feature-wip.json"),
        Some("feature-wip"),
    )
    .expect("round-trip decode");
    assert_eq!(decoded, manifest);
}

#[test]
fn manifest_decode_rejects_unknown_version_and_damaged_json_with_path() {
    let path = Path::new(".ord/shelves/bad.json");
    let base = sample_id(0x11).render();
    let shelf = sample_id(0x22).render();
    let future = format!(
        "{{\"base_tree\":\"{base}\",\"created_at\":1,\"name\":\"bad\",\"schema\":\"pqvcs/shelf/v99\",\"shelf_tree\":\"{shelf}\"}}\n"
    );
    let err = ShelfManifest::decode(future.as_bytes(), path, Some("bad"))
        .unwrap_err()
        .to_string();
    assert!(err.contains("pqvcs/shelf/v99"), "{err}");
    assert!(err.contains(".ord/shelves/bad.json"), "{err}");

    let broken = ShelfManifest::decode(b"{not json", path, Some("bad"))
        .unwrap_err()
        .to_string();
    assert!(broken.contains(".ord/shelves/bad.json"), "{broken}");

    let dup = format!(
        "{{\"base_tree\":\"{base}\",\"base_tree\":\"{base}\",\"created_at\":1,\"name\":\"bad\",\"schema\":\"pqvcs/shelf/v1\",\"shelf_tree\":\"{shelf}\"}}\n"
    );
    let dup_err = ShelfManifest::decode(dup.as_bytes(), path, Some("bad"))
        .unwrap_err()
        .to_string();
    assert!(dup_err.contains("duplicate"), "{dup_err}");
    assert!(dup_err.contains(".ord/shelves/bad.json"), "{dup_err}");
}
