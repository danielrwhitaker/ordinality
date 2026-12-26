use pqvcs_kernel::crypto::{KeyPair, Profile};
use pqvcs_sign::revocation::{
    parse_and_verify_manifest, sign_entry, EntryKind, RevocationManifest,
};

#[test]
fn signed_manifest_round_trip_and_tamper_detection() {
    let old = KeyPair::generate(Profile::Default).unwrap();
    let new = KeyPair::generate(Profile::Strict).unwrap();
    let entry = sign_entry(
        &old,
        EntryKind::Rotate,
        old.key_id(),
        Some(new.key_id()),
        "superseded".to_owned(),
        1_750_000_000_000,
    )
    .unwrap();
    let mut manifest = RevocationManifest::default();
    manifest.push_verified(entry);
    let rendered = manifest.to_json().render();

    let parsed = parse_and_verify_manifest(&rendered).unwrap();
    assert!(parsed.check_not_revoked(&old.key_id()).is_err());
    assert!(parsed.check_not_revoked(&new.key_id()).is_ok());

    let tampered = rendered.replace("superseded", "tampered!!");
    assert!(parse_and_verify_manifest(&tampered).is_err());
}
