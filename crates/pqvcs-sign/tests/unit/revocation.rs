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

    let parsed = parse_and_verify_manifest(&rendered, &[]).unwrap();
    assert!(parsed.check_not_revoked(&old.key_id()).is_err());
    assert!(parsed.check_not_revoked(&new.key_id()).is_ok());

    let tampered = rendered.replace("superseded", "tampered!!");
    assert!(parse_and_verify_manifest(&tampered, &[]).is_err());
}

#[test]
fn self_revocation_is_accepted_without_pinned_authorities() {
    let key = KeyPair::generate(Profile::Default).unwrap();
    let entry = sign_entry(
        &key,
        EntryKind::Revoke,
        key.key_id(),
        None,
        "key_compromise".to_owned(),
        1_750_000_000_000,
    )
    .unwrap();
    let mut manifest = RevocationManifest::default();
    manifest.push_verified(entry);
    let rendered = manifest.to_json().render();

    let parsed = parse_and_verify_manifest(&rendered, &[]).unwrap();
    assert!(parsed.check_not_revoked(&key.key_id()).is_err());
}

#[test]
fn unauthorized_third_party_revocation_is_rejected_until_authority_is_pinned() {
    let victim = KeyPair::generate(Profile::Default).unwrap();
    let attacker = KeyPair::generate(Profile::Default).unwrap();
    let other_authority = KeyPair::generate(Profile::Default).unwrap();
    let entry = sign_entry(
        &attacker,
        EntryKind::Revoke,
        victim.key_id(),
        Some(attacker.key_id()),
        "forged_revocation".to_owned(),
        1_750_000_000_000,
    )
    .unwrap();
    let mut manifest = RevocationManifest::default();
    manifest.push_verified(entry);
    let rendered = manifest.to_json().render();

    // Rejected when no authorities are pinned.
    let err = parse_and_verify_manifest(&rendered, &[]).unwrap_err();
    assert!(err.contains("unauthorized revocation signer"), "err={err}");

    // Rejected when a different authority is pinned.
    let wrong_err = parse_and_verify_manifest(&rendered, &[other_authority.key_id()]).unwrap_err();
    assert!(
        wrong_err.contains("unauthorized revocation signer"),
        "err={wrong_err}"
    );

    // Accepted only when the entry signer is explicitly pinned as an authority.
    let parsed = parse_and_verify_manifest(&rendered, &[attacker.key_id()]).unwrap();
    assert!(parsed.check_not_revoked(&victim.key_id()).is_err());
}

#[test]
fn mixed_manifest_rejects_entire_manifest_if_any_entry_is_unauthorized() {
    let self_key = KeyPair::generate(Profile::Default).unwrap();
    let victim = KeyPair::generate(Profile::Default).unwrap();
    let admin = KeyPair::generate(Profile::Default).unwrap();

    let self_entry = sign_entry(
        &self_key,
        EntryKind::Revoke,
        self_key.key_id(),
        None,
        "self_revoked".to_owned(),
        1_750_000_000_000,
    )
    .unwrap();
    let admin_entry = sign_entry(
        &admin,
        EntryKind::Revoke,
        victim.key_id(),
        None,
        "admin_revoked".to_owned(),
        1_750_000_000_001,
    )
    .unwrap();

    let mut manifest = RevocationManifest::default();
    manifest.push_verified(self_entry);
    manifest.push_verified(admin_entry);
    let rendered = manifest.to_json().render();

    let err = parse_and_verify_manifest(&rendered, &[]).unwrap_err();
    assert!(err.contains("entry 1"), "err={err}");
    assert!(err.contains("unauthorized revocation signer"), "err={err}");

    let parsed = parse_and_verify_manifest(&rendered, &[admin.key_id()]).unwrap();
    assert!(parsed.check_not_revoked(&self_key.key_id()).is_err());
    assert!(parsed.check_not_revoked(&victim.key_id()).is_err());
}
