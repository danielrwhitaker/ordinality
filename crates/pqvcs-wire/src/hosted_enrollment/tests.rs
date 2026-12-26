use super::*;

fn identity(fill: u8) -> HostedRepositoryIdentity {
    HostedRepositoryIdentity::new(
        [fill; 16],
        1,
        b"sha384".to_vec(),
        b"pqvcs-profile-strict-v1".to_vec(),
    )
    .unwrap()
}

fn preview(fill: u8) -> EnrollmentPreview {
    EnrollmentPreview::new(
        HostedScope::new(
            [fill; 16],
            identity(fill.wrapping_add(1)),
            [fill.wrapping_add(2); 16],
            [fill.wrapping_add(3); 16],
            b"refs/heads/main".to_vec(),
        )
        .unwrap(),
        [fill.wrapping_add(4); 48],
        BTreeSet::from([HostedGrant::EnrolledReader, HostedGrant::Exporter]),
        TransferChoices::none().with(TransferKind::PolicyDistribution),
        BTreeSet::from([
            EvidenceClass::EnrollmentMetadata,
            EvidenceClass::PolicyReleases,
        ]),
        RetentionTerms {
            retention_ms: 14,
            cancellation_export_ms: 7,
        },
        [fill.wrapping_add(5); 48],
    )
    .unwrap()
}

#[test]
fn hosted_enrollment_preview_roundtrip_digest_and_approval() {
    let preview = preview(10);
    let bytes = preview.encode_vec().unwrap();
    assert_eq!(EnrollmentPreview::decode(&bytes).unwrap(), preview);
    let digest = preview.digest().unwrap();
    let pin = LocalEnrollmentPin::approve(preview.clone(), digest).unwrap();
    assert_eq!(pin.preview, preview);
    assert!(pin.sync_enabled);
    assert!(pin.transfer_permitted(TransferKind::PolicyDistribution));
    assert!(!pin.transfer_permitted(TransferKind::EvidenceRetention));
}

#[test]
fn hosted_enrollment_wrong_approval_digest_installs_nothing() {
    let preview = preview(10);
    assert_eq!(
        LocalEnrollmentPin::approve(preview, [0; 48]).unwrap_err(),
        HostedEnrollmentError::ApprovalDigestMismatch
    );
}

#[test]
fn hosted_enrollment_sync_disable_preserves_policy_pin() {
    let preview = preview(10);
    let digest = preview.digest().unwrap();
    let mut pin = LocalEnrollmentPin::approve(preview, digest).unwrap();
    let policy = HostedPolicyPin {
        policy_id: [8; 48],
        epoch: 2,
        digest: [9; 48],
    };
    pin.activate_policy(policy).unwrap();
    assert_eq!(
        pin.activate_policy(HostedPolicyPin {
            policy_id: [8; 48],
            epoch: 1,
            digest: [8; 48],
        })
        .unwrap_err(),
        HostedEnrollmentError::PolicyRollback
    );
    assert_eq!(
        pin.activate_policy(HostedPolicyPin {
            policy_id: [8; 48],
            epoch: 2,
            digest: [7; 48],
        })
        .unwrap_err(),
        HostedEnrollmentError::PolicyConflict
    );
    assert_eq!(pin.active_policy, Some(policy));
    pin.record_sync_health(SyncHealth::Synced);
    pin.disable_sync();
    assert_eq!(pin.active_policy, Some(policy));
    assert_eq!(pin.last_sync, SyncHealth::Synced);
    assert!(!pin.transfer_permitted(TransferKind::PolicyDistribution));
    let encoded = pin.encode_vec().unwrap();
    assert_eq!(LocalEnrollmentPin::decode(&encoded).unwrap(), pin);
}

#[test]
fn hosted_enrollment_rejects_noncanonical_duplicate_or_trailing_bytes() {
    let preview = preview(10);
    let mut bytes = preview.encode_vec().unwrap();
    bytes.push(0);
    assert_eq!(
        EnrollmentPreview::decode(&bytes).unwrap_err().kind,
        RecordErrorKind::TrailingBytes
    );
}

fn legacy_v1_preview_bytes(fill: u8) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(b"pqvcs/hosted-enrollment-preview/v1\0");
    put_b(&mut out, &[fill; 16]).unwrap();
    identity(fill.wrapping_add(1)).encode(&mut out).unwrap();
    put_b(&mut out, &[fill.wrapping_add(2); 16]).unwrap();
    put_b(&mut out, &[fill.wrapping_add(3); 16]).unwrap();
    put_b(&mut out, &[fill.wrapping_add(4); 48]).unwrap();
    let grants = [HostedGrant::EnrolledReader, HostedGrant::Exporter];
    put_n(&mut out, grants.len()).unwrap();
    for grant in grants {
        put_u64(&mut out, grant.code());
    }
    TransferChoices::none()
        .with(TransferKind::PolicyDistribution)
        .encode(&mut out);
    let evidence = [
        EvidenceClass::EnrollmentMetadata,
        EvidenceClass::PolicyReleases,
    ];
    put_n(&mut out, evidence.len()).unwrap();
    for class in evidence {
        put_u64(&mut out, class.code());
    }
    put_u64(&mut out, 14);
    put_u64(&mut out, 7);
    put_b(&mut out, &[fill.wrapping_add(5); 48]).unwrap();
    out
}

fn legacy_v1_pin_bytes(
    preview_bytes: &[u8],
    preview_digest: [u8; 48],
    sync_enabled: bool,
    active_policy: Option<(u64, [u8; 48])>,
    last_sync: SyncHealth,
) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(b"pqvcs/hosted-enrollment-pin/v1\0");
    put_b(&mut out, preview_bytes).unwrap();
    put_b(&mut out, &preview_digest).unwrap();
    put_u64(&mut out, u64::from(sync_enabled));
    put_u64(&mut out, u64::from(active_policy.is_some()));
    if let Some((epoch, policy_digest)) = active_policy {
        put_u64(&mut out, epoch);
        put_b(&mut out, &policy_digest).unwrap();
    }
    put_u64(&mut out, last_sync.code());
    out
}

#[test]
fn hosted_enrollment_decodes_legacy_v1_pin_without_policy() {
    let preview_bytes = legacy_v1_preview_bytes(10);
    let preview_digest = sha384(&preview_bytes);
    let pin_bytes = legacy_v1_pin_bytes(
        &preview_bytes,
        preview_digest,
        true,
        None,
        SyncHealth::NeverSynced,
    );
    let decoded = LocalEnrollmentPin::decode(&pin_bytes).unwrap();
    assert_eq!(decoded.preview.scope.team_id, [10; 16]);
    assert_eq!(decoded.preview.scope.authority_journal_id, [12; 16]);
    assert_eq!(decoded.preview.scope.target_log_id, [13; 16]);
    assert!(decoded.preview.scope.target.is_empty());
    assert_eq!(decoded.preview_digest, preview_digest);
    assert!(decoded.sync_enabled);
    assert_eq!(decoded.active_policy, None);
    assert_eq!(decoded.last_sync, SyncHealth::NeverSynced);
    assert_eq!(decoded.encode_vec().unwrap(), pin_bytes);
}

#[test]
fn hosted_enrollment_decodes_legacy_v1_pin_with_policy_and_fails_closed() {
    let preview_bytes = legacy_v1_preview_bytes(20);
    let preview_digest = sha384(&preview_bytes);
    let pin_bytes = legacy_v1_pin_bytes(
        &preview_bytes,
        preview_digest,
        true,
        Some((3, [9; 48])),
        SyncHealth::Synced,
    );
    let mut decoded = LocalEnrollmentPin::decode(&pin_bytes).unwrap();
    assert!(decoded.preview.scope.target.is_empty());
    assert_eq!(
        decoded.active_policy,
        Some(HostedPolicyPin {
            policy_id: [0; 48],
            epoch: 3,
            digest: [9; 48],
        })
    );
    assert_eq!(decoded.last_sync, SyncHealth::Synced);
    assert_eq!(
        decoded
            .activate_policy(HostedPolicyPin {
                policy_id: [8; 48],
                epoch: 4,
                digest: [7; 48],
            })
            .unwrap_err(),
        HostedEnrollmentError::PolicyConflict
    );
    decoded.disable_sync();
    let reencoded = decoded.encode_vec().unwrap();
    assert!(reencoded.starts_with(b"pqvcs/hosted-enrollment-pin/v1\0"));
    assert_eq!(LocalEnrollmentPin::decode(&reencoded).unwrap(), decoded);
}

#[test]
fn hosted_enrollment_rejects_malformed_truncated_and_mixed_version_pins() {
    let preview_bytes = legacy_v1_preview_bytes(30);
    let preview_digest = sha384(&preview_bytes);
    let v1_pin = legacy_v1_pin_bytes(
        &preview_bytes,
        preview_digest,
        true,
        Some((2, [5; 48])),
        SyncHealth::Synced,
    );

    let mut trailing = v1_pin.clone();
    trailing.push(0);
    assert_eq!(
        LocalEnrollmentPin::decode(&trailing).unwrap_err().kind,
        RecordErrorKind::TrailingBytes
    );

    let truncated_digest = &v1_pin[..v1_pin.len() - 16];
    assert_eq!(
        LocalEnrollmentPin::decode(truncated_digest)
            .unwrap_err()
            .kind,
        RecordErrorKind::Malformed
    );

    let truncated_health = &v1_pin[..v1_pin.len() - 4];
    assert_eq!(
        LocalEnrollmentPin::decode(truncated_health)
            .unwrap_err()
            .kind,
        RecordErrorKind::Truncated
    );

    let mut bad_digest = preview_digest;
    bad_digest[0] ^= 0xff;
    let mismatch = legacy_v1_pin_bytes(
        &preview_bytes,
        bad_digest,
        true,
        Some((2, [5; 48])),
        SyncHealth::Synced,
    );
    assert_eq!(
        LocalEnrollmentPin::decode(&mismatch).unwrap_err().kind,
        RecordErrorKind::ScopeMismatch
    );

    let v2_preview = preview(30).encode_vec().unwrap();
    assert!(v2_preview.starts_with(b"pqvcs/hosted-enrollment-preview/v2\0"));
    let v1_with_v2_preview = legacy_v1_pin_bytes(
        &v2_preview,
        sha384(&v2_preview),
        true,
        None,
        SyncHealth::NeverSynced,
    );
    assert_eq!(
        LocalEnrollmentPin::decode(&v1_with_v2_preview)
            .unwrap_err()
            .kind,
        RecordErrorKind::UnknownRecord
    );

    let mut v2_pin = Vec::new();
    v2_pin.extend_from_slice(b"pqvcs/hosted-enrollment-pin/v2\0");
    put_b(&mut v2_pin, &preview_bytes).unwrap();
    put_b(&mut v2_pin, &preview_digest).unwrap();
    put_u64(&mut v2_pin, 1);
    put_u64(&mut v2_pin, 0);
    put_u64(&mut v2_pin, SyncHealth::NeverSynced.code());
    assert_eq!(
        LocalEnrollmentPin::decode(&v2_pin).unwrap_err().kind,
        RecordErrorKind::UnknownRecord
    );

    let encoded_v2 = preview(30);
    let v2_pin_valid =
        LocalEnrollmentPin::approve(encoded_v2.clone(), encoded_v2.digest().unwrap())
            .unwrap()
            .encode_vec()
            .unwrap();
    assert!(v2_pin_valid.starts_with(b"pqvcs/hosted-enrollment-pin/v2\0"));
    assert_eq!(
        LocalEnrollmentPin::decode(&v2_pin_valid)
            .unwrap()
            .preview
            .scope
            .target,
        b"refs/heads/main"
    );
    let mut v1_policy_with_id = decoded_v1_pin_helper();
    v1_policy_with_id.active_policy = Some(HostedPolicyPin {
        policy_id: [1; 48],
        epoch: 1,
        digest: [2; 48],
    });
    assert_eq!(
        v1_policy_with_id.encode_vec().unwrap_err().kind,
        RecordErrorKind::InvalidValue
    );
}

fn decoded_v1_pin_helper() -> LocalEnrollmentPin {
    let preview_bytes = legacy_v1_preview_bytes(31);
    let preview_digest = sha384(&preview_bytes);
    let pin_bytes = legacy_v1_pin_bytes(
        &preview_bytes,
        preview_digest,
        true,
        None,
        SyncHealth::NeverSynced,
    );
    LocalEnrollmentPin::decode(&pin_bytes).unwrap()
}
