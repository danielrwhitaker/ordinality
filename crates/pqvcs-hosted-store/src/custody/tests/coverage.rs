use super::*;
use crate::recovery::{recovery_genesis, rotate_scoped_key, WrappedRecoveryKey};

#[test]
fn m8_custody_journal_coverage_binds_acknowledgement_to_exact_ordered_prefix() {
    let mut fixture = Fixture::new();
    let (entry, coverage) = fixture.commit_one();
    assert_eq!(
        coverage.statement().artifact,
        CoverageArtifact::JournalEntry
    );
    assert_eq!(coverage.statement().sequence, 1);
    assert_eq!(coverage.statement().journal_head, entry.entry_hash);
    assert_eq!(
        coverage.statement().separation_digest,
        fixture.separation.digest()
    );
    assert_eq!(fixture.store.recovery_journal_head().unwrap().sequence, 1);

    let pending = PendingCustodyAcknowledgement::new(fixture.scope, 1, entry.entry_hash);
    let acknowledgement = pending.acknowledge(&coverage).unwrap();
    assert_eq!(acknowledgement.sequence(), 1);
    assert_eq!(acknowledgement.journal_head(), &entry.entry_hash);
    assert_eq!(acknowledgement.coverage_digest(), &coverage.digest());

    let foreign_pending = PendingCustodyAcknowledgement::new(scope(2), 1, entry.entry_hash);
    assert_eq!(
        foreign_pending.acknowledge(&coverage),
        Err(CustodyCoverageError::IncompleteCoverage(
            "acknowledgement-binding"
        ))
    );
}

#[test]
fn m8_custody_exact_retry_rereads_without_duplicate_journal_effect() {
    let mut fixture = Fixture::new();
    let (entry, first_coverage) = fixture.commit_one();
    let second_coverage = fixture.cover_entry(&entry).expect("exact retry coverage");
    assert_eq!(fixture.store.recovery_journal_head().unwrap().sequence, 1);
    assert_eq!(
        fixture
            .custodian
            .journal_head(&fixture.scope)
            .unwrap()
            .sequence,
        1
    );
    assert_eq!(second_coverage.statement().journal_head, entry.entry_hash);
    assert_eq!(second_coverage.digest(), first_coverage.digest());
    assert_eq!(fixture.custodian.journal_writes.get(), 1);

    let pending = PendingCustodyAcknowledgement::new(fixture.scope, 1, entry.entry_hash);
    assert!(pending.acknowledge(&second_coverage).is_ok());
}

#[test]
fn m8_custody_independent_copy_crash_reconciles_exactly_once() {
    let mut fixture = Fixture::new();
    fixture.set_floors(1);
    let entry = fixture.entry(1, recovery_genesis(&fixture.scope), 1);
    fixture
        .custodian
        .store_journal_entry(&entry)
        .expect("simulated independent write before crash");
    let writes_before = fixture.custodian.journal_writes.get();
    let coverage = fixture
        .cover_entry(&entry)
        .expect("reconcile exact independent copy");
    assert_eq!(fixture.custodian.journal_writes.get(), writes_before);
    assert_eq!(fixture.store.recovery_journal_head().unwrap().sequence, 1);
    assert_eq!(coverage.statement().sequence, 1);
}

#[test]
fn m8_custody_operator_separation_requires_distinct_roles_and_domains() {
    let zero = CustodyOperator {
        operator: [0; 16],
        administration_domain: [10; 16],
        access_domain: [20; 16],
        failure_domain: [30; 16],
    };
    assert!(matches!(
        CustodyOperatorSeparation::new(
            zero,
            operator(2),
            operator(3),
            operator(4),
            operator(5),
            operator(6)
        ),
        Err(CustodyCoverageError::OperatorSeparation("signer"))
    ));
    for index in 0..6 {
        let mut roles = [
            operator(1),
            operator(2),
            operator(3),
            operator(4),
            operator(5),
            operator(6),
        ];
        roles[index] = roles[(index + 1) % 6];
        assert!(matches!(
            CustodyOperatorSeparation::new(
                roles[0], roles[1], roles[2], roles[3], roles[4], roles[5]
            ),
            Err(CustodyCoverageError::OperatorSeparation(_))
        ));
    }

    for domain in 0..3 {
        let mut shared_domain = [
            operator(1),
            operator(2),
            operator(3),
            operator(4),
            operator(5),
            operator(6),
        ];
        match domain {
            0 => {
                shared_domain[3].administration_domain = shared_domain[0].administration_domain;
            }
            1 => shared_domain[3].access_domain = shared_domain[0].access_domain,
            _ => shared_domain[3].failure_domain = shared_domain[0].failure_domain,
        }
        assert!(matches!(
            CustodyOperatorSeparation::new(
                shared_domain[0],
                shared_domain[1],
                shared_domain[2],
                shared_domain[3],
                shared_domain[4],
                shared_domain[5]
            ),
            Err(CustodyCoverageError::OperatorSeparation(_))
        ));
    }
}

#[test]
fn m8_custody_key_rewrap_covers_new_version_and_old_key_remains_openable() {
    let mut fixture = Fixture::new();
    fixture.commit_one();
    let rotated = rotate_scoped_key(&mut fixture.store, &fixture.keys, &fixture.scope)
        .expect("controlled key rewrap");
    assert_eq!(rotated.previous_version, 1);
    assert_eq!(rotated.version, 2);
    assert!(fixture.store.key_versions.contains_key(&2));

    fixture.set_floors(2);
    let first = fixture.store.entries.get(&1).unwrap().clone();
    let second = fixture.entry(2, first.entry_hash, 2);
    let coverage = fixture
        .cover_entry(&second)
        .expect("cover rotated key entry");
    assert_eq!(coverage.statement().key_version, 2);
    assert_eq!(
        second.open(&fixture.scope, &fixture.keys).unwrap(),
        b"committed-2"
    );
    assert_eq!(
        first.open(&fixture.scope, &fixture.keys).unwrap(),
        b"committed-1"
    );
}

#[test]
fn m8_custody_cross_scope_key_snapshot_journal_and_floor_access_are_denied() {
    let mut fixture = Fixture::new();
    fixture.commit_one();
    let foreign_scope = scope(9);
    let foreign_entry = SealedJournalEntry::seal(
        foreign_scope,
        1,
        recovery_genesis(&foreign_scope),
        1,
        floors(1),
        b"foreign",
        &fixture.keys,
    );
    assert_eq!(
        foreign_entry,
        Err(RecoveryError::KeyUnavailable),
        "key custody must not encrypt for an unenrolled foreign scope"
    );

    let mut wrong_scope_floors = fixture.custodian.floors.borrow().clone().unwrap();
    wrong_scope_floors.scope = foreign_scope;
    wrong_scope_floors.signature = sign_floors(foreign_scope, floors(1)).signature;
    assert_eq!(
        AuthenticatedSafetyFloors::verify(&wrong_scope_floors, fixture.scope, &fixture.floor_auth),
        Err(RecoveryError::ScopeMismatch)
    );

    let wrong_scope_key = WrappedRecoveryKey {
        scope: foreign_scope,
        previous_version: 1,
        version: 2,
        wrapped_key: b"wrapped".to_vec(),
        custody_receipt: b"receipt".to_vec(),
    };
    assert_eq!(
        fixture.store.record_recovery_key_rotation(&wrong_scope_key),
        Err(StorageFailure::PermissionDenied)
    );
}

#[test]
fn m8_custody_gap_reorder_conflict_and_missing_key_yield_no_acknowledgement() {
    let mut fixture = Fixture::new();
    fixture.set_floors(2);
    let genesis = recovery_genesis(&fixture.scope);
    let gap = fixture.entry(2, genesis, 1);
    assert!(matches!(
        fixture.cover_entry(&gap),
        Err(CustodyCoverageError::Recovery(
            RecoveryError::JournalGap { .. }
        ))
    ));
    assert_eq!(fixture.store.recovery_journal_head().unwrap().sequence, 0);

    let first = fixture.entry(1, genesis, 1);
    fixture.set_floors(1);
    fixture.cover_entry(&first).expect("cover first");
    let mut conflict = first.clone();
    conflict.ciphertext[0] ^= 1;
    conflict.entry_hash = sha384(&conflict.canonical_bytes());
    assert!(matches!(
        fixture.cover_entry(&conflict),
        Err(CustodyCoverageError::Recovery(
            RecoveryError::JournalConflict { .. }
        )) | Err(CustodyCoverageError::Recovery(
            RecoveryError::KeyUnavailable
        ))
    ));

    fixture.keys.revoke(1);
    assert_eq!(
        fixture.cover_entry(&first).unwrap_err(),
        CustodyCoverageError::Recovery(RecoveryError::KeyUnavailable)
    );
    assert_eq!(fixture.store.recovery_journal_head().unwrap().sequence, 1);
}

#[test]
fn m8_custody_missing_or_stale_independent_floor_never_produces_receipt() {
    let mut fixture = Fixture::new();
    let entry = fixture.entry(1, recovery_genesis(&fixture.scope), 1);
    assert_eq!(
        fixture.cover_entry(&entry).unwrap_err(),
        CustodyCoverageError::Recovery(RecoveryError::CustodyUnavailable)
    );
    assert_eq!(fixture.store.recovery_journal_head().unwrap().sequence, 0);
    assert_eq!(
        fixture
            .custodian
            .journal_head(&fixture.scope)
            .unwrap()
            .sequence,
        1
    );

    let mut required = floors(1);
    required.revocation = floor(2, 6);
    fixture.custodian.set_floors(fixture.scope, required);
    assert_eq!(
        fixture.cover_entry(&entry).unwrap_err(),
        CustodyCoverageError::Recovery(RecoveryError::SafetyFloorNotCovered("revocation"))
    );

    fixture.set_floors(1);
    assert!(fixture.cover_entry(&entry).is_ok());
}

#[test]
fn m8_custody_invalid_coverage_attestation_is_not_acknowledgement() {
    let mut fixture = Fixture::new();
    fixture.set_floors(1);
    let entry = fixture.entry(1, recovery_genesis(&fixture.scope), 1);
    *fixture.custodian.fail_attestation.borrow_mut() = true;
    assert_eq!(
        fixture.cover_entry(&entry).unwrap_err(),
        CustodyCoverageError::Recovery(RecoveryError::CustodyUnavailable)
    );
    *fixture.custodian.fail_attestation.borrow_mut() = false;
    let coverage = fixture
        .cover_entry(&entry)
        .expect("fresh coverage after repair");
    let pending = PendingCustodyAcknowledgement::new(fixture.scope, 1, entry.entry_hash);
    assert!(pending.acknowledge(&coverage).is_ok());
}

#[test]
fn m8_custody_snapshot_receipt_binds_manifest_current_head_key_and_floors() {
    let mut fixture = Fixture::new();
    let (entry, _) = fixture.commit_one();
    fixture.set_floors(1);
    let snapshot = SealedSnapshot::seal(
        fixture.scope,
        1,
        entry.entry_hash,
        1,
        floors(1),
        b"snapshot-state",
        &fixture.keys,
        &fixture.manifest_auth,
    )
    .unwrap();
    let coverage = cover_snapshot_before_ack(
        &mut fixture.store,
        &fixture.custodian,
        &fixture.manifest_auth,
        &fixture.floor_auth,
        &fixture.keys,
        &fixture.coverage_auth,
        &fixture.separation,
        &snapshot,
    )
    .expect("snapshot coverage");
    assert_eq!(coverage.statement().artifact, CoverageArtifact::Snapshot);
    assert_eq!(coverage.statement().snapshot_id, snapshot.manifest.id());
    assert_eq!(coverage.statement().journal_head, entry.entry_hash);
    let retry = cover_snapshot_before_ack(
        &mut fixture.store,
        &fixture.custodian,
        &fixture.manifest_auth,
        &fixture.floor_auth,
        &fixture.keys,
        &fixture.coverage_auth,
        &fixture.separation,
        &snapshot,
    )
    .expect("exact snapshot retry coverage");
    assert_eq!(retry.digest(), coverage.digest());
    assert_eq!(fixture.custodian.snapshot_writes.get(), 1);
    assert_eq!(
        snapshot
            .open(&fixture.scope, &fixture.keys, &fixture.manifest_auth)
            .unwrap(),
        b"snapshot-state"
    );
}

#[test]
fn m8_custody_snapshot_stale_head_corruption_and_missing_key_are_refused() {
    let mut fixture = Fixture::new();
    let (entry, _) = fixture.commit_one();
    fixture.set_floors(1);
    let snapshot = SealedSnapshot::seal(
        fixture.scope,
        1,
        entry.entry_hash,
        1,
        floors(1),
        b"snapshot-state",
        &fixture.keys,
        &fixture.manifest_auth,
    )
    .unwrap();

    let mut corrupt = snapshot.clone();
    corrupt.ciphertext[0] ^= 1;
    assert_eq!(
        cover_snapshot_before_ack(
            &mut fixture.store,
            &fixture.custodian,
            &fixture.manifest_auth,
            &fixture.floor_auth,
            &fixture.keys,
            &fixture.coverage_auth,
            &fixture.separation,
            &corrupt,
        )
        .unwrap_err(),
        CustodyCoverageError::Recovery(RecoveryError::CorruptManifest)
    );

    fixture.keys.revoke(1);
    assert_eq!(
        cover_snapshot_before_ack(
            &mut fixture.store,
            &fixture.custodian,
            &fixture.manifest_auth,
            &fixture.floor_auth,
            &fixture.keys,
            &fixture.coverage_auth,
            &fixture.separation,
            &snapshot,
        )
        .unwrap_err(),
        CustodyCoverageError::Recovery(RecoveryError::KeyUnavailable)
    );
}

#[test]
fn m8_custody_receipt_for_prior_sequence_cannot_acknowledge_new_effect() {
    let mut fixture = Fixture::new();
    let (first, first_coverage) = fixture.commit_one();
    fixture.set_floors(2);
    let second = fixture.entry(2, first.entry_hash, 1);
    let second_pending = PendingCustodyAcknowledgement::new(fixture.scope, 2, second.entry_hash);
    assert_eq!(
        second_pending.acknowledge(&first_coverage),
        Err(CustodyCoverageError::IncompleteCoverage(
            "acknowledgement-binding"
        ))
    );

    let second_coverage = fixture.cover_entry(&second).expect("cover second");
    let second_pending = PendingCustodyAcknowledgement::new(fixture.scope, 2, second.entry_hash);
    assert!(second_pending.acknowledge(&second_coverage).is_ok());
}

#[test]
fn m8_custody_zero_plaintext_or_private_key_material_in_coverage_evidence() {
    let mut fixture = Fixture::new();
    let (_, coverage) = fixture.commit_one();
    let canonical = coverage.statement().canonical_bytes();
    for secret in [b"committed-1".as_slice(), &[7; 32], &[8; 32]] {
        assert!(!canonical
            .windows(secret.len())
            .any(|window| window == secret));
        assert!(!coverage
            .attestation()
            .windows(secret.len())
            .any(|window| window == secret));
    }
}
