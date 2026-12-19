//! AT-C02 closure-and-backup verification coverage (M4 task 3.5).

use crate::common::closure_backup::*;
use pqvcs_server_core::land_receipt::LandReceiptV1;
use pqvcs_server_core::object_role_closure::{
    MarkerSignatureVerifier, ObjectClosureErrorKind, VerifiedObjectRole,
};
use pqvcs_server_core::proof_preimage::PreimageErrorKind;
use pqvcs_server_core::rec_codec::HashAlg;
use pqvcs_server_core::redacted::Redacted;
use pqvcs_server_core::{
    verify_backup_closure, ClosureBackupError, ClosureVerificationInput, ReceiptSignatureVerifier,
    RedactionFence,
};

use crate::common::AcceptMarkers;
#[derive(Debug)]
struct RejectMarkers;

impl MarkerSignatureVerifier for RejectMarkers {
    fn verify_marker_signature(
        &self,
        _marker: &Redacted,
        _payload: &[u8],
        _algorithm: &[u8],
        _signature: &[u8],
    ) -> Option<bool> {
        Some(false)
    }
}

#[derive(Debug)]
struct FixtureReceipts {
    payload: Vec<u8>,
    accept: bool,
}

impl ReceiptSignatureVerifier for FixtureReceipts {
    fn verify_receipt_signature(
        &self,
        _receipt: &LandReceiptV1,
        payload: &[u8],
        algorithm: &[u8],
        signature: &[u8],
    ) -> Option<bool> {
        Some(
            self.accept
                && algorithm == MARKER_SIG_ALG
                && signature == RECEIPT_SIG
                && payload == self.payload,
        )
    }
}

fn receipt_verifier(fixture: &ClosureFixture, accept: bool) -> FixtureReceipts {
    FixtureReceipts {
        payload: fixture.receipt_item.payload.clone(),
        accept,
    }
}

fn verify_with(
    fixture: &ClosureFixture,
    markers: &dyn MarkerSignatureVerifier,
    receipts: &dyn ReceiptSignatureVerifier,
    redactions: &[RedactionFence],
) -> Result<pqvcs_server_core::VerifiedBackup, ClosureBackupError> {
    let input = verification_input(fixture, markers, receipts, redactions);
    verify_backup_closure(&input, &fixture.capsule_bytes)
}

fn preimage_kind(error: &ClosureBackupError) -> PreimageErrorKind {
    match error {
        ClosureBackupError::Preimage(preimage) => preimage.kind,
        other => panic!("expected preimage error, got {other}"),
    }
}

#[test]
fn atc02_positive_object_receipt_and_marker_closure_verify_exactly() {
    let fixture = fixture();
    let receipts = receipt_verifier(&fixture, true);
    let verified = verify_with(&fixture, &AcceptMarkers, &receipts, &[]).expect("valid closure");

    assert_eq!(verified.pin, fixture.pin);
    assert_eq!(verified.receipt_count, 1);
    assert_eq!(verified.objects.raw_count, 1);
    assert_eq!(verified.objects.redacted_count, 1);
    assert_eq!(verified.closure.objects.len(), 2);
    assert!(verified
        .objects
        .objects
        .iter()
        .any(|object| object.original == fixture.raw_item.original
            && object.role == VerifiedObjectRole::RawContent));
    assert!(verified
        .objects
        .objects
        .iter()
        .any(|object| object.original == fixture.marker_item.original
            && object.role == VerifiedObjectRole::RedactedCommitment));
}

#[test]
fn atc02_land_target_receipt_signature_and_manifest_binding_verify_exactly() {
    let fixture = land_fixture();
    let receipts = receipt_verifier(&fixture, true);
    let verified = verify_with(&fixture, &AcceptMarkers, &receipts, &[]).expect("land closure");
    assert_eq!(verified.receipt_count, 2);
}

#[test]
fn atc02_mutant_object_closure_digest_fails_exactly() {
    let mut fixture = fixture();
    if let Some(byte) = fixture.pin.object_closure.first_mut() {
        *byte ^= 1;
    }
    let receipts = receipt_verifier(&fixture, true);
    let error = verify_with(&fixture, &AcceptMarkers, &receipts, &[]).unwrap_err();
    assert_eq!(error, ClosureBackupError::ObjectClosureDigestMismatch);
    assert_eq!(error.code(), "ERR_BACKUP_OBJECT_CLOSURE_DIGEST_MISMATCH");
}

#[test]
fn atc02_old_and_new_are_exclusive_pins_and_generation_is_checked() {
    let fixture = fixture();
    let receipts = receipt_verifier(&fixture, true);

    let mut old_pin = fixture.clone();
    old_pin.pin.mark = pqvcs_server_core::BoundaryMark::Old;
    retarget_witnesses(&mut old_pin.witnesses, old_pin.pin.descriptor.old.count);
    let old_verified = verify_with(&old_pin, &AcceptMarkers, &receipts, &[])
        .expect("old boundary is a valid exclusive pin");
    assert_eq!(
        old_verified.pin.selected_tuple(),
        &old_verified.pin.descriptor.old
    );
    assert_ne!(
        old_verified.pin.selected_tuple(),
        &old_verified.pin.descriptor.new
    );

    let new_verified = verify_with(&fixture, &AcceptMarkers, &receipts, &[]).expect("new boundary");
    assert_eq!(
        new_verified.pin.selected_tuple(),
        &new_verified.pin.descriptor.new
    );
    assert_ne!(old_verified.pin, new_verified.pin);

    let receipts = receipt_verifier(&fixture, true);
    let mut input = verification_input(&fixture, &AcceptMarkers, &receipts, &[]);
    input.verified_boundary.generation = input.verified_boundary.generation.saturating_add(1);
    let error = verify_backup_closure(&input, &fixture.capsule_bytes).unwrap_err();
    assert!(matches!(
        error,
        ClosureBackupError::ClosurePinMismatch("generation")
    ));
}

#[test]
fn atc02_pin_must_match_independently_verified_boundary_and_projection_facts() {
    let fixture = fixture();
    let receipts = receipt_verifier(&fixture, true);

    let mut wrong_projection = verification_input(&fixture, &AcceptMarkers, &receipts, &[]);
    if let Some(byte) = wrong_projection
        .verified_boundary
        .projection
        .root
        .first_mut()
    {
        *byte ^= 1;
    }
    assert!(matches!(
        verify_backup_closure(&wrong_projection, &fixture.capsule_bytes),
        Err(ClosureBackupError::ClosurePinMismatch("projection"))
    ));

    let mut wrong_closure = verification_input(&fixture, &AcceptMarkers, &receipts, &[]);
    wrong_closure.verified_boundary.closure.seq = wrong_closure
        .verified_boundary
        .closure
        .seq
        .saturating_add(1);
    assert!(matches!(
        verify_backup_closure(&wrong_closure, &fixture.capsule_bytes),
        Err(ClosureBackupError::ClosurePinMismatch("closure"))
    ));
}

#[test]
fn atc02_missing_and_unused_closure_inputs_are_exact_failures() {
    let mut missing = fixture();
    missing.census.objects.insert(fill_id(0x77));
    let receipts = receipt_verifier(&missing, true);
    let error = verify_with(&missing, &AcceptMarkers, &receipts, &[]).unwrap_err();
    assert_eq!(preimage_kind(&error), PreimageErrorKind::RegistryIncomplete);

    let mut unused = fixture();
    unused.census.non_target_receipts.clear();
    let receipts = receipt_verifier(&unused, true);
    let error = verify_with(&unused, &AcceptMarkers, &receipts, &[]).unwrap_err();
    assert_eq!(preimage_kind(&error), PreimageErrorKind::UnusedInput);
}

#[test]
fn atc02_mutant_receipt_signature_fails_before_any_backup_is_durable() {
    let fixture = fixture();
    let receipts = receipt_verifier(&fixture, false);
    let error = verify_with(&fixture, &AcceptMarkers, &receipts, &[]).unwrap_err();
    assert_eq!(error, ClosureBackupError::ReceiptSignatureMismatch);
}

#[test]
fn atc02_marker_closure_requires_authenticated_signature_and_replay_facts() {
    let base = fixture();
    let receipts = receipt_verifier(&base, true);
    let error = verify_with(&base, &RejectMarkers, &receipts, &[]).unwrap_err();
    match error {
        ClosureBackupError::ObjectClosure(object) => {
            assert_eq!(object.kind, ObjectClosureErrorKind::ScopeMismatch)
        }
        other => panic!("expected object closure error, got {other}"),
    }

    let mut no_facts = fixture();
    no_facts.marker_facts.clear();
    let error = verify_with(&no_facts, &AcceptMarkers, &receipts, &[]).unwrap_err();
    match error {
        ClosureBackupError::ObjectClosure(object) => {
            assert_eq!(object.kind, ObjectClosureErrorKind::Incomplete)
        }
        other => panic!("expected object closure error, got {other}"),
    }
}

#[test]
fn atc02_redaction_fence_refuses_raw_resurrection_even_when_bytes_are_well_formed() {
    let fixture = fixture();
    let fence = RedactionFence {
        object: fixture.raw_item.original.clone(),
        tombstone_generation: GENERATION.saturating_add(1),
    };
    let receipts = receipt_verifier(&fixture, true);
    let error = verify_with(&fixture, &AcceptMarkers, &receipts, &[fence]).unwrap_err();
    assert_eq!(error, ClosureBackupError::RedactedResurrection);
    assert_eq!(error.code(), "ERR_BACKUP_REDACTED_RESURRECTION");
}

#[test]
fn atc02_hash_capability_is_required_for_pin_and_preimage_closure() {
    #[derive(Debug)]
    struct NoHasher;
    impl pqvcs_server_core::proof_preimage::NativeHasher for NoHasher {
        fn hash(&self, _alg: HashAlg, _bytes: &[u8]) -> Option<Vec<u8>> {
            None
        }
    }
    let fixture = fixture();
    let receipts = receipt_verifier(&fixture, true);
    let no_hasher = NoHasher;
    let mut input: ClosureVerificationInput<'_> =
        verification_input(&fixture, &AcceptMarkers, &receipts, &[]);
    input.hasher = &no_hasher;
    assert!(matches!(
        verify_backup_closure(&input, &fixture.capsule_bytes),
        Err(ClosureBackupError::InvalidInput("hash.sha384.unavailable"))
    ));
}
