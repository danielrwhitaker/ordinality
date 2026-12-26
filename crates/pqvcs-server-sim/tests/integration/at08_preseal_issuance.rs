use std::collections::BTreeMap;

use aws_lc_rs::digest;
use pqvcs_server_error::error::{SignFailure, StorageFailure};
use pqvcs_server_foundation::config::{Profile, ProfileSet};
use pqvcs_server_foundation::id::{Digest48, SignRequestId};
use pqvcs_server_foundation::storage::{
    FenceToken, PublishMode, PublishReceipt, StorageFs, StorageObjectMetadata, StoragePath,
};
use pqvcs_server_foundation::wire::{SignedHeader, ALG_COMPOSITE_RFC, ALG_STRICT};
use pqvcs_server_governance::preseal::{
    verify_stored_record, PresealBinding, PresealError, PresealInput, PresealIssuer,
    PresealOutcome, PresealPayload, PresealRecheck, PresealSigner,
};
use pqvcs_server_identity::sign::{
    Remaining, RootKeyType, SignPurpose, VerifiedPackage, VerifiedPackageParts,
};
use pqvcs_server_ops::cas::ObjectHasher;
use pqvcs_server_ops::group_boundary::Tuple as GroupTuple;
use pqvcs_server_ops::land_receipt::ReceiptPin;
use pqvcs_server_sim::{SimFs, SimStorageOperation};

use pqvcs_server_sim_test_support::prepare::Sha384;

fn sha384(bytes: &[u8]) -> Digest48 {
    Sha384.digest(bytes)
}

fn id(fill: u8) -> (Vec<u8>, Vec<u8>) {
    (b"sha384".to_vec(), vec![fill; 48])
}

fn input() -> PresealInput {
    let mut signer_public_key = vec![0x51; 2_689];
    signer_public_key[2_592] = 4;
    let (_, key_ids) = pqvcs_server_identity::certificate_lifecycle::typed_key_ids(
        ALG_COMPOSITE_RFC,
        &signer_public_key,
    )
    .expect("valid composite Repo key");
    PresealInput {
        pin: ReceiptPin {
            domain: [0xd0; 16],
            repo: [0xa0; 16],
            journal_log: [0x10; 16],
            repo_log: [0x11; 16],
        },
        seq: 41,
        index: 6,
        entry: id(0x20),
        tree: id(0x21),
        envelope: id(0x22),
        prefix_root: id(0x23),
        cert: [0x30; 48],
        signer_public_key,
        epoch: 0x0102_0304_0506_0708,
        commit_ms: 1_000,
        max_delay_ms: 500,
        header: SignedHeader {
            profile: Profile::Default,
            algorithm: ALG_COMPOSITE_RFC.to_vec(),
            key_ids,
        },
    }
}

fn binding() -> PresealBinding {
    PresealBinding {
        reserved_prefix: GroupTuple {
            count: 42,
            end: 2_048,
            root: vec![0x23; 48],
        },
        signer_epoch: input().epoch,
        fence: FenceToken::new(77),
        issued_at_ms: 1_200,
        not_after_ms: 2_000,
        remaining_before: Remaining::Count(5),
    }
}

fn recheck() -> PresealRecheck {
    let binding = binding();
    PresealRecheck {
        reserved_prefix: binding.reserved_prefix.clone(),
        signer_epoch: binding.signer_epoch,
        fence: binding.fence,
        now_ms: 1_200,
        remaining: binding.remaining_before,
    }
}

fn recheck_pair() -> impl FnMut() -> PresealRecheck {
    let mut calls = 0;
    move || {
        calls += 1;
        let mut snapshot = recheck();
        if calls > 1 {
            snapshot.remaining = Remaining::Count(4);
        }
        snapshot
    }
}

#[derive(Debug)]
struct RuntimeKeySigner {
    key: [u8; 32],
    calls: usize,
    packages: BTreeMap<(SignRequestId, Digest48), VerifiedPackage>,
}

impl RuntimeKeySigner {
    fn new() -> Self {
        let mut key = [0u8; 32];
        getrandom::fill(&mut key).expect("generate runtime test key");
        Self {
            key,
            calls: 0,
            packages: BTreeMap::new(),
        }
    }
}

impl PresealSigner for RuntimeKeySigner {
    pqvcs_server_sim_test_support::delivery::delegate_recover_preseal!(self.packages);

    fn sign_preseal(
        &mut self,
        request_id: SignRequestId,
        payload: &PresealPayload,
    ) -> Result<VerifiedPackage, SignFailure> {
        self.calls = self.calls.saturating_add(1);
        if let Some(package) = self.packages.get(&(request_id, payload.digest())) {
            return Ok(package.clone());
        }
        let mut material = b"pqvcs-test-preseal-signer-v1".to_vec();
        material.extend_from_slice(&self.key);
        material.extend_from_slice(request_id.as_bytes());
        material.extend_from_slice(payload.bytes());
        let digest_bytes = digest::digest(&digest::SHA384, &material);
        let mut signature = digest_bytes.as_ref().to_vec();
        signature.extend_from_slice(digest_bytes.as_ref());
        signature.truncate(64);
        let package = VerifiedPackage::new(VerifiedPackageParts {
            request_id,
            purpose: SignPurpose::LandReceipt,
            digest48: payload.digest(),
            key_type: RootKeyType::Composite,
            signature,
            verification_key: payload.input().signer_public_key.clone(),
            one_time_index: None,
            remaining: Remaining::Count(4),
        })
        .expect("well-formed simulated package");
        self.packages
            .insert((request_id, payload.digest()), package.clone());
        Ok(package)
    }
}

fn issuer() -> PresealIssuer<SimFs, Sha384> {
    PresealIssuer::new(SimFs::new(), Sha384, ProfileSet::all())
}

fn prepared(
    issuer: &PresealIssuer<SimFs, Sha384>,
) -> pqvcs_server_governance::preseal::PreparedPreseal {
    issuer.prepare(input(), binding()).expect("prepare preseal")
}

fn issue_one() -> (
    PresealIssuer<SimFs, Sha384>,
    RuntimeKeySigner,
    pqvcs_server_governance::preseal::PreparedPreseal,
    PresealOutcome,
) {
    let mut issuer = issuer();
    let prepared = prepared(&issuer);
    let mut signer = RuntimeKeySigner::new();
    let outcome = issuer
        .issue(
            &mut signer,
            SignRequestId::from_u64(12),
            &prepared,
            recheck_pair(),
        )
        .expect("issue preseal");
    (issuer, signer, prepared, outcome)
}

#[test]
fn at08_positive_issues_exact_bytes_and_at19_exact_replay_makes_no_signer_call() {
    let (mut issuer, mut signer, prepared, outcome) = issue_one();
    let stored = outcome.stored().clone();
    assert!(!outcome.is_replay());
    assert_eq!(signer.calls, 1);
    assert_eq!(stored.payload(), prepared.payload().bytes());
    assert_eq!(stored.payload_digest(), sha384(prepared.payload().bytes()));
    assert_eq!(
        stored.signed_digest(),
        sha384(&stored.signed_receipt_bytes().expect("signed bytes"))
    );
    assert_eq!(stored.binding(), &binding());
    assert_eq!(stored.remaining_time_ms(), 800);

    let record = issuer
        .storage()
        .volatile_bytes(prepared.path())
        .expect("private immutable record")
        .to_vec();
    let verified = verify_stored_record(&record, &prepared, &ProfileSet::all(), &Sha384)
        .expect("stored record verifies exact bytes");
    assert_eq!(verified, stored);
    assert!(issuer.storage().dir_was_synced(&prepared.path().parent()));

    let replay = issuer
        .issue(
            &mut signer,
            SignRequestId::from_u64(99),
            &prepared,
            recheck_pair(),
        )
        .expect("exact replay");
    assert!(replay.is_replay());
    assert_eq!(replay.stored(), &stored);
    assert_eq!(
        signer.calls, 1,
        "replay must be served before signer dispatch"
    );
}

#[test]
fn replay_syncs_a_visible_record_after_the_first_directory_sync_failed() {
    let mut issuer = issuer();
    let prepared = prepared(&issuer);
    let mut signer = RuntimeKeySigner::new();
    issuer.storage_mut().inject_failure(
        SimStorageOperation::SyncDir,
        pqvcs_server_error::error::StorageFailure::Busy,
    );
    assert_eq!(
        issuer.issue(
            &mut signer,
            SignRequestId::from_u64(12),
            &prepared,
            recheck_pair()
        ),
        Err(PresealError::Storage(
            pqvcs_server_error::error::StorageFailure::Busy
        ))
    );
    issuer
        .storage_mut()
        .clear_failure(SimStorageOperation::SyncDir);
    let replay = issuer
        .issue(
            &mut signer,
            SignRequestId::from_u64(99),
            &prepared,
            recheck_pair(),
        )
        .expect("replay establishes durability");
    assert!(replay.is_replay());
    assert_eq!(signer.calls, 1);
    issuer.storage_mut().crash();
    assert!(issuer.storage().volatile_bytes(prepared.path()).is_some());
}

#[test]
fn failed_record_write_recovers_the_cached_package_without_spending_another_use() {
    let mut issuer = issuer();
    let prepared = prepared(&issuer);
    let mut signer = RuntimeKeySigner::new();
    issuer
        .storage_mut()
        .inject_failure(SimStorageOperation::CreateExclusive, StorageFailure::Busy);
    assert_eq!(
        issuer.issue(
            &mut signer,
            SignRequestId::from_u64(1),
            &prepared,
            recheck_pair()
        ),
        Err(PresealError::Storage(StorageFailure::Busy))
    );
    assert_eq!(signer.calls, 1);
    issuer
        .storage_mut()
        .clear_failure(SimStorageOperation::CreateExclusive);
    let mut storage = issuer.into_storage();
    storage.crash();
    let mut issuer = PresealIssuer::new(storage, Sha384, ProfileSet::all());
    let mut retry = recheck();
    retry.now_ms += 100;
    retry.remaining = Remaining::Count(4);
    let recovered = issuer
        .issue(&mut signer, SignRequestId::from_u64(2), &prepared, || {
            retry.clone()
        })
        .expect("cached completed package is persisted");
    assert!(!recovered.is_replay());
    assert_eq!(recovered.stored().remaining_after(), Remaining::Count(4));
    assert_eq!(recovered.stored().remaining_time_ms(), 800);
    let cached = signer.packages.values().next().expect("completed package");
    assert_eq!(recovered.stored().signature(), cached.signature());
    assert_eq!(signer.calls, 1, "recovery must not call sign_preseal again");
}

#[test]
fn a_new_request_requires_the_reserved_dispatch_time_and_remaining_count() {
    for delayed in [false, true] {
        let mut issuer = issuer();
        let prepared = prepared(&issuer);
        let mut signer = RuntimeKeySigner::new();
        let mut dispatch = recheck();
        let expected = if delayed {
            dispatch.now_ms += 1;
            PresealError::DispatchTimeMismatch
        } else {
            dispatch.remaining = Remaining::Count(4);
            PresealError::RemainingCountMismatch
        };
        assert_eq!(
            issuer.issue(&mut signer, SignRequestId::from_u64(1), &prepared, || {
                dispatch.clone()
            }),
            Err(expected)
        );
        assert_eq!(signer.calls, 0);
        assert!(issuer.storage().volatile_bytes(prepared.path()).is_none());
    }
}

#[test]
fn changed_post_sign_account_is_rejected_before_storage_write() {
    let mut issuer = issuer();
    let prepared = prepared(&issuer);
    let mut signer = RuntimeKeySigner::new();
    assert_eq!(
        issuer.issue(&mut signer, SignRequestId::from_u64(1), &prepared, recheck),
        Err(PresealError::RemainingCountMismatch)
    );
    assert_eq!(signer.calls, 1);
    assert!(issuer.storage().volatile_bytes(prepared.path()).is_none());
}

#[test]
fn strict_profile_and_wrong_component_ids_are_rejected_before_signer_dispatch() {
    let issuer = issuer();
    let mut strict = input();
    strict.header.profile = Profile::Strict;
    strict.header.algorithm = ALG_STRICT.to_vec();
    strict.signer_public_key.truncate(2_592);
    strict.header.key_ids = pqvcs_server_identity::certificate_lifecycle::typed_key_ids(
        ALG_STRICT,
        &strict.signer_public_key,
    )
    .expect("valid Strict Repo key")
    .1;
    assert_eq!(
        issuer.prepare(strict, binding()).unwrap_err(),
        PresealError::SignaturePackageMismatch
    );

    let mut wrong_ids = input();
    wrong_ids.header.key_ids[0][0] ^= 1;
    assert_eq!(
        issuer.prepare(wrong_ids, binding()).unwrap_err(),
        PresealError::SignaturePackageMismatch
    );
}

#[test]
fn expired_reservation_is_rejected_before_signer_dispatch() {
    let mut issuer = issuer();
    let prepared = prepared(&issuer);
    let mut signer = RuntimeKeySigner::new();
    let mut expired = recheck();
    expired.now_ms = binding().not_after_ms;
    assert_eq!(
        issuer.issue(&mut signer, SignRequestId::from_u64(1), &prepared, || {
            expired.clone()
        }),
        Err(PresealError::SignerExpired)
    );
    assert_eq!(signer.calls, 0);
}

#[derive(Default)]
struct UnknownOutcomeSigner {
    request_ids: Vec<SignRequestId>,
}

impl PresealSigner for UnknownOutcomeSigner {
    pqvcs_server_sim_test_support::delivery::delegate_recover_preseal!(none);

    fn sign_preseal(
        &mut self,
        request_id: SignRequestId,
        _payload: &PresealPayload,
    ) -> Result<VerifiedPackage, SignFailure> {
        self.request_ids.push(request_id);
        Err(SignFailure::UnknownOutcome)
    }
}

#[test]
fn uncertain_retry_keeps_the_same_signer_request_id_across_caller_ids() {
    let mut issuer = issuer();
    let prepared = prepared(&issuer);
    let mut signer = UnknownOutcomeSigner::default();
    assert_eq!(
        issuer.issue(
            &mut signer,
            SignRequestId::from_u64(1),
            &prepared,
            recheck_pair()
        ),
        Err(PresealError::Sign(SignFailure::UnknownOutcome))
    );
    assert_eq!(
        issuer.issue(
            &mut signer,
            SignRequestId::from_u64(2),
            &prepared,
            recheck_pair()
        ),
        Err(PresealError::Sign(SignFailure::UnknownOutcome))
    );
    assert_eq!(signer.request_ids, vec![prepared.request_id(); 2]);
}

#[test]
fn a_new_fence_can_issue_the_same_sequence_after_takeover() {
    let mut issuer = issuer();
    let old_prepared = prepared(&issuer);
    let mut signer = RuntimeKeySigner::new();
    issuer
        .issue(
            &mut signer,
            SignRequestId::from_u64(1),
            &old_prepared,
            recheck_pair(),
        )
        .expect("old lease issues");
    let mut new_binding = binding();
    new_binding.fence = FenceToken::new(78);
    let new_prepared = issuer
        .prepare(input(), new_binding)
        .expect("new lease prepares");
    assert_ne!(old_prepared.path(), new_prepared.path());
    issuer
        .issue(
            &mut signer,
            SignRequestId::from_u64(2),
            &new_prepared,
            || PresealRecheck {
                fence: FenceToken::new(78),
                remaining: Remaining::Count(4),
                ..recheck()
            },
        )
        .expect("new lease is not blocked by old record");
}

struct WrongKeySigner;

impl PresealSigner for WrongKeySigner {
    pqvcs_server_sim_test_support::delivery::delegate_recover_preseal!(none);

    fn sign_preseal(
        &mut self,
        request_id: SignRequestId,
        payload: &PresealPayload,
    ) -> Result<VerifiedPackage, SignFailure> {
        VerifiedPackage::new(VerifiedPackageParts {
            request_id,
            purpose: SignPurpose::LandReceipt,
            digest48: payload.digest(),
            key_type: RootKeyType::Composite,
            signature: vec![0x5a; 64],
            verification_key: vec![0x61; 2_689],
            one_time_index: None,
            remaining: Remaining::Count(4),
        })
        .map_err(|_| SignFailure::UnknownOutcome)
    }
}

#[derive(Debug, Clone)]
struct SmallReadFs(SimFs);

impl StorageFs for SmallReadFs {
    fn max_read_bytes(&self) -> usize {
        512
    }

    fn max_object_bytes(&self) -> usize {
        self.0.max_object_bytes()
    }

    fn read_at(
        &mut self,
        path: &StoragePath,
        offset: u64,
        buf: &mut [u8],
    ) -> Result<usize, StorageFailure> {
        assert!(buf.len() <= self.max_read_bytes());
        self.0.read_at(path, offset, buf)
    }

    fn stat(&mut self, path: &StoragePath) -> Result<StorageObjectMetadata, StorageFailure> {
        self.0.stat(path)
    }

    fn create_exclusive(&mut self, path: &StoragePath, bytes: &[u8]) -> Result<(), StorageFailure> {
        self.0.create_exclusive(path, bytes)
    }

    fn publish(
        &mut self,
        path: &StoragePath,
        bytes: &[u8],
        mode: PublishMode,
    ) -> Result<PublishReceipt, StorageFailure> {
        self.0.publish(path, bytes, mode)
    }

    fn sync_dir(&mut self, path: &StoragePath) -> Result<(), StorageFailure> {
        self.0.sync_dir(path)
    }
}

#[test]
fn replay_reads_records_in_chunks_bounded_by_storage_adapter() {
    let mut issuer = PresealIssuer::new(SmallReadFs(SimFs::new()), Sha384, ProfileSet::all());
    let prepared = issuer.prepare(input(), binding()).expect("prepare");
    let mut signer = RuntimeKeySigner::new();
    issuer
        .issue(
            &mut signer,
            SignRequestId::from_u64(1),
            &prepared,
            recheck_pair(),
        )
        .expect("issue");
    let replay = issuer
        .issue(
            &mut signer,
            SignRequestId::from_u64(2),
            &prepared,
            recheck_pair(),
        )
        .expect("bounded read replay");
    assert!(replay.is_replay());
    assert_eq!(signer.calls, 1);
}

#[test]
fn valid_request_metadata_from_a_different_signing_key_is_rejected() {
    let mut issuer = issuer();
    let prepared = prepared(&issuer);
    let mut signer = WrongKeySigner;
    assert_eq!(
        issuer.issue(
            &mut signer,
            SignRequestId::from_u64(1),
            &prepared,
            recheck_pair(),
        ),
        Err(PresealError::SignaturePackageMismatch)
    );
    assert!(issuer.storage().volatile_bytes(prepared.path()).is_none());
}

#[test]
fn stored_record_rejects_an_invalid_remaining_count_even_when_digests_still_match() {
    let (issuer, _signer, prepared, _outcome) = issue_one();
    let mut record = issuer
        .storage()
        .volatile_bytes(prepared.path())
        .expect("stored record")
        .to_vec();
    let valid_transition = [1u64.to_be_bytes(), 4u64.to_be_bytes()].concat();
    let at = record
        .windows(valid_transition.len())
        .position(|window| window == valid_transition)
        .expect("remaining-after field")
        + 8;
    record[at..at + 8].copy_from_slice(&3u64.to_be_bytes());
    assert_eq!(
        verify_stored_record(&record, &prepared, &ProfileSet::all(), &Sha384),
        Err(PresealError::RemainingCountMismatch)
    );
}

#[test]
fn stored_record_rejects_outer_algorithm_mismatch_with_matching_signed_digest() {
    let (issuer, _signer, prepared, outcome) = issue_one();
    let stored = outcome.stored();
    let mut record = issuer
        .storage()
        .volatile_bytes(prepared.path())
        .expect("stored record")
        .to_vec();
    let algorithm = stored.algorithm().to_vec();
    let at = record
        .windows(algorithm.len())
        .rposition(|window| window == algorithm)
        .expect("outer algorithm field");
    let mut changed = algorithm.clone();
    changed[0] ^= 1;
    record[at..at + changed.len()].copy_from_slice(&changed);
    let mut signed = Vec::new();
    for field in [stored.payload(), changed.as_slice(), stored.signature()] {
        signed.extend_from_slice(&(field.len() as u32).to_be_bytes());
        signed.extend_from_slice(field);
    }
    let signed_digest = sha384(&signed);
    let digest_start = record.len() - 48;
    record[digest_start..].copy_from_slice(signed_digest.as_bytes());
    assert_eq!(
        verify_stored_record(&record, &prepared, &ProfileSet::all(), &Sha384),
        Err(PresealError::ReceiptBytesMismatch)
    );
}

#[test]
fn at08_mutant_stale_epoch_return_is_discarded_before_install_or_persistence() {
    let mut issuer = issuer();
    let prepared = prepared(&issuer);
    let mut signer = RuntimeKeySigner::new();
    let mut stale = recheck();
    stale.signer_epoch = stale.signer_epoch.wrapping_add(1);
    let mut snapshots = [recheck(), stale].into_iter();
    assert_eq!(
        issuer.issue(&mut signer, SignRequestId::from_u64(1), &prepared, || {
            snapshots.next().expect("dispatch and return snapshots")
        }),
        Err(PresealError::WrongSignerEpoch)
    );
    assert_eq!(signer.calls, 1);
    assert_eq!(issuer.storage().volatile_bytes(prepared.path()), None);
}

#[test]
fn at09_mutant_stale_fence_or_expired_return_is_discarded_before_persistence() {
    for mutate in [0u8, 1] {
        let mut issuer = issuer();
        let prepared = prepared(&issuer);
        let mut signer = RuntimeKeySigner::new();
        let mut stale = recheck();
        if mutate == 0 {
            stale.fence = FenceToken::new(78);
        } else {
            stale.now_ms = binding().not_after_ms;
        }
        let mut snapshots = [recheck(), stale].into_iter();
        let result = issuer.issue(&mut signer, SignRequestId::from_u64(2), &prepared, || {
            snapshots.next().expect("dispatch and return snapshots")
        });
        if mutate == 0 {
            assert_eq!(result, Err(PresealError::FenceMismatch));
        } else {
            assert_eq!(result, Err(PresealError::StaleReturnedSignature));
        }
        assert_eq!(issuer.storage().volatile_bytes(prepared.path()), None);
    }
}

#[test]
fn at19_mutant_epoch_mutation_bypassing_expiry_returns_wrong_signer_epoch() {
    let (issuer, _signer, prepared, outcome) = issue_one();
    let stored = outcome.stored();
    let mut record = issuer
        .storage()
        .volatile_bytes(prepared.path())
        .expect("record")
        .to_vec();
    let payload = stored.payload();
    let payload_at = record
        .windows(payload.len())
        .position(|window| window == payload)
        .expect("record contains exact payload");
    let epoch_bytes = input().epoch.to_be_bytes();
    let epoch_in_payload = payload
        .windows(8)
        .position(|window| window == epoch_bytes)
        .expect("payload contains epoch");
    let at = payload_at.saturating_add(epoch_in_payload);
    let replacement = input().epoch.wrapping_add(1).to_be_bytes();
    record.splice(at..at.saturating_add(8), replacement);
    assert_eq!(
        verify_stored_record(&record, &prepared, &ProfileSet::all(), &Sha384),
        Err(PresealError::WrongSignerEpoch)
    );
}

#[test]
fn at08_mutant_non_epoch_byte_mutation_is_exact_bytes_mismatch() {
    let (issuer, _signer, prepared, _outcome) = issue_one();
    let mut record = issuer
        .storage()
        .volatile_bytes(prepared.path())
        .expect("record")
        .to_vec();
    let last = record.len().saturating_sub(1);
    if let Some(byte) = record.get_mut(last) {
        *byte ^= 0x80;
    }
    assert_eq!(
        verify_stored_record(&record, &prepared, &ProfileSet::all(), &Sha384),
        Err(PresealError::ReceiptBytesMismatch)
    );
}
