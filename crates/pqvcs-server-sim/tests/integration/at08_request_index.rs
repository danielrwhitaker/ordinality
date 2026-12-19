use std::cell::{Cell, RefCell};
use std::rc::Rc;

use pqvcs_server_core::{
    CasStore, ConflictKind, DomainError, ErrorClass, PublishMode, PublishReceipt, RequestIndex,
    RequestIndexOutcome, RequestIntent, RequestScope, RequestToken, StorageFailure, StorageFs,
    StorageObjectMetadata, StoragePath, TOKEN_PAYLOAD_MISMATCH_HTTP_STATUS,
};
use pqvcs_server_sim::SimStorageFs;

use crate::common::{scope, FoldHasher};
type LinkRaceWinner = (RequestScope, u64, Vec<u8>, Vec<u8>);

/// Shared ownership of one simulated filesystem lets two independent index
/// instances model a restart without copying or inspecting private core state.
#[derive(Debug, Clone, Default)]
struct SharedStorage {
    inner: Rc<RefCell<SimStorageFs>>,
    fail_request_index_sync_once: Rc<Cell<bool>>,
    link_race_winner: Rc<RefCell<Option<LinkRaceWinner>>>,
    in_link_race_hook: Rc<Cell<bool>>,
}

impl SharedStorage {
    fn new() -> Self {
        Self::default()
    }

    fn counts(&self) -> pqvcs_server_sim::SimStorageCounts {
        self.inner.borrow().counts()
    }

    fn fail_request_index_sync_once(&self) {
        self.fail_request_index_sync_once.set(true);
    }

    fn arm_link_race_winner(&self, scope: RequestScope, token: u64, payload: &[u8], signed: &[u8]) {
        *self.link_race_winner.borrow_mut() =
            Some((scope, token, payload.to_vec(), signed.to_vec()));
    }
}

impl StorageFs for SharedStorage {
    fn read_at(
        &mut self,
        path: &StoragePath,
        offset: u64,
        buf: &mut [u8],
    ) -> Result<usize, StorageFailure> {
        self.inner.borrow_mut().read_at(path, offset, buf)
    }

    fn stat(&mut self, path: &StoragePath) -> Result<StorageObjectMetadata, StorageFailure> {
        self.inner.borrow_mut().stat(path)
    }

    fn create_exclusive(&mut self, path: &StoragePath, bytes: &[u8]) -> Result<(), StorageFailure> {
        if path.as_bytes().starts_with(b"request-index/") && !self.in_link_race_hook.get() {
            let winner = self.link_race_winner.borrow_mut().take();
            if let Some((scope, token, payload, signed)) = winner {
                self.in_link_race_hook.set(true);
                let insertion = {
                    let mut winner_index = index(self.clone());
                    winner_index.lookup_or_record(&intent(scope, token, &payload, &signed))
                };
                self.in_link_race_hook.set(false);
                insertion.expect("hooked race winner insertion");
            }
        }
        self.inner.borrow_mut().create_exclusive(path, bytes)
    }

    fn publish(
        &mut self,
        path: &StoragePath,
        bytes: &[u8],
        mode: PublishMode,
    ) -> Result<PublishReceipt, StorageFailure> {
        self.inner.borrow_mut().publish(path, bytes, mode)
    }

    fn sync_dir(&mut self, path: &StoragePath) -> Result<(), StorageFailure> {
        if path.as_bytes() == b"request-index" && self.fail_request_index_sync_once.replace(false) {
            return Err(StorageFailure::Backend(
                pqvcs_server_core::BackendError::new(
                    pqvcs_server_core::BackendErrorKind::Unavailable,
                ),
            ));
        }
        self.inner.borrow_mut().sync_dir(path)
    }
}

fn index(storage: SharedStorage) -> RequestIndex<SharedStorage, FoldHasher> {
    RequestIndex::new(CasStore::new(storage, FoldHasher))
}

fn intent(scope: RequestScope, token: u64, payload: &[u8], signed: &[u8]) -> RequestIntent {
    RequestIntent::new(
        scope,
        RequestToken::from_u64(token),
        payload.to_vec(),
        signed.to_vec(),
    )
    .expect("valid request intent")
}

fn conflict_error() -> DomainError {
    DomainError::Conflict(ConflictKind::TokenPayloadMismatch)
}

// Feature: m4-server-core, Property AT-08/AT-C08: exact idempotent retry returns the same first intent
#[test]
fn at08_positive_exact_retry_and_read_only_lookup_return_same_first_intent() {
    let storage = SharedStorage::new();
    let mut index = index(storage);
    let scope = scope(20);
    let original = intent(
        scope,
        81,
        b"canonical action payload",
        b"payload|signature-A",
    );

    let first = index.lookup_or_record(&original).expect("first insertion");
    assert!(!first.is_replay());
    assert_eq!(first.stored().signed_intent(), b"payload|signature-A");

    let retry = index.lookup_or_record(&original).expect("exact retry");
    assert!(retry.is_replay());
    assert_eq!(retry, RequestIndexOutcome::Existing(first.stored().clone()));
    assert_eq!(retry.stored().signed_intent(), b"payload|signature-A");
    assert_eq!(
        retry.stored().record_digest(),
        first.stored().record_digest()
    );

    let looked_up = index
        .lookup(
            scope,
            RequestToken::from_u64(81),
            b"canonical action payload",
        )
        .expect("read-only exact lookup")
        .expect("stored request");
    assert_eq!(looked_up, *first.stored());
}

// Feature: m4-server-core, Property AT-08/AT-C08: first intent survives restart and signature variants share one key
#[test]
fn at08_c08_positive_restart_and_valid_signature_variant_select_same_key_and_first_bytes() {
    let storage = SharedStorage::new();
    let scope = scope(30);
    let token = RequestToken::from_u64(91);
    let original = intent(
        scope,
        91,
        b"canonical action payload",
        b"canonical action payload|ecdsa-high-S-variant-1",
    );

    let mut first_index = index(storage.clone());
    let first = first_index
        .lookup_or_record(&original)
        .expect("first insertion");
    assert!(!first.is_replay());
    drop(first_index);

    // A valid ECDSA high-S/low-S style variant changes the signed carrier
    // bytes but not the canonical unsigned payload bytes used for equality.
    let variant = intent(
        scope,
        91,
        b"canonical action payload",
        b"canonical action payload|ecdsa-high-S-variant-2",
    );
    let mut restarted = index(storage);
    let replay = restarted
        .lookup_or_record(&variant)
        .expect("variant retry after restart");
    assert!(replay.is_replay());
    assert_eq!(replay.stored().scope(), scope);
    assert_eq!(replay.stored().token(), token);
    assert_eq!(
        replay.stored().payload_digest(),
        first.stored().payload_digest()
    );
    assert_eq!(
        replay.stored().record_digest(),
        first.stored().record_digest()
    );
    assert_eq!(
        replay.stored().signed_intent(),
        b"canonical action payload|ecdsa-high-S-variant-1"
    );

    let looked_up = restarted
        .lookup(scope, token, b"canonical action payload")
        .expect("lookup after restart")
        .expect("stored request");
    assert_eq!(looked_up, *first.stored());
}

// Feature: m4-server-core, Property AT-08/AT-C08: same token with altered payload is 422 conflict and never overwrites
#[test]
fn at08_c08_negative_payload_mutation_is_422_conflict_before_and_after_restart() {
    let storage = SharedStorage::new();
    let scope = scope(40);
    let original = intent(scope, 101, b"payload-v1", b"payload-v1|signature");
    let mut first_index = index(storage.clone());
    first_index
        .lookup_or_record(&original)
        .expect("first insertion");

    let mutated = intent(scope, 101, b"payload-v2", b"payload-v2|signature");
    let error = first_index
        .lookup_or_record(&mutated)
        .expect_err("same token with changed payload must conflict");
    assert_eq!(error, conflict_error());
    assert_eq!(error.class(), ErrorClass::Conflict);
    assert_eq!(error.code(), "ERR_TOKEN_PAYLOAD_MISMATCH");
    assert_eq!(TOKEN_PAYLOAD_MISMATCH_HTTP_STATUS, 422);

    let lookup_error = first_index
        .lookup(scope, RequestToken::from_u64(101), b"payload-v2")
        .expect_err("read-only lookup must not hide the payload conflict");
    assert_eq!(lookup_error, conflict_error());
    drop(first_index);

    let mut restarted = index(storage);
    let restart_error = restarted
        .lookup_or_record(&mutated)
        .expect_err("restart must preserve the conflict");
    assert_eq!(restart_error, conflict_error());

    let original_replay = restarted
        .lookup_or_record(&original)
        .expect("original retry still selects first intent");
    assert!(original_replay.is_replay());
    assert_eq!(
        original_replay.stored().signed_intent(),
        b"payload-v1|signature"
    );
}

// Feature: m4-server-core, Property AT-C08: token uniqueness is scoped, not global
#[test]
fn at08_c08_positive_cross_scope_same_token_is_isolated() {
    let storage = SharedStorage::new();
    let mut index = index(storage);
    let left_scope = scope(50);
    let right_scope = scope(60);
    let left = intent(left_scope, 111, b"same payload", b"left scope signature");
    let right = intent(right_scope, 111, b"same payload", b"right scope signature");

    let left_outcome = index.lookup_or_record(&left).expect("left insertion");
    let right_outcome = index.lookup_or_record(&right).expect("right insertion");
    assert!(!left_outcome.is_replay());
    assert!(!right_outcome.is_replay());
    assert_ne!(
        left_outcome.stored().record_digest(),
        right_outcome.stored().record_digest()
    );
    assert_eq!(
        left_outcome.stored().signed_intent(),
        b"left scope signature"
    );
    assert_eq!(
        right_outcome.stored().signed_intent(),
        b"right scope signature"
    );

    let right_mutated = intent(right_scope, 111, b"changed payload", b"changed signature");
    assert_eq!(
        index.lookup_or_record(&right_mutated),
        Err(conflict_error())
    );

    let left_replay = index
        .lookup_or_record(&left)
        .expect("left scope unaffected");
    assert!(left_replay.is_replay());
    assert_eq!(
        left_replay.stored().signed_intent(),
        b"left scope signature"
    );
}

// Feature: m4-server-core, Property AT-08: lookup compares before mutation and an absent lookup inserts nothing
#[test]
fn at08_positive_absent_lookup_inserts_nothing_and_first_record_wins() {
    let storage = SharedStorage::new();
    let mut index = index(storage);
    let scope = scope(70);
    let token = RequestToken::from_u64(121);

    assert_eq!(
        index
            .lookup(scope, token, b"payload")
            .expect("absent lookup"),
        None
    );
    let first = intent(scope, 121, b"payload", b"first signed intent");
    let second = intent(scope, 121, b"payload", b"second signed intent");
    assert!(!index.lookup_or_record(&first).expect("insert").is_replay());
    let replay = index.lookup_or_record(&second).expect("variant replay");
    assert!(replay.is_replay());
    assert_eq!(replay.stored().signed_intent(), b"first signed intent");
}

// Feature: m4-server-core, Property AT-C08: malformed token width and byte bounds refuse before storage dispatch
#[test]
fn at08_c08_negative_oversized_payload_or_intent_refuses_before_storage_dispatch() {
    let storage = SharedStorage::new();
    let counts_before = storage.counts();
    let mut index = RequestIndex::with_limits(
        CasStore::new(storage.clone(), FoldHasher),
        pqvcs_server_core::RequestIndexLimits::new(4, 4).expect("test limits"),
    );
    let scope = scope(80);

    assert_eq!(
        index.lookup(scope, RequestToken::from_u64(131), b"12345"),
        Err(DomainError::refused(
            pqvcs_server_core::RefusalReason::BoundExceeded
        ))
    );
    let oversized = intent(scope, 131, b"1234", b"12345");
    assert_eq!(
        index.lookup_or_record(&oversized),
        Err(DomainError::refused(
            pqvcs_server_core::RefusalReason::BoundExceeded
        ))
    );
    assert_eq!(storage.counts(), counts_before);
}

// Feature: m4-server-core, Property AT-C08: a crashed link sync fabricates no outcome and exact retry converges
#[test]
fn at08_c08_negative_link_sync_fault_returns_error_and_restart_retry_confirms_first_intent() {
    let storage = SharedStorage::new();
    storage.fail_request_index_sync_once();
    let mut first_index = index(storage.clone());
    let original = intent(scope(90), 141, b"payload", b"first signed intent");
    assert!(matches!(
        first_index.lookup_or_record(&original),
        Err(DomainError::Storage(StorageFailure::Backend(_)))
    ));
    drop(first_index);

    // The link exists but was not confirmed before the simulated restart. The
    // exact retry must not overwrite it or report a fresh insertion; it verifies
    // the same first intent and finishes the parent-directory synchronization.
    let mut restarted = index(storage);
    let retry = restarted
        .lookup_or_record(&original)
        .expect("exact retry converges");
    assert!(retry.is_replay());
    assert_eq!(retry.stored().signed_intent(), b"first signed intent");
}
// Feature: m4-server-core, Property AT-C08: a lost same-payload link race returns the winner without replacement
#[test]
fn at08_c08_positive_signature_variant_link_race_returns_winner_bytes() {
    let storage = SharedStorage::new();
    let scope = scope(95);
    storage.arm_link_race_winner(
        scope,
        151,
        b"raced canonical payload",
        b"winner signature variant",
    );
    let loser = intent(
        scope,
        151,
        b"raced canonical payload",
        b"loser signature variant",
    );
    let mut index = index(storage);

    let outcome = index
        .lookup_or_record(&loser)
        .expect("same-payload race loser reads winner");
    assert!(outcome.is_replay());
    assert_eq!(
        outcome.stored().signed_intent(),
        b"winner signature variant"
    );
}

// Feature: m4-server-core, Property AT-C08: a lost changed-payload link race is 422 and leaves the winner intact
#[test]
fn at08_c08_negative_changed_payload_link_race_conflicts_without_overwrite() {
    let storage = SharedStorage::new();
    let scope = scope(100);
    storage.arm_link_race_winner(scope, 161, b"winning payload", b"winning signed intent");
    let loser = intent(scope, 161, b"changed payload", b"changed signed intent");
    let mut index = index(storage);

    assert_eq!(index.lookup_or_record(&loser), Err(conflict_error()));
    let winner = intent(scope, 161, b"winning payload", b"winner retry carrier");
    let replay = index
        .lookup_or_record(&winner)
        .expect("winner remains selected after conflict");
    assert!(replay.is_replay());
    assert_eq!(replay.stored().signed_intent(), b"winning signed intent");
}
