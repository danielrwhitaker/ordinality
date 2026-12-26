use super::*;
use std::collections::{BTreeMap, BTreeSet};

fn unavailable() -> StorageFailure {
    StorageFailure::Backend(BackendError::new(BackendErrorKind::Unavailable))
}

fn key_parts(parts: &[&[u8]]) -> Vec<u8> {
    let mut out = Vec::new();
    for part in parts {
        put_len_prefixed(&mut out, part);
    }
    out
}

fn object_path(name: &str) -> StoragePath {
    StoragePath::parse(format!("tx/{name}").as_bytes()).expect("valid test path")
}

fn test_intent(operation: &str, request: &str, subject: &str, seed: u8) -> OperationIntent {
    OperationIntent {
        operation: operation.as_bytes().to_vec(),
        request_id: request.as_bytes().to_vec(),
        subject: subject.as_bytes().to_vec(),
        actor: format!("actor-{seed}").into_bytes(),
        request_digest: sha384(&[seed; 8]),
    }
}

fn test_commit(revision: u64, fence: u64, state: &[u8], result: &[u8]) -> CommitInput {
    CommitInput {
        expected_revision: revision,
        expected_fence: FenceToken::new(fence),
        state: state.to_vec(),
        result: result.to_vec(),
        audit: b"audit".to_vec(),
        outbox: vec![b"outbox-1".to_vec()],
        quota: Vec::new(),
        journal_entry: None,
        journal_backfill: Vec::new(),
    }
}

fn test_request(
    operation: &str,
    request: &str,
    subject: &str,
    seed: u8,
    revision: u64,
    fence: u64,
    state: &[u8],
) -> OperationRequest {
    OperationRequest {
        intent: test_intent(operation, request, subject, seed),
        objects: Vec::new(),
        commit: test_commit(revision, fence, state, b"result"),
    }
}

#[derive(Default)]
struct MemoryStore {
    next_fence: u64,
    objects: BTreeMap<Vec<u8>, (Vec<u8>, u64, u64)>,
    intents: BTreeMap<Vec<u8>, MemoryIntent>,
    subjects: BTreeMap<Vec<u8>, Vec<u8>>,
    states: BTreeMap<Vec<u8>, (u64, u64, Vec<u8>)>,
    journal: BTreeMap<(Vec<u8>, u64), Vec<u8>>,
    quota: BTreeMap<Vec<u8>, u64>,
    audit: Vec<Vec<u8>>,
    outbox: Vec<Vec<u8>>,
    fail_after_commit: bool,
}

struct MemoryIntent {
    intent: OperationIntent,
    reservation_fence: u64,
    receipt: Option<FencedCommitReceipt>,
}

impl MemoryStore {
    fn allocate_fence(&mut self) -> u64 {
        self.next_fence += 1;
        self.next_fence
    }

    fn intent_key(operation: &[u8], request_id: &[u8]) -> Vec<u8> {
        key_parts(&[operation, request_id])
    }

    fn subject_key(operation: &[u8], subject: &[u8]) -> Vec<u8> {
        key_parts(&[operation, subject])
    }

    fn quota_key(subject: &[u8], resource: &[u8]) -> Vec<u8> {
        key_parts(&[subject, resource])
    }

    fn check_preconditions(
        &self,
        subject: &[u8],
        commit: &CommitInput,
    ) -> Result<Vec<QuotaApplication>, StorageFailure> {
        let current = self.states.get(subject);
        let actual_revision = current.map_or(0, |row| row.0);
        let actual_fence = current.map_or(0, |row| row.1);
        if actual_revision != commit.expected_revision {
            return Err(StorageFailure::GenerationMismatch {
                expected: commit.expected_revision,
                actual: actual_revision,
            });
        }
        if actual_fence != commit.expected_fence.get() {
            return Err(StorageFailure::FenceMismatch {
                expected: commit.expected_fence.get(),
                actual: actual_fence,
            });
        }
        let mut ordered_quota = commit.quota.clone();
        ordered_quota.sort_by(|left, right| left.resource.cmp(&right.resource));
        let mut applications = Vec::with_capacity(ordered_quota.len());
        for charge in ordered_quota {
            let before = self.quota_used(subject, &charge.resource);
            let after = before
                .checked_add(charge.amount)
                .ok_or(StorageFailure::BoundsExceeded)?;
            if after > charge.limit {
                return Err(storage_quota_exceeded());
            }
            applications.push(QuotaApplication {
                resource: charge.resource,
                amount: charge.amount,
                limit: charge.limit,
                before,
                after,
            });
        }
        Ok(applications)
    }

    fn audit_len(&self) -> usize {
        self.audit.len()
    }

    fn quota_used(&self, subject: &[u8], resource: &[u8]) -> u64 {
        self.quota
            .get(&Self::quota_key(subject, resource))
            .copied()
            .unwrap_or(0)
    }
}

impl FencedTransactionStore for MemoryStore {
    fn resolve_operation(
        &mut self,
        operation: &[u8],
        request_id: &[u8],
    ) -> Result<FencedResolution, StorageFailure> {
        let Some(row) = self.intents.get(&Self::intent_key(operation, request_id)) else {
            return Ok(FencedResolution::Absent);
        };
        Ok(if let Some(receipt) = &row.receipt {
            FencedResolution::Committed {
                intent: row.intent.clone(),
                receipt: Box::new(receipt.clone()),
            }
        } else {
            FencedResolution::Pending {
                intent: row.intent.clone(),
                reservation_fence: row.reservation_fence,
            }
        })
    }

    fn reserve_operation(
        &mut self,
        intent: &OperationIntent,
        commit: &CommitInput,
    ) -> Result<(), StorageFailure> {
        validate_intent_store(intent)?;
        validate_commit_store(commit)?;
        let key = Self::intent_key(&intent.operation, &intent.request_id);
        if let Some(existing) = self.intents.get(&key) {
            if existing.intent != *intent {
                return Err(StorageFailure::AlreadyExists);
            }
            return if existing.receipt.is_some() {
                Ok(())
            } else {
                self.check_preconditions(&intent.subject, commit)
                    .map(|_| ())
            };
        }
        let subject_key = Self::subject_key(&intent.operation, &intent.subject);
        if self.subjects.contains_key(&subject_key) {
            return Err(StorageFailure::AlreadyExists);
        }
        self.check_preconditions(&intent.subject, commit)?;
        let reservation_fence = self.allocate_fence();
        self.subjects.insert(subject_key, key.clone());
        self.intents.insert(
            key,
            MemoryIntent {
                intent: intent.clone(),
                reservation_fence,
                receipt: None,
            },
        );
        Ok(())
    }

    fn write_no_replace(
        &mut self,
        path: &StoragePath,
        bytes: &[u8],
    ) -> Result<ImmutableWriteReceipt, StorageFailure> {
        let key = path.as_bytes().to_vec();
        if let Some((stored, generation, fence)) = self.objects.get(&key) {
            if stored != bytes {
                return Err(StorageFailure::AlreadyExists);
            }
            return Ok(ImmutableWriteReceipt {
                digest: sha384(bytes),
                generation: *generation,
                fence: FenceToken::new(*fence),
                existed: true,
            });
        }
        let fence = self.allocate_fence();
        self.objects.insert(key, (bytes.to_vec(), 0, fence));
        Ok(ImmutableWriteReceipt {
            digest: sha384(bytes),
            generation: 0,
            fence: FenceToken::new(fence),
            existed: false,
        })
    }

    fn delete_no_replace(
        &mut self,
        path: &StoragePath,
        generation: u64,
        fence: FenceToken,
    ) -> Result<(), StorageFailure> {
        let key = path.as_bytes().to_vec();
        let Some((_, actual_generation, actual_fence)) = self.objects.get(&key) else {
            return Err(StorageFailure::NotFound);
        };
        if *actual_generation != generation {
            return Err(StorageFailure::GenerationMismatch {
                expected: generation,
                actual: *actual_generation,
            });
        }
        if *actual_fence != fence.get() {
            return Err(StorageFailure::FenceMismatch {
                expected: fence.get(),
                actual: *actual_fence,
            });
        }
        self.objects.remove(&key);
        Ok(())
    }

    fn commit_operation(
        &mut self,
        intent: &OperationIntent,
        objects: &[ImmutableObject],
        commit: &CommitInput,
    ) -> Result<FencedCommitReceipt, StorageFailure> {
        validate_intent_store(intent)?;
        validate_commit_store(commit)?;
        validate_objects_store(objects, MAX_RECORD_BYTES)?;
        let key = Self::intent_key(&intent.operation, &intent.request_id);
        let Some(row) = self.intents.get(&key) else {
            return Err(StorageFailure::NotFound);
        };
        if row.intent != *intent || row.receipt.is_some() {
            return Err(StorageFailure::AlreadyExists);
        }
        for object in objects {
            let Some((stored, _, _)) = self.objects.get(&object.path.as_bytes()) else {
                return Err(StorageFailure::NotFound);
            };
            if stored != &object.bytes {
                return Err(CORRUPT);
            }
        }
        let applications = self.check_preconditions(&intent.subject, commit)?;

        let fence = self.allocate_fence();
        let revision = commit
            .expected_revision
            .checked_add(1)
            .ok_or(StorageFailure::BoundsExceeded)?;
        let receipt = receipt_for(
            intent,
            objects,
            revision,
            FenceToken::new(fence),
            commit,
            &applications,
        );
        for application in &applications {
            self.quota.insert(
                Self::quota_key(&intent.subject, &application.resource),
                application.after,
            );
        }
        self.states.insert(
            intent.subject.clone(),
            (revision, fence, commit.state.clone()),
        );
        for (idx, legacy_entry) in commit.journal_backfill.iter().enumerate() {
            self.journal.insert(
                (intent.subject.clone(), (idx as u64) + 1),
                legacy_entry.clone(),
            );
        }
        if let Some(entry) = &commit.journal_entry {
            self.journal
                .insert((intent.subject.clone(), revision), entry.clone());
        }
        self.audit.push(commit.audit.clone());
        self.outbox.extend(commit.outbox.clone());
        self.subjects
            .remove(&Self::subject_key(&intent.operation, &intent.subject));
        self.intents.get_mut(&key).expect("intent checked").receipt = Some(receipt.clone());
        if self.fail_after_commit {
            self.fail_after_commit = false;
            return Err(unavailable());
        }
        Ok(receipt)
    }

    fn abort_pending_operation(
        &mut self,
        operation: &[u8],
        request_id: &[u8],
        reservation_fence: u64,
    ) -> Result<(), StorageFailure> {
        let key = Self::intent_key(operation, request_id);
        let should_remove = self
            .intents
            .get(&key)
            .is_some_and(|row| row.receipt.is_none() && row.reservation_fence == reservation_fence);
        if should_remove && let Some(removed) = self.intents.remove(&key) {
            self.subjects.remove(&Self::subject_key(
                &removed.intent.operation,
                &removed.intent.subject,
            ));
        }
        Ok(())
    }
}

#[derive(Default)]
struct MemoryCoverage {
    cover_all: bool,
    covered: BTreeSet<[u8; 48]>,
}

impl TransactionCoverage for MemoryCoverage {
    fn covers_commit(&mut self, commit: &FencedCommitReceipt) -> Result<bool, StorageFailure> {
        Ok(self.cover_all || self.covered.contains(&commit.effect_digest))
    }
}

fn coordinator() -> TransactionCoordinator<MemoryStore, MemoryCoverage> {
    TransactionCoordinator::new(
        MemoryStore::default(),
        MemoryCoverage {
            cover_all: true,
            covered: BTreeSet::new(),
        },
    )
}

#[test]
fn m8_transaction_commits_rereads_coverage_and_exact_retry_is_inert() {
    let mut coordinator = coordinator();
    let mut request = test_request("publish", "request-1", "subject", 1, 0, 0, b"state-1");
    request.objects.push(ImmutableObject {
        path: object_path("immutable"),
        bytes: b"immutable-bytes".to_vec(),
    });
    request.commit.quota.push(QuotaCharge {
        resource: b"objects".to_vec(),
        amount: 1,
        limit: 2,
    });
    let first = coordinator
        .execute(request.clone())
        .expect("covered first commit");
    assert_eq!(first.disposition, TransactionDisposition::Accepted);
    assert_eq!(first.receipt.revision, 1);
    assert_eq!(first.receipt.result, b"result");

    let retry = coordinator.execute(request).expect("exact covered retry");
    assert_eq!(retry.disposition, TransactionDisposition::InertRetry);
    assert_eq!(retry.receipt, first.receipt);
    let (store, _) = coordinator.into_parts();
    assert_eq!(store.audit_len(), 1, "retry does not repeat audit");
    assert_eq!(store.outbox.len(), 1, "retry does not repeat outbox");
    assert_eq!(store.quota_used(b"subject", b"objects"), 1);
}

#[test]
fn m8_transaction_collision_changed_intent_and_pending_subject_are_refused() {
    let mut coordinator = coordinator();
    let pending = test_intent("publish", "collision", "subject", 2);
    {
        let (store, _) = coordinator_mut_parts(&mut coordinator);
        store
            .reserve_operation(&pending, &test_commit(0, 0, b"state", b"result"))
            .expect("seed pending reservation");
    }

    let mut changed = test_request("publish", "collision", "subject", 3, 0, 0, b"changed");
    changed.commit.state = b"changed".to_vec();
    assert_eq!(
        coordinator.execute(changed),
        Err(TransactionFailure::Conflict(
            "pending reservation identity changed"
        ))
    );

    let duplicate_subject = test_request("publish", "new-request", "subject", 4, 0, 0, b"new");
    assert_eq!(
        coordinator.execute(duplicate_subject),
        Err(TransactionFailure::Conflict("durable coordinates changed"))
    );

    let exact = test_request("publish", "collision", "subject", 2, 0, 0, b"state");
    let completed = coordinator
        .execute(exact)
        .expect("exact pending intent resumes");
    assert_eq!(completed.disposition, TransactionDisposition::Accepted);
}

#[test]
fn m8_transaction_contention_cas_loser_does_not_overwrite_winner() {
    let mut coordinator = coordinator();
    let establish = test_request("publish", "establish", "subject", 5, 0, 0, b"base");
    let established = coordinator.execute(establish).expect("base commit");
    assert_eq!(established.receipt.revision, 1);

    let base_fence = established.receipt.fence.get();
    let winner_input = test_request("publish", "winner", "subject", 6, 1, base_fence, b"winner");
    let loser_input = test_request("publish", "loser", "subject", 7, 1, base_fence, b"loser");
    let winner = coordinator.execute(winner_input).expect("winner commits");
    assert_eq!(winner.receipt.revision, 2);
    assert_eq!(
        coordinator.execute(loser_input),
        Err(TransactionFailure::Conflict("durable coordinates changed"))
    );
    let (store, _) = coordinator.into_parts();
    assert_eq!(store.states[b"subject".as_slice()].2, b"winner".to_vec());
    assert_eq!(store.audit_len(), 2, "losing CAS wrote no audit row");
}

#[test]
fn m8_transaction_stale_delete_cannot_remove_winner_object() {
    let mut coordinator = coordinator();
    let path = object_path("delete-race");
    {
        let (store, _) = coordinator_mut_parts(&mut coordinator);
        let first = store
            .write_no_replace(&path, b"old")
            .expect("initial write");
        store
            .delete_no_replace(&path, first.generation, first.fence)
            .expect("exact delete");
        let winner = store
            .write_no_replace(&path, b"winner")
            .expect("winner write");
        assert_eq!(
            store.delete_no_replace(&path, first.generation, first.fence),
            Err(StorageFailure::FenceMismatch {
                expected: first.fence.get(),
                actual: winner.fence.get(),
            })
        );
        assert!(store.objects.contains_key(&path.as_bytes().to_vec()));
    }
}

#[test]
fn m8_transaction_crash_after_commit_is_indeterminate_and_recovers_once() {
    let mut coordinator = coordinator();
    let request = test_request("publish", "crash", "subject", 8, 0, 0, b"crash-state");
    {
        let (store, _) = coordinator_mut_parts(&mut coordinator);
        store.fail_after_commit = true;
    }
    assert_eq!(
        coordinator.execute(request.clone()),
        Err(TransactionFailure::Indeterminate)
    );
    let retry = coordinator.execute(request).expect("covered exact retry");
    assert_eq!(retry.disposition, TransactionDisposition::InertRetry);
    let (store, _) = coordinator.into_parts();
    assert_eq!(
        store.audit_len(),
        1,
        "uncertain response did not duplicate effect"
    );
    assert_eq!(store.outbox.len(), 1);
}

#[test]
fn m8_transaction_missing_coverage_withholds_ack_then_reconciles() {
    let mut coordinator = TransactionCoordinator::new(
        MemoryStore::default(),
        MemoryCoverage {
            cover_all: false,
            covered: BTreeSet::new(),
        },
    );
    let request = test_request("publish", "coverage", "subject", 9, 0, 0, b"covered-state");
    assert_eq!(
        coordinator.execute(request.clone()),
        Err(TransactionFailure::Indeterminate)
    );
    let effect = {
        let (store, _) = coordinator_mut_parts(&mut coordinator);
        store
            .intents
            .values()
            .next()
            .and_then(|row| row.receipt.clone())
            .expect("commit durable before coverage")
            .effect_digest
    };
    {
        let (_, coverage) = coordinator_mut_parts(&mut coordinator);
        coverage.covered.insert(effect);
    }
    let retry = coordinator
        .execute(request)
        .expect("coverage reconciles retry");
    assert_eq!(retry.disposition, TransactionDisposition::InertRetry);
}

#[test]
fn m8_transaction_quota_edge_exact_retry_is_free_and_one_over_rolls_back() {
    let mut coordinator = coordinator();
    let mut first_request = test_request("publish", "quota-first", "subject", 10, 0, 0, b"q1");
    first_request.commit.quota = vec![QuotaCharge {
        resource: b"bytes".to_vec(),
        amount: 7,
        limit: 10,
    }];
    let first = coordinator
        .execute(first_request.clone())
        .expect("first quota commit");
    coordinator
        .execute(first_request)
        .expect("exact retry resolves before quota");
    let first_fence = first.receipt.fence.get();

    let mut over = test_request(
        "publish",
        "quota-over",
        "subject",
        11,
        1,
        first_fence,
        b"over",
    );
    over.commit.quota = vec![QuotaCharge {
        resource: b"bytes".to_vec(),
        amount: 4,
        limit: 10,
    }];
    over.objects.push(ImmutableObject {
        path: object_path("over-limit"),
        bytes: b"must-not-stage".to_vec(),
    });
    assert_eq!(
        coordinator.execute(over),
        Err(TransactionFailure::QuotaExceeded)
    );

    let mut edge = test_request(
        "publish",
        "quota-edge",
        "subject",
        12,
        1,
        first_fence,
        b"edge",
    );
    edge.commit.quota = vec![QuotaCharge {
        resource: b"bytes".to_vec(),
        amount: 3,
        limit: 10,
    }];
    coordinator.execute(edge).expect("exact limit is allowed");
    let (store, _) = coordinator.into_parts();
    assert_eq!(store.quota_used(b"subject", b"bytes"), 10);
    assert_eq!(store.audit_len(), 2, "over-limit operation wrote no audit");
    assert!(!store
        .objects
        .contains_key(&object_path("over-limit").as_bytes()));
    assert_eq!(store.states[b"subject".as_slice()].2, b"edge".to_vec());
}

#[test]
fn m8_transaction_no_replace_collision_compares_exact_bytes() {
    let mut store = MemoryStore::default();
    let path = object_path("bytes");
    let first = store
        .write_no_replace(&path, b"same")
        .expect("first object");
    let exact = store
        .write_no_replace(&path, b"same")
        .expect("exact bytes are an idempotent collision");
    assert!(exact.existed);
    assert_eq!(exact.fence, first.fence);
    assert_eq!(
        store.write_no_replace(&path, b"different"),
        Err(StorageFailure::AlreadyExists)
    );
    assert_eq!(store.objects[&path.as_bytes()].0, b"same".to_vec());
}

#[test]
fn m8_transaction_abort_pending_is_fenced_and_unblocks_subject() {
    let mut coordinator = coordinator();
    let abandoned = test_intent("publish", "abandoned", "subject", 20);
    let reservation_fence = {
        let (store, _) = coordinator_mut_parts(&mut coordinator);
        store
            .reserve_operation(&abandoned, &test_commit(0, 0, b"state", b"result"))
            .expect("seed pending reservation");
        match store
            .resolve_operation(b"publish", b"abandoned")
            .expect("resolve pending")
        {
            FencedResolution::Pending {
                reservation_fence, ..
            } => reservation_fence,
            other => panic!("expected pending reservation, got {other:?}"),
        }
    };

    let next = test_request("publish", "next-request", "subject", 21, 0, 0, b"next");
    assert_eq!(
        coordinator.execute(next.clone()),
        Err(TransactionFailure::Conflict("durable coordinates changed"))
    );

    coordinator
        .abort_pending_operation(b"publish", b"abandoned", reservation_fence + 99)
        .expect("wrong fence abort is inert");
    assert_eq!(
        coordinator.execute(next.clone()),
        Err(TransactionFailure::Conflict("durable coordinates changed"))
    );

    coordinator
        .abort_pending_operation(b"publish", b"abandoned", reservation_fence)
        .expect("matching fence releases pending reservation");
    let committed = coordinator
        .execute(next.clone())
        .expect("new request on same subject succeeds after abort");
    assert_eq!(committed.disposition, TransactionDisposition::Accepted);
    assert_eq!(committed.receipt.revision, 1);

    coordinator
        .abort_pending_operation(b"publish", b"next-request", committed.receipt.fence.get())
        .expect("abort never deletes committed receipt");
    let retry = coordinator
        .execute(next)
        .expect("committed receipt remains intact");
    assert_eq!(retry.disposition, TransactionDisposition::InertRetry);
}

#[test]
fn m8_transaction_schema_partitions_pending_subject_quota_and_effect_rows() {
    assert!(TRANSACTION_SCHEMA_SQL.contains("tx_intents"));
    assert!(TRANSACTION_SCHEMA_SQL.contains("PRIMARY KEY(scope_key,operation,request_id)"));
    assert!(TRANSACTION_SCHEMA_SQL.contains("WHERE status=0"));
    assert!(TRANSACTION_SCHEMA_SQL.contains("tx_quota"));
    assert!(TRANSACTION_SCHEMA_SQL.contains("effect_digest"));
    assert!(TRANSACTION_SCHEMA_SQL.contains("reservation_fence"));
    assert!(TRANSACTION_SCHEMA_SQL.contains("reserved_at"));
}

#[test]
fn m8_transaction_journal_entry_persists_atomically_and_binds_effect_digest() {
    let mut coordinator = coordinator();
    let mut req_without = test_request("enroll", "req-plain", "subject-a", 1, 0, 0, b"head-1");
    let mut req_with = test_request("enroll", "req-journal", "subject-b", 1, 0, 0, b"head-1");
    req_with.commit.journal_entry = Some(b"event-1".to_vec());

    let plain = coordinator.execute(req_without.clone()).unwrap();
    let journaled = coordinator.execute(req_with.clone()).unwrap();
    assert_eq!(plain.receipt.state_digest, journaled.receipt.state_digest);
    assert_ne!(
        plain.receipt.effect_digest, journaled.receipt.effect_digest,
        "journal_entry must cryptographically bind into effect_digest"
    );

    let (store, _) = coordinator_mut_parts(&mut coordinator);
    assert_eq!(
        store.journal.get(&(b"subject-b".to_vec(), 1)),
        Some(&b"event-1".to_vec())
    );
    assert!(!store.journal.contains_key(&(b"subject-a".to_vec(), 1)));

    // Empty journal entry is rejected before touching the store.
    req_without.intent.request_id = b"req-empty-journal".to_vec();
    req_without.commit.expected_revision = 1;
    req_without.commit.expected_fence = plain.receipt.fence;
    req_without.commit.journal_entry = Some(Vec::new());
    assert_eq!(
        coordinator.execute(req_without),
        Err(TransactionFailure::InvalidInput("journal entry boundary"))
    );

    // Backfill without journal_entry is rejected.
    let mut req_bad_backfill = test_request(
        "enroll",
        "req-bad-backfill",
        "subject-b",
        2,
        1,
        1,
        b"head-2",
    );
    req_bad_backfill.commit.journal_backfill = vec![b"legacy".to_vec()];
    assert_eq!(
        coordinator.execute(req_bad_backfill),
        Err(TransactionFailure::InvalidInput(
            "journal backfill requires journal entry"
        ))
    );
}

fn coordinator_mut_parts(
    coordinator: &mut TransactionCoordinator<MemoryStore, MemoryCoverage>,
) -> (&mut MemoryStore, &mut MemoryCoverage) {
    // Tests need to seed coverage and crash points without weakening the
    // production API. This helper uses the privacy of the child test module.
    (&mut coordinator.store, &mut coordinator.coverage)
}
