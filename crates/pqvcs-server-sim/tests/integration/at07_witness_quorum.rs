//! Task 4.2 witness quorum. Feature: m4-server-core, AT-07 / AT-18,
//! requirements 7.2 / 7.3.

use aws_lc_rs::digest;
use pqvcs_server_error::error::StorageFailure;
use pqvcs_server_foundation::storage::StoragePath;
use pqvcs_server_foundation::storage::{
    FenceToken, PublishMode, PublishReceipt, StorageFs, StorageObjectMetadata,
};
use pqvcs_server_identity::checkpoint_v2::{self, CheckpointKind};
use pqvcs_server_identity::identity_replay::KeyIdDerivation;
use pqvcs_server_proofs::floor_custody::FloorStorageFs;
use pqvcs_server_proofs::note_time::{parse_publication_note, NoteSignatureVerifier};
use pqvcs_server_proofs::publication_pair::PublicationPins;
use pqvcs_server_proofs::witness_quorum::{
    WitnessQuorumError, WitnessQuorumOutcome, WitnessQuorumPins, WitnessQuorumPublisher,
    WitnessQuorumVerifiers,
};
use pqvcs_server_sim::{SimFs, SimStorageOperation};
use pqvcs_wire::signer_roster::Roster;
use std::cell::Cell;

use pqvcs_server_sim_test_support::encoding::{base64_encode, sha384_array};
use pqvcs_server_sim_test_support::publication::{
    quorum_input as input, quorum_paths, witness_payload,
};
use pqvcs_server_sim_test_support::{b, RingNativeHasher as Hasher};

fn publication_pins() -> PublicationPins {
    pqvcs_server_sim_test_support::publication::publication_pins(
        DOMAIN,
        IDENTITY_LOG,
        JOURNAL_LOG,
        ORIGIN,
    )
}

fn roster() -> Roster {
    pqvcs_server_sim_test_support::publication::roster(PUBLICATION_LOG, ORIGIN)
}

fn quorum_pins() -> WitnessQuorumPins {
    pqvcs_server_sim_test_support::publication::quorum_pins(publication_pins(), roster(), PUBLISHER)
}

fn fixture() -> Fixture {
    pqvcs_server_sim_test_support::publication::witness_fixture(
        DOMAIN,
        ORIGIN,
        IDENTITY_LOG,
        JOURNAL_LOG,
    )
}

fn verifiers<'a>(notes: &'a Notes) -> WitnessQuorumVerifiers<'a> {
    pqvcs_server_sim_test_support::publication::verifiers(
        notes,
        &StrictSignatures,
        &Hasher,
        &TestKeys,
    )
}
const DOMAIN: [u8; 16] = [0xd0; 16];
const IDENTITY_LOG: [u8; 16] = [0x11; 16];
const JOURNAL_LOG: [u8; 16] = [0x33; 16];
const PUBLICATION_LOG: [u8; 16] = [0x77; 16];
const ORIGIN: &[u8] = b"authority.example/private-c2sp";
const ALG_STRICT: &[u8] = b"ML-DSA-87";
const PUBLISHER: &[u8] = b"pub+zzzz";
const OP1_A: &[u8] = b"n1+aaaa";
const OP1_B: &[u8] = b"n1+bbbb";
const OP2: &[u8] = b"n2+cccc";
const OP3: &[u8] = b"n3+dddd";

fn sha384(bytes: &[u8]) -> Vec<u8> {
    digest::digest(&digest::SHA384, bytes).as_ref().to_vec()
}

fn path(text: &str) -> StoragePath {
    StoragePath::parse(text.as_bytes()).expect("valid test path")
}

#[derive(Debug)]
struct TestKeys;
impl KeyIdDerivation for TestKeys {
    fn key_id(&self, algorithm: &[u8], public: &[u8]) -> Option<[u8; 48]> {
        (algorithm == ALG_STRICT).then(|| sha384_array(&[b(algorithm), b(public)].concat()))
    }
}

#[derive(Debug)]
struct Notes(Vec<Vec<u8>>);
impl NoteSignatureVerifier for Notes {
    fn verify_note_signers(&self, _note_text: &[u8], _signed_note: &[u8]) -> Option<Vec<Vec<u8>>> {
        Some(self.0.clone())
    }
}

use pqvcs_server_sim_test_support::publication::StrictSignatures;

fn quorum_publisher(fs: &mut SimFs) -> WitnessQuorumPublisher<&mut SimFs> {
    WitnessQuorumPublisher::new(fs, quorum_paths(), quorum_pins()).expect("valid quorum publisher")
}

use pqvcs_server_sim_test_support::publication::WitnessFixture as Fixture;

fn signed_note(size: u64, root: &[u8]) -> Vec<u8> {
    let mut out = ORIGIN.to_vec();
    out.extend_from_slice(b"\n");
    out.extend_from_slice(size.to_string().as_bytes());
    out.extend_from_slice(b"\n");
    out.extend_from_slice(&base64_encode(root));
    out.extend_from_slice(
        b"\n\n\xE2\x80\x94 pub MTIzNA==\n\xE2\x80\x94 op1 MTIzNA==\n\xE2\x80\x94 op2 MTIzNA==\n",
    );
    out
}

fn note_keys() -> Notes {
    Notes(vec![
        PUBLISHER.to_vec(),
        OP1_A.to_vec(),
        OP1_B.to_vec(),
        OP2.to_vec(),
        OP3.to_vec(),
    ])
}

fn strict_items(fixture: &Fixture, note: &[u8]) -> Vec<Vec<u8>> {
    let parsed = parse_publication_note(note, 0).expect("note parses");
    let note_digest = sha384(&parsed.note_text);
    let pins = publication_pins();
    let mut out = Vec::new();
    for (payload, pin) in [
        (&fixture.anchor, &pins.identity),
        (&fixture.dependent, &pins.dependent),
    ] {
        let checkpoint = checkpoint_v2::decode(payload, &pins.profiles, pin).expect("checkpoint");
        let payload_id = sha384(payload);
        for operator in [1u8, 2, 3] {
            let statement = witness_payload(&checkpoint, &payload_id, operator, &note_digest);
            out.push([b(&statement), b(ALG_STRICT), b(b"ok")].concat());
        }
    }
    out
}

#[test]
fn at07_positive_requires_component_keys_and_persists_exact_response_before_reply() {
    let mut fixture = fixture();
    let note = signed_note(fixture.head.tree_size, &fixture.head.tree_root);
    let strict = strict_items(&fixture, &note);
    let strict_refs: Vec<&[u8]> = strict.iter().map(Vec::as_slice).collect();
    let outcome = {
        let notes = note_keys();
        let mut publisher = quorum_publisher(&mut fixture.fs);
        publisher
            .publish_signed_note(
                input(
                    &fixture.head,
                    &fixture.anchor,
                    &fixture.dependent,
                    &note,
                    &strict_refs,
                ),
                verifiers(&notes),
            )
            .expect("qualified witness quorum")
    };
    let WitnessQuorumOutcome::Published(report) = outcome else {
        panic!("fresh quorum must publish")
    };
    assert_eq!(report.required_operators, 3);
    assert_eq!(report.operators.len(), 3);
    assert!(report.operators.contains(&[1; 16]));
    assert_eq!(report.strict_heads.len(), 2);
    assert!(report
        .strict_heads
        .iter()
        .all(|head| head.operators.len() == 3));
    assert_eq!(report.response.signed_note, note);
    assert_eq!(report.response.strict_items, strict);

    let paths = quorum_paths();
    let note_path = paths.note_path(fixture.head.tree_size).expect("note path");
    let strict_path = paths
        .strict_path(fixture.head.tree_size)
        .expect("strict path");
    assert_eq!(
        fixture.fs.durable_bytes(&note_path),
        Some(report.response.signed_note.clone())
    );
    assert!(fixture.fs.durable_bytes(&strict_path).is_some());
    assert!(fixture.fs.durable_bytes(paths.state()).is_some());
    assert!(fixture.fs.dir_was_synced(&path("pub")));
}

#[test]
fn at18_partial_dual_component_key_is_quorum_refusal_and_state_is_unchanged() {
    let mut fixture = fixture();
    let note = signed_note(fixture.head.tree_size, &fixture.head.tree_root);
    let strict = strict_items(&fixture, &note);
    let strict_refs: Vec<&[u8]> = strict.iter().map(Vec::as_slice).collect();
    let notes = Notes(vec![
        PUBLISHER.to_vec(),
        OP1_A.to_vec(),
        OP2.to_vec(),
        OP3.to_vec(),
    ]);
    let error = {
        let mut publisher = quorum_publisher(&mut fixture.fs);
        publisher
            .publish_signed_note(
                input(
                    &fixture.head,
                    &fixture.anchor,
                    &fixture.dependent,
                    &note,
                    &strict_refs,
                ),
                verifiers(&notes),
            )
            .expect_err("partial composite operator")
    };
    assert_eq!(
        error,
        WitnessQuorumError::QuorumNotMet {
            required: 3,
            seen: 2
        }
    );
    let paths = quorum_paths();
    assert!(fixture.fs.volatile_bytes(paths.state()).is_none());
    assert!(fixture
        .fs
        .volatile_bytes(&paths.note_path(fixture.head.tree_size).expect("path"))
        .is_none());
}

#[test]
fn at18_strict_policy_without_qualified_strict_evidence_refuses_before_state() {
    let mut fixture = fixture();
    let note = signed_note(fixture.head.tree_size, &fixture.head.tree_root);
    let notes = note_keys();
    let error = {
        let mut publisher = quorum_publisher(&mut fixture.fs);
        publisher
            .publish_signed_note(
                input(
                    &fixture.head,
                    &fixture.anchor,
                    &fixture.dependent,
                    &note,
                    &[],
                ),
                verifiers(&notes),
            )
            .expect_err("strict evidence is mandatory")
    };
    assert_eq!(error, WitnessQuorumError::StrictRequired("missing"));
    assert!(fixture.fs.volatile_bytes(quorum_paths().state()).is_none());
}

#[test]
fn at18_unknown_signer_and_wrong_strict_head_are_exact_refusals() {
    let mut fixture = fixture();
    let note = signed_note(fixture.head.tree_size, &fixture.head.tree_root);
    let strict = strict_items(&fixture, &note);
    let strict_refs: Vec<&[u8]> = strict.iter().map(Vec::as_slice).collect();
    let notes = Notes(vec![
        PUBLISHER.to_vec(),
        OP1_A.to_vec(),
        OP1_B.to_vec(),
        OP2.to_vec(),
        b"n9+unknown".to_vec(),
    ]);
    let error = {
        let mut publisher = quorum_publisher(&mut fixture.fs);
        publisher
            .publish_signed_note(
                input(
                    &fixture.head,
                    &fixture.anchor,
                    &fixture.dependent,
                    &note,
                    &strict_refs,
                ),
                verifiers(&notes),
            )
            .expect_err("unknown signer")
    };
    assert_eq!(error, WitnessQuorumError::UnknownSigner);

    let notes = note_keys();
    let wrong = [strict[0].clone()];
    let wrong_refs: Vec<&[u8]> = wrong.iter().map(Vec::as_slice).collect();
    let error = {
        let mut publisher = quorum_publisher(&mut fixture.fs);
        publisher
            .publish_signed_note(
                input(
                    &fixture.head,
                    &fixture.anchor,
                    &fixture.dependent,
                    &note,
                    &wrong_refs,
                ),
                verifiers(&notes),
            )
            .expect_err("incomplete strict quorum")
    };
    assert_eq!(error, WitnessQuorumError::StrictRequired("quorum"));
}

#[test]
fn at18_same_size_root_reset_is_refused_after_restart_and_prior_state_survives() {
    let mut fixture = fixture();
    let note = signed_note(fixture.head.tree_size, &fixture.head.tree_root);
    let strict = strict_items(&fixture, &note);
    let strict_refs: Vec<&[u8]> = strict.iter().map(Vec::as_slice).collect();
    {
        let notes = note_keys();
        let mut publisher = quorum_publisher(&mut fixture.fs);
        publisher
            .publish_signed_note(
                input(
                    &fixture.head,
                    &fixture.anchor,
                    &fixture.dependent,
                    &note,
                    &strict_refs,
                ),
                verifiers(&notes),
            )
            .expect("initial quorum");
    }
    let state_before = fixture
        .fs
        .volatile_bytes(quorum_paths().state())
        .expect("state")
        .to_vec();

    let mut reset_head = fixture.head.clone();
    reset_head.tree_root[0] ^= 1;
    let reset_note = signed_note(reset_head.tree_size, &reset_head.tree_root);
    let reset_fixture = Fixture {
        fs: SimFs::new(),
        head: reset_head,
        anchor: fixture.anchor.clone(),
        dependent: fixture.dependent.clone(),
    };
    let notes = note_keys();
    let error = {
        let mut publisher = quorum_publisher(&mut fixture.fs);
        publisher
            .publish_signed_note(
                input(
                    &reset_fixture.head,
                    &reset_fixture.anchor,
                    &reset_fixture.dependent,
                    &reset_note,
                    &strict_refs,
                ),
                verifiers(&notes),
            )
            .expect_err("same-size root reset")
    };
    assert_eq!(error, WitnessQuorumError::MonotonicityViolation("treeRoot"));
    assert_eq!(
        fixture.fs.volatile_bytes(quorum_paths().state()),
        Some(state_before.as_slice())
    );
}

#[test]
fn at18_quorum_state_is_bound_to_identity_log_and_publisher_key() {
    let mut candidate = fixture();
    let mut fs = std::mem::take(&mut candidate.fs);
    publish_on(&mut fs, &candidate).expect("initial quorum");

    let note = signed_note(candidate.head.tree_size, &candidate.head.tree_root);
    let strict = strict_items(&candidate, &note);
    let strict_refs: Vec<&[u8]> = strict.iter().map(Vec::as_slice).collect();
    let notes = note_keys();

    // The original scope can reopen the durable state and retry exactly.
    assert!(matches!(
        WitnessQuorumPublisher::new(&mut fs, quorum_paths(), quorum_pins())
            .expect("original pins")
            .publish_signed_note(
                input(
                    &candidate.head,
                    &candidate.anchor,
                    &candidate.dependent,
                    &note,
                    &strict_refs,
                ),
                verifiers(&notes),
            )
            .expect("exact retry"),
        WitnessQuorumOutcome::Duplicate(_)
    ));

    for mutate in [
        |pins: &mut WitnessQuorumPins| pins.publication.identity.log[0] ^= 1,
        |pins: &mut WitnessQuorumPins| pins.publisher_note_key = b"pub+yyyy".to_vec(),
    ] {
        let mut pins = quorum_pins();
        mutate(&mut pins);
        let before = fs.counts();
        let error = WitnessQuorumPublisher::new(&mut fs, quorum_paths(), pins)
            .expect("replacement pins are otherwise valid")
            .publish_signed_note(
                input(
                    &candidate.head,
                    &candidate.anchor,
                    &candidate.dependent,
                    &note,
                    &strict_refs,
                ),
                verifiers(&notes),
            )
            .expect_err("scope mismatch");
        assert!(matches!(
            error,
            WitnessQuorumError::StateCodec(ref error)
                if error.kind == pqvcs_server_foundation::rec_codec::RecordErrorKind::ScopeMismatch
        ));
        let after = fs.counts();
        assert_eq!(after.create_exclusive, before.create_exclusive);
        assert_eq!(after.publish, before.publish);
        assert_eq!(after.sync_dir, before.sync_dir);
    }
}

fn publish_on<S: FloorStorageFs>(
    storage: &mut S,
    candidate: &Fixture,
) -> Result<WitnessQuorumOutcome, WitnessQuorumError> {
    let note = signed_note(candidate.head.tree_size, &candidate.head.tree_root);
    let strict = strict_items(candidate, &note);
    let strict_refs: Vec<&[u8]> = strict.iter().map(Vec::as_slice).collect();
    let notes = note_keys();
    WitnessQuorumPublisher::new(storage, quorum_paths(), quorum_pins())?.publish_signed_note(
        input(
            &candidate.head,
            &candidate.anchor,
            &candidate.dependent,
            &note,
            &strict_refs,
        ),
        verifiers(&notes),
    )
}

#[test]
fn at18_invalid_publication_pins_are_rejected_before_storage() {
    let invalid: &[fn(&mut PublicationPins)] = &[
        |pins| pins.dependent = pins.identity,
        |pins| pins.identity.kind = CheckpointKind::Repo,
        |pins| pins.dependent.kind = CheckpointKind::Repo,
        |pins| pins.dependent.domain[0] ^= 1,
        |pins| pins.dependent.log = pins.identity.log,
        |pins| pins.origin.clear(),
        |pins| pins.origin = vec![b'a'; 1025],
    ];
    for mutate in invalid {
        let mut pins = quorum_pins();
        mutate(&mut pins.publication);
        let mut fs = SimFs::new();
        let error = WitnessQuorumPublisher::new(&mut fs, quorum_paths(), pins)
            .expect_err("invalid publication pins");
        assert_eq!(error, WitnessQuorumError::InvalidConfig("publication"));
        assert_eq!(fs.operation_count(), 0);
    }
}

#[test]
fn at18_invalid_rosters_are_rejected_before_storage() {
    let invalid: &[fn(&mut Roster)] = &[
        |roster| roster.q = 0,
        |roster| roster.q = 5,
        |roster| roster.f = roster.q,
        |roster| roster.operators[0].note_keys.clear(),
        |roster| roster.operators[0].note_keys.push(OP1_A.to_vec()),
        |roster| roster.operators[1].note_keys = vec![OP1_A.to_vec()],
        |roster| roster.operators[1].id = roster.operators[0].id,
    ];
    for mutate in invalid {
        let mut pins = quorum_pins();
        mutate(&mut pins.roster);
        let mut fs = SimFs::new();
        let error =
            WitnessQuorumPublisher::new(&mut fs, quorum_paths(), pins).expect_err("invalid roster");
        assert_eq!(error, WitnessQuorumError::InvalidConfig("roster"));
        assert_eq!(fs.operation_count(), 0);
    }
}

#[test]
fn at18_head_heartbeat_must_match_anchor_before_any_write() {
    for heartbeat in [0, 2, u64::MAX] {
        let mut candidate = fixture();
        let mut fs = std::mem::take(&mut candidate.fs);
        candidate.head.heartbeat_serial = heartbeat;
        let before = fs.counts();
        assert_eq!(
            publish_on(&mut fs, &candidate),
            Err(WitnessQuorumError::HeadMismatch("heartbeatSerial"))
        );
        let after = fs.counts();
        assert_eq!(after.create_exclusive, before.create_exclusive);
        assert_eq!(after.publish, before.publish);
        assert_eq!(after.sync_dir, before.sync_dir);
        assert!(fs.volatile_bytes(quorum_paths().state()).is_none());
    }
}

#[test]
fn at07_duplicate_retry_syncs_visible_state_and_survives_crash() {
    let mut candidate = fixture();
    let mut fs = std::mem::take(&mut candidate.fs);
    let paths = quorum_paths();
    fs.inject_failure_after(SimStorageOperation::SyncDir, 2, StorageFailure::Timeout);
    assert_eq!(
        publish_on(&mut fs, &candidate),
        Err(WitnessQuorumError::Storage(StorageFailure::Timeout))
    );
    let state = fs
        .volatile_bytes(paths.state())
        .expect("visible state")
        .to_vec();
    assert!(fs.durable_bytes(paths.state()).is_none());

    // A duplicate must propagate another sync failure, then repair durability.
    fs.inject_failure(SimStorageOperation::SyncDir, StorageFailure::Timeout);
    assert_eq!(
        publish_on(&mut fs, &candidate),
        Err(WitnessQuorumError::Storage(StorageFailure::Timeout))
    );
    assert!(fs.durable_bytes(paths.state()).is_none());
    fs.clear_failure(SimStorageOperation::SyncDir);
    assert!(matches!(
        publish_on(&mut fs, &candidate).expect("durable duplicate"),
        WitnessQuorumOutcome::Duplicate(_)
    ));
    fs.crash();
    assert_eq!(fs.volatile_bytes(paths.state()), Some(state.as_slice()));
    assert!(fs
        .durable_bytes(&paths.note_path(candidate.head.tree_size).expect("path"))
        .is_some());
    assert!(fs
        .durable_bytes(&paths.strict_path(candidate.head.tree_size).expect("path"))
        .is_some());
    assert!(matches!(
        publish_on(&mut fs, &candidate).expect("duplicate after crash"),
        WitnessQuorumOutcome::Duplicate(_)
    ));
}

// Advances state either before immutable evidence writes or immediately after
// the candidate's successful state publication.
struct ConcurrentState<'a> {
    fs: &'a mut SimFs,
    next_state: Option<Vec<u8>>,
    next_publication: Option<&'a Fixture>,
    metadata_reads: Cell<usize>,
}

impl StorageFs for ConcurrentState<'_> {
    fn read_at(
        &mut self,
        path: &StoragePath,
        offset: u64,
        buf: &mut [u8],
    ) -> Result<usize, StorageFailure> {
        if path == quorum_paths().state() {
            assert_eq!(
                self.metadata_reads.get(),
                1,
                "sample metadata before state bytes"
            );
        }
        self.fs.read_at(path, offset, buf)
    }

    fn stat(&mut self, path: &StoragePath) -> Result<StorageObjectMetadata, StorageFailure> {
        self.fs.stat(path)
    }

    fn create_exclusive(&mut self, path: &StoragePath, bytes: &[u8]) -> Result<(), StorageFailure> {
        if let Some(next_state) = self.next_state.take() {
            let state_path = quorum_paths().state().clone();
            let mode = match self.fs.object_metadata(&state_path) {
                Ok((generation, fence)) => PublishMode::ReplaceExpected { generation, fence },
                Err(StorageFailure::NotFound) => PublishMode::NoReplace,
                Err(error) => return Err(error),
            };
            self.fs.publish(&state_path, &next_state, mode)?;
            self.fs.sync_dir(&state_path.parent())?;
        }
        self.fs.create_exclusive(path, bytes)
    }

    fn publish(
        &mut self,
        path: &StoragePath,
        bytes: &[u8],
        mode: PublishMode,
    ) -> Result<PublishReceipt, StorageFailure> {
        let receipt = self.fs.publish(path, bytes, mode)?;
        if let Some(candidate) = self.next_publication.take() {
            assert!(matches!(
                publish_on(self.fs, candidate).expect("concurrent publication"),
                WitnessQuorumOutcome::Published(_)
            ));
        }
        Ok(receipt)
    }

    fn sync_dir(&mut self, path: &StoragePath) -> Result<(), StorageFailure> {
        self.fs.sync_dir(path)
    }
}

impl FloorStorageFs for ConcurrentState<'_> {
    fn object_metadata(&self, path: &StoragePath) -> Result<(u64, FenceToken), StorageFailure> {
        self.metadata_reads.set(self.metadata_reads.get() + 1);
        self.fs.object_metadata(path)
    }
}

#[test]
fn at18_concurrent_state_advance_cannot_be_overwritten_by_stale_publisher() {
    for existing_state in [false, true] {
        let mut candidate = fixture();
        let mut fs = std::mem::take(&mut candidate.fs);
        if existing_state {
            publish_on(&mut fs, &candidate).expect("initial state");
        }
        candidate.head.tree_size += 2;
        candidate.head.tree_root[0] ^= 1;
        let mut newer = fixture();
        newer.head.tree_size = candidate.head.tree_size + 2;
        newer.head.tree_root[0] ^= 2;
        let mut concurrent_fs = fs.clone();
        publish_on(&mut concurrent_fs, &newer).expect("newer state");
        let next_state = concurrent_fs
            .durable_bytes(quorum_paths().state())
            .expect("state");
        let error = {
            let mut storage = ConcurrentState {
                fs: &mut fs,
                next_state: Some(next_state.clone()),
                next_publication: None,
                metadata_reads: Cell::new(0),
            };
            let error = publish_on(&mut storage, &candidate).expect_err("stale publication");
            assert_eq!(storage.metadata_reads.get(), 1);
            assert!(storage.next_state.is_none(), "concurrent publication ran");
            error
        };
        if existing_state {
            assert!(matches!(
                error,
                WitnessQuorumError::PublishConflict(StorageFailure::GenerationMismatch { .. })
            ));
        } else {
            assert_eq!(
                error,
                WitnessQuorumError::PublishConflict(StorageFailure::AlreadyExists)
            );
        }
        fs.crash();
        assert_eq!(
            fs.volatile_bytes(quorum_paths().state()),
            Some(next_state.as_slice())
        );
        assert_eq!(
            publish_on(&mut fs, &candidate),
            Err(WitnessQuorumError::MonotonicityViolation("treeSize"))
        );
    }
}

#[test]
fn at18_state_advance_after_successful_publish_is_not_an_evidence_fork() {
    let mut candidate = fixture();
    let mut fs = std::mem::take(&mut candidate.fs);
    let mut newer = fixture();
    newer.head.tree_size = candidate.head.tree_size + 2;
    newer.head.tree_root[0] ^= 1;
    let outcome = {
        let mut storage = ConcurrentState {
            fs: &mut fs,
            next_state: None,
            next_publication: Some(&newer),
            metadata_reads: Cell::new(0),
        };
        let outcome = publish_on(&mut storage, &candidate).expect("successful publication");
        assert!(
            storage.next_publication.is_none(),
            "concurrent publication ran"
        );
        outcome
    };
    let WitnessQuorumOutcome::Published(report) = outcome else {
        panic!("expected publication receipt");
    };
    assert_eq!(report.tree_size, candidate.head.tree_size);
    assert_ne!(
        fs.object_metadata(quorum_paths().state())
            .expect("current metadata"),
        (report.state_receipt.generation, report.state_receipt.fence)
    );
    fs.crash();
    for head in [&candidate.head, &newer.head] {
        assert_eq!(
            fs.durable_bytes(&quorum_paths().note_path(head.tree_size).expect("note path")),
            Some(signed_note(head.tree_size, &head.tree_root))
        );
        assert!(fs
            .durable_bytes(
                &quorum_paths()
                    .strict_path(head.tree_size)
                    .expect("strict path")
            )
            .is_some());
    }
    assert!(matches!(
        publish_on(&mut fs, &newer).expect("newer publication survives crash"),
        WitnessQuorumOutcome::Duplicate(_)
    ));
    assert_eq!(
        publish_on(&mut fs, &candidate),
        Err(WitnessQuorumError::MonotonicityViolation("treeSize"))
    );
}
