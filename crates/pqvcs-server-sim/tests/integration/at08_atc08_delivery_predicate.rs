//! Task 4.37 delivery predicate integration with task-3.7 stored outcomes.
//! Feature: m4-server-core, AT-08 / AT-C08, requirements 4.5 / 9.3 / 14.7.

use pqvcs_server_core::delivery_predicate::{
    DeliveryAttempt, DeliveryInput, DeliveryPredicate, DeliveryPredicateError, DeliveryReadKind,
    DeliveryVisibility, VerifiedFinalityCursor,
};
use pqvcs_server_core::envelope_v2::NativeHash;
use pqvcs_server_core::group_boundary::{crc32c, Descriptor, StorageRole, Tuple};
use pqvcs_server_core::group_install::{
    GroupInstallInput, GroupInstaller, GroupPaths, JournalRootVerifier, MerkleFrontier,
    Rfc9162FrontierVerifier,
};
use pqvcs_server_core::log_bootstrap::{LogBootstrap, LogBootstrapPaths};
use pqvcs_server_core::rec_codec::HashAlg;
use pqvcs_server_core::{
    CasStore, IdempotentStatusIndex, RequestIndex, RequestIntent, RequestScope, RequestToken,
    StoragePath,
};
use pqvcs_server_sim::{SimFs, SimStorageFs};

use crate::common::{root_of, scope, FoldHasher};
fn path(text: &str) -> StoragePath {
    StoragePath::parse(text.as_bytes()).expect("valid test path")
}

fn paths() -> GroupPaths {
    GroupPaths::new(
        path("authority/test/journal.log"),
        path("authority/test/hwm.bin"),
        path("authority/test/descriptors"),
        path("authority/test/quarantine"),
    )
    .expect("valid group paths")
}

fn bootstrap_fs(role: StorageRole) -> SimFs {
    let boot_paths =
        LogBootstrapPaths::new(&path("authority/test"), &path("staging/test-bootstrap"))
            .expect("bootstrap paths");
    let mut boot = LogBootstrap::new(SimFs::new(), boot_paths, role, NativeHash::Sha384);
    boot.install_empty().expect("install empty log");
    boot.into_storage()
}

struct Rfc9162Roots(Rfc9162FrontierVerifier);

impl Default for Rfc9162Roots {
    fn default() -> Self {
        Self(Rfc9162FrontierVerifier::new(NativeHash::Sha384))
    }
}

impl JournalRootVerifier for Rfc9162Roots {
    fn reset(&mut self) {
        self.0.reset();
    }

    fn restore_frontier(&mut self, frontier: &MerkleFrontier) -> bool {
        self.0.restore_frontier(frontier)
    }

    fn snapshot_frontier(&self) -> Option<MerkleFrontier> {
        self.0.snapshot_frontier()
    }

    fn add_frame(&mut self, position: u64, payload: &[u8]) {
        self.0.add_frame(position, payload);
    }

    fn root(&self) -> Option<Vec<u8>> {
        self.0.root()
    }
}

fn frame(payload: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(&(payload.len() as u32).to_be_bytes());
    out.extend_from_slice(payload);
    out.extend_from_slice(&crc32c(payload).to_be_bytes());
    out
}

fn group_input(role: StorageRole, payloads: &[&[u8]]) -> GroupInstallInput {
    assert!(!payloads.is_empty());
    let mut frame_bytes = Vec::new();
    for payload in payloads {
        frame_bytes.extend_from_slice(&frame(payload));
    }
    let new = Tuple {
        count: payloads.len() as u64,
        end: role
            .header_len()
            .checked_add(frame_bytes.len() as u64)
            .expect("small test journal"),
        root: root_of(payloads),
    };
    GroupInstallInput::new(
        Descriptor {
            old: Tuple {
                count: 0,
                end: role.header_len(),
                root: vec![0; 48],
            },
            new,
            deny_generation: 1,
        },
        frame_bytes,
        1,
    )
}

fn make_installer(fs: SimFs, role: StorageRole) -> GroupInstaller<SimFs, Rfc9162Roots> {
    GroupInstaller::new(
        fs,
        paths(),
        role,
        NativeHash::Sha384,
        Rfc9162Roots::default(),
    )
}

fn installed_group(role: StorageRole) -> (GroupInstaller<SimFs, Rfc9162Roots>, GroupInstallInput) {
    let input = group_input(role, &[b"genesis payload", b"first land payload"]);
    let mut installer = make_installer(bootstrap_fs(role), role);
    installer.install(&input).expect("install test group");
    (installer, input)
}

fn status_index(storage: SimStorageFs) -> IdempotentStatusIndex<SimStorageFs, FoldHasher> {
    IdempotentStatusIndex::new(RequestIndex::new(CasStore::new(storage, FoldHasher)))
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

fn response(tag: &[u8]) -> Vec<u8> {
    [b"internal/status-response/v1\0".as_slice(), tag].concat()
}

fn input<'a>(
    role: StorageRole,
    read: DeliveryReadKind,
    attempt: &'a DeliveryAttempt,
    finality: Option<&'a VerifiedFinalityCursor>,
) -> DeliveryInput<'a> {
    DeliveryInput {
        role,
        read,
        attempt,
        finality,
    }
}

fn covering_cursor(scope: RequestScope, tuple: &Tuple) -> VerifiedFinalityCursor {
    VerifiedFinalityCursor {
        domain: *scope.domain(),
        repo_log: *scope.repo_log(),
        publication_size: 2,
        publication_root: [4; 32],
        note_digest: [5; 32],
        cut_size: tuple.count,
        cut_root: pqvcs_server_core::rec_codec::TypedId {
            alg: HashAlg::Sha384,
            digest: tuple.root.clone(),
        },
    }
}

// Feature: m4-server-core, Property AT-08: A exact retry/restart projection is byte-identical
#[test]
fn at08_atc08_positive_native_a_retry_restart_and_all_reads_return_stored_promise() {
    let (mut installer, group) = installed_group(StorageRole::A);
    let mut status = status_index(SimStorageFs::new());
    let scope = scope(41);
    let canonical = b"canonical land request payload";
    let original = intent(scope, 137, canonical, b"payload|signature-A");
    let exact_response = response(b"first-complete-response");

    let first = status
        .finish_outcome(&mut installer, &original, &group, &exact_response)
        .expect("record first outcome");
    assert!(!first.is_replay());
    let recomputed = response(b"recomputed-candidate-must-not-win");
    let replay = status
        .finish_outcome(&mut installer, &original, &group, &recomputed)
        .expect("exact retry selects first stored outcome");
    assert!(replay.is_replay());
    assert_eq!(replay.stored().response_bytes(), exact_response.as_slice());

    let stored_storage = status.request_index().cas().storage().clone();
    let mut restarted_status = status_index(stored_storage);
    let mut restarted_installer = make_installer(installer.storage().clone(), StorageRole::A);
    let looked_up = restarted_status
        .lookup_outcome(
            &mut restarted_installer,
            scope,
            RequestToken::from_u64(137),
            canonical,
        )
        .expect("lookup across restart")
        .expect("stored outcome survives restart");
    assert_eq!(looked_up.response_bytes(), exact_response.as_slice());

    let attempt = DeliveryAttempt::from(&looked_up);
    let mut baseline = None;
    for read in [
        DeliveryReadKind::Status,
        DeliveryReadKind::Dedup,
        DeliveryReadKind::Proof,
        DeliveryReadKind::Head,
    ] {
        let dto = DeliveryPredicate::project(input(StorageRole::A, read, &attempt, None))
            .expect("A stored promise is visible without finality");
        assert_eq!(dto.visibility(), DeliveryVisibility::Final);
        assert_eq!(dto.promise_bytes(), Some(exact_response.as_slice()));
        assert_eq!(dto.attempt().token(), RequestToken::from_u64(137));
        if let Some(previous) = &baseline {
            assert_eq!(&dto, previous, "one public DTO across all reads");
        } else {
            baseline = Some(dto);
        }
    }
}

// Feature: m4-server-core, Property AT-08/AT-C08: B crash restart cannot expose tentative bytes
#[test]
fn at08_atc08_positive_native_b_crash_restart_holds_until_durable_finality_then_replays_exactly() {
    let (mut installer, group) = installed_group(StorageRole::B);
    let mut status = status_index(SimStorageFs::new());
    let scope = scope(42);
    let canonical = b"canonical native-B request payload";
    let original = intent(scope, 138, canonical, b"payload|signature-B");
    let exact_response = response(b"native-b-first-response");
    let first = status
        .finish_outcome(&mut installer, &original, &group, &exact_response)
        .expect("record native-B outcome");
    assert!(!first.is_replay());
    let stored_storage = status.request_index().cas().storage().clone();
    let mut restarted_status = status_index(stored_storage);
    let mut restarted_installer = make_installer(installer.storage().clone(), StorageRole::B);
    let stored = restarted_status
        .lookup_outcome(
            &mut restarted_installer,
            scope,
            RequestToken::from_u64(138),
            canonical,
        )
        .expect("lookup native-B outcome after restart")
        .expect("native-B outcome is durable");
    let attempt = DeliveryAttempt::from(&stored);

    let before_crash = DeliveryPredicate::project(input(
        StorageRole::B,
        DeliveryReadKind::Status,
        &attempt,
        None,
    ))
    .expect("missing finality is a hold");
    assert_eq!(
        before_crash.visibility(),
        DeliveryVisibility::HeldForFinality
    );
    assert!(before_crash.conceals_promise());

    // A restart reconstructs the predicate with only durable inputs. The fact
    // that a projection was once evaluated is not state and cannot release bytes.
    let after_crash = DeliveryPredicate::project(input(
        StorageRole::B,
        DeliveryReadKind::Head,
        &attempt,
        None,
    ))
    .expect("post-crash missing finality remains a hold");
    assert_eq!(
        after_crash.visibility(),
        DeliveryVisibility::HeldForFinality
    );
    assert!(after_crash.conceals_promise());

    let covering = covering_cursor(scope, &group.descriptor().new);
    let mut baseline = None;
    for read in [
        DeliveryReadKind::Status,
        DeliveryReadKind::Dedup,
        DeliveryReadKind::Proof,
        DeliveryReadKind::Head,
    ] {
        let dto =
            DeliveryPredicate::project(input(StorageRole::B, read, &attempt, Some(&covering)))
                .expect("covering finality releases native-B promise");
        assert_eq!(dto.visibility(), DeliveryVisibility::Final);
        assert_eq!(dto.promise_bytes(), Some(exact_response.as_slice()));
        if let Some(previous) = &baseline {
            assert_eq!(&dto, previous, "one public DTO across all native-B reads");
        } else {
            baseline = Some(dto);
        }
    }
}

// Feature: m4-server-core, Property AT-C08: B status projection mutant fails at first disclosure
#[test]
fn atc08_negative_mutated_b_finality_cut_fails_before_promise_disclosure() {
    let (mut installer, group) = installed_group(StorageRole::B);
    let mut status = status_index(SimStorageFs::new());
    let scope = scope(43);
    let canonical = b"canonical mutant request payload";
    let original = intent(scope, 139, canonical, b"payload|signature-C");
    let exact_response = response(b"mutant-test-response");
    let first = status
        .finish_outcome(&mut installer, &original, &group, &exact_response)
        .expect("record native-B outcome");
    let attempt = DeliveryAttempt::from(first.stored());
    let mut mutated = covering_cursor(scope, &group.descriptor().new);
    if let Some(byte) = mutated.cut_root.digest.first_mut() {
        *byte = byte.wrapping_add(1);
    }

    for read in [
        DeliveryReadKind::Status,
        DeliveryReadKind::Dedup,
        DeliveryReadKind::Proof,
        DeliveryReadKind::Head,
    ] {
        let error =
            DeliveryPredicate::project(input(StorageRole::B, read, &attempt, Some(&mutated)))
                .expect_err("mutated same-cut root must fail before disclosure");
        assert_eq!(error, DeliveryPredicateError::FinalityConflict("cutRoot"));
    }

    let correct = covering_cursor(scope, &group.descriptor().new);
    let dto = DeliveryPredicate::project(input(
        StorageRole::B,
        DeliveryReadKind::Status,
        &attempt,
        Some(&correct),
    ))
    .expect("unchanged correct input remains valid after refused mutant");
    assert_eq!(dto.visibility(), DeliveryVisibility::Final);
    assert_eq!(dto.promise_bytes(), Some(exact_response.as_slice()));
}
