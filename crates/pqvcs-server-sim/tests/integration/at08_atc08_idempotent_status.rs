use std::cell::{Cell, RefCell};
use std::rc::Rc;

use pqvcs_server_core::envelope_v2::NativeHash;
use pqvcs_server_core::group_boundary::{crc32c, Descriptor, Hwm, StorageRole, Tuple};
use pqvcs_server_core::group_install::{
    GroupInstallInput, GroupInstaller, GroupPaths, JournalRootVerifier, MerkleFrontier,
    Rfc9162FrontierVerifier,
};
use pqvcs_server_core::log_bootstrap::{LogBootstrap, LogBootstrapPaths};
use pqvcs_server_core::{
    CasStore, DomainError, IdempotentStatusError, IdempotentStatusIndex, PublishMode,
    PublishReceipt, RequestIndex, RequestIntent, RequestScope, RequestToken, StorageFailure,
    StorageFs, StorageObjectMetadata, StoragePath,
    IDEMPOTENT_STATUS_TOKEN_PAYLOAD_MISMATCH_HTTP_STATUS,
};
use pqvcs_server_sim::{SimFs, SimStorageFs};

use crate::common::{root_of, scope, FoldHasher};
type RaceWinner = (RequestIntent, GroupInstallInput, Vec<u8>, SimFs);

/// Shared ownership of the status-index filesystem lets independently built
/// index instances model a restart while the group installer has its own log storage.
#[derive(Debug, Clone, Default)]
struct SharedStorage {
    inner: Rc<RefCell<SimStorageFs>>,
    fail_status_link_sync_once: Rc<Cell<bool>>,
    race_winner: Rc<RefCell<Option<RaceWinner>>>,
    in_race_hook: Rc<Cell<bool>>,
}

impl SharedStorage {
    fn new() -> Self {
        Self::default()
    }

    fn fail_status_link_sync_once(&self) {
        self.fail_status_link_sync_once.set(true);
    }

    fn arm_race_winner(
        &self,
        intent: &RequestIntent,
        group: &GroupInstallInput,
        response: &[u8],
        group_fs: &SimFs,
    ) {
        *self.race_winner.borrow_mut() = (
            intent.clone(),
            group.clone(),
            response.to_vec(),
            group_fs.clone(),
        )
            .into();
    }

    fn counts(&self) -> pqvcs_server_sim::SimStorageCounts {
        self.inner.borrow().counts()
    }

    fn overwrite(&self, path: &StoragePath, bytes: &[u8]) {
        let mut inner = self.inner.borrow_mut();
        let metadata = inner.stat(path).expect("overwrite target metadata");
        inner
            .publish(
                path,
                bytes,
                PublishMode::ReplaceExpected {
                    generation: metadata.generation,
                    fence: metadata.fence,
                },
            )
            .expect("inject overwritten bytes");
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
        if path.as_bytes().starts_with(b"idempotent-status/") && !self.in_race_hook.get() {
            let winner = self.race_winner.borrow_mut().take();
            if let Some((intent, group, response, group_fs)) = winner {
                self.in_race_hook.set(true);
                let insertion = {
                    let mut winner_status = status_index(self.clone());
                    let mut winner_installer = make_installer(group_fs);
                    winner_status.finish_outcome(&mut winner_installer, &intent, &group, &response)
                };
                self.in_race_hook.set(false);
                insertion.expect("hooked outcome race winner insertion");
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
        if path.as_bytes() == b"idempotent-status" && self.fail_status_link_sync_once.replace(false)
        {
            return Err(StorageFailure::Backend(
                pqvcs_server_core::BackendError::new(
                    pqvcs_server_core::BackendErrorKind::Unavailable,
                ),
            ));
        }
        self.inner.borrow_mut().sync_dir(path)
    }
}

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

fn bootstrap_fs() -> SimFs {
    let boot_paths =
        LogBootstrapPaths::new(&path("authority/test"), &path("staging/test-bootstrap"))
            .expect("bootstrap paths");
    let mut boot = LogBootstrap::new(SimFs::new(), boot_paths, StorageRole::A, NativeHash::Sha384);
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

fn group_input(payloads: &[&[u8]]) -> GroupInstallInput {
    assert!(!payloads.is_empty());
    let mut frame_bytes = Vec::new();
    for payload in payloads {
        frame_bytes.extend_from_slice(&frame(payload));
    }
    let new = Tuple {
        count: payloads.len() as u64,
        end: 16u64
            .checked_add(frame_bytes.len() as u64)
            .expect("small test journal"),
        root: root_of(payloads),
    };
    GroupInstallInput::new(
        Descriptor {
            old: Tuple {
                count: 0,
                end: 16,
                root: vec![0; 48],
            },
            new,
            deny_generation: 1,
        },
        frame_bytes,
        1,
    )
}

fn make_installer(fs: SimFs) -> GroupInstaller<SimFs, Rfc9162Roots> {
    GroupInstaller::new(
        fs,
        paths(),
        StorageRole::A,
        NativeHash::Sha384,
        Rfc9162Roots::default(),
    )
}

fn installed_group() -> (GroupInstaller<SimFs, Rfc9162Roots>, GroupInstallInput) {
    let input = group_input(&[b"genesis payload", b"first land payload"]);
    let mut installer = make_installer(bootstrap_fs());
    installer.install(&input).expect("install test group");
    (installer, input)
}

fn status_index(storage: SharedStorage) -> IdempotentStatusIndex<SharedStorage, FoldHasher> {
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

// Feature: m4-server-core, Property AT-08/AT-C08: lost network reply exact internal replay
#[test]
fn at08_atc08_positive_replay_signature_variant_and_restart_return_exact_bytes() {
    let storage = SharedStorage::new();
    let (mut installer, group) = installed_group();
    let mut status = status_index(storage.clone());
    let scope = scope(31);
    let canonical = b"canonical land request payload";
    let original = intent(scope, 91, canonical, b"payload|signature-A");
    let exact_response = response(b"first-complete-response");

    let first = status
        .finish_outcome(&mut installer, &original, &group, &exact_response)
        .expect("record first outcome");
    assert!(!first.is_replay());
    assert_eq!(first.stored().response_bytes(), exact_response.as_slice());

    let recomputed_candidate = response(b"recomputed-candidate-must-not-win");
    let retry = status
        .finish_outcome(&mut installer, &original, &group, &recomputed_candidate)
        .expect("exact retry must replay first outcome");
    assert!(retry.is_replay());
    assert_eq!(retry.stored().response_bytes(), exact_response.as_slice());
    assert_eq!(retry.stored(), first.stored());

    let variant = intent(scope, 91, canonical, b"payload|signature-B");
    let variant_replay = status
        .finish_outcome(&mut installer, &variant, &group, &recomputed_candidate)
        .expect("valid signature variant selects first intent");
    assert!(variant_replay.is_replay());
    assert_eq!(
        variant_replay.stored().signed_intent_digest(),
        first.stored().signed_intent_digest()
    );
    assert_eq!(
        variant_replay.stored().response_bytes(),
        exact_response.as_slice()
    );

    let mut restarted_status = status_index(storage);
    let mut restarted_installer = make_installer(installer.storage().clone());
    let looked_up = restarted_status
        .lookup_outcome(
            &mut restarted_installer,
            scope,
            RequestToken::from_u64(91),
            canonical,
        )
        .expect("lookup across restart")
        .expect("outcome survives restart");
    assert_eq!(looked_up, *first.stored());
    assert_eq!(looked_up.response_bytes(), exact_response.as_slice());
}

// Feature: m4-server-core, Property AT-08/AT-C08: outcome remains valid when a later HWM covers its group
#[test]
fn at08_atc08_positive_later_committed_tip_still_verifies_original_installed_group() {
    let storage = SharedStorage::new();
    let (mut installer, first_group) = installed_group();
    let mut status = status_index(storage);
    let scope = scope(40);
    let original = intent(scope, 100, b"payload", b"payload|signature");
    let exact_response = response(b"covered-group-response");
    let first = status
        .finish_outcome(&mut installer, &original, &first_group, &exact_response)
        .expect("record first-group outcome");

    let third_frame = frame(b"second land payload");
    let continuation = GroupInstallInput::new(
        Descriptor {
            old: first_group.descriptor().new.clone(),
            new: Tuple {
                count: 3,
                end: first_group
                    .descriptor()
                    .new
                    .end
                    .checked_add(third_frame.len() as u64)
                    .expect("small continuation end"),
                root: root_of(&[
                    b"genesis payload",
                    b"first land payload",
                    b"second land payload",
                ]),
            },
            deny_generation: 1,
        },
        third_frame,
        1,
    );
    installer
        .install(&continuation)
        .expect("install continuation group");

    let replay = status
        .lookup_outcome(
            &mut installer,
            scope,
            RequestToken::from_u64(100),
            b"payload",
        )
        .expect("covered original group lookup")
        .expect("original outcome");
    assert_eq!(replay, *first.stored());
    assert_eq!(replay.response_bytes(), exact_response.as_slice());
}

// Feature: m4-server-core, Property AT-08/AT-C08: reused token different request is 422 conflict
#[test]
fn at08_atc08_negative_reused_token_different_request_is_422_and_never_overwrites() {
    let storage = SharedStorage::new();
    let (mut installer, group) = installed_group();
    let mut status = status_index(storage);
    let scope = scope(32);
    let original = intent(scope, 92, b"original payload", b"original|signature");
    let first_response = response(b"original-response");
    let first = status
        .finish_outcome(&mut installer, &original, &group, &first_response)
        .expect("record original outcome");

    let changed = intent(scope, 92, b"changed payload", b"changed|signature");
    let error = status
        .finish_outcome(
            &mut installer,
            &changed,
            &group,
            &response(b"changed-response"),
        )
        .expect_err("changed payload must conflict before mutation");
    assert!(error.is_token_payload_mismatch());
    assert_eq!(
        error.token_payload_mismatch_http_status(),
        Some(IDEMPOTENT_STATUS_TOKEN_PAYLOAD_MISMATCH_HTTP_STATUS)
    );
    assert_eq!(IDEMPOTENT_STATUS_TOKEN_PAYLOAD_MISMATCH_HTTP_STATUS, 422);

    let lookup_error = status
        .lookup_outcome(
            &mut installer,
            scope,
            RequestToken::from_u64(92),
            b"changed payload",
        )
        .expect_err("read-only lookup also compares before outcome access");
    assert!(lookup_error.is_token_payload_mismatch());

    let unchanged = status
        .lookup_outcome(
            &mut installer,
            scope,
            RequestToken::from_u64(92),
            b"original payload",
        )
        .expect("original lookup remains valid")
        .expect("original outcome remains present");
    assert_eq!(unchanged, *first.stored());
    assert_eq!(unchanged.response_bytes(), first_response.as_slice());
}

// Feature: m4-server-core, Property AT-08/AT-C08: no installed group means no outcome and no signing
#[test]
fn at08_atc08_negative_uninstalled_group_cannot_manufacture_status_or_sign() {
    let storage = SharedStorage::new();
    let input = group_input(&[b"genesis payload"]);
    let mut installer = make_installer(bootstrap_fs());
    let mut status = status_index(storage);
    let scope = scope(33);
    let original = intent(scope, 93, b"payload", b"payload|signature");

    assert!(status
        .lookup_outcome(
            &mut installer,
            scope,
            RequestToken::from_u64(93),
            b"payload"
        )
        .expect("absent lookup")
        .is_none());
    let error = status
        .finish_outcome(&mut installer, &original, &input, &response(b"early"))
        .expect_err("uninstalled group must not produce an outcome");
    assert!(matches!(
        error,
        IdempotentStatusError::InstalledGroupMissing
    ));
    assert!(status
        .lookup_outcome(
            &mut installer,
            scope,
            RequestToken::from_u64(93),
            b"payload"
        )
        .expect("lookup after refused completion")
        .is_none());

    installer.install(&input).expect("install after refusal");
    let completed = status
        .finish_outcome(
            &mut installer,
            &original,
            &input,
            &response(b"after-install"),
        )
        .expect("completion after actual install");
    assert!(!completed.is_replay());
    assert_eq!(
        completed.stored().response_bytes(),
        response(b"after-install").as_slice()
    );
}

// Feature: m4-server-core, Property AT-C08: post-write retry converges exact outcome after sync failure
#[test]
fn at08_atc08_positive_sync_failure_retry_converges_without_replacing_bytes() {
    let storage = SharedStorage::new();
    storage.fail_status_link_sync_once();
    let (mut installer, group) = installed_group();
    let mut status = status_index(storage);
    let scope = scope(34);
    let original = intent(scope, 94, b"payload", b"payload|signature");
    let exact_response = response(b"crash-converged-response");

    let error = status
        .finish_outcome(&mut installer, &original, &group, &exact_response)
        .expect_err("injected link sync failure escapes");
    assert!(matches!(
        error,
        IdempotentStatusError::Index(DomainError::Storage(_))
    ));

    let retry = status
        .finish_outcome(
            &mut installer,
            &original,
            &group,
            &response(b"candidate-after-crash"),
        )
        .expect("exact retry converges stored outcome");
    assert!(retry.is_replay());
    assert_eq!(retry.stored().response_bytes(), exact_response.as_slice());
}

// Feature: m4-server-core, Property AT-C08: concurrent outcome writer cannot replace first bytes
#[test]
fn at08_atc08_positive_outcome_link_race_replays_winner_bytes_without_overwrite() {
    let storage = SharedStorage::new();
    let (mut installer, group) = installed_group();
    let scope = scope(35);
    let original = intent(scope, 95, b"payload", b"payload|signature");
    storage.arm_race_winner(
        &original,
        &group,
        &response(b"race-winner-response"),
        installer.storage(),
    );
    let mut status = status_index(storage);

    let loser = status
        .finish_outcome(
            &mut installer,
            &original,
            &group,
            &response(b"race-loser-response"),
        )
        .expect("loser reads durable race winner");
    assert!(loser.is_replay());
    assert_eq!(
        loser.stored().response_bytes(),
        response(b"race-winner-response").as_slice()
    );

    let later = status
        .lookup_outcome(
            &mut installer,
            scope,
            RequestToken::from_u64(95),
            b"payload",
        )
        .expect("winner lookup")
        .expect("winner outcome");
    assert_eq!(later, *loser.stored());
}

// Feature: m4-server-core, Property AT-C08: corrupt immutable outcome is never served
#[test]
fn at08_atc08_negative_corrupt_outcome_record_fails_closed_instead_of_serving_bytes() {
    let storage = SharedStorage::new();
    let (mut installer, group) = installed_group();
    let mut status = status_index(storage.clone());
    let scope = scope(36);
    let original = intent(scope, 96, b"payload", b"payload|signature");
    let first = status
        .finish_outcome(&mut installer, &original, &group, &response(b"exact"))
        .expect("record outcome");

    let object_path = path(&format!("cas/{}", first.stored().record_digest().hex()));
    let original_bytes = storage
        .inner
        .borrow()
        .file_bytes(&object_path)
        .expect("outcome object")
        .to_vec();
    let mut corrupted = original_bytes.clone();
    let last = corrupted.len().saturating_sub(1);
    if let Some(byte) = corrupted.get_mut(last) {
        *byte = byte.wrapping_add(1);
    }
    storage.overwrite(&object_path, &corrupted);

    let error = status
        .lookup_outcome(
            &mut installer,
            scope,
            RequestToken::from_u64(96),
            b"payload",
        )
        .expect_err("corrupt immutable record must fail closed");
    assert!(matches!(
        error,
        IdempotentStatusError::Index(DomainError::Storage(_))
    ));
}

// Feature: m4-server-core, Property AT-C08: outcome lookup requires the pinned group installation
#[test]
fn at08_atc08_negative_corrupt_installed_group_is_not_hidden_by_status_lookup() {
    let storage = SharedStorage::new();
    let (mut installer, group) = installed_group();
    let mut status = status_index(storage);
    let scope = scope(37);
    let original = intent(scope, 97, b"payload", b"payload|signature");
    status
        .finish_outcome(&mut installer, &original, &group, &response(b"exact"))
        .expect("record outcome");

    let segment_path = paths()
        .segment_path(group.descriptor())
        .expect("segment path");
    let mut corrupted = installer
        .storage()
        .volatile_bytes(&segment_path)
        .expect("segment")
        .to_vec();
    let last = corrupted.len().saturating_sub(1);
    if let Some(byte) = corrupted.get_mut(last) {
        *byte = byte.wrapping_add(1);
    }
    let metadata = installer
        .storage()
        .volatile_metadata(&segment_path)
        .expect("segment metadata");
    installer
        .storage_mut()
        .publish(
            &segment_path,
            &corrupted,
            PublishMode::ReplaceExpected {
                generation: metadata.0,
                fence: metadata.1,
            },
        )
        .expect("inject corrupt segment");

    let error = status
        .lookup_outcome(
            &mut installer,
            scope,
            RequestToken::from_u64(97),
            b"payload",
        )
        .expect_err("corrupt pinned group must fail closed");
    assert!(matches!(error, IdempotentStatusError::Group(_)));
    assert!(error.is_fail_stop());
}

// Feature: m4-server-core, Property AT-C08: mismatched install binding is refused before outcome creation
#[test]
fn at08_atc08_negative_mismatched_install_binding_cannot_create_outcome() {
    let storage = SharedStorage::new();
    let first_frame_len = frame(b"genesis payload").len() as u64;
    let input = group_input(&[b"genesis payload", b"first land payload"])
        .with_additional_checkpoint(Tuple {
            count: 1,
            end: 16u64
                .checked_add(first_frame_len)
                .expect("small checkpoint end"),
            root: root_of(&[b"genesis payload"]),
        })
        .with_install_binding(b"correct-install-binding".to_vec());
    let mut installer = make_installer(bootstrap_fs());
    installer.install(&input).expect("install bound group");
    let mut status = status_index(storage);
    let scope = scope(39);
    let original = intent(scope, 99, b"payload", b"payload|signature");
    let mismatched =
        GroupInstallInput::new(input.descriptor().clone(), input.frame_bytes().to_vec(), 1)
            .with_additional_checkpoint(
                input
                    .additional_checkpoints()
                    .first()
                    .expect("checkpoint")
                    .clone(),
            )
            .with_install_binding(b"wrong-install-binding".to_vec());

    let error = status
        .finish_outcome(
            &mut installer,
            &original,
            &mismatched,
            &response(b"mismatched-binding"),
        )
        .expect_err("binding mismatch must be verified before outcome creation");
    assert!(matches!(error, IdempotentStatusError::Group(_)));
    assert!(status
        .lookup_outcome(
            &mut installer,
            scope,
            RequestToken::from_u64(99),
            b"payload"
        )
        .expect("lookup after binding refusal")
        .is_none());

    let completed = status
        .finish_outcome(
            &mut installer,
            &original,
            &input,
            &response(b"bound-response"),
        )
        .expect("correct binding and checkpoint validate");
    assert!(!completed.is_replay());
    assert_eq!(
        completed.stored().group().install_binding(),
        Some(b"correct-install-binding".as_slice())
    );
    assert_eq!(completed.stored().group().additional_checkpoints().len(), 1);
}

// Feature: m4-server-core, Property AT-C08: rollback under an existing outcome is contradictory evidence
#[test]
fn at08_atc08_negative_hwm_rollback_under_existing_outcome_fails_closed() {
    let storage = SharedStorage::new();
    let (mut installer, group) = installed_group();
    let mut status = status_index(storage);
    let scope = scope(41);
    let original = intent(scope, 101, b"payload", b"payload|signature");
    status
        .finish_outcome(&mut installer, &original, &group, &response(b"exact"))
        .expect("record outcome");

    let rolled_back = Hwm {
        tuple: group.descriptor().old.clone(),
    }
    .encode(StorageRole::A, NativeHash::Sha384)
    .expect("valid old hwm");
    let hwm_path = paths().hwm().clone();
    let metadata = installer
        .storage()
        .volatile_metadata(&hwm_path)
        .expect("hwm metadata");
    installer
        .storage_mut()
        .publish(
            &hwm_path,
            &rolled_back,
            PublishMode::ReplaceExpected {
                generation: metadata.0,
                fence: metadata.1,
            },
        )
        .expect("inject hwm rollback");

    let error = status
        .lookup_outcome(
            &mut installer,
            scope,
            RequestToken::from_u64(101),
            b"payload",
        )
        .expect_err("rolled back pinned group must not be hidden");
    assert!(matches!(
        error,
        IdempotentStatusError::OutcomeBindingMismatch("installedGroup")
    ));
    assert!(error.is_fail_stop());
}

// Feature: m4-server-core, Property AT-C08: response capacity refusal happens before status storage dispatch
#[test]
fn at08_atc08_negative_response_capacity_is_refused_before_storage_mutation() {
    let storage = SharedStorage::new();
    let (mut installer, group) = installed_group();
    let limits = pqvcs_server_core::IdempotentStatusLimits::new(8).expect("test limits");
    let mut status = IdempotentStatusIndex::with_limits(
        RequestIndex::new(CasStore::new(storage.clone(), FoldHasher)),
        limits,
    );
    let before = storage.counts();
    let original = intent(scope(38), 98, b"payload", b"payload|signature");
    let error = status
        .finish_outcome(&mut installer, &original, &group, b"012345678")
        .expect_err("oversized response is refused");
    assert!(matches!(
        error,
        IdempotentStatusError::MalformedInput("responseBytes.tooLarge")
    ));
    assert_eq!(storage.counts(), before);
}
