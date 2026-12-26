//! AT-09/AT-C02 integration evidence for M4 task 3.4.
//!
//! The test keys and signatures here are deterministic test vectors generated
//! in memory. They are not credentials and never leave the test process.

use aws_lc_rs::digest;
use pqvcs_server_foundation::rec_codec::{HashAlg, TypedId};
use pqvcs_server_foundation::storage::{FenceToken, PublishMode, StorageFs, StoragePath};
use pqvcs_server_identity::authority_event::{EventType, ProjectionBody};
use pqvcs_server_identity::endorsement::{Package, Role};
use pqvcs_server_identity::identity_v2;
use pqvcs_server_ops::envelope_v2::NativeHash;
use pqvcs_server_proofs::bounded_proof_harness::{merkle_root_oracle, HarnessLimits};
use pqvcs_server_proofs::merkle_projection::{
    materialize_projection, merkle_root_from_leaf_hashes, rebuild_verified_tiles, LeafCut,
    ProjectedRecord, ProjectionError, ProjectionInput, ProjectionInstaller, ProjectionPaths,
    ProjectionPublishMode, ProjectionPublishOutcome, MERKLE_TILE_HASHES,
};
use pqvcs_server_proofs::projected_carrier::CarrierKind;
use pqvcs_server_proofs::proof_preimage::{PreimageForm, PreimageItem};
use pqvcs_server_sim::SimFs;

use pqvcs_server_sim_test_support::RingNativeHasher as TestHasher;
const WIDTH: usize = 48;
const DOMAIN: [u8; 16] = [9; 16];
const JOURNAL: [u8; 16] = [8; 16];
const REPO_ZERO: [u8; 16] = [0; 16];
const ACTOR: [u8; 48] = [7; 48];

fn path(text: &str) -> StoragePath {
    StoragePath::parse(text.as_bytes()).expect("valid test path")
}

fn paths() -> ProjectionPaths {
    ProjectionPaths::new(
        path("projection/identity/head.bin"),
        path("projection/identity/tiles"),
    )
    .expect("valid projection paths")
}

fn make_installer(fs: SimFs) -> ProjectionInstaller<SimFs> {
    ProjectionInstaller::new(fs, paths(), NativeHash::Sha384)
}

fn sha384(bytes: &[u8]) -> Vec<u8> {
    digest::digest(&digest::SHA384, bytes).as_ref().to_vec()
}

fn u64be(value: u64) -> Vec<u8> {
    value.to_be_bytes().to_vec()
}

fn bfield(bytes: &[u8]) -> Vec<u8> {
    let mut out = (bytes.len() as u32).to_be_bytes().to_vec();
    out.extend_from_slice(bytes);
    out
}

fn canonical_package_list(packages: &[Package]) -> Vec<u8> {
    let mut out = (packages.len() as u32).to_be_bytes().to_vec();
    for package in packages {
        out.extend_from_slice(&package.role.code().to_be_bytes());
        out.extend_from_slice(&bfield(package.signer.as_bytes()));
        out.extend_from_slice(&bfield(&package.sig_alg));
        out.extend_from_slice(&bfield(&package.sig));
    }
    out
}

fn encode_envelope(
    index: u64,
    prev_entry_hash: &[u8],
    entry_id: &[u8],
    signature_hash: &[u8],
    seq: u64,
    identity_root: &[u8],
) -> Vec<u8> {
    let mut out = b"pqvcs/envelope/v2\0".to_vec();
    out.extend_from_slice(&u64be(index));
    out.extend_from_slice(&bfield(prev_entry_hash));
    out.extend_from_slice(&bfield(entry_id));
    out.extend_from_slice(&bfield(signature_hash));
    out.extend_from_slice(&u64be(1_700_000_000_000 + index));
    out.extend_from_slice(&u64be(0));
    out.extend_from_slice(&bfield(&[]));
    out.extend_from_slice(&bfield(&DOMAIN));
    out.extend_from_slice(&bfield(&JOURNAL));
    out.extend_from_slice(&u64be(seq));
    out.extend_from_slice(&bfield(&REPO_ZERO));
    out.extend_from_slice(&bfield(&[]));
    out.extend_from_slice(&bfield(&[3; WIDTH]));
    out.extend_from_slice(&bfield(&[4; WIDTH]));
    out.extend_from_slice(&bfield(&[5; WIDTH]));
    out.extend_from_slice(&u64be(17));
    out.extend_from_slice(&bfield(identity_root));
    out
}

#[derive(Clone)]
struct BuiltRecord {
    record: ProjectedRecord,
    payload: Vec<u8>,
    package: Package,
    pb: ProjectionBody,
    preimage: PreimageItem,
}

fn build_record(index: u64, prev_entry_hash: Vec<u8>) -> BuiltRecord {
    let hasher = TestHasher;
    let mut payload = identity_v2::TAG.to_vec();
    payload.extend_from_slice(b"/projection-test/");
    payload.extend_from_slice(&index.to_be_bytes());

    let entry_id = sha384(&payload);
    let signature = [b"test-signature-".as_slice(), &index.to_be_bytes()].concat();
    let package = Package {
        role: Role::OriginalSubject,
        signer: pqvcs_server_foundation::id::Digest48::from_array(ACTOR),
        sig_alg: b"test-signature-algorithm".to_vec(),
        sig: signature,
    };
    let packages = vec![package.clone()];
    let package_list = canonical_package_list(&packages);
    let signature_hash = sha384(&package.sig);
    let seq = 100 + index;
    let identity_root = [6; WIDTH].to_vec();
    let envelope = encode_envelope(
        index,
        &prev_entry_hash,
        &entry_id,
        &signature_hash,
        seq,
        &identity_root,
    );
    let envelope_digest = sha384(&envelope);

    // No evidence IDs are required by the identity row. The exact commitment
    // preimage is therefore empty L(ID) concatenated with canonical L(package).
    let mut evidence_preimage = 0u32.to_be_bytes().to_vec();
    evidence_preimage.extend_from_slice(&package_list);
    let evidence_set = sha384(&evidence_preimage);
    let head = [2; WIDTH].to_vec();
    let pb = ProjectionBody {
        journal_log: JOURNAL,
        request: [1; 16],
        actor: ACTOR,
        candidate: entry_id.clone(),
        repo: REPO_ZERO,
        expected_head: head.clone(),
        new_head: head,
        repo_index: index,
        envelope_digest: envelope_digest.clone(),
        identity_size: 17,
        identity_root,
        policy: [3; WIDTH].to_vec(),
        decision: [4; WIDTH].to_vec(),
        evidence_set,
        object_closure: [5; WIDTH].to_vec(),
        witness_policy: [8; 48],
        stamp: 1_700_000_000_000 + index,
    };
    let preimage = PreimageItem {
        seq,
        form: PreimageForm::ProjectedEntry,
        subject: TypedId {
            alg: HashAlg::Sha384,
            digest: entry_id,
        },
        payload: payload.clone(),
        envelope,
        packages,
        evidence: Vec::new(),
    };
    let record = materialize_projection(
        ProjectionInput {
            event: EventType::IdentityCommitted,
            domain: DOMAIN,
            subject_tag: identity_v2::TAG,
            pb: &pb,
            carrier: CarrierKind::Identity,
            expected_index: index,
            preimage: &preimage,
        },
        NativeHash::Sha384,
        &hasher,
    )
    .expect("valid signed projection materializes");
    BuiltRecord {
        record,
        payload,
        package,
        pb,
        preimage,
    }
}

fn build_records(count: usize) -> Vec<BuiltRecord> {
    let mut out = Vec::with_capacity(count);
    let mut previous = vec![0; WIDTH];
    for index in 0..count {
        let built = build_record(index as u64, previous);
        previous = built.record.envelope_digest.clone();
        out.push(built);
    }
    out
}

fn records(built: &[BuiltRecord]) -> Vec<ProjectedRecord> {
    built.iter().map(|item| item.record.clone()).collect()
}

fn cut_for(records: &[ProjectedRecord]) -> LeafCut {
    let leaves: Vec<Vec<u8>> = records
        .iter()
        .map(|record| record.leaf_hash.clone())
        .collect();
    LeafCut {
        size: records.len() as u64,
        root: merkle_root_from_leaf_hashes(&TestHasher, NativeHash::Sha384, &leaves)
            .expect("cut root"),
    }
}

fn contains_subslice(haystack: &[u8], needle: &[u8]) -> bool {
    !needle.is_empty()
        && haystack
            .windows(needle.len())
            .any(|window| window == needle)
}

fn candidate_head_bytes(records: &[ProjectedRecord], cut: &LeafCut) -> Vec<u8> {
    rebuild_verified_tiles(records, cut, NativeHash::Sha384, &TestHasher)
        .expect("rebuild candidate")
        .head
        .encode()
        .expect("encode head")
}

#[test]
fn at09_positive_materializes_reference_head_and_rebuilds_verified_tile_at_exact_cut() {
    let built = build_records(MERKLE_TILE_HASHES + 1);
    let projected = records(&built);
    let cut = cut_for(&projected);
    let rebuilt = rebuild_verified_tiles(&projected, &cut, NativeHash::Sha384, &TestHasher)
        .expect("exact cut rebuild");
    assert_eq!(rebuilt.tiles.len(), 1);
    assert_eq!(rebuilt.tiles[0].bytes.len(), MERKLE_TILE_HASHES * WIDTH);
    assert_eq!(rebuilt.tail_hashes.len(), 1);

    let first = &built[0];
    let package_list = canonical_package_list(std::slice::from_ref(&first.package));
    let mut expected_frame = bfield(&first.record.envelope);
    expected_frame.extend_from_slice(&bfield(&first.payload));
    expected_frame.extend_from_slice(&package_list);
    assert_eq!(first.record.frame_payload, expected_frame);
    let mut leaf_preimage = vec![0];
    leaf_preimage.extend_from_slice(&first.record.envelope);
    assert_eq!(first.record.leaf_hash, sha384(&leaf_preimage));
    let envelope_leaves: Vec<Vec<u8>> = projected
        .iter()
        .map(|record| record.envelope.clone())
        .collect();
    let limits = HarnessLimits {
        max_input_bytes: 1_048_568,
        max_tree_leaves: 1_000_000,
        max_proof_nodes: 64,
        max_cases: 1,
        max_artifact_bytes: 1024,
    };
    let independent_root = merkle_root_oracle(
        &TestHasher,
        HashAlg::Sha384,
        &envelope_leaves,
        cut.size,
        &limits,
    )
    .expect("independent RFC 9162 oracle");
    assert_eq!(cut.root, independent_root);

    let mut installer = make_installer(SimFs::new());
    let outcome = installer
        .publish_exact_cut(
            &projected,
            &cut,
            ProjectionPublishMode::Initialize,
            &TestHasher,
        )
        .expect("initial exact cut publishes");
    let report = match outcome {
        ProjectionPublishOutcome::Published(report) => report,
        ProjectionPublishOutcome::AlreadyPublished(_) => {
            panic!("empty storage cannot be exact retry")
        }
    };
    assert_eq!(report.tiles_created, 1);
    assert_eq!(report.head.tiles.len(), 1);
    assert_eq!(report.head.tail_hashes.len(), 1);

    let tile_path = paths()
        .tile_path(&report.head.tiles[0].digest)
        .expect("tile path");
    assert_eq!(
        installer.storage().volatile_bytes(&tile_path),
        Some(rebuilt.tiles[0].bytes.as_slice())
    );
    assert_eq!(
        installer.storage().durable_bytes(&tile_path),
        Some(rebuilt.tiles[0].bytes.clone())
    );

    let head_bytes = installer
        .storage()
        .volatile_bytes(paths().head())
        .expect("head object");
    assert!(!contains_subslice(head_bytes, &first.payload));
    assert!(!contains_subslice(head_bytes, &first.package.sig));
    assert!(!contains_subslice(head_bytes, &package_list));

    let metadata_before = installer
        .storage()
        .volatile_metadata(paths().head())
        .expect("head metadata");
    let retry = installer
        .publish_exact_cut(
            &projected,
            &cut,
            ProjectionPublishMode::Initialize,
            &TestHasher,
        )
        .expect("exact retry succeeds");
    assert!(matches!(
        retry,
        ProjectionPublishOutcome::AlreadyPublished(_)
    ));
    assert_eq!(
        installer.storage().volatile_metadata(paths().head()),
        Some(metadata_before)
    );
}

#[test]
fn at09_mutants_wrong_signed_references_fail_exactly() {
    let built = build_record(0, vec![0; WIDTH]);
    let hasher = TestHasher;
    let materialize = |pb: &ProjectionBody, preimage: &PreimageItem| {
        materialize_projection(
            ProjectionInput {
                event: EventType::IdentityCommitted,
                domain: DOMAIN,
                subject_tag: identity_v2::TAG,
                pb,
                carrier: CarrierKind::Identity,
                expected_index: 0,
                preimage,
            },
            NativeHash::Sha384,
            &hasher,
        )
    };

    let mut bad_payload = built.preimage.clone();
    let last = bad_payload.payload.len() - 1;
    bad_payload.payload[last] ^= 1;
    assert!(matches!(
        materialize(&built.pb, &bad_payload),
        Err(ProjectionError::CandidateMismatch)
    ));

    let mut bad_envelope = built.preimage.clone();
    let last = bad_envelope.envelope.len() - 1;
    bad_envelope.envelope[last] ^= 1;
    assert!(matches!(
        materialize(&built.pb, &bad_envelope),
        Err(ProjectionError::EnvelopeDigestMismatch)
    ));

    let mut extra_evidence = built.preimage.clone();
    extra_evidence.evidence.push(TypedId {
        alg: HashAlg::Sha384,
        digest: [11; WIDTH].to_vec(),
    });
    assert!(matches!(
        materialize(&built.pb, &extra_evidence),
        Err(ProjectionError::Carrier(
            pqvcs_server_proofs::projected_carrier::CarrierError::EvidenceMismatch
        ))
    ));

    let mut wrong_actor = built.pb.clone();
    wrong_actor.actor = [12; 48];
    assert!(matches!(
        materialize(&wrong_actor, &built.preimage),
        Err(ProjectionError::PackageShape)
    ));

    let mut bad_sig_preimage = built.preimage.clone();
    bad_sig_preimage.packages[0].sig[0] ^= 1;
    let mut bad_sig_pb = built.pb.clone();
    let package_list = canonical_package_list(&bad_sig_preimage.packages);
    let mut evidence_preimage = 0u32.to_be_bytes().to_vec();
    evidence_preimage.extend_from_slice(&package_list);
    bad_sig_pb.evidence_set = sha384(&evidence_preimage);
    assert!(matches!(
        materialize(&bad_sig_pb, &bad_sig_preimage),
        Err(ProjectionError::SignatureHashMismatch)
    ));
}

#[test]
fn at09_mutants_wrong_cut_or_mutated_immutable_tile_fail_without_head_update() {
    let built = build_records(3);
    let projected = records(&built);
    let cut = cut_for(&projected);

    let mut installer = make_installer(SimFs::new());
    let short = &projected[..2];
    assert!(matches!(
        installer.publish_exact_cut(short, &cut, ProjectionPublishMode::Initialize, &TestHasher),
        Err(ProjectionError::CutIncomplete { .. })
    ));
    assert!(installer.storage().volatile_snapshot().is_empty());

    let mut wrong_cut = cut.clone();
    wrong_cut.root[0] ^= 1;
    assert!(matches!(
        installer.publish_exact_cut(
            &projected,
            &wrong_cut,
            ProjectionPublishMode::Initialize,
            &TestHasher,
        ),
        Err(ProjectionError::RootMismatch)
    ));
    assert!(installer.storage().volatile_snapshot().is_empty());

    installer
        .publish_exact_cut(
            &projected,
            &cut,
            ProjectionPublishMode::Initialize,
            &TestHasher,
        )
        .expect("publish correct cut");
    let before_head = installer
        .storage()
        .volatile_bytes(paths().head())
        .expect("head")
        .to_vec();

    // A backend or operator that wrongly replaces a no-replace tile does not
    // make the projection accept it: exact retry reads the winner and refuses.
    let rebuilt =
        rebuild_verified_tiles(&projected, &cut, NativeHash::Sha384, &TestHasher).expect("rebuild");
    if rebuilt.tiles.is_empty() {
        // Three leaves have no full immutable tile, so use a 256-leaf cut for
        // this mutation leg.
        let built_wide = build_records(MERKLE_TILE_HASHES);
        let wide = records(&built_wide);
        let wide_cut = cut_for(&wide);
        let mut wide_installer = make_installer(SimFs::new());
        wide_installer
            .publish_exact_cut(
                &wide,
                &wide_cut,
                ProjectionPublishMode::Initialize,
                &TestHasher,
            )
            .expect("publish tile cut");
        let wide_rebuilt =
            rebuild_verified_tiles(&wide, &wide_cut, NativeHash::Sha384, &TestHasher)
                .expect("rebuild wide");
        let tile = &wide_rebuilt.tiles[0];
        let tile_path = paths().tile_path(&tile.digest).expect("tile path");
        let metadata = wide_installer
            .storage()
            .volatile_metadata(&tile_path)
            .expect("tile metadata");
        let mut mutated = tile.bytes.clone();
        mutated[0] ^= 1;
        wide_installer
            .storage_mut()
            .publish(
                &tile_path,
                &mutated,
                PublishMode::ReplaceExpected {
                    generation: metadata.0,
                    fence: metadata.1,
                },
            )
            .expect("inject mutated tile");
        let head_before = wide_installer
            .storage()
            .volatile_bytes(paths().head())
            .expect("wide head")
            .to_vec();
        assert!(matches!(
            wide_installer.publish_exact_cut(
                &wide,
                &wide_cut,
                ProjectionPublishMode::Initialize,
                &TestHasher,
            ),
            Err(ProjectionError::TileMismatch { index: 0 })
        ));
        assert_eq!(
            wide_installer.storage().volatile_bytes(paths().head()),
            Some(head_before.as_slice())
        );
    }
    assert_eq!(
        installer.storage().volatile_bytes(paths().head()),
        Some(before_head.as_slice())
    );
}

#[test]
fn atc02_crash_before_or_after_every_publish_operation_exact_retry_converges() {
    let built = build_records(MERKLE_TILE_HASHES);
    let projected = records(&built);
    let cut = cut_for(&projected);
    let candidate_head = candidate_head_bytes(&projected, &cut);
    let rebuilt =
        rebuild_verified_tiles(&projected, &cut, NativeHash::Sha384, &TestHasher).expect("rebuild");
    let tile_path = paths()
        .tile_path(&rebuilt.tiles[0].digest)
        .expect("tile path");

    let seed = SimFs::new();
    let runs = seed
        .enumerate_distinct_crashes({
            let projected = projected.clone();
            let cut = cut.clone();
            move |fs| {
                let mut current = make_installer(std::mem::take(fs));
                current
                    .publish_exact_cut(
                        &projected,
                        &cut,
                        ProjectionPublishMode::Initialize,
                        &TestHasher,
                    )
                    .expect("crash-enumerated publish completes");
                *fs = current.into_storage();
            }
        })
        .expect("enumerate projection publish crash points");
    assert!(
        runs.len() >= 2,
        "publish should expose distinct pre-publish and post-publish crash states"
    );

    let mut saw_published = false;
    let mut saw_already_published = false;
    for run in runs {
        let crashed = run.into_fs();
        let mut retry = make_installer(crashed);
        let outcome = retry
            .publish_exact_cut(
                &projected,
                &cut,
                ProjectionPublishMode::Initialize,
                &TestHasher,
            )
            .expect("every crash point retries exactly");
        saw_published |= matches!(outcome, ProjectionPublishOutcome::Published(_));
        saw_already_published |= matches!(outcome, ProjectionPublishOutcome::AlreadyPublished(_));
        assert_eq!(
            retry.storage().volatile_bytes(paths().head()),
            Some(candidate_head.as_slice())
        );
        assert_eq!(
            retry.storage().durable_bytes(paths().head()),
            Some(candidate_head.clone())
        );
        assert_eq!(
            retry.storage().volatile_bytes(&tile_path),
            Some(rebuilt.tiles[0].bytes.as_slice())
        );
        assert_eq!(
            retry.storage().durable_bytes(&tile_path),
            Some(rebuilt.tiles[0].bytes.clone())
        );
    }
    assert!(
        saw_published,
        "at least one pre-publish crash point must complete publication on retry"
    );
    assert!(
        saw_already_published,
        "at least one post-publish crash point must exercise exact retry"
    );
}

#[test]
fn atc02_stale_generation_cannot_publish_and_leaves_committed_head_unchanged() {
    let built = build_records(MERKLE_TILE_HASHES);
    let all = records(&built);
    let initial = &all[..MERKLE_TILE_HASHES - 1];
    let initial_cut = cut_for(initial);
    let final_cut = cut_for(&all);

    let mut installer = make_installer(SimFs::new());
    let first = installer
        .publish_exact_cut(
            initial,
            &initial_cut,
            ProjectionPublishMode::Initialize,
            &TestHasher,
        )
        .expect("initial publish");
    let receipt = match first {
        ProjectionPublishOutcome::Published(report) => report.receipt.expect("receipt"),
        ProjectionPublishOutcome::AlreadyPublished(_) => panic!("initial publish must publish"),
    };
    let committed_before = installer
        .storage()
        .volatile_bytes(paths().head())
        .expect("initial head")
        .to_vec();
    let metadata_before = installer
        .storage()
        .volatile_metadata(paths().head())
        .expect("initial metadata");

    let stale = installer.publish_exact_cut(
        &all,
        &final_cut,
        ProjectionPublishMode::ReplaceExpected {
            generation: receipt.generation + 1,
            fence: receipt.fence,
        },
        &TestHasher,
    );
    assert!(matches!(
        stale,
        Err(ProjectionError::StaleGeneration {
            expected,
            actual
        }) if expected == receipt.generation + 1 && actual == receipt.generation
    ));
    assert_eq!(
        installer.storage().volatile_bytes(paths().head()),
        Some(committed_before.as_slice())
    );
    assert_eq!(
        installer.storage().volatile_metadata(paths().head()),
        Some(metadata_before)
    );
    // The refused stale generation stopped before creating the first immutable tile.
    let final_rebuilt = rebuild_verified_tiles(&all, &final_cut, NativeHash::Sha384, &TestHasher)
        .expect("final rebuild");
    let tile_path = paths()
        .tile_path(&final_rebuilt.tiles[0].digest)
        .expect("tile path");
    assert!(installer.storage().volatile_bytes(&tile_path).is_none());

    let second = installer
        .publish_exact_cut(
            &all,
            &final_cut,
            ProjectionPublishMode::ReplaceExpected {
                generation: receipt.generation,
                fence: receipt.fence,
            },
            &TestHasher,
        )
        .expect("current generation publishes");
    assert!(matches!(second, ProjectionPublishOutcome::Published(_)));
    assert_eq!(
        installer.storage().volatile_bytes(&tile_path),
        Some(final_rebuilt.tiles[0].bytes.as_slice())
    );
}

#[test]
fn atc02_matching_head_stale_generation_or_fence_makes_no_storage_writes() {
    let built = build_records(MERKLE_TILE_HASHES);
    let projected = records(&built);
    let cut = cut_for(&projected);
    let head_bytes = candidate_head_bytes(&projected, &cut);
    let rebuilt =
        rebuild_verified_tiles(&projected, &cut, NativeHash::Sha384, &TestHasher).expect("rebuild");
    let tile_path = paths()
        .tile_path(&rebuilt.tiles[0].digest)
        .expect("tile path");

    let mut installer = make_installer(SimFs::new());
    installer
        .storage_mut()
        .publish(paths().head(), &head_bytes, PublishMode::NoReplace)
        .expect("inject matching head without its tile");
    let (generation, fence) = installer
        .storage()
        .volatile_metadata(paths().head())
        .expect("injected head metadata");
    assert!(installer.storage().volatile_bytes(&tile_path).is_none());

    let snapshot_before = installer.storage().volatile_snapshot();
    let counts_before = installer.storage().counts();
    let assert_no_writes = |installer: &ProjectionInstaller<SimFs>| {
        let counts = installer.storage().counts();
        assert_eq!(counts.create_exclusive, counts_before.create_exclusive);
        assert_eq!(counts.publish, counts_before.publish);
        assert_eq!(counts.sync_dir, counts_before.sync_dir);
        assert_eq!(installer.storage().volatile_snapshot(), snapshot_before);
    };

    let stale_generation = installer.publish_exact_cut(
        &projected,
        &cut,
        ProjectionPublishMode::ReplaceExpected {
            generation: generation + 1,
            fence,
        },
        &TestHasher,
    );
    assert!(matches!(
        stale_generation,
        Err(ProjectionError::StaleGeneration {
            expected,
            actual
        }) if expected == generation + 1 && actual == generation
    ));
    assert_no_writes(&installer);

    let stale_fence = installer.publish_exact_cut(
        &projected,
        &cut,
        ProjectionPublishMode::ReplaceExpected {
            generation,
            fence: FenceToken::new(fence.get() + 1),
        },
        &TestHasher,
    );
    assert!(matches!(
        stale_fence,
        Err(ProjectionError::StaleFence { expected, actual })
            if expected == fence.get() + 1 && actual == fence.get()
    ));
    assert_no_writes(&installer);

    let exact_retry = installer.publish_exact_cut(
        &projected,
        &cut,
        ProjectionPublishMode::ReplaceExpected { generation, fence },
        &TestHasher,
    );
    assert!(matches!(
        exact_retry,
        Ok(ProjectionPublishOutcome::AlreadyPublished(_))
    ));
    assert_eq!(
        installer.storage().volatile_bytes(&tile_path),
        Some(rebuilt.tiles[0].bytes.as_slice())
    );
}
