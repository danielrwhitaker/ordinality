use std::collections::BTreeMap;

use aws_lc_rs::digest::{digest, SHA384};
use aws_lc_rs::rand::{SecureRandom, SystemRandom};
use pqvcs_server_core::certificate_lifecycle::typed_key_ids;
use pqvcs_server_core::external_pin::PinFile;
use pqvcs_server_core::identity_replay::PURPOSE_LAND;
use pqvcs_server_core::wire::ALG_STRICT;
use pqvcs_server_core::{
    enrollment_pop_input, evaluate_first_land, publish_pins, EnrollmentKeyFacts,
    EnrollmentPinError, EnrollmentPins, EnrollmentRoster, FirstLandProof, FirstLandScope,
    LineageStatus, PinAdvance, PinAssurance, PinPublicationState, PopRefusal, PopVerifier,
    StorageFailure, StorageFs, StorageObjectMetadata, StoragePath, VerifiedHead, POP_CONTEXT,
};
use pqvcs_server_sim::SimStorageFs;

use crate::common::fill_id as id;
fn lenb(bytes: &[u8]) -> Vec<u8> {
    [(bytes.len() as u32).to_be_bytes().to_vec(), bytes.to_vec()].concat()
}

fn pin(seed: u8) -> PinFile {
    PinFile {
        domain: [20; 16],
        genesis: id(seed),
        root_profile: b"pqvcs-profile-strict-v1".to_vec(),
        root_alg: ALG_STRICT.to_vec(),
        root_public: vec![seed; 64],
        root_id: [seed.wrapping_add(1); 48],
        native_hash: b"sha384".to_vec(),
        region: b"test-region".to_vec(),
        owner: [seed.wrapping_add(2); 16],
        owner_typed_pk: [lenb(ALG_STRICT), lenb(&[seed; 2592])].concat(),
        recovery: [seed.wrapping_add(3); 48],
        policy: [seed.wrapping_add(4); 48],
        origin: b"https://server.example.invalid".to_vec(),
        roster: [seed.wrapping_add(5); 48],
        publisher_note_key: vec![seed; 32],
        write_floor: 2,
        storage_role: 1,
        legacy: vec![],
    }
}

fn head(log: u8, size: u64, root: u8) -> VerifiedHead {
    VerifiedHead {
        log: [log; 16],
        size,
        root: id(root),
    }
}

fn heads() -> Vec<VerifiedHead> {
    vec![head(1, 4, 0x31), head(2, 6, 0x32)]
}

fn state() -> EnrollmentPins {
    EnrollmentPins::pinned(pin(40), heads()).expect("pin state")
}

fn advance(state: &EnrollmentPins) -> EnrollmentPins {
    let mut next_heads = heads();
    next_heads[0].size = 5;
    next_heads[0].root = id(0x41);
    state
        .advance(PinAdvance {
            policy_epoch: 1,
            policy_digest: [9; 48],
            write_floor: 3,
            heads: next_heads,
        })
        .expect("advance")
}

fn path() -> StoragePath {
    StoragePath::parse(b".sor/remotes/main.pin").expect("path")
}

fn metadata(sim: &mut SimStorageFs, path: &StoragePath) -> StorageObjectMetadata {
    sim.stat(path).expect("metadata")
}

#[test]
fn atc04_positive_complete_pin_publishes_atomically_and_advances_by_compare() {
    let path = path();
    let original = state();
    let mut sim = SimStorageFs::new();

    let first = publish_pins(
        &mut sim,
        &path,
        PinPublicationState::InitialInstall,
        &original,
    )
    .expect("first publish");
    assert_eq!(first.generation, 0);
    let first_bytes = sim.file_bytes(&path).expect("first bytes").to_vec();
    assert_eq!(
        EnrollmentPins::decode(&first_bytes).expect("decode first"),
        original
    );
    sim.sync_dir(&path.parent()).expect("sync parent");
    assert!(sim.dir_was_synced(&path.parent()));

    let meta = metadata(&mut sim, &path);
    let next = advance(&original);
    let second = publish_pins(
        &mut sim,
        &path,
        PinPublicationState::Established {
            current: Some((first_bytes.as_slice(), meta)),
        },
        &next,
    )
    .expect("compare publish");
    assert_eq!(second.generation, 1);
    assert_eq!(
        EnrollmentPins::decode(sim.file_bytes(&path).expect("next bytes")).expect("decode next"),
        next
    );
}

#[test]
fn atc04_mutant_stale_publish_rollback_or_missing_pin_preserves_durable_state() {
    let path = path();
    let original = state();
    let mut sim = SimStorageFs::new();
    publish_pins(
        &mut sim,
        &path,
        PinPublicationState::InitialInstall,
        &original,
    )
    .expect("first publish");

    assert_eq!(
        publish_pins(
            &mut sim,
            &path,
            PinPublicationState::InitialInstall,
            &original
        ),
        Err(EnrollmentPinError::Storage(StorageFailure::AlreadyExists))
    );
    assert_eq!(
        EnrollmentPins::decode(sim.file_bytes(&path).expect("bytes")).expect("decode"),
        original
    );

    assert_eq!(
        publish_pins(
            &mut sim,
            &path,
            PinPublicationState::Established { current: None },
            &original,
        ),
        Err(EnrollmentPinError::MissingPin)
    );

    let first_bytes = sim.file_bytes(&path).expect("bytes").to_vec();
    let first_meta = metadata(&mut sim, &path);
    let next = advance(&original);
    publish_pins(
        &mut sim,
        &path,
        PinPublicationState::Established {
            current: Some((first_bytes.as_slice(), first_meta)),
        },
        &next,
    )
    .expect("advance publish");
    let next_bytes = sim.file_bytes(&path).expect("next bytes").to_vec();

    assert_eq!(
        publish_pins(
            &mut sim,
            &path,
            PinPublicationState::Established {
                current: Some((next_bytes.as_slice(), first_meta)),
            },
            &next,
        ),
        Err(EnrollmentPinError::Storage(
            StorageFailure::GenerationMismatch {
                expected: 0,
                actual: 1,
            }
        ))
    );

    let next_meta = metadata(&mut sim, &path);
    assert_eq!(
        publish_pins(
            &mut sim,
            &path,
            PinPublicationState::Established {
                current: Some((next_bytes.as_slice(), next_meta)),
            },
            &original,
        ),
        Err(EnrollmentPinError::Rollback {
            field: "writeFloor"
        })
    );
    assert_eq!(
        sim.file_bytes(&path).expect("unchanged bytes"),
        next_bytes.as_slice()
    );
}

fn random_public_key() -> Vec<u8> {
    let mut public = vec![0u8; 2592];
    SystemRandom::new()
        .fill(&mut public)
        .expect("runtime key generation");
    public
}

fn typed_key() -> (Vec<u8>, Vec<u8>, [u8; 48]) {
    let public = random_public_key();
    let typed = [lenb(ALG_STRICT), lenb(&public)].concat();
    let (key, _) = typed_key_ids(ALG_STRICT, &public).expect("key id");
    (typed, public, key)
}

fn mac(algorithm: &[u8], public: &[u8], input: &[u8]) -> Vec<u8> {
    let mut bytes = Vec::new();
    bytes.extend_from_slice(algorithm);
    bytes.extend_from_slice(public);
    bytes.extend_from_slice(input);
    digest(&SHA384, &bytes).as_ref().to_vec()
}

struct TestVerifier;

impl PopVerifier for TestVerifier {
    fn verify_pop(
        &self,
        algorithm: &[u8],
        public_key: &[u8],
        signing_input: &[u8],
        signature: &[u8],
    ) -> Result<(), PopRefusal> {
        if mac(algorithm, public_key, signing_input) == signature {
            Ok(())
        } else {
            Err(PopRefusal)
        }
    }
}

#[derive(Default)]
struct TestRoster {
    keys: BTreeMap<[u8; 48], EnrollmentKeyFacts>,
}

impl EnrollmentRoster for TestRoster {
    fn enrollment_facts(&self, key: &[u8; 48]) -> Option<EnrollmentKeyFacts> {
        self.keys.get(key).copied()
    }
}

fn fixture(
    status: LineageStatus,
) -> (
    EnrollmentPins,
    TestRoster,
    FirstLandScope,
    Vec<u8>,
    Vec<u8>,
    [u8; 48],
) {
    let (typed, public, key) = typed_key();
    let scope = FirstLandScope {
        domain: [20; 16],
        repo_log: [1; 16],
        account: [30; 16],
        lineage: [31; 16],
        policy_epoch: 0,
        nonce: [32; 16],
        acceptance_upper_ms: 999,
    };
    let input = enrollment_pop_input(&scope, &typed).expect("pop input");
    assert!(input.starts_with(POP_CONTEXT));
    let signature = mac(ALG_STRICT, &public, &input);
    let facts = EnrollmentKeyFacts {
        account: [30; 16],
        lineage: [31; 16],
        key,
        status,
        purposes: PURPOSE_LAND,
        not_after_ms: 1_000,
    };
    let mut roster = TestRoster::default();
    roster.keys.insert(key, facts);
    (state(), roster, scope, typed, signature, key)
}

#[test]
fn atc04_positive_committed_enrollment_and_pop_are_required_before_first_land() {
    let (pins, roster, scope, typed, signature, key) = fixture(LineageStatus::Active);
    let proof = FirstLandProof {
        scope,
        lookup_typed_pk: &typed,
        pop_signature: &signature,
    };
    let facts = evaluate_first_land(&pins, &roster, &proof, &TestVerifier).expect("admit");
    assert_eq!(facts.key, key);
    assert_eq!(facts.status, LineageStatus::Active);
}

#[test]
fn atc04_mutant_signers_file_or_pending_key_never_confers_first_land_authority() {
    let (pins, _roster, scope, typed, signature, key) = fixture(LineageStatus::Active);
    let proof = FirstLandProof {
        scope,
        lookup_typed_pk: &typed,
        pop_signature: &signature,
    };
    assert_eq!(
        evaluate_first_land(&pins, &TestRoster::default(), &proof, &TestVerifier),
        Err(EnrollmentPinError::KeyNotEnrolled { key })
    );

    let (pins, roster, scope, typed, signature, key) = fixture(LineageStatus::Pending);
    let proof = FirstLandProof {
        scope,
        lookup_typed_pk: &typed,
        pop_signature: &signature,
    };
    assert_eq!(
        evaluate_first_land(&pins, &roster, &proof, &TestVerifier),
        Err(EnrollmentPinError::PendingKey { key })
    );
}

#[test]
fn atc04_mutant_tofu_and_independent_pin_mismatch_do_not_silently_repin() {
    let tofu = EnrollmentPins::first_contact_unconfirmed(pin(40), heads()).expect("tofu");
    assert_eq!(tofu.assurance(), PinAssurance::FirstContactUnconfirmed);
    assert_eq!(
        tofu.write_allowed(),
        Err(EnrollmentPinError::UnconfirmedFirstContact)
    );
    assert_eq!(
        tofu.confirm(&pin(41)),
        Err(EnrollmentPinError::PinMismatch {
            field: "externalPin"
        })
    );
    let confirmed = tofu.confirm(&pin(40)).expect("confirm exact pin");
    assert_eq!(confirmed.assurance(), PinAssurance::Pinned);
    assert_eq!(confirmed.write_allowed(), Ok(()));
}
