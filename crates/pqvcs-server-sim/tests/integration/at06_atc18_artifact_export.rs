//! AT-06/AT-C18 artifact evidence export: cold genesis binding, unchanged `.pqsig`, scoped role 9, completion and privacy.

use std::collections::BTreeSet;
use std::fmt;

use pqvcs_server_error::error::StorageFailure;
use pqvcs_server_foundation::config::{Profile, ProfileSet};
use pqvcs_server_foundation::rec_codec::{put_b, put_n, put_u64, Ctx, HashAlg, TypedId};
use pqvcs_server_foundation::storage::{FenceToken, PublishReceipt};
use pqvcs_server_hosted::artifact_export::{
    authorize_artifact_export, export_artifact_evidence, ArtifactEvidenceProvenance,
    ArtifactEvidenceSource, ArtifactExportAuthorizationInput, ArtifactExportEntitlement,
    ArtifactExportError, ArtifactExportEvidence, ArtifactExportScope, ArtifactExportSelector,
};
use pqvcs_server_hosted::artifact_ingest::{
    decode_statement, role9_signing_input, ArtifactDestination, ArtifactSignatureVerifier,
    TAG as ARTIFACT_TAG,
};
use pqvcs_server_identity::authority_event::{AuthorityEvent, Body, EventType, ProjectionBody};
use pqvcs_server_identity::certificate_lifecycle::typed_key_ids;
use pqvcs_server_identity::endorsement::Role;
use pqvcs_server_identity::verify::{
    ApprovalAssurance, AuthorizationStatus, FreshnessStatus, IntegrityStatus, LegacyUnbound,
    OrderStatus, RedactionStatus, StrictWitnessStatus, TimeTier, VerifierStatus,
    WitnessQuorumStatus,
};
use pqvcs_server_ops::envelope_v2::EnvelopeV2;
use pqvcs_server_proofs::external_pin::PinFile;
use pqvcs_server_proofs::manifest_subject_replay::{ArtifactPromotionFacts, ReplayedSubject};
use pqvcs_server_proofs::offline_bundle::{
    OfflineBundleBudget, OfflineBundleChunkSink, OfflineBundleExportSpool, OfflineBundleInput,
    OfflineBundleSectionInput,
};
use pqvcs_server_proofs::projected_carrier::CarrierKind;
use pqvcs_server_proofs::proof_checkpoints::{ProofCheckpointBasis, ProofCheckpointReport};
use pqvcs_server_proofs::proof_composition::{
    ProofCompletion, ProofComposition, ProofCompositionRequirements, ProofSubjectPin,
};
use pqvcs_server_proofs::proof_preimage::{NativeHasher, PreimageForm, PreimageItem};
use pqvcs_wire::capsule::{Id, SubjectKind};

const DOMAIN: [u8; 16] = [1; 16];
const JOURNAL: [u8; 16] = [2; 16];
const REPO: [u8; 16] = [3; 16];
const TARGET: [u8; 16] = [4; 16];
const SEQ: u64 = 41;
const INDEX: u64 = 6;
const ALG: &[u8] = b"ML-DSA-87";

fn fake_hash(alg: HashAlg, bytes: &[u8]) -> Option<Vec<u8>> {
    let mut out = vec![0u8; alg.width()];
    for (i, byte) in bytes.iter().enumerate() {
        let slot = i % alg.width();
        out[slot] ^= byte.rotate_left((i % 8) as u32);
    }
    for (i, byte) in out.iter_mut().enumerate() {
        *byte ^= (i as u8).wrapping_mul(17).wrapping_add(3);
    }
    Some(out)
}
fn hash(bytes: &[u8]) -> Vec<u8> {
    fake_hash(HashAlg::Sha384, bytes).expect("hash")
}
fn capsule_id(id: &TypedId) -> Id {
    (id.alg.name().to_vec(), id.digest.clone())
}
fn u64be(value: u64) -> Vec<u8> {
    value.to_be_bytes().to_vec()
}
fn b32(bytes: &[u8]) -> Vec<u8> {
    let mut out = u32::try_from(bytes.len())
        .expect("test length")
        .to_be_bytes()
        .to_vec();
    out.extend_from_slice(bytes);
    out
}
fn list32(items: &[Vec<u8>]) -> Vec<u8> {
    let mut out = u32::try_from(items.len())
        .expect("test count")
        .to_be_bytes()
        .to_vec();
    for item in items {
        out.extend_from_slice(item);
    }
    out
}
fn d16(bytes: [u8; 16]) -> Vec<u8> {
    b32(&bytes)
}
fn k48(bytes: [u8; 48]) -> Vec<u8> {
    b32(&bytes)
}
fn wire_id(id: &TypedId) -> Vec<u8> {
    [b32(id.alg.name()), b32(&id.digest)].concat()
}

struct Key {
    public: Vec<u8>,
    signer: [u8; 48],
}
impl Key {
    fn new() -> Self {
        let public = vec![0x42; 2592];
        let (_, components) = typed_key_ids(ALG, &public).expect("typed key");
        Self {
            public,
            signer: components[0],
        }
    }
    fn sign(input: &[u8]) -> Vec<u8> {
        [b"test-signature:".as_slice(), input].concat()
    }
}

struct Verifier;
impl ArtifactSignatureVerifier for Verifier {
    fn verify_artifact_signature(
        &self,
        algorithm: &[u8],
        _public_key: &[u8],
        input: &[u8],
        signature: &[u8],
    ) -> bool {
        algorithm == ALG && signature == Key::sign(input)
    }
}
struct TestHasher;
impl NativeHasher for TestHasher {
    fn hash(&self, alg: HashAlg, bytes: &[u8]) -> Option<Vec<u8>> {
        fake_hash(alg, bytes)
    }
}

fn statement(key: &Key, artifact: &TypedId) -> Vec<u8> {
    let mut out = ARTIFACT_TAG.to_vec();
    put_b(&mut out, b"pqvcs-profile-strict-v1").unwrap();
    put_b(&mut out, ALG).unwrap();
    put_n(&mut out, 1).unwrap();
    put_b(&mut out, &key.signer).unwrap();
    put_b(&mut out, ALG).unwrap();
    put_b(&mut out, &key.public).unwrap();
    put_b(&mut out, artifact.alg.name()).unwrap();
    put_b(&mut out, &artifact.digest).unwrap();
    put_u64(&mut out, 100);
    for claim in [
        b"artifact".as_slice(),
        b"repo".as_slice(),
        b"rev".as_slice(),
        b"".as_slice(),
        b"ci".as_slice(),
    ] {
        put_b(&mut out, claim).unwrap();
    }
    put_u64(&mut out, 1_700_000_000_000);
    out
}

use pqvcs_server_sim_test_support::release_closure::package;

fn genesis_event() -> Vec<u8> {
    let admin = |a: u8| [d16([a; 16]), b32(&[a; 8])].concat();
    let recovery = [
        u64be(2),
        u64be(2),
        u64be(1),
        list32(&[admin(1), admin(2)]),
        b32(b""),
        b32(b"notice-pk"),
    ]
    .concat();
    let op = |a: u8| {
        [
            d16([a; 16]),
            list32(&[b32(b"note-a"), b32(b"note-b")]),
            b32(b"strict-pk"),
            b32(b"monitor-pk"),
        ]
        .concat()
    };
    let roster = [
        d16([0x50; 16]),
        b32(b"example.org/log"),
        u64be(0),
        u64be(1),
        u64be(2),
        list32(&[op(1), op(2), op(3)]),
    ]
    .concat();
    let mut typed = b32(ALG);
    typed.extend(b32(&[0x77; 32]));
    [
        b"pqvcs/authority-event/v1\0".to_vec(),
        u64be(0),
        d16(DOMAIN),
        u64be(0),
        b32(b""),
        d16(JOURNAL),
        d16([0x55; 16]),
        b32(b"pqvcs-profile-strict-v1"),
        b32(b"sha384"),
        b32(b"pqvcs-profile-strict-v1"),
        b32(b"HSS-LMS-SHA256-H15-W4"),
        b32(&[0x60; 60]),
        k48([0x61; 48]),
        b32(b"region"),
        b32(&recovery),
        b32(b"policy-v1-bytes"),
        list32(&[k48([0x21; 48]), k48([0x22; 48])]),
        b32(b"origin"),
        k48([0x30; 48]),
        u64be(2),
        list32(&[]),
        u64be(1_700_000_000_000),
        d16([0x40; 16]),
        k48([0x41; 48]),
        b32(&typed),
        u64be(0),
        b32(&roster),
        u64be(1),
    ]
    .concat()
}

fn bootstrap_item(genesis: &[u8]) -> Vec<u8> {
    let container = [
        b32(genesis),
        b32(b"root-package"),
        list32(&[]),
        list32(&[]),
        list32(&[]),
    ]
    .concat();
    [u64be(0), b32(&container)].concat()
}

fn pin(genesis: &[u8]) -> PinFile {
    PinFile {
        domain: DOMAIN,
        genesis: TypedId::sha384(hash(genesis)),
        root_profile: b"pqvcs-profile-strict-v1".to_vec(),
        root_alg: b"HSS-LMS-SHA256-H15-W4".to_vec(),
        root_public: vec![0x60; 60],
        root_id: [0x61; 48],
        native_hash: b"sha384".to_vec(),
        region: b"region".to_vec(),
        owner: [0x40; 16],
        owner_typed_pk: b"owner".to_vec(),
        recovery: [1; 48],
        policy: [2; 48],
        origin: b"origin".to_vec(),
        roster: [0x30; 48],
        publisher_note_key: b"note-a".to_vec(),
        write_floor: 2,
        storage_role: 1,
        legacy: Vec::new(),
    }
}

struct Fixture {
    key: Key,
    artifact: TypedId,
    subject_id: TypedId,
    destination: ArtifactDestination,
    preimage_item: Vec<u8>,
    trust_item: Vec<u8>,
    manifest: Vec<u8>,
    pin: PinFile,
    composition: ProofComposition,
    checkpoint: ProofCheckpointReport,
    replayed: ReplayedSubject,
}

fn fixture() -> Fixture {
    let key = Key::new();
    let artifact = TypedId::sha384(hash(b"artifact-content"));
    let payload = statement(&key, &artifact);
    let subject_id = TypedId::sha384(hash(&payload));
    let destination = ArtifactDestination {
        ctx: Ctx {
            domain: DOMAIN,
            journal: JOURNAL,
            repo: Some(REPO),
            target_log: TARGET,
            policy_epoch: 7,
        },
        profile: Profile::Strict,
        native_hash: HashAlg::Sha384,
        parent: [5; 48],
        prior_policy: [6; 48],
        account: [7; 16],
        lineage: [8; 16],
        nonce: [9; 16],
        acceptance_upper_ms: 1_000,
    };
    let decoded = decode_statement(&payload, &ProfileSet::all()).expect("statement");
    let role9_input = role9_signing_input(&destination, &decoded, &payload).expect("role9 input");
    let role1_sig = Key::sign(&payload);
    let packages = vec![
        package(Role::OriginalSubject, key.signer, role1_sig.clone()),
        package(
            Role::ScopedArtifactPromotion,
            key.signer,
            Key::sign(&role9_input),
        ),
    ];
    let preimage = PreimageItem {
        seq: SEQ,
        form: PreimageForm::ProjectedEntry,
        subject: subject_id.clone(),
        payload: payload.clone(),
        envelope: b"stored-envelope".to_vec(),
        packages,
        evidence: Vec::new(),
    };
    let preimage_item = preimage.encode().expect("preimage");
    let genesis = genesis_event();
    assert!(
        pqvcs_server_identity::authority_event::decode(&genesis, &ProfileSet::all()).is_ok(),
        "genesis fixture must decode"
    );
    let trust_item = bootstrap_item(&genesis);
    let manifest = [
        u64be(2),
        d16(DOMAIN),
        d16(REPO),
        wire_id(&subject_id),
        wire_id(&artifact),
        u64be(SEQ),
        u64be(INDEX),
        list32(&[]),
        list32(&[]),
    ]
    .concat();
    let subject_pin = ProofSubjectPin {
        kind: SubjectKind::Artifact,
        domain: DOMAIN,
        repo: REPO,
        journal_log: JOURNAL,
        target_log: TARGET,
        subject: subject_id.clone(),
        result: artifact.clone(),
        seq: SEQ,
        index: INDEX,
        objects: BTreeSet::new(),
        statements: BTreeSet::new(),
    };
    let composition = ProofComposition {
        completion: ProofCompletion::Complete,
        missing_dependencies: BTreeSet::new(),
        subject: subject_pin,
        status: VerifierStatus {
            integrity: IntegrityStatus::Passed,
            order: OrderStatus::Ordered,
            authorization: AuthorizationStatus::Authorized,
            witness_quorum: WitnessQuorumStatus::NotRequired,
            strict_witness: StrictWitnessStatus::NotRequired,
            freshness: FreshnessStatus::NotEvaluated,
            time_tier: TimeTier::Unknown,
            time_interval_ms: None,
            approval_assurance: ApprovalAssurance::NotRequired,
            legacy_unbound: LegacyUnbound::NotLegacy,
            redaction_status: RedactionStatus::NotRedacted,
            flags: BTreeSet::new(),
        },
        journal_coverage: Some((0, SEQ)),
        publication_covering_size: Some(1),
        publication_max_cut: Some(SEQ),
        requirements: ProofCompositionRequirements::structural(),
    };
    let projection = ProjectionBody {
        journal_log: JOURNAL,
        request: [1; 16],
        actor: key.signer,
        candidate: subject_id.digest.clone(),
        repo: REPO,
        expected_head: vec![0; 48],
        new_head: vec![0; 48],
        repo_index: INDEX,
        envelope_digest: vec![2; 48],
        identity_size: 1,
        identity_root: vec![3; 48],
        policy: vec![6; 48],
        decision: vec![4; 48],
        evidence_set: vec![5; 48],
        object_closure: vec![6; 48],
        witness_policy: [8; 48],
        stamp: 1,
    };
    let replayed = ReplayedSubject {
        kind: SubjectKind::Artifact,
        journal_event: AuthorityEvent {
            event_type: EventType::ArtifactAccepted,
            domain: DOMAIN,
            seq: SEQ,
            prev_header_hash: vec![9; 48],
            body: Body::Projection(Box::new(projection)),
        },
        envelope: EnvelopeV2 {
            index: INDEX,
            prev_entry_hash: vec![0; 48],
            entry_id: subject_id.digest.clone(),
            signature_hash: hash(&role1_sig),
            server_time_ms: 1,
            identity_position: 1,
            domain: DOMAIN,
            journal: JOURNAL,
            seq: SEQ,
            repo: REPO,
            merge_record: Vec::new(),
            evidence_ref: vec![4; 48],
            policy_ref: vec![6; 48],
            time_ref: vec![5; 48],
            identity_size: 1,
            identity_root: vec![3; 48],
        },
        carrier: CarrierKind::Flog,
        artifact_object: Some(artifact.clone()),
        land_result: None,
        receipt_envelope: None,
    };
    Fixture {
        key,
        artifact,
        subject_id,
        destination,
        preimage_item,
        trust_item,
        manifest,
        pin: pin(&genesis),
        composition,
        checkpoint: ProofCheckpointReport {
            completion: ProofCompletion::Complete,
            basis: Some(ProofCheckpointBasis::ColdComplete),
            missing_dependencies: BTreeSet::new(),
            successor: None,
        },
        replayed,
    }
}

struct Source<'f> {
    fixture: &'f Fixture,
    preimage_item: &'f [u8],
    checkpoint: &'f ProofCheckpointReport,
    composition: &'f ProofComposition,
    destination: &'f ArtifactDestination,
    promotion_facts: ArtifactPromotionFacts,
    provenance: ArtifactEvidenceProvenance,
    receipt: bool,
    probes: usize,
}
impl fmt::Debug for Source<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Source")
            .field("probes", &self.probes)
            .finish()
    }
}
impl<'f> ArtifactEvidenceSource for Source<'f> {
    fn scoped_artifact_evidence<'a>(
        &'a mut self,
        _permit: &pqvcs_server_hosted::artifact_export::ArtifactExportPermit,
    ) -> Result<ArtifactExportEvidence<'a>, ArtifactExportError> {
        self.probes += 1;
        let mut sections = Vec::new();
        for kind in 1..=12u64 {
            let items = match kind {
                1 if self.receipt => vec![&b"land-receipt"[..]],
                6 => vec![self.preimage_item],
                7 => vec![self.fixture.trust_item.as_slice()],
                _ => Vec::new(),
            };
            sections.push(OfflineBundleSectionInput { kind, items });
        }
        Ok(ArtifactExportEvidence {
            bundle: OfflineBundleInput {
                manifest_bytes: &self.fixture.manifest,
                sections,
                profile: Profile::Default,
            },
            composition: self.composition,
            checkpoint: self.checkpoint,
            subject: &self.fixture.replayed,
            promotion_facts: self.promotion_facts,
            destination: self.destination,
            provenance: self.provenance,
        })
    }
}

fn make_source<'f>(f: &'f Fixture) -> Source<'f> {
    Source {
        fixture: f,
        preimage_item: &f.preimage_item,
        checkpoint: &f.checkpoint,
        composition: &f.composition,
        destination: &f.destination,
        promotion_facts: ArtifactPromotionFacts {
            promotion_signature_valid: true,
            release_key_enrolled: true,
            exact_destination_scope: true,
            authorized_at_acceptance: true,
        },
        provenance: ArtifactEvidenceProvenance::DestinationOnly,
        receipt: false,
        probes: 0,
    }
}

#[derive(Debug, Default)]
struct MemorySpool {
    bytes: Vec<u8>,
    published: bool,
}
impl OfflineBundleChunkSink for MemorySpool {
    fn write_chunk(&mut self, bytes: &[u8]) -> Result<(), StorageFailure> {
        self.bytes.extend_from_slice(bytes);
        Ok(())
    }
}
impl OfflineBundleExportSpool for MemorySpool {
    fn sync_data(&mut self) -> Result<(), StorageFailure> {
        Ok(())
    }
    fn staged_len(&mut self) -> Result<u64, StorageFailure> {
        u64::try_from(self.bytes.len()).map_err(|_| StorageFailure::BoundsExceeded)
    }
    fn read_staged_at(&mut self, offset: u64, buf: &mut [u8]) -> Result<usize, StorageFailure> {
        let offset = usize::try_from(offset).map_err(|_| StorageFailure::OutOfRange)?;
        if offset > self.bytes.len() {
            return Err(StorageFailure::OutOfRange);
        }
        let count = (self.bytes.len() - offset).min(buf.len());
        buf[..count].copy_from_slice(&self.bytes[offset..offset + count]);
        Ok(count)
    }
    fn publish_no_replace(&mut self) -> Result<PublishReceipt, StorageFailure> {
        if self.published {
            return Err(StorageFailure::AlreadyExists);
        }
        self.published = true;
        Ok(PublishReceipt {
            generation: 1,
            fence: FenceToken::new(1),
        })
    }
    fn sync_parent(&mut self) -> Result<(), StorageFailure> {
        Ok(())
    }
    fn read_published_at(&mut self, offset: u64, buf: &mut [u8]) -> Result<usize, StorageFailure> {
        self.read_staged_at(offset, buf)
    }
    fn discard_staged(&mut self) -> Result<(), StorageFailure> {
        self.bytes.clear();
        Ok(())
    }
}

fn selector(f: &Fixture) -> ArtifactExportSelector {
    ArtifactExportSelector {
        repo: REPO,
        subject: capsule_id(&f.subject_id),
        result: capsule_id(&f.artifact),
        seq: SEQ,
        index: INDEX,
        profile: Profile::Default,
    }
}
fn scope() -> ArtifactExportScope {
    ArtifactExportScope {
        domain: DOMAIN,
        journal: JOURNAL,
        repo: REPO,
        target_log: TARGET,
        policy_epoch: 7,
    }
}
fn authorization<'a>(
    f: &'a Fixture,
    selector: &'a ArtifactExportSelector,
    entitlement: ArtifactExportEntitlement,
) -> ArtifactExportAuthorizationInput<'a> {
    ArtifactExportAuthorizationInput {
        selector,
        scope: scope(),
        pin: &f.pin,
        entitlement: Some(entitlement),
    }
}
fn run(
    f: &Fixture,
    source: &mut Source<'_>,
    entitlement: ArtifactExportEntitlement,
) -> Result<pqvcs_server_hosted::artifact_export::ArtifactExportReceipt, ArtifactExportError> {
    let selector = selector(f);
    let auth = authorization(f, &selector, entitlement);
    let mut spool = MemorySpool::default();
    export_artifact_evidence(
        &auth,
        source,
        &mut spool,
        &ProfileSet::all(),
        &Verifier,
        &TestHasher,
        &OfflineBundleBudget::default(),
    )
}

#[test]
fn positive_cold_artifact_export_is_complete_and_publishes() {
    let f = fixture();
    let mut source = make_source(&f);
    let receipt = run(&f, &mut source, ArtifactExportEntitlement::FullDomainAudit)
        .expect("valid cold artifact export");
    assert_eq!(receipt.completion, ProofCompletion::Complete);
    assert_eq!(receipt.artifact, f.artifact);
    assert_eq!(receipt.statement, f.subject_id);
    assert_eq!(receipt.signer_key, f.key.signer);
    assert!(receipt.byte_len > 0);
}

#[test]
fn mutated_original_pqsig_is_hard_refusal() {
    let f = fixture();
    let mut preimage = PreimageItem::decode(&f.preimage_item).expect("preimage");
    preimage.packages[0].sig[4] ^= 1;
    let mutated = preimage.encode().expect("encode");
    let mut source = make_source(&f);
    source.preimage_item = &mutated;
    let error = run(&f, &mut source, ArtifactExportEntitlement::FullDomainAudit).unwrap_err();
    assert_eq!(
        error,
        ArtifactExportError::InvalidSignature {
            field: "package.role1.sig"
        }
    );
}

#[test]
fn mutated_scoped_role9_signature_is_hard_refusal() {
    let f = fixture();
    let mut preimage = PreimageItem::decode(&f.preimage_item).expect("preimage");
    preimage.packages[1].sig[4] ^= 1;
    let mutated = preimage.encode().expect("encode");
    let mut source = make_source(&f);
    source.preimage_item = &mutated;
    let error = run(&f, &mut source, ArtifactExportEntitlement::FullDomainAudit).unwrap_err();
    assert_eq!(
        error,
        ArtifactExportError::InvalidSignature {
            field: "package.role9.sig"
        }
    );
}

#[test]
fn wrong_scoped_promotion_or_acceptance_facts_do_not_export() {
    let f = fixture();
    let mut wrong = f.destination.clone();
    wrong.ctx.policy_epoch = 8;
    let mut source = make_source(&f);
    source.destination = &wrong;
    let error = run(&f, &mut source, ArtifactExportEntitlement::FullDomainAudit).unwrap_err();
    assert!(matches!(
        error,
        ArtifactExportError::InvalidEvidence { .. } | ArtifactExportError::InvalidSignature { .. }
    ));

    let mut source = make_source(&f);
    source.promotion_facts.authorized_at_acceptance = false;
    let error = run(&f, &mut source, ArtifactExportEntitlement::FullDomainAudit).unwrap_err();
    assert!(matches!(
        error,
        ArtifactExportError::InvalidEvidence {
            field: "artifactPromotion"
        }
    ));
}

#[test]
fn land_receipt_private_parent_and_genesis_mismatch_are_refused() {
    let f = fixture();
    let mut source = make_source(&f);
    source.receipt = true;
    assert_eq!(
        run(&f, &mut source, ArtifactExportEntitlement::FullDomainAudit).unwrap_err(),
        ArtifactExportError::ArtifactTreatedAsLand
    );

    let mut source = make_source(&f);
    source.provenance = ArtifactEvidenceProvenance::IncludesPrivateParent { domain: [0xaa; 16] };
    assert_eq!(
        run(&f, &mut source, ArtifactExportEntitlement::FullDomainAudit).unwrap_err(),
        ArtifactExportError::PrivateParentDomain
    );

    let mut wrong_pin = f.pin.clone();
    wrong_pin.genesis.digest[0] ^= 1;
    let selector = selector(&f);
    let auth = ArtifactExportAuthorizationInput {
        selector: &selector,
        scope: scope(),
        pin: &wrong_pin,
        entitlement: Some(ArtifactExportEntitlement::FullDomainAudit),
    };
    let mut source = make_source(&f);
    let mut spool = MemorySpool::default();
    let error = export_artifact_evidence(
        &auth,
        &mut source,
        &mut spool,
        &ProfileSet::all(),
        &Verifier,
        &TestHasher,
        &OfflineBundleBudget::default(),
    )
    .unwrap_err();
    assert!(matches!(
        error,
        ArtifactExportError::InvalidEvidence {
            field: "genesis.payloadId"
        }
    ));
}

#[test]
fn ordinary_writer_gets_incomplete_never_complete_and_denial_precedes_probe() {
    let f = fixture();
    let mut source = make_source(&f);
    assert_eq!(
        run(&f, &mut source, ArtifactExportEntitlement::OrdinaryWriter).unwrap_err(),
        ArtifactExportError::CompletionNotAuthorized
    );

    let mut incomplete_comp = f.composition.clone();
    incomplete_comp.completion = ProofCompletion::Incomplete;
    let mut incomplete_checkpoint = f.checkpoint.clone();
    incomplete_checkpoint.completion = ProofCompletion::Incomplete;
    incomplete_checkpoint.basis = None;
    let mut source = make_source(&f);
    source.composition = &incomplete_comp;
    source.checkpoint = &incomplete_checkpoint;
    let receipt = run(&f, &mut source, ArtifactExportEntitlement::OrdinaryWriter)
        .expect("incomplete permitted evidence");
    assert_eq!(receipt.completion, ProofCompletion::Incomplete);

    let selector = selector(&f);
    let auth = ArtifactExportAuthorizationInput {
        selector: &selector,
        scope: scope(),
        pin: &f.pin,
        entitlement: None,
    };
    assert_eq!(
        authorize_artifact_export(&auth).unwrap_err(),
        ArtifactExportError::Concealed
    );

    let mut source = make_source(&f);
    let mut spool = MemorySpool::default();
    assert_eq!(
        export_artifact_evidence(
            &auth,
            &mut source,
            &mut spool,
            &ProfileSet::all(),
            &Verifier,
            &TestHasher,
            &OfflineBundleBudget::default(),
        )
        .unwrap_err(),
        ArtifactExportError::Concealed
    );
    assert_eq!(source.probes, 0, "denial precedes evidence lookup");
    assert!(spool.bytes.is_empty(), "denial writes no export bytes");
}
