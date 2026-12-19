//! AT-06/AT-C13 release closure: exact native source, artifact evidence,
//! optional tag binding, and explicitly labelled legacy backfill.

use aws_lc_rs::digest::{digest, SHA384, SHA512};
use aws_lc_rs::signature::{
    KeyPair, PqdsaKeyPair, UnparsedPublicKey, ML_DSA_87, ML_DSA_87_SIGNING,
};
use pqvcs_server_core::artifact_ingest::{
    ArtifactEvidenceOnly, EvidenceOnlyReason, PURPOSE_ARTIFACT,
};
use pqvcs_server_core::endorsement::{Package, Role};
use pqvcs_server_core::lineage_stop::LineageStatus;
use pqvcs_server_core::rec_codec::{
    put_b, put_id, put_id_list, put_n, put_u64, Ctx, HashAlg, TypedId,
};
use pqvcs_server_core::release_closure::{
    HistoricalArtifactEvidence, NativeRevisionFacts, NativeSourceResolution, OtherEvidence,
    PromotedArtifactEvidence, ReleaseClosure, ReleaseClosureError, ReleaseClosureInput,
    ReleaseEvidenceResolution, ReleaseProvenance, ReleaseTagFacts, ReleaseTagResolution,
};
use pqvcs_server_core::release_manifest::{ReleaseManifest, TAG};
use pqvcs_server_core::release_monotonicity::{
    promotion_signing_input, ReleaseEvidenceInput, ReleaseKeyFacts, ReleasePrestate,
    ReleaseSignatureVerifier,
};
use pqvcs_server_core::root_operation_recovery::RootOperationOutcome;
use pqvcs_server_core::rootdigest_v2::{self, RootPurpose};
use pqvcs_server_core::wire::ALG_COMPOSITE_RFC;
use pqvcs_server_core::{
    Digest48, Profile, ProfileSet, Remaining, RootKeyType, SignPurpose, SignRequestId,
    VerifiedPackage, VerifiedPackageParts,
};

use crate::common::fill_id as id;
const ALG: &[u8] = b"ML-DSA-87";
const SIG_LEN: usize = 4_627;

struct Key {
    pair: PqdsaKeyPair,
    public: Vec<u8>,
    typed_id: [u8; 48],
    signer: [u8; 48],
}

impl Key {
    fn new() -> Self {
        let pair = PqdsaKeyPair::generate(&ML_DSA_87_SIGNING).unwrap();
        let public = pair.public_key().as_ref().to_vec();
        let (typed_id, components) = pqvcs_server_core::typed_key_ids(ALG, &public).unwrap();
        Self {
            pair,
            public,
            typed_id,
            signer: components.first().copied().unwrap(),
        }
    }

    fn sign(&self, input: &[u8]) -> Vec<u8> {
        let mut signature = vec![0; SIG_LEN];
        self.pair.sign(input, &mut signature).unwrap();
        signature
    }
}

struct Verifier;
impl ReleaseSignatureVerifier for Verifier {
    fn verify_release_key_signature(
        &self,
        algorithm: &[u8],
        public_key: &[u8],
        input: &[u8],
        signature: &[u8],
    ) -> bool {
        algorithm == ALG
            && UnparsedPublicKey::new(&ML_DSA_87, public_key)
                .verify(input, signature)
                .is_ok()
    }

    fn verify_release_root_signature(
        &self,
        root_algorithm: &[u8],
        root_public_key: &[u8],
        digest48: &[u8; 48],
        signature: &[u8],
        q: Option<u32>,
    ) -> bool {
        root_algorithm == ALG_COMPOSITE_RFC
            && signature == expected_root_signature(root_public_key, digest48, q)
    }
}

fn native(algorithm: &[u8], bytes: &[u8]) -> Option<Vec<u8>> {
    match algorithm {
        b"sha384" => Some(digest(&SHA384, bytes).as_ref().to_vec()),
        b"sha512" => Some(digest(&SHA512, bytes).as_ref().to_vec()),
        _ => None,
    }
}

fn expected_root_signature(public: &[u8], digest48: &[u8; 48], q: Option<u32>) -> Vec<u8> {
    let mut input = b"release-root-test-v1\0".to_vec();
    input.extend_from_slice(public);
    input.extend_from_slice(digest48);
    input.extend_from_slice(&q.unwrap_or(u32::MAX).to_be_bytes());
    digest(&SHA384, &input).as_ref().to_vec()
}

fn ctx() -> Ctx {
    Ctx {
        domain: [1; 16],
        journal: [2; 16],
        repo: Some([3; 16]),
        target_log: [4; 16],
        policy_epoch: 7,
    }
}

fn root_pin() -> pqvcs_server_core::certificate_lifecycle::RootPin {
    // Composite public-key shape: ML-DSA-87 bytes followed by an uncompressed
    // P-384 point marker. The verifier seam remains external; the pin itself is
    // still the validated certificate-lifecycle type.
    let mut public = vec![0x52; 2_689];
    *public.get_mut(2_592).unwrap() = 4;
    pqvcs_server_core::certificate_lifecycle::RootPin::new(
        [1; 16],
        Profile::Default,
        ALG_COMPOSITE_RFC.to_vec(),
        public,
    )
    .unwrap()
}

fn prestate() -> ReleasePrestate {
    ReleasePrestate {
        profile: Profile::Strict,
        native_hash: HashAlg::Sha384,
        ctx: ctx(),
        account: [7; 16],
        lineage: [8; 16],
        parent: [5; 48],
        prior_policy: [6; 48],
        acceptance_upper_ms: 1_000,
        log_issuance_root: [0x99; 48],
        independent_approvals_required: 1,
        capability_enabled: true,
    }
}

fn key_facts(key: &Key) -> ReleaseKeyFacts {
    ReleaseKeyFacts {
        typed_key_id: key.typed_id,
        algorithm: ALG.to_vec(),
        public_key: key.public.clone(),
        account: [7; 16],
        lineage: [8; 16],
        status: LineageStatus::Active,
        purposes: PURPOSE_ARTIFACT,
        not_after_ms: 2_000,
    }
}

fn manifest_bytes(key: &Key, channel: &[u8], seq: u64, previous: Option<&TypedId>) -> Vec<u8> {
    let mut out = TAG.to_vec();
    put_b(&mut out, b"pqvcs-profile-strict-v1").unwrap();
    put_b(&mut out, ALG).unwrap();
    put_n(&mut out, 1).unwrap();
    put_b(&mut out, &key.signer).unwrap();
    ctx().encode(&mut out).unwrap();
    put_b(&mut out, channel).unwrap();
    put_u64(&mut out, seq);
    match previous {
        None => put_b(&mut out, &[]).unwrap(),
        Some(previous) => {
            let mut inner = Vec::new();
            put_id(&mut inner, previous).unwrap();
            put_b(&mut out, &inner).unwrap();
        }
    }
    put_b(&mut out, &[9; 16]).unwrap();
    put_id(&mut out, &id(10)).unwrap();
    put_b(&mut out, &[]).unwrap();
    put_id_list(&mut out, &[id(11)]).unwrap();
    put_n(&mut out, 1).unwrap();
    put_b(&mut out, b"a.tar").unwrap();
    put_id(&mut out, &id(12)).unwrap();
    out
}

fn root_parts(
    root: &pqvcs_server_core::certificate_lifecycle::RootPin,
    manifest: &[u8],
) -> (Vec<u8>, [u8; 48], Vec<u8>) {
    let rootdigest = rootdigest_v2::encode(RootPurpose::ReleaseManifest, manifest).unwrap();
    let digest_vec = digest(&SHA384, &rootdigest).as_ref().to_vec();
    let mut digest48 = [0; 48];
    digest48.copy_from_slice(&digest_vec);
    let signature = expected_root_signature(&root.public_key, &digest48, None);
    let mut package = Vec::new();
    put_b(&mut package, manifest).unwrap();
    put_b(&mut package, &root.algorithm).unwrap();
    put_b(&mut package, &[]).unwrap();
    put_b(&mut package, &signature).unwrap();
    (package, digest48, signature)
}

struct Proof {
    promotion: Package,
    root_package: Vec<u8>,
    root_operation: RootOperationOutcome,
}

fn proof(
    key: &Key,
    prestate: &ReleasePrestate,
    root: &pqvcs_server_core::certificate_lifecycle::RootPin,
    manifest: &[u8],
) -> Proof {
    let decoded = ReleaseManifest::decode(manifest).unwrap();
    let input =
        promotion_signing_input(&decoded, manifest, &prestate.parent, &prestate.prior_policy)
            .unwrap();
    let promotion = Package {
        role: Role::ScopedArtifactPromotion,
        signer: Digest48::from_array(key.signer),
        sig_alg: ALG.to_vec(),
        sig: key.sign(&input),
    };
    let (root_package, digest48, signature) = root_parts(root, manifest);
    let verified = VerifiedPackage::new(VerifiedPackageParts {
        request_id: SignRequestId::from_u64(44),
        purpose: SignPurpose::ReleaseManifest,
        digest48: Digest48::from_array(digest48),
        key_type: RootKeyType::Composite,
        signature,
        verification_key: root.public_key.clone(),
        one_time_index: None,
        remaining: Remaining::Unlimited,
    })
    .unwrap();
    Proof {
        promotion,
        root_package,
        root_operation: RootOperationOutcome::Success(Box::new(verified)),
    }
}

struct Fixture {
    key: Key,
    prestate: ReleasePrestate,
    root: pqvcs_server_core::certificate_lifecycle::RootPin,
    facts: ReleaseKeyFacts,
    manifest: Vec<u8>,
    proof: Proof,
}

fn fixture() -> Fixture {
    let key = Key::new();
    let prestate = prestate();
    let root = root_pin();
    let facts = key_facts(&key);
    let manifest = manifest_bytes(&key, b"stable", 1, None);
    let proof = proof(&key, &prestate, &root, &manifest);
    Fixture {
        key,
        prestate,
        root,
        facts,
        manifest,
        proof,
    }
}

fn release_evidence<'a>(
    f: &'a Fixture,
    manifest: &'a [u8],
    proof: &'a Proof,
) -> ReleaseEvidenceInput<'a> {
    ReleaseEvidenceInput {
        manifest_bytes: manifest,
        promotion_endorsement: Some(&proof.promotion),
        root_package: Some(&proof.root_package),
        root_operation: Some(&proof.root_operation),
        independent_approvals: 1,
        release_key: Some(&f.facts),
    }
}

fn source_current() -> NativeSourceResolution {
    NativeSourceResolution::Current(NativeRevisionFacts {
        repo: [9; 16],
        revision: id(10),
    })
}

fn source_legacy() -> NativeSourceResolution {
    NativeSourceResolution::LegacyBackfill(NativeRevisionFacts {
        repo: [9; 16],
        revision: id(10),
    })
}

fn promoted(statement: TypedId, artifact: TypedId) -> ReleaseEvidenceResolution {
    ReleaseEvidenceResolution::ArtifactPromoted(PromotedArtifactEvidence {
        entry: statement.clone(),
        statement,
        artifact,
        ctx: ctx(),
        profile: Profile::Strict,
        seq: 7,
    })
}

fn historical(statement: TypedId, artifact: TypedId) -> ReleaseEvidenceResolution {
    ReleaseEvidenceResolution::ArtifactHistorical(HistoricalArtifactEvidence {
        evidence: ArtifactEvidenceOnly {
            reason: EvidenceOnlyReason::MissingScopedPromotion,
            statement_id: statement,
            artifact,
        },
        evaluated_ctx: ctx(),
        evaluated_profile: Profile::Strict,
    })
}

fn other(id: TypedId) -> ReleaseEvidenceResolution {
    ReleaseEvidenceResolution::Other(OtherEvidence { id })
}

fn tag_current(entry: TypedId) -> ReleaseTagResolution {
    ReleaseTagResolution::Current(ReleaseTagFacts {
        entry,
        repo: [9; 16],
        target_revision: id(10),
    })
}

fn closure_input<'a>(
    f: &'a Fixture,
    manifest: &'a [u8],
    proof: &'a Proof,
    source: &'a NativeSourceResolution,
    tag: Option<&'a ReleaseTagResolution>,
    resolutions: &'a [ReleaseEvidenceResolution],
) -> ReleaseClosureInput<'a> {
    ReleaseClosureInput {
        release: release_evidence(f, manifest, proof),
        source,
        tag,
        evidence: resolutions,
    }
}

fn admit_closure(
    closure: &mut ReleaseClosure,
    f: &Fixture,
    manifest: &[u8],
    proof: &Proof,
    source: &NativeSourceResolution,
    tag: Option<&ReleaseTagResolution>,
    resolutions: &[ReleaseEvidenceResolution],
) -> Result<pqvcs_server_core::release_closure::ReleaseClosureAcceptance, ReleaseClosureError> {
    closure.admit(
        &closure_input(f, manifest, proof, source, tag, resolutions),
        &f.prestate,
        &f.root,
        &ProfileSet::all(),
        &Verifier,
        &native,
    )
}

fn channel_seq(closure: &ReleaseClosure, channel: &[u8]) -> Option<u64> {
    closure.channel_seq([1; 16], [2; 16], Some([3; 16]), [4; 16], channel)
}

fn variant_manifest(
    key: &Key,
    seq: u64,
    previous: Option<&TypedId>,
    tag_entry: Option<TypedId>,
    evidence: Vec<TypedId>,
    artifacts: Vec<pqvcs_server_core::release_manifest::Artifact>,
) -> Vec<u8> {
    let base = manifest_bytes(key, b"stable", seq, previous);
    let mut decoded = ReleaseManifest::decode(&base).unwrap();
    decoded.tag_entry = tag_entry;
    decoded.evidence = evidence;
    decoded.artifacts = artifacts;
    decoded.encode().unwrap()
}

fn variant_proof(f: &Fixture, manifest: &[u8]) -> Proof {
    proof(&f.key, &f.prestate, &f.root, manifest)
}

fn attempt_variant(
    f: &Fixture,
    manifest: &[u8],
    source: &NativeSourceResolution,
    tag: Option<&ReleaseTagResolution>,
    resolutions: &[ReleaseEvidenceResolution],
) -> (
    ReleaseClosure,
    Result<pqvcs_server_core::release_closure::ReleaseClosureAcceptance, ReleaseClosureError>,
) {
    let mut closure = ReleaseClosure::new();
    let proof = variant_proof(f, manifest);
    let result = admit_closure(&mut closure, f, manifest, &proof, source, tag, resolutions);
    (closure, result)
}

#[test]
fn at06_positive_current_closure_binds_source_artifacts_and_optional_tag() {
    let f = fixture();
    let mut closure = ReleaseClosure::new();
    let source = source_current();
    let resolutions = vec![promoted(id(11), id(12))];
    let first = admit_closure(
        &mut closure,
        &f,
        &f.manifest,
        &f.proof,
        &source,
        None,
        &resolutions,
    )
    .unwrap();
    assert_eq!(first.provenance, ReleaseProvenance::Current);
    assert_eq!(first.source_repo, [9; 16]);
    assert_eq!(first.source_revision, id(10));
    assert_eq!(first.tag_entry, None);
    assert_eq!(first.acceptance_upper_ms, f.prestate.acceptance_upper_ms);
    assert_eq!(first.release.channel_seq, 1);
    assert_eq!(first.artifacts.len(), 1);
    let binding = first.artifacts.first().unwrap();
    assert_eq!(binding.artifact, id(12));
    assert_eq!(binding.promoted_evidence, vec![id(11)]);
    assert!(binding.historical_evidence.is_empty());

    let tagged = variant_manifest(
        &f.key,
        2,
        Some(&first.release.manifest_id),
        Some(id(13)),
        vec![id(11)],
        vec![pqvcs_server_core::release_manifest::Artifact {
            name: b"a.tar".to_vec(),
            digest: id(12),
        }],
    );
    let tagged_proof = variant_proof(&f, &tagged);
    let tag = tag_current(id(13));
    let second = admit_closure(
        &mut closure,
        &f,
        &tagged,
        &tagged_proof,
        &source,
        Some(&tag),
        &resolutions,
    )
    .unwrap();
    assert_eq!(second.release.channel_seq, 2);
    assert_eq!(second.tag_entry, Some(id(13)));
    assert_eq!(second.provenance, ReleaseProvenance::Current);
    assert_eq!(channel_seq(&closure, b"stable"), Some(2));
}

#[test]
fn atc13_legacy_backfill_is_labelled_without_promotion_or_backdating() {
    let f = fixture();
    let mut closure = ReleaseClosure::new();
    let source = source_legacy();
    let resolutions = vec![historical(id(11), id(12))];
    let accepted = admit_closure(
        &mut closure,
        &f,
        &f.manifest,
        &f.proof,
        &source,
        None,
        &resolutions,
    )
    .unwrap();
    assert_eq!(accepted.provenance, ReleaseProvenance::LegacyBackfill);
    assert_eq!(accepted.acceptance_upper_ms, 1_000);
    let binding = accepted.artifacts.first().unwrap();
    assert!(binding.promoted_evidence.is_empty());
    assert_eq!(binding.historical_evidence, vec![id(11)]);
    assert_eq!(channel_seq(&closure, b"stable"), Some(1));

    // Historical evidence is not an artifact-log promotion claim even though
    // the current release closure itself is admitted at sequence 1.
    assert_eq!(accepted.release.channel_seq, 1);
}

#[test]
fn atc13_source_revision_repository_and_partition_mismatch_refuse_without_mutation() {
    let f = fixture();
    let resolutions = vec![promoted(id(11), id(12))];

    for source in [
        NativeSourceResolution::Current(NativeRevisionFacts {
            repo: [0xee; 16],
            revision: id(10),
        }),
        NativeSourceResolution::Current(NativeRevisionFacts {
            repo: [9; 16],
            revision: id(0xee),
        }),
    ] {
        let (closure, result) = attempt_variant(&f, &f.manifest, &source, None, &resolutions);
        assert!(matches!(
            result,
            Err(ReleaseClosureError::ScopeMismatch { .. })
        ));
        assert_eq!(channel_seq(&closure, b"stable"), None);
    }

    let wrong_partition = TypedId {
        alg: HashAlg::Sha512,
        digest: vec![10; 64],
    };
    let manifest = variant_manifest(
        &f.key,
        1,
        None,
        None,
        vec![id(11)],
        vec![pqvcs_server_core::release_manifest::Artifact {
            name: b"a.tar".to_vec(),
            digest: id(12),
        }],
    );
    let mut decoded = ReleaseManifest::decode(&manifest).unwrap();
    decoded.source_revision = wrong_partition;
    let manifest = decoded.encode().unwrap();
    let (closure, result) = attempt_variant(&f, &manifest, &source_current(), None, &resolutions);
    assert!(matches!(
        result,
        Err(ReleaseClosureError::ScopeMismatch {
            field: "sourceRevision.hash",
            position: 0,
        })
    ));
    assert_eq!(channel_seq(&closure, b"stable"), None);

    let mut decoded = ReleaseManifest::decode(&f.manifest).unwrap();
    decoded.ctx.repo = None;
    let missing_repo = decoded.encode().unwrap();
    let (closure, result) =
        attempt_variant(&f, &missing_repo, &source_current(), None, &resolutions);
    assert!(matches!(
        result,
        Err(ReleaseClosureError::MissingEvidence {
            field: "ctx.repo",
            position: 0,
        })
    ));
    assert_eq!(channel_seq(&closure, b"stable"), None);
}

#[test]
fn atc13_tag_resolution_is_optional_but_exact_when_present() {
    let f = fixture();
    let resolutions = vec![promoted(id(11), id(12))];
    let tagged = variant_manifest(
        &f.key,
        1,
        None,
        Some(id(13)),
        vec![id(11)],
        vec![pqvcs_server_core::release_manifest::Artifact {
            name: b"a.tar".to_vec(),
            digest: id(12),
        }],
    );

    let (closure, result) = attempt_variant(&f, &tagged, &source_current(), None, &resolutions);
    assert!(matches!(
        result,
        Err(ReleaseClosureError::MissingEvidence {
            field: "tagEntry",
            position: 0,
        })
    ));
    assert_eq!(channel_seq(&closure, b"stable"), None);

    let unused_tag = tag_current(id(13));
    let (closure, result) = attempt_variant(
        &f,
        &f.manifest,
        &source_current(),
        Some(&unused_tag),
        &resolutions,
    );
    assert!(matches!(
        result,
        Err(ReleaseClosureError::ScopeMismatch {
            field: "tagEntry.unused",
            position: 0,
        })
    ));
    assert_eq!(channel_seq(&closure, b"stable"), None);

    for (entry, repo, target, field) in [
        (id(0xee), [9; 16], id(10), "tagEntry.id"),
        (id(13), [0xee; 16], id(10), "tagEntry.repo"),
        (id(13), [9; 16], id(0xee), "tagEntry.target"),
    ] {
        let tag = ReleaseTagResolution::Current(ReleaseTagFacts {
            entry,
            repo,
            target_revision: target,
        });
        let (closure, result) =
            attempt_variant(&f, &tagged, &source_current(), Some(&tag), &resolutions);
        assert!(matches!(
            result,
            Err(ReleaseClosureError::ScopeMismatch { field: actual, position: 0 })
                if actual == field
        ));
        assert_eq!(channel_seq(&closure, b"stable"), None);
    }
}

#[test]
fn atc13_every_evidence_digest_must_have_exactly_one_in_scope_resolution() {
    let f = fixture();
    let source = source_current();

    let (closure, result) = attempt_variant(&f, &f.manifest, &source, None, &[]);
    assert!(matches!(
        result,
        Err(ReleaseClosureError::MissingEvidence {
            field: "evidenceResolution",
            position: 0,
        })
    ));
    assert_eq!(channel_seq(&closure, b"stable"), None);

    let extra = vec![promoted(id(11), id(12)), other(id(0x99))];
    let (closure, result) = attempt_variant(&f, &f.manifest, &source, None, &extra);
    assert!(matches!(
        result,
        Err(ReleaseClosureError::ScopeMismatch {
            field: "evidenceResolution.unused",
            position: 1,
        })
    ));
    assert_eq!(channel_seq(&closure, b"stable"), None);

    let duplicate = vec![promoted(id(11), id(12)), promoted(id(11), id(12))];
    let (closure, result) = attempt_variant(&f, &f.manifest, &source, None, &duplicate);
    assert!(matches!(
        result,
        Err(ReleaseClosureError::ConflictingEvidence {
            field: "evidenceResolution.duplicate",
            position: 1,
        })
    ));
    assert_eq!(channel_seq(&closure, b"stable"), None);

    let wrong_partition = vec![promoted(
        TypedId {
            alg: HashAlg::Sha512,
            digest: vec![11; 64],
        },
        id(12),
    )];
    let (closure, result) = attempt_variant(&f, &f.manifest, &source, None, &wrong_partition);
    assert!(matches!(
        result,
        Err(ReleaseClosureError::ScopeMismatch {
            field: "evidence.id.hash",
            position: 0,
        })
    ));
    assert_eq!(channel_seq(&closure, b"stable"), None);
}

#[test]
fn atc13_artifact_closure_requires_matching_promoted_or_historical_evidence() {
    let f = fixture();
    let source = source_current();

    let unrelated = vec![promoted(id(11), id(0x99))];
    let (closure, result) = attempt_variant(&f, &f.manifest, &source, None, &unrelated);
    assert!(matches!(
        result,
        Err(ReleaseClosureError::ScopeMismatch {
            field: "evidence.artifact",
            position: 0,
        })
    ));
    assert_eq!(channel_seq(&closure, b"stable"), None);

    let not_artifact = vec![other(id(11))];
    let (closure, result) = attempt_variant(&f, &f.manifest, &source, None, &not_artifact);
    assert!(matches!(
        result,
        Err(ReleaseClosureError::MissingEvidence {
            field: "artifact.binding",
            position: 0,
        })
    ));
    assert_eq!(channel_seq(&closure, b"stable"), None);

    let zero_seq = vec![ReleaseEvidenceResolution::ArtifactPromoted(
        PromotedArtifactEvidence {
            statement: id(11),
            entry: id(11),
            artifact: id(12),
            ctx: ctx(),
            profile: Profile::Strict,
            seq: 0,
        },
    )];
    let (closure, result) = attempt_variant(&f, &f.manifest, &source, None, &zero_seq);
    assert!(matches!(
        result,
        Err(ReleaseClosureError::MalformedInput {
            field: "evidence.seq",
            position: 0,
        })
    ));
    assert_eq!(channel_seq(&closure, b"stable"), None);

    let mismatched_entry = vec![ReleaseEvidenceResolution::ArtifactPromoted(
        PromotedArtifactEvidence {
            statement: id(11),
            entry: id(0xee),
            artifact: id(12),
            ctx: ctx(),
            profile: Profile::Strict,
            seq: 7,
        },
    )];
    let (closure, result) = attempt_variant(&f, &f.manifest, &source, None, &mismatched_entry);
    assert!(matches!(
        result,
        Err(ReleaseClosureError::ConflictingEvidence {
            field: "evidence.entry",
            position: 0,
        })
    ));
    assert_eq!(channel_seq(&closure, b"stable"), None);

    let mut wrong_ctx = ctx();
    wrong_ctx.target_log = [0xee; 16];
    let wrong_scope = vec![ReleaseEvidenceResolution::ArtifactPromoted(
        PromotedArtifactEvidence {
            statement: id(11),
            entry: id(11),
            artifact: id(12),
            ctx: wrong_ctx,
            profile: Profile::Strict,
            seq: 7,
        },
    )];
    let (closure, result) = attempt_variant(&f, &f.manifest, &source, None, &wrong_scope);
    assert!(matches!(
        result,
        Err(ReleaseClosureError::ScopeMismatch {
            field: "evidence.ctx",
            position: 0,
        })
    ));
    assert_eq!(channel_seq(&closure, b"stable"), None);

    let wrong_profile = vec![ReleaseEvidenceResolution::ArtifactPromoted(
        PromotedArtifactEvidence {
            statement: id(11),
            entry: id(11),
            artifact: id(12),
            ctx: ctx(),
            profile: Profile::Default,
            seq: 7,
        },
    )];
    let (closure, result) = attempt_variant(&f, &f.manifest, &source, None, &wrong_profile);
    assert!(matches!(
        result,
        Err(ReleaseClosureError::ScopeMismatch {
            field: "evidence.profile",
            position: 0,
        })
    ));
    assert_eq!(channel_seq(&closure, b"stable"), None);
}

#[test]
fn atc13_mixed_current_and_historical_artifact_closure_labels_backfill() {
    let f = fixture();
    let manifest = variant_manifest(
        &f.key,
        1,
        None,
        None,
        vec![id(11), id(21)],
        vec![
            pqvcs_server_core::release_manifest::Artifact {
                name: b"a.tar".to_vec(),
                digest: id(12),
            },
            pqvcs_server_core::release_manifest::Artifact {
                name: b"b.tar".to_vec(),
                digest: id(22),
            },
        ],
    );
    let resolutions = vec![promoted(id(11), id(12)), historical(id(21), id(22))];
    let (closure, result) = attempt_variant(&f, &manifest, &source_current(), None, &resolutions);
    let accepted = result.unwrap();
    assert_eq!(accepted.provenance, ReleaseProvenance::LegacyBackfill);
    assert_eq!(accepted.artifacts.len(), 2);
    assert_eq!(
        accepted.artifacts.first().unwrap().promoted_evidence,
        vec![id(11)]
    );
    assert_eq!(
        accepted.artifacts.get(1).unwrap().historical_evidence,
        vec![id(21)]
    );
    assert_eq!(channel_seq(&closure, b"stable"), Some(1));
}

#[test]
fn atc13_post_write_retry_does_not_reconsume_closure_and_exact_successor_advances() {
    let f = fixture();
    let mut closure = ReleaseClosure::new();
    let source = source_current();
    let resolutions = vec![promoted(id(11), id(12))];
    let first = admit_closure(
        &mut closure,
        &f,
        &f.manifest,
        &f.proof,
        &source,
        None,
        &resolutions,
    )
    .unwrap();

    let retry = admit_closure(
        &mut closure,
        &f,
        &f.manifest,
        &f.proof,
        &source,
        None,
        &resolutions,
    )
    .unwrap_err();
    assert!(matches!(retry, ReleaseClosureError::Release(_)));
    assert_eq!(channel_seq(&closure, b"stable"), Some(1));

    let second_bytes = variant_manifest(
        &f.key,
        2,
        Some(&first.release.manifest_id),
        None,
        vec![id(11)],
        vec![pqvcs_server_core::release_manifest::Artifact {
            name: b"a.tar".to_vec(),
            digest: id(12),
        }],
    );
    let second_proof = variant_proof(&f, &second_bytes);
    let second = admit_closure(
        &mut closure,
        &f,
        &second_bytes,
        &second_proof,
        &source,
        None,
        &resolutions,
    )
    .unwrap();
    assert_eq!(second.release.channel_seq, 2);
    assert_eq!(channel_seq(&closure, b"stable"), Some(2));
}

#[test]
fn atc13_closure_resolution_capacity_is_bounded_before_admission() {
    let f = fixture();
    let resolutions = vec![promoted(id(11), id(12)); 65_537];
    let (closure, result) = attempt_variant(&f, &f.manifest, &source_current(), None, &resolutions);
    assert!(matches!(
        result,
        Err(ReleaseClosureError::MalformedInput {
            field: "evidence.len",
            position: 0,
        })
    ));
    assert_eq!(channel_seq(&closure, b"stable"), None);
}
