//! AT-04/AT-06 artifact ingest: scoped same-key promotion and evidence-only fallback.

use aws_lc_rs::signature::{UnparsedPublicKey, ML_DSA_87};
use pqvcs_server_foundation::config::{Profile, ProfileSet};
use pqvcs_server_foundation::rec_codec::{put_b, put_n, put_u64, Ctx, HashAlg};
use pqvcs_server_hosted::artifact_ingest::{
    admit_artifact_ingest, decode_statement, pop_input, role9_signing_input, ArtifactDestination,
    ArtifactIngestInput, ArtifactIngestVerdict, ArtifactSignatureVerifier, EvidenceOnlyReason,
    IngestErrorKind, POP_CONTEXT, PURPOSE_ARTIFACT, TAG,
};
use pqvcs_server_hosted::enrollment_pins::{EnrollmentKeyFacts, EnrollmentRoster};
use pqvcs_server_identity::endorsement::{Package, Role};
use pqvcs_server_identity::lineage_stop::LineageStatus;

const ALG: &[u8] = b"ML-DSA-87";

use pqvcs_server_sim_test_support::release_closure::ReleaseKey as Key;

struct MlDsa;
impl ArtifactSignatureVerifier for MlDsa {
    fn verify_artifact_signature(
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
}

use pqvcs_server_sim_test_support::encoding::native_digest as native;

fn statement(key: &Key) -> Vec<u8> {
    let mut out = TAG.to_vec();
    put_b(&mut out, b"pqvcs-profile-strict-v1").unwrap();
    put_b(&mut out, ALG).unwrap();
    put_n(&mut out, 1).unwrap();
    put_b(&mut out, &key.signer).unwrap();
    put_b(&mut out, ALG).unwrap();
    put_b(&mut out, &key.public).unwrap();
    put_b(&mut out, b"sha384").unwrap();
    put_b(&mut out, &[0x33; 48]).unwrap();
    put_u64(&mut out, 123);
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

fn destination() -> ArtifactDestination {
    ArtifactDestination {
        ctx: Ctx {
            domain: [1; 16],
            journal: [2; 16],
            repo: Some([3; 16]),
            target_log: [4; 16],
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
    }
}

fn facts(key: &Key) -> EnrollmentKeyFacts {
    EnrollmentKeyFacts {
        account: [7; 16],
        lineage: [8; 16],
        key: key.typed_id,
        status: LineageStatus::Active,
        purposes: PURPOSE_ARTIFACT,
        not_after_ms: 2_000,
    }
}

struct Roster(Option<EnrollmentKeyFacts>);
impl EnrollmentRoster for Roster {
    fn enrollment_facts(&self, key: &[u8; 48]) -> Option<EnrollmentKeyFacts> {
        self.0.filter(|facts| &facts.key == key)
    }
}

use pqvcs_server_sim_test_support::release_closure::package;

struct Fixture {
    key: Key,
    payload: Vec<u8>,
    destination: ArtifactDestination,
    pop_input: Vec<u8>,
    role9_input: Vec<u8>,
}

fn fixture() -> Fixture {
    let key = Key::new();
    let payload = statement(&key);
    let destination = destination();
    let decoded = decode_statement(&payload, &ProfileSet::all()).unwrap();
    let pop_input = pop_input(&destination, &decoded.typed_key).unwrap();
    let role9_input = role9_signing_input(&destination, &decoded, &payload).unwrap();
    Fixture {
        key,
        payload,
        destination,
        pop_input,
        role9_input,
    }
}

fn packages(f: &Fixture) -> Vec<Package> {
    vec![
        package(Role::OriginalSubject, f.key.signer, f.key.sign(&f.payload)),
        package(
            Role::ScopedArtifactPromotion,
            f.key.signer,
            f.key.sign(&f.role9_input),
        ),
    ]
}

fn input<'a>(f: &'a Fixture, packages: &'a [Package], pop: &'a [u8]) -> ArtifactIngestInput<'a> {
    ArtifactIngestInput {
        statement: &f.payload,
        packages,
        destination: &f.destination,
        pop_signature: pop,
    }
}

fn verdict(
    f: &Fixture,
    packages: &[Package],
    pop: &[u8],
    facts: Option<EnrollmentKeyFacts>,
) -> ArtifactIngestVerdict {
    admit_artifact_ingest(
        input(f, packages, pop),
        &ProfileSet::all(),
        &Roster(facts),
        &MlDsa,
        &native,
    )
    .unwrap()
}

fn reason(
    f: &Fixture,
    packages: &[Package],
    pop: &[u8],
    facts: Option<EnrollmentKeyFacts>,
) -> EvidenceOnlyReason {
    let v = verdict(f, packages, pop, facts);
    assert!(v.flog_install().is_none());
    let ArtifactIngestVerdict::EvidenceOnly(only) = v else {
        panic!("expected evidence-only")
    };
    only.reason
}

#[test]
fn positive_same_key_pop_and_scoped_role9_promotes_unchanged_statement() {
    let f = fixture();
    let packages = packages(&f);
    let pop = f.key.sign(&f.pop_input);
    let before = f.payload.clone();
    let v = verdict(&f, &packages, &pop, Some(facts(&f.key)));
    let ArtifactIngestVerdict::Promote(acceptance) = v else {
        panic!("expected promotion")
    };
    assert_eq!(acceptance.entry_id, acceptance.statement_id);
    assert_eq!(acceptance.enrolled_key, f.key.typed_id);
    assert_eq!(acceptance.signer_key, f.key.signer);
    assert_eq!(acceptance.role9_signing_input, f.role9_input);
    assert_eq!(acceptance.pop_input, f.pop_input);
    assert_eq!(POP_CONTEXT, b"ord/artifact-pop/1\0");
    assert!(acceptance.pop_input.starts_with(b"ord/artifact-pop/1\0"));
    assert_eq!(f.payload, before, "portable .pqsig bytes must not mutate");
}

#[test]
fn unavailable_unenrolled_or_unauthorized_signer_is_evidence_only_no_flog() {
    let f = fixture();
    let packages = packages(&f);
    let pop = f.key.sign(&f.pop_input);
    assert_eq!(
        reason(&f, &packages, &pop, None),
        EvidenceOnlyReason::KeyNotEnrolled
    );

    let mut revoked = facts(&f.key);
    revoked.status = LineageStatus::Revoked;
    assert_eq!(
        reason(&f, &packages, &pop, Some(revoked)),
        EvidenceOnlyReason::KeyNotActive
    );

    let mut wrong_purpose = facts(&f.key);
    wrong_purpose.purposes = 1;
    assert_eq!(
        reason(&f, &packages, &pop, Some(wrong_purpose)),
        EvidenceOnlyReason::PurposeNotAuthorized
    );

    let mut expired = facts(&f.key);
    expired.not_after_ms = 1_000;
    assert_eq!(
        reason(&f, &packages, &pop, Some(expired)),
        EvidenceOnlyReason::KeyExpired
    );

    let bad_pop = f.key.sign(b"wrong pop");
    assert_eq!(
        reason(&f, &packages, &bad_pop, Some(facts(&f.key))),
        EvidenceOnlyReason::ProofOfPossessionInvalid
    );

    let mut legacy_pop_input = b"sor/artifact-pop/1\0".to_vec();
    legacy_pop_input.extend_from_slice(&f.pop_input[POP_CONTEXT.len()..]);
    let legacy_pop = f.key.sign(&legacy_pop_input);
    assert_eq!(
        reason(&f, &packages, &legacy_pop, Some(facts(&f.key))),
        EvidenceOnlyReason::ProofOfPossessionInvalid
    );
}

#[test]
fn missing_mismatched_or_foreign_domain_role9_is_evidence_only() {
    let f = fixture();
    let pop = f.key.sign(&f.pop_input);
    let role1 = package(Role::OriginalSubject, f.key.signer, f.key.sign(&f.payload));
    assert_eq!(
        reason(&f, std::slice::from_ref(&role1), &pop, Some(facts(&f.key))),
        EvidenceOnlyReason::MissingScopedPromotion
    );

    let wrong_signer = package(
        Role::ScopedArtifactPromotion,
        [0xee; 48],
        f.key.sign(&f.role9_input),
    );
    assert_eq!(
        reason(
            &f,
            &[role1.clone(), wrong_signer],
            &pop,
            Some(facts(&f.key))
        ),
        EvidenceOnlyReason::PromotionSignerMismatch
    );

    let mut foreign = f.destination.clone();
    foreign.ctx.domain = [0xaa; 16];
    let decoded = decode_statement(&f.payload, &ProfileSet::all()).unwrap();
    let foreign_input = role9_signing_input(&foreign, &decoded, &f.payload).unwrap();
    let foreign_role9 = package(
        Role::ScopedArtifactPromotion,
        f.key.signer,
        f.key.sign(&foreign_input),
    );
    assert_eq!(
        reason(&f, &[role1, foreign_role9], &pop, Some(facts(&f.key))),
        EvidenceOnlyReason::PromotionSignatureInvalid
    );
}

#[test]
fn same_typed_key_in_another_domain_does_not_transfer_endorsement() {
    let f = fixture();
    let packages = packages(&f);
    let pop = f.key.sign(&f.pop_input);
    // The key may be enrolled in a foreign domain, but this exact destination
    // roster has no enrollment fact; no endorsement crosses the domain boundary.
    assert_eq!(
        reason(&f, &packages, &pop, None),
        EvidenceOnlyReason::KeyNotEnrolled
    );
}

#[test]
fn invalid_original_is_hard_refusal_and_wrong_partition_has_exact_position() {
    let f = fixture();
    let mut role1 = package(Role::OriginalSubject, f.key.signer, f.key.sign(&f.payload));
    role1.sig[0] ^= 1;
    let role9 = package(
        Role::ScopedArtifactPromotion,
        f.key.signer,
        f.key.sign(&f.role9_input),
    );
    let pop = f.key.sign(&f.pop_input);
    let error = admit_artifact_ingest(
        input(&f, &[role1, role9], &pop),
        &ProfileSet::all(),
        &Roster(Some(facts(&f.key))),
        &MlDsa,
        &native,
    )
    .unwrap_err();
    assert_eq!(
        (error.kind, error.field),
        (IngestErrorKind::InvalidSignature, "package.role1.sig")
    );

    let packages = packages(&f);
    let mut wrong_partition = f.destination.clone();
    wrong_partition.profile = Profile::Default;
    let input = ArtifactIngestInput {
        statement: &f.payload,
        packages: &packages,
        destination: &wrong_partition,
        pop_signature: &pop,
    };
    let error = admit_artifact_ingest(
        input,
        &ProfileSet::all(),
        &Roster(Some(facts(&f.key))),
        &MlDsa,
        &native,
    )
    .unwrap_err();
    assert_eq!(
        (error.kind, error.field, error.offset),
        (IngestErrorKind::ScopeMismatch, "destination.profile", 25)
    );
}
