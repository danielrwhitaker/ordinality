use pqvcs_kernel_primitives::artifact::{
    decode_signature_file_for_verify, verify_artifact, verify_artifact_with_parsed_key,
    ArtifactDigest, ArtifactStatement, ArtifactVerifier, ArtifactVerifyScratch, CachedVerifyKey,
    Claims, DecodedSigner, SignatureFile, VerifiedArtifact, VerifyOptions, CLAIM_FIELDS,
    MAX_CLAIM_LEN, MAX_SIGNATURE_FILE_LEN,
};
use pqvcs_kernel_primitives::crypto::sign::{ParsedVerifyKey, VerifyScratch};
use pqvcs_kernel_primitives::crypto::{KeyPair, Profile, SigAlgorithm, Signature};
use pqvcs_kernel_primitives::encoding::{Canonical, DomainTag, Encoder};
use pqvcs_kernel_primitives::error::{ArtifactError, DecodeError, PrimitiveError};
use pqvcs_kernel_primitives::hash::HashAlgorithm;
use pqvcs_kernel_primitives::record::{Payload, SignedHeader, SignedRecord};
use std::sync::Arc;

use pqvcs_kernel_primitives::crypto::keys::KeyId;

fn digest_of(alg: HashAlgorithm, data: &[u8]) -> ArtifactDigest {
    ArtifactDigest::new(alg, &alg.digest(data)).unwrap()
}

fn signed(key: &KeyPair, claims: Claims) -> Result<SignatureFile, PrimitiveError> {
    SignatureFile::sign(key, digest_of(HashAlgorithm::Sha384, b"x"), 1, claims)
}

#[test]
fn digests_render_parse_and_read() {
    for alg in HashAlgorithm::ALL {
        let d = digest_of(alg, b"abc");
        assert_eq!(
            d.render(),
            format!("{}:{}", alg.name(), hex::encode(alg.digest(b"abc")))
        );
        assert_eq!(ArtifactDigest::parse(&d.render()).unwrap(), d);
        let (r, n) = ArtifactDigest::of_reader(alg, &mut &b"abc"[..]).unwrap();
        assert_eq!((r, n), (d, 3));
    }
    assert!(ArtifactDigest::parse("sha256:00").is_err());
    assert!(ArtifactDigest::new(HashAlgorithm::Sha512, &[0; 48]).is_err());
}

#[test]
fn claim_constructors_drop_empty_values() {
    let c = Claims::new(5)
        .with_name("")
        .with_source_repository(Vec::new())
        .with_source_revision("r")
        .with_release_tag("")
        .with_ci_run("u");
    assert_eq!(c.name, None);
    assert_eq!(c.source_repository, None);
    assert_eq!(c.source_revision.as_deref(), Some(&b"r"[..]));
    assert_eq!(c.release_tag, None);
    assert_eq!(c.ci_run.as_deref(), Some(&b"u"[..]));
    assert_eq!(c.signing_time, 5);
}

#[test]
fn claims_of_4096_bytes_are_accepted_and_4097_rejected() {
    let key = KeyPair::generate(Profile::Strict).unwrap();
    let at_limit = Claims::new(0)
        .with_name(vec![b'n'; MAX_CLAIM_LEN])
        .with_ci_run(vec![b'c'; MAX_CLAIM_LEN]);
    let file = signed(&key, at_limit.clone()).unwrap();
    let bytes = file.encode().unwrap();
    let back = SignatureFile::decode(&bytes).unwrap();
    assert_eq!(back, file);
    assert_eq!(back.statement().unwrap().record.claims, at_limit);

    for (field, name) in CLAIM_FIELDS.iter().enumerate() {
        let mut c = Claims::new(0);
        let long = Some(vec![b'x'; MAX_CLAIM_LEN + 1]);
        match field {
            0 => c.name = long,
            1 => c.source_repository = long,
            2 => c.source_revision = long,
            3 => c.release_tag = long,
            _ => c.ci_run = long,
        }
        assert!(matches!(
            signed(&key, c.clone()),
            Err(PrimitiveError::InvalidParams(_))
        ));
        // A hand-made encoding with the long claim is rejected by the decoder.
        let statement = ArtifactStatement {
            signer: key.public().clone(),
            digest: digest_of(HashAlgorithm::Sha384, b"x"),
            length: 1,
            claims: Claims::new(0),
        };
        let mut e = Encoder::new(DomainTag::ARTIFACT_SIG);
        SignedHeader::for_key(key.public()).encode_into(&mut e);
        statement.signer.encode_typed_into(&mut e);
        statement.digest.encode_into(&mut e);
        e.u64(1);
        for i in 0..5 {
            if i == field {
                e.bytes(&[b'x'; MAX_CLAIM_LEN + 1]);
            } else {
                e.absent();
            }
        }
        e.u64(0);
        let bytes = e.finish().unwrap();
        assert_eq!(
            Payload::<ArtifactStatement>::decode(&bytes),
            Err(DecodeError::InvalidValue { field: name })
        );
    }
}

#[test]
fn a_present_empty_claim_is_refused() {
    let key = KeyPair::generate(Profile::Strict).unwrap();
    let mut c = Claims::new(0).with_name("app");
    c.release_tag = Some(Vec::new());
    assert!(matches!(
        signed(&key, c),
        Err(PrimitiveError::InvalidParams("a present claim is empty"))
    ));
}

#[test]
fn composite_signature_file_with_short_claims_is_under_64_kib() {
    let key = KeyPair::generate(Profile::Default).unwrap();
    let claims = Claims::new(1_796_616_000_000)
        .with_name("app-1.0.tar.gz")
        .with_source_repository("https://github.com/owner/name")
        .with_source_revision("0123456789abcdef0123456789abcdef01234567")
        .with_release_tag("v1.0")
        .with_ci_run("https://github.com/owner/name/actions/runs/1/attempts/1");
    let file = signed(&key, claims).unwrap();
    let bytes = file.encode().unwrap();
    assert!(bytes.len() < MAX_SIGNATURE_FILE_LEN, "{}", bytes.len());
    assert!(bytes.len() < 8 * 1024, "{}", bytes.len());
    assert_eq!(SignatureFile::decode(&bytes).unwrap(), file);
}

#[test]
fn statement_id_is_the_entry_id_of_the_statement_bytes() {
    let key = KeyPair::generate(Profile::Default).unwrap();
    for alg in HashAlgorithm::ALL {
        let file = SignatureFile::sign(&key, digest_of(alg, b"data"), 4, Claims::new(1)).unwrap();
        let id = file.statement_id().unwrap();
        assert_eq!(id.alg(), alg);
        assert_eq!(id.digest(), file.signed.entry_id(alg));
        assert_eq!(id.digest(), alg.digest(&file.signed.payload));
        // A second signing has other signature bytes and the same ID.
        let again = SignatureFile::sign(&key, digest_of(alg, b"data"), 4, Claims::new(1)).unwrap();
        assert_ne!(again.signed.signature, file.signed.signature);
        assert_eq!(again.statement_id().unwrap(), id);
    }
}

#[test]
fn decode_checks_signer_and_algorithm_against_the_header() {
    let key = KeyPair::generate(Profile::Default).unwrap();
    let other = KeyPair::generate(Profile::Default).unwrap();
    let file = signed(&key, Claims::new(0)).unwrap();
    let payload = file.statement().unwrap();

    // Signer key other than the header's.
    let swapped = Payload {
        header: payload.header.clone(),
        record: ArtifactStatement {
            signer: other.public().clone(),
            ..payload.record.clone()
        },
    };
    assert_eq!(
        Payload::<ArtifactStatement>::decode(&swapped.encode().unwrap()),
        Err(DecodeError::InvalidValue {
            field: "signer public key"
        })
    );

    // Container algorithm ID other than the header's.
    let other_alg = match key.alg() {
        SigAlgorithm::CompositeMlDsa87EcdsaP384 => SigAlgorithm::InterimMlDsa87EcdsaP384,
        _ => SigAlgorithm::CompositeMlDsa87EcdsaP384,
    };
    let relabeled = SignatureFile {
        signed: SignedRecord::from_parts(
            file.signed.payload.clone(),
            Signature::new(other_alg, file.signed.signature.bytes().to_vec()),
        ),
    };
    assert_eq!(
        SignatureFile::decode(&relabeled.encode().unwrap()),
        Err(DecodeError::InvalidValue {
            field: "signature algorithm id"
        })
    );
}

#[test]
fn verify_artifact_enforces_repo_revision_and_run_claims() {
    let key = KeyPair::generate(Profile::Strict).unwrap();
    let data = b"release payload";
    let (digest, length) =
        ArtifactDigest::of_reader(HashAlgorithm::Sha384, &mut &data[..]).unwrap();
    let claims = Claims::new(1_700_000_000_000)
        .with_name("app.tar.gz")
        .with_source_repository("https://github.com/org/repo")
        .with_source_revision("0123456789abcdef0123456789abcdef01234567")
        .with_release_tag("v1.0.0")
        .with_ci_run("https://github.com/org/repo/actions/runs/42/attempts/1");
    let sig = SignatureFile::sign(&key, digest.clone(), length, claims)
        .unwrap()
        .encode()
        .unwrap();
    let pins = [key.key_id()];
    let base_opts = VerifyOptions {
        pins: &pins,
        profile: None,
        digest_pin: None,
        expected_name: b"app.tar.gz",
        expected_repo: Some(b"https://github.com/org/repo"),
        expected_revision: Some(b"0123456789abcdef0123456789abcdef01234567"),
        expected_tag: Some(b"v1.0.0"),
        expected_run: Some(b"https://github.com/org/repo/actions/runs/42/attempts/1"),
    };
    assert!(verify_artifact(&sig, &mut &data[..], &base_opts).is_ok());

    // Differing values return typed mismatch errors.
    assert!(matches!(
        verify_artifact(
            &sig,
            &mut &data[..],
            &VerifyOptions {
                expected_repo: Some(b"https://github.com/other/repo"),
                ..base_opts
            }
        ),
        Err(ArtifactError::RepoMismatch)
    ));
    assert!(matches!(
        verify_artifact(
            &sig,
            &mut &data[..],
            &VerifyOptions {
                expected_revision: Some(b"deadbeef"),
                ..base_opts
            }
        ),
        Err(ArtifactError::RevisionMismatch)
    ));
    assert!(matches!(
        verify_artifact(
            &sig,
            &mut &data[..],
            &VerifyOptions {
                expected_run: Some(b"https://github.com/org/repo/actions/runs/99"),
                ..base_opts
            }
        ),
        Err(ArtifactError::RunMismatch)
    ));

    // Absent claims are treated as mismatches when expected.
    let minimal_claims = Claims::new(1_700_000_000_000).with_name("app.tar.gz");
    let minimal_sig = SignatureFile::sign(&key, digest, length, minimal_claims)
        .unwrap()
        .encode()
        .unwrap();
    let no_optional = VerifyOptions {
        pins: &pins,
        profile: None,
        digest_pin: None,
        expected_name: b"app.tar.gz",
        expected_repo: None,
        expected_revision: None,
        expected_tag: None,
        expected_run: None,
    };
    assert!(verify_artifact(&minimal_sig, &mut &data[..], &no_optional).is_ok());
    assert!(matches!(
        verify_artifact(
            &minimal_sig,
            &mut &data[..],
            &VerifyOptions {
                expected_repo: Some(b"https://github.com/org/repo"),
                ..no_optional
            }
        ),
        Err(ArtifactError::RepoMismatch)
    ));
    assert!(matches!(
        verify_artifact(
            &minimal_sig,
            &mut &data[..],
            &VerifyOptions {
                expected_revision: Some(b"0123456789abcdef0123456789abcdef01234567"),
                ..no_optional
            }
        ),
        Err(ArtifactError::RevisionMismatch)
    ));
    assert!(matches!(
        verify_artifact(
            &minimal_sig,
            &mut &data[..],
            &VerifyOptions {
                expected_run: Some(b"https://github.com/org/repo/actions/runs/42/attempts/1"),
                ..no_optional
            }
        ),
        Err(ArtifactError::RunMismatch)
    ));
}

#[test]
fn artifact_verifier_reuses_parsed_keys_and_rejects_tampering() {
    for profile in [Profile::Default, Profile::Strict] {
        let key = KeyPair::generate(profile).unwrap();
        let other = KeyPair::generate(profile).unwrap();
        let data1 = b"artifact one payload";
        let data2 = b"artifact two payload";
        let (d1, l1) = ArtifactDigest::of_reader(HashAlgorithm::Sha384, &mut &data1[..]).unwrap();
        let (d2, l2) = ArtifactDigest::of_reader(HashAlgorithm::Sha384, &mut &data2[..]).unwrap();
        let sig1 = SignatureFile::sign(&key, d1.clone(), l1, Claims::new(10).with_name("one.bin"))
            .unwrap()
            .encode()
            .unwrap();
        let sig2 = SignatureFile::sign(&key, d2, l2, Claims::new(20).with_name("two.bin"))
            .unwrap()
            .encode()
            .unwrap();
        let other_sig = SignatureFile::sign(&other, d1, l1, Claims::new(30).with_name("one.bin"))
            .unwrap()
            .encode()
            .unwrap();

        let pins = [key.key_id()];
        let opts1 = VerifyOptions {
            pins: &pins,
            profile: None,
            digest_pin: None,
            expected_name: b"one.bin",
            expected_repo: None,
            expected_revision: None,
            expected_tag: None,
            expected_run: None,
        };
        let opts2 = VerifyOptions {
            expected_name: b"two.bin",
            ..opts1
        };

        // A tampered signature on a fresh verifier is rejected and not cached.
        let mut tampered = sig1.clone();
        *tampered.last_mut().unwrap() ^= 0x01;
        let fresh = ArtifactVerifier::new();
        assert!(matches!(
            fresh.verify(&tampered, &mut &data1[..], &opts1),
            Err(ArtifactError::BadSignature(_))
        ));
        assert_eq!(fresh.cached_key_count(), 0);

        // An unpinned signer key is rejected and not cached.
        assert!(matches!(
            fresh.verify(&other_sig, &mut &data1[..], &opts1),
            Err(ArtifactError::KeyNotPinned { signer }) if signer == other.key_id()
        ));
        assert_eq!(fresh.cached_key_count(), 0);

        // Repeated valid verifications with the same pinned signer reuse the cached key.
        let mut scratch = ArtifactVerifyScratch::new().unwrap();
        let v1 = fresh
            .verify_with_scratch(&mut scratch, &sig1, &mut &data1[..], &opts1)
            .unwrap();
        assert_eq!(fresh.cached_key_count(), 1);
        let v1_direct = verify_artifact(&sig1, &mut &data1[..], &opts1).unwrap();
        assert_eq!(v1, v1_direct);

        let v2 = fresh
            .verify_with_scratch(&mut scratch, &sig2, &mut &data2[..], &opts2)
            .unwrap();
        assert_eq!(fresh.cached_key_count(), 1);
        let v2_direct = verify_artifact(&sig2, &mut &data2[..], &opts2).unwrap();
        assert_eq!(v2, v2_direct);

        // Tampered signature is still rejected even when the signer's key is cached.
        assert!(matches!(
            fresh.verify_with_scratch(&mut scratch, &tampered, &mut &data1[..], &opts1),
            Err(ArtifactError::BadSignature(_))
        ));
    }
}

#[test]
fn artifact_verifier_checks_full_public_key_equality_before_cache_reuse() {
    let key_a = KeyPair::generate(Profile::Default).unwrap();
    let key_b = KeyPair::generate(Profile::Default).unwrap();
    let data = b"collision guard payload";
    let (digest, length) =
        ArtifactDigest::of_reader(HashAlgorithm::Sha384, &mut &data[..]).unwrap();
    let sig_a = SignatureFile::sign(&key_a, digest, length, Claims::new(1).with_name("a.bin"))
        .unwrap()
        .encode()
        .unwrap();

    // Seed the cache with key_b's PublicKey stored under key_a's KeyId.
    let verifier = ArtifactVerifier::new();
    {
        let mut guard = verifier.keys.write().unwrap();
        guard.insert(
            key_a.key_id(),
            CachedVerifyKey {
                public_key: key_b.public().clone(),
                parsed: Arc::new(ParsedVerifyKey::from_public_key(key_b.public())),
            },
        );
    }

    let pins = [key_a.key_id()];
    let opts = VerifyOptions {
        pins: &pins,
        profile: None,
        digest_pin: None,
        expected_name: b"a.bin",
        expected_repo: None,
        expected_revision: None,
        expected_tag: None,
        expected_run: None,
    };

    // Full PublicKey equality fails on the mismatched cache entry, so verification
    // parses key_a fresh and verifies legitimately.
    let verified = verifier.verify(&sig_a, &mut &data[..], &opts).unwrap();
    assert_eq!(verified.key_id, key_a.key_id());

    // Tampered signature still fails.
    let mut tampered = sig_a;
    *tampered.last_mut().unwrap() ^= 0x01;
    assert!(matches!(
        verifier.verify(&tampered, &mut &data[..], &opts),
        Err(ArtifactError::BadSignature(_))
    ));
}

#[test]
fn artifact_verifier_supports_concurrent_scoped_threads() {
    let composite_key = KeyPair::generate(Profile::Default).unwrap();
    let strict_key = KeyPair::generate(Profile::Strict).unwrap();
    let pins = [composite_key.key_id(), strict_key.key_id()];

    let items: Vec<(String, Vec<u8>, Vec<u8>)> = (0..16)
        .map(|i| {
            let name = format!("file-{i:02}.bin");
            let data = vec![u8::try_from(i).unwrap(); 1024 + i * 17];
            let (digest, length) =
                ArtifactDigest::of_reader(HashAlgorithm::Sha384, &mut &data[..]).unwrap();
            let key = if i % 2 == 0 {
                &composite_key
            } else {
                &strict_key
            };
            let sig = SignatureFile::sign(
                key,
                digest,
                length,
                Claims::new(1000 + u64::try_from(i).unwrap()).with_name(name.as_bytes()),
            )
            .unwrap()
            .encode()
            .unwrap();
            (name, data, sig)
        })
        .collect();

    let verifier = ArtifactVerifier::new();
    let mut results: Vec<Option<VerifiedArtifact>> = vec![None; items.len()];
    std::thread::scope(|scope| {
        for (in_chunk, out_chunk) in items.chunks(4).zip(results.chunks_mut(4)) {
            let verifier = &verifier;
            let pins = &pins;
            scope.spawn(move || {
                let mut scratch = ArtifactVerifyScratch::new().unwrap();
                for ((name, data, sig), slot) in in_chunk.iter().zip(out_chunk.iter_mut()) {
                    let opts = VerifyOptions {
                        pins,
                        profile: None,
                        digest_pin: None,
                        expected_name: name.as_bytes(),
                        expected_repo: None,
                        expected_revision: None,
                        expected_tag: None,
                        expected_run: None,
                    };
                    *slot = Some(
                        verifier
                            .verify_with_scratch(&mut scratch, sig, &mut &data[..], &opts)
                            .unwrap(),
                    );
                }
            });
        }
    });

    assert_eq!(verifier.cached_key_count(), 2);
    for ((name, _, _), verified) in items.iter().zip(results) {
        let v = verified.unwrap();
        assert_eq!(v.claims.name.as_deref(), Some(name.as_bytes()));
    }
}

#[test]
fn verify_artifact_with_parsed_key_matches_verify_artifact() {
    for profile in [Profile::Default, Profile::Strict] {
        let (key, _) = KeyPair::generate_exportable(profile).unwrap();
        let parsed_key = ParsedVerifyKey::from_public_key(key.public());
        assert_eq!(parsed_key.key_id(), key.key_id());
        let mut scratch = VerifyScratch::new().unwrap();

        let data = b"parallel signing payload";
        let (digest, length) =
            ArtifactDigest::of_reader(HashAlgorithm::Sha384, &mut &data[..]).unwrap();
        let claims = Claims::new(1_700_000_000_000)
            .with_name("release.tar.gz")
            .with_release_tag("v2.0.0");
        let sig = SignatureFile::sign(&key, digest, length, claims)
            .unwrap()
            .encode()
            .unwrap();
        let pins = [key.key_id()];
        let opts = VerifyOptions {
            pins: &pins,
            profile: None,
            digest_pin: None,
            expected_name: b"release.tar.gz",
            expected_repo: None,
            expected_revision: None,
            expected_tag: Some(b"v2.0.0"),
            expected_run: None,
        };

        let unparsed = verify_artifact(&sig, &mut &data[..], &opts).unwrap();
        let parsed =
            verify_artifact_with_parsed_key(&sig, &mut &data[..], &opts, &parsed_key, &mut scratch)
                .unwrap();
        assert_eq!(parsed, unparsed);

        // Fresh artifact read catches modified bytes (Requirement 8.6).
        let tampered_data = b"parallel signing payloaD";
        assert!(matches!(
            verify_artifact_with_parsed_key(
                &sig,
                &mut &tampered_data[..],
                &opts,
                &parsed_key,
                &mut scratch
            ),
            Err(ArtifactError::DigestMismatch)
        ));

        // Tampered signature fails verification.
        let mut bad_sig = sig.clone();
        let last = bad_sig.last_mut().unwrap();
        *last ^= 0x01;
        assert!(matches!(
            verify_artifact_with_parsed_key(
                &bad_sig,
                &mut &data[..],
                &opts,
                &parsed_key,
                &mut scratch
            ),
            Err(ArtifactError::BadSignature(_) | ArtifactError::Malformed(_))
        ));

        // Unpinned key fails at step 3.
        let (other_key, _) = KeyPair::generate_exportable(profile).unwrap();
        let other_pins = [other_key.key_id()];
        let other_opts = VerifyOptions {
            pins: &other_pins,
            ..opts
        };
        assert!(matches!(
            verify_artifact_with_parsed_key(
                &sig,
                &mut &data[..],
                &other_opts,
                &parsed_key,
                &mut scratch
            ),
            Err(ArtifactError::KeyNotPinned { signer }) if signer == key.key_id()
        ));

        // Name mismatch fails at step 8.
        let wrong_name_opts = VerifyOptions {
            expected_name: b"other.tar.gz",
            ..opts
        };
        assert!(matches!(
            verify_artifact_with_parsed_key(
                &sig,
                &mut &data[..],
                &wrong_name_opts,
                &parsed_key,
                &mut scratch
            ),
            Err(ArtifactError::NameMismatch)
        ));
    }
}

fn encode_raw_signature_file(
    header: &SignedHeader,
    pk_alg: SigAlgorithm,
    raw_pk: &[u8],
    digest: &ArtifactDigest,
    length: u64,
    claims: &Claims,
    signature: &Signature,
) -> Vec<u8> {
    let mut payload_enc = Encoder::new(DomainTag::ARTIFACT_SIG);
    header.encode_into(&mut payload_enc);
    payload_enc.bytes(pk_alg.id());
    payload_enc.bytes(raw_pk);
    digest.encode_into(&mut payload_enc);
    payload_enc.u64(length);
    for claim in claims.byte_claims() {
        payload_enc.optional(claim.as_deref());
    }
    payload_enc.u64(claims.signing_time);
    let payload = payload_enc.finish().unwrap();

    let mut file_enc = Encoder::new(DomainTag::ARTIFACT_SIG_FILE);
    file_enc.bytes(&payload);
    file_enc.bytes(signature.alg().id());
    file_enc.bytes(signature.bytes());
    file_enc.finish().unwrap()
}

#[test]
fn artifact_verifier_raw_key_cache_hits_for_composite_and_strict() {
    for profile in [Profile::Default, Profile::Strict] {
        let key = KeyPair::generate(profile).unwrap();
        let data1 = b"cached composite/strict one";
        let data2 = b"cached composite/strict two";
        let (d1, l1) = ArtifactDigest::of_reader(HashAlgorithm::Sha384, &mut &data1[..]).unwrap();
        let (d2, l2) = ArtifactDigest::of_reader(HashAlgorithm::Sha384, &mut &data2[..]).unwrap();
        let sig1 = SignatureFile::sign(&key, d1, l1, Claims::new(100).with_name("one.bin"))
            .unwrap()
            .encode()
            .unwrap();
        let sig2 = SignatureFile::sign(&key, d2, l2, Claims::new(200).with_name("two.bin"))
            .unwrap()
            .encode()
            .unwrap();

        let pins = [key.key_id()];
        let opts1 = VerifyOptions {
            pins: &pins,
            profile: None,
            digest_pin: None,
            expected_name: b"one.bin",
            expected_repo: None,
            expected_revision: None,
            expected_tag: None,
            expected_run: None,
        };
        let opts2 = VerifyOptions {
            expected_name: b"two.bin",
            ..opts1
        };

        let verifier = ArtifactVerifier::new();
        let mut scratch = ArtifactVerifyScratch::new().unwrap();

        // First verification misses the raw-key cache and populates it on success.
        let decoded_before = decode_signature_file_for_verify(&sig1, Some(&verifier)).unwrap();
        assert!(matches!(decoded_before.signer, DecodedSigner::Decoded(_)));
        verifier
            .verify_with_scratch(&mut scratch, &sig1, &mut &data1[..], &opts1)
            .unwrap();
        assert_eq!(verifier.cached_key_count(), 1);

        // Second verification probes the raw-key cache and hits without PublicKey::from_encoded.
        let decoded_after = decode_signature_file_for_verify(&sig2, Some(&verifier)).unwrap();
        assert!(matches!(
            decoded_after.signer,
            DecodedSigner::Cached {
                key_id,
                profile: cached_profile,
                ..
            } if key_id == key.key_id() && cached_profile == profile
        ));

        let verified = verifier
            .verify_with_scratch(&mut scratch, &sig2, &mut &data2[..], &opts2)
            .unwrap();
        let direct = verify_artifact(&sig2, &mut &data2[..], &opts2).unwrap();
        assert_eq!(verified, direct);
    }
}

#[test]
fn artifact_verifier_rejects_tampered_header_or_raw_key_bytes_as_malformed() {
    for profile in [Profile::Default, Profile::Strict] {
        let key = KeyPair::generate(profile).unwrap();
        let data = b"tamper payload";
        let (digest, length) =
            ArtifactDigest::of_reader(HashAlgorithm::Sha384, &mut &data[..]).unwrap();
        let claims = Claims::new(500).with_name("artifact.bin");
        let sig_file = SignatureFile::sign(&key, digest.clone(), length, claims.clone()).unwrap();
        let sig_bytes = sig_file.encode().unwrap();

        let pins = [key.key_id()];
        let opts = VerifyOptions {
            pins: &pins,
            profile: None,
            digest_pin: None,
            expected_name: b"artifact.bin",
            expected_repo: None,
            expected_revision: None,
            expected_tag: None,
            expected_run: None,
        };

        // Warm the verifier cache with a legitimate verification.
        let verifier = ArtifactVerifier::new();
        let mut scratch = ArtifactVerifyScratch::new().unwrap();
        verifier
            .verify_with_scratch(&mut scratch, &sig_bytes, &mut &data[..], &opts)
            .unwrap();
        assert_eq!(verifier.cached_key_count(), 1);

        let header = SignedHeader::for_key(key.public());
        let raw_pk = key.public().encode();
        let signature = &sig_file.signed.signature;
        assert!(verifier
            .lookup_by_header(&header, key.alg(), &raw_pk)
            .is_some());

        // 1. Mutated raw public key byte with matching header Key_ID must miss cache and fail Malformed.
        let mut mutated_pk = raw_pk.clone();
        mutated_pk[0] ^= 0x01;
        assert!(verifier
            .lookup_by_header(&header, key.alg(), &mutated_pk)
            .is_none());
        let mutated_sig = encode_raw_signature_file(
            &header,
            key.alg(),
            &mutated_pk,
            &digest,
            length,
            &claims,
            signature,
        );
        assert!(matches!(
            verifier.verify_with_scratch(&mut scratch, &mutated_sig, &mut &data[..], &opts),
            Err(ArtifactError::Malformed(_))
        ));

        // For composite keys, also test mutating the ECDSA half.
        if profile == Profile::Default {
            let mut mutated_ecdsa = raw_pk.clone();
            *mutated_ecdsa.last_mut().unwrap() ^= 0x01;
            assert!(verifier
                .lookup_by_header(&header, key.alg(), &mutated_ecdsa)
                .is_none());
            let mutated_ecdsa_sig = encode_raw_signature_file(
                &header,
                key.alg(),
                &mutated_ecdsa,
                &digest,
                length,
                &claims,
                signature,
            );
            assert!(matches!(
                verifier.verify_with_scratch(
                    &mut scratch,
                    &mutated_ecdsa_sig,
                    &mut &data[..],
                    &opts
                ),
                Err(ArtifactError::Malformed(_))
            ));
        }

        // 2. Wrong-length raw public key (truncated and extended) must miss cache and fail Malformed.
        let truncated_pk = &raw_pk[..raw_pk.len() - 1];
        assert!(verifier
            .lookup_by_header(&header, key.alg(), truncated_pk)
            .is_none());
        let truncated_sig = encode_raw_signature_file(
            &header,
            key.alg(),
            truncated_pk,
            &digest,
            length,
            &claims,
            signature,
        );
        assert!(matches!(
            verifier.verify_with_scratch(&mut scratch, &truncated_sig, &mut &data[..], &opts),
            Err(ArtifactError::Malformed(_))
        ));

        let mut extended_pk = raw_pk.clone();
        extended_pk.push(0x00);
        assert!(verifier
            .lookup_by_header(&header, key.alg(), &extended_pk)
            .is_none());
        let extended_sig = encode_raw_signature_file(
            &header,
            key.alg(),
            &extended_pk,
            &digest,
            length,
            &claims,
            signature,
        );
        assert!(matches!(
            verifier.verify_with_scratch(&mut scratch, &extended_sig, &mut &data[..], &opts),
            Err(ArtifactError::Malformed(_))
        ));

        // 3. Mismatched Typed_Public_Key algorithm with matching header Key_ID must fail Malformed.
        let wrong_alg = match key.alg() {
            SigAlgorithm::CompositeMlDsa87EcdsaP384 => SigAlgorithm::InterimMlDsa87EcdsaP384,
            SigAlgorithm::InterimMlDsa87EcdsaP384 => SigAlgorithm::CompositeMlDsa87EcdsaP384,
            SigAlgorithm::MlDsa87 => SigAlgorithm::CompositeMlDsa87EcdsaP384,
        };
        assert!(verifier
            .lookup_by_header(&header, wrong_alg, &raw_pk)
            .is_none());
        let wrong_alg_sig = encode_raw_signature_file(
            &header, wrong_alg, &raw_pk, &digest, length, &claims, signature,
        );
        assert!(matches!(
            verifier.verify_with_scratch(&mut scratch, &wrong_alg_sig, &mut &data[..], &opts),
            Err(ArtifactError::Malformed(_))
        ));

        // 4. Tampered header component Key_ID must miss cache and fail Malformed.
        let mut tampered_header = header.clone();
        let mut flipped = *tampered_header.component_key_ids[0].as_bytes();
        flipped[0] ^= 0x01;
        tampered_header.component_key_ids[0] = KeyId(flipped);
        assert!(verifier
            .lookup_by_header(&tampered_header, key.alg(), &raw_pk)
            .is_none());
        let tampered_header_sig = encode_raw_signature_file(
            &tampered_header,
            key.alg(),
            &raw_pk,
            &digest,
            length,
            &claims,
            signature,
        );
        assert!(matches!(
            verifier.verify_with_scratch(&mut scratch, &tampered_header_sig, &mut &data[..], &opts),
            Err(ArtifactError::Malformed(_))
        ));
    }
}
