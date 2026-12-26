//! Golden vectors for the signing on-ramp (vectors/onramp/), and the RFC 10073
//! Appendix E private keys as Secret_Key known-answer inputs (on-ramp
//! Requirements 2.3, 2.4, 2.7, 2.8, 6.1 to 6.3 and 7.1).
//!
//! Encoding checks run in both builds. Loading an RFC-bound key needs the
//! ML-DSA context-string capability, so an Interim_Build must refuse it with
//! `ContextUnavailable` instead of rebuilding it under another binding.

use crate::reference;
use crate::vector_file;

use pqvcs_kernel_primitives::artifact::{
    read_signature_file, verify_artifact, ArtifactDigest, ArtifactStatement, Claims, SignatureFile,
    VerifyOptions, MAX_SIGNATURE_FILE_LEN,
};
use pqvcs_kernel_primitives::crypto::{KeyId, Profile, PublicKey, SecretKey, SigAlgorithm};
use pqvcs_kernel_primitives::encoding::Canonical;
use pqvcs_kernel_primitives::hash::HashAlgorithm;
use pqvcs_kernel_primitives::record::Payload;
use pqvcs_kernel_primitives::{ArtifactError, PrimitiveError};
use reference::artifact as spec;
use reference::keys as spec_keys;
use vector_file::{parse, Case};

const SECRET_KEY_VECTORS: [(&str, &str); 3] = [
    (
        "secret-key-rfc-composite",
        include_str!("../../../pqvcs-kernel/vectors/onramp/secret-key-rfc-composite.txt"),
    ),
    (
        "secret-key-interim-composite",
        include_str!("../../../pqvcs-kernel/vectors/onramp/secret-key-interim-composite.txt"),
    ),
    (
        "secret-key-strict",
        include_str!("../../../pqvcs-kernel/vectors/onramp/secret-key-strict.txt"),
    ),
];

fn one_case(text: &str) -> Case {
    let mut cases = parse(text);
    assert_eq!(cases.len(), 1);
    cases.remove(0)
}

fn ascii(case: &Case, key: &str) -> String {
    String::from_utf8(case.one(key).to_vec()).unwrap()
}

/// Whether this build can load a key bound to `alg`.
fn loadable(alg: SigAlgorithm) -> bool {
    alg != SigAlgorithm::CompositeMlDsa87EcdsaP384 || cfg!(feature = "mldsa-context")
}

#[test]
fn secret_key_vectors() {
    for (name, text) in SECRET_KEY_VECTORS {
        let case = one_case(text);
        assert_eq!(case.id, name);
        let alg_id = ascii(&case, "alg");
        let alg = SigAlgorithm::from_id(alg_id.as_bytes()).unwrap();
        let encoding = case.one("encoding");
        let text = ascii(&case, "text");

        // The reference encoder reproduces the vector.
        let reference = spec::secret_key(&alg_id, case.one("private_key"), case.one("key_id"));
        assert_eq!(reference, encoding, "{name}: reference encoding");
        assert_eq!(
            spec::secret_key_text(encoding),
            text,
            "{name}: reference text"
        );

        // The kernel decodes and re-encodes it exactly, in both builds.
        let key = SecretKey::decode(encoding).unwrap();
        assert_eq!(key.alg(), alg, "{name}");
        assert_eq!(key.key_id().as_bytes(), case.one("key_id"), "{name}");
        assert_eq!(
            key.encode().unwrap().as_slice(),
            encoding,
            "{name}: encoding"
        );
        assert_eq!(key.to_text().unwrap().as_str(), text, "{name}: text");

        // Loading depends on the build.
        match SecretKey::from_text(&text) {
            Ok(loaded) => {
                assert!(loadable(alg), "{name} loaded in an Interim_Build");
                assert_eq!(loaded, key);
                let pair = loaded.key_pair().unwrap();
                assert_eq!(pair.alg(), alg);
                assert_eq!(pair.public().encode(), case.one("pk"), "{name}: pk");
                assert_eq!(pair.key_id(), key.key_id());
            }
            Err(PrimitiveError::ContextUnavailable) => assert!(!loadable(alg), "{name}"),
            Err(e) => panic!("{name}: {e}"),
        }
    }
}

#[test]
fn rfc_appendix_e_private_keys_rebuild_their_public_keys() {
    // Requirement 2.8: the RFC's own sk values, with Key_IDs from the reference model.
    let composite = one_case(include_str!(
        "../../../pqvcs-kernel/vectors/rfc10073/id-mldsa87-ecdsa-p384-sha512.txt"
    ));
    let pk = composite.one("pk");
    let (mldsa_pk, ecdsa_pk) = pk.split_at(spec_keys::MLDSA87_PK_LEN);
    let sk = composite.one("sk");
    let (seed, ecdsa_sk) = sk.split_at(32);
    assert_eq!(
        spec::composite_private_key(seed, &ecdsa_sk[7..55]),
        sk,
        "the RFC composite sk is the seed and the fixed 64-byte form"
    );
    for alg_id in [spec_keys::ALG_RFC, spec_keys::ALG_INTERIM] {
        let key_id = spec_keys::composite_key_id(alg_id, mldsa_pk, ecdsa_pk);
        let text = spec::secret_key_text(&spec::secret_key(alg_id, sk, &key_id));
        let loaded = SecretKey::from_text(&text);
        if alg_id == spec_keys::ALG_RFC && !cfg!(feature = "mldsa-context") {
            assert!(matches!(loaded, Err(PrimitiveError::ContextUnavailable)));
            continue;
        }
        let pair = loaded.unwrap().key_pair().unwrap();
        assert_eq!(pair.public().encode(), pk, "{alg_id}");
        assert_eq!(pair.alg().id(), alg_id.as_bytes());
    }

    let strict = one_case(include_str!(
        "../../../pqvcs-kernel/vectors/rfc10073/id-ml-dsa-87.txt"
    ));
    let pk = strict.one("pk");
    let key_id = spec_keys::component_key_id(spec_keys::COMPONENT_MLDSA, pk);
    let text = spec::secret_key_text(&spec::secret_key(
        spec_keys::ALG_STRICT,
        strict.one("sk"),
        &key_id,
    ));
    let pair = SecretKey::from_text(&text).unwrap().key_pair().unwrap();
    assert_eq!(pair.public().encode(), pk);
    assert_eq!(pair.alg(), SigAlgorithm::MlDsa87);
}

const STATEMENT_VECTORS: [(&str, &str); 3] = [
    (
        "statement-default-all-claims",
        include_str!("../../../pqvcs-kernel/vectors/onramp/statement-default-all-claims.txt"),
    ),
    (
        "statement-strict-no-claims",
        include_str!("../../../pqvcs-kernel/vectors/onramp/statement-strict-no-claims.txt"),
    ),
    (
        "statement-sha512",
        include_str!("../../../pqvcs-kernel/vectors/onramp/statement-sha512.txt"),
    ),
];

const SIGNATURE_FILE_VECTORS: [(&str, &str); 3] = [
    (
        "signature-file-rfc-composite",
        include_str!("../../../pqvcs-kernel/vectors/onramp/signature-file-rfc-composite.txt"),
    ),
    (
        "signature-file-interim-composite",
        include_str!("../../../pqvcs-kernel/vectors/onramp/signature-file-interim-composite.txt"),
    ),
    (
        "signature-file-strict",
        include_str!("../../../pqvcs-kernel/vectors/onramp/signature-file-strict.txt"),
    ),
];

/// An absent claim is written as an empty value in the vector files.
fn claim(case: &Case, key: &str) -> Option<Vec<u8>> {
    Some(case.one(key).to_vec()).filter(|v| !v.is_empty())
}

fn spec_claims(case: &Case) -> spec::SpecClaims {
    ["name", "repository", "revision", "tag", "run"].map(|k| claim(case, k))
}

/// The statement the vector describes, built from its fields.
fn statement_of(case: &Case) -> ArtifactStatement {
    let alg = SigAlgorithm::from_id(case.one("alg")).unwrap();
    let hash = HashAlgorithm::from_name(case.one("hash")).unwrap();
    let [name, source_repository, source_revision, release_tag, ci_run] = spec_claims(case);
    ArtifactStatement {
        signer: PublicKey::from_encoded(alg, case.one("pk")).unwrap(),
        digest: ArtifactDigest::new(hash, case.one("digest")).unwrap(),
        length: case.u64("length"),
        claims: Claims {
            name,
            source_repository,
            source_revision,
            release_tag,
            ci_run,
            signing_time: case.u64("time"),
        },
    }
}

/// Checks one statement vector against the reference encoder and the kernel,
/// in both builds.
fn check_statement(name: &str, case: &Case) {
    let alg_id = ascii(case, "alg");
    let hash = ascii(case, "hash");
    let pk = case.one("pk");
    let artifact = case.one("artifact");
    let statement = case.one("statement");

    // Fields against the spec rules.
    assert_eq!(ascii(case, "profile"), spec::profile_for(&alg_id), "{name}");
    assert_eq!(
        spec::digest_text(&hash, artifact),
        format!("{hash}:{}", hex::encode(case.one("digest")))
    );
    assert_eq!(case.u64("length"), artifact.len() as u64, "{name}");
    let key_id = if alg_id == spec_keys::ALG_STRICT {
        spec_keys::component_key_id(spec_keys::COMPONENT_MLDSA, pk)
    } else {
        let (m, e) = pk.split_at(spec_keys::MLDSA87_PK_LEN);
        spec_keys::composite_key_id(&alg_id, m, e)
    };
    assert_eq!(case.one("key_id"), key_id.as_slice(), "{name}: key_id");

    // The reference encoder reproduces the statement and its ID.
    let reference = spec::artifact_statement(
        &alg_id,
        pk,
        &hash,
        case.one("digest"),
        case.u64("length"),
        &spec_claims(case),
        case.u64("time"),
    );
    assert_eq!(reference, statement, "{name}: reference statement");
    assert_eq!(
        spec::statement_id(&hash, statement),
        case.one("statement_id"),
        "{name}"
    );

    // The kernel encodes and decodes it exactly.
    let record = statement_of(case);
    let payload = Payload {
        header: pqvcs_kernel_primitives::record::SignedHeader::for_key(&record.signer),
        record,
    };
    assert_eq!(
        payload.encode().unwrap(),
        statement,
        "{name}: kernel statement"
    );
    assert_eq!(
        Payload::<ArtifactStatement>::decode(statement).unwrap(),
        payload,
        "{name}"
    );
    assert_eq!(
        payload.record.signer.key_id(),
        KeyId::from_slice(&key_id).unwrap()
    );
}

#[test]
fn artifact_statement_vectors() {
    for (name, text) in STATEMENT_VECTORS {
        let case = one_case(text);
        assert_eq!(case.id, name);
        check_statement(name, &case);
    }
}

#[test]
fn signature_file_vectors_encode_and_decode() {
    for (name, text) in SIGNATURE_FILE_VECTORS {
        let case = one_case(text);
        assert_eq!(case.id, name);
        check_statement(name, &case);
        let alg_id = ascii(&case, "alg");
        let encoding = case.one("encoding");
        let reference = spec::signature_file(case.one("statement"), &alg_id, case.one("signature"));
        assert_eq!(reference, encoding, "{name}: reference signature file");

        let file = SignatureFile::decode(encoding).unwrap();
        assert_eq!(file.signed.payload, case.one("statement"), "{name}");
        assert_eq!(
            file.signed.signature.alg().id(),
            alg_id.as_bytes(),
            "{name}"
        );
        assert_eq!(
            file.signed.signature.bytes(),
            case.one("signature"),
            "{name}"
        );
        assert_eq!(file.encode().unwrap(), encoding, "{name}: kernel encoding");
        assert_eq!(
            file.statement().unwrap().record,
            statement_of(&case),
            "{name}"
        );
        let id = file.statement_id().unwrap();
        assert_eq!(id.digest(), case.one("statement_id"), "{name}");
        assert_eq!(id.alg().name().as_bytes(), case.one("hash"), "{name}");
        let profile = Profile::from_id(case.one("profile")).unwrap();
        assert_eq!(file.statement().unwrap().header.profile, profile);
    }
}

/// Verification of the signature-file vectors (on-ramp task 3.3; Requirements
/// 7.4, 9.3 to 9.5, 9.10 to 9.12, 11.3, 11.4).
fn verify_case(
    case: &Case,
    pins: &[KeyId],
    name: &[u8],
    tag: Option<&[u8]>,
    digest_pin: Option<&ArtifactDigest>,
    artifact: &[u8],
) -> Result<pqvcs_kernel_primitives::artifact::VerifiedArtifact, ArtifactError> {
    let opts = VerifyOptions {
        pins,
        profile: None,
        digest_pin,
        expected_name: name,
        expected_repo: None,
        expected_revision: None,
        expected_tag: tag,
        expected_run: None,
    };
    verify_artifact(case.one("encoding"), &mut &artifact[..], &opts)
}

#[test]
fn signature_file_vectors_verify_per_build() {
    for (name, text) in SIGNATURE_FILE_VECTORS {
        let case = one_case(text);
        let alg = SigAlgorithm::from_id(case.one("alg")).unwrap();
        let pin = [KeyId::from_slice(case.one("key_id")).unwrap()];
        let artifact = case.one("artifact");
        let signed_name = case.one("name");
        let tag = case.one("tag");
        for expected_tag in [None, Some(tag)] {
            let r = verify_case(&case, &pin, signed_name, expected_tag, None, artifact);
            if loadable(alg) {
                let v = r.unwrap_or_else(|e| panic!("{name}: {e}"));
                assert_eq!(v.key_id, pin[0]);
                assert_eq!(v.alg, alg);
                assert_eq!(v.profile.id(), case.one("profile"));
                assert_eq!(v.length, artifact.len() as u64);
                assert_eq!(v.digest.digest(), case.one("digest"));
                assert_eq!(v.statement_id.digest(), case.one("statement_id"));
                assert_eq!(v.claims, statement_of(&case).claims);
            } else {
                // Requirement 11.4: unsupported, never a bad signature.
                assert!(
                    matches!(r, Err(ArtifactError::UnsupportedInThisBuild { alg: a }) if a == alg),
                    "{name}: {r:?}"
                );
                assert!(r.unwrap_err().to_string().contains("Default_Build"));
            }
        }
    }
}

#[test]
fn verification_failures_have_their_typed_reasons() {
    let (_, text) = SIGNATURE_FILE_VECTORS[2];
    let strict = one_case(text);
    assert_eq!(strict.one("hash"), b"sha512");
    let pin = [KeyId::from_slice(strict.one("key_id")).unwrap()];
    let artifact = strict.one("artifact");
    let name = strict.one("name");

    // An empty pin set.
    assert!(matches!(
        verify_case(&strict, &[], name, None, None, artifact),
        Err(ArtifactError::NoPins)
    ));
    // Another key pinned.
    let other = KeyId::from_slice(one_case(SIGNATURE_FILE_VECTORS[1].1).one("key_id")).unwrap();
    assert!(matches!(
        verify_case(&strict, &[other], name, None, None, artifact),
        Err(ArtifactError::KeyNotPinned { signer }) if signer == pin[0]
    ));
    // A renamed file, and a wrong tag.
    assert!(matches!(
        verify_case(
            &strict,
            &pin,
            b"onramp-artifact-2.txt",
            None,
            None,
            artifact
        ),
        Err(ArtifactError::NameMismatch)
    ));
    assert!(matches!(
        verify_case(&strict, &pin, name, Some(b"v9.9.9"), None, artifact),
        Err(ArtifactError::TagMismatch)
    ));
    // Changed, longer and shorter artifacts.
    let mut changed = artifact.to_vec();
    changed[0] ^= 1;
    assert!(matches!(
        verify_case(&strict, &pin, name, None, None, &changed),
        Err(ArtifactError::DigestMismatch)
    ));
    assert!(matches!(
        verify_case(&strict, &pin, name, None, None, &artifact[1..]),
        Err(ArtifactError::LengthMismatch { .. })
    ));
    // A SHA-384 pin (as from sha384sum) matches a file signed with SHA-512.
    let sha384 = ArtifactDigest::new(
        HashAlgorithm::Sha384,
        &HashAlgorithm::Sha384.digest(artifact),
    )
    .unwrap();
    let v = verify_case(&strict, &pin, name, None, Some(&sha384), artifact).unwrap();
    assert_eq!(v.digest.alg(), HashAlgorithm::Sha512);
    let sha512 = ArtifactDigest::new(HashAlgorithm::Sha512, strict.one("digest")).unwrap();
    verify_case(&strict, &pin, name, None, Some(&sha512), artifact).unwrap();
    let wrong =
        ArtifactDigest::new(HashAlgorithm::Sha384, &HashAlgorithm::Sha384.digest(b"x")).unwrap();
    assert!(matches!(
        verify_case(&strict, &pin, name, None, Some(&wrong), artifact),
        Err(ArtifactError::DigestNotPinned)
    ));
    // The other profile configured.
    let opts = VerifyOptions {
        pins: &pin,
        profile: Some(Profile::Default),
        digest_pin: None,
        expected_name: name,
        expected_repo: None,
        expected_revision: None,
        expected_tag: None,
        expected_run: None,
    };
    assert!(matches!(
        verify_artifact(strict.one("encoding"), &mut &artifact[..], &opts),
        Err(ArtifactError::ProfileMismatch {
            expected: Profile::Default,
            found: Profile::Strict
        })
    ));
    // A changed signature byte.
    let mut bad = strict.one("encoding").to_vec();
    *bad.last_mut().unwrap() ^= 1;
    let opts = VerifyOptions {
        profile: None,
        ..opts
    };
    assert!(matches!(
        verify_artifact(&bad, &mut &artifact[..], &opts),
        Err(ArtifactError::BadSignature(_))
    ));
    // Not a signature file.
    assert!(matches!(
        verify_artifact(b"pqvcs/blob/v1\0", &mut &artifact[..], &opts),
        Err(ArtifactError::Malformed(_))
    ));
}

#[test]
fn signature_files_over_64_kib_are_refused_after_reading_at_most_that_much() {
    /// An endless source of zero bytes that counts what it hands out.
    struct Endless(usize);
    impl std::io::Read for Endless {
        fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
            buf.fill(0);
            self.0 += buf.len();
            Ok(buf.len())
        }
    }
    let mut endless = Endless(0);
    assert!(matches!(
        read_signature_file(&mut endless),
        Err(ArtifactError::TooLarge)
    ));
    assert_eq!(endless.0, MAX_SIGNATURE_FILE_LEN + 1);

    let exact = vec![7u8; MAX_SIGNATURE_FILE_LEN];
    assert_eq!(read_signature_file(&mut &exact[..]).unwrap(), exact);
    let over = vec![7u8; MAX_SIGNATURE_FILE_LEN + 1];
    assert!(matches!(
        read_signature_file(&mut &over[..]),
        Err(ArtifactError::TooLarge)
    ));

    // A typical ~7.8 KiB Signature_File completes in 2 read() calls (1 data read
    // + 1 EOF probe) instead of doubling from 32 bytes.
    struct CountingSlice<'a> {
        data: &'a [u8],
        pos: usize,
        reads: usize,
    }
    impl std::io::Read for CountingSlice<'_> {
        fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
            self.reads += 1;
            let rem = &self.data[self.pos..];
            let n = rem.len().min(buf.len());
            buf[..n].copy_from_slice(&rem[..n]);
            self.pos += n;
            Ok(n)
        }
    }
    let typical = vec![0x5Au8; 7_819];
    let mut counting = CountingSlice {
        data: &typical,
        pos: 0,
        reads: 0,
    };
    assert_eq!(read_signature_file(&mut counting).unwrap(), typical);
    assert_eq!(counting.reads, 2);

    let case = one_case(SIGNATURE_FILE_VECTORS[2].1);
    let pin = [KeyId::from_slice(case.one("key_id")).unwrap()];
    let opts = VerifyOptions {
        pins: &pin,
        profile: None,
        digest_pin: None,
        expected_name: b"x",
        expected_repo: None,
        expected_revision: None,
        expected_tag: None,
        expected_run: None,
    };
    assert!(matches!(
        verify_artifact(&over, &mut &b""[..], &opts),
        Err(ArtifactError::TooLarge)
    ));
    let file = read_signature_file(&mut case.one("encoding")).unwrap();
    assert_eq!(file, case.one("encoding"));
}

#[test]
fn read_signature_file_presizes_buffer_for_typical_payload_and_handles_empty() {
    struct CountingReader<'a> {
        data: &'a [u8],
        pos: usize,
        calls: usize,
    }

    impl<'a> CountingReader<'a> {
        fn new(data: &'a [u8]) -> Self {
            Self {
                data,
                pos: 0,
                calls: 0,
            }
        }
    }

    impl std::io::Read for CountingReader<'_> {
        fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
            self.calls += 1;
            let remaining = &self.data[self.pos..];
            let n = remaining.len().min(buf.len());
            buf[..n].copy_from_slice(&remaining[..n]);
            self.pos += n;
            Ok(n)
        }
    }

    let payload = vec![0xA5u8; 7_818];
    let mut reader = CountingReader::new(&payload);
    let out = read_signature_file(&mut reader).unwrap();
    assert_eq!(out, payload);
    assert!(
        reader.calls <= 2,
        "expected at most 2 read() calls for 7,818-byte payload, got {}",
        reader.calls
    );

    let mut empty_reader = CountingReader::new(&[]);
    let empty_out = read_signature_file(&mut empty_reader).unwrap();
    assert!(empty_out.is_empty());
    assert_eq!(empty_reader.calls, 1);
}
