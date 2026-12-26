//! Encoding properties of the signing on-ramp's formats (design.md,
//! "Correctness Properties"): Artifact_Statement, Signature_File, Secret_Key
//! and Artifact_Digest.

use crate::reference;
use crate::strategies;

use pqvcs_kernel_primitives::artifact::{ArtifactDigest, ArtifactStatement, SignatureFile};
use pqvcs_kernel_primitives::crypto::SecretKey;
use pqvcs_kernel_primitives::encoding::Canonical;
use pqvcs_kernel_primitives::record::Payload;
use proptest::prelude::*;
use strategies::{
    artifact_digest, artifact_statement_payload, exportable_key, secret_key_alg, signature_file,
};

fn encoding() -> ProptestConfig {
    ProptestConfig::with_cases(crate::cases::cases(256))
}

proptest! {
    #![proptest_config(encoding())]

    // Feature: signing-onramp, Property 1: On-ramp formats round trip
    #[test]
    fn prop_1_on_ramp_formats_round_trip(
        statement in artifact_statement_payload(),
        file in signature_file(),
        digest in artifact_digest(),
        alg in secret_key_alg(),
    ) {
        let bytes = statement.encode().unwrap();
        prop_assert_eq!(&Payload::<ArtifactStatement>::decode(&bytes).unwrap(), &statement);

        let bytes = file.encode().unwrap();
        prop_assert_eq!(&SignatureFile::decode(&bytes).unwrap(), &file);

        prop_assert_eq!(&ArtifactDigest::parse(&digest.render()).unwrap(), &digest);

        let (_, secret) = exportable_key(alg);
        let bytes = secret.encode().unwrap();
        prop_assert_eq!(&SecretKey::decode(&bytes).unwrap(), &secret);
    }
}

// ---- Property 2 (task 3.5) ----

use pqvcs_kernel_primitives::crypto::{KeyPair, PublicKey, SigAlgorithm};
use pqvcs_kernel_primitives::hash::HashAlgorithm;
use reference::artifact as spec;
use reference::keys as spec_keys;

/// The spec's algorithm ID for a kernel algorithm value.
fn spec_alg_id(alg: SigAlgorithm) -> &'static str {
    match alg {
        SigAlgorithm::CompositeMlDsa87EcdsaP384 => spec_keys::ALG_RFC,
        SigAlgorithm::InterimMlDsa87EcdsaP384 => spec_keys::ALG_INTERIM,
        SigAlgorithm::MlDsa87 => spec_keys::ALG_STRICT,
    }
}

/// The spec's hash name for a kernel algorithm value.
fn spec_hash(alg: HashAlgorithm) -> &'static str {
    match alg {
        HashAlgorithm::Sha384 => "sha384",
        HashAlgorithm::Sha512 => "sha512",
    }
}

/// The reference encoding of a statement.
fn spec_statement(s: &ArtifactStatement) -> Vec<u8> {
    let c = &s.claims;
    spec::artifact_statement(
        spec_alg_id(s.signer.alg()),
        &s.signer.encode(),
        spec_hash(s.digest.alg()),
        s.digest.digest(),
        s.length,
        &[
            c.name.clone(),
            c.source_repository.clone(),
            c.source_revision.clone(),
            c.release_tag.clone(),
            c.ci_run.clone(),
        ],
        c.signing_time,
    )
}

/// The reference Key_ID of a public key.
fn spec_key_id(pk: &PublicKey) -> Vec<u8> {
    let bytes = pk.encode();
    match pk.alg() {
        SigAlgorithm::MlDsa87 => spec_keys::component_key_id(spec_keys::COMPONENT_MLDSA, &bytes),
        alg => {
            let (m, e) = bytes.split_at(spec_keys::MLDSA87_PK_LEN);
            spec_keys::composite_key_id(spec_alg_id(alg), m, e)
        }
    }
}

fn check_secret_key(pair: &KeyPair, secret: &SecretKey) -> Result<(), TestCaseError> {
    let alg_id = spec_alg_id(pair.alg());
    let bytes = secret.encode().unwrap();
    let fields = spec::split_byte_fields(&bytes, spec::TAG_SECRET_KEY)
        .ok_or_else(|| TestCaseError::fail("not tag + byte strings"))?;
    prop_assert_eq!(fields.len(), 3);
    prop_assert_eq!(fields[0].as_slice(), alg_id.as_bytes());
    prop_assert_eq!(&fields[2], &spec_key_id(pair.public()));
    let private = &fields[1];
    if alg_id == spec_keys::ALG_STRICT {
        prop_assert_eq!(private.len(), 32);
    } else {
        prop_assert_eq!(private.len(), 96);
        prop_assert_eq!(
            &spec::composite_private_key(&private[..32], &private[39..87]),
            private
        );
    }
    let reference = spec::secret_key(alg_id, private, &fields[2]);
    prop_assert_eq!(reference.as_slice(), bytes.as_slice());
    let text = secret.to_text().unwrap();
    prop_assert_eq!(text.as_str(), spec::secret_key_text(&bytes));
    Ok(())
}

proptest! {
    #![proptest_config(encoding())]

    // Feature: signing-onramp, Property 2: On-ramp encodings match the reference encoder
    #[test]
    fn prop_2_on_ramp_encodings_match_the_reference_encoder(
        statement in artifact_statement_payload(),
        file in signature_file(),
        alg in secret_key_alg(),
    ) {
        let bytes = statement.encode().unwrap();
        prop_assert!(bytes.starts_with(b"pqvcs/artifactsig/v1\0"));
        prop_assert_eq!(&bytes, &spec_statement(&statement.record));

        let bytes = file.encode().unwrap();
        prop_assert!(bytes.starts_with(b"pqvcs/artifactsigfile/v1\0"));
        let record = file.statement().unwrap().record;
        let reference = spec::signature_file(
            &spec_statement(&record),
            spec_alg_id(file.signed.signature.alg()),
            file.signed.signature.bytes(),
        );
        prop_assert_eq!(&bytes, &reference);

        let (pair, secret) = exportable_key(alg);
        let bytes = secret.encode().unwrap();
        prop_assert!(bytes.starts_with(b"pqvcs/secretkey/v1\0"));
        check_secret_key(&pair, &secret)?;
    }
}

// ---- Property 3 (task 3.6) ----

use pqvcs_kernel_primitives::artifact::MAX_CLAIM_LEN;
use pqvcs_kernel_primitives::crypto::Signature;
use pqvcs_kernel_primitives::encoding::{DomainTag, Encoder};
use pqvcs_kernel_primitives::record::{SignedHeader, SignedRecord};
use pqvcs_kernel_primitives::DecodeError;
use strategies::typed_key_for;

/// A zero-free tag the kernel doesn't define, at most 64 bytes.
fn undefined_tag() -> impl Strategy<Value = Vec<u8>> {
    prop::collection::vec(1u8..=255, 0..64).prop_filter("defined tag", |t| {
        !reference::encoding::TAGS.iter().any(|d| d.as_bytes() == t)
    })
}

/// The strict prefix lengths `check_framing` decodes: every one for a record
/// of at most 1,024 bytes (every Secret_Key, most statements); for a longer
/// one the first and last 512, 256 spread evenly between them, and `cut`.
/// Lengths 0, 1 and `len - 1` are always included.
fn strict_prefix_lengths(len: usize, cut: &prop::sample::Index) -> Vec<usize> {
    const ALL_UP_TO: usize = 1024;
    const EDGE: usize = 512;
    if len <= ALL_UP_TO {
        return (0..len).collect();
    }
    let step = len / 256;
    let mut lengths: Vec<usize> = (0..EDGE)
        .chain(len - EDGE..len)
        .chain((EDGE..len - EDGE).step_by(step))
        .chain([cut.index(len)])
        .collect();
    lengths.sort_unstable();
    lengths.dedup();
    lengths
}

/// Trailing bytes and every strict prefix give the M1 errors (Requirement 16.3).
fn check_framing<T: std::fmt::Debug>(
    bytes: &[u8],
    decode: impl Fn(&[u8]) -> Result<T, DecodeError>,
    suffix: &[u8],
    cut: &prop::sample::Index,
    tag: &str,
    bad_tag: &[u8],
) -> Result<(), TestCaseError> {
    let longer = [bytes, suffix].concat();
    prop_assert_eq!(decode(&longer).unwrap_err(), DecodeError::TrailingBytes);
    for n in strict_prefix_lengths(bytes.len(), cut) {
        let err = decode(&bytes[..n]).unwrap_err();
        prop_assert!(
            matches!(
                err,
                DecodeError::Truncated
                    | DecodeError::LengthExceedsInput
                    | DecodeError::CountExceedsInput
            ),
            "prefix of {} of {} bytes gave {:?}",
            n,
            bytes.len(),
            err
        );
    }
    let unknown = [bad_tag, &[0], &bytes[tag.len() + 1..]].concat();
    prop_assert_eq!(
        decode(&unknown).unwrap_err(),
        DecodeError::UnknownRecord {
            tag: bad_tag.to_vec()
        }
    );
    Ok(())
}

/// A statement encoding with a chosen header, signer, digest fields and claims.
fn hand_statement(
    header: &SignedHeader,
    signer: &PublicKey,
    hash_name: &[u8],
    digest: &[u8],
    claims: &[Option<Vec<u8>>; 5],
    length_and_time: (u64, u64),
) -> Vec<u8> {
    let mut e = Encoder::new(DomainTag::ARTIFACT_SIG);
    header.encode_into(&mut e);
    signer.encode_typed_into(&mut e);
    e.bytes(hash_name);
    e.bytes(digest);
    e.u64(length_and_time.0);
    for c in claims {
        e.bytes(c.as_deref().unwrap_or_default());
    }
    e.u64(length_and_time.1);
    e.finish().unwrap()
}

/// The same key bytes under the other composite binding.
fn rebound(pk: &PublicKey) -> Option<PublicKey> {
    let other = match pk.alg() {
        SigAlgorithm::CompositeMlDsa87EcdsaP384 => SigAlgorithm::InterimMlDsa87EcdsaP384,
        SigAlgorithm::InterimMlDsa87EcdsaP384 => SigAlgorithm::CompositeMlDsa87EcdsaP384,
        SigAlgorithm::MlDsa87 => return None,
    };
    Some(PublicKey::from_encoded(other, &pk.encode()).unwrap())
}

fn is_invalid(b: &[u8]) -> bool {
    matches!(decode_statement(b), Err(DecodeError::InvalidValue { .. }))
}

fn decode_statement(b: &[u8]) -> Result<Payload<ArtifactStatement>, DecodeError> {
    Payload::<ArtifactStatement>::decode(b)
}

proptest! {
    #![proptest_config(encoding())]

    // Feature: signing-onramp, Property 3: Malformed on-ramp input produces the specific error
    #[test]
    fn prop_3_malformed_on_ramp_input_produces_the_specific_error(
        statement in artifact_statement_payload(),
        file in signature_file(),
        alg in secret_key_alg(),
        suffix in prop::collection::vec(any::<u8>(), 1..16),
        cut in any::<prop::sample::Index>(),
        bad_tag in undefined_tag(),
        other_default in typed_key_for(pqvcs_kernel_primitives::crypto::Profile::Default),
        other_strict in typed_key_for(pqvcs_kernel_primitives::crypto::Profile::Strict),
        bad_hash in "[a-z0-9-]{0,12}".prop_filter("supported", |s| s != "sha384" && s != "sha512"),
        digest_len in 0usize..80,
        long_claim in 0usize..5,
        other_alg in prop::sample::select(SigAlgorithm::ALL.to_vec()),
    ) {
        // Framing, for all three record types.
        check_framing(&statement.encode().unwrap(), decode_statement, &suffix, &cut,
            spec::TAG_ARTIFACT_SIG, &bad_tag)?;
        check_framing(&file.encode().unwrap(), SignatureFile::decode, &suffix, &cut,
            spec::TAG_ARTIFACT_SIG_FILE, &bad_tag)?;
        let (_, secret) = exportable_key(alg);
        check_framing(&secret.encode().unwrap(), SecretKey::decode, &suffix, &cut,
            spec::TAG_SECRET_KEY, &bad_tag)?;

        // A signer other than the header's: another key, another profile, another binding.
        let header = &statement.header;
        let s = &statement.record;
        let claims = [
            s.claims.name.clone(), s.claims.source_repository.clone(),
            s.claims.source_revision.clone(), s.claims.release_tag.clone(),
            s.claims.ci_run.clone(),
        ];
        let hash = spec_hash(s.digest.alg()).as_bytes();
        let lt = (s.length, s.claims.signing_time);
        let good = hand_statement(header, &s.signer, hash, s.digest.digest(), &claims, lt);
        prop_assert_eq!(&decode_statement(&good).unwrap(), &statement);
        let mut wrong_signers = vec![other_default, other_strict];
        wrong_signers.extend(rebound(&s.signer));
        for signer in &wrong_signers {
            let b = hand_statement(header, signer, hash, s.digest.digest(), &claims, lt);
            prop_assert_eq!(
                decode_statement(&b).unwrap_err(),
                DecodeError::InvalidValue { field: "signer public key" }
            );
        }

        // An unknown digest algorithm, or a digest of the wrong length.
        let b = hand_statement(header, &s.signer, bad_hash.as_bytes(), s.digest.digest(), &claims, lt);
        prop_assert!(is_invalid(&b), "accepted a malformed statement");
        if digest_len != s.digest.alg().len() {
            let b = hand_statement(header, &s.signer, hash, &vec![0; digest_len], &claims, lt);
            prop_assert!(is_invalid(&b), "accepted a malformed statement");
        }

        // A claim of 4,097 bytes.
        let mut long = claims.clone();
        long[long_claim] = Some(vec![b'x'; MAX_CLAIM_LEN + 1]);
        let b = hand_statement(header, &s.signer, hash, s.digest.digest(), &long, lt);
        prop_assert!(is_invalid(&b), "accepted a malformed statement");

        // A Signature_File whose algorithm ID differs from its statement's header.
        let header_alg = file.signed.signature.alg();
        if other_alg != header_alg {
            let relabeled = SignatureFile {
                signed: SignedRecord::from_parts(
                    file.signed.payload.clone(),
                    Signature::new(other_alg, file.signed.signature.bytes().to_vec()),
                ),
            };
            prop_assert_eq!(
                SignatureFile::decode(&relabeled.encode().unwrap()).unwrap_err(),
                DecodeError::InvalidValue { field: "signature algorithm id" }
            );
        }
    }
}

// ---- Property 4 (task 3.13) ----

use pqvcs_kernel_primitives::artifact::{read_signature_file, verify_artifact, VerifyOptions};
use pqvcs_kernel_primitives::crypto::KeyId;

/// Raw bytes: anything, or an on-ramp tag followed by anything, or a valid
/// encoding with a few bytes changed, so decoding gets past the first checks.
/// Boxed: the unboxed strategy type is large enough to overflow a debug-build
/// test thread's stack.
fn on_ramp_bytes() -> BoxedStrategy<Vec<u8>> {
    let raw = prop::collection::vec(any::<u8>(), 0..512);
    let tagged = (
        prop::sample::select(vec![
            spec::TAG_ARTIFACT_SIG,
            spec::TAG_ARTIFACT_SIG_FILE,
            spec::TAG_SECRET_KEY,
        ]),
        prop::collection::vec(any::<u8>(), 0..512),
    )
        .prop_map(|(tag, rest)| [tag.as_bytes(), &[0], &rest].concat());
    let mutated = (
        prop_oneof![
            signature_file().prop_map(|f| f.encode().unwrap()),
            artifact_statement_payload().prop_map(|p| p.encode().unwrap()),
        ],
        prop::collection::vec((any::<prop::sample::Index>(), any::<u8>()), 1..4),
    )
        .prop_map(|(mut bytes, changes)| {
            for (at, b) in changes {
                let i = at.index(bytes.len());
                bytes[i] = b;
            }
            bytes
        });
    prop_oneof![raw.boxed(), tagged.boxed(), mutated.boxed()].boxed()
}

proptest! {
    #![proptest_config(encoding())]

    // Feature: signing-onramp, Property 4: No panic on arbitrary on-ramp bytes
    #[test]
    fn prop_4_no_panic_on_arbitrary_on_ramp_bytes(
        bytes in on_ramp_bytes(),
        text in ".{0,500}",
        hex_tail in "[0-9a-f]{0,460}",
        artifact in prop::collection::vec(any::<u8>(), 0..256),
        pins in prop::collection::vec(strategies::key_id(), 0..3),
        name in prop::collection::vec(any::<u8>(), 0..16),
        profile in prop::option::of(strategies::profile()),
    ) {
        let _ = Payload::<ArtifactStatement>::decode(&bytes);
        let _ = SignatureFile::decode(&bytes);
        let _ = SecretKey::decode(&bytes);
        let _ = SecretKey::from_text(&text);
        let _ = SecretKey::from_text(&format!("{}{hex_tail}", spec::SECRET_KEY_TEXT_PREFIX));
        let _ = SecretKey::from_text(&String::from_utf8_lossy(&bytes));
        let _ = read_signature_file(&mut &bytes[..]);
        let pins: Vec<KeyId> = pins;
        let opts = VerifyOptions {
            pins: &pins,
            profile,
            digest_pin: None,
            expected_name: &name,
            expected_repo: None,
            expected_revision: None,
            expected_tag: None,
            expected_run: None,
        };
        let _ = verify_artifact(&bytes, &mut &artifact[..], &opts);
        if let Ok(file) = SignatureFile::decode(&bytes) {
            // A decodable file: pin its own signer, to reach the signature check.
            let signer = [file.statement().unwrap().record.signer.key_id()];
            let opts = VerifyOptions { pins: &signer, ..opts };
            let _ = verify_artifact(&bytes, &mut &artifact[..], &opts);
        }
    }
}
