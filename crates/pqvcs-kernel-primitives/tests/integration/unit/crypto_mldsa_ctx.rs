use pqvcs_kernel_primitives::error::SigError;

// Spike E2 tests: the context-string path against RFC 10073 Appendix E.

use aws_lc_rs::digest;
use aws_lc_rs::rand::SystemRandom;
use aws_lc_rs::signature::{
    EcdsaKeyPair, KeyPair, UnparsedPublicKey, ECDSA_P384_SHA384_ASN1,
    ECDSA_P384_SHA384_ASN1_SIGNING,
};
use pqvcs_kernel_primitives::crypto::mldsa_ctx::{
    verify, MlDsa87CtxKey, MlDsa87PublicKey, MlDsa87VerifyCtx, MAX_CONTEXT_LEN, PUBLIC_KEY_LEN,
    SEED_LEN, SIGNATURE_LEN,
};

const PREFIX: &[u8] = b"CompositeAlgorithmSignatures2025";
const LABEL: &[u8] = b"COMPSIG-MLDSA87-ECDSA-P384-SHA512";

struct Vector {
    m: Vec<u8>,
    ctx: Vec<u8>,
    pk: Vec<u8>,
    sk: Vec<u8>,
    s: Vec<u8>,
    s_with_context: Vec<u8>,
}

fn parse(text: &str) -> Vector {
    let field = |name: &str| -> Vec<u8> {
        let line = text
            .lines()
            .find(|l| l.split_once(" = ").map(|(k, _)| k) == Some(name))
            .unwrap_or_else(|| panic!("vector field {name} missing"));
        hex::decode(line.split_once(" = ").unwrap().1).unwrap()
    };
    Vector {
        m: field("m"),
        ctx: field("ctx"),
        pk: field("pk"),
        sk: field("sk"),
        s: field("s"),
        s_with_context: field("sWithContext"),
    }
}

fn mldsa87_vector() -> Vector {
    parse(include_str!(
        "../../../../pqvcs-kernel/vectors/rfc10073/id-ml-dsa-87.txt"
    ))
}

fn composite_vector() -> Vector {
    parse(include_str!(
        "../../../../pqvcs-kernel/vectors/rfc10073/id-mldsa87-ecdsa-p384-sha512.txt"
    ))
}

/// RFC 10073 section 3.2: M' = Prefix || Label || len(ctx) || ctx || SHA-512(M).
fn m_prime(msg: &[u8], ctx: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(PREFIX);
    out.extend_from_slice(LABEL);
    out.push(u8::try_from(ctx.len()).unwrap());
    out.extend_from_slice(ctx);
    out.extend_from_slice(digest::digest(&digest::SHA512, msg).as_ref());
    out
}

/// RFC 10073 section 3.3, verification of one composite signature.
fn verify_composite(
    pk: &[u8],
    msg: &[u8],
    sig: &[u8],
    ctx: &[u8],
    mldsa_ctx: &[u8],
) -> Result<(), SigError> {
    let (mldsa_pk, ecdsa_pk) = pk.split_at(PUBLIC_KEY_LEN);
    if sig.len() <= SIGNATURE_LEN {
        return Err(SigError::Malformed);
    }
    let (mldsa_sig, ecdsa_sig) = sig.split_at(SIGNATURE_LEN);
    let mp = m_prime(msg, ctx);
    verify(mldsa_pk, &mp, mldsa_sig, mldsa_ctx)?;
    UnparsedPublicKey::new(&ECDSA_P384_SHA384_ASN1, ecdsa_pk)
        .verify(&mp, ecdsa_sig)
        .map_err(|_| SigError::EcdsaFailed)
}

#[test]
fn vector_sizes_match_rfc() {
    let v = composite_vector();
    assert_eq!(v.pk.len(), 2689);
    assert_eq!(
        v.pk.get(PUBLIC_KEY_LEN),
        Some(&0x04),
        "ECDSA point must be uncompressed"
    );
    assert_eq!(v.s.len(), 4730);
    assert_eq!(v.sk.len(), 96);
    assert_eq!(v.m, b"The quick brown fox jumps over the lazy dog.");
}

#[test]
fn standalone_mldsa87_vectors_verify_with_context() {
    let v = mldsa87_vector();
    verify(&v.pk, &v.m, &v.s, b"").expect("empty-context signature");
    verify(&v.pk, &v.m, &v.s_with_context, &v.ctx).expect("signature with context");
    // Wrong context must fail: proves the context string is really applied.
    assert_eq!(
        verify(&v.pk, &v.m, &v.s_with_context, b""),
        Err(SigError::MlDsaFailed)
    );
    assert_eq!(
        verify(&v.pk, &v.m, &v.s, &v.ctx),
        Err(SigError::MlDsaFailed)
    );
}

#[test]
fn standalone_mldsa87_seed_reproduces_public_key() {
    let v = mldsa87_vector();
    let seed: [u8; SEED_LEN] = v.sk.as_slice().try_into().unwrap();
    let key = MlDsa87CtxKey::from_seed(&seed).unwrap();
    assert_eq!(key.public_key(), v.pk.as_slice());
}

#[test]
fn composite_vectors_verify_with_rfc_label_context() {
    let v = composite_vector();
    verify_composite(&v.pk, &v.m, &v.s, b"", LABEL).expect("s (empty application ctx)");
    verify_composite(&v.pk, &v.m, &v.s_with_context, &v.ctx, LABEL).expect("sWithContext");
}

#[test]
fn composite_vectors_fail_without_mldsa_context() {
    // This is what the interim algorithm does. It is not RFC 10073 compatible,
    // which is why it must carry a different algorithm ID.
    let v = composite_vector();
    assert_eq!(
        verify_composite(&v.pk, &v.m, &v.s, b"", b""),
        Err(SigError::MlDsaFailed)
    );
}

#[test]
fn composite_tampering_is_rejected() {
    let v = composite_vector();
    let mut bad_mldsa = v.s.clone();
    bad_mldsa[10] ^= 1;
    assert_eq!(
        verify_composite(&v.pk, &v.m, &bad_mldsa, b"", LABEL),
        Err(SigError::MlDsaFailed)
    );
    let mut bad_ecdsa = v.s.clone();
    let last = bad_ecdsa.len() - 1;
    bad_ecdsa[last] ^= 1;
    assert_eq!(
        verify_composite(&v.pk, &v.m, &bad_ecdsa, b"", LABEL),
        Err(SigError::EcdsaFailed)
    );
    assert!(verify_composite(&v.pk, b"another message", &v.s, b"", LABEL).is_err());
}

#[test]
fn composite_private_key_signs_verifiable_signatures() {
    // RFC 10073 Appendix E test 3: load sk, sign, verify with pk.
    let v = composite_vector();
    let (seed, trad_sk) = v.sk.split_at(SEED_LEN);
    let mldsa = MlDsa87CtxKey::from_seed(seed.try_into().unwrap()).unwrap();
    assert_eq!(mldsa.public_key(), &v.pk[..PUBLIC_KEY_LEN]);
    let ecdsa =
        EcdsaKeyPair::from_private_key_der(&ECDSA_P384_SHA384_ASN1_SIGNING, trad_sk).unwrap();
    assert_eq!(ecdsa.public_key().as_ref(), &v.pk[PUBLIC_KEY_LEN..]);

    let mp = m_prime(&v.m, b"");
    let mut sig = mldsa.sign(&mp, LABEL).unwrap();
    sig.extend_from_slice(ecdsa.sign(&SystemRandom::new(), &mp).unwrap().as_ref());
    verify_composite(&v.pk, &v.m, &sig, b"", LABEL).expect("fresh composite signature");
}

#[test]
fn generated_keys_round_trip_with_and_without_context() {
    let key = MlDsa87CtxKey::generate().unwrap();
    assert_eq!(key.public_key().len(), PUBLIC_KEY_LEN);
    for ctx in [&b""[..], LABEL, &[0xAB; MAX_CONTEXT_LEN][..]] {
        let sig = key.sign(b"payload", ctx).unwrap();
        assert_eq!(sig.len(), SIGNATURE_LEN);
        verify(key.public_key(), b"payload", &sig, ctx).unwrap();
        assert!(verify(key.public_key(), b"payloaD", &sig, ctx).is_err());
    }
    assert!(key.sign(b"payload", &[0; MAX_CONTEXT_LEN + 1]).is_err());
}

#[test]
fn context_path_interoperates_with_aws_lc_rs_pure_mldsa() {
    // Empty context through aws-lc-sys must equal aws-lc-rs's pure ML-DSA.
    use aws_lc_rs::signature::{PqdsaKeyPair, ML_DSA_87, ML_DSA_87_SIGNING};
    let rs_key = PqdsaKeyPair::generate(&ML_DSA_87_SIGNING).unwrap();
    let mut sig = vec![0u8; SIGNATURE_LEN];
    rs_key.sign(b"msg", &mut sig).unwrap();
    verify(rs_key.public_key().as_ref(), b"msg", &sig, b"").unwrap();
    UnparsedPublicKey::new(&ML_DSA_87, rs_key.public_key().as_ref())
        .verify(b"msg", &sig)
        .unwrap();

    // aws-lc-rs's pure ML-DSA-87 verifies the RFC's empty-context vector
    // and rejects the context one.
    let v = mldsa87_vector();
    UnparsedPublicKey::new(&ML_DSA_87, &v.pk)
        .verify(&v.m, &v.s)
        .unwrap();
    assert!(UnparsedPublicKey::new(&ML_DSA_87, &v.pk)
        .verify(&v.m, &v.s_with_context)
        .is_err());

    let ctx_key = MlDsa87CtxKey::generate().unwrap();
    let sig = ctx_key.sign(b"msg", b"").unwrap();
    UnparsedPublicKey::new(&ML_DSA_87, ctx_key.public_key())
        .verify(b"msg", &sig)
        .unwrap();
}

#[test]
fn malformed_inputs_are_rejected_without_panicking() {
    assert_eq!(
        verify(&[], b"m", &[0; SIGNATURE_LEN], b""),
        Err(SigError::Malformed)
    );
    assert_eq!(
        verify(&[0; PUBLIC_KEY_LEN], b"m", &[], b""),
        Err(SigError::Malformed)
    );
    assert_eq!(
        verify(&[0; PUBLIC_KEY_LEN], b"m", &[0; SIGNATURE_LEN], &[0; 256]),
        Err(SigError::Malformed)
    );
    assert!(verify(&[0; PUBLIC_KEY_LEN], b"m", &[0; SIGNATURE_LEN], b"").is_err());
}

#[test]
fn parsed_public_key_and_verify_ctx_reuse_across_contexts_and_failures() {
    let v = mldsa87_vector();
    let parsed = MlDsa87PublicKey::from_raw(&v.pk).unwrap();
    let mut ctx = MlDsa87VerifyCtx::new().unwrap();

    // Non-empty context, then empty context, then failure, then valid again.
    parsed
        .verify_with_ctx(&mut ctx, &v.m, &v.s_with_context, &v.ctx)
        .unwrap();
    parsed.verify_with_ctx(&mut ctx, &v.m, &v.s, b"").unwrap();
    assert_eq!(
        parsed.verify_with_ctx(&mut ctx, &v.m, &v.s_with_context, b""),
        Err(SigError::MlDsaFailed)
    );
    assert_eq!(
        parsed.verify_with_ctx(&mut ctx, &v.m, &v.s, &v.ctx),
        Err(SigError::MlDsaFailed)
    );
    parsed
        .verify_with_ctx(&mut ctx, &v.m, &v.s_with_context, &v.ctx)
        .unwrap();
    parsed.verify_with_ctx(&mut ctx, &v.m, &v.s, b"").unwrap();
}

#[test]
fn debug_shows_no_private_material() {
    let key = MlDsa87CtxKey::generate().unwrap();
    let shown = format!("{key:?}");
    let key_id = pqvcs_kernel_primitives::crypto::component_key_id(
        pqvcs_kernel_primitives::crypto::SigAlgorithmComponent::MlDsa87,
        key.public_key(),
    );
    assert_eq!(shown, format!("MlDsa87CtxKey {{ key_id: {key_id:?} }}"));
}

#[test]
fn thread_local_sign_ctx_reuses_cleanly_across_contexts_keys_and_errors() {
    let key_a = MlDsa87CtxKey::generate().unwrap();
    let key_b = MlDsa87CtxKey::generate().unwrap();
    let mut buf = vec![0u8; SIGNATURE_LEN];

    // Non-empty context, then empty context, then overlong context error,
    // then wrong-length buffer error, then a different key with a max-length context.
    key_a.sign_into(b"msg-1", LABEL, &mut buf).unwrap();
    verify(key_a.public_key(), b"msg-1", &buf, LABEL).unwrap();
    assert_eq!(
        verify(key_a.public_key(), b"msg-1", &buf, b""),
        Err(SigError::MlDsaFailed)
    );

    key_a.sign_into(b"msg-2", b"", &mut buf).unwrap();
    verify(key_a.public_key(), b"msg-2", &buf, b"").unwrap();
    assert_eq!(
        verify(key_a.public_key(), b"msg-2", &buf, LABEL),
        Err(SigError::MlDsaFailed)
    );

    assert!(matches!(
        key_a.sign_into(b"msg-err", &[0u8; MAX_CONTEXT_LEN + 1], &mut buf),
        Err(pqvcs_kernel_primitives::PrimitiveError::InvalidParams(_))
    ));
    assert!(matches!(
        key_a.sign_into(b"msg-err", LABEL, &mut buf[..SIGNATURE_LEN - 1]),
        Err(pqvcs_kernel_primitives::PrimitiveError::InvalidParams(_))
    ));

    let max_ctx = [0xCD; MAX_CONTEXT_LEN];
    key_b.sign_into(b"msg-3", &max_ctx, &mut buf).unwrap();
    verify(key_b.public_key(), b"msg-3", &buf, &max_ctx).unwrap();
    assert_eq!(
        verify(key_a.public_key(), b"msg-3", &buf, &max_ctx),
        Err(SigError::MlDsaFailed)
    );

    // Re-entrancy fallback when SIGN_MD_CTX is already mutably borrowed.
    pqvcs_kernel_primitives::crypto::mldsa_ctx::with_sign_md_ctx_borrowed_for_test(|| {
        key_a.sign_into(b"msg-reentrant", LABEL, &mut buf).unwrap();
    });
    verify(key_a.public_key(), b"msg-reentrant", &buf, LABEL).unwrap();
}
