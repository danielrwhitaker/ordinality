use aws_lc_rs::signature::{EcdsaKeyPair, ECDSA_P384_SHA384_ASN1_SIGNING};
use pqvcs_kernel_primitives::crypto::keys::{
    default_composite_algorithm, EcdsaPrivate, KeyId, KeyPair, MlDsaPrivate, Profile, SigAlgorithm,
    MLDSA_SEED_LEN,
};
use pqvcs_kernel_primitives::encoding::{DomainTag, Encoder};
use pqvcs_kernel_primitives::error::{DecodeError, PrimitiveError};
use std::fmt;

use pqvcs_kernel_primitives::crypto::secret::{
    check_ecdsa_form, encoded_len, SecretBytes, SecretKey, ECDSA_FORM_PREFIX, ECDSA_FORM_SUFFIX,
    ERR_ECDSA_FORM, ERR_ECDSA_SCALAR, MAX_ENCODED_LEN, P384_ORDER, SECRET_KEY_TEXT_PREFIX,
};
use pqvcs_kernel_primitives::crypto::{verify_signature, PublicKey};

/// RFC 10073 Appendix E `pk` and `sk` for the composite and the ML-DSA-87 cases.
fn rfc(file: &str) -> (Vec<u8>, Vec<u8>) {
    let text = match file {
        "composite" => include_str!(
            "../../../../pqvcs-kernel/vectors/rfc10073/id-mldsa87-ecdsa-p384-sha512.txt"
        ),
        _ => include_str!("../../../../pqvcs-kernel/vectors/rfc10073/id-ml-dsa-87.txt"),
    };
    let field = |name: &str| {
        let line = text
            .lines()
            .find(|l| l.split_once(" = ").map(|(k, _)| k) == Some(name))
            .unwrap();
        hex::decode(line.split_once(" = ").unwrap().1).unwrap()
    };
    (field("pk"), field("sk"))
}

/// A Secret_Key encoding written field by field.
fn encoding(alg_id: &[u8], private: &[u8], key_id: &[u8]) -> Vec<u8> {
    let mut e = Encoder::new(DomainTag::SECRET_KEY);
    e.bytes(alg_id);
    e.bytes(private);
    e.bytes(key_id);
    e.finish().unwrap()
}

fn text_of(encoded: &[u8]) -> String {
    format!("{SECRET_KEY_TEXT_PREFIX}{}", hex::encode(encoded))
}

/// The RFC composite key bound to `alg`, with its correct Key_ID.
fn rfc_composite_encoding(alg: SigAlgorithm) -> Vec<u8> {
    let (pk, sk) = rfc("composite");
    let key_id = PublicKey::from_encoded(alg, &pk).unwrap().key_id();
    encoding(alg.id(), &sk, key_id.as_bytes())
}

fn form(scalar: &[u8]) -> Vec<u8> {
    [&ECDSA_FORM_PREFIX[..], scalar, &ECDSA_FORM_SUFFIX[..]].concat()
}

fn is_secret_key_error<T: fmt::Debug>(r: Result<T, PrimitiveError>) -> bool {
    matches!(r, Err(PrimitiveError::SecretKey(_)))
}

#[test]
fn exportable_keys_round_trip_and_sign() {
    for profile in Profile::ALL {
        let (pair, secret) = KeyPair::generate_exportable(profile).unwrap();
        assert_eq!(pair.profile(), profile);
        assert_eq!(secret.alg(), pair.alg());
        assert_eq!(secret.key_id(), pair.key_id());
        let text = secret.to_text().unwrap();
        assert!(text.as_str().starts_with(SECRET_KEY_TEXT_PREFIX));
        assert_eq!(
            text.as_str().len(),
            SECRET_KEY_TEXT_PREFIX.len() + 2 * encoded_len(pair.alg())
        );
        let loaded = SecretKey::from_text(text.as_str()).unwrap();
        assert_eq!(loaded, secret);
        assert_eq!(
            SecretKey::decode(&secret.encode().unwrap()).unwrap(),
            secret
        );
        let again = loaded.key_pair().unwrap();
        assert_eq!(again.key_id(), pair.key_id());
        assert_eq!(again.public(), pair.public());
        let sig = again.sign(b"payload").unwrap();
        verify_signature(pair.public(), b"payload", &sig).unwrap();
    }
    let (a, _) = KeyPair::generate_exportable(Profile::Default).unwrap();
    let (b, _) = KeyPair::generate_exportable(Profile::Default).unwrap();
    assert_ne!(a.key_id(), b.key_id());
    assert_eq!(a.alg(), default_composite_algorithm());
}

#[test]
fn encoder_capacity_equals_output_length_for_each_algorithm() {
    assert_eq!(encoded_len(SigAlgorithm::CompositeMlDsa87EcdsaP384), 203);
    assert_eq!(encoded_len(SigAlgorithm::InterimMlDsa87EcdsaP384), 214);
    assert_eq!(encoded_len(SigAlgorithm::MlDsa87), 120);
    assert_eq!(
        MAX_ENCODED_LEN,
        encoded_len(SigAlgorithm::InterimMlDsa87EcdsaP384)
    );
    let (_, strict_sk) = rfc("strict");
    let strict_pk = PublicKey::strict(&rfc("strict").0).unwrap();
    let keys = [
        rfc_composite_encoding(SigAlgorithm::CompositeMlDsa87EcdsaP384),
        rfc_composite_encoding(SigAlgorithm::InterimMlDsa87EcdsaP384),
        encoding(b"ML-DSA-87", &strict_sk, strict_pk.key_id().as_bytes()),
    ];
    for bytes in keys {
        let key = SecretKey::decode(&bytes).unwrap();
        let encoded = key.encode().unwrap();
        assert_eq!(encoded.as_slice(), bytes.as_slice());
        assert_eq!(encoded.len(), encoded_len(key.alg()));
        assert_eq!(encoded.capacity(), encoded.len(), "{:?}", key.alg());
        let text = key.to_text().unwrap();
        assert_eq!(text.0.capacity(), text.0.len());
        assert_eq!(text.as_str(), text_of(&bytes));
        assert_eq!(key.private.0.capacity(), key.private.0.len());
    }
    let (_, secret) = KeyPair::generate_exportable(Profile::Default).unwrap();
    assert_eq!(secret.private.0.capacity(), 96);
    assert_eq!(secret.private.0.len(), 96);
}

#[test]
fn one_trailing_line_ending_is_accepted_and_nothing_else() {
    let (_, secret) = KeyPair::generate_exportable(Profile::Strict).unwrap();
    let text = secret.to_text().unwrap();
    let t = text.as_str();
    for ok in [t.to_owned(), format!("{t}\n"), format!("{t}\r\n")] {
        assert_eq!(SecretKey::from_text(&ok).unwrap(), secret);
    }
    let upper = format!(
        "{SECRET_KEY_TEXT_PREFIX}{}",
        t[SECRET_KEY_TEXT_PREFIX.len()..].to_uppercase()
    );
    for bad in [
        format!("{t}\n\n"),
        format!("{t}\r\n\r\n"),
        format!("{t}\n\r\n"),
        format!("{t}\r"),
        format!("{t} "),
        format!(" {t}"),
        format!("\n{t}"),
        t.replacen("v1:", "v2:", 1),
        t.replacen("pqvcs", "PQVCS", 1),
        t[..t.len() - 1].to_owned(),
        t[..t.len() - 2].to_owned(),
        format!("{t}00"),
        upper,
        SECRET_KEY_TEXT_PREFIX.to_owned(),
        format!("{SECRET_KEY_TEXT_PREFIX}\n"),
        String::new(),
        format!(
            "{SECRET_KEY_TEXT_PREFIX}{}",
            "00".repeat(MAX_ENCODED_LEN + 1)
        ),
    ] {
        assert!(is_secret_key_error(SecretKey::from_text(&bad)), "{bad:?}");
    }
}

#[test]
fn rfc_appendix_e_private_keys_load() {
    let (pk, _) = rfc("composite");
    let rfc_text = text_of(&rfc_composite_encoding(
        SigAlgorithm::CompositeMlDsa87EcdsaP384,
    ));
    let loaded = SecretKey::from_text(&rfc_text);
    if cfg!(feature = "mldsa-context") {
        let pair = loaded.unwrap().key_pair().unwrap();
        assert_eq!(pair.public().encode(), pk);
        assert_eq!(pair.alg(), SigAlgorithm::CompositeMlDsa87EcdsaP384);
    } else {
        // Requirement 2.7: refused, not rebuilt under another binding.
        assert!(matches!(loaded, Err(PrimitiveError::ContextUnavailable)));
        let decoded = SecretKey::decode(&rfc_composite_encoding(
            SigAlgorithm::CompositeMlDsa87EcdsaP384,
        ))
        .unwrap();
        assert!(matches!(
            decoded.key_pair(),
            Err(PrimitiveError::ContextUnavailable)
        ));
    }
    // The same bytes bound to the interim ID load in both builds.
    let interim_text = text_of(&rfc_composite_encoding(
        SigAlgorithm::InterimMlDsa87EcdsaP384,
    ));
    let pair = SecretKey::from_text(&interim_text)
        .unwrap()
        .key_pair()
        .unwrap();
    assert_eq!(pair.public().encode(), pk);
    assert_eq!(pair.alg(), SigAlgorithm::InterimMlDsa87EcdsaP384);

    let (pk, sk) = rfc("strict");
    let key_id = PublicKey::strict(&pk).unwrap().key_id();
    let text = text_of(&encoding(b"ML-DSA-87", &sk, key_id.as_bytes()));
    let pair = SecretKey::from_text(&text).unwrap().key_pair().unwrap();
    assert_eq!(pair.public().encode(), pk);
}

#[test]
fn scalars_0_n_and_above_n_are_rejected() {
    let (_, sk) = rfc("composite");
    let seed = &sk[..MLDSA_SEED_LEN];
    let alg = SigAlgorithm::InterimMlDsa87EcdsaP384;
    let mut n_plus_1 = P384_ORDER;
    n_plus_1[47] += 1;
    let mut n_minus_1 = P384_ORDER;
    n_minus_1[47] -= 1;
    for scalar in [[0u8; 48], P384_ORDER, n_plus_1, [0xff; 48]] {
        let der = form(&scalar);
        assert_eq!(check_ecdsa_form(&der), Err(ERR_ECDSA_SCALAR));
        // AWS-LC rejects the same values.
        assert!(EcdsaPrivate::from_private_key_der(&der).is_err());
        let bytes = encoding(alg.id(), &[seed, &der].concat(), &[0; 48]);
        assert_eq!(
            SecretKey::decode(&bytes).err(),
            Some(DecodeError::InvalidValue {
                field: ERR_ECDSA_SCALAR
            })
        );
        assert!(is_secret_key_error(SecretKey::from_text(&text_of(&bytes))));
    }
    let mut one = [0u8; 48];
    one[47] = 1;
    for scalar in [one, n_minus_1] {
        assert_eq!(check_ecdsa_form(&form(&scalar)), Ok(()));
        assert!(EcdsaPrivate::from_private_key_der(&form(&scalar)).is_ok());
    }
}

#[test]
fn other_ecdsa_encodings_are_rejected_before_aws_lc_sees_them() {
    let (_, sk) = rfc("composite");
    let (seed, der) = sk.split_at(MLDSA_SEED_LEN);
    assert_eq!(check_ecdsa_form(der), Ok(()));
    let scalar = &der[7..55];
    let key = EcdsaKeyPair::from_private_key_der(&ECDSA_P384_SHA384_ASN1_SIGNING, der).unwrap();
    let pkcs8 = key.to_pkcs8v1().unwrap();
    // A generated key's as_der() includes publicKey. (A key loaded from the
    // 64-byte form keeps AWS-LC's no-public-key flag and writes it back.)
    let generated = EcdsaKeyPair::generate(&ECDSA_P384_SHA384_ASN1_SIGNING).unwrap();
    let with_public = aws_lc_rs::encoding::AsDer::as_der(&generated.private_key()).unwrap();
    assert_eq!(
        aws_lc_rs::encoding::AsDer::as_der(&key.private_key())
            .unwrap()
            .as_ref(),
        der
    );
    let mut short = vec![0x30, 0x3d, 0x02, 0x01, 0x01, 0x04, 0x2f];
    short.extend_from_slice(&scalar[1..]);
    short.extend_from_slice(&ECDSA_FORM_SUFFIX);
    let mut wrong_prefix = der.to_vec();
    wrong_prefix[0] = 0x31;
    let mut wrong_curve = der.to_vec();
    *wrong_curve.last_mut().unwrap() = 0x23;
    let accepted_by_aws_lc = [
        pkcs8.as_ref().to_vec(),
        with_public.as_ref().to_vec(),
        [der, &[0]].concat(),
        short,
    ];
    for other in &accepted_by_aws_lc {
        // AWS-LC would load each of these (spike finding 5) ...
        assert!(EcdsaPrivate::from_private_key_der(other).is_ok());
        // ... but the kernel refuses them first.
        assert_eq!(check_ecdsa_form(other), Err(ERR_ECDSA_FORM));
    }
    for other in accepted_by_aws_lc
        .iter()
        .chain([&wrong_prefix, &wrong_curve])
    {
        let private = [seed, other.as_slice()].concat();
        let bytes = encoding(
            SigAlgorithm::InterimMlDsa87EcdsaP384.id(),
            &private,
            &[0; 48],
        );
        assert!(SecretKey::decode(&bytes).is_err());
        assert!(is_secret_key_error(SecretKey::from_text(&text_of(&bytes))));
        // key_pair checks the form itself too, before from_private_key_der.
        let built = SecretKey {
            alg: SigAlgorithm::InterimMlDsa87EcdsaP384,
            private: SecretBytes::copy_of(&private),
            key_id: KeyId([0; 48]),
        };
        assert!(is_secret_key_error(built.key_pair()));
    }
    // A 96-byte private key whose ECDSA part differs from the form in one byte.
    let mut bad = der.to_vec();
    bad[1] = 0x3f;
    let built = SecretKey {
        alg: SigAlgorithm::InterimMlDsa87EcdsaP384,
        private: SecretBytes::copy_of(&[seed, &bad].concat()),
        key_id: KeyId([0; 48]),
    };
    assert!(matches!(
        built.key_pair(),
        Err(PrimitiveError::SecretKey(ERR_ECDSA_FORM))
    ));
}

#[test]
fn wrong_fields_and_key_id_mismatch_are_rejected() {
    let good = rfc_composite_encoding(SigAlgorithm::InterimMlDsa87EcdsaP384);
    let key = SecretKey::decode(&good).unwrap();
    let alg = key.alg().id();
    let private = key.private.as_slice().to_vec();
    let key_id = key.key_id().0;
    let mut other_id = key_id;
    other_id[0] ^= 1;
    let mut other_seed = private.clone();
    other_seed[0] ^= 1;
    let cases = [
        encoding(alg, &private, &other_id),
        encoding(alg, &other_seed, &key_id),
        encoding(b"ECDSA-P384", &private, &key_id),
        encoding(alg, &private[..95], &key_id),
        encoding(b"ML-DSA-87", &private, &key_id),
        encoding(alg, &private, &key_id[..47]),
        [good.as_slice(), &[0]].concat(),
        good[..good.len() - 1].to_vec(),
        [b"pqvcs/secretkey/v2\0".as_slice(), &good[19..]].concat(),
    ];
    for bytes in cases {
        assert!(is_secret_key_error(SecretKey::from_text(&text_of(&bytes))));
    }
    // A strict key with the private key of a composite one, and the reverse.
    let (_, strict_sk) = rfc("strict");
    let bytes = encoding(alg, &strict_sk, &key_id);
    assert!(SecretKey::decode(&bytes).is_err());
}

#[test]
fn debug_and_errors_never_show_private_bytes() {
    let (pair, secret) = KeyPair::generate_exportable(Profile::Default).unwrap();
    let private = secret.private.as_slice().to_vec();
    let text = secret.to_text().unwrap();
    let secrets: Vec<String> = [
        &private[..],
        &private[..MLDSA_SEED_LEN],
        &private[MLDSA_SEED_LEN + 7..MLDSA_SEED_LEN + 55],
    ]
    .iter()
    .flat_map(|b| [hex::encode(b), hex::encode_upper(b), format!("{b:?}")])
    .chain([text.as_str()[SECRET_KEY_TEXT_PREFIX.len()..].to_owned()])
    .collect();
    let check = |shown: &str| {
        for s in &secrets {
            assert!(!shown.contains(s.as_str()), "{shown}");
        }
    };
    check(&format!("{secret:?}"));
    assert_eq!(
        format!("{secret:?}"),
        format!("SecretKey {{ key_id: {:?} }}", secret.key_id())
    );
    check(&format!("{text:?}"));
    assert_eq!(format!("{text:?}"), "SecretText(<redacted>)");
    check(&format!("{:?}", secret.private));
    assert_eq!(format!("{:?}", secret.private), "SecretBytes(<redacted>)");
    check(&format!("{pair:?}"));
    // The component private keys rebuilt from these exact bytes print
    // only their public component Key_IDs (Requirements 2.9, 14.3).
    let (seed, ecdsa_form) = private.split_at(MLDSA_SEED_LEN);
    let mldsa = MlDsaPrivate::from_seed(seed.try_into().unwrap()).unwrap();
    let ecdsa = EcdsaPrivate::from_private_key_der(ecdsa_form).unwrap();
    let (mldsa_shown, ecdsa_shown) = (format!("{mldsa:?}"), format!("{ecdsa:?}"));
    check(&mldsa_shown);
    check(&ecdsa_shown);
    assert!(
        mldsa_shown.starts_with("MlDsaPrivate { key_id: "),
        "{mldsa_shown}"
    );
    assert!(
        ecdsa_shown.starts_with("EcdsaPrivate { key_id: "),
        "{ecdsa_shown}"
    );
    check(&format!("{:?}", pair.mldsa_private()));
    check(&format!("{:?}", pair.ecdsa_private()));

    // Every failing load of text derived from the real secret.
    let t = text.as_str();
    let mut id_changed = secret.encode().unwrap();
    *id_changed.last_mut().unwrap() ^= 1;
    let mut bad_inputs = vec![
        format!("{t}\n\n"),
        t.to_uppercase(),
        t.replacen("v1:", "v0:", 1),
        t[..t.len() - 1].to_owned(),
        format!("{t}zz"),
        text_of(&id_changed),
    ];
    for i in [25, 100, 300] {
        let mut b = t.as_bytes().to_vec();
        b[i] = if b[i] == b'0' { b'1' } else { b'0' };
        bad_inputs.push(String::from_utf8(b).unwrap());
    }
    for bad in bad_inputs {
        let err = SecretKey::from_text(&bad).unwrap_err();
        assert!(matches!(err, PrimitiveError::SecretKey(_)), "{err:?}");
        check(&format!("{err}"));
        check(&format!("{err:?}"));
    }
}

#[test]
fn from_text_with_key_pair_matches_from_text_and_validates() {
    for profile in Profile::ALL {
        let (generated, secret) = KeyPair::generate_exportable(profile).unwrap();
        let rebuilt = secret.key_pair().unwrap();
        assert_eq!(rebuilt.alg(), generated.alg());
        assert_eq!(rebuilt.profile(), generated.profile());
        assert_eq!(rebuilt.key_id(), generated.key_id());
        assert_eq!(rebuilt.public(), generated.public());

        let text = secret.to_text().unwrap();
        let (loaded_secret, loaded_pair) =
            SecretKey::from_text_with_key_pair(text.as_str()).unwrap();
        assert_eq!(loaded_secret, secret);
        assert_eq!(loaded_pair.alg(), generated.alg());
        assert_eq!(loaded_pair.key_id(), generated.key_id());
        assert_eq!(loaded_pair.public(), generated.public());

        let sig_generated = generated.sign(b"round-trip").unwrap();
        verify_signature(loaded_pair.public(), b"round-trip", &sig_generated).unwrap();
        let sig_loaded = loaded_pair.sign(b"round-trip").unwrap();
        verify_signature(generated.public(), b"round-trip", &sig_loaded).unwrap();
    }

    // Corrupt text and mismatched Key_ID are rejected identically.
    let (_, secret) = KeyPair::generate_exportable(Profile::Default).unwrap();
    let mut id_changed = secret.encode().unwrap();
    *id_changed.last_mut().unwrap() ^= 1;
    for bad in [
        "not-a-key".to_owned(),
        format!("{SECRET_KEY_TEXT_PREFIX}zz"),
        text_of(&id_changed),
    ] {
        assert!(is_secret_key_error(SecretKey::from_text_with_key_pair(
            &bad
        )));
    }

    // An RFC-bound composite key returns ContextUnavailable in an interim build.
    let rfc_text = text_of(&rfc_composite_encoding(
        SigAlgorithm::CompositeMlDsa87EcdsaP384,
    ));
    let loaded = SecretKey::from_text_with_key_pair(&rfc_text);
    if cfg!(feature = "mldsa-context") {
        let (key, pair) = loaded.unwrap();
        assert_eq!(key.alg(), SigAlgorithm::CompositeMlDsa87EcdsaP384);
        assert_eq!(pair.alg(), SigAlgorithm::CompositeMlDsa87EcdsaP384);
        assert_eq!(pair.key_id(), key.key_id());
    } else {
        assert!(matches!(loaded, Err(PrimitiveError::ContextUnavailable)));
    }
}

#[test]
fn metadata_from_text_validates_framing_without_expanding_key_pair() {
    // Valid default and strict keys, with and without one trailing line ending.
    for profile in Profile::ALL {
        let (pair, secret) = KeyPair::generate_exportable(profile).unwrap();
        let text = secret.to_text().unwrap();
        let t = text.as_str();
        for ok in [t.to_owned(), format!("{t}\n"), format!("{t}\r\n")] {
            let (key_id, alg) = SecretKey::metadata_from_text(&ok).unwrap();
            assert_eq!(key_id, pair.key_id());
            assert_eq!(alg, pair.alg());
        }
    }

    // Malformed text framing and invalid records are rejected without leaking private bytes.
    let (_, strict_secret) = KeyPair::generate_exportable(Profile::Strict).unwrap();
    let strict_text = strict_secret.to_text().unwrap();
    let strict_seed_hex = hex::encode(&strict_secret.private.as_slice()[..MLDSA_SEED_LEN]);
    let t = strict_text.as_str();
    let upper = format!(
        "{SECRET_KEY_TEXT_PREFIX}{}",
        t[SECRET_KEY_TEXT_PREFIX.len()..].to_uppercase()
    );
    let good = rfc_composite_encoding(SigAlgorithm::InterimMlDsa87EcdsaP384);
    let good_key = SecretKey::decode(&good).unwrap();
    let bad_tag = [b"pqvcs/secretkey/v2\0".as_slice(), &good[19..]].concat();
    for bad in [
        String::new(),
        SECRET_KEY_TEXT_PREFIX.to_owned(),
        format!("{SECRET_KEY_TEXT_PREFIX}\n"),
        format!("{t}\n\n"),
        format!("{t}\r"),
        format!("{t} "),
        format!(" {t}"),
        t.replacen("v1:", "v2:", 1),
        t[..t.len() - 1].to_owned(),
        format!("{t}00"),
        upper,
        format!(
            "{SECRET_KEY_TEXT_PREFIX}{}",
            "00".repeat(MAX_ENCODED_LEN + 1)
        ),
        text_of(&bad_tag),
        text_of(&encoding(
            b"ECDSA-P384",
            good_key.private.as_slice(),
            good_key.key_id().as_bytes(),
        )),
        text_of(&encoding(
            good_key.alg().id(),
            &good_key.private.as_slice()[..95],
            good_key.key_id().as_bytes(),
        )),
        text_of(&[good.as_slice(), &[0]].concat()),
    ] {
        let err = SecretKey::metadata_from_text(&bad).unwrap_err();
        assert!(
            matches!(err, PrimitiveError::SecretKey(_)),
            "{bad:?}: {err:?}"
        );
        assert!(!format!("{err}").contains(&strict_seed_hex));
        assert!(!format!("{err:?}").contains(&strict_seed_hex));
    }

    // Bad ECDSA scalars and non-canonical RFC 5915 forms are rejected.
    let (_, sk) = rfc("composite");
    let seed = &sk[..MLDSA_SEED_LEN];
    let alg = SigAlgorithm::InterimMlDsa87EcdsaP384;
    let mut n_plus_1 = P384_ORDER;
    n_plus_1[47] += 1;
    for scalar in [[0u8; 48], P384_ORDER, n_plus_1, [0xff; 48]] {
        let der = form(&scalar);
        let bytes = encoding(alg.id(), &[seed, &der].concat(), &[0; 48]);
        assert!(is_secret_key_error(SecretKey::metadata_from_text(
            &text_of(&bytes)
        )));
    }

    // ContextUnavailable is preserved for RFC-bound composite keys.
    let rfc_bytes = rfc_composite_encoding(SigAlgorithm::CompositeMlDsa87EcdsaP384);
    let expected_rfc_id = SecretKey::decode(&rfc_bytes).unwrap().key_id();
    let rfc_text = text_of(&rfc_bytes);
    let rfc_loaded = SecretKey::metadata_from_text(&rfc_text);
    if cfg!(feature = "mldsa-context") {
        assert_eq!(
            rfc_loaded.unwrap(),
            (expected_rfc_id, SigAlgorithm::CompositeMlDsa87EcdsaP384)
        );
    } else {
        assert!(matches!(
            rfc_loaded,
            Err(PrimitiveError::ContextUnavailable)
        ));
    }

    // Valid framing with a tampered Key_ID succeeds in metadata-only mode
    // (since cryptographic derivation is skipped), while full loading rejects it.
    let mut tampered_id = good_key.key_id().0;
    tampered_id[0] ^= 1;
    let tampered_text = text_of(&encoding(
        good_key.alg().id(),
        good_key.private.as_slice(),
        &tampered_id,
    ));
    assert_eq!(
        SecretKey::metadata_from_text(&tampered_text).unwrap(),
        (KeyId(tampered_id), good_key.alg())
    );
    assert!(is_secret_key_error(SecretKey::from_text(&tampered_text)));
    assert!(is_secret_key_error(SecretKey::from_text_with_key_pair(
        &tampered_text
    )));
}
