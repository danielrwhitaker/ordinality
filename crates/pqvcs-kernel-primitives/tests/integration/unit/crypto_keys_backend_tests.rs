use pqvcs_kernel_primitives::encoding::{Decoder, Encoder};
use pqvcs_kernel_primitives::error::{DecodeError, PrimitiveError, SigError};

use pqvcs_kernel_primitives::crypto::keys::{
    component_key_id, default_composite_algorithm, test_ecdsa_point, EcdsaPrivate, KeyId, KeyPair,
    MlDsaPrivate, Profile, PublicKey, SigAlgorithm, SigAlgorithmComponent,
    COMPOSITE_PUBLIC_KEY_LEN, MLDSA87_PUBLIC_KEY_LEN, MLDSA_SEED_LEN,
};

/// RFC 10073 Appendix E, `id-MLDSA87-ECDSA-P384-SHA512`: `pk` and `sk`.
fn rfc_composite() -> (Vec<u8>, Vec<u8>) {
    let text =
        include_str!("../../../../pqvcs-kernel/vectors/rfc10073/id-mldsa87-ecdsa-p384-sha512.txt");
    let field = |name: &str| {
        let line = text
            .lines()
            .find(|l| l.split_once(" = ").map(|(k, _)| k) == Some(name))
            .unwrap();
        hex::decode(line.split_once(" = ").unwrap().1).unwrap()
    };
    (field("pk"), field("sk"))
}

fn rfc_key_pair(alg: SigAlgorithm) -> (KeyPair, Vec<u8>) {
    let (_, sk) = rfc_composite();
    let (seed, ec_der) = sk.split_at(MLDSA_SEED_LEN);
    let mldsa = MlDsaPrivate::from_seed(seed.try_into().unwrap()).unwrap();
    let ecdsa = EcdsaPrivate::from_private_key_der(ec_der).unwrap();
    (KeyPair::from_parts(alg, mldsa, Some(ecdsa)).unwrap(), sk)
}

#[test]
fn profile_and_algorithm_ids() {
    assert_eq!(Profile::Default.id(), b"pqvcs-profile-default-v1");
    assert_eq!(Profile::Strict.id(), b"pqvcs-profile-strict-v1");
    assert_eq!(
        SigAlgorithm::CompositeMlDsa87EcdsaP384.id(),
        b"id-MLDSA87-ECDSA-P384-SHA512"
    );
    assert_eq!(
        SigAlgorithm::InterimMlDsa87EcdsaP384.id(),
        b"pqvcs-interim-MLDSA87-ECDSA-P384-SHA512"
    );
    assert_eq!(SigAlgorithm::MlDsa87.id(), b"ML-DSA-87");
    assert_eq!(SigAlgorithmComponent::MlDsa87.id(), b"ML-DSA-87");
    assert_eq!(SigAlgorithmComponent::EcdsaP384.id(), b"ECDSA-P384");
    for p in Profile::ALL {
        assert_eq!(Profile::from_id(p.id()), Some(p));
    }
    for a in SigAlgorithm::ALL {
        assert_eq!(SigAlgorithm::from_id(a.id()), Some(a));
    }
    assert_eq!(Profile::from_id(b"pqvcs-profile-default-v2"), None);
    assert_eq!(SigAlgorithm::from_id(b"id-mldsa87-ecdsa-p384-sha512"), None);
}

#[test]
fn default_build_binds_the_spike_choice() {
    let expected = if cfg!(feature = "mldsa-context") {
        SigAlgorithm::CompositeMlDsa87EcdsaP384
    } else {
        SigAlgorithm::InterimMlDsa87EcdsaP384
    };
    assert_eq!(default_composite_algorithm(), expected);
    assert_eq!(KeyPair::generate(Profile::Default).unwrap().alg(), expected);
}

#[test]
fn key_and_public_key_sizes() {
    let k = KeyPair::generate(Profile::Default).unwrap();
    let pk = k.public();
    assert_eq!(pk.mldsa().len(), 2592);
    assert_eq!(pk.ecdsa().unwrap().len(), 97);
    assert_eq!(pk.ecdsa().unwrap()[0], 0x04);
    assert_eq!(pk.encode().len(), 2689);
    assert_eq!(&pk.encode()[..2592], pk.mldsa());
    assert_eq!(&pk.encode()[2592..], pk.ecdsa().unwrap());
    assert_eq!(k.key_id(), pk.key_id());
    assert_eq!(pk.component_key_ids().len(), 2);

    let s = KeyPair::generate(Profile::Strict).unwrap();
    assert_eq!(s.alg(), SigAlgorithm::MlDsa87);
    assert_eq!(s.public().mldsa().len(), 2592);
    assert_eq!(s.public().ecdsa(), None);
    assert_eq!(s.public().encode().len(), 2592);
    let comps = s.public().component_key_ids();
    assert_eq!(comps, vec![(SigAlgorithmComponent::MlDsa87, s.key_id())]);
}

#[test]
fn fresh_keys_differ() {
    let a = KeyPair::generate(Profile::Default).unwrap();
    let b = KeyPair::generate(Profile::Default).unwrap();
    assert_ne!(a.public(), b.public());
    assert_ne!(a.key_id(), b.key_id());
}

#[test]
fn same_public_keys_bound_to_two_algorithms_have_different_key_ids() {
    let (pk, _) = rfc_composite();
    let (m, e) = pk.split_at(2592);
    let rfc = PublicKey::composite(SigAlgorithm::CompositeMlDsa87EcdsaP384, m, e).unwrap();
    let interim = PublicKey::composite(SigAlgorithm::InterimMlDsa87EcdsaP384, m, e).unwrap();
    assert_eq!(rfc.encode(), interim.encode());
    assert_ne!(rfc.key_id(), interim.key_id());
    // The component Key_IDs don't depend on the binding.
    assert_eq!(rfc.component_key_ids(), interim.component_key_ids());
}

#[test]
fn key_signs_only_under_its_bound_algorithm() {
    for alg in [
        SigAlgorithm::CompositeMlDsa87EcdsaP384,
        SigAlgorithm::InterimMlDsa87EcdsaP384,
    ] {
        let (k, _) = rfc_key_pair(alg);
        assert_eq!(k.alg(), alg);
        for other in SigAlgorithm::ALL {
            let r = k.check_algorithm(other);
            if other == alg {
                assert_eq!(r, Ok(()));
            } else {
                assert_eq!(r, Err(SigError::AlgorithmMismatch));
            }
        }
    }
    let s = KeyPair::generate(Profile::Strict).unwrap();
    assert_eq!(s.check_algorithm(SigAlgorithm::MlDsa87), Ok(()));
    assert_eq!(
        s.check_algorithm(SigAlgorithm::InterimMlDsa87EcdsaP384),
        Err(SigError::AlgorithmMismatch)
    );
}

#[test]
fn generate_composite_checks_the_algorithm() {
    assert!(matches!(
        KeyPair::generate_composite(SigAlgorithm::MlDsa87),
        Err(PrimitiveError::InvalidParams(_))
    ));
    let interim = KeyPair::generate_composite(SigAlgorithm::InterimMlDsa87EcdsaP384).unwrap();
    assert_eq!(interim.alg(), SigAlgorithm::InterimMlDsa87EcdsaP384);
    let rfc = KeyPair::generate_composite(SigAlgorithm::CompositeMlDsa87EcdsaP384);
    if cfg!(feature = "mldsa-context") {
        assert_eq!(rfc.unwrap().alg(), SigAlgorithm::CompositeMlDsa87EcdsaP384);
    } else {
        assert!(matches!(rfc, Err(PrimitiveError::ContextUnavailable)));
    }
}

#[test]
fn rfc_private_key_reproduces_rfc_public_key() {
    let (pk, _) = rfc_composite();
    let (k, _) = rfc_key_pair(SigAlgorithm::CompositeMlDsa87EcdsaP384);
    assert_eq!(k.public().encode(), pk);
}

#[test]
fn public_key_constructors_validate() {
    let m = vec![1u8; 2592];
    let e = test_ecdsa_point(2);
    let alg = SigAlgorithm::InterimMlDsa87EcdsaP384;
    assert!(PublicKey::composite(alg, &m, &e).is_ok());
    assert_eq!(
        PublicKey::composite(SigAlgorithm::MlDsa87, &m, &e),
        Err(SigError::Malformed)
    );
    assert_eq!(
        PublicKey::composite(alg, &m[1..], &e),
        Err(SigError::Malformed)
    );
    assert_eq!(
        PublicKey::composite(alg, &m, &e[1..]),
        Err(SigError::Malformed)
    );
    let mut compressed = e.clone();
    compressed[0] = 2;
    assert_eq!(
        PublicKey::composite(alg, &m, &compressed),
        Err(SigError::Malformed)
    );
    assert!(PublicKey::strict(&m).is_ok());
    assert_eq!(PublicKey::strict(&m[1..]), Err(SigError::Malformed));

    let pk = PublicKey::composite(alg, &m, &e).unwrap();
    assert_eq!(PublicKey::from_encoded(alg, &pk.encode()), Ok(pk.clone()));
    assert_eq!(
        PublicKey::from_encoded(alg, &pk.encode()[..100]),
        Err(SigError::Malformed)
    );
    let s = PublicKey::strict(&m).unwrap();
    assert_eq!(PublicKey::from_encoded(SigAlgorithm::MlDsa87, &m), Ok(s));
    assert_eq!(
        PublicKey::from_encoded(SigAlgorithm::MlDsa87, &pk.encode()),
        Err(SigError::Malformed)
    );
}

#[test]
fn ecdsa_points_are_validated_at_decode() {
    let (pk, _) = rfc_composite();
    let (m, e) = pk.split_at(2592);
    let alg = SigAlgorithm::CompositeMlDsa87EcdsaP384;
    assert!(PublicKey::composite(alg, m, e).is_ok());
    for n in [1, 2, 255] {
        assert!(PublicKey::composite(alg, m, &test_ecdsa_point(n)).is_ok());
    }
    // y changed by one: off the curve.
    let mut off = e.to_vec();
    *off.last_mut().unwrap() ^= 1;
    // x equal to the field prime p: not a field element.
    let p = hex::decode(
        "fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffe\
         ffffffff0000000000000000ffffffff",
    )
    .unwrap();
    let mut x_is_p = e.to_vec();
    x_is_p[1..49].copy_from_slice(&p);
    // All-zero coordinates (not the point at infinity, which has no 0x04 form).
    let mut zeros = vec![0u8; 97];
    zeros[0] = 4;
    for bad in [off, x_is_p, zeros] {
        for a in [alg, SigAlgorithm::InterimMlDsa87EcdsaP384] {
            assert_eq!(PublicKey::composite(a, m, &bad), Err(SigError::Malformed));
            assert_eq!(
                PublicKey::from_encoded(a, &[m, &bad].concat()),
                Err(SigError::Malformed)
            );
            assert_eq!(
                decode_typed(&typed_bytes(a.id(), &[m, &bad].concat())),
                Err(DecodeError::InvalidValue {
                    field: "public key"
                })
            );
        }
    }
}

fn typed_bytes(alg_id: &[u8], key: &[u8]) -> Vec<u8> {
    let mut e = Encoder::new(pqvcs_kernel_primitives::encoding::DomainTag::IDENTITY);
    e.bytes(alg_id);
    e.bytes(key);
    e.finish().unwrap()
}

fn decode_typed(bytes: &[u8]) -> Result<PublicKey, DecodeError> {
    let mut d = Decoder::new(
        bytes,
        pqvcs_kernel_primitives::encoding::DomainTag::IDENTITY,
    )
    .unwrap();
    let pk = PublicKey::decode_typed_from(&mut d)?;
    d.finish()?;
    Ok(pk)
}

#[test]
fn typed_keys_round_trip_with_their_binding() {
    let (pk, _) = rfc_composite();
    let (m, e) = pk.split_at(2592);
    let keys = [
        PublicKey::composite(SigAlgorithm::CompositeMlDsa87EcdsaP384, m, e).unwrap(),
        PublicKey::composite(SigAlgorithm::InterimMlDsa87EcdsaP384, m, e).unwrap(),
        PublicKey::strict(m).unwrap(),
    ];
    for k in &keys {
        let mut enc = Encoder::new(pqvcs_kernel_primitives::encoding::DomainTag::IDENTITY);
        k.encode_typed_into(&mut enc);
        let bytes = enc.finish().unwrap();
        assert_eq!(bytes, typed_bytes(k.alg().id(), &k.encode()));
        let back = decode_typed(&bytes).unwrap();
        assert_eq!(&back, k);
        assert_eq!(back.key_id(), k.key_id());
    }
    // The same key bytes under the two composite IDs decode to two keys.
    assert_ne!(keys[0].key_id(), keys[1].key_id());

    let mut enc = Encoder::new(pqvcs_kernel_primitives::encoding::DomainTag::IDENTITY);
    PublicKey::encode_optional_typed_into(None, &mut enc);
    let bytes = enc.finish().unwrap();
    assert_eq!(bytes, typed_bytes(b"", b""));
    let mut d = Decoder::new(
        &bytes,
        pqvcs_kernel_primitives::encoding::DomainTag::IDENTITY,
    )
    .unwrap();
    assert_eq!(PublicKey::decode_optional_typed_from(&mut d), Ok(None));
}

#[test]
fn typed_keys_with_unknown_algorithms_or_wrong_lengths_are_rejected() {
    let (pk, _) = rfc_composite();
    let alg_err = Err(DecodeError::InvalidValue {
        field: "public key algorithm",
    });
    let key_err = Err(DecodeError::InvalidValue {
        field: "public key",
    });
    for bad_alg in [
        &b"ML-DSA-65"[..],
        b"id-mldsa87-ecdsa-p384-sha512",
        b"ECDSA-P384",
    ] {
        assert_eq!(decode_typed(&typed_bytes(bad_alg, &pk)), alg_err);
    }
    // An empty algorithm with a key present is not "absent".
    let bytes = typed_bytes(b"", &pk);
    let mut d = Decoder::new(
        &bytes,
        pqvcs_kernel_primitives::encoding::DomainTag::IDENTITY,
    )
    .unwrap();
    assert_eq!(
        PublicKey::decode_optional_typed_from(&mut d),
        alg_err.map(Some)
    );
    for (alg, key) in [
        (SigAlgorithm::CompositeMlDsa87EcdsaP384, &pk[..2592]),
        (SigAlgorithm::CompositeMlDsa87EcdsaP384, &pk[..2688]),
        (
            SigAlgorithm::InterimMlDsa87EcdsaP384,
            &[pk.as_slice(), &[0]].concat()[..],
        ),
        (SigAlgorithm::MlDsa87, &pk[..]),
        (SigAlgorithm::MlDsa87, &pk[..2591]),
        (SigAlgorithm::MlDsa87, &[][..]),
    ] {
        assert_eq!(
            decode_typed(&typed_bytes(alg.id(), key)),
            key_err,
            "{alg:?}"
        );
    }
    // A composite key whose ECDSA point is not uncompressed.
    let mut compressed = pk.clone();
    compressed[2592] = 0x02;
    assert_eq!(
        decode_typed(&typed_bytes(
            SigAlgorithm::InterimMlDsa87EcdsaP384.id(),
            &compressed
        )),
        key_err
    );
}

/// Every rendering of `bytes` a careless Debug impl might print.
fn renderings(bytes: &[u8]) -> Vec<String> {
    let window = &bytes[..bytes.len().min(16)];
    vec![
        hex::encode(window),
        hex::encode_upper(window),
        format!("{window:?}"),
        format!("{window:x?}"),
        window.iter().map(|b| format!("{b}, ")).collect::<String>(),
    ]
}

#[test]
fn debug_prints_only_key_ids() {
    let (k, sk) = rfc_key_pair(SigAlgorithm::CompositeMlDsa87EcdsaP384);
    let (seed, ec_der) = sk.split_at(MLDSA_SEED_LEN);
    // RFC 5915 ECPrivateKey: 30 3e 02 01 01 04 30 <48-byte scalar> ...
    let scalar = &ec_der[7..7 + 48];
    assert_eq!(&ec_der[5..7], &[0x04, 0x30]);

    let comps = k.public().component_key_ids();
    let shown = [
        (
            format!("{k:?}"),
            format!("KeyPair {{ key_id: {:?} }}", k.key_id()),
        ),
        (
            format!("{:?}", k.mldsa_private()),
            format!("MlDsaPrivate {{ key_id: {:?} }}", comps[0].1),
        ),
        (
            format!("{:?}", k.ecdsa_private().unwrap()),
            format!("EcdsaPrivate {{ key_id: {:?} }}", comps[1].1),
        ),
    ];
    for (actual, expected) in &shown {
        assert_eq!(actual, expected);
    }
    let pretty = [
        format!("{k:#?}"),
        format!("{:#?}", k.mldsa_private()),
        format!("{:#?}", k.ecdsa_private().unwrap()),
    ];
    for out in shown.iter().map(|(a, _)| a).chain(&pretty) {
        for secret in [seed, scalar, ec_der] {
            for r in renderings(secret) {
                assert!(!out.contains(&r), "{out} contains {r}");
            }
        }
    }

    let strict = KeyPair::generate(Profile::Strict).unwrap();
    assert_eq!(
        format!("{strict:?}"),
        format!("KeyPair {{ key_id: {:?} }}", strict.key_id())
    );
}

#[test]
fn public_key_encode_preallocates_exact_capacity() {
    let (pk_bytes, _) = rfc_composite();
    let (m, e) = pk_bytes.split_at(MLDSA87_PUBLIC_KEY_LEN);
    let composite = PublicKey::composite(SigAlgorithm::CompositeMlDsa87EcdsaP384, m, e).unwrap();
    let encoded = composite.encode();
    assert_eq!(encoded.len(), COMPOSITE_PUBLIC_KEY_LEN);
    assert_eq!(encoded.capacity(), COMPOSITE_PUBLIC_KEY_LEN);

    let strict = PublicKey::strict(m).unwrap();
    let strict_encoded = strict.encode();
    assert_eq!(strict_encoded.len(), MLDSA87_PUBLIC_KEY_LEN);
    assert_eq!(strict_encoded.capacity(), MLDSA87_PUBLIC_KEY_LEN);
}

#[test]
fn streaming_key_ids_match_single_buffer_sha384() {
    fn ref_enc(parts: &[&[u8]]) -> KeyId {
        let mut buf = Vec::new();
        for p in parts {
            buf.extend_from_slice(&u32::try_from(p.len()).unwrap().to_be_bytes());
            buf.extend_from_slice(p);
        }
        let d = aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA384, &buf);
        KeyId::from_slice(d.as_ref()).unwrap()
    }

    let (pk_bytes, _) = rfc_composite();
    let (m, e) = pk_bytes.split_at(MLDSA87_PUBLIC_KEY_LEN);
    assert_eq!(
        component_key_id(SigAlgorithmComponent::MlDsa87, m),
        ref_enc(&[b"ML-DSA-87", m])
    );
    assert_eq!(
        component_key_id(SigAlgorithmComponent::EcdsaP384, e),
        ref_enc(&[b"ECDSA-P384", e])
    );
    for alg in [
        SigAlgorithm::CompositeMlDsa87EcdsaP384,
        SigAlgorithm::InterimMlDsa87EcdsaP384,
    ] {
        let pk = PublicKey::composite(alg, m, e).unwrap();
        assert_eq!(pk.key_id(), ref_enc(&[alg.id(), m, e]));
    }
}
