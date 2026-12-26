use aws_lc_rs::rand::SystemRandom;
use aws_lc_rs::signature::{
    EcdsaKeyPair, KeyPair as _, ECDSA_P256_SHA256_FIXED_SIGNING, ECDSA_P384_SHA384_FIXED_SIGNING,
};
use pqvcs_kernel_primitives::crypto::jws::{verify_jws_es256, verify_jws_es384, verify_jws_rs256};

#[test]
fn verify_jws_es256_round_trip_and_tamper() {
    let rng = SystemRandom::new();
    let pkcs8 = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, &rng).unwrap();
    let kp = EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, pkcs8.as_ref()).unwrap();
    let pub_bytes = kp.public_key().as_ref();
    assert_eq!(pub_bytes.len(), 65);
    assert_eq!(pub_bytes[0], 0x04);
    let x = &pub_bytes[1..33];
    let y = &pub_bytes[33..65];
    let msg = b"header.payload";
    let sig = kp.sign(&rng, msg).unwrap();

    assert!(verify_jws_es256(x, y, msg, sig.as_ref()).is_ok());
    assert!(verify_jws_es256(x, y, b"header.tampered", sig.as_ref()).is_err());
}

#[test]
fn verify_jws_es384_round_trip_and_tamper() {
    let rng = SystemRandom::new();
    let pkcs8 = EcdsaKeyPair::generate_pkcs8(&ECDSA_P384_SHA384_FIXED_SIGNING, &rng).unwrap();
    let kp = EcdsaKeyPair::from_pkcs8(&ECDSA_P384_SHA384_FIXED_SIGNING, pkcs8.as_ref()).unwrap();
    let pub_bytes = kp.public_key().as_ref();
    assert_eq!(pub_bytes.len(), 97);
    assert_eq!(pub_bytes[0], 0x04);
    let x = &pub_bytes[1..49];
    let y = &pub_bytes[49..97];
    let msg = b"header.payload";
    let sig = kp.sign(&rng, msg).unwrap();

    assert!(verify_jws_es384(x, y, msg, sig.as_ref()).is_ok());
    assert!(verify_jws_es384(x, y, b"header.tampered", sig.as_ref()).is_err());
}

#[test]
fn verify_jws_rs256_rejects_short_modulus() {
    assert!(verify_jws_rs256(&[1u8; 64], &[1, 0, 1], b"a.b", &[0u8; 64]).is_err());
}
