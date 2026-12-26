//! Profiles, keys, key IDs and signatures (Requirements 5, 6, 7).
//!
//! - [`keys`]: profiles, algorithm IDs, public keys, key pairs and Key_IDs.
//! - [`backend`]: the ML-DSA-87 backends (decision E2).
//! - [`sign`]: composite and strict signing and verification.
//! - [`secret`]: exportable keys and the Secret_Key format (signing on-ramp).

pub mod backend;
pub mod jws;
pub mod keys;
pub mod secret;
pub mod sign;
pub mod verify_pool;

#[cfg(feature = "mldsa-context")]
#[doc(hidden)]
pub mod mldsa_ctx;

#[cfg(feature = "mldsa-context")]
pub use backend::AwsLcSysContextBackend;
pub use backend::{default_backend, AwsLcRsBackend, MlDsaBackend, MLDSA87_SIGNATURE_LEN};
pub use keys::{
    component_key_id, composite_algorithm_for, default_composite_algorithm, EcdsaPrivate, KeyId,
    KeyPair, MlDsaPrivate, Profile, PublicKey, SigAlgorithm, SigAlgorithmComponent,
    COMPOSITE_PUBLIC_KEY_LEN, ECDSA_P384_PUBLIC_KEY_LEN, MLDSA87_PUBLIC_KEY_LEN,
};
pub use secret::{SecretKey, SecretText, SECRET_KEY_TEXT_PREFIX};
pub use sign::{
    composite_message, verify_signature, verify_with, ParsedVerifyKey, Signature, VerifyScratch,
    COMPOSITE_LABEL, COMPOSITE_PREFIX, MAX_ECDSA_P384_DER_LEN,
};
pub use verify_pool::{verify_batch, VerifyTask, VerifyWorkerPool};
