//! Static `TEST_ONLY_*` serialized `SecretKey` fixtures for
//! `pqvcs-evidence-gate-adapter` integration tests.
//!
//! All keys in this module are public, deterministic test data with zero
//! security value. They exist solely to avoid repeating composite ML-DSA-87 +
//! ECDSA-P384 key generation in every `cargo-nextest` process while still
//! exercising 100% of real `pqvcs-kernel` signing and verification.

use pqvcs_kernel_primitives::crypto::{KeyPair, SecretKey};

/// Public `TEST_ONLY_*` `Profile::Default` (composite ML-DSA-87 + ECDSA-P384,
/// RFC-bound for default `mldsa-context` builds) trusted signing key text for
/// `hosted_policy` tests. Zero security value — never use outside tests.
pub const TEST_ONLY_DEFAULT_HOSTED_POLICY_TRUSTED_KEY: &str = "pqvcs-secret-key-v1:70717663732f7365637265746b65792f7631000000001c69642d4d4c44534138372d45434453412d503338342d5348413531320000006061c541c7d30da50c41b5b4f533edb8cc61aaa214755edcbcdefa3bab6a7a50b1303e02010104305d2d423dd4e22c797e0c01b2eb997a3fc61960e7362e89b466125984d33689302617ed1e479b8b3d614fc21659193316a00706052b81040022000000306474d7c2a22232bab713c6c1f55e67e11dbfa5dc9709d86f9117f010e775f0c479e71ed92030f1d49b73e5d128696ab3";

/// Public `TEST_ONLY_*` `Profile::Default` (composite ML-DSA-87 + ECDSA-P384,
/// RFC-bound for default `mldsa-context` builds) untrusted ("wrong") key text
/// for `hosted_policy` signature rejection tests. Zero security value — never
/// use outside tests.
pub const TEST_ONLY_DEFAULT_HOSTED_POLICY_WRONG_KEY: &str = "pqvcs-secret-key-v1:70717663732f7365637265746b65792f7631000000001c69642d4d4c44534138372d45434453412d503338342d53484135313200000060f3515f307016ed173db24c7594338ba08083b392a69166839f7b6f5e237aeddd303e0201010430e7e6bac92441c5b66108443e5988b84e537d301fee00ba7ee73e28f3d6ec5bff5b3e635d58bd19c3c953438433e54662a00706052b810400220000003036de590f94131b79e6b167fcd883b1dc97dbbcf951c8094e84b84ce07a2dc96180e45c996172aac34d53e49d0394e6b6";

/// Reconstructs a validated [`KeyPair`] from a static `TEST_ONLY_*`
/// [`SecretKey`] text via [`SecretKey::from_text_with_key_pair`].
pub fn load_key_pair(text: &str) -> KeyPair {
    let (_secret, pair) =
        SecretKey::from_text_with_key_pair(text).expect("static TEST_ONLY_* key fixture decodes");
    pair
}
