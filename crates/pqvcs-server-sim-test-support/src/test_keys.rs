//! Static `TEST_ONLY_*` serialized `SecretKey` fixtures for `sim_kernel` tests.
//!
//! All keys in this module are public, deterministic test data with zero
//! security value. They exist solely to avoid repeating ML-DSA-87 and
//! ECDSA-P384 key generation in every `cargo-nextest` process while still
//! exercising 100% of real `pqvcs-kernel` signing and verification.

#![allow(dead_code)]

use pqvcs_kernel_primitives::crypto::{KeyPair, SecretKey};

/// Public `TEST_ONLY_*` `Profile::Strict` (ML-DSA-87) key text for
/// `local_agent_environment` tests. Zero security value — never use outside tests.
pub const TEST_ONLY_STRICT_AGENT_ENV_KEY: &str = "pqvcs-secret-key-v1:70717663732f7365637265746b65792f763100000000094d4c2d4453412d383700000020578ee50113d8185b2e97f7694f4ec874b6ca81217237c112db71e554aa3fcc08000000301211853fbf140628c79f6db0bcca36ede0ceaa933fba1a74818170276c54fcfa09f2e3ff3b0938eb0b740870715e037d";

/// Public `TEST_ONLY_*` `Profile::Strict` (ML-DSA-87) device key text for
/// `m6_signed_proof` fixtures. Zero security value — never use outside tests.
pub const TEST_ONLY_STRICT_M6_DEVICE_KEY: &str = "pqvcs-secret-key-v1:70717663732f7365637265746b65792f763100000000094d4c2d4453412d383700000020e0dcb551c1ef50335aa9fb76f425bc586037698c6e6c076d938846d90d794ff80000003058b988027372892f453d43d7bc0faccae082e7a13f5bc44c87ee98b7ac77721f08eb3a3e954f7b4d656c2addf0588084";

/// Public `TEST_ONLY_*` `Profile::Strict` (ML-DSA-87) agent key text for
/// `m6_signed_proof` fixtures. Zero security value — never use outside tests.
pub const TEST_ONLY_STRICT_M6_AGENT_KEY: &str = "pqvcs-secret-key-v1:70717663732f7365637265746b65792f763100000000094d4c2d4453412d383700000020992b08ceba4d3ad90913ecf53686c757300b516ad213365c881f9c790b79717700000030fcb284e59b809885bb2d043e101f78478f3ff78cd4952ab5dc674f8176778f628dfd76b252b51cd13a38b808ea98ae6b";

/// Public `TEST_ONLY_*` `Profile::Strict` (ML-DSA-87) old-recovery key text
/// for AT-15/AT-14 tests. Zero security value — never use outside tests.
pub const TEST_ONLY_STRICT_RECOVERY_OLD_KEY: &str = "pqvcs-secret-key-v1:70717663732f7365637265746b65792f763100000000094d4c2d4453412d3837000000202e3430045634bbbbf0efce879b792b825c189e955870a465ec390af8c816627600000030825c8eb665300e80f2f85dffd22dd74554cf64d064a55eb3c1b2a7f91583879d78f67b3a0d652cafc227adc25161c5bb";

/// Public `TEST_ONLY_*` `Profile::Strict` (ML-DSA-87) new-recovery key text
/// for AT-15 tests. Zero security value — never use outside tests.
pub const TEST_ONLY_STRICT_RECOVERY_NEW_KEY: &str = "pqvcs-secret-key-v1:70717663732f7365637265746b65792f763100000000094d4c2d4453412d3837000000204a0e0a9be479a3a163875e3affa196bb1cedd41278e724d75a3c99711edd344800000030e818c8359774dcb7da4a3cfacc3aab9fc7a9ea46b7047efa68b4a37ba478ce9f59db6216d63536bf5b41b908fe9e7f7d";

/// Public `TEST_ONLY_*` `Profile::Strict` (ML-DSA-87) replacement-device key
/// text for AT-15/AT-14 tests. Zero security value — never use outside tests.
pub const TEST_ONLY_STRICT_RECOVERY_REPLACEMENT_DEVICE_KEY: &str = "pqvcs-secret-key-v1:70717663732f7365637265746b65792f763100000000094d4c2d4453412d383700000020232008885f2931bfb89ec28b57c6ff15363ab58ec3b50952548547084067ba4200000030f963b8eae794aba3ed2026fafb22e19615ef915e5f6613f261258ce4f88a64596890eea539060eff89456a7b1714d1ff";

/// Public `TEST_ONLY_*` `Profile::Strict` (ML-DSA-87) independent-notice key
/// text for AT-15/AT-14 tests. Zero security value — never use outside tests.
pub const TEST_ONLY_STRICT_RECOVERY_NOTICE_KEY: &str = "pqvcs-secret-key-v1:70717663732f7365637265746b65792f763100000000094d4c2d4453412d3837000000200ec0b6d530eef54a5f02ca10a3fd716712a690f01c6c251e325b8e38424ae2cb000000301040e0188f1d1b37a25905764378050b3c0e05a0a9d0ac7906bba0fe244c5a58dc6b1589c6334d37667b0af1744d35e0";

/// Public `TEST_ONLY_*` `Profile::Strict` (ML-DSA-87) lost-device key text
/// for AT-15 tests. Zero security value — never use outside tests.
pub const TEST_ONLY_STRICT_RECOVERY_LOST_DEVICE_KEY: &str = "pqvcs-secret-key-v1:70717663732f7365637265746b65792f763100000000094d4c2d4453412d38370000002049d1350c9db71f354223c26a7ff1fcc261e679dece81af093b6d053a30543cda0000003031f67536ebad883b84196a8e20ce335daaba5c23cb5c0f288e7a7a4744970412b9fbafa917a5d561ab576634114f1a7d";

/// Public `TEST_ONLY_*` `Profile::Strict` (ML-DSA-87) safe-device key text
/// for AT-15 tests. Zero security value — never use outside tests.
pub const TEST_ONLY_STRICT_RECOVERY_SAFE_DEVICE_KEY: &str = "pqvcs-secret-key-v1:70717663732f7365637265746b65792f763100000000094d4c2d4453412d383700000020582cfba902672a89ea2760d0050f4e7fbb6a78d2013c9cee0fdb534610c06459000000306c0032b7f0f88c925010627f807cf4d1d4303f6ae74f402ef06dbcb17da7b20125db677116ad6f564951cb312d356646";

/// Public `TEST_ONLY_*` `Profile::Strict` (ML-DSA-87) unrelated key text for
/// negative trust-anchor and status-header tests. Zero security value — never
/// use outside tests.
pub const TEST_ONLY_STRICT_UNRELATED_KEY: &str = "pqvcs-secret-key-v1:70717663732f7365637265746b65792f763100000000094d4c2d4453412d383700000020041d74d609df1c3b565b5561588536adf7225d3c5add788f049e5ceaae5466570000003005340145e30ed74e081eca74c2583ed4dc5720ce45871d5970bcc37f8ad44ec886297e282598e63289c5e908d08fa2b0";

/// Public `TEST_ONLY_*` `Profile::Default` (composite ML-DSA-87 + ECDSA-P384,
/// RFC-bound for default `mldsa-context` builds) publisher key text for M6
/// policy, journey, and pilot tests. Zero security value — never use outside tests.
pub const TEST_ONLY_DEFAULT_PUBLISHER_KEY: &str = "pqvcs-secret-key-v1:70717663732f7365637265746b65792f7631000000001c69642d4d4c44534138372d45434453412d503338342d53484135313200000060f4af1e1c28485d9499d6b0023fbbb9b20e1271e86826d5490ed2e0fdea34f047303e02010104301bf9db3a8e806fcd0201cb706ce9c4d7f3abb62bfe721dd297d1650bd30554738ad9ac8c10e5f4867dea309facd097e9a00706052b81040022000000304dbd671f20c4b1528af7ec7d1675f602ff8069332b13b54630290dc690e25376a4e285e563bbc12a5dd1374a880882cc";

/// Reconstructs a validated [`KeyPair`] from a static `TEST_ONLY_*`
/// [`SecretKey`] text via [`SecretKey::from_text_with_key_pair`].
pub fn load_key_pair(text: &str) -> KeyPair {
    let (_secret, pair) =
        SecretKey::from_text_with_key_pair(text).expect("static TEST_ONLY_* key fixture decodes");
    pair
}
