use super::intake_fence::{deny, hash, package, TestHash};
use pqvcs_server_foundation::config::{Profile, ProfileSet};
use pqvcs_server_foundation::rec_codec::{HashAlg, MAX_RECORD_BYTES};
use pqvcs_server_identity::identity_replay::NativeDigest;
use pqvcs_server_identity::sign::MAX_SIGNATURE_BYTES;
use pqvcs_server_ops::group_boundary::StorageRole;
use pqvcs_server_proofs::floor_custody::{
    deny_entry_digest, validate_exact_prefix, FloorCustodyError, FloorOperatorPin, FloorQuorum,
};
use pqvcs_server_proofs::intake_fence::{
    DenyEntry, DenyPackage, VerifyError, MAX_DENY_PACKAGES, MAX_DIGEST_WIDTH,
};

#[test]
fn deny_entry_encode_into_clears_buffer_and_matches_encode() {
    let genesis = deny(0, Vec::new(), 21);
    let expected_genesis = genesis.encode().unwrap();
    let mut buf = vec![0xaa; 64];
    genesis.encode_into(&mut buf).unwrap();
    assert_eq!(buf, expected_genesis);
    assert_eq!(DenyEntry::decode(&buf).unwrap(), genesis);

    let next = deny(1, hash(HashAlg::Sha384, &expected_genesis), 22);
    let expected_next = next.encode().unwrap();
    next.encode_into(&mut buf).unwrap();
    assert_eq!(buf, expected_next);
    assert_eq!(DenyEntry::decode(&buf).unwrap(), next);

    let digest_single =
        pqvcs_server_proofs::floor_custody::deny_entry_digest(&TestHash, HashAlg::Sha384, &next)
            .unwrap();
    buf.extend_from_slice(b"stale-tail");
    let digest_reused = pqvcs_server_proofs::floor_custody::deny_entry_digest_into(
        &TestHash,
        HashAlg::Sha384,
        &next,
        &mut buf,
    )
    .unwrap();
    assert_eq!(digest_reused, digest_single);
    assert_eq!(buf, expected_next);
}

#[test]
fn deny_entry_encode_into_matches_decode_errors_and_clears_on_failure() {
    let cases: Vec<DenyEntry> = vec![
        // Fence 0 with non-empty prev_hash
        deny(0, vec![1; 48], 21),
        // Fence 0 with oversized prev_hash (> MAX_DIGEST_WIDTH)
        deny(0, vec![1; MAX_DIGEST_WIDTH + 1], 21),
        // Fence > 0 with empty prev_hash
        deny(1, Vec::new(), 21),
        // Fence > 0 with invalid-width prev_hash
        deny(1, vec![1; 32], 21),
        // Invalid old_root width
        {
            let mut e = deny(0, Vec::new(), 21);
            e.old_root = vec![1; 32];
            e
        },
        // Oversized old_root (> MAX_DIGEST_WIDTH)
        {
            let mut e = deny(0, Vec::new(), 21);
            e.old_root = vec![1; MAX_DIGEST_WIDTH + 1];
            e
        },
        // installed != expected + 1
        {
            let mut e = deny(0, Vec::new(), 21);
            e.installed = e.expected;
            e
        },
        // expected == u64::MAX overflow
        {
            let mut e = deny(0, Vec::new(), 21);
            e.expected = u64::MAX;
            e.installed = 0;
            e
        },
        // Empty stop_payload
        {
            let mut e = deny(0, Vec::new(), 21);
            e.stop_payload.clear();
            e
        },
        // Empty packages
        {
            let mut e = deny(0, Vec::new(), 21);
            e.packages.clear();
            e
        },
        // Too many packages (> MAX_DENY_PACKAGES)
        {
            let mut e = deny(0, Vec::new(), 21);
            e.packages = (0..=MAX_DENY_PACKAGES)
                .map(|i| DenyPackage {
                    role: 1,
                    signer: [i as u8; 48],
                    algorithm: b"ML-DSA-87".to_vec(),
                    signature: vec![1; 8],
                })
                .collect();
            e
        },
        // Invalid package role (0, 10, 12)
        {
            let mut e = deny(0, Vec::new(), 21);
            e.packages = vec![package(0)];
            e
        },
        {
            let mut e = deny(0, Vec::new(), 21);
            e.packages = vec![package(10)];
            e
        },
        {
            let mut e = deny(0, Vec::new(), 21);
            e.packages = vec![package(12)];
            e
        },
        // Empty package algorithm
        {
            let mut e = deny(0, Vec::new(), 21);
            e.packages[0].algorithm.clear();
            e
        },
        // Empty package signature
        {
            let mut e = deny(0, Vec::new(), 21);
            e.packages[0].signature.clear();
            e
        },
        // Oversized package signature (> MAX_SIGNATURE_BYTES)
        {
            let mut e = deny(0, Vec::new(), 21);
            e.packages[0].signature = vec![7; MAX_SIGNATURE_BYTES + 1];
            e
        },
        // Unsorted packages
        {
            let mut e = deny(0, Vec::new(), 21);
            e.packages = vec![package(5), package(4)];
            e
        },
        // Duplicate packages
        {
            let mut e = deny(0, Vec::new(), 21);
            e.packages = vec![package(4), package(4)];
            e
        },
        // Record exceeding MAX_RECORD_BYTES
        {
            let mut e = deny(0, Vec::new(), 21);
            e.stop_payload = vec![0x5a; MAX_RECORD_BYTES];
            e
        },
    ];

    let mut buf = Vec::new();
    for (idx, entry) in cases.iter().enumerate() {
        let decode_err = DenyEntry::decode(&entry.build().unwrap()).unwrap_err();
        buf.clear();
        buf.extend_from_slice(b"leftover-bytes");
        let encode_into_err = entry.encode_into(&mut buf).unwrap_err();
        assert_eq!(
            encode_into_err, decode_err,
            "case {idx}: encode_into error mismatch"
        );
        assert!(buf.is_empty(), "case {idx}: buffer not cleared on error");
        assert_eq!(
            entry.encode().unwrap_err(),
            decode_err,
            "case {idx}: encode error mismatch"
        );
    }
}

fn floor_quorum(native_hash: HashAlg) -> FloorQuorum {
    FloorQuorum {
        domain: [1; 16],
        native_hash,
        storage_role: StorageRole::A,
        f: 0,
        q: 1,
        operators: vec![FloorOperatorPin {
            operator: [3; 16],
            profile: Profile::Strict,
            algorithm: b"ML-DSA-87".to_vec(),
            key_ids: vec![[7; 48]],
        }],
        profiles: ProfileSet::singleton(Profile::Strict),
    }
}

fn valid_floor_entry(fence: u64, prev_hash: Vec<u8>, fill: u8, native_hash: HashAlg) -> DenyEntry {
    let mut entry = deny(fence, prev_hash, fill);
    let count = fence + 1;
    entry.old_count = count;
    entry.old_end = 16 + count * 8;
    entry.old_root = vec![fill; native_hash.width()];
    entry
}

struct StackOnlyHash;

impl NativeDigest for StackOnlyHash {
    fn digest(&self, _algorithm: &[u8], _bytes: &[u8]) -> Option<Vec<u8>> {
        unreachable!("validate_exact_prefix must use digest_into instead of digest")
    }

    fn digest_into(&self, algorithm: &[u8], bytes: &[u8], out: &mut [u8]) -> Option<usize> {
        let alg = match algorithm {
            b"sha384" => HashAlg::Sha384,
            b"sha512" => HashAlg::Sha512,
            _ => return None,
        };
        let digest = hash(alg, bytes);
        let dest = out.get_mut(..digest.len())?;
        dest.copy_from_slice(&digest);
        Some(digest.len())
    }
}

#[test]
fn native_digest_into_default_impl_copies_and_checks_capacity() {
    let closure = |algorithm: &[u8], bytes: &[u8]| TestHash.digest(algorithm, bytes);
    let dyn_digester: &dyn NativeDigest = &closure;

    for alg in [HashAlg::Sha384, HashAlg::Sha512] {
        let expected = dyn_digester.digest(alg.name(), b"floor-entry").unwrap();
        let mut out = [0u8; 64];
        let written = dyn_digester
            .digest_into(alg.name(), b"floor-entry", &mut out)
            .expect("digest_into fits in 64 bytes");
        assert_eq!(written, alg.width());
        assert_eq!(&out[..written], expected.as_slice());

        let mut too_small = vec![0u8; alg.width() - 1];
        assert_eq!(
            dyn_digester.digest_into(alg.name(), b"floor-entry", &mut too_small),
            None
        );
    }

    let mut out = [0u8; 64];
    assert_eq!(
        dyn_digester.digest_into(b"sha256", b"floor-entry", &mut out),
        None
    );
}

#[test]
fn validate_exact_prefix_uses_stack_digest_into_for_sha384_and_sha512() {
    for alg in [HashAlg::Sha384, HashAlg::Sha512] {
        let quorum = floor_quorum(alg);
        let e0 = valid_floor_entry(0, Vec::new(), 21, alg);
        let h0 = deny_entry_digest(&TestHash, alg, &e0).unwrap();
        let e1 = valid_floor_entry(1, h0, 22, alg);
        let entries = [e0, e1];

        validate_exact_prefix(&entries, &quorum, &StackOnlyHash)
            .expect("stack digest_into path matches deny_entry_digest");

        let dyn_digester: &dyn NativeDigest = &StackOnlyHash;
        validate_exact_prefix(&entries, &quorum, dyn_digester)
            .expect("dyn NativeDigest remains object-safe");
    }
}

#[test]
fn validate_exact_prefix_rejects_mismatched_digest_into_widths_with_hasher_unavailable() {
    struct FixedLenDigest(Option<usize>);

    impl NativeDigest for FixedLenDigest {
        fn digest(&self, _algorithm: &[u8], _bytes: &[u8]) -> Option<Vec<u8>> {
            unreachable!("validate_exact_prefix must use digest_into")
        }

        fn digest_into(&self, _algorithm: &[u8], _bytes: &[u8], out: &mut [u8]) -> Option<usize> {
            let len = self.0?;
            if let Some(dest) = out.get_mut(..len) {
                dest.fill(0x55);
            }
            Some(len)
        }
    }

    for alg in [HashAlg::Sha384, HashAlg::Sha512] {
        let quorum = floor_quorum(alg);
        let e0 = valid_floor_entry(0, Vec::new(), 21, alg);
        let h0 = deny_entry_digest(&TestHash, alg, &e0).unwrap();
        let e1 = valid_floor_entry(1, h0, 22, alg);
        let entries = [e0, e1];

        for bad_len in [
            None,
            Some(0),
            Some(alg.width() - 1),
            Some(alg.width() + 1),
            Some(65),
        ] {
            let err = validate_exact_prefix(&entries, &quorum, &FixedLenDigest(bad_len))
                .expect_err("mismatched digest_into width must fail");
            assert_eq!(
                err,
                FloorCustodyError::Verify(VerifyError::HasherUnavailable),
                "alg={alg:?} bad_len={bad_len:?}"
            );
        }
    }
}
