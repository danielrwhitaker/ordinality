use pqvcs_kernel::crypto::KeyId;
use pqvcs_kernel::encoding::Canonical;
use pqvcs_sign::sign::SIGNATURE_SUFFIX;
use pqvcs_sign::verify::{
    batch_worker_count, load_key_file, lpt_order, parse_key_file_bytes, size_hint,
    validate_sig_dir, verify_batch_with_workers, VerifyContext, MAX_KEY_FILE_LEN,
};
use std::fs;
use std::path::{Path, PathBuf};

use pqvcs_sign::verify::VerifyArgs;

#[test]
fn key_file_parses_hex_comments_and_blank_lines() {
    let k1 = "01".repeat(48);
    let k2 = "AB".repeat(48);
    let content = format!(
        "# Release signing keys\n\n  {k1}  \r\n# inline comment below\n{k2} # 2026 key\n   \n"
    );
    let ids = parse_key_file_bytes(Path::new("keys.txt"), content.as_bytes()).unwrap();
    assert_eq!(ids, vec![KeyId([0x01; 48]), KeyId([0xab; 48])]);
}

#[test]
fn key_file_rejects_empty_and_comment_only_files() {
    for content in ["", "   \n\t\r\n", "# only a comment\n# and another\n"] {
        let err = parse_key_file_bytes(Path::new("keys.txt"), content.as_bytes()).unwrap_err();
        assert_eq!(err.stable_kind(), "key_file_error");
        assert!(err.to_string().contains("no Key_IDs"), "{err}");
    }
}

#[test]
fn key_file_rejects_malformed_hex_with_line_number() {
    let valid = "aa".repeat(48);
    let content = format!("# header\n{valid}\nnot-a-valid-key\n");
    let err = parse_key_file_bytes(Path::new("keys.txt"), content.as_bytes()).unwrap_err();
    assert_eq!(err.stable_kind(), "key_file_error");
    let msg = err.to_string();
    assert!(msg.contains("line 3"), "{msg}");
    assert!(msg.contains("96 hexadecimal characters"), "{msg}");
}

#[test]
fn key_file_rejects_invalid_utf8() {
    let err = parse_key_file_bytes(Path::new("keys.txt"), &[0xff, 0xfe]).unwrap_err();
    assert_eq!(err.stable_kind(), "key_file_error");
    assert!(err.to_string().contains("UTF-8"), "{err}");
}

#[test]
fn key_file_rejects_oversized_file() {
    let dir = std::env::temp_dir().join(format!("pqvcs-sign-key-file-big-{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    let path = dir.join("big.txt");
    fs::write(&path, vec![b'#'; MAX_KEY_FILE_LEN + 1]).unwrap();
    let err = load_key_file(&path).unwrap_err();
    assert_eq!(err.stable_kind(), "key_file_error");
    assert!(err.to_string().contains("64 KiB"), "{err}");
    fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn key_file_handles_empty_and_exact_limit_files() {
    let dir =
        std::env::temp_dir().join(format!("pqvcs-sign-key-file-bounds-{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();

    let empty_path = dir.join("empty.txt");
    fs::write(&empty_path, b"").unwrap();
    let err = load_key_file(&empty_path).unwrap_err();
    assert_eq!(err.stable_kind(), "key_file_error");
    assert!(err.to_string().contains("no Key_IDs"), "{err}");

    let exact_path = dir.join("exact.txt");
    let key_hex = "ab".repeat(KeyId::LEN);
    let mut content = format!("{key_hex}\n# ");
    content.push_str(&"x".repeat(MAX_KEY_FILE_LEN - content.len() - 1));
    content.push('\n');
    assert_eq!(content.len(), MAX_KEY_FILE_LEN);
    fs::write(&exact_path, &content).unwrap();
    let ids = load_key_file(&exact_path).unwrap();
    assert_eq!(ids, vec![KeyId([0xab; KeyId::LEN])]);

    fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn validate_sig_dir_accepts_directory_and_rejects_missing_or_file() {
    let dir = std::env::temp_dir().join(format!("pqvcs-sign-sig-dir-{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    assert!(validate_sig_dir(&dir).is_ok());

    let missing = dir.join("missing");
    let err = validate_sig_dir(&missing).unwrap_err();
    assert_eq!(err.stable_kind(), "sig_dir_error");
    assert!(err.is_verify_setup_error());

    let file = dir.join("regular.txt");
    fs::write(&file, b"hello").unwrap();
    let err = validate_sig_dir(&file).unwrap_err();
    assert_eq!(err.stable_kind(), "sig_dir_error");
    assert!(err.is_verify_setup_error());
    assert!(err.to_string().contains("not a directory"), "{err}");

    fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn backend_batch_verify_single_and_multi_worker_match_for_mixed_inputs() {
    use pqvcs_kernel::artifact::{ArtifactDigest, Claims, SignatureFile};
    use pqvcs_kernel::crypto::{KeyPair, Profile};
    use pqvcs_kernel::hash::HashAlgorithm;

    let dir = std::env::temp_dir().join(format!("pqvcs-sign-batch-order-{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();

    let key = KeyPair::generate(Profile::Default).unwrap();
    let strict_key = KeyPair::generate(Profile::Strict).unwrap();
    let unpinned_key = KeyPair::generate(Profile::Default).unwrap();
    let pins = vec![key.key_id(), strict_key.key_id()];

    let mut files = Vec::new();
    for i in 0..12usize {
        let name = format!("item-{i:02}.bin");
        let path = dir.join(&name);
        let data = vec![u8::try_from(i).unwrap(); 2048 + i * 31];
        fs::write(&path, &data).unwrap();
        let (digest, length) =
            ArtifactDigest::of_reader(HashAlgorithm::Sha384, &mut &data[..]).unwrap();
        let sig_path = dir.join(format!("{name}.pqsig"));
        match i {
            // Missing signature file
            2 => {}
            // Malformed signature file
            5 => {
                fs::write(&sig_path, b"not a valid pqsig").unwrap();
            }
            // Unpinned signer key
            8 => {
                let sig = SignatureFile::sign(
                    &unpinned_key,
                    digest,
                    length,
                    Claims::new(100).with_name(name.as_bytes()),
                )
                .unwrap()
                .encode()
                .unwrap();
                fs::write(&sig_path, sig).unwrap();
            }
            // Tampered artifact bytes (digest mismatch)
            10 => {
                let sig = SignatureFile::sign(
                    &key,
                    digest,
                    length,
                    Claims::new(100).with_name(name.as_bytes()),
                )
                .unwrap()
                .encode()
                .unwrap();
                fs::write(&sig_path, sig).unwrap();
                let mut bad = data;
                bad[0] ^= 0xff;
                fs::write(&path, bad).unwrap();
            }
            // Valid composite or strict artifact
            _ => {
                let signer = if i % 2 == 0 { &key } else { &strict_key };
                let sig = SignatureFile::sign(
                    signer,
                    digest,
                    length,
                    Claims::new(100 + u64::try_from(i).unwrap()).with_name(name.as_bytes()),
                )
                .unwrap()
                .encode()
                .unwrap();
                fs::write(&sig_path, sig).unwrap();
            }
        }
        files.push(path);
    }

    let args = VerifyArgs {
        files: files.clone(),
        keys: pins.clone(),
        key_files: Vec::new(),
        oidc_issuer: None,
        oidc_repo: None,
        oidc_jwks: None,
        oidc_attestation: None,
        offline: true,
        ca_bundle: None,
        tlog_proof: None,
        tlog_key: None,
        tlog_root: None,
        tsa_cert: None,
        revocation_file: None,
        revocation_authorities: Vec::new(),
        sig: None,
        sig_dir: None,
        digest: None,
        profile: None,
        name: None,
        repo: None,
        revision: None,
        tag: None,
        run: None,
    };
    let ctx = VerifyContext {
        pins,
        revocations: None,
        oidc_jwks: None,
        oidc_mode: false,
        tsa_cert: None,
        tlog_key: None,
        tlog_root: None,
        require_tlog: false,
    };

    let seq = verify_batch_with_workers(&files, &ctx, &args, 1);
    let par = verify_batch_with_workers(&files, &ctx, &args, 4);
    assert_eq!(seq.len(), par.len());
    for (idx, (a, b)) in seq.into_iter().zip(par).enumerate() {
        match (a, b) {
            (Ok(va), Ok(vb)) => assert_eq!(va, vb, "mismatch at index {idx}"),
            (Err(ea), Err(eb)) => {
                assert_eq!(ea.stable_kind(), eb.stable_kind(), "kind mismatch at {idx}");
                assert_eq!(ea.to_string(), eb.to_string(), "msg mismatch at {idx}");
            }
            (a, b) => panic!("outcome mismatch at index {idx}: {a:?} vs {b:?}"),
        }
    }

    fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn batch_worker_count_enables_parallel_at_two_files() {
    let avail = std::thread::available_parallelism()
        .map(std::num::NonZeroUsize::get)
        .unwrap_or(1);
    assert_eq!(batch_worker_count(0), 1);
    assert_eq!(batch_worker_count(1), 1);
    assert_eq!(batch_worker_count(2), avail.min(2));
    assert_eq!(batch_worker_count(3), avail.min(3));
    assert_eq!(batch_worker_count(16), avail.min(16));
}

#[test]
fn lpt_order_sorts_descending_and_breaks_ties_by_original_index() {
    assert_eq!(lpt_order([]), Vec::<usize>::new());
    assert_eq!(lpt_order([42]), vec![0]);
    assert_eq!(
        lpt_order([100, 5_000, 100, 10_000, 5_000, 0]),
        vec![3, 1, 4, 0, 2, 5]
    );
    // Large files at the end move to the front while preserving tie order.
    assert_eq!(
        lpt_order([16, 16, 16, 1_000_000, 1_000_000]),
        vec![3, 4, 0, 1, 2]
    );
}

#[test]
fn size_hint_returns_len_for_regular_files_and_zero_otherwise() {
    let dir = std::env::temp_dir().join(format!("pqvcs-sign-size-hint-{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();

    let regular = dir.join("regular.bin");
    fs::write(&regular, vec![0xabu8; 12_345]).unwrap();
    assert_eq!(size_hint(&regular), 12_345);

    let missing = dir.join("does-not-exist.bin");
    assert_eq!(size_hint(&missing), 0);

    let subdir = dir.join("subdir");
    fs::create_dir(&subdir).unwrap();
    assert_eq!(size_hint(&subdir), 0);

    #[cfg(unix)]
    {
        let link = dir.join("link-to-regular.bin");
        std::os::unix::fs::symlink(&regular, &link).unwrap();
        assert_eq!(
            size_hint(&link),
            0,
            "symlink_metadata must not follow symlinks"
        );
    }

    fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn backend_batch_verify_large_files_last_and_non_regular_match_single_worker() {
    use pqvcs_kernel::artifact::{ArtifactDigest, Claims, SignatureFile};
    use pqvcs_kernel::crypto::{KeyPair, Profile};
    use pqvcs_kernel::hash::HashAlgorithm;

    let dir = std::env::temp_dir().join(format!(
        "pqvcs-sign-verify-batch-lpt-order-{}",
        std::process::id()
    ));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();

    let key = KeyPair::generate(Profile::Default).unwrap();
    let pins = vec![key.key_id()];

    let sign_file = |path: &Path, data: &[u8]| {
        fs::write(path, data).unwrap();
        let (digest, length) =
            ArtifactDigest::of_reader(HashAlgorithm::Sha384, &mut &data[..]).unwrap();
        let name = path.file_name().unwrap().as_encoded_bytes();
        let sig = SignatureFile::sign(&key, digest, length, Claims::new(200).with_name(name))
            .unwrap()
            .encode()
            .unwrap();
        let mut sig_path = path.as_os_str().to_os_string();
        sig_path.push(SIGNATURE_SUFFIX);
        fs::write(PathBuf::from(sig_path), sig).unwrap();
    };

    let small_a = dir.join("a-small.bin");
    sign_file(&small_a, b"tiny-a");

    let missing = dir.join("b-missing.bin");
    let subdir = dir.join("c-dir");
    fs::create_dir(&subdir).unwrap();

    let small_d = dir.join("d-small.bin");
    sign_file(&small_d, b"tiny-d");

    let large_e = dir.join("e-large.bin");
    sign_file(&large_e, &vec![0x5au8; 128 * 1024]);

    let large_f = dir.join("f-large.bin");
    sign_file(&large_f, &vec![0xa5u8; 256 * 1024]);

    let files = vec![small_a, missing, subdir, small_d, large_e, large_f];
    let args = VerifyArgs {
        files: files.clone(),
        keys: pins.clone(),
        key_files: Vec::new(),
        oidc_issuer: None,
        oidc_repo: None,
        oidc_jwks: None,
        oidc_attestation: None,
        offline: true,
        ca_bundle: None,
        tlog_proof: None,
        tlog_key: None,
        tlog_root: None,
        tsa_cert: None,
        revocation_file: None,
        revocation_authorities: Vec::new(),
        sig: None,
        sig_dir: None,
        digest: None,
        profile: None,
        name: None,
        repo: None,
        revision: None,
        tag: None,
        run: None,
    };

    let ctx = VerifyContext {
        pins,
        revocations: None,
        oidc_jwks: None,
        oidc_mode: false,
        tsa_cert: None,
        tlog_key: None,
        tlog_root: None,
        require_tlog: false,
    };

    let seq = verify_batch_with_workers(&files, &ctx, &args, 1);
    let par = verify_batch_with_workers(&files, &ctx, &args, 4);
    assert_eq!(seq.len(), files.len());
    assert_eq!(seq.len(), par.len());
    for (idx, (a, b)) in seq.into_iter().zip(par).enumerate() {
        match (a, b) {
            (Ok(va), Ok(vb)) => assert_eq!(va, vb, "mismatch at index {idx}"),
            (Err(ea), Err(eb)) => {
                assert_eq!(ea.stable_kind(), eb.stable_kind(), "kind mismatch at {idx}");
                assert_eq!(ea.to_string(), eb.to_string(), "msg mismatch at {idx}");
            }
            (a, b) => panic!("outcome mismatch at index {idx}: {a:?} vs {b:?}"),
        }
    }

    fs::remove_dir_all(&dir).unwrap();
}
