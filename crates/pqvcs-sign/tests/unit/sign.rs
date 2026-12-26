use pqvcs_kernel::artifact::{read_signature_file, verify_artifact, VerifyOptions};
#[cfg(unix)]
use pqvcs_kernel::artifact::{ArtifactDigest, SignatureFile};
use pqvcs_kernel::crypto::KeyPair;
use pqvcs_kernel::crypto::Profile;
#[cfg(unix)]
use pqvcs_kernel::encoding::Canonical;
#[cfg(unix)]
use pqvcs_kernel::error::ArtifactError;
use pqvcs_sign::output::BatchOut;
use pqvcs_sign::output::OutputMode;
use pqvcs_sign::regular_file::open_regular_file;
#[cfg(unix)]
use pqvcs_sign::sign::write_and_place;
use pqvcs_sign::sign::{sign_batch, sign_one, Plan};
use pqvcs_sign::sign_plan::{name_bytes, plan};
use pqvcs_sign::ToolError;
use std::ffi::OsString;
use std::fs;
#[cfg(unix)]
use std::fs::{File, OpenOptions};
use std::io::{self, BufReader};
use std::path::{Path, PathBuf};

#[cfg(unix)]
use pqvcs_sign::sign::{fail_next_dir_sync, DirSyncFault};
use pqvcs_sign::sign::{sign_with_env_and_mode, HashArg, SignArgs, SIGNATURE_SUFFIX};

fn args(force: bool) -> SignArgs {
    SignArgs {
        files: Vec::new(),
        out_dir: None,
        hash: HashArg::Sha384,
        name: None,
        repo: None,
        revision: None,
        tag: None,
        run: None,
        force,
        key_file: None,
        signer_backend: None,
        key_uri: None,
        tlog_url: None,
        ca_bundle: None,
        profile: None,
    }
}

/// A `.pqsig` that appears after the existence check (step 2) and before
/// the move is never replaced without `--force` (Requirement 8.5); the
/// race is staged by calling step 3 on a plan whose output now exists.
#[test]
fn a_signature_created_after_the_check_is_left_untouched() {
    let dir = std::env::temp_dir().join(format!("pqvcs-sign-race-{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    let input = dir.join("app");
    fs::write(&input, b"app").unwrap();
    let out = dir.join("app.pqsig");
    let p = Plan {
        input: &input,
        name: b"app".to_vec(),
        dir: dir.clone(),
        out: out.clone(),
    };
    let (key, _) = KeyPair::generate_exportable(Profile::Strict).unwrap();
    fs::write(&out, b"someone else's file").unwrap();

    let err = sign_one(&p, &key, &args(false)).unwrap_err();
    assert!(
        matches!(err, ToolError::OutputExists(ref o) if o == &out),
        "{err:?}"
    );
    assert_eq!(fs::read(&out).unwrap(), b"someone else's file");
    let left: Vec<_> = fs::read_dir(&dir).unwrap().collect();
    assert_eq!(left.len(), 2, "{left:?}");

    // With --force the move replaces it.
    sign_one(&p, &key, &args(true)).unwrap();
    assert_ne!(fs::read(&out).unwrap(), b"someone else's file");
    fs::remove_dir_all(&dir).unwrap();
}

/// Directory-open and directory-flush failures are injected only after a
/// hard link or rename has succeeded. The output is therefore present,
/// the result is uncertain rather than success or clean failure, and a
/// no-force retry refuses to replace it. These are simulated operating
/// system failures in disposable directories, not physical power-loss
/// evidence.
#[cfg(unix)]
#[test]
fn directory_sync_failure_after_publication_is_uncertain() {
    let (key, _) = KeyPair::generate_exportable(Profile::Strict).unwrap();
    for force in [false, true] {
        for fault in [DirSyncFault::Open, DirSyncFault::Flush] {
            let dir = std::env::temp_dir().join(format!(
                "pqvcs-sign-publish-uncertain-{}-{force}-{:?}",
                std::process::id(),
                fault
            ));
            let _ = fs::remove_dir_all(&dir);
            fs::create_dir_all(&dir).unwrap();
            let input = dir.join("app");
            fs::write(&input, b"app").unwrap();
            let out = dir.join("app.pqsig");
            let p = Plan {
                input: &input,
                name: b"app".to_vec(),
                dir: dir.clone(),
                out: out.clone(),
            };
            fail_next_dir_sync(&dir, fault);

            let err = sign_one(&p, &key, &args(force)).unwrap_err();
            match err {
                ToolError::PublicationUncertain { path, source } => {
                    assert_eq!(path, out);
                    assert!(
                        source.to_string().contains("injected directory"),
                        "{source}"
                    );
                }
                other => panic!("{other:?}"),
            }
            assert!(
                out.is_file(),
                "publication happened before the flush failed"
            );
            assert_eq!(
                fs::read_dir(&dir).unwrap().count(),
                2,
                "no temporary file left"
            );

            let retry = sign_one(&p, &key, &args(false)).unwrap_err();
            assert!(
                matches!(retry, ToolError::OutputExists(ref o) if o == &out),
                "{retry:?}"
            );
            fs::remove_dir_all(&dir).unwrap();
        }
    }
}

#[cfg(target_os = "linux")]
#[test]
fn a_hard_link_failure_is_no_hard_links() {
    let dir = std::env::temp_dir().join(format!("pqvcs-sign-no-hard-links-{}", std::process::id()));
    let tmp_dir = Path::new("/dev/shm").join(format!(
        "pqvcs-sign-no-hard-links-tmp-{}",
        std::process::id()
    ));
    let _ = fs::remove_dir_all(&dir);
    let _ = fs::remove_dir_all(&tmp_dir);
    fs::create_dir_all(&dir).unwrap();
    fs::create_dir_all(&tmp_dir).unwrap();
    let input = dir.join("app");
    fs::write(&input, b"app").unwrap();
    let out = dir.join("app.pqsig");
    let p = Plan {
        input: &input,
        name: b"app".to_vec(),
        dir: dir.clone(),
        out: out.clone(),
    };
    let (key, _) = KeyPair::generate_exportable(Profile::Strict).unwrap();
    let args = args(false);
    let mut input_file = open_regular_file(p.input).unwrap();
    let (digest, length) =
        ArtifactDigest::of_reader(args.hash.into(), &mut BufReader::new(&mut input_file)).unwrap();
    let bytes = SignatureFile::sign(
        &key,
        digest,
        length,
        pqvcs_kernel::artifact::Claims::new(0).with_name(p.name.clone()),
    )
    .unwrap()
    .encode()
    .unwrap();

    // write_and_place accepts the temp file as a parameter. Putting it on
    // a different filesystem makes the link fail deterministically with
    // EXDEV while the output directory stays writable.
    let tmp = tmp_dir.join("signature-tmp");
    let file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&tmp)
        .unwrap();
    let err = write_and_place(&p, &key, &args, &bytes, &tmp, file, &mut input_file).unwrap_err();
    assert!(
        matches!(err, ToolError::NoHardLinks(ref o) if o == &out),
        "{err:?}"
    );
    assert!(!out.exists());
    fs::remove_dir_all(&dir).unwrap();
    fs::remove_dir_all(&tmp_dir).unwrap();
}

#[test]
fn batch_sign_shared_out_dir_produces_valid_signatures() {
    let dir = std::env::temp_dir().join(format!("pqvcs-sign-batch-shared-{}", std::process::id()));
    let out_dir = dir.join("sigs");
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&out_dir).unwrap();

    let (key, secret) = KeyPair::generate_exportable(Profile::Default).unwrap();
    let secret_text = secret.to_text().unwrap().as_str().to_owned();
    let mut files = Vec::new();
    for idx in 0..8usize {
        let path = dir.join(format!("artifact-{idx:02}.bin"));
        fs::write(&path, vec![u8::try_from(idx).unwrap(); 4096]).unwrap();
        files.push(path);
    }

    let sign_args = SignArgs {
        files: files.clone(),
        out_dir: Some(out_dir.clone()),
        ..args(false)
    };
    let selected = sign_with_env_and_mode(
        &sign_args,
        |name| (name == pqvcs_sign::keys::SIGNING_KEY_VAR).then(|| OsString::from(&secret_text)),
        OutputMode::Quiet,
    )
    .unwrap();
    assert_eq!(selected.pair.key_id(), key.key_id());

    let pins = [key.key_id()];
    for input in &files {
        let file_name = input.file_name().unwrap();
        let mut sig_name = OsString::from(file_name);
        sig_name.push(SIGNATURE_SUFFIX);
        let sig_path = out_dir.join(sig_name);
        let sig_bytes = read_signature_file(&mut open_regular_file(&sig_path).unwrap()).unwrap();
        let expected_name = name_bytes(file_name);
        let opts = VerifyOptions {
            pins: &pins,
            profile: None,
            digest_pin: None,
            expected_name: &expected_name,
            expected_repo: None,
            expected_revision: None,
            expected_tag: None,
            expected_run: None,
        };
        verify_artifact(
            &sig_bytes,
            &mut BufReader::new(open_regular_file(input).unwrap()),
            &opts,
        )
        .unwrap();
    }
    assert_eq!(
        fs::read_dir(&out_dir).unwrap().count(),
        files.len(),
        "no temporary files left in shared out_dir"
    );
    fs::remove_dir_all(&dir).unwrap();
}

#[cfg(target_os = "linux")]
#[test]
fn mid_batch_staging_failure_cleans_up_later_staged_temps() {
    let dir = std::env::temp_dir().join(format!("pqvcs-sign-batch-midfail-{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();

    let (_key, secret) = KeyPair::generate_exportable(Profile::Strict).unwrap();
    let secret_text = secret.to_text().unwrap().as_str().to_owned();
    let a = dir.join("a");
    let b = dir.join("b");
    let c = dir.join("c");
    let d = dir.join("d");
    fs::write(&a, b"alpha").unwrap();
    std::os::unix::fs::symlink("/proc/sys/kernel/random/uuid", &b).unwrap();
    fs::write(&c, b"charlie").unwrap();
    fs::write(&d, b"delta").unwrap();

    let sign_args = SignArgs {
        files: vec![a.clone(), b.clone(), c.clone(), d.clone()],
        ..args(false)
    };
    let err = sign_with_env_and_mode(
        &sign_args,
        |name| (name == pqvcs_sign::keys::SIGNING_KEY_VAR).then(|| OsString::from(&secret_text)),
        OutputMode::Json,
    )
    .unwrap_err();
    match err {
        ToolError::BatchSign {
            failed,
            source,
            signed,
            uncertain,
            not_signed,
        } => {
            assert_eq!(failed, b);
            assert!(
                matches!(*source, ToolError::Verify(ArtifactError::DigestMismatch)),
                "{source:?}"
            );
            assert_eq!(signed, vec![a.clone()]);
            assert!(uncertain.is_empty(), "{uncertain:?}");
            assert_eq!(not_signed, vec![b.clone(), c.clone(), d.clone()]);
        }
        other => panic!("{other:?}"),
    }

    assert!(dir.join("a.pqsig").is_file());
    assert!(!dir.join("b.pqsig").exists());
    assert!(!dir.join("c.pqsig").exists());
    assert!(!dir.join("d.pqsig").exists());
    let left: Vec<_> = fs::read_dir(&dir)
        .unwrap()
        .map(|e| e.unwrap().file_name())
        .collect();
    assert_eq!(
        left.len(),
        5,
        "only a, b, c, d, and a.pqsig should remain (no .tmp-* files): {left:?}"
    );
    fs::remove_dir_all(&dir).unwrap();
}

#[cfg(unix)]
#[test]
fn batch_directory_sync_failure_marks_all_dir_files_uncertain() {
    let (_key, secret) = KeyPair::generate_exportable(Profile::Strict).unwrap();
    let secret_text = secret.to_text().unwrap().as_str().to_owned();

    for fault in [DirSyncFault::Open, DirSyncFault::Flush] {
        let dir = std::env::temp_dir().join(format!(
            "pqvcs-sign-batch-sync-uncertain-{}-{:?}",
            std::process::id(),
            fault
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let a = dir.join("a");
        let b = dir.join("b");
        fs::write(&a, b"alpha").unwrap();
        fs::write(&b, b"beta").unwrap();

        fail_next_dir_sync(&dir, fault);
        let sign_args = SignArgs {
            files: vec![a.clone(), b.clone()],
            ..args(false)
        };
        let err = sign_with_env_and_mode(
            &sign_args,
            |name| {
                (name == pqvcs_sign::keys::SIGNING_KEY_VAR).then(|| OsString::from(&secret_text))
            },
            OutputMode::Json,
        )
        .unwrap_err();
        match err {
            ToolError::BatchSign {
                failed,
                source,
                signed,
                uncertain,
                not_signed,
            } => {
                assert_eq!(failed, a);
                assert!(
                    matches!(
                        *source,
                        ToolError::PublicationUncertain { ref path, .. }
                            if path == &dir.join("a.pqsig")
                    ),
                    "{source:?}"
                );
                assert!(signed.is_empty(), "{signed:?}");
                assert_eq!(uncertain, vec![a.clone(), b.clone()]);
                assert!(not_signed.is_empty(), "{not_signed:?}");
            }
            other => panic!("{other:?}"),
        }
        assert!(dir.join("a.pqsig").is_file());
        assert!(dir.join("b.pqsig").is_file());
        assert_eq!(
            fs::read_dir(&dir).unwrap().count(),
            4,
            "no temporary files left"
        );

        // Also verify Human/Quiet mode returns PublicationUncertain directly.
        let _ = fs::remove_file(dir.join("a.pqsig"));
        let _ = fs::remove_file(dir.join("b.pqsig"));
        fail_next_dir_sync(&dir, fault);
        let err = sign_with_env_and_mode(
            &sign_args,
            |name| {
                (name == pqvcs_sign::keys::SIGNING_KEY_VAR).then(|| OsString::from(&secret_text))
            },
            OutputMode::Quiet,
        )
        .unwrap_err();
        assert!(
            matches!(
                err,
                ToolError::PublicationUncertain { ref path, .. }
                    if path == &dir.join("a.pqsig")
            ),
            "{err:?}"
        );
        fs::remove_dir_all(&dir).unwrap();
    }
}

#[test]
fn batch_sign_large_files_last_preserves_input_order_and_cleans_up() {
    let dir =
        std::env::temp_dir().join(format!("pqvcs-sign-batch-lpt-order-{}", std::process::id()));
    let out_dir = dir.join("sigs");
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&out_dir).unwrap();

    let (key, _) = KeyPair::generate_exportable(Profile::Default).unwrap();
    let specs: [(&str, usize); 6] = [
        ("01-small.bin", 64),
        ("02-small.bin", 128),
        ("03-small.bin", 64),
        ("04-medium.bin", 8 * 1024),
        ("05-large.bin", 128 * 1024),
        ("06-largest.bin", 256 * 1024),
    ];
    let mut files = Vec::new();
    let mut sizes = Vec::new();
    for (idx, (name, len)) in specs.iter().enumerate() {
        let path = dir.join(name);
        fs::write(&path, vec![u8::try_from(idx).unwrap(); *len]).unwrap();
        files.push(path);
        sizes.push(u64::try_from(*len).unwrap());
    }

    let sign_args = SignArgs {
        files: files.clone(),
        out_dir: Some(out_dir.clone()),
        ..args(false)
    };
    let plans = plan(&sign_args, &sizes).unwrap();
    assert_eq!(
        plans.iter().map(|bp| bp.size).collect::<Vec<_>>(),
        sizes,
        "BatchPlan must record each file's size"
    );

    let key_id_hex = hex::encode(key.key_id().as_bytes());
    let mut out = BatchOut::default();
    let mut signed = Vec::new();
    let mut signatures = Vec::new();
    let mut json_files = Vec::new();
    sign_batch(
        &plans,
        &key,
        &sign_args,
        OutputMode::Json,
        &key_id_hex,
        &mut out,
        &mut signed,
        &mut signatures,
        &mut json_files,
    )
    .unwrap();

    let expected_inputs: Vec<&Path> = files.iter().map(PathBuf::as_path).collect();
    assert_eq!(signed, expected_inputs);
    assert_eq!(signatures.len(), files.len());
    assert_eq!(json_files.len(), files.len());

    let pins = [key.key_id()];
    for (input, sig_path) in files.iter().zip(&signatures) {
        let file_name = input.file_name().unwrap();
        let mut expected_sig_name = OsString::from(file_name);
        expected_sig_name.push(SIGNATURE_SUFFIX);
        assert_eq!(*sig_path, out_dir.join(&expected_sig_name).as_path());
        let sig_bytes = read_signature_file(&mut open_regular_file(sig_path).unwrap()).unwrap();
        let expected_name = name_bytes(file_name);
        let opts = VerifyOptions {
            pins: &pins,
            profile: None,
            digest_pin: None,
            expected_name: &expected_name,
            expected_repo: None,
            expected_revision: None,
            expected_tag: None,
            expected_run: None,
        };
        verify_artifact(
            &sig_bytes,
            &mut BufReader::new(open_regular_file(input).unwrap()),
            &opts,
        )
        .unwrap();
    }
    assert_eq!(
        fs::read_dir(&out_dir).unwrap().count(),
        files.len(),
        "no temporary files left in out_dir"
    );
    fs::remove_dir_all(&dir).unwrap();
}

#[cfg(target_os = "linux")]
#[test]
fn batch_sign_large_files_last_mid_failure_reports_order_and_cleans_temps() {
    let dir = std::env::temp_dir().join(format!(
        "pqvcs-sign-batch-lpt-midfail-{}",
        std::process::id()
    ));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();

    let (_key, secret) = KeyPair::generate_exportable(Profile::Strict).unwrap();
    let secret_text = secret.to_text().unwrap().as_str().to_owned();
    let a = dir.join("01-small-a.bin");
    let b = dir.join("02-fail-b");
    let c = dir.join("03-small-c.bin");
    let d = dir.join("04-large-d.bin");
    fs::write(&a, b"alpha").unwrap();
    std::os::unix::fs::symlink("/proc/sys/kernel/random/uuid", &b).unwrap();
    fs::write(&c, b"charlie").unwrap();
    fs::write(&d, vec![0x42u8; 256 * 1024]).unwrap();

    let sign_args = SignArgs {
        files: vec![a.clone(), b.clone(), c.clone(), d.clone()],
        ..args(false)
    };
    let err = sign_with_env_and_mode(
        &sign_args,
        |name| (name == pqvcs_sign::keys::SIGNING_KEY_VAR).then(|| OsString::from(&secret_text)),
        OutputMode::Json,
    )
    .unwrap_err();
    match err {
        ToolError::BatchSign {
            failed,
            source,
            signed,
            uncertain,
            not_signed,
        } => {
            assert_eq!(failed, b);
            assert!(
                matches!(*source, ToolError::Verify(ArtifactError::DigestMismatch)),
                "{source:?}"
            );
            assert_eq!(signed, vec![a.clone()]);
            assert!(uncertain.is_empty(), "{uncertain:?}");
            assert_eq!(not_signed, vec![b.clone(), c.clone(), d.clone()]);
        }
        other => panic!("{other:?}"),
    }

    assert!(dir.join("01-small-a.bin.pqsig").is_file());
    assert!(!dir.join("02-fail-b.pqsig").exists());
    assert!(!dir.join("03-small-c.bin.pqsig").exists());
    assert!(!dir.join("04-large-d.bin.pqsig").exists());
    let left: Vec<_> = fs::read_dir(&dir)
        .unwrap()
        .map(|e| e.unwrap().file_name())
        .collect();
    assert_eq!(
        left.len(),
        5,
        "only the 4 inputs and 01-small-a.bin.pqsig should remain (no .tmp-* files): {left:?}"
    );
    fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn plan_rejects_batch_output_collisions() {
    let dir = std::env::temp_dir().join(format!("pqvcs-sign-plan-collide-{}", std::process::id()));
    let dir_a = dir.join("a");
    let dir_b = dir.join("b");
    let out_dir = dir.join("out");
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir_a).unwrap();
    fs::create_dir_all(&dir_b).unwrap();
    fs::create_dir_all(&out_dir).unwrap();

    let file_a = dir_a.join("release.tar.gz");
    let file_b = dir_b.join("release.tar.gz");
    let sig_named_input = dir_a.join("release.tar.gz.pqsig");
    fs::write(&file_a, b"a").unwrap();
    fs::write(&file_b, b"b").unwrap();
    fs::write(&sig_named_input, b"existing-input").unwrap();

    // Two inputs with the same file name targeting a shared out_dir collide.
    let shared_args = SignArgs {
        files: vec![file_a.clone(), file_b],
        out_dir: Some(out_dir.clone()),
        ..args(false)
    };
    let err = match plan(&shared_args, &[]) {
        Ok(_) => panic!("expected OutputCollision for shared out_dir"),
        Err(err) => err,
    };
    assert!(
        matches!(err, ToolError::OutputCollision(ref o) if o == &out_dir.join("release.tar.gz.pqsig")),
        "{err:?}"
    );

    // Same file referenced with different path spellings collides.
    let dot_file_a = dir_a.join(".").join("release.tar.gz");
    let dup_args = SignArgs {
        files: vec![file_a.clone(), dot_file_a],
        ..args(false)
    };
    let err = match plan(&dup_args, &[]) {
        Ok(_) => panic!("expected OutputCollision for duplicate input"),
        Err(err) => err,
    };
    assert!(matches!(err, ToolError::OutputCollision(_)), "{err:?}");

    // An output path colliding with another input in the batch is rejected.
    let input_collide_args = SignArgs {
        files: vec![file_a, sig_named_input.clone()],
        ..args(false)
    };
    let err = match plan(&input_collide_args, &[]) {
        Ok(_) => panic!("expected OutputCollision with input file"),
        Err(err) => err,
    };
    assert!(
        matches!(err, ToolError::OutputCollision(ref o) if o == &sig_named_input),
        "{err:?}"
    );

    fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn plan_caches_shared_out_dir_and_parent_directories() {
    let dir = std::env::temp_dir().join(format!("pqvcs-sign-plan-shared-{}", std::process::id()));
    let dir_a = dir.join("a");
    let dir_b = dir.join("b");
    let out_dir = dir.join("sigs");
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir_a).unwrap();
    fs::create_dir_all(&dir_b).unwrap();
    fs::create_dir_all(&out_dir).unwrap();

    let a1 = dir_a.join("one.bin");
    let a2 = dir_a.join("two.bin");
    let b1 = dir_b.join("three.bin");
    fs::write(&a1, b"1").unwrap();
    fs::write(&a2, b"2").unwrap();
    fs::write(&b1, b"3").unwrap();

    // Shared out_dir: all plans share the canonical out_dir.
    let shared_args = SignArgs {
        files: vec![a1.clone(), a2.clone(), b1.clone()],
        out_dir: Some(out_dir.clone()),
        ..args(false)
    };
    let plans = plan(&shared_args, &[]).unwrap();
    let expected_out_dir = fs::canonicalize(&out_dir).unwrap();
    assert_eq!(plans.len(), 3);
    for (bp, expected_name) in
        plans
            .iter()
            .zip(["one.bin.pqsig", "two.bin.pqsig", "three.bin.pqsig"])
    {
        assert_eq!(bp.canonical_dir, expected_out_dir);
        assert_eq!(bp.plan.out, out_dir.join(expected_name));
    }

    // Without out_dir: sibling directories are cached and canonicalized accurately.
    let sibling_args = SignArgs {
        files: vec![a1, a2, b1],
        ..args(false)
    };
    let sibling_plans = plan(&sibling_args, &[]).unwrap();
    let expected_a = fs::canonicalize(&dir_a).unwrap();
    let expected_b = fs::canonicalize(&dir_b).unwrap();
    assert_eq!(sibling_plans.len(), 3);
    assert_eq!(sibling_plans[0].canonical_dir, expected_a);
    assert_eq!(sibling_plans[1].canonical_dir, expected_a);
    assert_eq!(sibling_plans[2].canonical_dir, expected_b);
    assert_eq!(sibling_plans[0].plan.out, dir_a.join("one.bin.pqsig"));
    assert_eq!(sibling_plans[1].plan.out, dir_a.join("two.bin.pqsig"));
    assert_eq!(sibling_plans[2].plan.out, dir_b.join("three.bin.pqsig"));

    fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn pre_plan_rejects_non_regular_inputs_and_defers_unreadable_regular_files() {
    let dir = std::env::temp_dir().join(format!("pqvcs-sign-nonreg-{}", std::process::id()));
    let subdir = dir.join("subdir");
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&subdir).unwrap();

    let (_key, secret) = KeyPair::generate_exportable(Profile::Strict).unwrap();
    let secret_text = secret.to_text().unwrap().as_str().to_owned();
    let env = |name: &str| {
        (name == pqvcs_sign::keys::SIGNING_KEY_VAR).then(|| OsString::from(&secret_text))
    };

    // A directory is rejected as NotRegularFile before planning.
    let dir_args = SignArgs {
        files: vec![subdir.clone()],
        ..args(false)
    };
    let err = sign_with_env_and_mode(&dir_args, env, OutputMode::Quiet).unwrap_err();
    assert!(
        matches!(err, ToolError::NotRegularFile(ref p) if p == &subdir),
        "{err:?}"
    );

    // A missing file fails with Io(NotFound).
    let missing = dir.join("does-not-exist.bin");
    let missing_args = SignArgs {
        files: vec![missing.clone()],
        ..args(false)
    };
    let err = sign_with_env_and_mode(&missing_args, env, OutputMode::Quiet).unwrap_err();
    assert!(
        matches!(
            err,
            ToolError::Io { ref path, ref source }
                if path == &missing && source.kind() == io::ErrorKind::NotFound
        ),
        "{err:?}"
    );

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;

        // A Unix FIFO is rejected immediately without blocking.
        let fifo = dir.join("named-pipe");
        let status = std::process::Command::new("mkfifo")
            .arg(&fifo)
            .status()
            .expect("mkfifo should be available on unix");
        assert!(status.success(), "mkfifo failed");
        let fifo_args = SignArgs {
            files: vec![fifo.clone()],
            ..args(false)
        };
        let err = sign_with_env_and_mode(&fifo_args, env, OutputMode::Quiet).unwrap_err();
        assert!(
            matches!(err, ToolError::NotRegularFile(ref p) if p == &fifo),
            "{err:?}"
        );

        // An unreadable regular file passes the pre-plan metadata check, proceeds
        // to planning (catching OutputExists), and fails on open during signing.
        let unreadable = dir.join("secret-input.bin");
        fs::write(&unreadable, b"cant-read-me").unwrap();
        fs::set_permissions(&unreadable, fs::Permissions::from_mode(0o000)).unwrap();
        let actually_unreadable = matches!(
            File::open(&unreadable),
            Err(e) if e.kind() == io::ErrorKind::PermissionDenied
        );
        if actually_unreadable {
            let existing_out = dir.join("secret-input.bin.pqsig");
            fs::write(&existing_out, b"pre-existing").unwrap();
            let unreadable_args = SignArgs {
                files: vec![unreadable.clone()],
                ..args(false)
            };
            let err = sign_with_env_and_mode(&unreadable_args, env, OutputMode::Quiet).unwrap_err();
            assert!(
                matches!(err, ToolError::OutputExists(ref o) if o == &existing_out),
                "expected unreadable regular file to reach plan(): {err:?}"
            );

            fs::remove_file(&existing_out).unwrap();
            let err = sign_with_env_and_mode(&unreadable_args, env, OutputMode::Quiet).unwrap_err();
            assert!(
                matches!(
                    err,
                    ToolError::Io { ref path, ref source }
                        if path == &unreadable && source.kind() == io::ErrorKind::PermissionDenied
                ),
                "expected unreadable regular file to fail on open during signing: {err:?}"
            );
        }
        let _ = fs::set_permissions(&unreadable, fs::Permissions::from_mode(0o644));
    }

    fs::remove_dir_all(&dir).unwrap();
}
