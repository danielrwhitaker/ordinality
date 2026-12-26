//! Unit tests for `m6_cache` disk caches and staged trust-anchor containment.

use std::fs;
use std::path::Path;
use std::sync::LazyLock;

use crate::m6_export::{hex_bytes, ProducedProof};
use pqvcs_server_hosted::hosted_archive::ArchiveObjectKind;
use pqvcs_server_proofs::change_proof::sha384;
use pqvcs_server_sim_test_support::m6_signed_proof::trust_anchors_from_signer_keys;
use pqvcs_server_sim_test_support::test_keys::{load_key_pair, TEST_ONLY_STRICT_M6_DEVICE_KEY};
use pqvcs_wire::hosted_enrollment::EvidenceClass;

use super::pilot_and_baseline::{
    local_baseline_cache_key, local_baseline_cache_path, pilot_production_cache_key,
    pilot_production_cache_path, LOCAL_BASELINE_SUMMARY_FILE,
};
use super::{
    evidence_object, linux_unshare_cache_key_for, linux_unshare_cache_path,
    load_or_probe_linux_unshare_candidate_in, load_or_produce_local_baseline_in,
    load_or_produce_pilot_production_in, load_or_produce_real_proof_in, ord_binary_sha384_hex_in,
    produced_proof_cache_path, resolve_staged_trust_anchors, PilotProduction, SignerKeyPairs,
};

#[test]
fn linux_unshare_disk_cache_persists_some_and_none_and_recovers_from_corruption() {
    let dir = crate::m6_export::TestDir::new("linux-unshare-disk-cache");
    let key_some = linux_unshare_cache_key_for(
        Some(Path::new("/usr/bin/unshare")),
        Some(Path::new("/usr/bin/mount")),
        "python3",
        "/usr/bin/python3",
        "bootstrap-hash-a",
    );
    let key_none = linux_unshare_cache_key_for(
        Some(Path::new("/usr/bin/unshare")),
        Some(Path::new("/usr/bin/mount")),
        "python3",
        "/usr/bin/python3",
        "bootstrap-hash-b",
    );
    assert_ne!(key_some, key_none);

    let mut some_probes = 0usize;
    let expected = Some((
        vec!["/usr/bin/unshare".to_owned(), "--net".to_owned()],
        "linux-unshare-net",
    ));
    let first = load_or_probe_linux_unshare_candidate_in(dir.path(), &key_some, || {
        some_probes += 1;
        expected.clone()
    });
    assert_eq!(first, expected);
    assert_eq!(some_probes, 1);

    let second = load_or_probe_linux_unshare_candidate_in(dir.path(), &key_some, || {
        some_probes += 1;
        panic!("disk cache hit must not re-run probe");
    });
    assert_eq!(second, expected);
    assert_eq!(some_probes, 1);

    // Corrupt the cache file and verify fallback + atomic overwrite.
    let some_path = linux_unshare_cache_path(dir.path(), &key_some);
    fs::write(&some_path, b"{not valid json").unwrap();
    let recovered = load_or_probe_linux_unshare_candidate_in(dir.path(), &key_some, || {
        some_probes += 1;
        expected.clone()
    });
    assert_eq!(recovered, expected);
    assert_eq!(some_probes, 2);
    let after_recovery = load_or_probe_linux_unshare_candidate_in(dir.path(), &key_some, || {
        panic!("repaired cache file must be reused");
    });
    assert_eq!(after_recovery, expected);

    // Negative probe caching (None) persists across reads.
    let mut none_probes = 0usize;
    assert_eq!(
        load_or_probe_linux_unshare_candidate_in(dir.path(), &key_none, || {
            none_probes += 1;
            None
        }),
        None
    );
    assert_eq!(
        load_or_probe_linux_unshare_candidate_in(dir.path(), &key_none, || {
            none_probes += 1;
            panic!("negative probe must stay cached as None");
        }),
        None
    );
    assert_eq!(none_probes, 1);
}

fn synthetic_produced_proof_with_signer_keys() -> (ProducedProof, SignerKeyPairs) {
    static DEVICE_SIGNER_KEY: LazyLock<(Vec<u8>, Vec<u8>)> = LazyLock::new(|| {
        let pair = load_key_pair(TEST_ONLY_STRICT_M6_DEVICE_KEY);
        let public = pair.public();
        (public.alg().id().to_vec(), public.encode())
    });

    let signer_keys = vec![DEVICE_SIGNER_KEY.clone()];
    let trust_anchors =
        trust_anchors_from_signer_keys(&signer_keys, true).expect("synthetic trust anchors");
    let dependency_bytes = b"synthetic-dependency-object";
    let dependency_id = sha384(dependency_bytes);
    let objects = vec![
        evidence_object(
            "evidence/canonical-policy.bin",
            ArchiveObjectKind::Policy,
            EvidenceClass::PolicyReleases,
            b"synthetic-canonical-policy",
            false,
        ),
        evidence_object(
            &format!("objects/{}", hex_bytes(&dependency_id)),
            ArchiveObjectKind::Dependency,
            EvidenceClass::DependencyObjects,
            dependency_bytes,
            true,
        ),
    ];

    (
        ProducedProof {
            proof_bytes: b"synthetic-produced-proof-bytes".to_vec(),
            objects,
            trust_anchors,
            signer_files: vec![("device.pub".to_owned(), b"synthetic-signer-file".to_vec())],
            original_verify_stdout: br#"{"ok":true,"synthetic":true}"#.to_vec(),
            create_stdout: br#"{"data":{"proof_path":"synthetic.ocp"}}"#.to_vec(),
            stderr_bytes: b"synthetic-stderr\n".to_vec(),
            ord_invocations: 3,
        },
        signer_keys,
    )
}

#[test]
fn produced_proof_disk_cache_round_trips_recovers_from_corruption_and_invalidates_on_digest_change()
{
    let dir = crate::m6_export::TestDir::new("produced-proof-disk-cache");
    let digest_a = hex_bytes(&sha384(b"ord-binary-v1"));
    let digest_b = hex_bytes(&sha384(b"ord-binary-v2"));

    let mut produce_calls = 0usize;
    let first = load_or_produce_real_proof_in(dir.path(), &digest_a, || {
        produce_calls += 1;
        synthetic_produced_proof_with_signer_keys()
    });
    assert_eq!(produce_calls, 1);

    let second = load_or_produce_real_proof_in(dir.path(), &digest_a, || {
        produce_calls += 1;
        panic!("warm ProducedProof disk cache must not re-run producer");
    });
    assert_eq!(produce_calls, 1);
    assert_eq!(second.proof_bytes, first.proof_bytes);
    assert_eq!(second.objects, first.objects);
    assert_eq!(second.original_verify_stdout, first.original_verify_stdout);
    assert_eq!(second.create_stdout, first.create_stdout);
    assert_eq!(second.stderr_bytes, first.stderr_bytes);
    assert_eq!(second.ord_invocations, first.ord_invocations);

    // Corrupt entry triggers regeneration and atomic overwrite.
    let path_a = produced_proof_cache_path(dir.path(), &digest_a);
    fs::write(&path_a, b"corrupt-cache-bytes").unwrap();
    let recovered = load_or_produce_real_proof_in(dir.path(), &digest_a, || {
        produce_calls += 1;
        synthetic_produced_proof_with_signer_keys()
    });
    assert_eq!(produce_calls, 2);
    let reused = load_or_produce_real_proof_in(dir.path(), &digest_a, || {
        panic!("repaired ProducedProof cache entry must be reused");
    });
    assert_eq!(reused.proof_bytes, recovered.proof_bytes);

    // Different ord binary digest misses cache and writes a new entry.
    let rebuilt = load_or_produce_real_proof_in(dir.path(), &digest_b, || {
        produce_calls += 1;
        synthetic_produced_proof_with_signer_keys()
    });
    assert_eq!(produce_calls, 3);
    assert!(!rebuilt.proof_bytes.is_empty());
    assert!(produced_proof_cache_path(dir.path(), &digest_b).is_file());

    // Verify ord_binary_sha384_hex_in caches unchanged binary and invalidates on rebuild.
    let fake_ord = dir.path().join("fake-ord");
    fs::write(&fake_ord, b"ord-v1").unwrap();
    let hash_v1 = ord_binary_sha384_hex_in(dir.path(), &fake_ord);
    assert_eq!(hash_v1, hex_bytes(&sha384(b"ord-v1")));
    assert_eq!(ord_binary_sha384_hex_in(dir.path(), &fake_ord), hash_v1);
    fs::write(&fake_ord, b"ord-v2-rebuilt").unwrap();
    let hash_v2 = ord_binary_sha384_hex_in(dir.path(), &fake_ord);
    assert_eq!(hash_v2, hex_bytes(&sha384(b"ord-v2-rebuilt")));
    assert_ne!(hash_v1, hash_v2);
}

#[test]
fn staged_trust_anchors_containment_and_escape_protection() {
    let root = crate::m6_export::TestDir::new("staged-anchors-root");
    let signers = root.path().join("signers");
    let nested = root.path().join("nested").join("signers");
    fs::create_dir_all(&signers).unwrap();
    fs::create_dir_all(&nested).unwrap();

    // Absolute and relative paths inside the staged working directory normalize to relative args.
    assert_eq!(
        resolve_staged_trust_anchors(root.path(), &signers).unwrap(),
        "signers"
    );
    assert_eq!(
        resolve_staged_trust_anchors(root.path(), Path::new("signers")).unwrap(),
        "signers"
    );
    assert_eq!(
        resolve_staged_trust_anchors(root.path(), root.path()).unwrap(),
        "."
    );
    assert_eq!(
        resolve_staged_trust_anchors(root.path(), &nested).unwrap(),
        Path::new("nested").join("signers").to_string_lossy()
    );

    // Sibling directory outside the staged working directory must fail closed.
    let outside = crate::m6_export::TestDir::new("staged-anchors-outside");
    let err = resolve_staged_trust_anchors(root.path(), outside.path()).unwrap_err();
    assert!(
        err.contains("outside the staged working directory"),
        "unexpected error: {err}"
    );

    // Parent traversal escaping the staged working directory must fail closed.
    let sibling_name = outside.path().file_name().unwrap();
    let traversal = Path::new("..").join(sibling_name);
    let err = resolve_staged_trust_anchors(root.path(), &traversal).unwrap_err();
    assert!(
        err.contains("outside the staged working directory"),
        "unexpected traversal error: {err}"
    );

    // Symlink inside the staged directory pointing outside must fail closed.
    #[cfg(unix)]
    {
        let link = root.path().join("escape-signers");
        std::os::unix::fs::symlink(outside.path(), &link).unwrap();
        let err = resolve_staged_trust_anchors(root.path(), &link).unwrap_err();
        assert!(
            err.contains("outside the staged working directory"),
            "unexpected symlink escape error: {err}"
        );
    }
}

#[test]
fn pilot_production_disk_cache_round_trips_recovers_from_corruption_and_invalidates_on_digest_change(
) {
    let dir = crate::m6_export::TestDir::new("pilot-production-disk-cache");
    let ord_digest_a = hex_bytes(&sha384(b"ord-binary-v1"));
    let ord_digest_b = hex_bytes(&sha384(b"ord-binary-v2"));
    let helper_digest_a = hex_bytes(&sha384(b"agent-helper-v1"));
    let helper_digest_b = hex_bytes(&sha384(b"agent-helper-v2"));

    let make_pilot = || {
        let (produced, signer_keys) = crate::m6_export::produce_real_proof_with_signer_keys();
        let positive_create = serde_json::json!({
            "schema": "ordinality.cli.v1",
            "ok": true,
            "data": {"accepted": true, "code": "OK"},
        });
        let refusal = serde_json::json!({
            "schema": "ordinality.cli.v1",
            "ok": false,
            "error": {"kind": "proof_refused", "code": "ERR_ACW_SCOPE"},
        });
        let refusal_bytes = serde_json::to_vec(&refusal).unwrap();
        (
            PilotProduction {
                produced,
                positive_create,
                refusal,
                refusal_bytes,
                agent_wrapper_exit_code: 1,
                negative_exit_code: 1,
                verify_exit_code: 0,
            },
            signer_keys,
        )
    };

    let mut produce_calls = 0usize;
    let first =
        load_or_produce_pilot_production_in(dir.path(), &ord_digest_a, &helper_digest_a, || {
            produce_calls += 1;
            make_pilot()
        });
    assert_eq!(produce_calls, 1);

    let second =
        load_or_produce_pilot_production_in(dir.path(), &ord_digest_a, &helper_digest_a, || {
            produce_calls += 1;
            panic!("warm PilotProduction disk cache must not re-run producer");
        });
    assert_eq!(produce_calls, 1);
    assert_eq!(second.produced.proof_bytes, first.produced.proof_bytes);
    assert_eq!(second.produced.objects, first.produced.objects);
    assert_eq!(second.produced.signer_files, first.produced.signer_files);
    assert_eq!(
        second.produced.original_verify_stdout,
        first.produced.original_verify_stdout
    );
    assert_eq!(second.produced.create_stdout, first.produced.create_stdout);
    assert_eq!(second.produced.stderr_bytes, first.produced.stderr_bytes);
    assert_eq!(
        second.produced.ord_invocations,
        first.produced.ord_invocations
    );
    assert_eq!(second.positive_create, first.positive_create);
    assert_eq!(second.refusal, first.refusal);
    assert_eq!(second.refusal_bytes, first.refusal_bytes);
    assert_eq!(
        second.agent_wrapper_exit_code,
        first.agent_wrapper_exit_code
    );
    assert_eq!(second.negative_exit_code, first.negative_exit_code);
    assert_eq!(second.verify_exit_code, first.verify_exit_code);

    // Corrupt entry (invalid JSON) triggers regeneration and atomic overwrite.
    let key_a = pilot_production_cache_key(&ord_digest_a, &helper_digest_a);
    let path_a = pilot_production_cache_path(dir.path(), &key_a);
    fs::write(&path_a, b"corrupt-pilot-cache").unwrap();
    let recovered =
        load_or_produce_pilot_production_in(dir.path(), &ord_digest_a, &helper_digest_a, || {
            produce_calls += 1;
            make_pilot()
        });
    assert_eq!(produce_calls, 2);

    // Tampered object digest inside valid JSON also triggers regeneration.
    let mut tampered: serde_json::Value =
        serde_json::from_slice(&fs::read(&path_a).unwrap()).unwrap();
    tampered["refusal_sha384"] = serde_json::json!(hex_bytes(&sha384(b"wrong-refusal")));
    fs::write(&path_a, serde_json::to_vec(&tampered).unwrap()).unwrap();
    let recovered_after_tamper =
        load_or_produce_pilot_production_in(dir.path(), &ord_digest_a, &helper_digest_a, || {
            produce_calls += 1;
            make_pilot()
        });
    assert_eq!(produce_calls, 3);
    let reused =
        load_or_produce_pilot_production_in(dir.path(), &ord_digest_a, &helper_digest_a, || {
            panic!("repaired PilotProduction cache entry must be reused");
        });
    assert_eq!(
        reused.produced.proof_bytes,
        recovered_after_tamper.produced.proof_bytes
    );
    assert_eq!(recovered.verify_exit_code, 0);

    // Changing ord_sha384 or agent_helper_sha384 invalidates the cache.
    let _ =
        load_or_produce_pilot_production_in(dir.path(), &ord_digest_b, &helper_digest_a, || {
            produce_calls += 1;
            make_pilot()
        });
    assert_eq!(produce_calls, 4);
    let _ =
        load_or_produce_pilot_production_in(dir.path(), &ord_digest_a, &helper_digest_b, || {
            produce_calls += 1;
            make_pilot()
        });
    assert_eq!(produce_calls, 5);
}

#[test]
fn local_baseline_disk_cache_round_trips_materializes_archive_recovers_from_corruption_and_invalidates(
) {
    let dir = crate::m6_export::TestDir::new("local-baseline-disk-cache");
    let cache_dir = dir.path().join("cache");
    let ord_a = hex_bytes(&sha384(b"ord-v1"));
    let ord_b = hex_bytes(&sha384(b"ord-v2"));
    let baseline_py_a = hex_bytes(&sha384(b"local_baseline.py-v1"));
    let baseline_py_b = hex_bytes(&sha384(b"local_baseline.py-v2"));
    let demo_py_a = hex_bytes(&sha384(b"demo_contract.py-v1"));
    let demo_py_b = hex_bytes(&sha384(b"demo_contract.py-v2"));
    let common_py_a = hex_bytes(&sha384(b"harness_common.py-v1"));
    let common_py_b = hex_bytes(&sha384(b"harness_common.py-v2"));

    let key_base = local_baseline_cache_key(&ord_a, &baseline_py_a, &demo_py_a, &common_py_a, None);
    assert_ne!(
        key_base,
        local_baseline_cache_key(&ord_b, &baseline_py_a, &demo_py_a, &common_py_a, None)
    );
    assert_ne!(
        key_base,
        local_baseline_cache_key(&ord_a, &baseline_py_b, &demo_py_a, &common_py_a, None)
    );
    assert_ne!(
        key_base,
        local_baseline_cache_key(&ord_a, &baseline_py_a, &demo_py_b, &common_py_a, None)
    );
    assert_ne!(
        key_base,
        local_baseline_cache_key(&ord_a, &baseline_py_a, &demo_py_a, &common_py_b, None)
    );
    assert_ne!(
        key_base,
        local_baseline_cache_key(
            &ord_a,
            &baseline_py_a,
            &demo_py_a,
            &common_py_a,
            Some("custom-runner --net"),
        )
    );

    let sample_summary = serde_json::json!({
        "passed": true,
        "hosted_configuration": "none",
        "scenarios": [1, 2, 3, 4],
        "offline_identical": true,
        "offline_isolation": "linux-unshare-user-net",
        "same_run_scope_refusal": {
            "code": "ERR_ACW_SCOPE",
            "offline_identical": true,
            "zero_mutations": {"durable_acceptance": [], "git_publication": []},
        },
    });
    let sample_bytes = serde_json::to_vec(&sample_summary).unwrap();

    let mut produce_calls = 0usize;
    let archive_1 = dir.path().join("archive-1");
    let first = load_or_produce_local_baseline_in(&cache_dir, &key_base, &archive_1, |archive| {
        produce_calls += 1;
        fs::create_dir_all(archive).unwrap();
        fs::write(archive.join(LOCAL_BASELINE_SUMMARY_FILE), &sample_bytes).unwrap();
        sample_bytes.clone()
    });
    assert_eq!(produce_calls, 1);
    assert_eq!(first, sample_summary);
    assert!(archive_1.join(LOCAL_BASELINE_SUMMARY_FILE).is_file());

    // Warm cache hit skips producer and materializes the archive file in a fresh directory.
    let archive_2 = dir.path().join("archive-2");
    let second = load_or_produce_local_baseline_in(&cache_dir, &key_base, &archive_2, |_| {
        produce_calls += 1;
        panic!("warm local baseline disk cache must not re-run producer");
    });
    assert_eq!(produce_calls, 1);
    assert_eq!(second, sample_summary);
    assert_eq!(
        fs::read(archive_2.join(LOCAL_BASELINE_SUMMARY_FILE)).unwrap(),
        sample_bytes
    );

    // Corrupt JSON triggers regeneration and atomic overwrite.
    let cache_path = local_baseline_cache_path(&cache_dir, &key_base);
    fs::write(&cache_path, b"{not valid json").unwrap();
    let archive_3 = dir.path().join("archive-3");
    let recovered =
        load_or_produce_local_baseline_in(&cache_dir, &key_base, &archive_3, |archive| {
            produce_calls += 1;
            fs::create_dir_all(archive).unwrap();
            fs::write(archive.join(LOCAL_BASELINE_SUMMARY_FILE), &sample_bytes).unwrap();
            sample_bytes.clone()
        });
    assert_eq!(produce_calls, 2);
    assert_eq!(recovered, sample_summary);

    // Tampered summary_sha384 triggers regeneration.
    let mut tampered: serde_json::Value =
        serde_json::from_slice(&fs::read(&cache_path).unwrap()).unwrap();
    tampered["summary_sha384"] = serde_json::json!(hex_bytes(&sha384(b"tampered")));
    fs::write(&cache_path, serde_json::to_vec(&tampered).unwrap()).unwrap();
    let archive_4 = dir.path().join("archive-4");
    let _ = load_or_produce_local_baseline_in(&cache_dir, &key_base, &archive_4, |archive| {
        produce_calls += 1;
        fs::create_dir_all(archive).unwrap();
        fs::write(archive.join(LOCAL_BASELINE_SUMMARY_FILE), &sample_bytes).unwrap();
        sample_bytes.clone()
    });
    assert_eq!(produce_calls, 3);

    // Repaired cache entry is reused on next call.
    let archive_5 = dir.path().join("archive-5");
    let reused = load_or_produce_local_baseline_in(&cache_dir, &key_base, &archive_5, |_| {
        panic!("repaired local baseline cache entry must be reused");
    });
    assert_eq!(reused, sample_summary);
    assert!(archive_5.join(LOCAL_BASELINE_SUMMARY_FILE).is_file());

    // Different cache key misses and runs producer.
    let key_runner = local_baseline_cache_key(
        &ord_a,
        &baseline_py_a,
        &demo_py_a,
        &common_py_a,
        Some("custom-runner --net"),
    );
    let archive_6 = dir.path().join("archive-6");
    let _ = load_or_produce_local_baseline_in(&cache_dir, &key_runner, &archive_6, |archive| {
        produce_calls += 1;
        fs::create_dir_all(archive).unwrap();
        fs::write(archive.join(LOCAL_BASELINE_SUMMARY_FILE), &sample_bytes).unwrap();
        sample_bytes.clone()
    });
    assert_eq!(produce_calls, 4);
}
