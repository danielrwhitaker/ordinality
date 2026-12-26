use std::sync::Arc;
use std::thread;

use pqvcs_kernel_primitives::crypto::keys::{KeyPair, Profile};
use pqvcs_kernel_primitives::crypto::sign::ParsedVerifyKey;
use pqvcs_kernel_primitives::crypto::verify_pool::{VerifyTask, VerifyWorkerPool};

#[test]
fn inline_and_parallel_paths_match_exact_results() {
    let kp1 = KeyPair::generate(Profile::Default).unwrap();
    let kp2 = KeyPair::generate(Profile::Default).unwrap();
    let alg = kp1.alg();
    let pk1 = ParsedVerifyKey::from_public_key(kp1.public());
    let pk2 = ParsedVerifyKey::from_public_key(kp2.public());

    let m1 = b"msg-1";
    let m2 = b"msg-2";
    let m3 = b"msg-3";
    let m4 = b"msg-4";

    let s1 = kp1.sign(m1).unwrap();
    let s2 = kp2.sign(m2).unwrap();
    let mut bad_s3 = kp1.sign(m3).unwrap().bytes().to_vec();
    bad_s3[0] ^= 0xff;
    let s4 = kp2.sign(m4).unwrap();

    let tasks = [
        VerifyTask::new(&pk1, m1, s1.alg(), s1.bytes()),
        VerifyTask::new(&pk2, m2, s2.alg(), s2.bytes()),
        VerifyTask::new(&pk1, m3, alg, &bad_s3),
        VerifyTask::new(&pk2, m4, s4.alg(), s4.bytes()),
    ];

    // Single-worker inline path
    let single_pool = VerifyWorkerPool::new(1);
    assert_eq!(single_pool.worker_count(), 1);
    let single_res = single_pool.verify_batch(&tasks);
    assert_eq!(single_res[0], Ok(()));
    assert_eq!(single_res[1], Ok(()));
    assert!(single_res[2].is_err());
    assert_eq!(single_res[3], Ok(()));

    // Multi-worker persistent pool path
    let multi_pool = VerifyWorkerPool::new(4);
    let multi_res = multi_pool.verify_batch(&tasks);
    assert_eq!(multi_res, single_res);

    // Single-task inline fast path
    let one_res = multi_pool.verify_batch(&tasks[..1]);
    assert_eq!(one_res, vec![Ok(())]);

    // Empty batch fast path
    assert!(multi_pool.verify_batch(&[]).is_empty());
}

#[test]
fn concurrent_callers_stress_test_no_deadlock_or_corruption() {
    let kp = KeyPair::generate(Profile::Default).unwrap();
    let alg = kp.alg();
    let pk = Arc::new(ParsedVerifyKey::from_public_key(kp.public()));

    let payloads: Vec<Vec<u8>> = (0..4)
        .map(|i| format!("concurrent-payload-{i}").into_bytes())
        .collect();
    let sigs: Vec<Vec<u8>> = payloads
        .iter()
        .map(|p| kp.sign(p).unwrap().bytes().to_vec())
        .collect();
    let mut bad_sig = sigs[2].clone();
    bad_sig[17] ^= 0x55;

    let pool = Arc::new(VerifyWorkerPool::new(4));
    let payloads = Arc::new(payloads);
    let sigs = Arc::new(sigs);
    let bad_sig = Arc::new(bad_sig);

    let mut threads = Vec::new();
    for tid in 0..8 {
        let pool = Arc::clone(&pool);
        let pk = Arc::clone(&pk);
        let payloads = Arc::clone(&payloads);
        let sigs = Arc::clone(&sigs);
        let bad_sig = Arc::clone(&bad_sig);
        threads.push(thread::spawn(move || {
            for iter in 0..16 {
                let corrupt_slot = (tid + iter) % 2 == 1;
                let sig2 = if corrupt_slot {
                    bad_sig.as_slice()
                } else {
                    sigs[2].as_slice()
                };
                let tasks = [
                    VerifyTask::new(&pk, &payloads[0], alg, &sigs[0]),
                    VerifyTask::new(&pk, &payloads[1], alg, &sigs[1]),
                    VerifyTask::new(&pk, &payloads[2], alg, sig2),
                    VerifyTask::new(&pk, &payloads[3], alg, &sigs[3]),
                ];
                let res = pool.verify_batch(&tasks);
                assert_eq!(res[0], Ok(()));
                assert_eq!(res[1], Ok(()));
                if corrupt_slot {
                    assert!(res[2].is_err());
                } else {
                    assert_eq!(res[2], Ok(()));
                }
                assert_eq!(res[3], Ok(()));
            }
        }));
    }
    for handle in threads {
        handle.join().unwrap();
    }
}
