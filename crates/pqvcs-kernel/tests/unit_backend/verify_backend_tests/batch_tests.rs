use super::*;
use pqvcs_kernel::crypto::{KeyPair, Signature};
use pqvcs_kernel::error::{DelegationError, SigError};
use pqvcs_kernel::identity::{verify_delegation, MAX_DELEGATION_MS};
use pqvcs_kernel::record::{ActionType, DelegationRecord, DelegationScope, Signable};

const P: Profile = Profile::Default;
const ALG: HashAlgorithm = HashAlgorithm::Sha384;
const T0: u64 = 1_000_000;

fn key() -> KeyPair {
    KeyPair::generate(P).unwrap()
}

fn signed<T: Signable>(rec: &T, k: &KeyPair) -> SignedRecord<T> {
    SignedRecord::sign(rec, k, P).unwrap()
}

fn verifier() -> Verifier {
    Verifier::new(P, ALG)
}

fn delegation(delegator: &KeyPair, agent: &KeyPair, length: u64) -> DelegationRecord {
    DelegationRecord {
        delegator: delegator.key_id(),
        agent_public_key: agent.public().clone(),
        workload: b"ci".to_vec(),
        agent_run: b"run".to_vec(),
        scopes: vec![DelegationScope {
            repository: b"acme/widgets".to_vec(),
            patterns: vec![b"src/**".to_vec()],
            actions: vec![ActionType::Land],
        }],
        not_before: T0,
        expiry: T0 + length,
    }
}

fn corrupt_sig(sig: &Signature) -> Signature {
    let mut bytes = sig.bytes().to_vec();
    bytes[3] ^= 1;
    Signature::new(sig.alg(), bytes)
}

#[test]
fn verify_delegations_batch_matches_verify_delegation_and_preserves_precedence() {
    let v = verifier();
    assert!(v.verify_delegations_batch(&[]).is_empty());

    let delegator1 = key();
    let delegator2 = key();
    let strict_delegator = KeyPair::generate(Profile::Strict).unwrap();
    let strict_agent = KeyPair::generate(Profile::Strict).unwrap();

    // 1. Valid batch of 32 delegations sharing delegator1 and delegator2.
    let agents: Vec<KeyPair> = (0..32).map(|_| key()).collect();
    let records: Vec<DelegationRecord> = agents
        .iter()
        .enumerate()
        .map(|(i, agent)| {
            let del = if i % 4 == 0 { &delegator2 } else { &delegator1 };
            let mut rec = delegation(del, agent, 3_600_000);
            rec.agent_run = vec![i as u8; 16];
            rec
        })
        .collect();
    let signed_dels: Vec<SignedRecord<DelegationRecord>> = records
        .iter()
        .enumerate()
        .map(|(i, rec)| {
            let del = if i % 4 == 0 { &delegator2 } else { &delegator1 };
            signed(rec, del)
        })
        .collect();
    let valid_inputs: Vec<(&SignedRecord<DelegationRecord>, &PublicKey)> = signed_dels
        .iter()
        .enumerate()
        .map(|(i, s)| {
            let del = if i % 4 == 0 { &delegator2 } else { &delegator1 };
            (s, del.public())
        })
        .collect();

    let batch_out = v.verify_delegations_batch(&valid_inputs);
    assert_eq!(batch_out.len(), 32);
    for (i, res) in batch_out.into_iter().enumerate() {
        assert_eq!(res.unwrap(), records[i]);
    }

    // 2. Mixed valid + invalid batch verifying exact error matching and precedence.
    let ok_agent = key();
    let ok_del = signed(&delegation(&delegator1, &ok_agent, 3_600_000), &delegator1);

    let bad_decode = SignedRecord::<DelegationRecord>::from_parts(
        b"not-a-delegation".to_vec(),
        ok_del.signature.clone(),
    );

    let wrong_delegator_agent = key();
    let wrong_delegator_del = signed(
        &delegation(&delegator1, &wrong_delegator_agent, 3_600_000),
        &delegator1,
    );

    let strict_del = SignedRecord::sign(
        &delegation(&strict_delegator, &strict_agent, 3_600_000),
        &strict_delegator,
        Profile::Strict,
    )
    .unwrap();

    let mut bad_sig_del = signed(&delegation(&delegator1, &ok_agent, 3_600_000), &delegator1);
    bad_sig_del.signature = corrupt_sig(&bad_sig_del.signature);

    let too_long_del = signed(
        &delegation(&delegator1, &ok_agent, MAX_DELEGATION_MS + 1),
        &delegator1,
    );

    let mut bad_sig_and_too_long = signed(
        &delegation(&delegator1, &ok_agent, MAX_DELEGATION_MS + 1),
        &delegator1,
    );
    bad_sig_and_too_long.signature = corrupt_sig(&bad_sig_and_too_long.signature);

    let mixed: Vec<(&SignedRecord<DelegationRecord>, &PublicKey)> = vec![
        (&ok_del, delegator1.public()),
        (&bad_decode, delegator1.public()),
        (&wrong_delegator_del, delegator2.public()),
        (&strict_del, strict_delegator.public()),
        (&bad_sig_del, delegator1.public()),
        (&too_long_del, delegator1.public()),
        (&bad_sig_and_too_long, delegator1.public()),
    ];

    let batch_results = v.verify_delegations_batch(&mixed);
    assert_eq!(batch_results.len(), mixed.len());

    assert!(batch_results[0].is_ok());
    assert!(matches!(batch_results[1], Err(KernelError::Decode(_))));
    assert!(matches!(
        batch_results[2],
        Err(KernelError::Delegation(DelegationError::BadSignature))
    ));
    assert!(matches!(
        batch_results[3],
        Err(KernelError::ProfileMismatch { .. })
    ));
    assert!(matches!(
        batch_results[4],
        Err(KernelError::Delegation(DelegationError::BadSignature))
    ));
    assert!(matches!(
        batch_results[5],
        Err(KernelError::Delegation(DelegationError::TooLong))
    ));
    // BadSignature must precede TooLong.
    assert!(matches!(
        batch_results[6],
        Err(KernelError::Delegation(DelegationError::BadSignature))
    ));

    // Confirm every single item matches verify_delegation error string and Ok value.
    for ((signed_rec, pk), batch_res) in mixed.iter().zip(batch_results.iter()) {
        let single_res = verify_delegation(signed_rec, P, pk);
        match (batch_res, single_res) {
            (Ok(b), Ok(s)) => assert_eq!(b, &s),
            (Err(b), Err(s)) => assert_eq!(b.to_string(), s.to_string()),
            (b, s) => panic!("mismatch: batch={b:?}, single={s:?}"),
        }
    }
}

#[test]
fn verify_local_ops_batches_pools_across_signers_chunks_and_preserves_precedence() {
    let v = verifier();
    assert!(v.verify_local_ops_batches(&[]).is_empty());

    let make_chain = |signer: &KeyPair, count: usize| -> Vec<SignedRecord<LocalOperationRecord>> {
        let mut ops = Vec::with_capacity(count);
        let mut prev = ALG.zero();
        for n in 0..count {
            let rec = LocalOperationRecord {
                operation_type: 1,
                repository: b"acme/widgets".to_vec(),
                signer: signer.key_id(),
                delegation: None,
                agent_run: None,
                previous: prev,
                inputs: vec![],
                outputs: vec![],
                client_time: n as u64,
            };
            let s = signed(&rec, signer);
            prev = ALG.digest(&s.payload);
            ops.push(s);
        }
        ops
    };

    // 1. 32 signers x 3 ops each (96 ops pooled across signers) all verify.
    let signers: Vec<KeyPair> = (0..32).map(|_| key()).collect();
    let chains: Vec<Vec<SignedRecord<LocalOperationRecord>>> =
        signers.iter().map(|s| make_chain(s, 3)).collect();
    let batches: Vec<(&[SignedRecord<LocalOperationRecord>], &PublicKey)> = chains
        .iter()
        .zip(&signers)
        .map(|(ops, s)| (ops.as_slice(), s.public()))
        .collect();
    let results = v.verify_local_ops_batches(&batches);
    assert_eq!(results.len(), 32);
    assert!(results.iter().all(Result::is_ok));

    // 2. Chunking across VERIFY_BATCH_SIZE (128): 50 signers x 3 ops = 150 ops,
    // with one failure in chunk 1 (signer 5, op 2) and one in chunk 2 (signer 45, op 1).
    let chunk_signers: Vec<KeyPair> = (0..50).map(|_| key()).collect();
    let mut chunk_chains: Vec<Vec<SignedRecord<LocalOperationRecord>>> =
        chunk_signers.iter().map(|s| make_chain(s, 3)).collect();
    chunk_chains[5][2].signature = corrupt_sig(&chunk_chains[5][2].signature);
    chunk_chains[45][1].signature = corrupt_sig(&chunk_chains[45][1].signature);
    let chunk_batches: Vec<(&[SignedRecord<LocalOperationRecord>], &PublicKey)> = chunk_chains
        .iter()
        .zip(&chunk_signers)
        .map(|(ops, s)| (ops.as_slice(), s.public()))
        .collect();
    let chunk_results = v.verify_local_ops_batches(&chunk_batches);
    assert_eq!(chunk_results.len(), 50);
    for (idx, res) in chunk_results.iter().enumerate() {
        match idx {
            5 => assert!(matches!(res, Err((2, KernelError::Signature(_))))),
            45 => assert!(matches!(res, Err((1, KernelError::Signature(_))))),
            _ => assert!(res.is_ok(), "unexpected failure at signer {idx}: {res:?}"),
        }
    }

    // 3. Error precedence and shared signer key caching across batches.
    let shared_signer = key();
    let valid_a = make_chain(&shared_signer, 3);

    // Signer B: op 1 has bad signature AND op 2 has BrokenChain -> Signature at 1 wins.
    let signer_b = key();
    let mut chain_b = make_chain(&signer_b, 3);
    chain_b[1].signature = corrupt_sig(&chain_b[1].signature);
    let broken_op2 = signed(
        &LocalOperationRecord {
            operation_type: 1,
            repository: b"acme/widgets".to_vec(),
            signer: signer_b.key_id(),
            delegation: None,
            agent_run: None,
            previous: vec![0xEE; 48],
            inputs: vec![],
            outputs: vec![],
            client_time: 2,
        },
        &signer_b,
    );
    chain_b[2] = broken_op2;

    // Signer C: op 1 has BrokenChain AND op 2 has bad signature -> BrokenChain at 1 wins.
    let signer_c = key();
    let mut chain_c = make_chain(&signer_c, 3);
    let broken_c1 = signed(
        &LocalOperationRecord {
            operation_type: 1,
            repository: b"acme/widgets".to_vec(),
            signer: signer_c.key_id(),
            delegation: None,
            agent_run: None,
            previous: vec![0xDD; 48],
            inputs: vec![],
            outputs: vec![],
            client_time: 1,
        },
        &signer_c,
    );
    chain_c[1] = broken_c1;
    chain_c[2].signature = corrupt_sig(&chain_c[2].signature);

    // Signer D: wrong key passed for verification -> KeyIdMismatch at 0.
    let signer_d = key();
    let other_key = key();
    let chain_d = make_chain(&signer_d, 2);

    // Signer E: op 1 signed under Strict profile -> ProfileMismatch at 1.
    let strict_signer = KeyPair::generate(Profile::Strict).unwrap();
    let strict_op0 = SignedRecord::sign(
        &LocalOperationRecord {
            operation_type: 1,
            repository: b"acme/widgets".to_vec(),
            signer: strict_signer.key_id(),
            delegation: None,
            agent_run: None,
            previous: ALG.zero(),
            inputs: vec![],
            outputs: vec![],
            client_time: 0,
        },
        &strict_signer,
        Profile::Strict,
    )
    .unwrap();
    let chain_e = vec![strict_op0];

    let empty_chain: Vec<SignedRecord<LocalOperationRecord>> = Vec::new();
    let shared_again = make_chain(&shared_signer, 2);

    let mixed_batches: Vec<(&[SignedRecord<LocalOperationRecord>], &PublicKey)> = vec![
        (valid_a.as_slice(), shared_signer.public()),
        (chain_b.as_slice(), signer_b.public()),
        (chain_c.as_slice(), signer_c.public()),
        (chain_d.as_slice(), other_key.public()),
        (chain_e.as_slice(), strict_signer.public()),
        (empty_chain.as_slice(), shared_signer.public()),
        (shared_again.as_slice(), shared_signer.public()),
    ];

    let mixed_results = v.verify_local_ops_batches(&mixed_batches);
    assert!(mixed_results[0].is_ok());
    assert!(matches!(
        mixed_results[1],
        Err((1, KernelError::Signature(_)))
    ));
    assert!(matches!(
        mixed_results[2],
        Err((1, KernelError::BrokenChain { position: 1 }))
    ));
    assert!(matches!(
        mixed_results[3],
        Err((0, KernelError::Signature(SigError::KeyIdMismatch)))
    ));
    assert!(matches!(
        mixed_results[4],
        Err((0, KernelError::ProfileMismatch { .. }))
    ));
    assert!(mixed_results[5].is_ok());
    assert!(mixed_results[6].is_ok());

    // Confirm every batch matches verify_local_ops and verify_local_ops_batches_decoded.
    let decoded_payloads: Vec<Vec<pqvcs_kernel::record::Payload<LocalOperationRecord>>> =
        mixed_batches
            .iter()
            .map(|(ops, _)| ops.iter().map(|op| op.decode_payload().unwrap()).collect())
            .collect();
    let borrowed_vecs: Vec<Vec<BorrowedLocalOp<'_>>> = mixed_batches
        .iter()
        .zip(&decoded_payloads)
        .map(|((ops, _), payloads)| {
            ops.iter()
                .zip(payloads)
                .map(|(signed, payload)| BorrowedLocalOp {
                    signed,
                    header: &payload.header,
                    record: &payload.record,
                })
                .collect()
        })
        .collect();
    let decoded_batches: Vec<(&[BorrowedLocalOp<'_>], &PublicKey)> = borrowed_vecs
        .iter()
        .zip(&mixed_batches)
        .map(|(borrowed, (_, pk))| (borrowed.as_slice(), *pk))
        .collect();
    let decoded_results = v.verify_local_ops_batches_decoded(&decoded_batches);
    assert_eq!(decoded_results.len(), mixed_results.len());

    for (((ops, pk), batch_res), (decoded_res, borrowed)) in mixed_batches
        .iter()
        .zip(mixed_results.iter())
        .zip(decoded_results.iter().zip(borrowed_vecs.iter()))
    {
        let single_res = v.verify_local_ops(ops, pk);
        let single_decoded = v.verify_local_ops_decoded(borrowed, pk);
        match (batch_res, single_res) {
            (Ok(()), Ok(())) => {}
            (Err((_, b)), Err(s)) => assert_eq!(b.to_string(), s.to_string()),
            (b, s) => panic!("mismatch: batch={b:?}, single={s:?}"),
        }
        match (batch_res, decoded_res) {
            (Ok(()), Ok(())) => {}
            (Err((bp, be)), Err((dp, de))) => {
                assert_eq!(bp, dp);
                assert_eq!(be.to_string(), de.to_string());
            }
            (b, d) => panic!("mismatch: batch={b:?}, decoded={d:?}"),
        }
        match (decoded_res, single_decoded) {
            (Ok(()), Ok(())) => {}
            (Err((_, de)), Err(se)) => assert_eq!(de.to_string(), se.to_string()),
            (d, s) => panic!("mismatch: decoded_batch={d:?}, single_decoded={s:?}"),
        }
    }
}
