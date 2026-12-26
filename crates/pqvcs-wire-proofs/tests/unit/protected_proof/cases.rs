use super::*;

#[test]
fn witness_trust_anchors_encode_decode_roundtrip() {
    let fixture = build_signed_fixture(true);
    let encoded = fixture.anchors.encode().expect("encode trust anchors");
    let decoded = WitnessTrustAnchors::decode(&encoded).expect("decode trust anchors");
    assert_eq!(decoded, fixture.anchors);
    assert_eq!(decoded.encode().expect("reencode"), encoded);
}

#[test]
fn v2_signed_external_and_inline_replay_epochs_0_to_2() {
    for strict in [false, true] {
        let fixture = build_signed_fixture(strict);
        let verifier = AwsLcWitnessVerifiers::new(&fixture.anchors);
        let context = verifier.context();
        for (epoch, desc) in fixture.descriptors.iter().enumerate() {
            let replayed = replay_witness_evidence(desc, &fixture.objects, strict, &context)
                .expect("signed external replay");
            assert_eq!(replayed.epoch, epoch as u64);
            assert_eq!(replayed.counted_operators, 2);

            let mut inline_desc = desc.clone();
            for entry in &mut inline_desc.entries {
                entry.inline = fixture
                    .objects
                    .get(entry.content_id.as_slice())
                    .expect("object")
                    .clone();
            }
            assert!(inline_desc.required_external_objects().is_empty());
            let encoded = encode_descriptor(&inline_desc);
            let empty = BTreeMap::new();
            let inline_replayed = verify_witness_evidence(&encoded, &empty, strict, &context)
                .expect("signed inline replay");
            assert_eq!(inline_replayed, replayed);
        }
    }
}

#[test]
fn v2_missing_witness_trust_anchors_refuses_closed() {
    let (by_name, by_id) = load_corpus();
    for profile in ["strict", "composite"] {
        for epoch in 0..=2u64 {
            let name = format!("{profile}/change-proof-v2/epoch{epoch}");
            let bytes = by_name.get(&name).expect("corpus proof");
            let env = decode_pcc(bytes).expect("decode v2");
            assert_eq!(env.version, ProofVersion::V2);
            assert_eq!(encode_pcc(&env).expect("reencode v2"), *bytes);

            let verdict = evaluate_at_with_objects_and_witness(bytes, None, &by_id, None);
            match verdict {
                ProofVerdict::Refused(error) => {
                    assert_eq!(error.code, RefusalCode::PccWitnessMismatch, "{name}");
                    assert_eq!(
                        error.field, "publication.evidenceDescriptor.trustAnchors",
                        "{name}"
                    );
                }
                other => panic!("{name} expected PccWitnessMismatch refusal, got {other:?}"),
            }
        }
    }
}

#[test]
fn v2_corrupted_policy_signature_refuses() {
    let fixture = build_signed_fixture(true);
    let verifier = AwsLcWitnessVerifiers::new(&fixture.anchors);
    let context = verifier.context();
    let mut desc = fixture.descriptors[0].clone();
    let mut objects = fixture.objects.clone();

    let pol_entry = desc
        .entries
        .iter()
        .find(|e| e.kind == EvidenceKind::PolicyChain && e.index == 0)
        .unwrap();
    let pol_bytes = objects
        .get(pol_entry.content_id.as_slice())
        .unwrap()
        .clone();
    let mut tampered = pol_bytes;
    let last = tampered.len() - 1;
    tampered[last] ^= 0xff;
    let tampered_id = sha384(&tampered);
    objects.insert(tampered_id.to_vec(), tampered);
    for entry in &mut desc.entries {
        if entry.kind == EvidenceKind::PolicyChain && entry.index == 0 {
            entry.content_id = tampered_id;
        }
    }
    assert_eq!(
        replay_witness_evidence(&desc, &objects, true, &context),
        Err(ProtectedEvidenceError::InvalidSignature)
    );
}

#[test]
fn v2_corrupted_transition_signature_authority_and_policy_commit_refuse() {
    let fixture = build_signed_fixture(true);
    let verifier = AwsLcWitnessVerifiers::new(&fixture.anchors);
    let context = verifier.context();
    let base_desc = fixture.descriptors[1].clone();

    let trans_entry = base_desc
        .entries
        .iter()
        .find(|e| e.kind == EvidenceKind::Transition && e.index == 0)
        .unwrap();
    let signed = SignedTransitionPackage::decode(
        fixture
            .objects
            .get(trans_entry.content_id.as_slice())
            .unwrap(),
    )
    .unwrap();

    // 1. Corrupt transition outer signature.
    let mut bad_sig = signed.signature.clone();
    bad_sig[0] ^= 0xff;
    let bad_sig_bytes = encode_signed_transition_package(
        &signed.payload_bytes,
        &signed.signature_algorithm,
        &bad_sig,
        &signed.authority_evidence,
        &signed.policy_commit_evidence,
    );
    let bad_sig_id = sha384(&bad_sig_bytes);
    let mut objects1 = fixture.objects.clone();
    objects1.insert(bad_sig_id.to_vec(), bad_sig_bytes);
    let mut desc1 = base_desc.clone();
    for e in &mut desc1.entries {
        if e.kind == EvidenceKind::Transition && e.index == 0 {
            e.content_id = bad_sig_id;
        }
    }
    assert_eq!(
        replay_witness_evidence(&desc1, &objects1, true, &context),
        Err(ProtectedEvidenceError::InvalidSignature)
    );

    // 2. Valid signature over transition, but bogus authority_evidence.
    let bad_auth_bytes = encode_signed_transition_package(
        &signed.payload_bytes,
        &signed.signature_algorithm,
        &signed.signature,
        b"forged-authority-evidence",
        &signed.policy_commit_evidence,
    );
    let bad_auth_id = sha384(&bad_auth_bytes);
    let mut objects2 = fixture.objects.clone();
    objects2.insert(bad_auth_id.to_vec(), bad_auth_bytes);
    let mut desc2 = base_desc.clone();
    for e in &mut desc2.entries {
        if e.kind == EvidenceKind::Transition && e.index == 0 {
            e.content_id = bad_auth_id;
        }
    }
    assert_eq!(
        replay_witness_evidence(&desc2, &objects2, true, &context),
        Err(ProtectedEvidenceError::TransitionMismatch)
    );

    // 3. Valid signature over transition, but bogus policy_commit_evidence.
    let bad_pol_bytes = encode_signed_transition_package(
        &signed.payload_bytes,
        &signed.signature_algorithm,
        &signed.signature,
        &signed.authority_evidence,
        b"forged-policy-commit",
    );
    let bad_pol_id = sha384(&bad_pol_bytes);
    let mut objects3 = fixture.objects.clone();
    objects3.insert(bad_pol_id.to_vec(), bad_pol_bytes);
    let mut desc3 = base_desc;
    for e in &mut desc3.entries {
        if e.kind == EvidenceKind::Transition && e.index == 0 {
            e.content_id = bad_pol_id;
        }
    }
    assert_eq!(
        replay_witness_evidence(&desc3, &objects3, true, &context),
        Err(ProtectedEvidenceError::TransitionMismatch)
    );
}

#[test]
fn v2_unsigned_corrupted_and_under_quorum_signed_notes_refuse() {
    let fixture = build_signed_fixture(true);
    let verifier = AwsLcWitnessVerifiers::new(&fixture.anchors);
    let context = verifier.context();
    let base_desc = fixture.descriptors[0].clone();

    // 1. Unsigned / dummy signed_note on active receipt.
    let mut rcpt = HostedWitnessReceipt::decode_vec(
        fixture
            .objects
            .get(base_desc.receipt_digest.as_slice())
            .unwrap(),
    )
    .unwrap();
    rcpt.signed_note = b"FORGED-UNSIGNED-NOTE".to_vec();
    let bad_rcpt_bytes = rcpt.encode_vec().unwrap();
    let bad_rcpt_id = sha384(&bad_rcpt_bytes);
    let mut objects1 = fixture.objects.clone();
    objects1.insert(bad_rcpt_id.to_vec(), bad_rcpt_bytes);
    let mut desc1 = base_desc.clone();
    desc1.receipt_digest = bad_rcpt_id;
    for e in &mut desc1.entries {
        if e.kind == EvidenceKind::Receipt {
            e.content_id = bad_rcpt_id;
        }
    }
    assert_eq!(
        replay_witness_evidence(&desc1, &objects1, true, &context),
        Err(ProtectedEvidenceError::MalformedEvidence)
    );

    // 2. Under-quorum signed_note (only 1 witness signature when q=2).
    let mut rcpt2 = HostedWitnessReceipt::decode_vec(
        fixture
            .objects
            .get(base_desc.receipt_digest.as_slice())
            .unwrap(),
    )
    .unwrap();
    let origin_str = std::str::from_utf8(&rcpt2.publication.origin).unwrap();
    let root_arr: [u8; 32] = rcpt2.publication.tree_root.as_slice().try_into().unwrap();
    rcpt2.signed_note = sign_c2sp_note(
        origin_str,
        rcpt2.publication.tree_size,
        &root_arr,
        &fixture.publisher_note_name,
        &fixture.publisher_note_key,
        &[(
            fixture.operators[0].note_name.as_str(),
            &fixture.operators[0].note_key,
        )],
    );
    let bad_rcpt2_bytes = rcpt2.encode_vec().unwrap();
    let bad_rcpt2_id = sha384(&bad_rcpt2_bytes);
    let mut objects2 = fixture.objects.clone();
    objects2.insert(bad_rcpt2_id.to_vec(), bad_rcpt2_bytes);
    let mut desc2 = base_desc.clone();
    desc2.receipt_digest = bad_rcpt2_id;
    for e in &mut desc2.entries {
        if e.kind == EvidenceKind::Receipt {
            e.content_id = bad_rcpt2_id;
        }
    }
    assert_eq!(
        replay_witness_evidence(&desc2, &objects2, true, &context),
        Err(ProtectedEvidenceError::QuorumMismatch)
    );

    // 3. Corrupted Checkpoint object.
    let mut objects3 = fixture.objects.clone();
    let bad_cp = b"corrupted-checkpoint".to_vec();
    let bad_cp_id = sha384(&bad_cp);
    objects3.insert(bad_cp_id.to_vec(), bad_cp);
    let mut desc3 = base_desc;
    for e in &mut desc3.entries {
        if e.kind == EvidenceKind::Checkpoint {
            e.content_id = bad_cp_id;
        }
    }
    assert_eq!(
        replay_witness_evidence(&desc3, &objects3, true, &context),
        Err(ProtectedEvidenceError::MalformedEvidence)
    );
}

#[test]
fn v2_untrusted_genesis_roster_and_anchor_refuse() {
    let fixture = build_signed_fixture(true);
    let desc = &fixture.descriptors[0];

    let mut wrong_anchor = fixture.anchors.clone();
    wrong_anchor.anchor_digest[0] ^= 0xff;
    let verifier1 = AwsLcWitnessVerifiers::new(&wrong_anchor);
    assert_eq!(
        replay_witness_evidence(desc, &fixture.objects, true, &verifier1.context()),
        Err(ProtectedEvidenceError::UntrustedAnchor)
    );

    let mut wrong_genesis = fixture.anchors.clone();
    wrong_genesis.genesis_roster_digest[0] ^= 0xff;
    let verifier2 = AwsLcWitnessVerifiers::new(&wrong_genesis);
    assert_eq!(
        replay_witness_evidence(desc, &fixture.objects, true, &verifier2.context()),
        Err(ProtectedEvidenceError::UntrustedAnchor)
    );
}

#[test]
fn v2_corrupted_strict_item_refuses() {
    let fixture = build_signed_fixture(true);
    let verifier = AwsLcWitnessVerifiers::new(&fixture.anchors);
    let context = verifier.context();
    let base_desc = fixture.descriptors[0].clone();

    let mut rcpt = HostedWitnessReceipt::decode_vec(
        fixture
            .objects
            .get(base_desc.receipt_digest.as_slice())
            .unwrap(),
    )
    .unwrap();
    let mut bad_item = rcpt.strict_items[0].clone();
    let last = bad_item.len() - 1;
    bad_item[last] ^= 0xff;
    let bad_item_id = sha384(&bad_item);
    rcpt.strict_items[0] = bad_item.clone();
    let bad_rcpt_bytes = rcpt.encode_vec().unwrap();
    let bad_rcpt_id = sha384(&bad_rcpt_bytes);

    let mut objects = fixture.objects.clone();
    objects.insert(bad_item_id.to_vec(), bad_item);
    objects.insert(bad_rcpt_id.to_vec(), bad_rcpt_bytes);

    let mut desc = base_desc;
    desc.receipt_digest = bad_rcpt_id;
    for e in &mut desc.entries {
        if e.kind == EvidenceKind::Receipt {
            e.content_id = bad_rcpt_id;
        }
        if e.kind == EvidenceKind::StrictItem && e.index == 0 {
            e.content_id = bad_item_id;
        }
    }
    assert_eq!(
        replay_witness_evidence(&desc, &objects, true, &context),
        Err(ProtectedEvidenceError::InvalidSignature)
    );
}

#[test]
fn v2_missing_external_object_is_incomplete() {
    let (by_name, _) = load_corpus();
    let bytes = by_name
        .get("strict/change-proof-v2/epoch1")
        .expect("strict epoch1");
    let fixture = build_signed_fixture(true);
    let verifier = AwsLcWitnessVerifiers::new(&fixture.anchors);
    let context = verifier.context();
    let empty = BTreeMap::new();
    let verdict = evaluate_at_with_objects_and_witness(bytes, None, &empty, Some(&context));
    match verdict {
        ProofVerdict::Incomplete(incomplete) => {
            assert!(!incomplete.missing.is_empty());
        }
        other => panic!("expected Incomplete, got {other:?}"),
    }
}

#[test]
fn v2_negative_pcc_cases_refuse_cleanly() {
    let (by_name, by_id) = load_corpus();
    let cases = [
        "negative-object/pcc/publication-field13-list-shape",
        "negative-object/pcc/publication-v1-digest-domain",
        "negative-object/pcc/required-evidence-missing",
        "negative-object/pcc/stripped-required-flag",
    ];
    for name in cases {
        let bytes = by_name.get(name).expect(name);
        let verdict = evaluate_at_with_objects(bytes, None, &by_id);
        assert!(
            matches!(verdict, ProofVerdict::Refused(_)),
            "{name} expected Refused, got {verdict:?}"
        );
    }
    let stripped = by_name
        .get("negative-object/pcc/stripped-required-flag")
        .expect("stripped flag");
    match evaluate_at_with_objects(stripped, None, &by_id) {
        ProofVerdict::Refused(err) => {
            assert_eq!(err.code, RefusalCode::PccWitnessMismatch);
            assert_eq!(err.field, "publication.witnessRequirement.required");
        }
        other => panic!("expected PccWitnessMismatch, got {other:?}"),
    }
}

#[test]
fn v2_well_framed_mismatches_and_malformed_evidence_refuse() {
    let fixture = build_signed_fixture(true);
    let verifier = AwsLcWitnessVerifiers::new(&fixture.anchors);
    let context = verifier.context();
    let base_desc = fixture.descriptors[1].clone();

    let mut bad_policy = base_desc.clone();
    bad_policy.policy_digest[0] ^= 0xff;
    assert_eq!(
        replay_witness_evidence(&bad_policy, &fixture.objects, true, &context),
        Err(ProtectedEvidenceError::PolicyChainMismatch)
    );

    let mut bad_objects = fixture.objects.clone();
    let first_ext = base_desc
        .required_external_objects()
        .into_iter()
        .next()
        .expect("external object");
    let entry = bad_objects.get_mut(&first_ext).expect("present");
    entry[0] ^= 0x01;
    assert_eq!(
        replay_witness_evidence(&base_desc, &bad_objects, true, &context),
        Err(ProtectedEvidenceError::ObjectDigestMismatch)
    );

    let mut conflict = base_desc.clone();
    conflict.entries[0].inline = fixture
        .objects
        .get(conflict.entries[0].content_id.as_slice())
        .unwrap()
        .clone();
    conflict.entries[0].inline[0] ^= 0x01;
    assert_eq!(
        WitnessEvidenceDescriptor::decode(&encode_descriptor(&conflict)),
        Err(ProtectedEvidenceError::MalformedDescriptor)
    );

    assert_eq!(
        WitnessEvidenceDescriptor::decode(&encode_descriptor(&base_desc)[..10]),
        Err(ProtectedEvidenceError::MalformedDescriptor)
    );

    let mut no_strict = base_desc.clone();
    no_strict
        .entries
        .retain(|e| e.kind != EvidenceKind::StrictItem);
    assert_eq!(
        replay_witness_evidence(&no_strict, &fixture.objects, true, &context),
        Err(ProtectedEvidenceError::MissingEvidence)
    );
    assert!(replay_witness_evidence(&no_strict, &fixture.objects, false, &context).is_ok());

    // Missing pqvcs/ prefix on request/receipt/policy tags must be refused.
    let (by_name, _) = load_corpus();
    let req_bytes = by_name
        .get("strict/witness-request/epoch0")
        .expect("request epoch0");
    assert!(HostedWitnessRequest::decode_vec(&req_bytes[6..]).is_err());
    let rcpt_bytes = by_name
        .get("strict/witness-receipt/epoch0")
        .expect("receipt epoch0");
    assert!(HostedWitnessReceipt::decode_vec(&rcpt_bytes[6..]).is_err());
    let pol_bytes = by_name
        .get("strict/policy-release/epoch0")
        .expect("policy epoch0");
    let mut r = Reader::new(pol_bytes);
    let payload = r.b().unwrap().bytes.to_vec();
    let alg = r.b().unwrap().bytes.to_vec();
    let sig = r.b().unwrap().bytes.to_vec();
    let stripped_payload = &payload[6..];
    let mut stripped_pol = Vec::new();
    stripped_pol.extend_from_slice(&(stripped_payload.len() as u32).to_be_bytes());
    stripped_pol.extend_from_slice(stripped_payload);
    stripped_pol.extend_from_slice(&(alg.len() as u32).to_be_bytes());
    stripped_pol.extend_from_slice(&alg);
    stripped_pol.extend_from_slice(&(sig.len() as u32).to_be_bytes());
    stripped_pol.extend_from_slice(&sig);
    assert_eq!(
        decode_policy_release_facts(&stripped_pol),
        Err(ProtectedEvidenceError::MalformedEvidence)
    );

    // Epoch 2 receipt with wrong chain link list must refuse with WitnessMismatch.
    let mut epoch2_desc = fixture.descriptors[2].clone();
    let r0_entry = epoch2_desc
        .entries
        .iter()
        .find(|e| e.kind == EvidenceKind::ChainLink && e.index == 0)
        .unwrap();
    let r0 = fixture
        .objects
        .get(r0_entry.content_id.as_slice())
        .unwrap()
        .clone();
    let mut bad_chain_receipt = HostedWitnessReceipt::decode_vec(
        fixture
            .objects
            .get(epoch2_desc.receipt_digest.as_slice())
            .unwrap(),
    )
    .unwrap();
    bad_chain_receipt.chain_link_evidence = vec![r0];
    let bad_rcpt_bytes = bad_chain_receipt.encode_vec().unwrap();
    let bad_rcpt_id = sha384(&bad_rcpt_bytes);
    let mut bad_objects2 = fixture.objects.clone();
    bad_objects2.insert(bad_rcpt_id.to_vec(), bad_rcpt_bytes);
    epoch2_desc.receipt_digest = bad_rcpt_id;
    for entry in &mut epoch2_desc.entries {
        if entry.kind == EvidenceKind::Receipt {
            entry.content_id = bad_rcpt_id;
        }
    }
    assert_eq!(
        replay_witness_evidence(&epoch2_desc, &bad_objects2, true, &context),
        Err(ProtectedEvidenceError::WitnessMismatch)
    );
}

#[test]
fn v1_byte_stability_and_mixed_version_refusal() {
    let (by_name, _) = load_corpus();
    let v1_bytes = by_name.get("legacy/change-proof-v1").expect("legacy v1");
    let v1_env = decode_pcc(v1_bytes).expect("decode v1");
    assert_eq!(v1_env.version, ProofVersion::V1);
    assert_eq!(encode_pcc(&v1_env).expect("reencode v1"), *v1_bytes);
    assert_eq!(
        projected_envelope_digest(&v1_env).expect("v1 projected digest"),
        v1_env.transport_digest
    );

    let mut v1_as_v2 = b"pqvcs/change-proof/v2\0".to_vec();
    v1_as_v2.extend_from_slice(&v1_bytes[b"pqvcs/change-proof/v1\0".len()..]);
    assert!(decode_pcc(&v1_as_v2).is_err());

    let v2_bytes = by_name
        .get("strict/change-proof-v2/epoch1")
        .expect("strict epoch1");
    let mut v2_as_v1 = b"pqvcs/change-proof/v1\0".to_vec();
    v2_as_v1.extend_from_slice(&v2_bytes[b"pqvcs/change-proof/v2\0".len()..]);
    assert!(decode_pcc(&v2_as_v1).is_err());
}
