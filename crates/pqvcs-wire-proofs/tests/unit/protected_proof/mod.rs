mod cases;

use std::collections::{BTreeMap, BTreeSet};
use std::path::PathBuf;

use aws_lc_rs::signature::{Ed25519KeyPair, KeyPair as _, PqdsaKeyPair, ML_DSA_87_SIGNING};
use serde_json::Value;

use pqvcs_wire::config::{Profile, ProfileSet};
use pqvcs_wire::hosted_witness::{
    HostedWitnessReceipt, HostedWitnessRequest, WitnessPolicyPin, WitnessPublicationPin,
    WitnessRosterPin,
};
use pqvcs_wire::rec_codec::{put_b, put_u64, Ctx, HashAlg, Reader, SignedHeader, TypedId};
use pqvcs_wire::roster_transition::{RosterTransition, SignedTransitionPackage};
use pqvcs_wire::sha384;
use pqvcs_wire::signer_roster::{Operator, Roster};
use pqvcs_wire::wire::ALG_STRICT;
use pqvcs_wire_proofs::change_proof::{
    canonical_policy_digest, decode as decode_pcc, encode as encode_pcc, evaluate_at_with_objects,
    evaluate_at_with_objects_and_witness, projected_envelope_digest, ProofVerdict, ProofVersion,
    RefusalCode,
};
use pqvcs_wire_proofs::protected_proof::{
    component_key_id, decode_policy_release_facts, parse_publication_note, replay_witness_evidence,
    verify_witness_evidence, AwsLcWitnessVerifiers, EvidenceEntry, EvidenceKind, PinnedNoteKey,
    PinnedSigningKey, ProtectedEvidenceError, WitnessEvidenceDescriptor, WitnessTrustAnchors,
    STRICT_WITNESS_TAG, WITNESS_EVIDENCE_TAG,
};

const POLICY_RELEASE_TAG: &[u8] = b"pqvcs/hosted-policy-release/v2\0";
const ML_DSA_87_SIGNATURE_LEN: usize = 4_627;

fn from_hex(hex: &str) -> Vec<u8> {
    let bytes = hex.as_bytes();
    assert_eq!(bytes.len() % 2, 0, "even hex length");
    (0..bytes.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(std::str::from_utf8(&bytes[i..i + 2]).unwrap(), 16).unwrap())
        .collect()
}

fn base64_encode(input: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
    for chunk in input.chunks(3) {
        let b0 = chunk[0];
        let b1 = *chunk.get(1).unwrap_or(&0);
        let b2 = *chunk.get(2).unwrap_or(&0);
        out.push(TABLE[(b0 >> 2) as usize] as char);
        out.push(TABLE[(((b0 & 0x03) << 4) | (b1 >> 4)) as usize] as char);
        if chunk.len() > 1 {
            out.push(TABLE[(((b1 & 0x0f) << 2) | (b2 >> 6)) as usize] as char);
        } else {
            out.push('=');
        }
        if chunk.len() > 2 {
            out.push(TABLE[(b2 & 0x3f) as usize] as char);
        } else {
            out.push('=');
        }
    }
    out
}

fn sign_mldsa(pair: &PqdsaKeyPair, payload: &[u8]) -> Vec<u8> {
    let mut sig = vec![0u8; ML_DSA_87_SIGNATURE_LEN];
    pair.sign(payload, &mut sig).expect("mldsa sign");
    sig
}

fn encode_typed_pk_strict(pk: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    put_b(&mut out, ALG_STRICT).expect("alg");
    put_b(&mut out, pk).expect("pk");
    out
}

fn c2sp_key_hash_ed25519(name: &str, pk: &[u8]) -> [u8; 4] {
    let mut h = aws_lc_rs::digest::Context::new(&aws_lc_rs::digest::SHA256);
    h.update(name.as_bytes());
    h.update(b"\n");
    h.update(&[0x01]);
    h.update(pk);
    let d = h.finish();
    let mut out = [0u8; 4];
    out.copy_from_slice(&d.as_ref()[..4]);
    out
}

fn sign_c2sp_note(
    origin: &str,
    tree_size: u64,
    tree_root: &[u8; 32],
    publisher_name: &str,
    publisher_key: &Ed25519KeyPair,
    witnesses: &[(&str, &Ed25519KeyPair)],
) -> Vec<u8> {
    let body = format!("{origin}\n{tree_size}\n{}\n", base64_encode(tree_root));
    let mut note = String::new();
    note.push_str(&body);
    note.push('\n');

    let pub_hash = c2sp_key_hash_ed25519(publisher_name, publisher_key.public_key().as_ref());
    let pub_sig = publisher_key.sign(body.as_bytes());
    let mut pub_payload = Vec::with_capacity(4 + pub_sig.as_ref().len());
    pub_payload.extend_from_slice(&pub_hash);
    pub_payload.extend_from_slice(pub_sig.as_ref());
    note.push_str(&format!(
        "\u{2014} {publisher_name} {}\n",
        base64_encode(&pub_payload)
    ));

    for (w_name, w_key) in witnesses {
        let w_hash = c2sp_key_hash_ed25519(w_name, w_key.public_key().as_ref());
        let w_sig = w_key.sign(body.as_bytes());
        let mut w_payload = Vec::with_capacity(4 + w_sig.as_ref().len());
        w_payload.extend_from_slice(&w_hash);
        w_payload.extend_from_slice(w_sig.as_ref());
        note.push_str(&format!(
            "\u{2014} {w_name} {}\n",
            base64_encode(&w_payload)
        ));
    }
    note.into_bytes()
}

#[allow(clippy::too_many_arguments)]
fn build_strict_item(
    origin: &str,
    domain: &[u8; 16],
    publication_log: &[u8; 16],
    tree_size: u64,
    strict_head: &TypedId,
    note_text: &[u8],
    operator_id: &[u8; 16],
    op_strict_pair: &PqdsaKeyPair,
    epoch: u64,
) -> Vec<u8> {
    let pub_bytes = op_strict_pair.public_key().as_ref();
    let key_id = component_key_id(ALG_STRICT, pub_bytes).expect("strict key id");
    let header = SignedHeader {
        profile: Profile::Strict,
        algorithm: ALG_STRICT.to_vec(),
        key_ids: vec![key_id],
        profile_offset: 0,
    };
    let note_digest = sha384(note_text);
    let mut payload = Vec::from(STRICT_WITNESS_TAG);
    header.encode(&mut payload).expect("header");
    put_b(&mut payload, operator_id).expect("operator");
    put_u64(&mut payload, epoch);
    put_b(&mut payload, domain).expect("domain");
    put_b(&mut payload, publication_log).expect("log");
    put_u64(&mut payload, 1);
    put_u64(&mut payload, tree_size);
    put_b(&mut payload, strict_head.alg.name()).expect("native root alg");
    put_b(&mut payload, &strict_head.digest).expect("native root digest");
    put_u64(&mut payload, tree_size);
    put_b(&mut payload, strict_head.alg.name()).expect("cut root alg");
    put_b(&mut payload, &strict_head.digest).expect("cut root digest");
    put_b(&mut payload, strict_head.alg.name()).expect("head alg");
    put_b(&mut payload, &strict_head.digest).expect("head digest");
    put_b(&mut payload, origin.as_bytes()).expect("origin");
    put_u64(&mut payload, tree_size);
    put_b(&mut payload, &note_digest).expect("note digest");

    let sig = sign_mldsa(op_strict_pair, &payload);
    let mut pkg = Vec::new();
    put_b(&mut pkg, &payload).expect("payload");
    put_b(&mut pkg, ALG_STRICT).expect("alg");
    put_b(&mut pkg, &sig).expect("sig");
    pkg
}

fn encode_signed_transition_package(
    payload: &[u8],
    sig_alg: &[u8],
    sig: &[u8],
    authority_evidence: &[u8],
    policy_commit_evidence: &[u8],
) -> Vec<u8> {
    let mut out = Vec::new();
    put_b(&mut out, payload).expect("payload");
    put_b(&mut out, sig_alg).expect("alg");
    put_b(&mut out, sig).expect("sig");
    put_b(&mut out, authority_evidence).expect("authority");
    put_b(&mut out, policy_commit_evidence).expect("policy commit");
    out
}

struct OperatorKeys {
    id: [u8; 16],
    note_name: String,
    note_key: Ed25519KeyPair,
    strict_key: PqdsaKeyPair,
    monitor_key: PqdsaKeyPair,
}

struct SignedEpochFixture {
    anchors: WitnessTrustAnchors,
    descriptors: Vec<WitnessEvidenceDescriptor>,
    objects: BTreeMap<Vec<u8>, Vec<u8>>,
    publisher_note_name: String,
    publisher_note_key: Ed25519KeyPair,
    operators: Vec<OperatorKeys>,
}

fn build_signed_fixture(strict_profile: bool) -> SignedEpochFixture {
    let policy_key = PqdsaKeyPair::generate(&ML_DSA_87_SIGNING).expect("policy key");
    let policy_pk = policy_key.public_key().as_ref().to_vec();
    let policy_pinned =
        PinnedSigningKey::new(ALG_STRICT.to_vec(), policy_pk).expect("pinned policy key");
    let policy_key_ids = policy_pinned.component_key_ids.clone();

    let publisher_note_key =
        Ed25519KeyPair::from_seed_unchecked(&[0x11; 32]).expect("publisher note key");
    let publisher_note_name = "log.example.test".to_string();
    let mut note_keys = BTreeMap::new();
    note_keys.insert(
        publisher_note_name.as_bytes().to_vec(),
        PinnedNoteKey::ed25519(publisher_note_key.public_key().as_ref().to_vec())
            .expect("pinned publisher note key"),
    );

    let mut epoch_operators: Vec<Vec<OperatorKeys>> = Vec::new();
    for epoch in 0..3u8 {
        let mut ops = Vec::new();
        for idx in 0..3u8 {
            let mut id = [0u8; 16];
            id[0] = idx + 1;
            id[15] = 0xa0 + idx;
            let seed_byte = 0x20 + epoch * 16 + idx;
            let note_key =
                Ed25519KeyPair::from_seed_unchecked(&[seed_byte; 32]).expect("op note key");
            let strict_key = PqdsaKeyPair::generate(&ML_DSA_87_SIGNING).expect("op strict key");
            let monitor_key = PqdsaKeyPair::generate(&ML_DSA_87_SIGNING).expect("op monitor key");
            let note_name = format!("witness-{idx}-e{epoch}.example.test");
            note_keys.insert(
                note_name.as_bytes().to_vec(),
                PinnedNoteKey::ed25519(note_key.public_key().as_ref().to_vec())
                    .expect("pinned op note key"),
            );
            ops.push(OperatorKeys {
                id,
                note_name,
                note_key,
                strict_key,
                monitor_key,
            });
        }
        epoch_operators.push(ops);
    }

    let domain = [0x01u8; 16];
    let journal = [0x02u8; 16];
    let repo = [0x03u8; 16];
    let target_log = [0x04u8; 16];
    let team = [0x05u8; 16];
    let target = b"refs/heads/main".to_vec();
    let publication_log = target_log;
    let origin = "example.test/log";
    let policy_id = sha384(b"test-policy-id");

    let make_roster = |epoch: u64, ops: &[&OperatorKeys]| -> Roster {
        let mut roster_ops: Vec<Operator> = ops
            .iter()
            .map(|op| Operator {
                id: op.id,
                note_keys: vec![op.note_name.as_bytes().to_vec()],
                strict_pk: Some(encode_typed_pk_strict(op.strict_key.public_key().as_ref())),
                monitor_pk: encode_typed_pk_strict(op.monitor_key.public_key().as_ref()),
            })
            .collect();
        roster_ops.sort_by_key(|o| o.id);
        Roster {
            log: publication_log,
            origin: origin.as_bytes().to_vec(),
            epoch,
            f: 0,
            q: 2,
            operators: roster_ops,
        }
    };

    let make_policy_release = |epoch: u64,
                               prev_policy: [u8; 48],
                               roster_digest: [u8; 48],
                               transition_id: [u8; 48],
                               cut_tree_size: u64|
     -> (Vec<u8>, [u8; 48]) {
        let policy_bytes = format!("policy-body-epoch-{epoch}").into_bytes();
        let policy_digest = canonical_policy_digest(&policy_bytes);
        let header = SignedHeader {
            profile: Profile::Strict,
            algorithm: ALG_STRICT.to_vec(),
            key_ids: policy_key_ids.clone(),
            profile_offset: 0,
        };
        let mut payload = Vec::from(POLICY_RELEASE_TAG);
        header.encode(&mut payload).expect("header");
        put_b(&mut payload, &domain).expect("domain");
        put_b(&mut payload, &journal).expect("journal");
        put_b(&mut payload, &repo).expect("repo");
        put_b(&mut payload, &target_log).expect("target_log");
        put_u64(&mut payload, epoch);
        put_b(&mut payload, &team).expect("team");
        put_b(&mut payload, &target).expect("target");
        put_b(&mut payload, &policy_id).expect("policy_id");
        put_b(&mut payload, &policy_digest).expect("policy_digest");
        put_u64(&mut payload, epoch);
        put_u64(&mut payload, epoch + 1);
        put_b(&mut payload, &prev_policy).expect("prev_policy");
        put_b(&mut payload, &policy_bytes).expect("policy_bytes");
        put_b(&mut payload, &transition_id).expect("transition_id");
        put_b(&mut payload, &roster_digest).expect("roster_digest");
        put_u64(&mut payload, cut_tree_size);

        let sig = sign_mldsa(&policy_key, &payload);
        let mut pkg = Vec::new();
        put_b(&mut pkg, &payload).expect("payload");
        put_b(&mut pkg, ALG_STRICT).expect("alg");
        put_b(&mut pkg, &sig).expect("sig");
        (pkg, policy_digest)
    };

    let anchor_bytes = b"pqvcs/test-anchor/v1\0pinned-root".to_vec();
    let anchor_digest = sha384(&anchor_bytes);
    let git_mapping_bytes = b"pqvcs/test-git-mapping/v1\0main".to_vec();
    let git_mapping_digest = sha384(&git_mapping_bytes);
    let live_check_bytes = b"pqvcs/test-live-check/v1\0ok".to_vec();
    let live_check_digest = sha384(&live_check_bytes);

    let mut objects = BTreeMap::new();
    objects.insert(anchor_digest.to_vec(), anchor_bytes);
    objects.insert(git_mapping_digest.to_vec(), git_mapping_bytes);
    objects.insert(live_check_digest.to_vec(), live_check_bytes);

    let mut rosters_bytes: Vec<Vec<u8>> = Vec::new();
    let mut policies_bytes: Vec<Vec<u8>> = Vec::new();
    let mut policy_digests: Vec<[u8; 48]> = Vec::new();
    let mut transition_ids: Vec<[u8; 48]> = Vec::new();
    let mut transitions_bytes: Vec<Vec<u8>> = Vec::new();
    let mut receipts_bytes: Vec<Vec<u8>> = Vec::new();
    let mut tree_roots: Vec<[u8; 32]> = Vec::new();
    let mut descriptors = Vec::new();

    for epoch in 0..3u64 {
        let ops: Vec<&OperatorKeys> = epoch_operators[epoch as usize].iter().collect();
        let roster = make_roster(epoch, &ops);
        let roster_bytes = roster.encode().expect("encode roster");
        let roster_digest = sha384(&roster_bytes);
        objects.insert(roster_digest.to_vec(), roster_bytes.clone());

        let (policy_bytes, policy_digest, transition_id) = if epoch == 0 {
            let (pol, pol_digest) = make_policy_release(0, [0u8; 48], roster_digest, [0u8; 48], 0);
            (pol, pol_digest, [0u8; 48])
        } else {
            let prev_idx = (epoch - 1) as usize;
            let prev_roster_digest = sha384(&rosters_bytes[prev_idx]);
            let prev_receipt_bytes = &receipts_bytes[prev_idx];
            let prev_receipt_digest = sha384(prev_receipt_bytes);
            let prev_policy_digest = policy_digests[prev_idx];
            let prev_transition_id = transition_ids[prev_idx];
            let cut_size = epoch * 10;
            let last_old_root = TypedId {
                alg: HashAlg::Sha384,
                digest: sha384(&tree_roots[prev_idx]).to_vec(),
            };
            let transition = RosterTransition {
                header: SignedHeader {
                    profile: Profile::Strict,
                    algorithm: ALG_STRICT.to_vec(),
                    key_ids: policy_key_ids.clone(),
                    profile_offset: 0,
                },
                ctx: Ctx {
                    domain,
                    journal,
                    repo: Some(repo),
                    target_log,
                    policy_epoch: epoch,
                },
                team,
                target: target.clone(),
                publication_log,
                origin: origin.as_bytes().to_vec(),
                prior_policy_digest: prev_policy_digest,
                from_epoch: epoch - 1,
                from_roster: prev_roster_digest,
                previous_transition: prev_transition_id,
                to_epoch: epoch,
                to_roster: roster_digest,
                next_roster_bytes: roster_bytes.clone(),
                last_old_size: cut_size,
                last_old_root,
                last_old_receipt: prev_receipt_digest,
            };
            let payload = transition.encode().expect("encode transition");
            let tid = RosterTransition::transition_id(&payload);
            let (next_pol_bytes, next_pol_digest) =
                make_policy_release(epoch, prev_policy_digest, roster_digest, tid, cut_size);
            let sig = sign_mldsa(&policy_key, &payload);
            let signed_bytes = encode_signed_transition_package(
                &payload,
                ALG_STRICT,
                &sig,
                prev_receipt_bytes,
                &next_pol_bytes,
            );
            objects.insert(sha384(&signed_bytes).to_vec(), signed_bytes.clone());
            transitions_bytes.push(signed_bytes);
            (next_pol_bytes, next_pol_digest, tid)
        };

        let policy_pkg_digest = sha384(&policy_bytes);
        objects.insert(policy_pkg_digest.to_vec(), policy_bytes.clone());

        let tree_size = (epoch + 1) * 10;
        let tree_root_full = sha384(format!("tree-root-epoch-{epoch}").as_bytes());
        let mut tree_root = [0u8; 32];
        tree_root.copy_from_slice(&tree_root_full[..32]);
        tree_roots.push(tree_root);

        let strict_head = TypedId {
            alg: HashAlg::Sha384,
            digest: sha384(format!("strict-head-epoch-{epoch}").as_bytes()).to_vec(),
        };

        let witness_signers: Vec<(&str, &Ed25519KeyPair)> = ops
            .iter()
            .take(2)
            .map(|op| (op.note_name.as_str(), &op.note_key))
            .collect();
        let signed_note = sign_c2sp_note(
            origin,
            tree_size,
            &tree_root,
            &publisher_note_name,
            &publisher_note_key,
            &witness_signers,
        );
        let parsed_note = parse_publication_note(&signed_note).expect("parse signed note");
        let strict_items: Vec<Vec<u8>> = if strict_profile {
            ops.iter()
                .take(2)
                .map(|op| {
                    build_strict_item(
                        origin,
                        &domain,
                        &publication_log,
                        tree_size,
                        &strict_head,
                        &parsed_note.note_text,
                        &op.id,
                        &op.strict_key,
                        epoch,
                    )
                })
                .collect()
        } else {
            Vec::new()
        };
        for item in &strict_items {
            objects.insert(sha384(item).to_vec(), item.clone());
        }
        let checkpoint_bytes = signed_note.clone();
        let checkpoint_digest = sha384(&checkpoint_bytes);
        objects.insert(checkpoint_digest.to_vec(), checkpoint_bytes);

        let request = HostedWitnessRequest {
            request_id: format!("req-epoch-{epoch}").into_bytes(),
            policy: WitnessPolicyPin {
                policy_id,
                digest: policy_digest,
                epoch,
                version: epoch + 1,
            },
            roster: WitnessRosterPin {
                digest: roster_digest,
                epoch,
                q: roster.q,
                f: roster.f,
                operators: roster.operators.iter().map(|o| o.id).collect(),
            },
            publication: WitnessPublicationPin {
                origin: origin.as_bytes().to_vec(),
                tree_size,
                tree_root: tree_root.to_vec(),
                strict_heads: if strict_profile {
                    vec![strict_head]
                } else {
                    Vec::new()
                },
            },
        };
        let request_bytes = request.encode_vec().expect("encode request");
        let request_digest = sha384(&request_bytes);
        objects.insert(request_digest.to_vec(), request_bytes);

        let receipt = HostedWitnessReceipt {
            request_digest,
            policy: request.policy.clone(),
            roster: request.roster.clone(),
            publication: request.publication.clone(),
            signed_note,
            operators: ops.iter().take(2).map(|op| op.id).collect::<BTreeSet<_>>(),
            strict_items: strict_items.clone(),
            chain_link_evidence: receipts_bytes.clone(),
            receipt_digest: [0u8; 48],
        }
        .seal()
        .expect("seal receipt");
        let receipt_bytes = receipt.encode_vec().expect("encode receipt");
        let receipt_digest = sha384(&receipt_bytes);
        objects.insert(receipt_digest.to_vec(), receipt_bytes.clone());

        rosters_bytes.push(roster_bytes);
        policies_bytes.push(policy_bytes);
        policy_digests.push(policy_digest);
        transition_ids.push(transition_id);
        receipts_bytes.push(receipt_bytes);

        let mut entries = Vec::new();
        entries.push(EvidenceEntry {
            kind: EvidenceKind::Anchor,
            index: 0,
            content_id: anchor_digest,
            inline: Vec::new(),
        });
        for (i, pol) in policies_bytes.iter().enumerate() {
            entries.push(EvidenceEntry {
                kind: EvidenceKind::PolicyChain,
                index: i as u64,
                content_id: sha384(pol),
                inline: Vec::new(),
            });
        }
        for (i, r) in rosters_bytes.iter().enumerate() {
            entries.push(EvidenceEntry {
                kind: EvidenceKind::Roster,
                index: i as u64,
                content_id: sha384(r),
                inline: Vec::new(),
            });
        }
        for (i, t) in transitions_bytes.iter().enumerate() {
            entries.push(EvidenceEntry {
                kind: EvidenceKind::Transition,
                index: i as u64,
                content_id: sha384(t),
                inline: Vec::new(),
            });
        }
        entries.push(EvidenceEntry {
            kind: EvidenceKind::Request,
            index: 0,
            content_id: request_digest,
            inline: Vec::new(),
        });
        entries.push(EvidenceEntry {
            kind: EvidenceKind::Receipt,
            index: 0,
            content_id: receipt_digest,
            inline: Vec::new(),
        });
        entries.push(EvidenceEntry {
            kind: EvidenceKind::Checkpoint,
            index: 0,
            content_id: checkpoint_digest,
            inline: Vec::new(),
        });
        for (i, item) in strict_items.iter().enumerate() {
            entries.push(EvidenceEntry {
                kind: EvidenceKind::StrictItem,
                index: i as u64,
                content_id: sha384(item),
                inline: Vec::new(),
            });
        }
        entries.push(EvidenceEntry {
            kind: EvidenceKind::GitMapping,
            index: 0,
            content_id: git_mapping_digest,
            inline: Vec::new(),
        });
        entries.push(EvidenceEntry {
            kind: EvidenceKind::LiveCheck,
            index: 0,
            content_id: live_check_digest,
            inline: Vec::new(),
        });
        for (i, link) in receipts_bytes.iter().take(epoch as usize).enumerate() {
            entries.push(EvidenceEntry {
                kind: EvidenceKind::ChainLink,
                index: i as u64,
                content_id: sha384(link),
                inline: Vec::new(),
            });
        }
        entries.sort_by_key(|e| (e.kind.as_u64(), e.index));

        descriptors.push(WitnessEvidenceDescriptor {
            epoch,
            roster_digest,
            transition_id,
            policy_digest,
            request_digest,
            receipt_digest,
            entries,
        });
    }

    let genesis_roster_digest = sha384(&rosters_bytes[0]);
    let anchors = WitnessTrustAnchors {
        genesis_roster_digest,
        anchor_digest,
        profiles: if strict_profile {
            ProfileSet::singleton(Profile::Strict)
        } else {
            ProfileSet::all()
        },
        policy_publisher_keys: vec![policy_pinned],
        witness_publisher_note_key: publisher_note_name.as_bytes().to_vec(),
        note_keys,
    };

    SignedEpochFixture {
        anchors,
        descriptors,
        objects,
        publisher_note_name,
        publisher_note_key,
        operators: epoch_operators.remove(0),
    }
}

type Corpus = (BTreeMap<String, Vec<u8>>, BTreeMap<Vec<u8>, Vec<u8>>);

fn load_corpus() -> Corpus {
    let path =
        PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../docs/m7/wire-vectors/manifest.json");
    let text = std::fs::read_to_string(&path).expect("read wire vector manifest");
    let parsed: Value = serde_json::from_str(&text).expect("parse manifest json");
    let raw_objects = parsed
        .get("objects")
        .and_then(Value::as_object)
        .expect("objects map");
    let mut by_name = BTreeMap::new();
    let mut by_id = BTreeMap::new();
    for (name, entry) in raw_objects {
        let hex = entry
            .get("bytesHex")
            .and_then(Value::as_str)
            .expect("bytesHex string");
        let bytes = from_hex(hex);
        by_id.insert(sha384(&bytes).to_vec(), bytes.clone());
        by_name.insert(name.clone(), bytes);
    }
    (by_name, by_id)
}

fn encode_descriptor(desc: &WitnessEvidenceDescriptor) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(WITNESS_EVIDENCE_TAG);
    out.extend_from_slice(&desc.epoch.to_be_bytes());
    for pin in [
        desc.roster_digest,
        desc.transition_id,
        desc.policy_digest,
        desc.request_digest,
        desc.receipt_digest,
    ] {
        out.extend_from_slice(&(48u32).to_be_bytes());
        out.extend_from_slice(&pin);
    }
    out.extend_from_slice(&(desc.entries.len() as u32).to_be_bytes());
    for entry in &desc.entries {
        out.extend_from_slice(&entry.kind.as_u64().to_be_bytes());
        out.extend_from_slice(&entry.index.to_be_bytes());
        out.extend_from_slice(&(48u32).to_be_bytes());
        out.extend_from_slice(&entry.content_id);
        out.extend_from_slice(&(entry.inline.len() as u32).to_be_bytes());
        out.extend_from_slice(&entry.inline);
    }
    out
}
