//! Task 4.3 proof and fork serving. Feature: m4-server-core, AT-18 / AT-C18,
//! requirements 4.6 / 14.3.

use aws_lc_rs::digest;
use pqvcs_server_core::checkpoint_v2::{self, CheckpointKind, CheckpointPin};
use pqvcs_server_core::envelope_v2::NativeHash;
use pqvcs_server_core::identity_replay::KeyIdDerivation;
use pqvcs_server_core::native_role_paths::NativeHeadSignatureVerifier;
use pqvcs_server_core::note_time::{parse_publication_note, NoteSignatureVerifier};
use pqvcs_server_core::publication_pair::{PublicationHead, PublicationPaths, PublicationPins};
use pqvcs_server_core::publication_roles::{
    PublicationLeafItem, PublicationProofBody, PublicationProofItem, PublicationProofRole,
};
use pqvcs_server_core::rec_codec::{HashAlg, TypedId};
use pqvcs_server_core::signer_roster::{Operator, Roster};
use pqvcs_server_core::storage::StorageFs;
use pqvcs_server_core::strict_heads::StrictWitnessSignatureVerifier;
use pqvcs_server_core::strict_witness::{self, StrictWitnessV1};
use pqvcs_server_core::witness_quorum::{WitnessQuorumPaths, WitnessQuorumPins};
use pqvcs_server_core::{
    CheckpointSignature, CheckpointSignatureSource, ObservedNoteComparison,
    PriorPublicationNotePin, Profile, ProfileSet, ProofServingEntitlement, ProofServingError,
    ProofServingServer, PublicationProofRequest, StoragePath,
};
use pqvcs_server_sim::SimFs;
use std::collections::BTreeSet;

use crate::common::{b, RingNativeHasher as Hasher};
const DOMAIN: [u8; 16] = [0xd0; 16];
const IDENTITY_LOG: [u8; 16] = [0x11; 16];
const JOURNAL_LOG: [u8; 16] = [0x33; 16];
const PUBLICATION_LOG: [u8; 16] = [0x77; 16];
const ORIGIN: &[u8] = b"authority.example/private-c2sp";
const FOREIGN_ORIGIN: &[u8] = b"authority.example/other-c2sp";
const DEFAULT_PROFILE: &[u8] = b"pqvcs-profile-default-v1";
const COMPOSITE_ALG: &[u8] = b"id-MLDSA87-ECDSA-P384-SHA512";
const ALG_STRICT: &[u8] = b"ML-DSA-87";
const SIGNATURE: &[u8] = b"ok:composite-signature";
const PUBLISHER: &[u8] = b"pub+zzzz";
const OP1: &[u8] = b"n1+aaaa";
const OP2: &[u8] = b"n2+bbbb";
const OP3: &[u8] = b"n3+cccc";

fn u64be(x: u64) -> Vec<u8> {
    x.to_be_bytes().to_vec()
}
fn d(x: [u8; 16]) -> Vec<u8> {
    b(&x)
}
fn k(fill: u8) -> Vec<u8> {
    b(&[fill; 48])
}
fn id(fill: u8) -> Vec<u8> {
    [b(b"sha384"), b(&[fill; 48])].concat()
}
fn sha256(bytes: &[u8]) -> Vec<u8> {
    digest::digest(&digest::SHA256, bytes).as_ref().to_vec()
}
fn sha384(bytes: &[u8]) -> Vec<u8> {
    digest::digest(&digest::SHA384, bytes).as_ref().to_vec()
}
fn sha384_array(bytes: &[u8]) -> [u8; 48] {
    let digest = digest::digest(&digest::SHA384, bytes);
    let mut out = [0u8; 48];
    out.copy_from_slice(digest.as_ref());
    out
}
fn leaf_hash(payload: &[u8]) -> Vec<u8> {
    sha256(&[[0u8].as_slice(), payload].concat())
}
fn node_hash(left: &[u8], right: &[u8]) -> Vec<u8> {
    sha256(&[[1u8].as_slice(), left, right].concat())
}
fn split_point(n: usize) -> usize {
    let mut k = 1usize;
    while k * 2 < n {
        k *= 2;
    }
    k
}
fn mth(leaves: &[Vec<u8>]) -> Vec<u8> {
    match leaves.len() {
        0 => sha256(&[]),
        1 => leaves.first().cloned().expect("one leaf"),
        n => {
            let k = split_point(n);
            node_hash(&mth(&leaves[..k]), &mth(&leaves[k..]))
        }
    }
}
fn base64_encode(bytes: &[u8]) -> Vec<u8> {
    const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = Vec::new();
    for chunk in bytes.chunks(3) {
        let b0 = u32::from(chunk[0]);
        let b1 = u32::from(chunk.get(1).copied().unwrap_or(0));
        let b2 = u32::from(chunk.get(2).copied().unwrap_or(0));
        let value = (b0 << 16) | (b1 << 8) | b2;
        out.push(ALPHABET[(value >> 18) as usize & 63]);
        out.push(ALPHABET[(value >> 12) as usize & 63]);
        out.push(if chunk.len() > 1 {
            ALPHABET[(value >> 6) as usize & 63]
        } else {
            b'='
        });
        out.push(if chunk.len() > 2 {
            ALPHABET[value as usize & 63]
        } else {
            b'='
        });
    }
    out
}
fn sh() -> Vec<u8> {
    [
        b(DEFAULT_PROFILE),
        b(COMPOSITE_ALG),
        (2u32).to_be_bytes().to_vec(),
        k(0xf5),
        k(0xae),
    ]
    .concat()
}
fn path(text: &str) -> StoragePath {
    StoragePath::parse(text.as_bytes()).expect("valid test path")
}

#[derive(Debug)]
struct Notes;
impl NoteSignatureVerifier for Notes {
    fn verify_note_signers(&self, _note_text: &[u8], _signed_note: &[u8]) -> Option<Vec<Vec<u8>>> {
        Some(vec![PUBLISHER.to_vec(), OP1.to_vec(), OP2.to_vec()])
    }
}

#[derive(Debug)]
struct SignatureSource;
impl CheckpointSignatureSource for SignatureSource {
    fn checkpoint_signature(
        &self,
        _checkpoint: &pqvcs_server_core::checkpoint_v2::CheckpointV2,
        _payload: &[u8],
    ) -> Option<CheckpointSignature> {
        Some(CheckpointSignature {
            algorithm: COMPOSITE_ALG.to_vec(),
            signature: SIGNATURE.to_vec(),
        })
    }
}

#[derive(Debug)]
struct StrictKeys;
impl KeyIdDerivation for StrictKeys {
    fn key_id(&self, algorithm: &[u8], public: &[u8]) -> Option<[u8; 48]> {
        (algorithm == ALG_STRICT).then(|| sha384_array(&[b(algorithm), b(public)].concat()))
    }
}

#[derive(Debug)]
struct StrictSignatures;
impl StrictWitnessSignatureVerifier for StrictSignatures {
    fn verify_strict_witness_signature(
        &self,
        _statement: &StrictWitnessV1,
        _payload: &[u8],
        algorithm: &[u8],
        signature: &[u8],
    ) -> Option<bool> {
        (algorithm == ALG_STRICT).then(|| signature.starts_with(b"ok"))
    }
}

#[derive(Debug)]
struct SignatureVerifier;
impl NativeHeadSignatureVerifier for SignatureVerifier {
    fn verify_checkpoint_signature(
        &self,
        _checkpoint: &pqvcs_server_core::checkpoint_v2::CheckpointV2,
        _payload: &[u8],
        algorithm: &[u8],
        signature: &[u8],
    ) -> Option<bool> {
        if algorithm != COMPOSITE_ALG {
            return None;
        }
        Some(signature == SIGNATURE)
    }
}

fn composite_pk(fill: u8) -> Vec<u8> {
    let public = [vec![fill; 2_592], vec![fill; 97]].concat();
    [b(COMPOSITE_ALG), b(&public)].concat()
}
fn operator(id: u8, note_key: &[u8]) -> Operator {
    Operator {
        id: [id; 16],
        note_keys: vec![note_key.to_vec()],
        strict_pk: None,
        monitor_pk: composite_pk(id),
    }
}
fn roster() -> Roster {
    Roster {
        log: PUBLICATION_LOG,
        origin: ORIGIN.to_vec(),
        epoch: 0,
        f: 0,
        q: 2,
        operators: vec![operator(1, OP1), operator(2, OP2), operator(3, OP3)],
    }
}
fn publication_pins() -> PublicationPins {
    PublicationPins {
        identity: CheckpointPin {
            domain: DOMAIN,
            log: IDENTITY_LOG,
            kind: CheckpointKind::Identity,
        },
        dependent: CheckpointPin {
            domain: DOMAIN,
            log: JOURNAL_LOG,
            kind: CheckpointKind::AuthorityJournal,
        },
        origin: ORIGIN.to_vec(),
        native: NativeHash::Sha384,
        profiles: ProfileSet::singleton(Profile::Default),
    }
}
fn quorum_pins() -> WitnessQuorumPins {
    WitnessQuorumPins {
        publication: publication_pins(),
        roster: roster(),
        publisher_note_key: PUBLISHER.to_vec(),
    }
}
fn publication_paths() -> PublicationPaths {
    PublicationPaths::new(
        path("pub/pair-state.bin"),
        path("pub/head.bin"),
        path("pub/leaves"),
    )
    .expect("distinct publication paths")
}
fn quorum_paths() -> WitnessQuorumPaths {
    WitnessQuorumPaths::new(
        path("pub/quorum-state.bin"),
        path("pub/notes"),
        path("pub/strict"),
    )
    .expect("distinct quorum paths")
}

#[allow(clippy::too_many_arguments)]
fn checkpoint_with_roots(
    log: [u8; 16],
    kind: u64,
    serial: u64,
    position: u64,
    anchor_hash: &[u8],
    time_ms: u64,
    cut_fill: u8,
    identity_fill: u8,
) -> Vec<u8> {
    [
        b"pqvcs/checkpoint/v2\0".to_vec(),
        sh(),
        d(DOMAIN),
        d(log),
        u64be(kind),
        b(DEFAULT_PROFILE),
        b(b"sha384"),
        k(0x20),
        u64be(0),
        u64be(if kind == 2 { 7 } else { 40 }),
        id(if kind == 2 { identity_fill } else { cut_fill }),
        u64be(40),
        id(cut_fill),
        u64be(7),
        id(identity_fill),
        u64be(serial),
        u64be(position),
        b(ORIGIN),
        u64be(if kind == 2 { 0 } else { position - 1 }),
        b(if kind == 2 { b"" } else { anchor_hash }),
        u64be(time_ms),
        u64be(time_ms.saturating_sub(10)),
    ]
    .concat()
}

#[allow(clippy::too_many_arguments)]
fn checkpoint(
    log: [u8; 16],
    kind: u64,
    serial: u64,
    position: u64,
    anchor_hash: &[u8],
    time_ms: u64,
) -> Vec<u8> {
    checkpoint_with_roots(
        log,
        kind,
        serial,
        position,
        anchor_hash,
        time_ms,
        0x31,
        0x32,
    )
}

fn payloads() -> Vec<Vec<u8>> {
    let p0 = checkpoint(IDENTITY_LOG, 2, 1, 0, b"", 1_000);
    let p1 = checkpoint(JOURNAL_LOG, 3, 1, 1, &sha384(&p0), 1_000);
    let p2 = checkpoint(IDENTITY_LOG, 2, 2, 2, b"", 2_000);
    let p3 = checkpoint(JOURNAL_LOG, 3, 2, 3, &sha384(&p2), 2_000);
    vec![p0, p1, p2, p3]
}

fn payloads_for_pairs(pairs: u64) -> Vec<Vec<u8>> {
    let mut out = Vec::new();
    for pair in 0..pairs {
        let position = pair.saturating_mul(2);
        let time = pair.saturating_add(1).saturating_mul(1_000);
        let serial = pair.saturating_add(1);
        let anchor = checkpoint(IDENTITY_LOG, 2, serial, position, b"", time);
        let dependent = checkpoint(
            JOURNAL_LOG,
            3,
            serial,
            position.saturating_add(1),
            &sha384(&anchor),
            time,
        );
        out.push(anchor);
        out.push(dependent);
    }
    out
}

fn signed_note(origin: &[u8], size: u64, root: &[u8]) -> Vec<u8> {
    let mut out = origin.to_vec();
    out.extend_from_slice(b"\n");
    out.extend_from_slice(size.to_string().as_bytes());
    out.extend_from_slice(b"\n");
    out.extend_from_slice(&base64_encode(root));
    out.extend_from_slice(
        b"\n\n\xE2\x80\x94 pub MTIzNA==\n\xE2\x80\x94 op1 MTIzNA==\n\xE2\x80\x94 op2 MTIzNA==\n",
    );
    out
}

struct Fixture {
    fs: SimFs,
    payloads: Vec<Vec<u8>>,
    leaf_hashes: Vec<Vec<u8>>,
    head: PublicationHead,
    note2: Vec<u8>,
    note4: Vec<u8>,
}

fn write_fixture(write_second_pair: bool) -> Fixture {
    let mut fs = SimFs::new();
    let pins = publication_pins();
    let paths = publication_paths();
    let qpaths = quorum_paths();
    let payloads = payloads();
    let leaf_hashes: Vec<Vec<u8>> = payloads.iter().map(|p| leaf_hash(p)).collect();
    for (position, payload) in payloads.iter().enumerate() {
        if !write_second_pair && position >= 2 {
            continue;
        }
        fs.create_exclusive(
            &paths.leaf_path(position as u64).expect("leaf path"),
            payload,
        )
        .expect("write leaf");
    }
    let root = mth(&leaf_hashes);
    let head = PublicationHead {
        tree_size: 4,
        tree_root: root.clone(),
        frontier: vec![root.clone()],
        anchor_position: 2,
        anchor_payload_id: TypedId {
            alg: HashAlg::Sha384,
            digest: sha384(&payloads[2]),
        },
        dependent_position: 3,
        dependent_payload_id: TypedId {
            alg: HashAlg::Sha384,
            digest: sha384(&payloads[3]),
        },
        identity_size: 7,
        identity_root: TypedId {
            alg: HashAlg::Sha384,
            digest: vec![0x32; 48],
        },
        cut_size: 40,
        cut_root: TypedId {
            alg: HashAlg::Sha384,
            digest: vec![0x31; 48],
        },
        heartbeat_serial: 2,
        checkpoint_ms: 2_000,
        covered_through_ms: 1_990,
    };
    let head_bytes = head.encode(&pins).expect("head encodes");
    fs.create_exclusive(paths.head(), &head_bytes)
        .expect("write head");
    let root2 = mth(&leaf_hashes[..2]);
    let note2 = signed_note(ORIGIN, 2, &root2);
    let note4 = signed_note(ORIGIN, 4, &root);
    fs.create_exclusive(&qpaths.note_path(2).expect("note2 path"), &note2)
        .expect("write note2");
    fs.create_exclusive(&qpaths.note_path(4).expect("note4 path"), &note4)
        .expect("write note4");
    Fixture {
        fs,
        payloads,
        leaf_hashes,
        head,
        note2,
        note4,
    }
}

fn server(fs: SimFs) -> ProofServingServer<SimFs> {
    ProofServingServer::new(fs, publication_paths(), quorum_paths(), quorum_pins())
        .expect("valid proof server")
}
fn request(entitlement: ProofServingEntitlement) -> PublicationProofRequest {
    PublicationProofRequest {
        entitlement,
        prior: None,
        additional_positions: BTreeSet::new(),
    }
}
fn serve<S: StorageFs>(
    server: &mut ProofServingServer<S>,
    request: &PublicationProofRequest,
) -> Result<pqvcs_server_core::PublicationProofResponse, ProofServingError> {
    server.serve_publication_proof(
        request,
        &Notes,
        &Hasher,
        &SignatureSource,
        &SignatureVerifier,
        &StrictKeys,
        &StrictSignatures,
    )
}

fn verify_inclusion(leaf: &[u8], index: u64, size: u64, proof: &[Vec<u8>], root: &[u8]) -> bool {
    let mut f = index;
    let mut s = size.saturating_sub(1);
    let mut r = leaf.to_vec();
    for p in proof {
        if s == 0 {
            return false;
        }
        if f % 2 == 1 || f == s {
            r = node_hash(p, &r);
            while f.is_multiple_of(2) && f != 0 {
                f /= 2;
                s /= 2;
            }
        } else {
            r = node_hash(&r, p);
        }
        f /= 2;
        s /= 2;
    }
    s == 0 && r == root
}

fn verify_consistency(
    old_size: u64,
    new_size: u64,
    old_root: &[u8],
    new_root: &[u8],
    proof: &[Vec<u8>],
) -> bool {
    if old_size == 0 || old_size > new_size {
        return false;
    }
    if old_size == new_size {
        return proof.is_empty() && old_root == new_root;
    }
    let mut path: Vec<&[u8]> = Vec::new();
    if old_size.is_power_of_two() {
        path.push(old_root);
    }
    path.extend(proof.iter().map(Vec::as_slice));
    let mut f = old_size - 1;
    let mut s = new_size - 1;
    while f % 2 == 1 {
        f /= 2;
        s /= 2;
    }
    let Some((seed, rest)) = path.split_first() else {
        return false;
    };
    let mut fr = seed.to_vec();
    let mut sr = fr.clone();
    for c in rest {
        if s == 0 {
            return false;
        }
        if f % 2 == 1 || f == s {
            fr = node_hash(c, &fr);
            sr = node_hash(c, &sr);
            while f.is_multiple_of(2) && f != 0 {
                f /= 2;
                s /= 2;
            }
        } else {
            sr = node_hash(&sr, c);
        }
        f /= 2;
        s /= 2;
    }
    s == 0 && fr == old_root && sr == new_root
}

fn note_digest(note: &[u8]) -> [u8; 32] {
    parse_publication_note(note, 0)
        .expect("note parses")
        .digest32
}

const STRICT_BUNDLE_TAG: &[u8] = b"pqvcs/witness-quorum/strict/v1\0";
fn strict_public(fill: u8) -> Vec<u8> {
    vec![fill; 2_592]
}
fn strict_pk(fill: u8) -> Vec<u8> {
    [b(ALG_STRICT), b(&strict_public(fill))].concat()
}
fn operator_key(operator: u8) -> [u8; 48] {
    sha384_array(
        &[
            b(ALG_STRICT),
            b(&strict_public(operator.saturating_add(20))),
        ]
        .concat(),
    )
}
fn strict_pins() -> WitnessQuorumPins {
    let mut pins = quorum_pins();
    pins.publication.profiles = ProfileSet::all();
    for operator in &mut pins.roster.operators {
        operator.strict_pk = Some(strict_pk(operator.id[0].saturating_add(20)));
    }
    pins
}
fn sh_strict_key(key: [u8; 48]) -> Vec<u8> {
    [
        b(b"pqvcs-profile-strict-v1"),
        b(ALG_STRICT),
        (1u32).to_be_bytes().to_vec(),
        b(&key),
    ]
    .concat()
}
fn typed_id_parts(id: &(Vec<u8>, Vec<u8>)) -> Vec<u8> {
    [b(&id.0), b(&id.1)].concat()
}
fn witness_payload(
    checkpoint: &pqvcs_server_core::checkpoint_v2::CheckpointV2,
    payload_id: &[u8],
    operator: u8,
    note_digest: &[u8],
) -> Vec<u8> {
    let mut out = strict_witness::TAG.to_vec();
    out.extend(sh_strict_key(operator_key(operator)));
    out.extend(b(&[operator; 16]));
    out.extend(u64be(0));
    out.extend(b(&checkpoint.domain));
    out.extend(b(&checkpoint.log));
    out.extend(u64be(match checkpoint.kind {
        CheckpointKind::Repo => 1,
        CheckpointKind::Identity => 2,
        CheckpointKind::AuthorityJournal => 3,
        CheckpointKind::Artifact => 4,
    }));
    out.extend(u64be(checkpoint.size));
    out.extend(typed_id_parts(&checkpoint.native_root));
    out.extend(u64be(checkpoint.cut_size));
    out.extend(typed_id_parts(&checkpoint.cut_root));
    out.extend([b(b"sha384"), b(payload_id)].concat());
    out.extend(b(&checkpoint.origin));
    out.extend(u64be(checkpoint.publication_position));
    out.extend(b(note_digest));
    out
}
fn strict_items_for_note(payloads: &[Vec<u8>], note: &[u8]) -> Vec<Vec<u8>> {
    let parsed = parse_publication_note(note, 0).expect("note parses");
    let note_digest = sha384(&parsed.note_text);
    let pins = publication_pins();
    let first = usize::try_from(parsed.tree_size).expect("size") - 2;
    let mut out = Vec::new();
    for (payload, pin) in [
        (&payloads[first], &pins.identity),
        (&payloads[first + 1], &pins.dependent),
    ] {
        let checkpoint = checkpoint_v2::decode(payload, &pins.profiles, pin).expect("checkpoint");
        let payload_id = sha384(payload);
        for operator in [1u8, 2] {
            let statement = witness_payload(&checkpoint, &payload_id, operator, &note_digest);
            out.push([b(&statement), b(ALG_STRICT), b(b"ok")].concat());
        }
    }
    out
}
fn strict_bundle(items: &[Vec<u8>]) -> Vec<u8> {
    let mut out = STRICT_BUNDLE_TAG.to_vec();
    out.extend(u64be(1));
    out.extend((items.len() as u32).to_be_bytes());
    for item in items {
        out.extend(b(item));
    }
    out
}
fn write_strict_bundle(fs: &mut SimFs, tree_size: u64, items: &[Vec<u8>]) {
    fs.create_exclusive(
        &quorum_paths().strict_path(tree_size).expect("strict path"),
        &strict_bundle(items),
    )
    .expect("write strict bundle");
}

struct ShortReadFs(SimFs);
impl StorageFs for ShortReadFs {
    fn max_read_bytes(&self) -> usize {
        7
    }
    fn read_at(
        &mut self,
        path: &StoragePath,
        offset: u64,
        buf: &mut [u8],
    ) -> Result<usize, pqvcs_server_core::StorageFailure> {
        self.0.read_at(path, offset, buf)
    }
    fn stat(
        &mut self,
        path: &StoragePath,
    ) -> Result<pqvcs_server_core::StorageObjectMetadata, pqvcs_server_core::StorageFailure> {
        self.0.stat(path)
    }
    fn create_exclusive(
        &mut self,
        path: &StoragePath,
        bytes: &[u8],
    ) -> Result<(), pqvcs_server_core::StorageFailure> {
        self.0.create_exclusive(path, bytes)
    }
    fn publish(
        &mut self,
        path: &StoragePath,
        bytes: &[u8],
        mode: pqvcs_server_core::PublishMode,
    ) -> Result<pqvcs_server_core::PublishReceipt, pqvcs_server_core::StorageFailure> {
        self.0.publish(path, bytes, mode)
    }
    fn sync_dir(&mut self, path: &StoragePath) -> Result<(), pqvcs_server_core::StorageFailure> {
        self.0.sync_dir(path)
    }
}

#[test]
fn at18_positive_reads_continue_after_short_positive_reads() {
    let fixture = write_fixture(true);
    let mut server = ProofServingServer::new(
        ShortReadFs(fixture.fs),
        publication_paths(),
        quorum_paths(),
        quorum_pins(),
    )
    .expect("valid short-read server");
    let response = serve(
        &mut server,
        &request(ProofServingEntitlement::FullDomainAudit),
    )
    .expect("short positive reads still return complete objects");
    assert_eq!(response.leaves.len(), 4);
}

#[test]
fn at18_leaf_budget_bounds_suffix_and_proof_items_not_total_tree_size() {
    let fixture = write_fixture(true);
    let prior_digest = note_digest(&fixture.note2);
    let mut warm = request(ProofServingEntitlement::FullDomainAudit);
    warm.prior = Some(PriorPublicationNotePin {
        tree_size: 2,
        note_digest: prior_digest,
    });
    let mut warm_server = server(fixture.fs);
    warm_server.set_max_leaves(3).expect("test budget");
    let response = serve(&mut warm_server, &warm)
        .expect("tree larger than budget still serves bounded warm suffix");
    assert_eq!(response.start_position, 2);
    assert_eq!(response.leaves.len(), 2);

    let fixture = write_fixture(true);
    let mut cold_server = server(fixture.fs);
    cold_server.set_max_leaves(3).expect("test budget");
    let cold = serve(
        &mut cold_server,
        &request(ProofServingEntitlement::FullDomainAudit),
    )
    .expect_err("cold suffix exceeds the same budget");
    assert_eq!(cold, ProofServingError::ProofBudgetExceeded("leaves"));

    let fixture = write_fixture(true);
    let mut tight_server = server(fixture.fs);
    tight_server.set_max_leaves(2).expect("test budget");
    let warm_error = serve(&mut tight_server, &warm)
        .expect_err("extension item is counted in the section-10 proof budget");
    assert_eq!(
        warm_error,
        ProofServingError::ProofBudgetExceeded("proofItems")
    );
}

#[test]
fn at18_positive_cold_serving_is_contiguous_and_every_leaf_has_a_verifying_inclusion_proof() {
    let fixture = write_fixture(true);
    let mut server = server(fixture.fs);
    let response = serve(
        &mut server,
        &request(ProofServingEntitlement::FullDomainAudit),
    )
    .expect("full-audit cold proof");
    assert_eq!(response.start_position, 0);
    assert_eq!(response.covering_size, 4);
    assert_eq!(response.leaves.len(), 4);
    assert!(response.prior_note.is_none());
    assert_eq!(response.covering_note.signed_note, fixture.note4);
    assert!(response
        .leaves
        .iter()
        .enumerate()
        .all(|(position, leaf)| leaf.position == position as u64));
    for leaf in &response.leaves {
        let encoded = leaf.encode().expect("leaf item encodes");
        let decoded = PublicationLeafItem::decode(&encoded).expect("leaf item decodes");
        assert_eq!(
            &decoded.checkpoint_payload,
            &fixture.payloads[leaf.position as usize]
        );
        assert_eq!(decoded.signature_algorithm, COMPOSITE_ALG);
        assert_eq!(decoded.signature, SIGNATURE);
    }
    let leaf_proofs: Vec<_> = response
        .proofs
        .iter()
        .filter(|proof| proof.role == PublicationProofRole::Leaf)
        .collect();
    assert_eq!(leaf_proofs.len(), 4);
    let mut cold_indices = BTreeSet::new();
    for proof in leaf_proofs {
        let PublicationProofBody::Inclusion(path) = &proof.proof else {
            panic!("leaf role carries inclusion path")
        };
        assert!(cold_indices.insert(path.index));
        assert_eq!(path.size, 4);
        assert_eq!(proof.new_note_digest, note_digest(&fixture.note4));
        let siblings: Vec<Vec<u8>> = path.siblings.iter().map(|node| node.to_vec()).collect();
        assert!(verify_inclusion(
            &fixture.leaf_hashes[path.index as usize],
            path.index,
            path.size,
            &siblings,
            &fixture.head.tree_root,
        ));
        let encoded = proof.encode().expect("proof item encodes");
        assert_eq!(
            PublicationProofItem::decode(&encoded).expect("proof decodes"),
            *proof
        );
    }
    assert_eq!(
        cold_indices,
        BTreeSet::from([0u64, 1, 2, 3]),
        "cold proof census has exact unique positions"
    );
    assert!(!response
        .proofs
        .iter()
        .any(|proof| proof.role == PublicationProofRole::Extension));
}

#[test]
fn at18_warm_serving_uses_only_contiguous_suffix_and_exact_extension() {
    let fixture = write_fixture(true);
    let prior_digest = note_digest(&fixture.note2);
    let covering_digest = note_digest(&fixture.note4);
    let mut request = request(ProofServingEntitlement::FullDomainAudit);
    request.prior = Some(PriorPublicationNotePin {
        tree_size: 2,
        note_digest: prior_digest,
    });
    request.additional_positions.insert(1);
    let mut server = server(fixture.fs);
    let response = serve(&mut server, &request).expect("warm proof");
    assert_eq!(response.start_position, 2);
    assert_eq!(response.leaves.len(), 2);
    assert_eq!(response.leaves[0].position, 2);
    assert_eq!(response.leaves[1].position, 3);
    assert_eq!(
        response
            .prior_note
            .as_ref()
            .expect("prior note")
            .signed_note,
        fixture.note2
    );

    let mut historical_under_prior = 0;
    let mut suffix_under_covering = 0;
    let mut extensions = 0;
    let mut leaf_indices = BTreeSet::new();
    for proof in &response.proofs {
        match &proof.proof {
            PublicationProofBody::Inclusion(path) => {
                assert!(leaf_indices.insert(path.index));
                let siblings: Vec<Vec<u8>> =
                    path.siblings.iter().map(|node| node.to_vec()).collect();
                if path.index == 1 {
                    historical_under_prior += 1;
                    assert_eq!(path.size, 2);
                    assert_eq!(proof.new_note_digest, prior_digest);
                    assert!(verify_inclusion(
                        &fixture.leaf_hashes[1],
                        1,
                        2,
                        &siblings,
                        &mth(&fixture.leaf_hashes[..2]),
                    ));
                } else {
                    suffix_under_covering += 1;
                    assert_eq!(path.size, 4);
                    assert_eq!(proof.new_note_digest, covering_digest);
                    assert!(verify_inclusion(
                        &fixture.leaf_hashes[path.index as usize],
                        path.index,
                        4,
                        &siblings,
                        &fixture.head.tree_root,
                    ));
                }
            }
            PublicationProofBody::Extension(consistency) => {
                extensions += 1;
                assert_eq!(proof.old_note_digest, prior_digest.to_vec());
                assert_eq!(proof.new_note_digest, covering_digest);
                assert_eq!(consistency.old_size, 2);
                assert_eq!(consistency.new_size, 4);
                let nodes: Vec<Vec<u8>> =
                    consistency.nodes.iter().map(|node| node.to_vec()).collect();
                assert!(verify_consistency(
                    2,
                    4,
                    &mth(&fixture.leaf_hashes[..2]),
                    &fixture.head.tree_root,
                    &nodes,
                ));
            }
        }
    }
    assert_eq!(historical_under_prior, 1);
    assert_eq!(suffix_under_covering, 2);
    assert_eq!(extensions, 1);
    assert_eq!(
        leaf_indices,
        BTreeSet::from([1u64, 2, 3]),
        "warm proof census has exact unique positions"
    );
}

#[test]
fn at18_wrong_leaf_at_promised_index_and_silence_are_distinct_outcomes() {
    let missing = write_fixture(false);
    let mut missing_server = server(missing.fs);
    let missing_error = serve(
        &mut missing_server,
        &request(ProofServingEntitlement::FullDomainAudit),
    )
    .expect_err("missing leaf is silence");
    assert_eq!(
        missing_error,
        ProofServingError::LeafMissing { position: 2 }
    );

    let fixture = write_fixture(true);
    let mut fs = fixture.fs;
    let leaf2 = publication_paths().leaf_path(2).expect("leaf path");
    let (generation, fence) = fs.volatile_metadata(&leaf2).expect("leaf metadata");
    fs.publish(
        &leaf2,
        &fixture.payloads[0],
        pqvcs_server_core::PublishMode::ReplaceExpected { generation, fence },
    )
    .expect("substitute wrong leaf");
    let mut server = server(fs);
    let wrong_error = serve(
        &mut server,
        &request(ProofServingEntitlement::FullDomainAudit),
    )
    .expect_err("valid bytes for another index are a wrong leaf");
    assert_eq!(
        wrong_error,
        ProofServingError::WrongLeafPosition {
            promised: 2,
            actual: 0
        }
    );
    assert_ne!(missing_error.code(), wrong_error.code());
}

#[test]
fn at18_head_metadata_must_match_the_final_pair() {
    let fixture = write_fixture(true);
    let mut fs = fixture.fs;
    let mut head = fixture.head.clone();
    head.heartbeat_serial = head.heartbeat_serial.saturating_add(1);
    let bytes = head.encode(&publication_pins()).expect("head encodes");
    let path = publication_paths().head().clone();
    let (generation, fence) = fs.volatile_metadata(&path).expect("head metadata");
    fs.publish(
        &path,
        &bytes,
        pqvcs_server_core::PublishMode::ReplaceExpected { generation, fence },
    )
    .expect("replace head");
    let mut server = server(fs);
    let error = serve(
        &mut server,
        &request(ProofServingEntitlement::FullDomainAudit),
    )
    .expect_err("head metadata copied from the final pair is authenticated");
    assert_eq!(error, ProofServingError::InvalidHead("checkpointFields"));
}

#[test]
fn at18_out_of_range_additional_position_is_rejected_before_leaf_loading() {
    let fixture = write_fixture(true);
    let mut request = request(ProofServingEntitlement::FullDomainAudit);
    request.additional_positions.insert(4);
    let mut server = server(fixture.fs);
    let error = serve(&mut server, &request).expect_err("out-of-range position");
    assert_eq!(
        error,
        ProofServingError::InvalidInput("additional.position")
    );
}

#[test]
fn atc18_unauthorized_replay_never_reads_or_leaks_neighbor_headers() {
    let fixture = write_fixture(true);
    let mut proof_server = server(fixture.fs);
    let error = serve(
        &mut proof_server,
        &request(ProofServingEntitlement::OrdinaryWriter),
    )
    .expect_err("ordinary writer cannot receive full-suffix proof");
    assert_eq!(error, ProofServingError::ProtectedProofUnavailable);
    assert_eq!(error.code(), "ERR_PROTECTED_PROOF_UNAVAILABLE");
    assert_eq!(error.http_status(), 503);
    assert_eq!(proof_server.storage_mut().counts().read_at, 0);
    assert_eq!(proof_server.storage_mut().counts().stat, 0);

    let fixture = write_fixture(true);
    let mut fork_server = server(fixture.fs);
    let error = fork_server
        .compare_observed_note(
            ProofServingEntitlement::OrdinaryWriter,
            &fixture.note4,
            &Notes,
        )
        .expect_err("ordinary writer cannot use the protected fork-comparison route");
    assert_eq!(error, ProofServingError::ProtectedProofUnavailable);
    assert_eq!(fork_server.storage_mut().counts().read_at, 0);
    assert_eq!(fork_server.storage_mut().counts().stat, 0);
}

#[test]
fn atc18_cross_scope_note_substitution_and_wrong_prior_digest_are_refused() {
    let fixture = write_fixture(true);
    let mut fs = fixture.fs;
    let foreign = signed_note(FOREIGN_ORIGIN, 4, &fixture.head.tree_root);
    let note4_path = quorum_paths().note_path(4).expect("note path");
    let (generation, fence) = fs.volatile_metadata(&note4_path).expect("note metadata");
    fs.publish(
        &note4_path,
        &foreign,
        pqvcs_server_core::PublishMode::ReplaceExpected { generation, fence },
    )
    .expect("substitute foreign note");
    let mut foreign_server = server(fs);
    let error = serve(
        &mut foreign_server,
        &request(ProofServingEntitlement::FullDomainAudit),
    )
    .expect_err("foreign origin note is cross-scope substitution");
    assert_eq!(
        error,
        ProofServingError::InvalidNote {
            tree_size: 4,
            field: "origin"
        }
    );

    let fixture = write_fixture(true);
    let mut wrong_digest = note_digest(&fixture.note2);
    wrong_digest[0] ^= 1;
    let mut request = request(ProofServingEntitlement::FullDomainAudit);
    request.prior = Some(PriorPublicationNotePin {
        tree_size: 2,
        note_digest: wrong_digest,
    });
    let mut server = server(fixture.fs);
    let error = serve(&mut server, &request).expect_err("exact prior digest is required");
    assert_eq!(error, ProofServingError::WrongNoteDigest { tree_size: 2 });
}

#[test]
fn at18_observed_note_comparison_distinguishes_consistent_silence_and_fork() {
    let fixture = write_fixture(true);
    let mut server = server(fixture.fs);
    let same = server
        .compare_observed_note(
            ProofServingEntitlement::FullDomainAudit,
            &fixture.note4,
            &Notes,
        )
        .expect("same note compares");
    assert_eq!(
        same,
        ObservedNoteComparison::Consistent { exact_bytes: true }
    );

    let mut fork_root = fixture.head.tree_root.clone();
    fork_root[0] ^= 1;
    let fork_note = signed_note(ORIGIN, 4, &fork_root);
    let comparison = server
        .compare_observed_note(ProofServingEntitlement::FullDomainAudit, &fork_note, &Notes)
        .expect("valid conflicting note compares");
    let ObservedNoteComparison::Fork(pair) = comparison else {
        panic!("different same-size roots are fork evidence")
    };
    assert!(pair.left < pair.right);
    assert!(
        (pair.left == fixture.note4 && pair.right == fork_note)
            || (pair.left == fork_note && pair.right == fixture.note4)
    );

    let note3 = signed_note(ORIGIN, 3, &mth(&fixture.leaf_hashes[..3]));
    let comparison = server
        .compare_observed_note(ProofServingEntitlement::FullDomainAudit, &note3, &Notes)
        .expect("missing same-size evidence compares as unavailable");
    assert_eq!(comparison, ObservedNoteComparison::Unavailable);
}

#[test]
fn at18_prior_note_root_mismatch_is_invalid_not_a_served_extension() {
    let fixture = write_fixture(true);
    let mut fs = fixture.fs;
    let mut wrong_root = mth(&fixture.leaf_hashes[..2]);
    wrong_root[0] ^= 1;
    let wrong_note = signed_note(ORIGIN, 2, &wrong_root);
    let note2_path = quorum_paths().note_path(2).expect("note path");
    let (generation, fence) = fs.volatile_metadata(&note2_path).expect("note metadata");
    fs.publish(
        &note2_path,
        &wrong_note,
        pqvcs_server_core::PublishMode::ReplaceExpected { generation, fence },
    )
    .expect("substitute wrong-root prior note");
    let mut request = request(ProofServingEntitlement::FullDomainAudit);
    request.prior = Some(PriorPublicationNotePin {
        tree_size: 2,
        note_digest: note_digest(&wrong_note),
    });
    let mut server = server(fs);
    let error = serve(&mut server, &request).expect_err("prior root must match stored leaves");
    assert_eq!(error, ProofServingError::InconsistentRoot { tree_size: 2 });
}

#[test]
fn at18_pair_order_and_pair_cut_mismatch_are_invalid_leaf_bytes() {
    let fixture = write_fixture(true);
    let mut fs = fixture.fs;
    let odd_identity = checkpoint(IDENTITY_LOG, 2, 2, 1, b"", 1_500);
    let leaf1 = publication_paths().leaf_path(1).expect("leaf path");
    let (generation, fence) = fs.volatile_metadata(&leaf1).expect("leaf metadata");
    fs.publish(
        &leaf1,
        &odd_identity,
        pqvcs_server_core::PublishMode::ReplaceExpected { generation, fence },
    )
    .expect("substitute misordered identity leaf");
    let mut order_server = server(fs);
    let error = serve(
        &mut order_server,
        &request(ProofServingEntitlement::FullDomainAudit),
    )
    .expect_err("identity checkpoint at a dependent position violates pair order");
    assert_eq!(
        error,
        ProofServingError::InvalidLeaf {
            position: 1,
            field: "pairOrder"
        }
    );

    let fixture = write_fixture(true);
    let mut fs = fixture.fs;
    let mismatched = checkpoint_with_roots(
        JOURNAL_LOG,
        3,
        2,
        3,
        &sha384(&fixture.payloads[2]),
        2_000,
        0x39,
        0x32,
    );
    let leaf3 = publication_paths().leaf_path(3).expect("leaf path");
    let (generation, fence) = fs.volatile_metadata(&leaf3).expect("leaf metadata");
    fs.publish(
        &leaf3,
        &mismatched,
        pqvcs_server_core::PublishMode::ReplaceExpected { generation, fence },
    )
    .expect("substitute pair-cut mismatch");
    let mut mismatch_server = server(fs);
    let error = serve(
        &mut mismatch_server,
        &request(ProofServingEntitlement::FullDomainAudit),
    )
    .expect_err("dependent pair fields must equal the adjacent anchor");
    assert_eq!(
        error,
        ProofServingError::InvalidLeaf {
            position: 3,
            field: "pairFields"
        }
    );
}

struct SubtreeReadCountFs {
    inner: SimFs,
    subtree: StoragePath,
    reads: u64,
}
impl SubtreeReadCountFs {
    fn new(inner: SimFs, subtree: StoragePath) -> Self {
        Self {
            inner,
            subtree,
            reads: 0,
        }
    }
}
impl StorageFs for SubtreeReadCountFs {
    fn max_read_bytes(&self) -> usize {
        self.inner.max_read_bytes()
    }
    fn read_at(
        &mut self,
        path: &StoragePath,
        offset: u64,
        buf: &mut [u8],
    ) -> Result<usize, pqvcs_server_core::StorageFailure> {
        if path == &self.subtree {
            self.reads = self.reads.saturating_add(1);
        }
        self.inner.read_at(path, offset, buf)
    }
    fn stat(
        &mut self,
        path: &StoragePath,
    ) -> Result<pqvcs_server_core::StorageObjectMetadata, pqvcs_server_core::StorageFailure> {
        self.inner.stat(path)
    }
    fn create_exclusive(
        &mut self,
        path: &StoragePath,
        bytes: &[u8],
    ) -> Result<(), pqvcs_server_core::StorageFailure> {
        self.inner.create_exclusive(path, bytes)
    }
    fn publish(
        &mut self,
        path: &StoragePath,
        bytes: &[u8],
        mode: pqvcs_server_core::PublishMode,
    ) -> Result<pqvcs_server_core::PublishReceipt, pqvcs_server_core::StorageFailure> {
        self.inner.publish(path, bytes, mode)
    }
    fn sync_dir(&mut self, path: &StoragePath) -> Result<(), pqvcs_server_core::StorageFailure> {
        self.inner.sync_dir(path)
    }
}

fn warm_subtree_fixture(
    write_prior_leaves: bool,
    write_sidecar: bool,
) -> (SimFs, Vec<u8>, Vec<u8>, Vec<u8>) {
    let payloads = payloads_for_pairs(4);
    let leaf_hashes: Vec<Vec<u8>> = payloads.iter().map(|payload| leaf_hash(payload)).collect();
    let mut fs = SimFs::new();
    let paths = publication_paths();
    let first_written = if write_prior_leaves { 0 } else { 4 };
    for position in first_written..8u64 {
        fs.create_exclusive(
            &paths.leaf_path(position).expect("leaf path"),
            &payloads[position as usize],
        )
        .expect("write boundary or suffix leaf");
    }
    if write_sidecar {
        fs.create_exclusive(
            &paths.subtree_path(0, 4).expect("subtree path"),
            &mth(&leaf_hashes[..4]),
        )
        .expect("write authenticated subtree sidecar");
    }
    let root8 = mth(&leaf_hashes);
    let pins = publication_pins();
    let head = PublicationHead {
        tree_size: 8,
        tree_root: root8.clone(),
        frontier: vec![root8.clone()],
        anchor_position: 6,
        anchor_payload_id: TypedId {
            alg: HashAlg::Sha384,
            digest: sha384(&payloads[6]),
        },
        dependent_position: 7,
        dependent_payload_id: TypedId {
            alg: HashAlg::Sha384,
            digest: sha384(&payloads[7]),
        },
        identity_size: 7,
        identity_root: TypedId {
            alg: HashAlg::Sha384,
            digest: vec![0x32; 48],
        },
        cut_size: 40,
        cut_root: TypedId {
            alg: HashAlg::Sha384,
            digest: vec![0x31; 48],
        },
        heartbeat_serial: 4,
        checkpoint_ms: 4_000,
        covered_through_ms: 3_990,
    };
    fs.create_exclusive(paths.head(), &head.encode(&pins).expect("head encodes"))
        .expect("write head");
    let root6 = mth(&leaf_hashes[..6]);
    let note6 = signed_note(ORIGIN, 6, &root6);
    let note8 = signed_note(ORIGIN, 8, &root8);
    let qpaths = quorum_paths();
    fs.create_exclusive(&qpaths.note_path(6).expect("note6 path"), &note6)
        .expect("write note6");
    fs.create_exclusive(&qpaths.note_path(8).expect("note8 path"), &note8)
        .expect("write note8");
    (fs, root6, root8, note6)
}

fn warm6_request(note6: &[u8]) -> PublicationProofRequest {
    let mut warm = request(ProofServingEntitlement::FullDomainAudit);
    warm.prior = Some(PriorPublicationNotePin {
        tree_size: 6,
        note_digest: note_digest(note6),
    });
    warm
}

#[test]
fn at18_warm_proof_uses_authenticated_subtree_sidecars_without_prior_scan() {
    let (fs, root6, root8, note6) = warm_subtree_fixture(false, true);
    let mut server = server(fs);
    server.set_max_leaves(3).expect("test budget");
    let response = serve(&mut server, &warm6_request(&note6))
        .expect("warm proof uses subtree sidecars rather than scanning absent prior leaves");
    assert_eq!(response.start_position, 6);
    assert_eq!(response.leaves.len(), 2);
    let mut consistency_count = 0;
    for proof in &response.proofs {
        if let PublicationProofBody::Extension(consistency) = &proof.proof {
            consistency_count += 1;
            let nodes: Vec<Vec<u8>> = consistency.nodes.iter().map(|node| node.to_vec()).collect();
            assert!(verify_consistency(6, 8, &root6, &root8, &nodes));
        }
    }
    assert_eq!(consistency_count, 1);
}

#[test]
fn at18_missing_historical_subtree_is_a_distinct_bounded_serving_refusal() {
    let (fs, _root6, _root8, note6) = warm_subtree_fixture(true, false);
    let mut server = server(fs);
    server.set_max_leaves(3).expect("test budget");
    let error = serve(&mut server, &warm6_request(&note6))
        .expect_err("pre-upgrade stores without subtree sidecars are explicitly unavailable");
    assert_eq!(
        error,
        ProofServingError::SubtreeUnavailable { start: 0, width: 4 }
    );
    assert_eq!(error.code(), "ERR_PROOF_SERVING_SUBTREE_UNAVAILABLE");
    assert_eq!(error.http_status(), 503);
    assert_ne!(
        error,
        ProofServingError::Storage(pqvcs_server_core::StorageFailure::NotFound)
    );
}

#[test]
fn at18_proof_generation_reuses_validated_subtree_memo() {
    let (fs, _root6, _root8, note6) = warm_subtree_fixture(false, true);
    let subtree = publication_paths()
        .subtree_path(0, 4)
        .expect("subtree path");
    let counted = SubtreeReadCountFs::new(fs, subtree);
    let mut server =
        ProofServingServer::new(counted, publication_paths(), quorum_paths(), quorum_pins())
            .expect("valid counting server");
    server.set_max_leaves(3).expect("test budget");
    serve(&mut server, &warm6_request(&note6)).expect("warm proof");
    assert_eq!(
        server.storage_mut().reads,
        2,
        "the validated sidecar is read once rather than once per proof item"
    );
}

#[test]
fn at18_strict_policy_validates_target_and_note_binding_before_serving() {
    let fixture = write_fixture(true);
    let mut fs = fixture.fs.clone();
    let valid = strict_items_for_note(&fixture.payloads, &fixture.note4);
    write_strict_bundle(&mut fs, 4, &valid);
    let mut server =
        ProofServingServer::new(fs, publication_paths(), quorum_paths(), strict_pins())
            .expect("valid strict-profile server");
    serve(
        &mut server,
        &request(ProofServingEntitlement::FullDomainAudit),
    )
    .expect("valid strict evidence is accepted");

    let fixture = write_fixture(true);
    let mut fs = fixture.fs.clone();
    let covering_items = strict_items_for_note(&fixture.payloads, &fixture.note4);
    write_strict_bundle(&mut fs, 4, &covering_items);
    write_strict_bundle(&mut fs, 2, &covering_items);
    let mut server =
        ProofServingServer::new(fs, publication_paths(), quorum_paths(), strict_pins())
            .expect("valid strict-profile server");
    let mut warm = request(ProofServingEntitlement::FullDomainAudit);
    warm.prior = Some(PriorPublicationNotePin {
        tree_size: 2,
        note_digest: note_digest(&fixture.note2),
    });
    let error = serve(&mut server, &warm).expect_err("copied covering strict evidence is invalid");
    assert_eq!(
        error,
        ProofServingError::InvalidStrictEvidence { tree_size: 2 }
    );

    let fixture = write_fixture(true);
    let mut fs = fixture.fs.clone();
    write_strict_bundle(&mut fs, 4, &[Vec::new()]);
    let mut server =
        ProofServingServer::new(fs, publication_paths(), quorum_paths(), strict_pins())
            .expect("valid strict-profile server");
    let error = serve(
        &mut server,
        &request(ProofServingEntitlement::FullDomainAudit),
    )
    .expect_err("empty strict item is present-but-invalid evidence");
    assert_eq!(
        error,
        ProofServingError::InvalidStrictEvidence { tree_size: 4 }
    );
}

#[test]
fn at18_strict_policy_requires_strict_evidence_before_leaf_serving() {
    let fixture = write_fixture(true);
    let mut pins = quorum_pins();
    pins.publication.profiles = ProfileSet::all();
    for operator in &mut pins.roster.operators {
        let public = vec![operator.id[0].saturating_add(20); 2_592];
        operator.strict_pk = Some([b(b"ML-DSA-87"), b(&public)].concat());
    }
    let mut server = ProofServingServer::new(fixture.fs, publication_paths(), quorum_paths(), pins)
        .expect("valid strict-profile server");
    let error = serve(
        &mut server,
        &request(ProofServingEntitlement::FullDomainAudit),
    )
    .expect_err("strict policy cannot omit strict evidence");
    assert_eq!(
        error,
        ProofServingError::StrictEvidenceUnavailable { tree_size: 4 }
    );
}

#[test]
fn atc18_cross_module_evidence_path_aliases_are_refused_before_storage() {
    let shared = path("pub/evidence");
    let publication = PublicationPaths::new(
        path("pub/pair-state.bin"),
        path("pub/head.bin"),
        shared.clone(),
    )
    .expect("publication paths");
    let quorum = WitnessQuorumPaths::new(path("pub/quorum-state.bin"), shared, path("pub/strict"))
        .expect("quorum paths");
    let error = ProofServingServer::new(SimFs::new(), publication, quorum, quorum_pins())
        .expect_err("shared leaf/note directories are cross-scope aliases");
    assert_eq!(error, ProofServingError::InvalidConfig("paths"));

    let shared_file = path("pub/head.bin");
    let publication = PublicationPaths::new(
        path("pub/pair-state.bin"),
        shared_file.clone(),
        path("pub/leaves"),
    )
    .expect("publication paths");
    let quorum = WitnessQuorumPaths::new(shared_file, path("pub/notes"), path("pub/strict"))
        .expect("quorum paths");
    let error = ProofServingServer::new(SimFs::new(), publication, quorum, quorum_pins())
        .expect_err("head and quorum-state file aliases are rejected");
    assert_eq!(error, ProofServingError::InvalidConfig("paths"));
}
