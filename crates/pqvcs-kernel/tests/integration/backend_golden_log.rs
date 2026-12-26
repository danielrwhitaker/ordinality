//! Golden StoredEntry encodings and file frames (vectors/log/stored-entry.txt),
//! Requirements 9.7 and 9.8, and golden Server_Envelopes and Checkpoints
//! (vectors/log/envelope.txt and checkpoint.txt), Requirements 9.1, 9.2 and 10.9.
//!
//! The expected bytes were computed outside the kernel, including the CRC32C.
//! If this test fails, the entry encoding, the envelope or checkpoint
//! encoding or the log file format changed, and existing log files, roots and
//! checkpoints can no longer be read.
use pqvcs_kernel_test_support::test_dir;
use pqvcs_kernel_test_support::vector_file;

use pqvcs_kernel::crypto::{KeyId, Profile, SigAlgorithm, Signature};
use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::hash::HashAlgorithm;
use pqvcs_kernel::log::{
    Checkpoint, FileLogStorage, LogStorage, MemoryLogStorage, ServerEnvelope, StoredEntry,
};
use pqvcs_kernel::merkle::{leaf_hash, MerkleTree};
use pqvcs_kernel::record::{Payload, SignedHeader};
use test_dir::TestDir;
use vector_file::{parse, Case};

fn entry_of(case: &Case) -> StoredEntry {
    StoredEntry {
        envelope: case.one("envelope").to_vec(),
        payload: case.one("payload").to_vec(),
        signature: Signature::new(
            SigAlgorithm::from_id(case.one("sig_alg")).unwrap(),
            case.one("sig_bytes").to_vec(),
        ),
    }
}

#[test]
fn stored_entry_vectors() {
    let cases = parse(include_str!("../../vectors/log/stored-entry.txt"));
    assert_eq!(cases.len(), 4);
    for case in &cases {
        let entry = entry_of(case);
        let encoding = case.one("encoding");
        assert_eq!(entry.encode().unwrap(), encoding, "{}: encoding", case.id);
        assert_eq!(
            StoredEntry::decode(encoding).unwrap(),
            entry,
            "{}: decode",
            case.id
        );
        // The frame is the length, the encoding and its CRC32C.
        let frame = case.one("frame");
        assert_eq!(&frame[..4], (encoding.len() as u32).to_be_bytes());
        assert_eq!(&frame[4..frame.len() - 4], encoding, "{}", case.id);
    }
}

#[test]
fn file_frames_match_the_vectors_and_reopen_returns_the_entries() {
    let cases = parse(include_str!("../../vectors/log/stored-entry.txt"));
    let dir = TestDir::new("golden-log");
    let path = dir.path().join("log.bin");
    let (mut log, report) = FileLogStorage::open(&path).unwrap();
    assert_eq!(report.discarded_tail_bytes, 0);
    let mut expected = Vec::new();
    for case in &cases {
        log.append(&entry_of(case)).unwrap();
        expected.extend_from_slice(case.one("frame"));
        assert_eq!(std::fs::read(&path).unwrap(), expected, "{}", case.id);
    }
    drop(log);

    let (log, report) = FileLogStorage::open(&path).unwrap();
    assert_eq!(report.discarded_tail_bytes, 0);
    let mut memory = MemoryLogStorage::new();
    for case in &cases {
        memory.append(&entry_of(case)).unwrap();
    }
    assert_eq!(log.len(), cases.len() as u64);
    for ((case, from_file), from_memory) in cases.iter().zip(log.iter()).zip(memory.iter()) {
        assert_eq!(from_file.unwrap(), entry_of(case), "{}", case.id);
        assert_eq!(from_memory.unwrap(), entry_of(case), "{}", case.id);
    }
}

fn envelope_of(case: &Case) -> ServerEnvelope {
    ServerEnvelope {
        index: case.u64("index"),
        prev_entry_hash: case.one("prev_entry_hash").to_vec(),
        entry_id: case.one("entry_id").to_vec(),
        sig_hash: case.one("sig_hash").to_vec(),
        server_time: case.u64("server_time"),
        identity_position: case.u64("identity_position"),
        merge_record: None,
    }
}

#[test]
fn server_envelope_vectors() {
    let cases = parse(include_str!("../../vectors/log/envelope.txt"));
    assert_eq!(cases.len(), 4);
    for case in &cases {
        let alg = HashAlgorithm::from_name(case.one("hash")).unwrap();
        let envelope = envelope_of(case);
        let encoding = case.one("encoding");
        assert_eq!(
            envelope.encode().unwrap(),
            encoding,
            "{}: encoding",
            case.id
        );
        assert_eq!(
            ServerEnvelope::decode(encoding).unwrap(),
            envelope,
            "{}: decode",
            case.id
        );
        // The Entry_ID and signature hash commit to the payload and signature.
        assert_eq!(
            alg.digest(case.one("payload")),
            envelope.entry_id,
            "{}",
            case.id
        );
        assert_eq!(
            alg.digest(case.one("sig_bytes")),
            envelope.sig_hash,
            "{}",
            case.id
        );
        // The next entry's previous hash, and the Merkle leaf.
        assert_eq!(
            alg.digest(encoding),
            case.one("entry_hash"),
            "{}: entry_hash",
            case.id
        );
        assert_eq!(
            leaf_hash(alg, encoding),
            case.one("leaf_hash"),
            "{}: leaf_hash",
            case.id
        );
    }
    // The second SHA-384 envelope chains to the first.
    let by_id = |id: &str| cases.iter().find(|c| c.id == id).unwrap();
    assert_eq!(
        by_id("sha384-second").one("prev_entry_hash"),
        by_id("sha384-first").one("entry_hash")
    );
    assert_eq!(by_id("sha384-first").one("prev_entry_hash"), [0u8; 48]);
    assert_eq!(by_id("sha512-first").one("prev_entry_hash"), [0u8; 64]);
}

fn checkpoint_header(case: &Case) -> SignedHeader {
    SignedHeader {
        profile: Profile::from_id(case.one("profile_id")).unwrap(),
        alg: SigAlgorithm::from_id(case.one("alg_id")).unwrap(),
        component_key_ids: case
            .all("header_key_id")
            .into_iter()
            .map(|b| KeyId::from_slice(b).unwrap())
            .collect(),
    }
}

#[test]
fn checkpoint_vectors() {
    let cases = parse(include_str!("../../vectors/log/checkpoint.txt"));
    assert_eq!(cases.len(), 3);
    let envelopes = parse(include_str!("../../vectors/log/envelope.txt"));
    // The two-entry cases' root is the tree over the first two SHA-384 envelopes.
    let mut tree = MerkleTree::new(HashAlgorithm::Sha384);
    assert_eq!(tree.root(0).unwrap(), cases[2].one("root_hash"));
    for case in &envelopes[..2] {
        tree.push(case.one("encoding"));
    }
    for case in &cases {
        let payload = Payload {
            header: checkpoint_header(case),
            record: Checkpoint {
                log_id: case.one("log_id").to_vec(),
                tree_size: case.u64("tree_size"),
                root_hash: case.one("root_hash").to_vec(),
                time: case.u64("time"),
                log_key_id: KeyId::from_slice(case.one("log_key_id")).unwrap(),
            },
        };
        let encoding = case.one("encoding");
        assert_eq!(
            hex::encode(payload.encode().unwrap()),
            hex::encode(encoding),
            "{}: encoding",
            case.id
        );
        assert_eq!(
            Payload::<Checkpoint>::decode(encoding).unwrap(),
            payload,
            "{}: decode",
            case.id
        );
        assert_eq!(
            HashAlgorithm::Sha384.digest(encoding),
            case.one("sha384"),
            "{}",
            case.id
        );
        assert_eq!(
            HashAlgorithm::Sha512.digest(encoding),
            case.one("sha512"),
            "{}",
            case.id
        );
        assert_eq!(
            tree.root(payload.record.tree_size).unwrap(),
            payload.record.root_hash,
            "{}: root",
            case.id
        );
    }
}
