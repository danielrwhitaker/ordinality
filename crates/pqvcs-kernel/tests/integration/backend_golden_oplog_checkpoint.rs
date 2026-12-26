//! Golden vectors for `pqvcs/oplog-checkpoint/v1` objects (`vectors/log/oplog-checkpoint.txt`).

use crate::vector_file::{be_u64, parse, Case};

use pqvcs_kernel::crypto::KeyId;
use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::hash::{HashAlgorithm, ObjectId};
use pqvcs_kernel::record::OpLogCheckpoint;

const OPLOG_CHECKPOINT: &str = include_str!("../../vectors/log/oplog-checkpoint.txt");

fn object_id(case: &Case, prefix: &str) -> ObjectId {
    let alg = HashAlgorithm::from_name(case.one(&format!("{prefix}_alg"))).unwrap();
    ObjectId::from_digest(alg, case.one(&format!("{prefix}_digest"))).unwrap()
}

#[test]
fn oplog_checkpoint_vectors() {
    let cases = parse(OPLOG_CHECKPOINT);
    assert_eq!(cases.len(), 2);
    for case in &cases {
        let key_ids = case.all("signer_key_id");
        let heads = case.all("signer_head");
        assert_eq!(key_ids.len(), heads.len(), "{}: signer_heads", case.id);
        let signer_heads = key_ids
            .iter()
            .zip(&heads)
            .map(|(k, h)| (KeyId::from_slice(k).unwrap(), h.to_vec()))
            .collect();

        let sync_ops = case.all("sync_op_type");
        let sync_algs = case.all("sync_alg");
        let sync_digests = case.all("sync_digest");
        assert_eq!(sync_ops.len(), sync_algs.len(), "{}: git_syncs", case.id);
        assert_eq!(sync_ops.len(), sync_digests.len(), "{}: git_syncs", case.id);
        let git_sync_entries = sync_ops
            .iter()
            .zip(&sync_algs)
            .zip(&sync_digests)
            .map(|((op, alg), digest)| {
                let op_type = be_u64(op);
                let alg = HashAlgorithm::from_name(alg).unwrap();
                let id = ObjectId::from_digest(alg, digest).unwrap();
                (op_type, id)
            })
            .collect();

        let checkpoint = OpLogCheckpoint {
            view: object_id(case, "view"),
            signer_heads,
            git_sync_entries,
            archived_prefix_hash: case.one("archived_prefix_hash").to_vec(),
            compacted_ops: case.u64("compacted_ops"),
        };

        let enc = checkpoint.encode().unwrap();
        assert_eq!(
            hex::encode(&enc),
            hex::encode(case.one("encoding")),
            "{}: encoding",
            case.id
        );
        assert_eq!(
            HashAlgorithm::Sha384.digest(&enc),
            case.one("sha384"),
            "{}: sha384",
            case.id
        );
        assert_eq!(
            HashAlgorithm::Sha512.digest(&enc),
            case.one("sha512"),
            "{}: sha512",
            case.id
        );
        assert_eq!(
            OpLogCheckpoint::decode(&enc).unwrap(),
            checkpoint,
            "{}: decode",
            case.id
        );
    }
}
