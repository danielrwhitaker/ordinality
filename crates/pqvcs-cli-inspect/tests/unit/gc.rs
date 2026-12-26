use pqvcs_cli_inspect::commands::gc::{parse_discarded_sidecar_ms, split_child_refs};
use pqvcs_kernel::hash::ObjectId;

#[test]
fn parses_discarded_sidecar_timestamps() {
    assert_eq!(
        parse_discarded_sidecar_ms("oplog.discarded-1700000000000-4096"),
        Some(1_700_000_000_000)
    );
    assert_eq!(parse_discarded_sidecar_ms("oplog"), None);
    assert_eq!(parse_discarded_sidecar_ms("oplog.discarded-abc-0"), None);
    assert_eq!(parse_discarded_sidecar_ms("oplog.discarded-123-"), None);
}

#[test]
fn split_child_refs_separates_chunks_and_preserves_view_tags_and_multi_conflict() {
    use pqvcs_kernel::encoding::Canonical;
    use pqvcs_kernel::hash::HashAlgorithm;
    use pqvcs_kernel::history::{ConflictOrigin, ConflictSide, EntryKind, MultiConflict, View};
    use pqvcs_kernel::object::{Blob, FileManifest, InspectedObject};

    let id = |tag: &[u8]| {
        let bytes = Blob {
            content: tag.to_vec(),
        }
        .encode()
        .unwrap();
        ObjectId::of_encoded(HashAlgorithm::Sha384, &bytes)
    };

    let wc = id(b"wc");
    let branch = id(b"branch");
    let tag = id(b"tag");
    let view = View::new_with_tags(
        wc.clone(),
        vec![(b"main".to_vec(), branch.clone())],
        vec![(b"v1.0".to_vec(), tag.clone())],
    )
    .unwrap();
    let (children, chunks) = split_child_refs(InspectedObject::View(view).child_refs());
    assert!(chunks.is_empty());
    assert!(children.contains(&wc));
    assert!(children.contains(&branch));
    assert!(children.contains(&tag));

    let base = id(b"base");
    let add1 = id(b"add1");
    let add2 = id(b"add2");
    let mc = MultiConflict {
        origin: ConflictOrigin::Merge,
        bases: vec![ConflictSide::entry(EntryKind::File, base.clone())],
        adds: vec![
            ConflictSide::entry(EntryKind::File, add1.clone()),
            ConflictSide::entry(EntryKind::File, add2.clone()),
        ],
    };
    let (children, chunks) = split_child_refs(InspectedObject::MultiConflict(mc).child_refs());
    assert!(chunks.is_empty());
    assert!(children.contains(&base));
    assert!(children.contains(&add1));
    assert!(children.contains(&add2));

    let chunk1 = id(b"chunk1");
    let chunk2 = id(b"chunk2");
    let manifest = FileManifest {
        chunker_id: "fastcdc-2020".to_owned(),
        params: pqvcs_kernel::chunk::ChunkerParams {
            min: 65_536,
            avg: 262_144,
            max: 1_048_576,
            normalization: 2,
        },
        total_length: 30,
        chunks: vec![(chunk1.clone(), 10), (chunk2.clone(), 20)],
    };
    let (children, chunks) = split_child_refs(InspectedObject::FileManifest(manifest).child_refs());
    assert!(children.is_empty());
    assert_eq!(chunks, vec![chunk1, chunk2]);
}
