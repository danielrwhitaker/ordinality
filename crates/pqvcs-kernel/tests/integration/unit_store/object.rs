use pqvcs_kernel::chunk::ChunkerParams;
use pqvcs_kernel::encoding::{Canonical, DomainTag};
use pqvcs_kernel::error::DecodeError;
use pqvcs_kernel::git::{GitCommitRecord, GitLink, GitSyncRecord};
use pqvcs_kernel::hash::ObjectId;
use pqvcs_kernel::history::{Change, Conflict, MultiConflict, Tree, View};

use pqvcs_kernel::error::KernelError;
use pqvcs_kernel::hash::HashAlgorithm;
use pqvcs_kernel::object::{
    check_object, chunk_header, content_encoded_capacity, decode_content_slice, encode_content,
    finish_pre_prefixed_content, inspect_object, pre_prefixed_content_buf, Blob, ChildExpect,
    ChildRef, Chunk, FileManifest, InspectedObject, ObjectKind, CHUNK_HEADER_LEN,
};

#[test]
fn check_object_dispatches_on_tag() {
    let blob = Blob { content: vec![1] }.encode().unwrap();
    let chunk = Chunk { content: vec![1] }.encode().unwrap();
    assert_eq!(check_object(&blob), Ok(ObjectKind::Blob));
    assert_eq!(check_object(&chunk), Ok(ObjectKind::Chunk));
    for unknown in [
        &b"pqvcs/action/v1\0"[..],
        b"pqvcs/storedrecord/v1\0",
        b"pqvcs/publickey/v1\0",
        b"pqvcs/wcstate/v1\0",
        b"pqvcs/tree/v2\0",
        b"pqvcs/sealed/v1\0\0\0\0\0",
    ] {
        assert!(
            matches!(
                check_object(unknown),
                Err(DecodeError::UnknownRecord { .. })
            ),
            "{unknown:?}"
        );
    }
    assert_eq!(
        check_object(&chunk[..chunk.len() - 1]),
        Err(DecodeError::LengthExceedsInput)
    );
    let mut extra = blob.clone();
    extra.push(0);
    assert_eq!(check_object(&extra), Err(DecodeError::TrailingBytes));
}

#[test]
fn check_object_validates_blob_and_chunk_framing_without_copying() {
    let payload = vec![0xAB; 256 * 1024];
    let blob = Blob {
        content: payload.clone(),
    }
    .encode()
    .unwrap();
    let chunk = Chunk {
        content: payload.clone(),
    }
    .encode()
    .unwrap();

    assert_eq!(check_object(&blob), Ok(ObjectKind::Blob));
    assert_eq!(check_object(&chunk), Ok(ObjectKind::Chunk));

    // Borrowed decoder returns a slice inside the input buffer (zero copy).
    let borrowed_blob = decode_content_slice(&blob, Blob::TAG).unwrap();
    assert_eq!(borrowed_blob, payload.as_slice());
    assert!(blob.as_ptr_range().contains(&borrowed_blob.as_ptr()));

    let borrowed_chunk = decode_content_slice(&chunk, Chunk::TAG).unwrap();
    assert_eq!(borrowed_chunk, payload.as_slice());
    assert!(chunk.as_ptr_range().contains(&borrowed_chunk.as_ptr()));

    // Truncated tag, truncated length prefix, truncated payload, and trailing bytes.
    assert_eq!(check_object(b"pqvcs/blob"), Err(DecodeError::Truncated));
    assert_eq!(
        check_object(b"pqvcs/blob/v1\0\0\0"),
        Err(DecodeError::Truncated)
    );
    assert_eq!(
        check_object(b"pqvcs/chunk/v1\0\0\0"),
        Err(DecodeError::Truncated)
    );
    assert_eq!(
        check_object(&blob[..blob.len() - 1]),
        Err(DecodeError::LengthExceedsInput)
    );
    assert_eq!(
        check_object(&chunk[..chunk.len() - 1]),
        Err(DecodeError::LengthExceedsInput)
    );
    let mut chunk_extra = chunk.clone();
    chunk_extra.push(0);
    assert_eq!(check_object(&chunk_extra), Err(DecodeError::TrailingBytes));
}

#[test]
fn chunk_header_matches_encode_content_and_streaming_object_id() {
    for payload in [vec![], b"hello".to_vec(), vec![0x5A; 65_536]] {
        let encoded = encode_content(DomainTag::CHUNK, &payload).unwrap();
        let header = chunk_header(payload.len()).unwrap();
        assert_eq!(header.as_slice(), &encoded[..CHUNK_HEADER_LEN]);
        assert_eq!(payload.as_slice(), &encoded[CHUNK_HEADER_LEN..]);
        for alg in HashAlgorithm::ALL {
            assert_eq!(
                ObjectId::of_encoded_slices(alg, &[&header, &payload]),
                ObjectId::of_encoded(alg, &encoded)
            );
        }
    }
    if usize::BITS > 32 {
        assert!(matches!(
            chunk_header((u32::MAX as usize) + 1),
            Err(KernelError::InvalidParams(_))
        ));
    }
}

#[test]
fn check_object_accepts_the_m2_history_kinds() {
    use pqvcs_kernel::history::{ChangeId, ConflictOrigin, ConflictSide, EntryKind, TreeEntry};
    let id = ObjectId::of_encoded(HashAlgorithm::Sha512, b"x");
    let tree = Tree::new(vec![TreeEntry {
        name: b"a".to_vec(),
        kind: EntryKind::File,
        target: id.clone(),
    }])
    .unwrap();
    let change = Change {
        id: ChangeId([1; 16]),
        parents: vec![],
        predecessors: vec![],
        tree: id.clone(),
        description: vec![],
        time: 0,
    };
    let view = View::new(id.clone(), vec![]).unwrap();
    let conflict = Conflict {
        origin: ConflictOrigin::UndoRun,
        base: ConflictSide::absent(),
        current: ConflictSide::entry(EntryKind::File, id.clone()),
        other: ConflictSide::absent(),
    };
    for (encoded, kind) in [
        (tree.encode().unwrap(), ObjectKind::Tree),
        (change.encode().unwrap(), ObjectKind::Change),
        (view.encode().unwrap(), ObjectKind::View),
        (conflict.encode().unwrap(), ObjectKind::Conflict),
    ] {
        assert_eq!(check_object(&encoded), Ok(kind));
        let mut extra = encoded.clone();
        extra.push(0);
        assert_eq!(check_object(&extra), Err(DecodeError::TrailingBytes));
    }
}

#[test]
fn check_object_accepts_the_m3_git_kinds() {
    use pqvcs_kernel::git::{git_object_id, GitObjectType, HeadState, ObjectFormat, Origin};

    let format = ObjectFormat::Sha1;
    let git_id = git_object_id(format, GitObjectType::Commit, b"");
    let revision = ObjectId::of_encoded(HashAlgorithm::Sha384, b"revision");
    let commit =
        GitCommitRecord::new(git_id.clone(), vec![], revision, Origin::Exported, vec![]).unwrap();
    let sync = GitSyncRecord::new(
        format,
        HeadState::Unborn(b"refs/heads/main".to_vec()),
        vec![],
        vec![],
        vec![],
    )
    .unwrap();
    let link = GitLink { id: git_id };
    for (encoded, kind) in [
        (commit.encode().unwrap(), ObjectKind::GitCommit),
        (sync.encode().unwrap(), ObjectKind::GitSync),
        (link.encode().unwrap(), ObjectKind::GitLink),
    ] {
        assert_eq!(check_object(&encoded), Ok(kind));
    }
}

#[test]
fn blob_and_chunk_differ_only_in_tag() {
    let b = Blob {
        content: b"x".to_vec(),
    }
    .encode()
    .unwrap();
    let c = Chunk {
        content: b"x".to_vec(),
    }
    .encode()
    .unwrap();
    assert_eq!(b, b"pqvcs/blob/v1\0\0\0\0\x01x");
    assert_eq!(c, b"pqvcs/chunk/v1\0\0\0\0\x01x");
    assert!(Chunk::decode(&b).is_err());
    assert!(Blob::decode(&c).is_err());
}

#[test]
fn manifest_rejects_out_of_range_params_and_bad_utf8() {
    let id = ObjectId::of_encoded(HashAlgorithm::Sha384, b"c");
    let m = FileManifest {
        chunker_id: "fastcdc-2020".into(),
        params: ChunkerParams {
            min: 1,
            avg: 2,
            max: 3,
            normalization: 1,
        },
        total_length: 5,
        chunks: vec![(id, 5)],
    };
    let good = m.encode().unwrap();
    assert_eq!(FileManifest::decode(&good).unwrap(), m);

    // min as 2^32: the u64 at offset tag + 4 + 12.
    let mut bad = good.clone();
    let at = b"pqvcs/manifest/v1\0".len() + 4 + 12;
    bad[at + 3] = 1;
    assert_eq!(
        FileManifest::decode(&bad),
        Err(DecodeError::InvalidValue {
            field: "chunker min"
        })
    );

    let mut bad = good.clone();
    bad[b"pqvcs/manifest/v1\0".len() + 4] = 0xFF;
    assert_eq!(
        FileManifest::decode(&bad),
        Err(DecodeError::InvalidValue {
            field: "chunker id"
        })
    );
}

#[test]
fn encode_content_pre_sizes_and_matches_canonical_wire_format() {
    for payload in [vec![], b"hello".to_vec(), vec![0xAB; 65_536]] {
        for tag in [Blob::TAG, Chunk::TAG] {
            let encoded = encode_content(tag, &payload).unwrap();
            let expected_len = tag.name().len() + 1 + 4 + payload.len();
            assert_eq!(encoded.len(), expected_len);
            assert_eq!(encoded.capacity(), expected_len);

            let mut expected = Vec::with_capacity(expected_len);
            expected.extend_from_slice(tag.name().as_bytes());
            expected.push(0);
            expected.extend_from_slice(&(payload.len() as u32).to_be_bytes());
            expected.extend_from_slice(&payload);
            assert_eq!(encoded, expected);
            assert_eq!(
                decode_content_slice(&encoded, tag).unwrap(),
                payload.as_slice()
            );
        }
    }
    assert_eq!(content_encoded_capacity(Blob::TAG, usize::MAX), 0);
    if usize::BITS > 32 {
        assert_eq!(
            content_encoded_capacity(Chunk::TAG, (u32::MAX as usize) + 1),
            0
        );
    }
}

#[test]
fn decode_content_slice_and_check_object_reject_malformed_inputs() {
    // Cut-off blob tag.
    for truncated in [&b""[..], b"pqvcs", b"pqvcs/blob/v1"] {
        assert_eq!(check_object(truncated), Err(DecodeError::Truncated));
        assert_eq!(
            decode_content_slice(truncated, Blob::TAG),
            Err(DecodeError::Truncated)
        );
    }

    // Truncated 4-byte length prefix.
    for truncated_len in [
        &b"pqvcs/blob/v1\0"[..],
        b"pqvcs/blob/v1\0\x00\x00",
        b"pqvcs/chunk/v1\0\x00\x00\x01",
    ] {
        assert_eq!(check_object(truncated_len), Err(DecodeError::Truncated));
    }

    // Oversized length prefix.
    for oversized in [
        &b"pqvcs/blob/v1\0\xff\xff\xff\xff"[..],
        b"pqvcs/blob/v1\0\x00\x00\x00\x05abc",
        b"pqvcs/chunk/v1\0\xff\xff\xff\xff",
        b"pqvcs/chunk/v1\0\x00\x00\x00\x04xyz",
    ] {
        assert_eq!(
            check_object(oversized),
            Err(DecodeError::LengthExceedsInput)
        );
    }

    // Trailing bytes on chunk and blob.
    let mut chunk_extra = encode_content(Chunk::TAG, b"abc").unwrap();
    chunk_extra.push(0x42);
    assert_eq!(check_object(&chunk_extra), Err(DecodeError::TrailingBytes));
    assert_eq!(
        decode_content_slice(&chunk_extra, Chunk::TAG),
        Err(DecodeError::TrailingBytes)
    );
}

#[test]
fn inspect_object_validates_blob_and_chunk_lengths_without_copying() {
    let blob_bytes = Blob {
        content: vec![0xAB; 4096],
    }
    .encode()
    .unwrap();
    let chunk_bytes = Chunk {
        content: vec![0xCD; 128 * 1024],
    }
    .encode()
    .unwrap();

    assert_eq!(
        inspect_object(&blob_bytes),
        Ok(InspectedObject::Blob { len: 4096 })
    );
    assert_eq!(
        inspect_object(&chunk_bytes),
        Ok(InspectedObject::Chunk { len: 128 * 1024 })
    );
    assert_eq!(check_object(&blob_bytes), Ok(ObjectKind::Blob));
    assert_eq!(check_object(&chunk_bytes), Ok(ObjectKind::Chunk));

    // Empty payloads are valid and report length 0.
    let empty_blob = Blob { content: vec![] }.encode().unwrap();
    let empty_chunk = Chunk { content: vec![] }.encode().unwrap();
    assert_eq!(
        inspect_object(&empty_blob),
        Ok(InspectedObject::Blob { len: 0 })
    );
    assert_eq!(
        inspect_object(&empty_chunk),
        Ok(InspectedObject::Chunk { len: 0 })
    );
}

#[test]
fn inspect_object_matches_decode_errors_on_malformed_inputs() {
    let blob = Blob {
        content: b"hello".to_vec(),
    }
    .encode()
    .unwrap();
    let chunk = Chunk {
        content: b"world!".to_vec(),
    }
    .encode()
    .unwrap();

    // Truncated tag prefix for Blob.
    assert_eq!(inspect_object(b"pqvcs/blob"), Err(DecodeError::Truncated));
    assert_eq!(check_object(b"pqvcs/blob"), Err(DecodeError::Truncated));

    // Truncated length prefix.
    assert_eq!(
        inspect_object(b"pqvcs/chunk/v1\0\x00\x00"),
        Err(DecodeError::Truncated)
    );
    assert_eq!(
        Chunk::decode(b"pqvcs/chunk/v1\0\x00\x00"),
        Err(DecodeError::Truncated)
    );

    // Declared length exceeds input.
    assert_eq!(
        inspect_object(&blob[..blob.len() - 1]),
        Err(DecodeError::LengthExceedsInput)
    );
    assert_eq!(
        inspect_object(&chunk[..chunk.len() - 1]),
        Err(DecodeError::LengthExceedsInput)
    );

    // Trailing bytes.
    let mut blob_trailing = blob.clone();
    blob_trailing.push(0);
    let mut chunk_trailing = chunk.clone();
    chunk_trailing.push(0);
    assert_eq!(
        inspect_object(&blob_trailing),
        Err(DecodeError::TrailingBytes)
    );
    assert_eq!(
        inspect_object(&chunk_trailing),
        Err(DecodeError::TrailingBytes)
    );

    // Unknown record tag.
    assert!(matches!(
        inspect_object(b"pqvcs/future/v9\0\0\0\0\0"),
        Err(DecodeError::UnknownRecord { .. })
    ));
}

#[test]
fn inspect_object_returns_decoded_structured_objects() {
    use pqvcs_kernel::git::{git_object_id, GitObjectType, HeadState, ObjectFormat, Origin};
    use pqvcs_kernel::history::{ChangeId, ConflictOrigin, ConflictSide, EntryKind, TreeEntry};

    let id = ObjectId::of_encoded(HashAlgorithm::Sha384, b"ref");
    let manifest = FileManifest {
        chunker_id: "fastcdc-2020".into(),
        params: ChunkerParams {
            min: 1,
            avg: 2,
            max: 3,
            normalization: 1,
        },
        total_length: 10,
        chunks: vec![(id.clone(), 10)],
    };
    let tree = Tree::new(vec![TreeEntry {
        name: b"file".to_vec(),
        kind: EntryKind::File,
        target: id.clone(),
    }])
    .unwrap();
    let change = Change {
        id: ChangeId([7; 16]),
        parents: vec![id.clone()],
        predecessors: vec![],
        tree: id.clone(),
        description: b"desc".to_vec(),
        time: 42,
    };
    let view = View::new(id.clone(), vec![]).unwrap();
    let conflict = Conflict {
        origin: ConflictOrigin::UndoRun,
        base: ConflictSide::absent(),
        current: ConflictSide::entry(EntryKind::File, id.clone()),
        other: ConflictSide::absent(),
    };
    let multi_conflict = MultiConflict {
        origin: ConflictOrigin::Merge,
        bases: vec![ConflictSide::absent(), ConflictSide::absent()],
        adds: vec![
            ConflictSide::entry(EntryKind::File, id.clone()),
            ConflictSide::absent(),
            ConflictSide::absent(),
        ],
    };
    let git_id = git_object_id(ObjectFormat::Sha1, GitObjectType::Commit, b"");
    let commit =
        GitCommitRecord::new(git_id.clone(), vec![], id.clone(), Origin::Exported, vec![]).unwrap();
    let sync = GitSyncRecord::new(
        ObjectFormat::Sha1,
        HeadState::Unborn(b"refs/heads/main".to_vec()),
        vec![],
        vec![],
        vec![],
    )
    .unwrap();
    let link = GitLink { id: git_id };

    assert_eq!(
        inspect_object(&manifest.encode().unwrap()),
        Ok(InspectedObject::FileManifest(manifest))
    );
    assert_eq!(
        inspect_object(&tree.encode().unwrap()),
        Ok(InspectedObject::Tree(tree))
    );
    assert_eq!(
        inspect_object(&change.encode().unwrap()),
        Ok(InspectedObject::Change(change))
    );
    assert_eq!(
        inspect_object(&view.encode().unwrap()),
        Ok(InspectedObject::View(view))
    );
    assert_eq!(
        inspect_object(&conflict.encode().unwrap()),
        Ok(InspectedObject::Conflict(conflict))
    );
    let multi_conflict_bytes = multi_conflict.encode().unwrap();
    assert_eq!(
        inspect_object(&multi_conflict_bytes),
        Ok(InspectedObject::MultiConflict(multi_conflict))
    );
    assert_eq!(
        check_object(&multi_conflict_bytes),
        Ok(ObjectKind::Conflict)
    );
    assert_eq!(
        inspect_object(&commit.encode().unwrap()),
        Ok(InspectedObject::GitCommit(commit))
    );
    assert_eq!(
        inspect_object(&sync.encode().unwrap()),
        Ok(InspectedObject::GitSync(sync))
    );
    assert_eq!(
        inspect_object(&link.encode().unwrap()),
        Ok(InspectedObject::GitLink(link))
    );
}

#[test]
fn pre_prefixed_content_buf_matches_encode_content() {
    for payload in [vec![], b"hello".to_vec(), vec![0xCD; 4_096]] {
        for tag in [Blob::TAG, Chunk::TAG] {
            let mut buf = pre_prefixed_content_buf(tag, payload.len()).unwrap();
            buf.extend_from_slice(&payload);
            let len = finish_pre_prefixed_content(&mut buf, tag).unwrap();
            assert_eq!(len, payload.len() as u64);
            assert_eq!(buf, encode_content(tag, &payload).unwrap());
        }
    }
    let mut short = vec![0u8; 4];
    assert!(matches!(
        finish_pre_prefixed_content(&mut short, Blob::TAG),
        Err(KernelError::InvalidParams(_))
    ));
}

#[test]
fn child_refs_extracts_all_object_edges_and_expectations() {
    use pqvcs_kernel::git::{git_object_id, GitObjectType, HeadState, ObjectFormat, Origin};
    use pqvcs_kernel::history::{ChangeId, ConflictOrigin, ConflictSide, EntryKind, TreeEntry};

    let id = |s: &[u8]| ObjectId::of_encoded(HashAlgorithm::Sha384, s);
    let (wc, br, tag) = (id(b"wc"), id(b"br"), id(b"tag"));
    let view = View::new_with_tags(
        wc.clone(),
        vec![(b"main".to_vec(), br.clone())],
        vec![(b"v1".to_vec(), tag.clone())],
    )
    .unwrap();
    assert_eq!(
        InspectedObject::View(view).child_refs(),
        vec![
            ChildRef {
                id: wc.clone(),
                expect: ChildExpect::Change
            },
            ChildRef {
                id: br,
                expect: ChildExpect::Change
            },
            ChildRef {
                id: tag,
                expect: ChildExpect::Change
            },
        ]
    );

    let (p, pred, tree_id) = (id(b"p"), id(b"pred"), id(b"tree"));
    let change = Change {
        id: ChangeId([1; 16]),
        parents: vec![p.clone()],
        predecessors: vec![pred.clone()],
        tree: tree_id.clone(),
        description: vec![],
        time: 0,
    };
    assert_eq!(
        InspectedObject::Change(change).child_refs(),
        vec![
            ChildRef {
                id: p,
                expect: ChildExpect::Change
            },
            ChildRef {
                id: pred,
                expect: ChildExpect::Change
            },
            ChildRef {
                id: tree_id,
                expect: ChildExpect::Tree
            },
        ]
    );

    let (b, c, o) = (id(b"b"), id(b"c"), id(b"o"));
    let conflict = Conflict {
        origin: ConflictOrigin::Merge,
        base: ConflictSide::entry(EntryKind::File, b.clone()),
        current: ConflictSide::absent(),
        other: ConflictSide::entry(EntryKind::File, o.clone()),
    };
    assert_eq!(
        InspectedObject::Conflict(conflict).child_refs(),
        vec![
            ChildRef {
                id: b.clone(),
                expect: ChildExpect::Any
            },
            ChildRef {
                id: o.clone(),
                expect: ChildExpect::Any
            },
        ]
    );
    let mc = MultiConflict {
        origin: ConflictOrigin::Merge,
        bases: vec![ConflictSide::entry(EntryKind::File, b.clone())],
        adds: vec![
            ConflictSide::entry(EntryKind::File, c.clone()),
            ConflictSide::absent(),
        ],
    };
    assert_eq!(
        InspectedObject::MultiConflict(mc).child_refs(),
        vec![
            ChildRef {
                id: b,
                expect: ChildExpect::Any
            },
            ChildRef {
                id: c.clone(),
                expect: ChildExpect::Any
            },
        ]
    );

    let tree = Tree::new(vec![TreeEntry {
        name: b"f".to_vec(),
        kind: EntryKind::File,
        target: c.clone(),
    }])
    .unwrap();
    assert_eq!(
        InspectedObject::Tree(tree).child_refs(),
        vec![ChildRef {
            id: c.clone(),
            expect: ChildExpect::Any
        }]
    );

    let manifest = FileManifest {
        chunker_id: "fastcdc-2020".into(),
        params: ChunkerParams {
            min: 1,
            avg: 2,
            max: 3,
            normalization: 1,
        },
        total_length: 12,
        chunks: vec![(c.clone(), 12)],
    };
    assert_eq!(
        InspectedObject::FileManifest(manifest).child_refs(),
        vec![ChildRef {
            id: c,
            expect: ChildExpect::Chunk { len: 12 }
        }]
    );

    let git_id = git_object_id(ObjectFormat::Sha1, GitObjectType::Commit, b"");
    let commit =
        GitCommitRecord::new(git_id, vec![], wc.clone(), Origin::Exported, vec![]).unwrap();
    assert_eq!(
        InspectedObject::GitCommit(commit).child_refs(),
        vec![ChildRef {
            id: wc.clone(),
            expect: ChildExpect::Change
        }]
    );
    let sync = GitSyncRecord::new(
        ObjectFormat::Sha1,
        HeadState::Unborn(b"refs/heads/main".to_vec()),
        vec![],
        vec![o.clone()],
        vec![wc.clone()],
    )
    .unwrap();
    assert_eq!(
        InspectedObject::GitSync(sync).child_refs(),
        vec![
            ChildRef {
                id: o,
                expect: ChildExpect::GitCommit
            },
            ChildRef {
                id: wc,
                expect: ChildExpect::Change
            },
        ]
    );
    assert!(InspectedObject::Blob { len: 1 }.child_refs().is_empty());
    assert!(InspectedObject::Chunk { len: 1 }.child_refs().is_empty());
}
