use pqvcs_kernel::encoding::{Canonical, Decoder, DomainTag, Encoder};
use pqvcs_kernel::error::{DecodeError, KernelError, PrimitiveError};
use pqvcs_kernel::hash::ObjectId;
use pqvcs_kernel::history::{
    check_entry_name, fold, Change, ChangeId, Conflict, ConflictOrigin, ConflictSide, EntryKind,
    MultiConflict, Tree, TreeEntry, View,
};
use pqvcs_kernel::record::action::encode_optional_object_id;

use pqvcs_kernel::hash::HashAlgorithm;

fn id(n: u8) -> ObjectId {
    ObjectId::of_encoded(HashAlgorithm::Sha384, &[n])
}

fn entry(name: &[u8], kind: EntryKind) -> TreeEntry {
    TreeEntry {
        name: name.to_vec(),
        kind,
        target: id(name.len() as u8),
    }
}

fn rejected(name: &[u8]) -> bool {
    check_entry_name(name)
        == Err(DecodeError::InvalidValue {
            field: "tree entry name",
        })
}

#[test]
fn name_length_limit_is_255_bytes() {
    assert_eq!(check_entry_name(&[b'a'; 255]), Ok(()));
    assert!(rejected(&[b'a'; 256]));
    // Bytes, not characters: 127 two-byte characters and one byte.
    let mut name = "é".repeat(127).into_bytes();
    name.push(b'x');
    assert_eq!(name.len(), 255);
    assert_eq!(check_entry_name(&name), Ok(()));
    name.push(b'x');
    assert!(rejected(&name));
}

#[test]
fn malformed_names_are_rejected() {
    for name in [&b""[..], b".", b"..", b"a/b", b"/", b"a\0b", b"\0"] {
        assert!(rejected(name), "{name:?}");
    }
    for name in [
        &b"..."[..],
        b".a",
        b"a.",
        b" ",
        b"\xff\xfe",
        b"a\\b",
        b"nul",
    ] {
        assert_eq!(check_entry_name(name), Ok(()), "{name:?}");
    }
}

#[test]
fn repository_aliases_are_rejected() {
    for name in [
        ".ord",
        ".ORD",
        ".Ord",
        "ord~1",
        "ORD~1",
        "GIT~12",
        "git~0",
        ".git",
        ".git.",
        ".git ",
        ".ord. .",
        ".gıt",
        "gıt~3",
        "ord~1.",
        "G\u{131}T~9",
    ] {
        assert!(rejected(name.as_bytes()), "{name:?}");
    }
    assert!(rejected(b".oRd \x20"));
    assert!(rejected(b"Git~7.."));
    for name in [
        &b".ordx"[..],
        b"ord",
        b"ord~",
        b"ord~a",
        b"ord~1a",
        b"x.ord",
        b".or d",
        b".gitignore",
        b"git~",
        b".ord\xff",
        b"ord~\xd9\xa1", // Arabic-Indic digit one: not an ASCII digit
    ] {
        assert_eq!(check_entry_name(name), Ok(()), "{name:?}");
    }
}

#[test]
fn legacy_trees_with_hfs_repository_aliases_still_decode() {
    for name in [
        ".g\u{200c}it",
        ".o\u{feff}rd",
        "\u{200e}.GIT",
        ".g\u{206f}i\u{202a}t",
    ] {
        let tree = Tree::new(vec![entry(name.as_bytes(), EntryKind::File)]).unwrap();
        assert_eq!(Tree::decode(&tree.encode().unwrap()), Ok(tree), "{name:?}");
    }
    assert_eq!(check_entry_name(".g\u{200c}itignore".as_bytes()), Ok(()));
}

#[test]
fn fold_is_per_character_simple_uppercase() {
    assert_eq!(fold("aſıß"), "ASIß");
    assert_eq!(fold(".gıt"), ".GIT");
}

#[test]
fn change_id_alphabet() {
    let mut b = [0u8; 16];
    b[0] = 0x0f;
    b[15] = 0x9a;
    let s = ChangeId(b).render();
    assert_eq!(s.len(), 32);
    assert_eq!(&s[..2], "zk");
    assert_eq!(&s[30..], "qp");
    assert!(s[2..30].chars().all(|c| c == 'z'));
    assert_eq!(ChangeId([0xff; 16]).render(), "k".repeat(32));
    assert_eq!(ChangeId::parse_prefix("zk"), Some(vec![0, 15]));
    assert_eq!(ChangeId::parse_prefix(""), Some(vec![]));
    assert_eq!(ChangeId::parse_prefix("zj"), None);
    assert_eq!(ChangeId::parse_prefix("z0"), None);
    assert_eq!(ChangeId::parse_prefix(&"z".repeat(33)), None);
    let r = ChangeId::random().unwrap();
    assert_eq!(
        ChangeId::parse_prefix(&r.render()).unwrap(),
        r.0.iter()
            .flat_map(|b| [b >> 4, b & 15])
            .collect::<Vec<_>>()
    );
    assert_ne!(r, ChangeId::random().unwrap());
}

#[test]
fn tree_sorts_and_rejects_repeats_and_bad_names() {
    let t = Tree::new(vec![
        entry(b"b", EntryKind::File),
        entry(b"a", EntryKind::Directory),
    ])
    .unwrap();
    let names: Vec<_> = t.entries().iter().map(|e| e.name.clone()).collect();
    assert_eq!(names, [b"a".to_vec(), b"b".to_vec()]);
    assert_eq!(t.get(b"b").unwrap().kind, EntryKind::File);
    assert!(t.get(b"c").is_none());
    assert_eq!(Tree::decode(&t.encode().unwrap()).unwrap(), t);
    for bad in [
        vec![
            entry(b"a", EntryKind::File),
            entry(b"a", EntryKind::Symlink),
        ],
        vec![entry(b".git", EntryKind::Directory)],
    ] {
        assert!(matches!(
            Tree::new(bad),
            Err(KernelError::Decode(DecodeError::InvalidValue { .. }))
        ));
    }
}

#[test]
fn tree_layout_and_decode_errors() {
    let t = Tree::new(vec![entry(b"x", EntryKind::Executable)]).unwrap();
    let enc = t.encode().unwrap();
    let mut expected = b"pqvcs/tree/v1\0\0\0\0\x01\0\0\0\x01x".to_vec();
    expected.extend_from_slice(&2u64.to_be_bytes());
    expected.extend_from_slice(b"\0\0\0\x06sha384\0\0\0\x30");
    expected.extend_from_slice(id(1).digest());
    assert_eq!(enc, expected);
    for kind in [0u64, 7, u64::MAX] {
        let mut bad = enc.clone();
        let at = b"pqvcs/tree/v1\0".len() + 4 + 5;
        bad[at..at + 8].copy_from_slice(&kind.to_be_bytes());
        assert_eq!(
            Tree::decode(&bad),
            Err(DecodeError::InvalidValue {
                field: "tree entry kind"
            })
        );
    }
    assert_eq!(Tree::empty().encode().unwrap(), b"pqvcs/tree/v1\0\0\0\0\0");
}

#[test]
fn submodule_kind_round_trips_in_a_tree() {
    assert_eq!(EntryKind::Submodule.code(), 6);
    assert_eq!(EntryKind::from_code(6), Some(EntryKind::Submodule));
    let tree = Tree::new(vec![entry(b"sub", EntryKind::Submodule)]).unwrap();
    assert_eq!(Tree::decode(&tree.encode().unwrap()).unwrap(), tree);
}

#[test]
fn change_round_trips_and_checks_its_id_length() {
    let c = Change {
        id: ChangeId([7; 16]),
        parents: vec![id(1)],
        predecessors: vec![],
        tree: id(2),
        description: b"msg\n\xff".to_vec(),
        time: 1_700_000_000_000,
    };
    let enc = c.encode().unwrap();
    assert_eq!(Change::decode(&enc).unwrap(), c);
    let tag = b"pqvcs/change/v1\0".len();
    for len in [0usize, 15, 17] {
        let mut e = Encoder::new(DomainTag::CHANGE);
        e.bytes(&vec![1; len]);
        let mut bad = e.finish().unwrap();
        bad.extend_from_slice(&enc[tag + 4 + 16..]);
        assert_eq!(
            Change::decode(&bad),
            Err(DecodeError::InvalidValue { field: "change id" })
        );
    }
}

#[test]
fn view_sorts_and_rejects_repeats() {
    let v = View::new(
        id(1),
        vec![(b"main".to_vec(), id(2)), (b"a".to_vec(), id(3))],
    )
    .unwrap();
    assert_eq!(v.branches()[0].0, b"a");
    assert_eq!(v.branch(b"main"), Some(&id(2)));
    assert_eq!(v.branch(b"x"), None);
    assert!(v.tags().is_empty());
    let encoded_v1 = v.encode().unwrap();
    assert!(encoded_v1.starts_with(b"pqvcs/view/v1\0"));
    assert_eq!(View::decode(&encoded_v1).unwrap(), v);
    assert!(View::new(id(1), vec![(b"m".to_vec(), id(2)), (b"m".to_vec(), id(2))]).is_err());

    let v2 = View::new_with_tags(
        id(1),
        vec![(b"main".to_vec(), id(2))],
        vec![(b"v2.0".to_vec(), id(4)), (b"v1.0".to_vec(), id(3))],
    )
    .unwrap();
    assert_eq!(v2.tags()[0].0, b"v1.0");
    assert_eq!(v2.tag(b"v2.0"), Some(&id(4)));
    assert_eq!(v2.tag(b"missing"), None);
    let encoded_v2 = v2.encode().unwrap();
    assert!(encoded_v2.starts_with(b"pqvcs/view/v2\0"));
    assert_eq!(View::decode(&encoded_v2).unwrap(), v2);
    assert!(View::new_with_tags(
        id(1),
        vec![],
        vec![(b"v1".to_vec(), id(2)), (b"v1".to_vec(), id(3))]
    )
    .is_err());
}

#[test]
fn conflict_side_may_hold_a_submodule() {
    let side = ConflictSide::entry(EntryKind::Submodule, id(3));
    let c = Conflict {
        origin: ConflictOrigin::UndoRun,
        base: ConflictSide::absent(),
        current: side.clone(),
        other: ConflictSide::entry(EntryKind::Directory, id(4)),
    };
    assert_eq!(Conflict::decode(&c.encode().unwrap()).unwrap(), c);

    // The side on its own: kind 6 on the wire, then the target, and the
    // decoder gives back the same value.
    let mut e = Encoder::new(DomainTag::CONFLICT);
    side.encode_into(&mut e);
    let enc = e.finish().unwrap();
    let tag = b"pqvcs/conflict/v1\0".len();
    assert_eq!(enc.get(tag..tag + 8), Some(&6u64.to_be_bytes()[..]));
    let mut d = Decoder::new(&enc, DomainTag::CONFLICT).unwrap();
    assert_eq!(ConflictSide::decode_from(&mut d).unwrap(), side);
    assert_eq!(d.finish(), Ok(()));
}

#[test]
fn conflict_sides_must_agree() {
    let c = Conflict {
        origin: ConflictOrigin::UndoRun,
        base: ConflictSide::entry(EntryKind::File, id(1)),
        current: ConflictSide::absent(),
        other: ConflictSide::entry(EntryKind::Symlink, id(2)),
    };
    assert_eq!(Conflict::decode(&c.encode().unwrap()).unwrap(), c);
    for side in [
        ConflictSide {
            kind: Some(EntryKind::File),
            target: None,
        },
        ConflictSide {
            kind: None,
            target: Some(id(1)),
        },
        ConflictSide::entry(EntryKind::Conflict, id(1)),
    ] {
        let bad = Conflict {
            current: side,
            ..c.clone()
        };
        assert!(matches!(
            bad.encode(),
            Err(PrimitiveError::InvalidParams(_))
        ));
    }
    // The same three cases built by hand are invalid values.
    for (kind, with_id) in [(1u64, false), (0, true), (5, true), (7, true)] {
        let mut e = Encoder::new(DomainTag::CONFLICT);
        e.u64(1);
        for _ in 0..3 {
            e.u64(kind);
            encode_optional_object_id(&mut e, with_id.then(|| id(1)).as_ref());
        }
        assert!(matches!(
            Conflict::decode(&e.finish().unwrap()),
            Err(DecodeError::InvalidValue { .. })
        ));
    }
    for origin in [
        ConflictOrigin::UndoRun,
        ConflictOrigin::Merge,
        ConflictOrigin::Rebase,
    ] {
        let round = Conflict {
            origin,
            ..c.clone()
        };
        assert_eq!(Conflict::decode(&round.encode().unwrap()).unwrap(), round);
    }
    let mut e = Encoder::new(DomainTag::CONFLICT);
    e.u64(4);
    assert_eq!(
        Conflict::decode(&e.finish().unwrap()),
        Err(DecodeError::InvalidValue {
            field: "conflict origin"
        })
    );
}

#[test]
fn multi_conflict_round_trips_and_validates_invariants() {
    let mc = MultiConflict {
        origin: ConflictOrigin::Merge,
        bases: vec![
            ConflictSide::entry(EntryKind::File, id(1)),
            ConflictSide::entry(EntryKind::File, id(1)),
        ],
        adds: vec![
            ConflictSide::entry(EntryKind::File, id(2)),
            ConflictSide::entry(EntryKind::File, id(3)),
            ConflictSide::absent(),
        ],
    };
    assert!(mc.is_multi_sided());
    assert!(mc.to_v1().is_none());

    let encoded = mc.encode().unwrap();
    assert!(encoded.starts_with(b"pqvcs/conflict/v2\0"));
    assert_eq!(MultiConflict::decode(&encoded).unwrap(), mc);
    assert_eq!(MultiConflict::decode_any(&encoded).unwrap(), mc);
    assert_eq!(mc.encode_minimal().unwrap(), encoded);

    // A 3-term MultiConflict encodes minimally as v1 and decodes back via decode_any.
    let three_term = MultiConflict {
        origin: ConflictOrigin::Rebase,
        bases: vec![ConflictSide::entry(EntryKind::File, id(1))],
        adds: vec![
            ConflictSide::entry(EntryKind::File, id(2)),
            ConflictSide::entry(EntryKind::File, id(3)),
        ],
    };
    assert!(!three_term.is_multi_sided());
    let minimal = three_term.encode_minimal().unwrap();
    assert!(minimal.starts_with(b"pqvcs/conflict/v1\0"));
    assert_eq!(MultiConflict::decode_any(&minimal).unwrap(), three_term);

    // Nested EntryKind::Conflict inside any side is refused.
    let nested = MultiConflict {
        origin: ConflictOrigin::Merge,
        bases: vec![ConflictSide::entry(EntryKind::File, id(1))],
        adds: vec![
            ConflictSide::entry(EntryKind::Conflict, id(2)),
            ConflictSide::entry(EntryKind::File, id(3)),
        ],
    };
    assert!(matches!(
        nested.encode(),
        Err(PrimitiveError::InvalidParams(_))
    ));

    // Invalid term counts are rejected on both encode and decode.
    for (bases, adds) in [
        (vec![], vec![ConflictSide::absent()]),
        (vec![ConflictSide::absent()], vec![ConflictSide::absent()]),
        (
            vec![ConflictSide::absent()],
            vec![
                ConflictSide::absent(),
                ConflictSide::absent(),
                ConflictSide::absent(),
            ],
        ),
    ] {
        let bad = MultiConflict {
            origin: ConflictOrigin::Merge,
            bases: bases.clone(),
            adds: adds.clone(),
        };
        assert!(matches!(
            bad.encode(),
            Err(PrimitiveError::InvalidParams(_))
        ));

        let mut e = Encoder::new(DomainTag::CONFLICT_V2);
        e.u64(ConflictOrigin::Merge.code());
        e.list(&bases, |e, s| s.encode_into(e));
        e.list(&adds, |e, s| s.encode_into(e));
        assert!(matches!(
            MultiConflict::decode(&e.finish().unwrap()),
            Err(DecodeError::InvalidValue {
                field: "multi-conflict term counts"
            })
        ));
    }
}

#[test]
fn view_v3_workspaces_round_trip_and_compat() {
    let ws_id = |byte: u8| ObjectId::of_encoded(HashAlgorithm::Sha384, &[byte]);
    let v3 = View::new_with_workspaces(
        ws_id(1),
        vec![(b"main".to_vec(), ws_id(2))],
        vec![(b"v1".to_vec(), ws_id(3))],
        vec![
            (b"agent-b".to_vec(), ws_id(5)),
            (b"agent-a".to_vec(), ws_id(4)),
        ],
    )
    .unwrap();
    let encoded = v3.encode().unwrap();
    assert!(encoded.starts_with(b"pqvcs/view/v3\0"));
    let decoded = View::decode(&encoded).unwrap();
    assert_eq!(decoded, v3);
    assert_eq!(decoded.workspace(b"default"), Some(&ws_id(1)));
    assert_eq!(decoded.workspace(b"agent-a"), Some(&ws_id(4)));
    assert_eq!(decoded.workspace(b"agent-b"), Some(&ws_id(5)));
    assert_eq!(decoded.workspace(b"missing"), None);

    // Removing all secondary workspaces reverts canonical encoding to v2/v1.
    let back_to_v2 = v3
        .without_workspace(b"agent-a")
        .unwrap()
        .without_workspace(b"agent-b")
        .unwrap();
    assert!(back_to_v2.encode().unwrap().starts_with(b"pqvcs/view/v2\0"));
    let updated = v3.with_workspace_revision(b"agent-a", ws_id(9)).unwrap();
    assert_eq!(updated.workspace(b"agent-a"), Some(&ws_id(9)));
    assert_eq!(updated.workspace(b"agent-b"), Some(&ws_id(5)));

    // Reject duplicate, empty, or "default" secondary workspace names.
    assert!(View::new_with_workspaces(
        ws_id(1),
        vec![],
        vec![],
        vec![(b"default".to_vec(), ws_id(2))]
    )
    .is_err());
    assert!(
        View::new_with_workspaces(ws_id(1), vec![], vec![], vec![(b"".to_vec(), ws_id(2))])
            .is_err()
    );
    assert!(View::new_with_workspaces(
        ws_id(1),
        vec![],
        vec![],
        vec![(b"ws".to_vec(), ws_id(2)), (b"ws".to_vec(), ws_id(3))]
    )
    .is_err());
}
