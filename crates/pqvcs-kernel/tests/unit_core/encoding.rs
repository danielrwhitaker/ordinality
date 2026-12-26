const MAX_REPORTED_TAG: usize = 64;
use pqvcs_kernel::encoding::{Decoder, DomainTag, Encoder};
use pqvcs_kernel::error::DecodeError;

fn tagged(tag: DomainTag, body: &[u8]) -> Vec<u8> {
    let mut v = tag.name().as_bytes().to_vec();
    v.push(0);
    v.extend_from_slice(body);
    v
}

#[test]
fn tag_table_matches_design() {
    let expected = [
        (DomainTag::BLOB, "pqvcs/blob/v1"),
        (DomainTag::CHUNK, "pqvcs/chunk/v1"),
        (DomainTag::FILE_MANIFEST, "pqvcs/manifest/v1"),
        (DomainTag::ACTION, "pqvcs/action/v1"),
        (DomainTag::ENVELOPE, "pqvcs/envelope/v1"),
        (DomainTag::IDENTITY, "pqvcs/identity/v1"),
        (DomainTag::APPROVAL, "pqvcs/approval/v1"),
        (DomainTag::DELEGATION, "pqvcs/delegation/v1"),
        (DomainTag::LOCAL_OP, "pqvcs/localop/v1"),
        (DomainTag::CHECKPOINT, "pqvcs/checkpoint/v1"),
        (DomainTag::LOG_KEY_CERT, "pqvcs/logkeycert/v1"),
        (DomainTag::ROOT_DIGEST, "pqvcs/rootdigest/v1"),
        (DomainTag::STORED_ENTRY, "pqvcs/storedentry/v1"),
        (DomainTag::ARTIFACT_SIG, "pqvcs/artifactsig/v1"),
        (DomainTag::ARTIFACT_SIG_FILE, "pqvcs/artifactsigfile/v1"),
        (DomainTag::SECRET_KEY, "pqvcs/secretkey/v1"),
        (DomainTag::TREE, "pqvcs/tree/v1"),
        (DomainTag::CHANGE, "pqvcs/change/v1"),
        (DomainTag::VIEW, "pqvcs/view/v1"),
        (DomainTag::VIEW_V2, "pqvcs/view/v2"),
        (DomainTag::VIEW_V3, "pqvcs/view/v3"),
        (DomainTag::CONFLICT, "pqvcs/conflict/v1"),
        (DomainTag::CONFLICT_V2, "pqvcs/conflict/v2"),
        (DomainTag::STORED_RECORD, "pqvcs/storedrecord/v1"),
        (DomainTag::PUBLIC_KEY, "pqvcs/publickey/v1"),
        (DomainTag::WC_STATE, "pqvcs/wcstate/v1"),
        (DomainTag::GIT_COMMIT, "pqvcs/gitcommit/v1"),
        (DomainTag::GIT_SYNC, "pqvcs/gitsync/v1"),
        (DomainTag::GIT_LINK, "pqvcs/gitlink/v1"),
        (
            DomainTag::AGENT_CHANGE_WARRANT,
            "pqvcs/agent-change-warrant/v1",
        ),
        (
            DomainTag::HOSTED_POLICY_RELEASE,
            "pqvcs/hosted-policy-release/v2",
        ),
        (
            DomainTag::HOSTED_POLICY_DECISION,
            "pqvcs/hosted-policy-decision/v1",
        ),
        (DomainTag::OPLOG_CHECKPOINT, "pqvcs/oplog-checkpoint/v1"),
    ];
    assert_eq!(DomainTag::ALL.len(), expected.len());
    for ((tag, name), listed) in expected.iter().zip(DomainTag::ALL) {
        assert_eq!(tag.name(), *name);
        assert_eq!(*tag, listed);
    }
}

#[test]
fn tags_have_the_required_form_and_are_distinct() {
    for (i, tag) in DomainTag::ALL.iter().enumerate() {
        let name = tag.name();
        assert!(name.is_ascii());
        assert!(!name.contains('\0'));
        let parts: Vec<&str> = name.split('/').collect();
        assert_eq!(parts.len(), 3, "{name}");
        assert_eq!(parts[0], "pqvcs");
        assert!(!parts[1].is_empty());
        let version = parts[2].strip_prefix('v').unwrap();
        assert!(!version.is_empty() && version.bytes().all(|b| b.is_ascii_digit()));
        for other in &DomainTag::ALL[i + 1..] {
            assert_ne!(name, other.name());
        }
    }
}

#[test]
fn encoder_writes_tag_then_zero_byte_first() {
    for tag in DomainTag::ALL {
        let out = Encoder::new(tag).finish().unwrap();
        assert_eq!(out, tagged(tag, &[]));
    }
}

#[test]
fn absent_field_is_a_zero_length_byte_string() {
    let mut e = Encoder::new(DomainTag::BLOB);
    e.absent();
    assert_eq!(e.finish().unwrap(), tagged(DomainTag::BLOB, &[0, 0, 0, 0]));

    let mut e = Encoder::new(DomainTag::BLOB);
    e.optional(None);
    assert_eq!(e.finish().unwrap(), tagged(DomainTag::BLOB, &[0, 0, 0, 0]));

    let input = tagged(DomainTag::BLOB, &[0, 0, 0, 0]);
    let mut d = Decoder::new(&input, DomainTag::BLOB).unwrap();
    assert_eq!(d.optional().unwrap(), None);
    d.finish().unwrap();
}

#[test]
fn field_encodings_follow_the_rules() {
    let mut e = Encoder::new(DomainTag::CHUNK);
    e.bytes(b"abc");
    e.u64(0x0102_0304_0506_0708);
    e.list(&[1u64, 2], |e, v| e.u64(*v));
    e.list(&[b"x".as_slice(), b""], |e, b| e.bytes(b));
    let out = e.finish().unwrap();
    let body: Vec<u8> = [
        &[0, 0, 0, 3][..],
        b"abc",
        &[1, 2, 3, 4, 5, 6, 7, 8],
        &[0, 0, 0, 2],
        &[0, 0, 0, 0, 0, 0, 0, 1],
        &[0, 0, 0, 0, 0, 0, 0, 2],
        &[0, 0, 0, 2],
        &[0, 0, 0, 1],
        b"x",
        &[0, 0, 0, 0],
    ]
    .concat();
    assert_eq!(out, tagged(DomainTag::CHUNK, &body));

    let mut d = Decoder::new(&out, DomainTag::CHUNK).unwrap();
    assert_eq!(d.bytes().unwrap(), b"abc");
    assert_eq!(d.u64().unwrap(), 0x0102_0304_0506_0708);
    assert_eq!(d.list(Decoder::MIN_U64_LEN, |d| d.u64()).unwrap(), [1, 2]);
    let strings = d.list(Decoder::MIN_BYTES_LEN, |d| d.bytes()).unwrap();
    assert_eq!(strings, [b"x".as_slice(), b""]);
    d.finish().unwrap();
}

#[test]
fn trailing_bytes_are_rejected() {
    let input = tagged(DomainTag::BLOB, &[0, 0, 0, 0, 9]);
    let mut d = Decoder::new(&input, DomainTag::BLOB).unwrap();
    d.bytes().unwrap();
    assert_eq!(d.finish(), Err(DecodeError::TrailingBytes));
}

#[test]
fn short_fixed_size_reads_are_truncated() {
    let input = tagged(DomainTag::BLOB, &[0, 0, 1]);
    let mut d = Decoder::new(&input, DomainTag::BLOB).unwrap();
    assert_eq!(d.bytes(), Err(DecodeError::Truncated));

    let input = tagged(DomainTag::BLOB, &[0; 7]);
    let mut d = Decoder::new(&input, DomainTag::BLOB).unwrap();
    assert_eq!(d.u64(), Err(DecodeError::Truncated));
}

#[test]
fn cut_off_tag_is_truncated() {
    let full = tagged(DomainTag::BLOB, &[]);
    for n in 0..full.len() {
        let err = Decoder::new(&full[..n], DomainTag::BLOB).unwrap_err();
        assert_eq!(err, DecodeError::Truncated, "prefix length {n}");
    }
}

#[test]
fn other_tags_and_versions_are_unknown() {
    for input in [
        &b"pqvcs/blob/v2\0"[..],
        b"pqvcs/blob\0",
        b"pqvcs/blob/v1x\0",
        b"\0",
        b"hello",
        b"pqvcs/chunk/v1\0",
    ] {
        let err = Decoder::new(input, DomainTag::BLOB).unwrap_err();
        assert!(
            matches!(err, DecodeError::UnknownRecord { .. }),
            "{input:?}: {err:?}"
        );
    }
    let err = Decoder::new(b"pqvcs/blob/v9\0rest", DomainTag::BLOB).unwrap_err();
    assert_eq!(
        err,
        DecodeError::UnknownRecord {
            tag: b"pqvcs/blob/v9".to_vec()
        }
    );
}

#[test]
fn reported_unknown_tag_is_bounded() {
    let input = vec![b'a'; 10_000];
    match Decoder::new(&input, DomainTag::BLOB) {
        Err(DecodeError::UnknownRecord { tag }) => assert_eq!(tag.len(), MAX_REPORTED_TAG),
        other => panic!("unexpected {other:?}"),
    }
}

#[test]
fn oversized_length_prefix_is_rejected() {
    let input = tagged(DomainTag::BLOB, &[0xFF, 0xFF, 0xFF, 0xFF, 1, 2, 3]);
    let mut d = Decoder::new(&input, DomainTag::BLOB).unwrap();
    assert_eq!(d.bytes(), Err(DecodeError::LengthExceedsInput));
    let mut d = Decoder::new(&input, DomainTag::BLOB).unwrap();
    assert_eq!(d.optional(), Err(DecodeError::LengthExceedsInput));
}

#[test]
fn oversized_count_prefix_is_rejected_before_any_item() {
    let input = tagged(DomainTag::BLOB, &[0xFF, 0xFF, 0xFF, 0xFF, 0, 0, 0, 0]);
    let mut calls = 0;
    let mut d = Decoder::new(&input, DomainTag::BLOB).unwrap();
    let r = d.list(Decoder::MIN_BYTES_LEN, |d| {
        calls += 1;
        d.bytes().map(<[u8]>::to_vec)
    });
    assert_eq!(r, Err(DecodeError::CountExceedsInput));
    assert_eq!(calls, 0);

    // Two u64 items need 16 bytes; 12 remain.
    let input = tagged(DomainTag::BLOB, &[&[0, 0, 0, 2][..], &[0; 12]].concat());
    let mut d = Decoder::new(&input, DomainTag::BLOB).unwrap();
    assert_eq!(
        d.list(Decoder::MIN_U64_LEN, |d| d.u64()),
        Err(DecodeError::CountExceedsInput)
    );

    // A zero minimum is treated as one byte per item.
    let input = tagged(DomainTag::BLOB, &[0, 0, 0, 5, 0, 0]);
    let mut d = Decoder::new(&input, DomainTag::BLOB).unwrap();
    assert_eq!(d.list(0, |d| d.u64()), Err(DecodeError::CountExceedsInput));
}

#[test]
fn empty_list_round_trips() {
    let mut e = Encoder::new(DomainTag::BLOB);
    e.list::<u64>(&[], |e, v| e.u64(*v));
    let out = e.finish().unwrap();
    assert_eq!(out, tagged(DomainTag::BLOB, &[0, 0, 0, 0]));
    let mut d = Decoder::new(&out, DomainTag::BLOB).unwrap();
    assert!(d
        .list(Decoder::MIN_U64_LEN, |d| d.u64())
        .unwrap()
        .is_empty());
    d.finish().unwrap();
}

#[test]
fn list_iter_matches_list_encoding() {
    let items = [10u64, 20, 30];
    let mut from_slice = Encoder::new(DomainTag::BLOB);
    from_slice.list(&items, |e, v| e.u64(*v));
    let mut from_iter = Encoder::new(DomainTag::BLOB);
    from_iter.list_iter(items.iter().copied(), |e, v| e.u64(v));
    assert_eq!(from_slice.finish().unwrap(), from_iter.finish().unwrap());

    let mut empty_slice = Encoder::new(DomainTag::BLOB);
    empty_slice.list::<u64>(&[], |e, v| e.u64(*v));
    let mut empty_iter = Encoder::new(DomainTag::BLOB);
    empty_iter.list_iter(std::iter::empty::<u64>(), |e, v| e.u64(v));
    assert_eq!(empty_slice.finish().unwrap(), empty_iter.finish().unwrap());
}

#[test]
fn debug_output_shows_sizes_not_contents() {
    let mut e = Encoder::new(DomainTag::BLOB);
    e.bytes(b"secret-ish");
    assert!(!format!("{e:?}").contains("secret"));
    let input = tagged(DomainTag::BLOB, b"abc");
    let d = Decoder::new(&input, DomainTag::BLOB).unwrap();
    assert_eq!(format!("{d:?}"), "Decoder { remaining: 3 }");
}

#[test]
fn bytes_concat_matches_bytes() {
    for (a, b) in [
        (&b"hello"[..], &b" world"[..]),
        (&b""[..], &b"only-b"[..]),
        (&b"only-a"[..], &b""[..]),
        (&b""[..], &b""[..]),
    ] {
        let mut expected = Encoder::new(DomainTag::BLOB);
        expected.bytes(&[a, b].concat());
        let mut actual = Encoder::new(DomainTag::BLOB);
        actual.bytes_concat(a, b);
        assert_eq!(actual.finish().unwrap(), expected.finish().unwrap());
    }
}
