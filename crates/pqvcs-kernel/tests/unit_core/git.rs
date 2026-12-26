use pqvcs_kernel::encoding::{Canonical, DomainTag, Encoder};
use pqvcs_kernel::error::DecodeError;
use pqvcs_kernel::git::{
    git_object_id, parse_commit_body, ForeignEntry, GitCommitRecord, GitId, GitLink, GitObjectType,
    GitSyncRecord, HeadState, ObjectFormat, Origin,
};
use pqvcs_kernel::hash::ObjectId;
use pqvcs_kernel::history::ChangeId;

use pqvcs_kernel::git::invalid;
use pqvcs_kernel::hash::HashAlgorithm;

fn git_id(format: ObjectFormat, fill: u8) -> GitId {
    GitId::new(format, &vec![fill; format.digest_len()]).unwrap()
}

fn object_id(n: u8) -> ObjectId {
    ObjectId::of_encoded(HashAlgorithm::Sha384, &[n])
}

#[test]
fn git_object_id_empty_blob_and_tree_known_answers() {
    for (format, blob, tree) in [
        (
            ObjectFormat::Sha1,
            "e69de29bb2d1d6434b8b29ae775ad8c2e48c5391",
            "4b825dc642cb6eb9a060e54bf8d69288fbee4904",
        ),
        (
            ObjectFormat::Sha256,
            "473a0f4c3be8a93681a267e3b1e9a7dcda1185436fe141f7749120a303721813",
            "6ef19b41225c5369f1c104d45d8d85efa9b057b53b14b4b9b939dd74decc5321",
        ),
    ] {
        assert_eq!(
            hex::encode(git_object_id(format, GitObjectType::Blob, b"").bytes()),
            blob
        );
        assert_eq!(
            hex::encode(git_object_id(format, GitObjectType::Tree, b"").bytes()),
            tree
        );
    }
}

#[test]
fn git_records_round_trip() {
    let id = git_id(ObjectFormat::Sha1, 1);
    let revision = object_id(2);
    let foreign = vec![
        ForeignEntry {
            path: b"b".to_vec(),
            mode: 0o100644,
            id: git_id(ObjectFormat::Sha1, 3),
        },
        ForeignEntry {
            path: b"a".to_vec(),
            mode: 0o040000,
            id: git_id(ObjectFormat::Sha1, 4),
        },
    ];
    let commit = GitCommitRecord::with_boundary_parents(
        id.clone(),
        b"commit body".to_vec(),
        revision.clone(),
        Origin::Observed,
        foreign,
        vec![git_id(ObjectFormat::Sha1, 9), git_id(ObjectFormat::Sha1, 5)],
    )
    .unwrap();
    assert_eq!(commit.foreign_entries()[0].path, b"a");
    assert_eq!(
        commit.boundary_parents(),
        &[git_id(ObjectFormat::Sha1, 5), git_id(ObjectFormat::Sha1, 9)]
    );
    assert_eq!(
        GitCommitRecord::decode(&commit.encode().unwrap()).unwrap(),
        commit
    );

    assert!(GitCommitRecord::with_boundary_parents(
        id.clone(),
        b"commit body".to_vec(),
        revision.clone(),
        Origin::Observed,
        vec![],
        vec![git_id(ObjectFormat::Sha1, 5), git_id(ObjectFormat::Sha1, 5)],
    )
    .is_err());
    assert!(GitCommitRecord::with_boundary_parents(
        id.clone(),
        b"commit body".to_vec(),
        revision.clone(),
        Origin::Observed,
        vec![],
        vec![git_id(ObjectFormat::Sha256, 5)],
    )
    .is_err());

    let refs = vec![
        (b"refs/heads/z".to_vec(), id.clone()),
        (b"refs/heads/a".to_vec(), id.clone()),
    ];
    for head in [
        HeadState::Attached(b"refs/heads/main".to_vec()),
        HeadState::Detached(id.clone()),
        HeadState::Unborn(b"refs/heads/new".to_vec()),
    ] {
        let sync = GitSyncRecord::new(
            ObjectFormat::Sha1,
            head,
            refs.clone(),
            vec![revision.clone()],
            vec![revision.clone()],
        )
        .unwrap();
        assert_eq!(sync.refs()[0].0, b"refs/heads/a");
        assert_eq!(
            GitSyncRecord::decode(&sync.encode().unwrap()).unwrap(),
            sync
        );
    }

    let link = GitLink { id };
    assert_eq!(GitLink::decode(&link.encode().unwrap()).unwrap(), link);
}

#[test]
fn decoders_reject_invalid_numbers_and_git_id_lengths() {
    let mut e = Encoder::new(DomainTag::GIT_COMMIT);
    e.u64(3);
    assert_eq!(
        GitCommitRecord::decode(&e.finish().unwrap()),
        Err(invalid("object format"))
    );

    let mut e = Encoder::new(DomainTag::GIT_COMMIT);
    e.u64(1);
    e.bytes(&[0; 19]);
    assert_eq!(
        GitCommitRecord::decode(&e.finish().unwrap()),
        Err(invalid("git id"))
    );

    let mut e = Encoder::new(DomainTag::GIT_COMMIT);
    e.u64(1);
    e.bytes(&[0; 20]);
    e.bytes(b"");
    object_id(1).encode_into(&mut e);
    e.u64(3);
    assert_eq!(
        GitCommitRecord::decode(&e.finish().unwrap()),
        Err(invalid("origin"))
    );

    let mut e = Encoder::new(DomainTag::GIT_SYNC);
    e.u64(1);
    e.u64(4);
    e.bytes(b"");
    assert_eq!(
        GitSyncRecord::decode(&e.finish().unwrap()),
        Err(invalid("head kind"))
    );

    let mut e = Encoder::new(DomainTag::GIT_SYNC);
    e.u64(1);
    e.u64(2);
    e.bytes(&[0; 19]);
    assert_eq!(
        GitSyncRecord::decode(&e.finish().unwrap()),
        Err(invalid("head git id"))
    );

    let mut e = Encoder::new(DomainTag::GIT_LINK);
    e.u64(2);
    e.bytes(&[0; 20]);
    assert_eq!(
        GitLink::decode(&e.finish().unwrap()),
        Err(invalid("git id"))
    );
}

#[test]
fn decoders_reject_unsorted_and_repeated_lists() {
    let revision = object_id(1);
    for paths in [(b"b", b"a"), (b"a", b"a")] {
        let entries = vec![
            (paths.0.to_vec(), 0o100644u32, vec![2; 20]),
            (paths.1.to_vec(), 0o100644u32, vec![3; 20]),
        ];
        let mut e = Encoder::new(DomainTag::GIT_COMMIT);
        e.u64(1);
        e.bytes(&[1; 20]);
        e.bytes(b"");
        revision.clone().encode_into(&mut e);
        e.u64(1);
        e.list(&entries, |e, (path, mode, id)| {
            e.bytes(path);
            e.u64(u64::from(*mode));
            e.bytes(id);
        });
        e.list::<&[u8]>(&[], |e, id| e.bytes(id));
        assert_eq!(
            GitCommitRecord::decode(&e.finish().unwrap()),
            Err(invalid("foreign entry order"))
        );
    }

    for parents in [([3u8; 20], [2u8; 20]), ([2u8; 20], [2u8; 20])] {
        let mut e = Encoder::new(DomainTag::GIT_COMMIT);
        e.u64(1);
        e.bytes(&[1; 20]);
        e.bytes(b"");
        revision.clone().encode_into(&mut e);
        e.u64(1);
        e.list::<u8>(&[], |_, _| {});
        e.list(&[parents.0, parents.1], |e, id| e.bytes(id));
        assert_eq!(
            GitCommitRecord::decode(&e.finish().unwrap()),
            Err(invalid("boundary parent order"))
        );
    }

    let refs = vec![
        (b"refs/heads/z".to_vec(), vec![1; 20]),
        (b"refs/heads/a".to_vec(), vec![2; 20]),
    ];
    let empty: Vec<ObjectId> = vec![];
    let mut e = Encoder::new(DomainTag::GIT_SYNC);
    e.u64(1);
    e.u64(1);
    e.bytes(b"refs/heads/main");
    e.list(&refs, |e, (name, id)| {
        e.bytes(name);
        e.bytes(id);
    });
    e.list(&empty, |e, id: &ObjectId| id.encode_into(e));
    e.list(&empty, |e, id: &ObjectId| id.encode_into(e));
    assert_eq!(
        GitSyncRecord::decode(&e.finish().unwrap()),
        Err(invalid("ref order"))
    );
}

#[test]
fn git_sync_record_accepts_only_managed_ref_names() {
    let id = git_id(ObjectFormat::Sha1, 1);
    let empty: Vec<ObjectId> = vec![];
    let encoded = |name: &[u8]| {
        let mut e = Encoder::new(DomainTag::GIT_SYNC);
        e.u64(1);
        e.u64(1);
        e.bytes(b"refs/heads/main");
        e.list(&[name], |e, name| {
            e.bytes(name);
            e.bytes(&[1; 20]);
        });
        e.list(&empty, |e, id: &ObjectId| id.encode_into(e));
        e.list(&empty, |e, id: &ObjectId| id.encode_into(e));
        e.finish().unwrap()
    };
    let head = HeadState::Attached(b"refs/heads/main".to_vec());
    for good in [
        &b"refs/heads/main"[..],
        b"refs/heads/feature/x",
        b"refs/ord/parked/main/1",
        b"refs/ord/parked/feature/x/12",
        b"refs/ord/parked/HEAD/3",
        b"refs/tags/v1",
        b"refs/tags/release/v1.0.0",
        b"refs/remotes/origin/main",
        b"refs/remotes/upstream/feature/x",
    ] {
        let sync = GitSyncRecord::new(
            ObjectFormat::Sha1,
            head.clone(),
            vec![(good.to_vec(), id.clone())],
            vec![],
            vec![],
        )
        .unwrap();
        assert_eq!(GitSyncRecord::decode(&encoded(good)).unwrap(), sync);
    }
    for bad in [
        &b"refs/tags/"[..],
        b"HEAD",
        b"refs/heads/",
        b"refs/remotes/",
        b"refs/remotes/origin",
        b"refs/remotes/origin/",
        b"refs/remotes//main",
        b"refs/remotes/origin/HEAD",
        b"refs/notes/commits",
        b"refs/ord/other",
        b"refs/ord/parked/main",
        b"refs/ord/parked/main/",
        b"refs/ord/parked//1",
        b"refs/ord/parked/main/x1",
    ] {
        assert!(GitSyncRecord::new(
            ObjectFormat::Sha1,
            head.clone(),
            vec![(bad.to_vec(), id.clone())],
            vec![],
            vec![],
        )
        .is_err());
        assert_eq!(
            GitSyncRecord::decode(&encoded(bad)),
            Err(invalid("ref name"))
        );
    }
}

#[test]
fn parse_commit_body_reads_parents_multiline_headers_and_ord_change() {
    let tree = "11".repeat(20);
    let parent1 = "22".repeat(20);
    let parent2 = "33".repeat(20);
    let change = "z".repeat(32);
    let body = format!(
        "tree {tree}\nparent {parent1}\nparent {parent2}\nauthor A <a@example> 111 +0000\ncommitter C <c@example> 1234567890 +0000\ngpgsig -----BEGIN PGP SIGNATURE-----\n first continuation\n second continuation\nord-change {change}\n\nmessage line\nsecond\n"
    );
    let parsed = parse_commit_body(ObjectFormat::Sha1, body.as_bytes()).unwrap();
    assert_eq!(hex::encode(parsed.tree.bytes()), tree);
    assert_eq!(parsed.parents.len(), 2);
    assert_eq!(hex::encode(parsed.parents[0].bytes()), parent1);
    assert_eq!(hex::encode(parsed.parents[1].bytes()), parent2);
    assert_eq!(parsed.author, b"A <a@example> 111 +0000");
    assert_eq!(parsed.committer, b"C <c@example> 1234567890 +0000");
    assert_eq!(parsed.committer_time, Some(1234567890));
    assert_eq!(parsed.ord_change, Some(ChangeId([0; 16])));
    assert_eq!(parsed.message, b"message line\nsecond\n");

    let malformed = body.replace(&change, "not-a-change-id");
    assert_eq!(
        parse_commit_body(ObjectFormat::Sha1, malformed.as_bytes())
            .unwrap()
            .ord_change,
        None
    );
}

/// Pins what the `pqvcs/gitsync/v1` decoder accepts today: the commits
/// list is only a list of Object_IDs, so it is neither sorted nor
/// deduplicated on decode.
#[test]
fn git_sync_record_commits_need_no_order_and_may_repeat() {
    let a = object_id(2);
    let b = object_id(3);
    let commits = vec![b.clone(), a.clone(), a.clone()];
    let sync = GitSyncRecord::new(
        ObjectFormat::Sha1,
        HeadState::Attached(b"refs/heads/main".to_vec()),
        vec![(b"refs/heads/main".to_vec(), git_id(ObjectFormat::Sha1, 1))],
        commits.clone(),
        vec![object_id(1)],
    )
    .unwrap();
    assert_eq!(sync.commits, commits);
    let decoded = GitSyncRecord::decode(&sync.encode().unwrap()).unwrap();
    assert_eq!(decoded, sync);
    assert_eq!(decoded.commits, vec![b, a.clone(), a]);
}

/// Pins the `pqvcs/gitcommit/v1` decoder: a foreign entry's mode is a
/// `u64` on the wire but must fit in a `u32`, and a mode of 0 with an
/// empty path is accepted as written today.
#[test]
fn foreign_entry_mode_must_fit_in_u32() {
    let revision = object_id(1);
    let encoded = |path: &[u8], mode: u64| {
        let mut e = Encoder::new(DomainTag::GIT_COMMIT);
        e.u64(1);
        e.bytes(&[1; 20]);
        e.bytes(b"body");
        revision.encode_into(&mut e);
        e.u64(1);
        let entries = [(path.to_vec(), mode, vec![2u8; 20])];
        e.list(&entries, |e, (path, mode, id)| {
            e.bytes(path);
            e.u64(*mode);
            e.bytes(id);
        });
        e.list::<&[u8]>(&[], |e, id| e.bytes(id));
        e.finish().unwrap()
    };

    assert_eq!(
        GitCommitRecord::decode(&encoded(b"a", u64::from(u32::MAX) + 1)),
        Err(invalid("foreign entry mode"))
    );

    let decoded = GitCommitRecord::decode(&encoded(b"a", u64::from(u32::MAX))).unwrap();
    assert_eq!(decoded.id, git_id(ObjectFormat::Sha1, 1));
    assert_eq!(decoded.body, b"body");
    assert_eq!(decoded.revision, object_id(1));
    assert_eq!(decoded.origin, Origin::Exported);
    assert_eq!(decoded.foreign_entries().len(), 1);
    assert_eq!(decoded.foreign_entries()[0].path, b"a");
    assert_eq!(decoded.foreign_entries()[0].mode, u32::MAX);
    assert_eq!(
        decoded.foreign_entries()[0].id,
        git_id(ObjectFormat::Sha1, 2)
    );

    let decoded = GitCommitRecord::decode(&encoded(b"", 0)).unwrap();
    assert_eq!(decoded.foreign_entries().len(), 1);
    assert!(decoded.foreign_entries()[0].path.is_empty());
    assert_eq!(decoded.foreign_entries()[0].mode, 0);
}

#[test]
fn parse_commit_body_rejects_bad_header_structure() {
    let tree = "11".repeat(20);
    let parent = "22".repeat(20);
    let author = "author A <a@example> 1 +0000\n";
    let committer = "committer C <c@example> 2 +0000\n";
    let valid_head = format!("tree {tree}\n{author}{committer}");
    let cases: Vec<(String, DecodeError)> = vec![
        (
            format!("{author}{committer}\nmessage\n"),
            invalid("commit tree"),
        ),
        (
            format!("tree 11\n{author}{committer}\nmessage\n"),
            invalid("commit tree"),
        ),
        (
            format!("tree {}\n{author}{committer}\nmessage\n", "zz".repeat(20)),
            invalid("commit tree"),
        ),
        (
            format!("tree {tree}\nparent zz\n{author}{committer}\nmessage\n"),
            invalid("commit parent"),
        ),
        (
            format!("tree {tree}\nparent {parent}\n\nmessage\n"),
            invalid("commit headers"),
        ),
        (
            format!("tree {tree}\n{committer}\nmessage\n"),
            invalid("commit author"),
        ),
        (
            format!("tree {tree}\nparent {parent}\n"),
            DecodeError::Truncated,
        ),
        (
            format!("tree {tree}\n{author}unexpected\n\nmessage\n"),
            invalid("commit committer"),
        ),
        (
            format!("tree {tree}\n{author}\nmessage\n"),
            invalid("commit headers"),
        ),
        (format!("tree {tree}\n{author}"), DecodeError::Truncated),
        (
            format!("{valid_head}tree {tree}\n\nmessage\n"),
            invalid("commit tree"),
        ),
        (
            format!("{valid_head}parent {parent}\n\nmessage\n"),
            invalid("commit parent"),
        ),
        (
            format!("{valid_head}{author}\nmessage\n"),
            invalid("commit author"),
        ),
        (
            format!("{valid_head}{committer}\nmessage\n"),
            invalid("commit committer"),
        ),
    ];
    for (body, expected) in cases {
        assert_eq!(
            parse_commit_body(ObjectFormat::Sha1, body.as_bytes()),
            Err(expected),
            "{body:?}"
        );
    }

    let truncated = format!("{valid_head}other x");
    assert_eq!(
        parse_commit_body(ObjectFormat::Sha1, truncated.as_bytes()),
        Err(DecodeError::Truncated)
    );
}

/// Pins how `parse_commit_body` treats repeated `ord-change` headers and
/// continuation lines: the last header wins unless a continuation line
/// follows it, and the first optional header must be a real header.
#[test]
fn parse_commit_body_ord_change_headers_and_continuations() {
    fn ord_change_of(text: &str) -> Option<ChangeId> {
        parse_commit_body(ObjectFormat::Sha1, text.as_bytes())
            .unwrap()
            .ord_change
    }

    let valid = "z".repeat(32);
    let malformed = "not-a-change-id";
    let tree = "11".repeat(20);
    let mut head = String::new();
    head.push_str("tree ");
    head.push_str(&tree);
    head.push_str("\nauthor A <a@example> 1 +0000\ncommitter C <c@example> 2 +0000\n");
    // Valid, then malformed: the later header wins, so there is no
    // Change_ID.
    let text = format!("{head}ord-change {valid}\nord-change {malformed}\n\nmessage\n");
    assert_eq!(ord_change_of(&text), None);
    // Malformed, then valid: the later header wins again.
    let text = format!("{head}ord-change {malformed}\nord-change {valid}\n\nmessage\n");
    assert_eq!(ord_change_of(&text), Some(ChangeId([0; 16])));
    // A continuation line makes the header multi-line, so it holds no
    // Change_ID.
    let text = format!("{head}ord-change {valid}\n more\n\nmessage\n");
    assert_eq!(ord_change_of(&text), None);
    // A continuation line may not come before any optional header.
    let text = format!("{head} more\n\nmessage\n");
    assert_eq!(
        parse_commit_body(ObjectFormat::Sha1, text.as_bytes()),
        Err(invalid("commit header continuation"))
    );
}
