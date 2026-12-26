use std::ffi::OsStr;
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};

use pqvcs_cli_git::git::binary::Git;
use pqvcs_cli_git::git::objects::zlib::{
    decode_loose_zlib_bytes, read_loose_zlib, read_loose_zlib_with_limits,
    write_stored_zlib_unbuffered, MAX_LOOSE_INFLATE_COMPRESSED_BYTES,
};
use pqvcs_cli_git::git::objects::{
    read_cat_file_response, take_cat_file_read_counts, take_cat_file_starts, CatFile, LooseWriter,
};
use pqvcs_kernel::git::{GitId, GitObjectType, ObjectFormat};
use pqvcs_kernel::history::ChangeId;

struct Scratch(PathBuf);

impl Scratch {
    fn new() -> Self {
        let random = hex::encode(ChangeId::random().unwrap().0);
        let path =
            pqvcs_cli_core::test_tmp::temp_root().join(format!("ord-git-zlib-tests-{random}"));
        fs::create_dir(&path).unwrap();
        Self(path)
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn loose_path(objects: &Path, id: &GitId) -> PathBuf {
    let hex = hex::encode(id.bytes());
    let (shard, name) = hex.split_at(2);
    objects.join(shard).join(name)
}

fn init_git_repo(root: &Path) -> Git {
    let git_exe = pqvcs_cli_git::git::binary::find_on_path().unwrap();
    let status = std::process::Command::new(&git_exe)
        .current_dir(root)
        .args(["init", "-q", "-b", "main"])
        .status()
        .unwrap();
    assert!(status.success());
    let git = Git::find(root).unwrap();
    for (k, v) in [
        ("user.name", "Test User"),
        ("user.email", "test@example.invalid"),
    ] {
        git.run(&[OsStr::new("config"), OsStr::new(k), OsStr::new(v)], b"")
            .unwrap();
    }
    git
}

fn parse_sha1_id(bytes: &[u8]) -> GitId {
    let hex_str = std::str::from_utf8(bytes).unwrap().trim();
    GitId::new(ObjectFormat::Sha1, &hex::decode(hex_str).unwrap()).unwrap()
}

fn batch_cat_file_direct(git: &Git, id: &GitId) -> (GitObjectType, Vec<u8>) {
    let hex = hex::encode(id.bytes());
    let mut batch = git
        .batch(&[OsStr::new("cat-file"), OsStr::new("--batch")])
        .unwrap();
    writeln!(batch, "{hex}").unwrap();
    batch.flush().unwrap();
    read_cat_file_response(&mut batch, hex.as_bytes())
        .unwrap()
        .unwrap()
}

#[test]
fn pure_rust_zlib_decodes_stored_fixed_and_dynamic_huffman_matching_git() {
    let scratch = Scratch::new();
    let git = init_git_repo(&scratch.0);
    let objects_dir = git.common_dir().join("objects");

    // 1. Stored-zlib (btype = 0) written by LooseWriter (small + multi-block).
    let writer = LooseWriter::new(objects_dir.clone(), ObjectFormat::Sha1);
    let stored_small_body = b"stored loose blob payload\n".to_vec();
    let stored_large_body: Vec<u8> = (0..70_000usize)
        .map(|i| ((i * 29 + 3) & 0xff) as u8)
        .collect();
    let stored_small_id = writer
        .write(GitObjectType::Blob, &stored_small_body)
        .unwrap();
    let stored_large_id = writer
        .write(GitObjectType::Blob, &stored_large_body)
        .unwrap();
    writer.flush().unwrap();
    let stored_raw = fs::read(loose_path(&objects_dir, &stored_small_id)).unwrap();
    assert_eq!(
        (stored_raw[2] >> 1) & 0x03,
        0,
        "expected stored block (btype=0)"
    );

    // 2. Fixed Huffman (btype = 1) produced by Git for a short compressible blob.
    let fixed_body = b"fixed huffman short blob!".to_vec();
    let fixed_out = git
        .run(
            &[
                OsStr::new("hash-object"),
                OsStr::new("-w"),
                OsStr::new("--stdin"),
            ],
            &fixed_body,
        )
        .unwrap();
    let fixed_id = parse_sha1_id(&fixed_out);
    let fixed_raw = fs::read(loose_path(&objects_dir, &fixed_id)).unwrap();
    assert_eq!(
        (fixed_raw[2] >> 1) & 0x03,
        1,
        "expected fixed Huffman block (btype=1)"
    );

    // 3. Dynamic Huffman (btype = 2) produced by Git for a larger varied text blob.
    let mut dynamic_body = Vec::new();
    for i in 0..400u32 {
        writeln!(
            &mut dynamic_body,
            "line {i:04}: the quick brown fox jumps over the lazy dog #{:x}",
            i.wrapping_mul(2654435761)
        )
        .unwrap();
    }
    let dynamic_out = git
        .run(
            &[
                OsStr::new("hash-object"),
                OsStr::new("-w"),
                OsStr::new("--stdin"),
            ],
            &dynamic_body,
        )
        .unwrap();
    let dynamic_id = parse_sha1_id(&dynamic_out);
    let dynamic_raw = fs::read(loose_path(&objects_dir, &dynamic_id)).unwrap();
    assert_eq!(
        (dynamic_raw[2] >> 1) & 0x03,
        2,
        "expected dynamic Huffman block (btype=2)"
    );

    // 4. Tree, commit, and annotated tag loose objects written by Git.
    fs::write(scratch.0.join("hello.txt"), b"hello world\n").unwrap();
    git.run(&[OsStr::new("add"), OsStr::new("hello.txt")], b"")
        .unwrap();
    git.run(
        &[
            OsStr::new("commit"),
            OsStr::new("-q"),
            OsStr::new("-m"),
            OsStr::new("init"),
        ],
        b"",
    )
    .unwrap();
    let commit_id = parse_sha1_id(
        &git.run(&[OsStr::new("rev-parse"), OsStr::new("HEAD")], b"")
            .unwrap(),
    );
    let tree_id = parse_sha1_id(
        &git.run(&[OsStr::new("rev-parse"), OsStr::new("HEAD^{tree}")], b"")
            .unwrap(),
    );
    git.run(
        &[
            OsStr::new("tag"),
            OsStr::new("-a"),
            OsStr::new("v1"),
            OsStr::new("-m"),
            OsStr::new("annotated tag"),
        ],
        b"",
    )
    .unwrap();
    let tag_id = parse_sha1_id(
        &git.run(&[OsStr::new("rev-parse"), OsStr::new("v1")], b"")
            .unwrap(),
    );

    let _ = take_cat_file_starts();
    let _ = take_cat_file_read_counts();
    let mut reader = CatFile::start(&git).unwrap();
    for id in [
        stored_small_id,
        stored_large_id,
        fixed_id,
        dynamic_id,
        tree_id,
        commit_id,
        tag_id,
    ] {
        let expected = batch_cat_file_direct(&git, &id);
        let direct = read_loose_zlib(&loose_path(&objects_dir, &id)).unwrap();
        assert_eq!(direct, expected);
        let via_cat = reader.read(&id).unwrap().unwrap();
        assert_eq!(via_cat, expected);
    }
    assert_eq!(
        take_cat_file_starts(),
        0,
        "all loose objects must be inflated in-process without spawning git cat-file"
    );
    let (tree_reads, blob_reads) = take_cat_file_read_counts();
    assert_eq!(tree_reads, 1);
    assert_eq!(blob_reads, 4);
}

#[test]
fn pure_rust_zlib_rejects_bad_headers_truncated_streams_size_mismatches_and_bad_adler32() {
    let mut valid = Vec::new();
    write_stored_zlib_unbuffered(&mut valid, b"blob 5\0", b"hello").unwrap();
    assert_eq!(
        decode_loose_zlib_bytes(&valid, 1024).unwrap(),
        (GitObjectType::Blob, b"hello".to_vec())
    );

    // Bad CM (not 8) and bad FCHECK.
    let mut bad_cm = valid.clone();
    bad_cm[0] = 0x79;
    assert!(decode_loose_zlib_bytes(&bad_cm, 1024).is_err());

    // CINFO > 7 (0x88 with valid FCHECK: 0x8808 % 31 == 0).
    let mut bad_cinfo = valid.clone();
    bad_cinfo[0] = 0x88;
    bad_cinfo[1] = 0x08;
    assert!(decode_loose_zlib_bytes(&bad_cinfo, 1024).is_err());

    // FDICT bit set (0x78, 0x3b -> 0x783b % 31 == 0 and 0x3b & 0x20 != 0).
    let mut fdict = valid.clone();
    fdict[0] = 0x78;
    fdict[1] = 0x3b;
    assert!(decode_loose_zlib_bytes(&fdict, 1024).is_err());

    // Truncated stream (missing part of Adler-32 and mid-payload).
    assert!(decode_loose_zlib_bytes(&valid[..valid.len() - 2], 1024).is_err());
    assert!(decode_loose_zlib_bytes(&valid[..8], 1024).is_err());

    // Trailing garbage byte.
    let mut trailing = valid.clone();
    trailing.push(0x00);
    assert!(decode_loose_zlib_bytes(&trailing, 1024).is_err());

    // Bad Adler-32 checksum.
    let mut bad_adler = valid.clone();
    let last = bad_adler.len() - 1;
    bad_adler[last] ^= 0x01;
    assert!(decode_loose_zlib_bytes(&bad_adler, 1024).is_err());

    // Output cap exceeded.
    assert!(decode_loose_zlib_bytes(&valid, 4).is_err());

    // Git object header errors: size mismatch, non-digit size, unknown type, missing NUL.
    for (hdr, body) in [
        (&b"blob 9\0"[..], &b"hello"[..]),
        (&b"blob +5\0"[..], &b"hello"[..]),
        (&b"bogus 5\0"[..], &b"hello"[..]),
        (&b"blob 5"[..], &b"hello"[..]),
    ] {
        let mut encoded = Vec::new();
        write_stored_zlib_unbuffered(&mut encoded, hdr, body).unwrap();
        assert!(
            decode_loose_zlib_bytes(&encoded, 1024).is_err(),
            "accepted invalid git object header {hdr:?}"
        );
    }

    // Compressed file limit check.
    let scratch = Scratch::new();
    let file_path = scratch.0.join("obj");
    fs::write(&file_path, &valid).unwrap();
    assert!(read_loose_zlib_with_limits(&file_path, 4, 1024).is_err());
}

#[test]
fn cat_file_falls_back_on_packed_replaced_oversized_and_corrupt_loose_objects() {
    let scratch = Scratch::new();
    let git = init_git_repo(&scratch.0);
    let objects_dir = git.common_dir().join("objects");

    // Create two blobs and commit them so they can be packed and replaced.
    let blob_a_body = b"original blob A\n".to_vec();
    let blob_b_body = b"replacement blob B\n".to_vec();
    fs::write(scratch.0.join("a.txt"), &blob_a_body).unwrap();
    fs::write(scratch.0.join("b.txt"), &blob_b_body).unwrap();
    git.run(
        &[OsStr::new("add"), OsStr::new("a.txt"), OsStr::new("b.txt")],
        b"",
    )
    .unwrap();
    git.run(
        &[
            OsStr::new("commit"),
            OsStr::new("-q"),
            OsStr::new("-m"),
            OsStr::new("initial"),
        ],
        b"",
    )
    .unwrap();
    let blob_a_id = parse_sha1_id(
        &git.run(&[OsStr::new("rev-parse"), OsStr::new("HEAD:a.txt")], b"")
            .unwrap(),
    );
    let blob_b_id = parse_sha1_id(
        &git.run(&[OsStr::new("rev-parse"), OsStr::new("HEAD:b.txt")], b"")
            .unwrap(),
    );

    // 1. Replacement refs: CatFile::start must fall back to git cat-file --batch and honor
    // refs/replace/, while CatFile::start_without_replacements reads the loose original in-process.
    git.run(
        &[
            OsStr::new("replace"),
            OsStr::new(&hex::encode(blob_a_id.bytes())),
            OsStr::new(&hex::encode(blob_b_id.bytes())),
        ],
        b"",
    )
    .unwrap();
    let _ = take_cat_file_starts();
    let mut aware = CatFile::start(&git).unwrap();
    assert_eq!(
        aware.read(&blob_a_id).unwrap(),
        Some((GitObjectType::Blob, blob_b_body.clone()))
    );
    assert_eq!(take_cat_file_starts(), 1);

    let mut no_replace = CatFile::start_without_replacements(&git).unwrap();
    assert_eq!(
        no_replace.read(&blob_a_id).unwrap(),
        Some((GitObjectType::Blob, blob_a_body.clone()))
    );
    assert_eq!(take_cat_file_starts(), 0);

    // Remove replacement ref before testing packed, oversized, and corrupt loose fallback.
    git.run(
        &[
            OsStr::new("replace"),
            OsStr::new("-d"),
            OsStr::new(&hex::encode(blob_a_id.bytes())),
        ],
        b"",
    )
    .unwrap();

    // 2. Packed objects after `git gc` are decoded in-process without spawning git cat-file.
    git.run(
        &[
            OsStr::new("gc"),
            OsStr::new("--quiet"),
            OsStr::new("--prune=now"),
        ],
        b"",
    )
    .unwrap();
    assert!(!loose_path(&objects_dir, &blob_a_id).exists());
    let _ = take_cat_file_starts();
    let mut packed_reader = CatFile::start(&git).unwrap();
    assert_eq!(
        packed_reader.read(&blob_a_id).unwrap(),
        Some((GitObjectType::Blob, blob_a_body.clone()))
    );
    assert_eq!(take_cat_file_starts(), 0);

    // 3. Corrupt loose object backed by a packed object falls back to git cat-file --batch.
    let corrupt_path = loose_path(&objects_dir, &blob_b_id);
    fs::create_dir_all(corrupt_path.parent().unwrap()).unwrap();
    fs::write(&corrupt_path, b"not-a-valid-zlib-stream").unwrap();
    let _ = take_cat_file_starts();
    let mut corrupt_reader = CatFile::start(&git).unwrap();
    assert_eq!(
        corrupt_reader.read(&blob_b_id).unwrap(),
        Some((GitObjectType::Blob, blob_b_body))
    );
    assert_eq!(take_cat_file_starts(), 1);
    let _ = fs::remove_file(&corrupt_path);

    // 4. Oversized loose object (> MAX_LOOSE_INFLATE_COMPRESSED_BYTES) falls back to git cat-file.
    let oversized_len = usize::try_from(MAX_LOOSE_INFLATE_COMPRESSED_BYTES).unwrap() + 1024;
    let oversized_body = vec![b'x'; oversized_len];
    let writer = LooseWriter::new(objects_dir, ObjectFormat::Sha1);
    let oversized_id = writer.write(GitObjectType::Blob, &oversized_body).unwrap();
    writer.flush().unwrap();
    let _ = take_cat_file_starts();
    let mut oversized_reader = CatFile::start(&git).unwrap();
    assert_eq!(
        oversized_reader.read(&oversized_id).unwrap(),
        Some((GitObjectType::Blob, oversized_body))
    );
    assert_eq!(take_cat_file_starts(), 1);
}

#[test]
fn cat_file_in_linked_worktree_resolves_loose_and_packed_replacement_refs_via_common_dir() {
    let dir = Scratch::new();
    let main_repo = dir.0.join("main");
    let wt_repo = dir.0.join("linked-wt");
    fs::create_dir_all(&main_repo).unwrap();
    let main_git = init_git_repo(&main_repo);

    let blob_a_body = b"linked worktree original\n".to_vec();
    let blob_b_body = b"linked worktree replacement\n".to_vec();
    fs::write(main_repo.join("a.txt"), &blob_a_body).unwrap();
    fs::write(main_repo.join("b.txt"), &blob_b_body).unwrap();
    main_git
        .run(
            &[OsStr::new("add"), OsStr::new("a.txt"), OsStr::new("b.txt")],
            b"",
        )
        .unwrap();
    main_git
        .run(
            &[
                OsStr::new("commit"),
                OsStr::new("-q"),
                OsStr::new("-m"),
                OsStr::new("initial"),
            ],
            b"",
        )
        .unwrap();
    main_git
        .run(
            &[
                OsStr::new("worktree"),
                OsStr::new("add"),
                OsStr::new("-q"),
                OsStr::new("-b"),
                OsStr::new("wt-branch"),
                wt_repo.as_os_str(),
            ],
            b"",
        )
        .unwrap();

    let wt_git = Git::find(&wt_repo).unwrap();
    assert_ne!(
        wt_git.git_dir(),
        wt_git.common_dir(),
        "linked worktree must have distinct git_dir and common_dir"
    );

    let blob_a_id = parse_sha1_id(
        &wt_git
            .run(&[OsStr::new("rev-parse"), OsStr::new("HEAD:a.txt")], b"")
            .unwrap(),
    );
    let blob_b_id = parse_sha1_id(
        &wt_git
            .run(&[OsStr::new("rev-parse"), OsStr::new("HEAD:b.txt")], b"")
            .unwrap(),
    );

    // 1. Loose replacement ref in common_dir is honored from the linked worktree.
    main_git
        .run(
            &[
                OsStr::new("replace"),
                OsStr::new(&hex::encode(blob_a_id.bytes())),
                OsStr::new(&hex::encode(blob_b_id.bytes())),
            ],
            b"",
        )
        .unwrap();
    let _ = take_cat_file_starts();
    let mut loose_reader = CatFile::start(&wt_git).unwrap();
    assert_eq!(
        loose_reader.read(&blob_a_id).unwrap(),
        Some((GitObjectType::Blob, blob_b_body.clone()))
    );
    assert_eq!(take_cat_file_starts(), 1);

    // 2. Packed replacement ref in common_dir/packed-refs is honored from the linked worktree.
    main_git
        .run(&[OsStr::new("pack-refs"), OsStr::new("--all")], b"")
        .unwrap();
    let _ = take_cat_file_starts();
    let mut packed_reader = CatFile::start(&wt_git).unwrap();
    assert_eq!(
        packed_reader.read(&blob_a_id).unwrap(),
        Some((GitObjectType::Blob, blob_b_body))
    );
    assert_eq!(take_cat_file_starts(), 1);

    // 3. After removing the replacement ref, linked worktree reads loose objects in-process.
    main_git
        .run(
            &[
                OsStr::new("replace"),
                OsStr::new("-d"),
                OsStr::new(&hex::encode(blob_a_id.bytes())),
            ],
            b"",
        )
        .unwrap();
    let _ = take_cat_file_starts();
    let mut direct_reader = CatFile::start(&wt_git).unwrap();
    assert_eq!(
        direct_reader.read(&blob_a_id).unwrap(),
        Some((GitObjectType::Blob, blob_a_body))
    );
    assert_eq!(take_cat_file_starts(), 0);
}
