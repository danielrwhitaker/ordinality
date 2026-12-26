use std::ffi::OsStr;
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};

use pqvcs_cli_git::git::binary::Git;
use pqvcs_cli_git::git::objects::pack::{apply_delta, PackIndex, PackStore};
use pqvcs_cli_git::git::objects::{read_cat_file_response, take_cat_file_starts, CatFile};
use pqvcs_kernel::git::{GitId, GitObjectType, ObjectFormat};
use pqvcs_kernel::history::ChangeId;

struct Scratch(PathBuf);

impl Scratch {
    fn new() -> Self {
        let random = hex::encode(ChangeId::random().unwrap().0);
        let path =
            pqvcs_cli_core::test_tmp::temp_root().join(format!("ord-git-pack-tests-{random}"));
        fs::create_dir(&path).unwrap();
        Self(path)
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn init_git_repo(root: &Path, format: ObjectFormat) -> Git {
    let git_exe = pqvcs_cli_git::git::binary::find_on_path().unwrap();
    let format_arg = match format {
        ObjectFormat::Sha1 => "sha1",
        ObjectFormat::Sha256 => "sha256",
    };
    let status = std::process::Command::new(&git_exe)
        .current_dir(root)
        .args(["init", "-q", "-b", "main", "--object-format", format_arg])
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

fn parse_git_id(format: ObjectFormat, bytes: &[u8]) -> GitId {
    let hex_str = std::str::from_utf8(bytes).unwrap().trim();
    GitId::new(format, &hex::decode(hex_str).unwrap()).unwrap()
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

fn build_synthetic_idx_v2(format: ObjectFormat, entries: &[(&[u8], u64)]) -> Vec<u8> {
    let hash_len = format.digest_len();
    let mut sorted: Vec<(&[u8], u64)> = entries.to_vec();
    sorted.sort_by(|a, b| a.0.cmp(b.0));

    let mut out = Vec::new();
    // Header: magic + version 2.
    out.extend_from_slice(&[0xff, 0x74, 0x4f, 0x63]);
    out.extend_from_slice(&2u32.to_be_bytes());

    // Fanout table (256 u32s).
    let mut count = 0u32;
    for bucket in 0u8..=255 {
        while (count as usize) < sorted.len() && sorted[count as usize].0[0] <= bucket {
            count += 1;
        }
        out.extend_from_slice(&count.to_be_bytes());
    }

    // Sorted OID table.
    for (oid, _) in &sorted {
        assert_eq!(oid.len(), hash_len);
        out.extend_from_slice(oid);
    }

    // CRC32 table (dummy zeroes).
    for _ in &sorted {
        out.extend_from_slice(&0u32.to_be_bytes());
    }

    // 32-bit offset table + collect 64-bit offsets.
    let mut large_offsets: Vec<u64> = Vec::new();
    for (_, offset) in &sorted {
        if *offset < 0x8000_0000 {
            out.extend_from_slice(&(*offset as u32).to_be_bytes());
        } else {
            let idx = large_offsets.len() as u32;
            large_offsets.push(*offset);
            out.extend_from_slice(&(0x8000_0000 | idx).to_be_bytes());
        }
    }

    // 64-bit large offset table.
    for large in &large_offsets {
        out.extend_from_slice(&large.to_be_bytes());
    }

    // Pack + idx checksum trailer (2 * hash_len bytes).
    out.resize(out.len() + 2 * hash_len, 0);
    out
}

#[test]
fn pack_index_v2_fanout_binary_search_and_64bit_offsets_sha1_and_sha256() {
    for format in [ObjectFormat::Sha1, ObjectFormat::Sha256] {
        let len = format.digest_len();

        // Empty pack index.
        let empty_raw = build_synthetic_idx_v2(format, &[]);
        let empty_idx = PackIndex::parse(empty_raw, format).unwrap();
        let probe = GitId::new(format, &vec![0x11; len]).unwrap();
        assert_eq!(empty_idx.find_offset(&probe), None);

        // Multiple entries across buckets, including 64-bit offsets >= 2 GiB.
        let mut oid0 = vec![0x00; len];
        oid0[len - 1] = 0x01;
        let mut oid1 = vec![0x00; len];
        oid1[len - 1] = 0x02;
        let mut oid2 = vec![0x7f; len];
        oid2[len - 1] = 0x03;
        let mut oid3 = vec![0xff; len];
        oid3[len - 1] = 0x04;
        let mut missing = vec![0x7f; len];
        missing[len - 1] = 0x02;

        let off0 = 12u64;
        let off1 = 0x7fff_ffffu64;
        let off2 = 0x8000_0000u64; // 2 GiB boundary -> 64-bit table
        let off3 = 0x0000_0005_1234_5678u64; // > 20 GiB -> 64-bit table

        let raw = build_synthetic_idx_v2(
            format,
            &[(&oid3, off3), (&oid1, off1), (&oid0, off0), (&oid2, off2)],
        );
        let idx = PackIndex::parse(raw.clone(), format).unwrap();
        assert_eq!(
            idx.find_offset(&GitId::new(format, &oid0).unwrap()),
            Some(off0)
        );
        assert_eq!(
            idx.find_offset(&GitId::new(format, &oid1).unwrap()),
            Some(off1)
        );
        assert_eq!(
            idx.find_offset(&GitId::new(format, &oid2).unwrap()),
            Some(off2)
        );
        assert_eq!(
            idx.find_offset(&GitId::new(format, &oid3).unwrap()),
            Some(off3)
        );
        assert_eq!(
            idx.find_offset(&GitId::new(format, &missing).unwrap()),
            None
        );

        // Reject bad magic (e.g. idx v1).
        let mut bad_magic = raw.clone();
        bad_magic[0] = 0x00;
        assert!(PackIndex::parse(bad_magic, format).is_none());

        // Reject unsupported version (v3).
        let mut bad_version = raw.clone();
        bad_version[7] = 3;
        assert!(PackIndex::parse(bad_version, format).is_none());

        // Reject non-monotonic fanout table.
        let mut bad_fanout = raw;
        // Set bucket 0x80 < bucket 0x7f.
        let pos = 8 + 0x80 * 4;
        bad_fanout[pos..pos + 4].copy_from_slice(&0u32.to_be_bytes());
        assert!(PackIndex::parse(bad_fanout, format).is_none());
    }
}

#[test]
fn apply_delta_handles_copy_insert_64k_copy_and_rejects_corrupt_streams() {
    let base = b"hello world, this is a pack delta base buffer!\n";

    // Copy "hello " (off=0, len=6), insert "packed ", copy "world" (off=6, len=5).
    let mut delta = Vec::new();
    delta.push(base.len() as u8); // base size varint
    delta.push((6 + 7 + 5) as u8); // target size varint
                                   // Copy off=0, size=6: flags = 0x80 | 0x10 (size byte 0 only)
    delta.extend_from_slice(&[0x90, 6]);
    // Insert 7 bytes
    delta.push(7);
    delta.extend_from_slice(b"packed ");
    // Copy off=6, size=5: flags = 0x80 | 0x01 | 0x10
    delta.extend_from_slice(&[0x91, 6, 5]);

    assert_eq!(
        apply_delta(base, &delta, 1024).unwrap(),
        b"hello packed world"
    );

    // Copy with cp_size == 0 means 0x10000 (65536) bytes.
    let large_base: Vec<u8> = (0..70_000usize).map(|i| (i & 0xff) as u8).collect();
    let mut large_delta = Vec::new();
    // varint(70000): 70000 = 0x11170 -> 0xf0, 0xa2, 0x04
    let mut n = large_base.len();
    loop {
        let mut b = (n & 0x7f) as u8;
        n >>= 7;
        if n != 0 {
            b |= 0x80;
        }
        large_delta.push(b);
        if n == 0 {
            break;
        }
    }
    // target size = 65536 (0x10000) -> 0x80, 0x80, 0x04
    large_delta.extend_from_slice(&[0x80, 0x80, 0x04]);
    // Copy off=100, size=0 (meaning 65536): flags = 0x80 | 0x01
    large_delta.extend_from_slice(&[0x81, 100]);
    let reconstructed = apply_delta(&large_base, &large_delta, 100_000).unwrap();
    assert_eq!(reconstructed.as_slice(), &large_base[100..100 + 0x10000]);

    // Reject max_out exceeded.
    assert!(apply_delta(&large_base, &large_delta, 1024).is_none());

    // Reject reserved opcode 0.
    let bad_opcode = vec![base.len() as u8, 1, 0];
    assert!(apply_delta(base, &bad_opcode, 1024).is_none());

    // Reject mismatched base length.
    let bad_base_len = vec![1, 1, 1, b'x'];
    assert!(apply_delta(base, &bad_base_len, 1024).is_none());
}

fn populate_deltifiable_repo(root: &Path, git: &Git, format: ObjectFormat) -> Vec<GitId> {
    let mut ids = Vec::new();
    let base_lines: String = (0..200)
        .map(|i| format!("line {i:04}: shared prefix content for pack delta compression\n"))
        .collect();

    for rev in 0..8usize {
        let content = format!("{base_lines}revision {rev} trailing edit\n");
        fs::write(root.join("shared.txt"), content.as_bytes()).unwrap();
        fs::write(
            root.join(format!("extra_{rev}.txt")),
            format!("rev {rev}\n"),
        )
        .unwrap();
        git.run(&[OsStr::new("add"), OsStr::new(".")], b"").unwrap();
        git.run(
            &[
                OsStr::new("commit"),
                OsStr::new("-q"),
                OsStr::new("-m"),
                OsStr::new(&format!("commit {rev}")),
            ],
            b"",
        )
        .unwrap();
        let commit_id = parse_git_id(
            format,
            &git.run(&[OsStr::new("rev-parse"), OsStr::new("HEAD")], b"")
                .unwrap(),
        );
        let tree_id = parse_git_id(
            format,
            &git.run(&[OsStr::new("rev-parse"), OsStr::new("HEAD^{tree}")], b"")
                .unwrap(),
        );
        let blob_id = parse_git_id(
            format,
            &git.run(
                &[OsStr::new("rev-parse"), OsStr::new("HEAD:shared.txt")],
                b"",
            )
            .unwrap(),
        );
        ids.push(commit_id);
        ids.push(tree_id);
        ids.push(blob_id);
    }

    git.run(
        &[
            OsStr::new("tag"),
            OsStr::new("-a"),
            OsStr::new("v1"),
            OsStr::new("-m"),
            OsStr::new("annotated tag in pack"),
        ],
        b"",
    )
    .unwrap();
    let tag_id = parse_git_id(
        format,
        &git.run(&[OsStr::new("rev-parse"), OsStr::new("v1")], b"")
            .unwrap(),
    );
    ids.push(tag_id);
    ids
}

#[test]
fn pack_reader_decodes_ofs_delta_and_undeltified_objects_sha1_and_sha256() {
    for format in [ObjectFormat::Sha1, ObjectFormat::Sha256] {
        let scratch = Scratch::new();
        let git = init_git_repo(&scratch.0, format);
        let ids = populate_deltifiable_repo(&scratch.0, &git, format);

        git.run(
            &[
                OsStr::new("repack"),
                OsStr::new("-a"),
                OsStr::new("-d"),
                OsStr::new("-q"),
                OsStr::new("--depth=10"),
                OsStr::new("--window=10"),
            ],
            b"",
        )
        .unwrap();

        let pack_dir = git.common_dir().join("objects").join("pack");
        let idx_file = fs::read_dir(&pack_dir)
            .unwrap()
            .filter_map(Result::ok)
            .map(|e| e.path())
            .find(|p| p.extension().and_then(|s| s.to_str()) == Some("idx"))
            .unwrap();
        let verify_out = git
            .run(
                &[
                    OsStr::new("verify-pack"),
                    OsStr::new("-v"),
                    idx_file.as_os_str(),
                ],
                b"",
            )
            .unwrap();
        let verify_text = String::from_utf8_lossy(&verify_out);
        assert!(
            verify_text.contains("chain length"),
            "expected OFS_DELTA chain in {format:?} pack:\n{verify_text}"
        );

        let mut store = PackStore::open(&git.common_dir().join("objects"), format).unwrap();
        let _ = take_cat_file_starts();
        let mut reader = CatFile::start(&git).unwrap();
        for id in &ids {
            let expected = batch_cat_file_direct(&git, id);
            assert_eq!(store.object_type(id), Some(expected.0));
            let via_cat = reader.read(id).unwrap().unwrap();
            assert_eq!(via_cat, expected);
        }
        assert_eq!(
            take_cat_file_starts(),
            0,
            "all packed {format:?} objects must decode in-process without spawning git cat-file"
        );
    }
}

#[test]
fn pack_reader_decodes_ref_delta_pack_sha1_and_sha256() {
    for format in [ObjectFormat::Sha1, ObjectFormat::Sha256] {
        let scratch = Scratch::new();
        let git = init_git_repo(&scratch.0, format);
        let ids = populate_deltifiable_repo(&scratch.0, &git, format);

        // Build a pack explicitly WITHOUT --delta-base-offset so Git emits REF_DELTA entries.
        let rev_list = git
            .run(
                &[
                    OsStr::new("rev-list"),
                    OsStr::new("--objects"),
                    OsStr::new("--all"),
                ],
                b"",
            )
            .unwrap();
        let pack_dir = git.common_dir().join("objects").join("pack");
        fs::create_dir_all(&pack_dir).unwrap();
        let pack_prefix = pack_dir.join("pack-refdelta");
        let out = git
            .run(
                &[
                    OsStr::new("pack-objects"),
                    OsStr::new("-q"),
                    OsStr::new("--depth=10"),
                    OsStr::new("--window=10"),
                    pack_prefix.as_os_str(),
                ],
                &rev_list,
            )
            .unwrap();
        let pack_hash = String::from_utf8(out).unwrap().trim().to_owned();
        let idx_file = pack_dir.join(format!("pack-refdelta-{pack_hash}.idx"));
        assert!(idx_file.exists());

        // Remove all loose objects so reads MUST come from the REF_DELTA packfile.
        git.run(&[OsStr::new("prune-packed"), OsStr::new("-q")], b"")
            .unwrap();

        let verify_out = git
            .run(
                &[
                    OsStr::new("verify-pack"),
                    OsStr::new("-v"),
                    idx_file.as_os_str(),
                ],
                b"",
            )
            .unwrap();
        let verify_text = String::from_utf8_lossy(&verify_out);
        assert!(
            verify_text.contains("chain length"),
            "expected REF_DELTA chain in {format:?} pack:\n{verify_text}"
        );

        let mut store = PackStore::open(&git.common_dir().join("objects"), format).unwrap();
        let _ = take_cat_file_starts();
        let mut reader = CatFile::start(&git).unwrap();
        for id in &ids {
            let expected = batch_cat_file_direct(&git, id);
            assert_eq!(store.object_type(id), Some(expected.0));
            let via_cat = reader.read(id).unwrap().unwrap();
            assert_eq!(via_cat, expected);
        }
        assert_eq!(
            take_cat_file_starts(),
            0,
            "REF_DELTA {format:?} pack must decode in-process without spawning git cat-file"
        );
    }
}

#[test]
fn pack_reader_falls_back_on_replacements_alternates_corrupt_pack_and_concurrent_repack() {
    let scratch = Scratch::new();
    let git = init_git_repo(&scratch.0, ObjectFormat::Sha1);
    let objects_dir = git.common_dir().join("objects");

    fs::write(scratch.0.join("a.txt"), b"packed A\n").unwrap();
    fs::write(scratch.0.join("b.txt"), b"packed B\n").unwrap();
    git.run(&[OsStr::new("add"), OsStr::new(".")], b"").unwrap();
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
    let blob_a = parse_git_id(
        ObjectFormat::Sha1,
        &git.run(&[OsStr::new("rev-parse"), OsStr::new("HEAD:a.txt")], b"")
            .unwrap(),
    );
    let blob_b = parse_git_id(
        ObjectFormat::Sha1,
        &git.run(&[OsStr::new("rev-parse"), OsStr::new("HEAD:b.txt")], b"")
            .unwrap(),
    );
    git.run(
        &[
            OsStr::new("gc"),
            OsStr::new("--quiet"),
            OsStr::new("--prune=now"),
        ],
        b"",
    )
    .unwrap();

    // 1. Replacement ref on a packed object forces fallback on CatFile::start,
    // while start_without_replacements still reads the original in-process.
    git.run(
        &[
            OsStr::new("replace"),
            OsStr::new(&hex::encode(blob_a.bytes())),
            OsStr::new(&hex::encode(blob_b.bytes())),
        ],
        b"",
    )
    .unwrap();
    let _ = take_cat_file_starts();
    let mut aware = CatFile::start(&git).unwrap();
    assert_eq!(
        aware.read(&blob_a).unwrap(),
        Some((GitObjectType::Blob, b"packed B\n".to_vec()))
    );
    assert_eq!(take_cat_file_starts(), 1);

    let mut no_replace = CatFile::start_without_replacements(&git).unwrap();
    assert_eq!(
        no_replace.read(&blob_a).unwrap(),
        Some((GitObjectType::Blob, b"packed A\n".to_vec()))
    );
    assert_eq!(take_cat_file_starts(), 0);
    git.run(
        &[
            OsStr::new("replace"),
            OsStr::new("-d"),
            OsStr::new(&hex::encode(blob_a.bytes())),
        ],
        b"",
    )
    .unwrap();

    // 2. Alternates file disables in-process pack reading and falls back cleanly.
    let info_dir = objects_dir.join("info");
    fs::create_dir_all(&info_dir).unwrap();
    let alternates = info_dir.join("alternates");
    fs::write(&alternates, b"").unwrap();
    assert!(PackStore::open(&objects_dir, ObjectFormat::Sha1).is_none());
    let _ = take_cat_file_starts();
    let mut alt_reader = CatFile::start(&git).unwrap();
    assert_eq!(
        alt_reader.read(&blob_a).unwrap(),
        Some((GitObjectType::Blob, b"packed A\n".to_vec()))
    );
    assert_eq!(take_cat_file_starts(), 1);
    fs::remove_file(&alternates).unwrap();

    // 3. Concurrent repack removing the old pack after reader initialization
    // falls back cleanly to git cat-file --batch.
    let _ = take_cat_file_starts();
    let mut reader = CatFile::start(&git).unwrap();
    // Force PackStore load by reading blob_a first.
    assert_eq!(
        reader.read(&blob_a).unwrap(),
        Some((GitObjectType::Blob, b"packed A\n".to_vec()))
    );
    assert_eq!(take_cat_file_starts(), 0);

    // Add a new commit and repack so a brand-new object only exists in the new pack.
    fs::write(scratch.0.join("c.txt"), b"packed C\n").unwrap();
    git.run(&[OsStr::new("add"), OsStr::new("c.txt")], b"")
        .unwrap();
    git.run(
        &[
            OsStr::new("commit"),
            OsStr::new("-q"),
            OsStr::new("-m"),
            OsStr::new("c"),
        ],
        b"",
    )
    .unwrap();
    let blob_c = parse_git_id(
        ObjectFormat::Sha1,
        &git.run(&[OsStr::new("rev-parse"), OsStr::new("HEAD:c.txt")], b"")
            .unwrap(),
    );
    git.run(
        &[
            OsStr::new("gc"),
            OsStr::new("--quiet"),
            OsStr::new("--prune=now"),
        ],
        b"",
    )
    .unwrap();
    assert_eq!(
        reader.read(&blob_c).unwrap(),
        Some((GitObjectType::Blob, b"packed C\n".to_vec()))
    );
    assert_eq!(take_cat_file_starts(), 1);

    // 4. Corrupt .idx file causes PackStore::open to return None (fallback).
    let pack_dir = objects_dir.join("pack");
    let bogus_idx = pack_dir.join("pack-0000000000000000000000000000000000000000.idx");
    fs::write(&bogus_idx, b"not-a-valid-idx").unwrap();
    assert!(PackStore::open(&objects_dir, ObjectFormat::Sha1).is_none());
    fs::remove_file(&bogus_idx).unwrap();
}
