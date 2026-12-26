//! Integration tests for `ord file {annotate, show, list, search}` and `ord blame`.

use std::fs;

use pqvcs_cli::ops::OpIndex;
use pqvcs_cli::repo::{LockMode, Repo};
use pqvcs_kernel::chunk::{store_file, ChunkerParams};
use pqvcs_kernel::hash::{HashAlgorithm, ObjectId};
use pqvcs_kernel::history::{ChangeId, Conflict, ConflictOrigin, ConflictSide, EntryKind};
use pqvcs_kernel::record::op_type;

use pqvcs_cli_test_support::fixture::{Built, By};
use pqvcs_cli_test_support::{set_case_insensitive, stderr, stdout, OrdHarness};

const ALG: HashAlgorithm = HashAlgorithm::Sha384;

fn rev_prefix(id: &ObjectId) -> String {
    hex::encode(id.digest())[..12].to_owned()
}

#[test]
fn annotate_and_blame_attribute_device_other_and_agent_lines() {
    let mut b = Built::new_default("file-annotate-signers");
    let run = [0xab; 16];
    let agent = b.agent(run, b"coder-bot");
    let you_key = b.you_prefix();
    let other_key = b.other_prefix();

    let b1 = b.blob(b"line one\nline two\n");
    let t1 = b.tree(&[(b"app.rs", EntryKind::File, &b1)]);
    let r1 = b.change_with_parents(ChangeId([1; 16]), &[], &t1, b"init", 1_700_000_000_000);
    b.record_wc(By::You, op_type::INIT, &r1);

    let b2 = b.blob(b"line one\nagent line\nline two\n");
    let t2 = b.tree(&[(b"app.rs", EntryKind::File, &b2)]);
    let r2 = b.change_with_parents(
        ChangeId([2; 16]),
        &[&r1],
        &t2,
        b"agent edit",
        1_700_000_060_000,
    );
    b.record_wc(agent, op_type::SNAPSHOT, &r2);

    let b3 = b.blob(b"line one\nagent line\nline two\nother\x1b[31m line\n");
    let t3 = b.tree(&[(b"app.rs", EntryKind::File, &b3)]);
    let r3 = b.change_with_parents(
        ChangeId([3; 16]),
        &[&r2],
        &t3,
        b"other edit",
        1_700_000_120_000,
    );
    b.record_wc(By::Other, op_type::SNAPSHOT, &r3);

    let ord = b.finish();

    let annotate = ord.run_in_process(["file", "annotate", "app.rs"]);
    assert_eq!(annotate.status.code(), Some(0), "{}", stderr(&annotate));
    let blame = ord.run_in_process(["blame", "app.rs"]);
    assert_eq!(blame.status.code(), Some(0), "{}", stderr(&blame));
    assert_eq!(annotate.stdout, blame.stdout);

    let text = stdout(&annotate);
    let lines: Vec<&str> = text.lines().collect();
    assert_eq!(lines.len(), 4, "{text}");
    assert!(lines[0].contains(&rev_prefix(&r1)), "{}", lines[0]);
    assert!(lines[0].contains(&format!("you {you_key}")), "{}", lines[0]);
    assert!(lines[0].ends_with("1: line one"), "{}", lines[0]);

    assert!(lines[1].contains(&rev_prefix(&r2)), "{}", lines[1]);
    assert!(
        lines[1].contains("agent abababab coder-bot"),
        "{}",
        lines[1]
    );
    assert!(lines[1].ends_with("2: agent line"), "{}", lines[1]);

    assert!(lines[2].contains(&rev_prefix(&r1)), "{}", lines[2]);
    assert!(lines[2].contains(&format!("you {you_key}")), "{}", lines[2]);
    assert!(lines[2].ends_with("3: line two"), "{}", lines[2]);

    assert!(lines[3].contains(&rev_prefix(&r3)), "{}", lines[3]);
    assert!(
        lines[3].contains(&format!("other device {other_key}")),
        "{}",
        lines[3]
    );
    // Control bytes in file content must be escaped in human output.
    assert!(lines[3].ends_with("4: other\\x1b[31m line"), "{}", lines[3]);
    assert!(!text.contains('\x1b'));

    // Range filter -L 2,3 and JSON envelope via both `file annotate` and `blame`.
    let range_json = ord.run_in_process(["file", "annotate", "-L", "2,3", "--json", "app.rs"]);
    assert_eq!(range_json.status.code(), Some(0), "{}", stderr(&range_json));
    let blame_json = ord.run_in_process(["blame", "-L", "2,3", "--json", "app.rs"]);
    assert_eq!(blame_json.status.code(), Some(0), "{}", stderr(&blame_json));
    assert_eq!(range_json.stdout, blame_json.stdout);

    let json_text = stdout(&range_json);
    assert!(
        json_text.starts_with(
            "{\"schema\":\"ordinality.cli.v1\",\"command\":\"file annotate\",\"ok\":true,\"data\":{"
        ),
        "{json_text}"
    );
    assert!(json_text.contains("\"line_number\":2"), "{json_text}");
    assert!(json_text.contains("\"line_number\":3"), "{json_text}");
    assert!(!json_text.contains("\"line_number\":1"), "{json_text}");
    assert!(!json_text.contains("\"line_number\":4"), "{json_text}");
    assert!(
        json_text.contains("\"signer\":\"agent abababab coder-bot\""),
        "{json_text}"
    );

    // Historical revision `-r @-` sees state at r2.
    let prev = ord.run_in_process(["blame", "-r", "@-", "app.rs"]);
    assert_eq!(prev.status.code(), Some(0), "{}", stderr(&prev));
    assert_eq!(stdout(&prev).lines().count(), 3);
}

#[test]
fn annotate_across_merge_attributes_each_branch_line_to_its_origin() {
    let mut b = Built::new_default("file-annotate-merge");
    let run = [0xcd; 16];
    let agent = b.agent(run, b"merge-agent");
    let you_key = b.you_prefix();
    let other_key = b.other_prefix();

    let base_blob = b.blob(b"shared header\n");
    let base_tree = b.tree(&[(b"merged.txt", EntryKind::File, &base_blob)]);
    let r_base = b.change_with_parents(
        ChangeId([10; 16]),
        &[],
        &base_tree,
        b"base",
        1_700_000_000_000,
    );
    b.record_wc(By::You, op_type::INIT, &r_base);

    let a_blob = b.blob(b"shared header\nfrom branch A\n");
    let a_tree = b.tree(&[(b"merged.txt", EntryKind::File, &a_blob)]);
    let r_a = b.change_with_parents(
        ChangeId([11; 16]),
        &[&r_base],
        &a_tree,
        b"branch a",
        1_700_000_010_000,
    );
    b.record_wc(By::You, op_type::SNAPSHOT, &r_a);

    let b_blob = b.blob(b"shared header\nfrom branch B\n");
    let b_tree = b.tree(&[(b"merged.txt", EntryKind::File, &b_blob)]);
    let r_b = b.change_with_parents(
        ChangeId([12; 16]),
        &[&r_base],
        &b_tree,
        b"branch b",
        1_700_000_020_000,
    );
    b.record_wc(agent, op_type::SNAPSHOT, &r_b);

    let m_blob = b.blob(b"shared header\nfrom branch A\nfrom branch B\nmerge resolution\n");
    let m_tree = b.tree(&[(b"merged.txt", EntryKind::File, &m_blob)]);
    let r_merge = b.change_with_parents(
        ChangeId([13; 16]),
        &[&r_a, &r_b],
        &m_tree,
        b"merge",
        1_700_000_030_000,
    );
    b.record_wc(By::Other, op_type::SNAPSHOT, &r_merge);

    let ord = b.finish();
    let out = ord.run_in_process(["file", "annotate", "merged.txt"]);
    assert_eq!(out.status.code(), Some(0), "{}", stderr(&out));
    let text = stdout(&out);
    let lines: Vec<&str> = text.lines().collect();
    assert_eq!(lines.len(), 4, "{text}");

    assert!(lines[0].contains(&rev_prefix(&r_base)), "{}", lines[0]);
    assert!(lines[0].contains(&format!("you {you_key}")), "{}", lines[0]);
    assert!(lines[0].ends_with("1: shared header"), "{}", lines[0]);

    assert!(lines[1].contains(&rev_prefix(&r_a)), "{}", lines[1]);
    assert!(lines[1].contains(&format!("you {you_key}")), "{}", lines[1]);
    assert!(lines[1].ends_with("2: from branch A"), "{}", lines[1]);

    assert!(lines[2].contains(&rev_prefix(&r_b)), "{}", lines[2]);
    assert!(
        lines[2].contains("agent cdcdcdcd merge-agent"),
        "{}",
        lines[2]
    );
    assert!(lines[2].ends_with("3: from branch B"), "{}", lines[2]);

    assert!(lines[3].contains(&rev_prefix(&r_merge)), "{}", lines[3]);
    assert!(
        lines[3].contains(&format!("other device {other_key}")),
        "{}",
        lines[3]
    );
    assert!(lines[3].ends_with("4: merge resolution"), "{}", lines[3]);
}

#[test]
fn show_outputs_exact_blob_and_chunked_manifest_bytes_without_mutating_wc_or_ops() {
    let mut b = Built::new_default("file-show-readonly");

    let raw_small = b"\x00\x01\x1b[31mraw\r\n\xffbytes";
    let small_id = b.blob(raw_small);

    // Build a deterministic payload larger than BLOB_THRESHOLD so store_file creates a FileManifest.
    let mut raw_chunked = Vec::with_capacity(300_000);
    for i in 0u32..75_000 {
        raw_chunked.extend_from_slice(&i.to_le_bytes());
    }
    let chunked_id =
        store_file(b.repo.store(), ALG, &raw_chunked, &ChunkerParams::default()).unwrap();

    let t1 = b.tree(&[
        (b"big.bin", EntryKind::File, &chunked_id),
        (b"small.bin", EntryKind::File, &small_id),
    ]);
    let r1 = b.change_with_parents(ChangeId([20; 16]), &[], &t1, b"v1", 1_700_000_000_000);
    b.record_wc(By::You, op_type::INIT, &r1);

    let updated = b.blob(b"v2 working copy content\n");
    let t2 = b.tree(&[(b"small.bin", EntryKind::File, &updated)]);
    let r2 = b.change_with_parents(ChangeId([21; 16]), &[&r1], &t2, b"v2", 1_700_000_010_000);
    b.record_wc(By::You, op_type::SNAPSHOT, &r2);

    let op_count_before = b.idx.ops().len();
    let ord = b.finish();

    // Put distinct content in the working copy to prove `ord file show` never touches it.
    let wc_file = ord.work().join("small.bin");
    fs::write(&wc_file, b"untouched working copy").unwrap();

    let show_small = ord.run_in_process(["file", "show", "-r", "@-", "small.bin"]);
    assert_eq!(show_small.status.code(), Some(0), "{}", stderr(&show_small));
    assert_eq!(show_small.stdout, raw_small);

    let show_chunked = ord.run_in_process(["file", "show", "-r", "@-", "big.bin"]);
    assert_eq!(
        show_chunked.status.code(),
        Some(0),
        "{}",
        stderr(&show_chunked)
    );
    assert_eq!(show_chunked.stdout, raw_chunked);

    // Working copy and operation log must remain untouched.
    assert_eq!(fs::read(&wc_file).unwrap(), b"untouched working copy");
    let repo = Repo::open(&ord.work(), LockMode::Read).unwrap();
    let (idx, _) = OpIndex::open_read_only(&repo).unwrap();
    assert_eq!(idx.ops().len(), op_count_before);
}

#[test]
fn list_and_search_work_across_revisions_skip_binaries_and_respect_c_and_r() {
    let mut b = Built::new_default("file-list-search");

    let a_v1 = b.blob(b"alpha target\nSecond LINE\n");
    let bin_v1 = b.blob(b"\x89PNG\x00\x00target inside binary\n");
    let sub_tree_v1 = b.tree(&[
        (b"bin.dat", EntryKind::File, &bin_v1),
        (b"note.txt", EntryKind::File, &a_v1),
    ]);
    let root_v1 = b.tree(&[
        (b"README.md", EntryKind::File, &a_v1),
        (b"src", EntryKind::Directory, &sub_tree_v1),
    ]);
    let r1 = b.change_with_parents(ChangeId([30; 16]), &[], &root_v1, b"v1", 1_700_000_000_000);
    b.record_wc(By::You, op_type::INIT, &r1);

    let a_v2 = b.blob(b"no match here\nother.value\n");
    let sub_tree_v2 = b.tree(&[
        (b"bin.dat", EntryKind::File, &bin_v1),
        (b"lib.rs", EntryKind::File, &a_v2),
    ]);
    let root_v2 = b.tree(&[(b"src", EntryKind::Directory, &sub_tree_v2)]);
    let r2 = b.change_with_parents(
        ChangeId([31; 16]),
        &[&r1],
        &root_v2,
        b"v2",
        1_700_000_010_000,
    );
    b.record_wc(By::You, op_type::SNAPSHOT, &r2);

    let ord = b.finish();
    fs::create_dir_all(ord.work().join("src")).unwrap();

    // `ord file list -r @-` lists sorted tracked paths at historical revision.
    let list_v1 = ord.run_in_process(["file", "list", "-r", "@-"]);
    assert_eq!(list_v1.status.code(), Some(0), "{}", stderr(&list_v1));
    assert_eq!(stdout(&list_v1), "README.md\nsrc/bin.dat\nsrc/note.txt\n");

    // `ord file list --json` uses ordinality.cli.v1 envelope.
    let list_json = ord.run_in_process(["file", "list", "-r", "@-", "--json", "src"]);
    assert_eq!(list_json.status.code(), Some(0), "{}", stderr(&list_json));
    let list_json_text = stdout(&list_json);
    assert!(
        list_json_text.starts_with(
            "{\"schema\":\"ordinality.cli.v1\",\"command\":\"file list\",\"ok\":true,\"data\":{"
        ),
        "{list_json_text}"
    );
    assert!(
        list_json_text.contains("\"files\":[\"src/bin.dat\",\"src/note.txt\"]"),
        "{list_json_text}"
    );

    // Path outside repository fails cleanly (both human and --json).
    let outside = ord.run_in_process(["file", "list", "../outside"]);
    assert_eq!(outside.status.code(), Some(1));
    let outside_json = ord.run_in_process(["file", "list", "--json", "../outside"]);
    assert_eq!(outside_json.status.code(), Some(1));
    assert!(
        stderr(&outside_json).starts_with(
            "{\"schema\":\"ordinality.cli.v1\",\"command\":\"file list\",\"ok\":false,"
        ),
        "{}",
        stderr(&outside_json)
    );

    // `ord file search -r @-` finds text matches and skips binary `src/bin.dat`.
    let search_v1 = ord.run_in_process(["file", "search", "-r", "@-", "target"]);
    assert_eq!(search_v1.status.code(), Some(0), "{}", stderr(&search_v1));
    assert_eq!(
        stdout(&search_v1),
        "README.md:1:alpha target\nsrc/note.txt:1:alpha target\n"
    );

    // Case-insensitive search (`-i`) and fixed-string search (`-F`).
    let search_ci = ord.run_in_process(["file", "search", "-r", "@-", "-i", "second line"]);
    assert_eq!(search_ci.status.code(), Some(0), "{}", stderr(&search_ci));
    assert_eq!(
        stdout(&search_ci),
        "README.md:2:Second LINE\nsrc/note.txt:2:Second LINE\n"
    );

    let search_fixed = ord.run_in_process(["file", "search", "-F", "other.value"]);
    assert_eq!(
        search_fixed.status.code(),
        Some(0),
        "{}",
        stderr(&search_fixed)
    );
    assert_eq!(stdout(&search_fixed), "src/lib.rs:2:other.value\n");

    let search_json = ord.run_in_process(["file", "search", "-F", "--json", "other.value"]);
    assert_eq!(
        search_json.status.code(),
        Some(0),
        "{}",
        stderr(&search_json)
    );
    let search_json_text = stdout(&search_json);
    assert!(
        search_json_text.starts_with(
            "{\"schema\":\"ordinality.cli.v1\",\"command\":\"file search\",\"ok\":true,\"data\":{"
        ),
        "{search_json_text}"
    );
    assert!(
        search_json_text.contains(
            "\"matches\":[{\"path\":\"src/lib.rs\",\"line_number\":2,\"line\":\"other.value\"}]"
        ),
        "{search_json_text}"
    );

    // Missing revision and invalid regex return non-zero exit code.
    let bad_rev = ord.run_in_process(["file", "search", "-r", "nonexistent-rev", "target"]);
    assert_eq!(bad_rev.status.code(), Some(1));
    let bad_regex = ord.run_in_process(["file", "search", "(unclosed"]);
    assert_eq!(bad_regex.status.code(), Some(1));

    // `-C` into subdirectory resolves relative paths from that subdirectory.
    let src_dir = ord.work().join("src");
    let show_c = ord.run_in_process(["-C", src_dir.to_str().unwrap(), "file", "show", "lib.rs"]);
    assert_eq!(show_c.status.code(), Some(0), "{}", stderr(&show_c));
    assert_eq!(show_c.stdout, b"no match here\nother.value\n");

    let list_c = ord.run_in_process(["-C", src_dir.to_str().unwrap(), "file", "list", "."]);
    assert_eq!(list_c.status.code(), Some(0), "{}", stderr(&list_c));
    assert_eq!(stdout(&list_c), "src/bin.dat\nsrc/lib.rs\n");

    // `-R` from outside the repository resolves repo-relative paths cleanly.
    let outside_dir = ord.dir().join("outside-caller");
    fs::create_dir_all(&outside_dir).unwrap();
    let mut cmd_r = ord.command([
        "-R",
        ord.work().to_str().unwrap(),
        "file",
        "search",
        "-r",
        "@-",
        "target",
        "src",
    ]);
    cmd_r.current_dir(&outside_dir);
    let out_r = cmd_r.output().unwrap();
    assert_eq!(out_r.status.code(), Some(0), "{}", stderr(&out_r));
    assert_eq!(stdout(&out_r), "src/note.txt:1:alpha target\n");
}

#[test]
fn streaming_save_restore_show_and_search_preserve_chunked_files_and_json() {
    let ord = OrdHarness::new("streaming-chunked");
    let init = ord.run_in_process(["init", "--no-git"]);
    assert_eq!(init.status.code(), Some(0), "{}", stderr(&init));

    // >1 MiB binary file (with leading NUL byte) and >1 MiB text file.
    let mut bin_bytes = vec![0x5Au8; (1 << 20) + 128 * 1024];
    bin_bytes[0] = 0;
    bin_bytes[42] = 0xAA;
    *bin_bytes.last_mut().unwrap() = 0xEE;

    let mut text_bytes = Vec::new();
    for i in 0..70_000usize {
        if i == 50_000 {
            text_bytes.extend_from_slice(b"needle-across-chunk-boundary\r\n");
        } else {
            text_bytes.extend_from_slice(b"regular-text-line-0123456789\n");
        }
    }
    assert!(text_bytes.len() > (1 << 20));

    let bin_path = ord.work().join("large.bin");
    let text_path = ord.work().join("large.txt");
    fs::write(&bin_path, &bin_bytes).unwrap();
    fs::write(&text_path, &text_bytes).unwrap();

    let save = ord.run_in_process([
        "save",
        "--include",
        "large.bin",
        "large.txt",
        "-m",
        "add chunked files",
    ]);
    assert_eq!(save.status.code(), Some(0), "{}", stderr(&save));

    // Remove and restore both chunked files.
    fs::remove_file(&bin_path).unwrap();
    fs::remove_file(&text_path).unwrap();
    let restore = ord.run_in_process(["restore", "large.bin", "large.txt"]);
    assert_eq!(restore.status.code(), Some(0), "{}", stderr(&restore));
    assert_eq!(fs::read(&bin_path).unwrap(), bin_bytes);
    assert_eq!(fs::read(&text_path).unwrap(), text_bytes);

    // `ord file show` streams exact raw bytes of the chunked binary file.
    let show = ord.run_in_process(["file", "show", "large.bin"]);
    assert_eq!(show.status.code(), Some(0), "{}", stderr(&show));
    assert_eq!(show.stdout, bin_bytes);

    // `ord file search` skips the chunked binary file and matches across chunks in text + JSON.
    let search = ord.run_in_process(["file", "search", "-F", "needle-across-chunk-boundary"]);
    assert_eq!(search.status.code(), Some(0), "{}", stderr(&search));
    assert_eq!(
        stdout(&search),
        "large.txt:50001:needle-across-chunk-boundary\n"
    );

    let search_json = ord.run_in_process([
        "file",
        "search",
        "-F",
        "--json",
        "needle-across-chunk-boundary",
    ]);
    assert_eq!(
        search_json.status.code(),
        Some(0),
        "{}",
        stderr(&search_json)
    );
    let json_text = stdout(&search_json);
    assert!(
        json_text.contains(
            "\"matches\":[{\"path\":\"large.txt\",\"line_number\":50001,\"line\":\"needle-across-chunk-boundary\"}]"
        ),
        "{json_text}"
    );
}

#[test]
fn search_supports_word_boundaries_anchors_and_rejects_unsupported_escapes() {
    let mut b = Built::new_default("file-search-regex-hardening");
    let src = b.blob(b"fn main() {}\nfn domain() {}\nmain_helper();\n");
    let tree = b.tree(&[(b"main.rs", EntryKind::File, &src)]);
    let r1 = b.change_with_parents(ChangeId([40; 16]), &[], &tree, b"init", 1_700_000_000_000);
    b.record_wc(By::You, op_type::INIT, &r1);
    let ord = b.finish();

    let whole_word = ord.run_in_process(["file", "search", r"\bmain\b"]);
    assert_eq!(whole_word.status.code(), Some(0), "{}", stderr(&whole_word));
    assert_eq!(stdout(&whole_word), "main.rs:1:fn main() {}\n");

    let non_boundary = ord.run_in_process(["file", "search", r"\Bmain\b"]);
    assert_eq!(
        non_boundary.status.code(),
        Some(0),
        "{}",
        stderr(&non_boundary)
    );
    assert_eq!(stdout(&non_boundary), "main.rs:2:fn domain() {}\n");

    let anchored = ord.run_in_process(["file", "search", r"\Amain_helper\(\);\z"]);
    assert_eq!(anchored.status.code(), Some(0), "{}", stderr(&anchored));
    assert_eq!(stdout(&anchored), "main.rs:3:main_helper();\n");

    let bad_hex = ord.run_in_process(["file", "search", "--json", r"\x41"]);
    assert_eq!(bad_hex.status.code(), Some(1));
    assert!(stdout(&bad_hex).is_empty(), "{}", stdout(&bad_hex));
    assert!(
        stderr(&bad_hex).contains("\"kind\":\"invalid_pattern\""),
        "{}",
        stderr(&bad_hex)
    );

    let bad_unicode = ord.run_in_process(["file", "search", "--json", r"\p{L}"]);
    assert_eq!(bad_unicode.status.code(), Some(1));
    assert!(
        stderr(&bad_unicode).contains("\"kind\":\"invalid_pattern\""),
        "{}",
        stderr(&bad_unicode)
    );
}

#[test]
fn blame_rejects_binary_files_and_skips_binary_ancestors() {
    let mut b = Built::new_default("file-blame-binary");
    let png_blob = b.blob(b"\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR");
    let bin_tree = b.tree(&[
        (b"logo.png", EntryKind::File, &png_blob),
        (b"switched.txt", EntryKind::File, &png_blob),
    ]);
    let r1 = b.change_with_parents(
        ChangeId([41; 16]),
        &[],
        &bin_tree,
        b"add binary",
        1_700_000_000_000,
    );
    b.record_wc(By::You, op_type::INIT, &r1);

    let text_v2 = b.blob(b"first text line\n");
    let tree_v2 = b.tree(&[
        (b"logo.png", EntryKind::File, &png_blob),
        (b"switched.txt", EntryKind::File, &text_v2),
    ]);
    let r2 = b.change_with_parents(
        ChangeId([42; 16]),
        &[&r1],
        &tree_v2,
        b"replace with text",
        1_700_000_010_000,
    );
    b.record_wc(By::You, op_type::SNAPSHOT, &r2);

    let text_v3 = b.blob(b"first text line\nsecond text line\n");
    let tree_v3 = b.tree(&[
        (b"logo.png", EntryKind::File, &png_blob),
        (b"switched.txt", EntryKind::File, &text_v3),
    ]);
    let r3 = b.change_with_parents(
        ChangeId([43; 16]),
        &[&r2],
        &tree_v3,
        b"append line",
        1_700_000_020_000,
    );
    b.record_wc(By::Other, op_type::SNAPSHOT, &r3);

    let ord = b.finish();

    let bin_err = ord.run_in_process(["blame", "logo.png"]);
    assert_eq!(bin_err.status.code(), Some(1));
    assert!(stdout(&bin_err).is_empty(), "{}", stdout(&bin_err));
    assert!(
        stderr(&bin_err).contains("binary file"),
        "{}",
        stderr(&bin_err)
    );

    let bin_json = ord.run_in_process(["blame", "--json", "logo.png"]);
    assert_eq!(bin_json.status.code(), Some(1));
    assert!(stdout(&bin_json).is_empty(), "{}", stdout(&bin_json));
    assert!(
        stderr(&bin_json).contains("\"kind\":\"binary_file\""),
        "{}",
        stderr(&bin_json)
    );

    // Replacing a binary ancestor with text attributes lines cleanly without diffing binary bytes.
    let switched = ord.run_in_process(["blame", "switched.txt"]);
    assert_eq!(switched.status.code(), Some(0), "{}", stderr(&switched));
    let switched_text = stdout(&switched);
    let lines: Vec<&str> = switched_text.lines().collect();
    assert_eq!(lines.len(), 2, "{switched_text}");
    assert!(lines[0].contains(&rev_prefix(&r2)), "{}", lines[0]);
    assert!(lines[1].contains(&rev_prefix(&r3)), "{}", lines[1]);
}

#[test]
fn blame_bridges_across_resolved_conflict_ancestors() {
    let mut b = Built::new_default("file-blame-conflict-bridge");
    let run = [0xef; 16];
    let agent = b.agent(run, b"conflict-agent");
    let you_key = b.you_prefix();
    let other_key = b.other_prefix();

    let base_blob = b.blob(b"shared header\n");
    let base_tree = b.tree(&[(b"app.rs", EntryKind::File, &base_blob)]);
    let r_base = b.change_with_parents(
        ChangeId([50; 16]),
        &[],
        &base_tree,
        b"base",
        1_700_000_000_000,
    );
    b.record_wc(By::You, op_type::INIT, &r_base);

    let a_blob = b.blob(b"shared header\nfrom branch A\n");
    let a_tree = b.tree(&[(b"app.rs", EntryKind::File, &a_blob)]);
    let r_a = b.change_with_parents(
        ChangeId([51; 16]),
        &[&r_base],
        &a_tree,
        b"branch a",
        1_700_000_010_000,
    );
    b.record_wc(By::You, op_type::SNAPSHOT, &r_a);

    let b_blob = b.blob(b"shared header\nfrom branch B\n");
    let b_tree = b.tree(&[(b"app.rs", EntryKind::File, &b_blob)]);
    let r_b = b.change_with_parents(
        ChangeId([52; 16]),
        &[&r_base],
        &b_tree,
        b"branch b",
        1_700_000_020_000,
    );
    b.record_wc(agent, op_type::SNAPSHOT, &r_b);

    let conflict_id = b.put(&Conflict {
        origin: ConflictOrigin::Merge,
        base: ConflictSide::entry(EntryKind::File, base_blob.clone()),
        current: ConflictSide::entry(EntryKind::File, a_blob.clone()),
        other: ConflictSide::entry(EntryKind::File, b_blob.clone()),
    });
    let conflict_tree = b.tree(&[(b"app.rs", EntryKind::Conflict, &conflict_id)]);
    let r_conflict = b.change_with_parents(
        ChangeId([53; 16]),
        &[&r_a, &r_b],
        &conflict_tree,
        b"conflicted merge",
        1_700_000_030_000,
    );
    b.record_wc(By::You, op_type::SNAPSHOT, &r_conflict);

    let resolved_blob = b.blob(b"shared header\nfrom branch A\nfrom branch B\nresolved line\n");
    let resolved_tree = b.tree(&[(b"app.rs", EntryKind::File, &resolved_blob)]);
    let r_resolved = b.change_with_parents(
        ChangeId([54; 16]),
        &[&r_conflict],
        &resolved_tree,
        b"resolve conflict",
        1_700_000_040_000,
    );
    b.record_wc(By::Other, op_type::SNAPSHOT, &r_resolved);

    let ord = b.finish();
    let out = ord.run_in_process(["blame", "app.rs"]);
    assert_eq!(out.status.code(), Some(0), "{}", stderr(&out));
    let text = stdout(&out);
    let lines: Vec<&str> = text.lines().collect();
    assert_eq!(lines.len(), 4, "{text}");

    assert!(lines[0].contains(&rev_prefix(&r_base)), "{}", lines[0]);
    assert!(lines[0].contains(&format!("you {you_key}")), "{}", lines[0]);
    assert!(lines[0].ends_with("1: shared header"), "{}", lines[0]);

    assert!(lines[1].contains(&rev_prefix(&r_a)), "{}", lines[1]);
    assert!(lines[1].contains(&format!("you {you_key}")), "{}", lines[1]);
    assert!(lines[1].ends_with("2: from branch A"), "{}", lines[1]);

    assert!(lines[2].contains(&rev_prefix(&r_b)), "{}", lines[2]);
    assert!(
        lines[2].contains("agent efefefef conflict-agent"),
        "{}",
        lines[2]
    );
    assert!(lines[2].ends_with("3: from branch B"), "{}", lines[2]);

    assert!(lines[3].contains(&rev_prefix(&r_resolved)), "{}", lines[3]);
    assert!(
        lines[3].contains(&format!("other device {other_key}")),
        "{}",
        lines[3]
    );
    assert!(lines[3].ends_with("4: resolved line"), "{}", lines[3]);
}

#[test]
fn conflicted_and_missing_paths_emit_actionable_diagnostics_across_file_commands() {
    let mut b = Built::new_default("file-conflict-and-missing-diagnostics");
    let base_blob = b.blob(b"base\n");
    let left_blob = b.blob(b"left target\n");
    let right_blob = b.blob(b"right target\n");
    let ok_blob = b.blob(b"clean target\n");

    let conflict_id = b.put(&Conflict {
        origin: ConflictOrigin::Merge,
        base: ConflictSide::entry(EntryKind::File, base_blob),
        current: ConflictSide::entry(EntryKind::File, left_blob),
        other: ConflictSide::entry(EntryKind::File, right_blob),
    });
    let tree = b.tree(&[
        (b"conflict.txt", EntryKind::Conflict, &conflict_id),
        (b"ok.txt", EntryKind::File, &ok_blob),
    ]);
    let r1 = b.change_with_parents(ChangeId([60; 16]), &[], &tree, b"init", 1_700_000_000_000);
    b.record_wc(By::You, op_type::INIT, &r1);
    let ord = b.finish();

    // `show` on conflicted path mentions conflict and resolve flags.
    let show_conflict = ord.run_in_process(["file", "show", "conflict.txt"]);
    assert_eq!(show_conflict.status.code(), Some(1));
    assert!(
        stderr(&show_conflict).contains("conflicted"),
        "{}",
        stderr(&show_conflict)
    );
    assert!(
        stderr(&show_conflict).contains("ord resolve --list"),
        "{}",
        stderr(&show_conflict)
    );
    assert!(
        stderr(&show_conflict).contains("ord resolve --extract <dest> --side <side> conflict.txt"),
        "{}",
        stderr(&show_conflict)
    );

    // `annotate` / `blame` on conflicted path emits path_conflicted under --json.
    let annotate_conflict = ord.run_in_process(["file", "annotate", "conflict.txt"]);
    assert_eq!(annotate_conflict.status.code(), Some(1));
    assert!(
        stderr(&annotate_conflict)
            .contains("ord resolve --extract <dest> --side <side> conflict.txt"),
        "{}",
        stderr(&annotate_conflict)
    );

    let blame_conflict_json = ord.run_in_process(["blame", "--json", "conflict.txt"]);
    assert_eq!(blame_conflict_json.status.code(), Some(1));
    assert!(
        stderr(&blame_conflict_json).contains("\"kind\":\"path_conflicted\""),
        "{}",
        stderr(&blame_conflict_json)
    );

    // `list` marks conflicted entries in text and JSON.
    let list_text = ord.run_in_process(["file", "list"]);
    assert_eq!(list_text.status.code(), Some(0), "{}", stderr(&list_text));
    assert_eq!(stdout(&list_text), "conflict.txt (conflicted)\nok.txt\n");

    let list_json = ord.run_in_process(["file", "list", "--json"]);
    assert_eq!(list_json.status.code(), Some(0), "{}", stderr(&list_json));
    let list_json_text = stdout(&list_json);
    assert!(
        list_json_text.contains("\"files\":[\"conflict.txt\",\"ok.txt\"]"),
        "{list_json_text}"
    );
    assert!(
        list_json_text.contains("\"conflicted\":[\"conflict.txt\"]"),
        "{list_json_text}"
    );

    // `search` warns on stderr when skipping conflicted files.
    let search_out = ord.run_in_process(["file", "search", "target"]);
    assert_eq!(search_out.status.code(), Some(0), "{}", stderr(&search_out));
    assert_eq!(stdout(&search_out), "ok.txt:1:clean target\n");
    assert!(
        stderr(&search_out).contains("skipping conflicted path conflict.txt"),
        "{}",
        stderr(&search_out)
    );
    assert!(
        stderr(&search_out).contains("ord resolve --extract <dest> --side <side> conflict.txt"),
        "{}",
        stderr(&search_out)
    );

    let search_json = ord.run(["file", "search", "--json", "target"]);
    assert_eq!(
        search_json.status.code(),
        Some(0),
        "{}",
        stderr(&search_json)
    );
    assert!(
        stderr(&search_json).contains("ord resolve --extract <dest> --side <side> conflict.txt"),
        "{}",
        stderr(&search_json)
    );

    // `list` and `search` return PathNotFound on unmatched explicit path filters.
    let list_missing = ord.run_in_process(["file", "list", "--json", "does-not-exist.rs"]);
    assert_eq!(list_missing.status.code(), Some(1));
    assert!(
        stderr(&list_missing).contains("\"kind\":\"path_not_found\""),
        "{}",
        stderr(&list_missing)
    );

    let search_missing =
        ord.run_in_process(["file", "search", "--json", "target", "does-not-exist.rs"]);
    assert_eq!(search_missing.status.code(), Some(1));
    assert!(
        stderr(&search_missing).contains("\"kind\":\"path_not_found\""),
        "{}",
        stderr(&search_missing)
    );
}

#[test]
fn file_json_streaming_matches_dom_for_utf8_and_non_utf8_inputs() {
    use pqvcs_cli::display::escape;
    use pqvcs_cli::json::{self, Json};

    let mut b = Built::new_default("file-json-parity");
    let you_key = b.you_prefix();
    let signer = format!("you {you_key}");
    let change_id = ChangeId([42; 16]);
    let ts_ms = 1_700_000_000_000u64;

    let utf8_bytes = "match \"quoted\" \\path\t\x1b[31m☃日本語\nsecond line\n".as_bytes();
    let non_utf8_bytes = b"match \xff\xfe invalid\n";
    let utf8_blob = b.blob(utf8_bytes);
    let non_utf8_blob = b.blob(non_utf8_bytes);

    let root = b.tree(&[
        (b"bad-\xff.txt", EntryKind::File, &non_utf8_blob),
        (b"non_utf8.txt", EntryKind::File, &non_utf8_blob),
        (b"utf8.txt", EntryKind::File, &utf8_blob),
    ]);
    let rev = b.change_with_parents(change_id, &[], &root, b"parity", ts_ms);
    b.record_wc(By::You, op_type::INIT, &rev);
    let rev_hex = hex::encode(rev.digest());

    let ord = b.finish();

    // 1. `ord file list --json` matches exact DOM output for UTF-8 and non-UTF-8 paths.
    let list_out = ord.run_in_process(["file", "list", "--json"]);
    assert_eq!(list_out.status.code(), Some(0), "{}", stderr(&list_out));
    let expected_list = json::success(
        "file list",
        Json::Object(vec![
            ("revision", Json::text(&rev_hex)),
            (
                "files",
                Json::Array(vec![
                    Json::text(escape(b"bad-\xff.txt")),
                    Json::text("non_utf8.txt"),
                    Json::text("utf8.txt"),
                ]),
            ),
            ("conflicted", Json::Array(vec![])),
        ]),
    );
    assert_eq!(stdout(&list_out), expected_list);

    // 2. `ord file annotate --json` on UTF-8 file with quotes, escapes, control chars, and multi-byte UTF-8.
    let ann_utf8 = ord.run_in_process(["file", "annotate", "--json", "utf8.txt"]);
    assert_eq!(ann_utf8.status.code(), Some(0), "{}", stderr(&ann_utf8));
    let expected_ann_utf8 = json::success(
        "file annotate",
        Json::Object(vec![
            ("revision", Json::text(&rev_hex)),
            ("path", Json::text("utf8.txt")),
            (
                "lines",
                Json::Array(vec![
                    Json::Object(vec![
                        ("line_number", Json::Number(1)),
                        ("change_id", Json::text(change_id.render())),
                        ("revision", Json::text(&rev_hex)),
                        ("time", Json::Number(ts_ms)),
                        ("timestamp", Json::text("2023-11-14T22:13:20Z")),
                        ("signer", Json::text(&signer)),
                        (
                            "content",
                            Json::text("match \"quoted\" \\path\t\x1b[31m☃日本語"),
                        ),
                    ]),
                    Json::Object(vec![
                        ("line_number", Json::Number(2)),
                        ("change_id", Json::text(change_id.render())),
                        ("revision", Json::text(&rev_hex)),
                        ("time", Json::Number(ts_ms)),
                        ("timestamp", Json::text("2023-11-14T22:13:20Z")),
                        ("signer", Json::text(&signer)),
                        ("content", Json::text("second line")),
                    ]),
                ]),
            ),
        ]),
    );
    assert_eq!(stdout(&ann_utf8), expected_ann_utf8);

    // 3. `ord file annotate --json` on non-UTF-8 content.
    let ann_non_utf8 = ord.run_in_process(["file", "annotate", "--json", "non_utf8.txt"]);
    assert_eq!(
        ann_non_utf8.status.code(),
        Some(0),
        "{}",
        stderr(&ann_non_utf8)
    );
    let expected_ann_non_utf8 = json::success(
        "file annotate",
        Json::Object(vec![
            ("revision", Json::text(&rev_hex)),
            ("path", Json::text("non_utf8.txt")),
            (
                "lines",
                Json::Array(vec![Json::Object(vec![
                    ("line_number", Json::Number(1)),
                    ("change_id", Json::text(change_id.render())),
                    ("revision", Json::text(&rev_hex)),
                    ("time", Json::Number(ts_ms)),
                    ("timestamp", Json::text("2023-11-14T22:13:20Z")),
                    ("signer", Json::text(&signer)),
                    ("content", Json::text(escape(b"match \xff\xfe invalid"))),
                ])]),
            ),
        ]),
    );
    assert_eq!(stdout(&ann_non_utf8), expected_ann_non_utf8);

    // 4. `ord file search --json` on both UTF-8 and non-UTF-8 paths and lines.
    let search_out = ord.run_in_process(["file", "search", "-F", "--json", "match"]);
    assert_eq!(search_out.status.code(), Some(0), "{}", stderr(&search_out));
    let expected_search = json::success(
        "file search",
        Json::Object(vec![
            ("revision", Json::text(&rev_hex)),
            ("pattern", Json::text("match")),
            (
                "matches",
                Json::Array(vec![
                    Json::Object(vec![
                        ("path", Json::text(escape(b"bad-\xff.txt"))),
                        ("line_number", Json::Number(1)),
                        ("line", Json::text(escape(b"match \xff\xfe invalid"))),
                    ]),
                    Json::Object(vec![
                        ("path", Json::text("non_utf8.txt")),
                        ("line_number", Json::Number(1)),
                        ("line", Json::text(escape(b"match \xff\xfe invalid"))),
                    ]),
                    Json::Object(vec![
                        ("path", Json::text("utf8.txt")),
                        ("line_number", Json::Number(1)),
                        (
                            "line",
                            Json::text("match \"quoted\" \\path\t\x1b[31m☃日本語"),
                        ),
                    ]),
                ]),
            ),
            ("skipped_conflicted", Json::Array(vec![])),
        ]),
    );
    assert_eq!(stdout(&search_out), expected_search);
}

#[test]
fn file_commands_respect_case_insensitive_and_strict_modes() {
    let mut b = Built::new_default("file-case-insensitive");
    let r1_readme = b.blob(b"line one\nneedle_token\n");
    let r1_old = b.blob(b"legacy_v1\n");
    let t1 = b.tree(&[
        (b"README.md", EntryKind::File, &r1_readme),
        (b"OldName.txt", EntryKind::File, &r1_old),
    ]);
    let r1 = b.change_with_parents(ChangeId([1; 16]), &[], &t1, b"r1 init", 1_700_000_000_000);
    b.record_wc(By::You, op_type::INIT, &r1);

    let r2_readme = b.blob(b"line one\nneedle_token\nline three\n");
    let r2_old = b.blob(b"legacy_v1\nlegacy_v2\n");
    let t2 = b.tree(&[
        (b"README.md", EntryKind::File, &r2_readme),
        (b"OLDNAME.txt", EntryKind::File, &r2_old),
    ]);
    let r2 = b.change_with_parents(
        ChangeId([2; 16]),
        &[&r1],
        &t2,
        b"r2 edit and case rename",
        1_700_000_060_000,
    );
    b.record_wc(By::You, op_type::SNAPSHOT, &r2);

    // r3 deletes OLDNAME.txt while keeping README.md.
    let t3 = b.tree(&[(b"README.md", EntryKind::File, &r2_readme)]);
    let r3 = b.change_with_parents(
        ChangeId([3; 16]),
        &[&r2],
        &t3,
        b"r3 delete oldname",
        1_700_000_120_000,
    );
    b.record_wc(By::You, op_type::SNAPSHOT, &r3);

    let ord = b.finish();

    // Case-insensitive mode resolves case-variant paths across all `ord file` subcommands.
    set_case_insensitive(&ord, true);

    let show = ord.run_in_process(["file", "show", "readme.md"]);
    assert_eq!(show.status.code(), Some(0), "{}", stderr(&show));
    assert_eq!(stdout(&show), "line one\nneedle_token\nline three\n");

    let list = ord.run_in_process(["file", "list", "readme.md"]);
    assert_eq!(list.status.code(), Some(0), "{}", stderr(&list));
    assert_eq!(stdout(&list), "README.md\n");

    let search = ord.run_in_process(["file", "search", "needle_token", "readme.md"]);
    assert_eq!(search.status.code(), Some(0), "{}", stderr(&search));
    assert!(
        stdout(&search).contains("README.md:2:needle_token"),
        "{}",
        stdout(&search)
    );

    let annotate = ord.run_in_process(["file", "annotate", "readme.md"]);
    assert_eq!(annotate.status.code(), Some(0), "{}", stderr(&annotate));
    let ann_text = stdout(&annotate);
    let ann_lines: Vec<&str> = ann_text.lines().collect();
    assert_eq!(ann_lines.len(), 3, "{ann_text}");
    assert!(ann_lines[0].contains(&rev_prefix(&r1)), "{}", ann_lines[0]);
    assert!(ann_lines[2].contains(&rev_prefix(&r2)), "{}", ann_lines[2]);

    // Historical case-variant file that was case-renamed and then deleted in `@`.
    let hist_show = ord.run_in_process(["file", "show", "-r", "@-", "oldname.txt"]);
    assert_eq!(hist_show.status.code(), Some(0), "{}", stderr(&hist_show));
    assert_eq!(stdout(&hist_show), "legacy_v1\nlegacy_v2\n");

    let hist_ann = ord.run_in_process(["file", "annotate", "-r", "@-", "oldname.txt"]);
    assert_eq!(hist_ann.status.code(), Some(0), "{}", stderr(&hist_ann));
    let hist_text = stdout(&hist_ann);
    let hist_lines: Vec<&str> = hist_text.lines().collect();
    assert_eq!(hist_lines.len(), 2, "{hist_text}");
    assert!(
        hist_lines[0].contains(&rev_prefix(&r1)),
        "{}",
        hist_lines[0]
    );
    assert!(
        hist_lines[1].contains(&rev_prefix(&r2)),
        "{}",
        hist_lines[1]
    );

    // Strict mode preserves exact byte matching.
    set_case_insensitive(&ord, false);
    for args in [
        vec!["file", "show", "readme.md"],
        vec!["file", "list", "readme.md"],
        vec!["file", "search", "needle_token", "readme.md"],
        vec!["file", "annotate", "readme.md"],
    ] {
        let out = ord.run_in_process(args.clone());
        assert_ne!(
            out.status.code(),
            Some(0),
            "expected strict mode failure for {args:?}, got stdout={}",
            stdout(&out)
        );
    }

    let exact_show = ord.run_in_process(["file", "show", "README.md"]);
    assert_eq!(exact_show.status.code(), Some(0), "{}", stderr(&exact_show));
    let exact_list = ord.run_in_process(["file", "list", "README.md"]);
    assert_eq!(exact_list.status.code(), Some(0), "{}", stderr(&exact_list));
    let exact_search = ord.run_in_process(["file", "search", "needle_token", "README.md"]);
    assert_eq!(
        exact_search.status.code(),
        Some(0),
        "{}",
        stderr(&exact_search)
    );
    let exact_annotate = ord.run_in_process(["file", "annotate", "README.md"]);
    assert_eq!(
        exact_annotate.status.code(),
        Some(0),
        "{}",
        stderr(&exact_annotate)
    );
}

#[test]
fn file_commands_disambiguate_exact_and_error_on_ambiguous_case_siblings() {
    let mut b = Built::new_default("file-case-ambiguity");
    let upper = b.blob(b"UPPER_CONTENT\n");
    let mixed = b.blob(b"Mixed_Content\n");
    let t1 = b.tree(&[
        (b"README.md", EntryKind::File, &upper),
        (b"Readme.md", EntryKind::File, &mixed),
    ]);
    let r1 = b.change_with_parents(ChangeId([1; 16]), &[], &t1, b"r1", 1_700_000_000_000);
    b.record_wc(By::You, op_type::INIT, &r1);
    let ord = b.finish();

    set_case_insensitive(&ord, true);

    for args in [
        vec!["file", "show", "readme.md"],
        vec!["file", "list", "readme.md"],
        vec!["file", "search", "Content", "readme.md"],
        vec!["file", "annotate", "readme.md"],
    ] {
        let out = ord.run_in_process(args.clone());
        assert_ne!(
            out.status.code(),
            Some(0),
            "expected ambiguity for {args:?}"
        );
        assert!(
            stderr(&out).contains("ambiguous path differing only in case"),
            "unexpected stderr for {args:?}: {}",
            stderr(&out)
        );
    }

    // Exact spelling resolves unambiguously to README.md only.
    let show = ord.run_in_process(["file", "show", "README.md"]);
    assert_eq!(show.status.code(), Some(0), "{}", stderr(&show));
    assert_eq!(stdout(&show), "UPPER_CONTENT\n");

    let list = ord.run_in_process(["file", "list", "README.md"]);
    assert_eq!(list.status.code(), Some(0), "{}", stderr(&list));
    assert_eq!(stdout(&list), "README.md\n");
}
