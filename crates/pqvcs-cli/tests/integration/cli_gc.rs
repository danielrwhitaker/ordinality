//! Integration tests for `ord gc`, packfile compaction, and clean `ord status`
//! `wc-state` skip behavior.

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

use pqvcs_cli::commands::save::record_save_commit;
use pqvcs_cli::keys::Signer;
use pqvcs_cli::ops::OpIndex;
use pqvcs_cli::repo::{LockMode, Repo};
use pqvcs_cli::wc::scan::snapshot_with;
use pqvcs_kernel::chunk::CHUNK_THRESHOLD;
use pqvcs_kernel::clock::{Clock, SystemClock};
use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::object::Blob;
use pqvcs_kernel::store::ObjectStore;

use pqvcs_cli_test_support::{self as common, OrdHarness};

fn dir_usage(root: &Path) -> (u64, u64) {
    let mut bytes = 0u64;
    let mut files = 0u64;
    let mut stack = vec![root.to_path_buf()];
    while let Some(dir) = stack.pop() {
        for entry in fs::read_dir(&dir).unwrap() {
            let entry = entry.unwrap();
            let ft = entry.file_type().unwrap();
            if ft.is_dir() {
                stack.push(entry.path());
            } else if ft.is_file() {
                bytes += entry.metadata().unwrap().len();
                files += 1;
            }
        }
    }
    (bytes, files)
}

fn snapshot_tree(root: &Path) -> BTreeMap<PathBuf, Vec<u8>> {
    let mut out = BTreeMap::new();
    let mut stack = vec![root.to_path_buf()];
    while let Some(dir) = stack.pop() {
        for entry in fs::read_dir(&dir).unwrap() {
            let entry = entry.unwrap();
            let path = entry.path();
            let ft = entry.file_type().unwrap();
            if ft.is_dir() {
                stack.push(path);
            } else if ft.is_file() {
                let rel = path.strip_prefix(root).unwrap().to_path_buf();
                out.insert(rel, fs::read(&path).unwrap());
            }
        }
    }
    out
}

fn assert_ok(out: &std::process::Output, label: &str) {
    assert_eq!(
        out.status.code(),
        Some(0),
        "{label} failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr),
    );
}

fn save_in_process(repo: &Repo, idx: &mut OpIndex, signer: &Signer, message: &str) {
    snapshot_with(repo, idx, signer, &[]).unwrap();
    let view = common::current_view(repo, idx);
    let current = common::load_change(repo, &view.working_copy);
    record_save_commit(
        repo,
        idx,
        signer,
        &view,
        &view.working_copy,
        &current,
        message.as_bytes(),
    )
    .unwrap();
}

#[test]
fn gc_compacts_21_save_400k_baseline_and_preserves_history() {
    let ord = OrdHarness::shared("gc-baseline-21-saves");
    common::init_repo(&ord);

    // Create a ~400 KiB working tree across 20 source-like files (~20 KiB each).
    let src_dir = ord.work().join("src");
    fs::create_dir_all(&src_dir).unwrap();
    for i in 0..20 {
        let mut content = String::with_capacity(20_480);
        for line in 0..320 {
            content.push_str(&format!(
                "pub fn module_{i:02}_fn_{line:03}(x: u64) -> u64 {{ x.wrapping_add({i} + {line}) }}\n"
            ));
        }
        fs::write(src_dir.join(format!("mod_{i:02}.rs")), content).unwrap();
    }

    // Build the 21-save baseline in-process under a single write lock, then drop
    // OpIndex and Repo before invoking CLI subprocesses.
    common::with_write_repo(&ord, |repo, idx, signer| {
        save_in_process(repo, idx, signer, "initial 400k tree");

        // Perform 20 more saves modifying files.
        for save_idx in 1..=20 {
            let target = src_dir.join(format!("mod_{:02}.rs", save_idx % 20));
            let mut text = fs::read_to_string(&target).unwrap();
            text.push_str(&format!(
                "// edit in save {save_idx}: deterministic source update\n"
            ));
            fs::write(&target, text).unwrap();
            save_in_process(repo, idx, signer, &format!("save {save_idx}"));
        }
    });

    assert_ok(&ord.run_in_process(["verify"]), "verify before gc");
    assert_ok(&ord.run_in_process(["log"]), "log before gc");

    let ord_dir = ord.work().join(".ord");
    let (bytes_before, files_before) = dir_usage(&ord_dir);

    let gc_out = ord.run_in_process(["gc"]);
    assert_ok(&gc_out, "gc");

    let (bytes_after, files_after) = dir_usage(&ord_dir);
    assert!(
        bytes_after < bytes_before,
        "expected metadata bytes to decrease: before={bytes_before}, after={bytes_after}"
    );
    assert!(
        files_after < files_before,
        "expected metadata file count to decrease: before={files_before}, after={files_after}"
    );
    // Well below the 922.2 KiB / 254 files baseline.
    assert!(
        bytes_after < 922 * 1024,
        "expected metadata bytes well below 922 KiB, got {bytes_after}"
    );
    assert!(
        files_after < 32,
        "expected metadata files well below 254, got {files_after}"
    );

    // Every history and verification command succeeds after compaction.
    assert_ok(&ord.run_in_process(["verify"]), "verify after gc");
    assert_ok(&ord.run_in_process(["log"]), "log after gc");

    // Modify a file, restore it from the saved parent revision, then undo.
    let edited = src_dir.join("mod_01.rs");
    let original = fs::read(&edited).unwrap();
    fs::write(&edited, b"temporary modification\n").unwrap();
    assert_ok(
        &ord.run_in_process(["restore", "src/mod_01.rs"]),
        "restore after gc",
    );
    assert_eq!(fs::read(&edited).unwrap(), original);

    assert_ok(&ord.run_in_process(["undo"]), "undo after gc");
    assert_ok(&ord.run_in_process(["verify"]), "verify after undo");
}

#[test]
fn gc_handles_files_below_and_above_chunk_threshold() {
    let ord = OrdHarness::shared("gc-chunk-threshold");
    assert_ok(&ord.run_in_process(["init", "--no-git"]), "init");
    // Allow untracked files larger than 1 MiB to be snapshotted.
    assert_ok(
        &ord.run_in_process(["config", "set", "max_new_file_size", "0"]),
        "config set max_new_file_size",
    );

    let small_path = ord.work().join("small.txt");
    let small_data = b"small file below CHUNK_THRESHOLD\n".repeat(64);
    fs::write(&small_path, &small_data).unwrap();

    let large_path = ord.work().join("large.bin");
    let large_len = usize::try_from(CHUNK_THRESHOLD).unwrap() + 256 * 1024;
    let mut large_data = Vec::with_capacity(large_len);
    for i in 0..large_len {
        large_data.push(((i * 31 + (i >> 8)) & 0xFF) as u8);
    }
    fs::write(&large_path, &large_data).unwrap();

    assert_ok(
        &ord.run_in_process(["save", "-m", "small and large"]),
        "save",
    );
    assert_ok(&ord.run_in_process(["verify"]), "verify before gc");
    assert_ok(&ord.run_in_process(["gc"]), "gc");
    assert_ok(&ord.run_in_process(["verify"]), "verify after gc");

    // Corrupt working-copy large file and restore it from packed chunks.
    fs::write(&large_path, b"clobbered").unwrap();
    assert_ok(
        &ord.run_in_process(["restore", "large.bin"]),
        "restore large.bin",
    );
    assert_eq!(fs::read(&large_path).unwrap(), large_data);

    // Undo and verify.
    assert_ok(&ord.run_in_process(["undo"]), "undo");
    assert_ok(&ord.run_in_process(["verify"]), "verify after undo");
}

#[test]
fn gc_dry_run_uses_read_lock_and_modifies_zero_files() {
    let ord = OrdHarness::shared("gc-dry-run");
    assert_ok(&ord.run_in_process(["init", "--no-git"]), "init");
    fs::write(ord.work().join("a.txt"), b"hello dry run\n".repeat(128)).unwrap();
    assert_ok(&ord.run_in_process(["save", "-m", "initial"]), "save");

    // Plant an unreachable loose object, a stale temp file, and an old discarded sidecar.
    {
        let repo = Repo::open(&ord.work(), LockMode::Write).unwrap();
        let orphan_blob = Blob {
            content: b"unreachable orphan".to_vec(),
        }
        .encode()
        .unwrap();
        repo.store().put(&orphan_blob).unwrap();
        let temp_dir = repo.dir().join("objects/sha384/00");
        fs::create_dir_all(&temp_dir).unwrap();
        fs::write(temp_dir.join(".tmp-99999-1"), b"partial write").unwrap();
        fs::write(repo.dir().join("oplog.discarded-1000-0"), b"torn tail").unwrap();
    }

    let ord_dir = ord.work().join(".ord");
    let before = snapshot_tree(&ord_dir);

    // Hold a shared read lock concurrently to verify `--dry-run` acquires LockMode::Read.
    let _read_lock = Repo::open(&ord.work(), LockMode::Read).unwrap();
    let out = ord.run_in_process(["gc", "--dry-run", "--json"]);
    assert_ok(&out, "gc --dry-run --json");
    let stdout = String::from_utf8(out.stdout).unwrap();
    assert!(stdout.contains("\"dry_run\":true"), "{stdout}");
    assert!(stdout.contains("\"unreachable_removed\":1"), "{stdout}");
    assert!(stdout.contains("\"temp_files_removed\":1"), "{stdout}");
    assert!(
        stdout.contains("\"discarded_sidecars_removed\":1"),
        "{stdout}"
    );

    let after = snapshot_tree(&ord_dir);
    assert_eq!(before, after, "gc --dry-run must not modify any file");
}

#[test]
fn gc_cleans_stale_temps_unreachable_objects_and_aged_discarded_sidecars() {
    let ord = OrdHarness::shared("gc-cleanup");
    assert_ok(&ord.run_in_process(["init", "--no-git"]), "init");
    fs::write(ord.work().join("keep.txt"), b"keep me\n".repeat(64)).unwrap();
    assert_ok(&ord.run_in_process(["save", "-m", "keep"]), "save");

    let now_ms = SystemClock.now();
    let (orphan_path, obj_temp, wc_temp, wc_journal_temp, old_sidecar, recent_sidecar) = {
        let repo = Repo::open(&ord.work(), LockMode::Write).unwrap();
        let orphan_blob = Blob {
            content: b"unreachable object".to_vec(),
        }
        .encode()
        .unwrap();
        let orphan_id = repo.store().put(&orphan_blob).unwrap();
        let orphan_path = repo.store().object_path(&orphan_id);

        let obj_temp_dir = repo.dir().join("objects/sha384/ff");
        fs::create_dir_all(&obj_temp_dir).unwrap();
        let obj_temp = obj_temp_dir.join(".tmp-424242-0");
        fs::write(&obj_temp, b"orphaned object temp").unwrap();

        let wc_temp = repo.dir().join("wc-state.tmp-424242-deadbeef");
        fs::write(&wc_temp, b"orphaned wc-state temp").unwrap();

        let wc_journal_temp = repo.dir().join("wc-state.journal.tmp-424242-deadbeef");
        fs::write(&wc_journal_temp, b"orphaned wc-state journal temp").unwrap();

        let old_sidecar = repo.dir().join("oplog.discarded-1000-64");
        fs::write(&old_sidecar, b"old torn tail").unwrap();

        let recent_sidecar = repo.dir().join(format!("oplog.discarded-{now_ms}-128"));
        fs::write(&recent_sidecar, b"recent torn tail").unwrap();

        (
            orphan_path,
            obj_temp,
            wc_temp,
            wc_journal_temp,
            old_sidecar,
            recent_sidecar,
        )
    };

    assert_ok(
        &ord.run_in_process(["gc", "--keep-discarded-days", "7"]),
        "gc 7d",
    );
    assert!(!orphan_path.exists(), "unreachable loose object removed");
    assert!(!obj_temp.exists(), "object temp file removed");
    assert!(!wc_temp.exists(), "wc-state temp file removed");
    assert!(
        !wc_journal_temp.exists(),
        "wc-state journal temp file removed"
    );
    assert!(!old_sidecar.exists(), "aged discarded sidecar removed");
    assert!(recent_sidecar.exists(), "recent discarded sidecar retained");
    assert_ok(&ord.run_in_process(["verify"]), "verify after 7d gc");

    assert_ok(
        &ord.run_in_process(["gc", "--keep-discarded-days", "0"]),
        "gc 0d",
    );
    assert!(
        !recent_sidecar.exists(),
        "recent discarded sidecar removed with --keep-discarded-days 0"
    );
    assert_ok(&ord.run_in_process(["verify"]), "verify after 0d gc");
}

#[test]
fn status_on_clean_working_copy_does_not_rewrite_wc_state() {
    let ord = OrdHarness::shared("status-clean-wc-state");
    assert_ok(&ord.run_in_process(["init", "--no-git"]), "init");
    let hello = ord.work().join("hello.txt");
    fs::write(&hello, b"hello world\n").unwrap();
    // Backdate past FAST_PATH_MARGIN_NS (2 s): `save` then writes a record that
    // is already fresh, so a clean `status` has no freshness to gain and must
    // not rewrite wc-state, however slow process spawns are (Windows).
    let old = std::time::SystemTime::now() - std::time::Duration::from_secs(10);
    fs::File::options()
        .write(true)
        .open(&hello)
        .unwrap()
        .set_modified(old)
        .unwrap();
    // `set_modified` updates `ctime` to now on Unix; wait past
    // `FINGERPRINT_FAST_PATH_MARGIN_NS` (1 ms) so in-process `save` records a
    // settled `wc-state` entry.
    std::thread::sleep(std::time::Duration::from_millis(5));
    assert_ok(&ord.run_in_process(["save", "-m", "initial"]), "save");

    let wc_state_path = ord.work().join(".ord/wc-state");
    assert!(wc_state_path.exists());
    let bytes_before = fs::read(&wc_state_path).unwrap();
    let meta_before = fs::metadata(&wc_state_path).unwrap();

    assert_ok(&ord.run_in_process(["status"]), "clean status");

    let bytes_after = fs::read(&wc_state_path).unwrap();
    let meta_after = fs::metadata(&wc_state_path).unwrap();
    assert_eq!(
        bytes_before, bytes_after,
        "wc-state bytes should not change"
    );
    assert_eq!(
        meta_before.modified().unwrap(),
        meta_after.modified().unwrap(),
        "wc-state mtime should not change on clean status"
    );
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        assert_eq!(
            meta_before.ino(),
            meta_after.ino(),
            "wc-state inode should not change on clean status"
        );
    }
}

/// Finds the byte offset of `chunk_id` inside a published `.idx` file and flips
/// one byte of that entry's stored payload in the sibling `.pack` file without
/// modifying `.idx` or any other packed entry.
fn corrupt_packed_entry(packs_dir: &Path, target_digest: &[u8]) {
    let mut found = false;
    for entry in fs::read_dir(packs_dir).unwrap() {
        let path = entry.unwrap().path();
        if path.extension().and_then(|s| s.to_str()) != Some("idx") {
            continue;
        }
        let idx = fs::read(&path).unwrap();
        let count = u32::from_be_bytes(idx[12..16].try_into().unwrap()) as usize;
        let digest_len = target_digest.len();
        let rec_len = digest_len + 16;
        for i in 0..count {
            let start = 16 + i * rec_len;
            if &idx[start..start + digest_len] == target_digest {
                let offset = u64::from_be_bytes(
                    idx[start + digest_len..start + digest_len + 8]
                        .try_into()
                        .unwrap(),
                ) as usize;
                let pack_path = path.with_extension("pack");
                let mut pack_bytes = fs::read(&pack_path).unwrap();
                // Entry layout: 9-byte header + stored payload + 4-byte CRC.
                pack_bytes[offset + 9] ^= 0xFF;
                fs::write(&pack_path, &pack_bytes).unwrap();
                found = true;
                break;
            }
        }
        if found {
            break;
        }
    }
    assert!(found, "target object not found in any pack index");
}

#[test]
fn gc_skips_packed_chunk_reads_by_default_and_verify_catches_corrupted_chunk() {
    let ord = OrdHarness::shared("gc-packed-chunk-verify");
    assert_ok(&ord.run(["init", "--no-git"]), "init");
    assert_ok(
        &ord.run(["config", "set", "max_new_file_size", "0"]),
        "config set max_new_file_size",
    );

    let large_path = ord.work().join("large.bin");
    let large_len = usize::try_from(CHUNK_THRESHOLD).unwrap() + 256 * 1024;
    let mut large_data = Vec::with_capacity(large_len);
    for i in 0..large_len {
        large_data.push(((i * 37 + (i >> 7)) & 0xFF) as u8);
    }
    fs::write(&large_path, &large_data).unwrap();
    assert_ok(&ord.run(["save", "-m", "large file"]), "save");

    // Find one chunk ID from the FileManifest before packing.
    let chunk_id = {
        let repo = Repo::open(&ord.work(), LockMode::Read).unwrap();
        let (idx, _) = OpIndex::open_read_only(&repo).unwrap();
        let view = common::current_view(&repo, &idx);
        let change = common::load_change(&repo, &view.working_copy);
        let tree_bytes = repo.store().get(&change.tree).unwrap();
        let tree = pqvcs_kernel::history::Tree::decode(&tree_bytes).unwrap();
        let entry = tree.get(b"large.bin").unwrap();
        let manifest_bytes = repo.store().get(&entry.target).unwrap();
        let manifest = pqvcs_kernel::object::FileManifest::decode(&manifest_bytes).unwrap();
        assert!(!manifest.chunks.is_empty());
        manifest.chunks[0].0.clone()
    };

    // Pack everything via `ord gc`.
    assert_ok(&ord.run(["gc"]), "initial gc");

    // Corrupt only the packed chunk payload in `.pack` (leaving `.idx` and all
    // metadata entries intact).
    let packs_dir = ord.work().join(".ord/objects/packs");
    corrupt_packed_entry(&packs_dir, chunk_id.digest());

    // Default `ord gc` checks chunk existence in PackIndexSnapshot without
    // reading packed chunk payloads, so it succeeds.
    let gc_default = ord.run(["gc", "--json"]);
    assert_ok(&gc_default, "default gc skips packed chunk payload read");
    let stdout = String::from_utf8(gc_default.stdout).unwrap();
    assert!(stdout.contains("\"dry_run\":false"), "{stdout}");

    // `ord gc --verify` reads and verifies chunk payloads, catching the corruption.
    let gc_verify = ord.run(["gc", "--verify"]);
    assert_ne!(
        gc_verify.status.code(),
        Some(0),
        "gc --verify must fail on a corrupted packed chunk"
    );
}

#[test]
fn gc_fails_cleanly_when_referenced_chunk_is_missing_without_deleting_anything() {
    let ord = OrdHarness::shared("gc-missing-chunk");
    assert_ok(&ord.run(["init", "--no-git"]), "init");
    assert_ok(
        &ord.run(["config", "set", "max_new_file_size", "0"]),
        "config set max_new_file_size",
    );

    let large_path = ord.work().join("large.bin");
    let large_len = usize::try_from(CHUNK_THRESHOLD).unwrap() + 128 * 1024;
    let large_data: Vec<u8> = (0..large_len).map(|i| ((i * 17) & 0xFF) as u8).collect();
    fs::write(&large_path, &large_data).unwrap();
    assert_ok(&ord.run(["save", "-m", "large file"]), "save");

    // Plant an unreachable loose object and delete one referenced loose chunk.
    let orphan_path = {
        let repo = Repo::open(&ord.work(), LockMode::Write).unwrap();
        let orphan_blob = Blob {
            content: b"must not be deleted on failed gc".to_vec(),
        }
        .encode()
        .unwrap();
        let orphan_id = repo.store().put(&orphan_blob).unwrap();
        let orphan_path = repo.store().object_path(&orphan_id);

        let (idx, _) = OpIndex::open_read_only(&repo).unwrap();
        let view = common::current_view(&repo, &idx);
        let change = common::load_change(&repo, &view.working_copy);
        let tree_bytes = repo.store().get(&change.tree).unwrap();
        let tree = pqvcs_kernel::history::Tree::decode(&tree_bytes).unwrap();
        let entry = tree.get(b"large.bin").unwrap();
        let manifest_bytes = repo.store().get(&entry.target).unwrap();
        let manifest = pqvcs_kernel::object::FileManifest::decode(&manifest_bytes).unwrap();
        let chunk_path = repo.store().object_path(&manifest.chunks[0].0);
        fs::remove_file(&chunk_path).unwrap();

        orphan_path
    };

    let gc_out = ord.run(["gc"]);
    assert_ne!(
        gc_out.status.code(),
        Some(0),
        "gc must fail when a referenced chunk is missing"
    );
    assert!(
        orphan_path.exists(),
        "failed gc must not delete any loose objects"
    );
}

#[test]
fn gc_cleans_all_registered_temp_files_and_abandoned_init_dirs_with_dry_run_parity() {
    let ord = OrdHarness::new("gc-all-registered-temps");
    assert_ok(&ord.run(["init", "--no-git"]), "init");
    fs::write(ord.work().join("tracked.txt"), b"tracked content\n").unwrap();
    assert_ok(&ord.run(["save", "-m", "initial"]), "save");

    let ord_dir = ord.work().join(".ord");
    let git_dir = ord_dir.join("git");
    let run_dir = ord_dir.join("runs/00112233445566778899aabbccddeeff");
    fs::create_dir_all(&git_dir).unwrap();
    fs::create_dir_all(&run_dir).unwrap();

    // Live metadata files that `ord gc` must preserve untouched.
    let live_files = [
        ord_dir.join("preferences"),
        ord_dir.join("hosted-enrollment"),
        git_dir.join("mapping-cache"),
        run_dir.join("metadata"),
    ];
    for path in &live_files {
        fs::write(path, b"live-metadata").unwrap();
    }

    // Simulated crash temp files for all registered `.ord/` patterns.
    let crash_temps = [
        ord_dir.join("wc-state.tmp-999-1"),
        ord_dir.join("wc-state.journal.tmp-999-2"),
        ord_dir.join("config.tmp-999-3"),
        ord_dir.join("checkout-pending.tmp-999-4"),
        ord_dir.join("preferences.tmp-999-5"),
        ord_dir.join("hosted-enrollment.tmp-999-6"),
        git_dir.join("export-pending.tmp-999-7"),
        git_dir.join("mapping-cache.tmp-999-8"),
        run_dir.join("metadata.tmp-999-9"),
    ];
    let mut expected_temp_bytes: u64 = 0;
    for (idx, path) in crash_temps.iter().enumerate() {
        let payload = format!("crash-temp-{idx}");
        fs::write(path, payload.as_bytes()).unwrap();
        expected_temp_bytes += payload.len() as u64;
    }

    // Abandoned `<root>/.ord-init-*` staging directories (non-empty and empty).
    let abandoned_init_1 = ord.work().join(".ord-init-999-1");
    let abandoned_init_nested = abandoned_init_1.join("objects");
    fs::create_dir_all(&abandoned_init_nested).unwrap();
    let init_file_1 = b"staged-config";
    let init_file_2 = b"staged-object-bytes";
    fs::write(abandoned_init_1.join("config"), init_file_1).unwrap();
    fs::write(abandoned_init_nested.join("partial"), init_file_2).unwrap();
    expected_temp_bytes += (init_file_1.len() + init_file_2.len()) as u64;

    let abandoned_init_2 = ord.work().join(".ord-init-999-2");
    fs::create_dir_all(&abandoned_init_2).unwrap();

    #[cfg(unix)]
    let (external_dir, external_sentinel, init_symlink, config_temp_symlink) = {
        use std::os::unix::fs::symlink;
        let external_dir = ord.work().parent().unwrap().join("external-symlink-target");
        fs::create_dir_all(&external_dir).unwrap();
        let external_sentinel = external_dir.join("keep-me.txt");
        fs::write(&external_sentinel, b"do not follow symlinks").unwrap();

        let init_symlink = ord.work().join(".ord-init-symlink");
        symlink(&external_dir, &init_symlink).unwrap();
        symlink(&external_dir, abandoned_init_1.join("escape-link")).unwrap();

        let config_temp_symlink = ord_dir.join("config.tmp-symlink");
        symlink(ord_dir.join("config"), &config_temp_symlink).unwrap();
        (
            external_dir,
            external_sentinel,
            init_symlink,
            config_temp_symlink,
        )
    };

    let ord_before = snapshot_tree(&ord_dir);

    // Dry-run must work under LockMode::Read and report exact temp counts/bytes.
    {
        let _read_lock = Repo::open(&ord.work(), LockMode::Read).unwrap();
        let dry_json = ord.run(["gc", "--dry-run", "--json"]);
        assert_ok(&dry_json, "gc --dry-run --json");
        let stdout = String::from_utf8(dry_json.stdout).unwrap();
        assert!(stdout.contains("\"dry_run\":true"), "{stdout}");
        assert!(stdout.contains("\"temp_files_removed\":9"), "{stdout}");
        assert!(stdout.contains("\"temp_dirs_removed\":2"), "{stdout}");
        assert!(
            stdout.contains(&format!("\"temp_bytes_removed\":{expected_temp_bytes}")),
            "{stdout}"
        );

        let dry_human = ord.run(["gc", "--dry-run"]);
        assert_ok(&dry_human, "gc --dry-run");
        let human = String::from_utf8(dry_human.stdout).unwrap();
        assert!(
            human.contains("9 temp files, 2 temp dirs"),
            "unexpected dry-run output: {human}"
        );
    }

    // Dry-run must not modify any file or abandoned init dir.
    assert_eq!(ord_before, snapshot_tree(&ord_dir));
    assert!(abandoned_init_1.is_dir());
    assert!(abandoned_init_2.is_dir());

    // Real GC must remove all 9 temp files and both real `.ord-init-*` dirs.
    let gc_json = ord.run(["gc", "--json"]);
    assert_ok(&gc_json, "gc --json");
    let stdout = String::from_utf8(gc_json.stdout).unwrap();
    assert!(stdout.contains("\"dry_run\":false"), "{stdout}");
    assert!(stdout.contains("\"temp_files_removed\":9"), "{stdout}");
    assert!(stdout.contains("\"temp_dirs_removed\":2"), "{stdout}");
    assert!(
        stdout.contains(&format!("\"temp_bytes_removed\":{expected_temp_bytes}")),
        "{stdout}"
    );

    for path in &crash_temps {
        assert!(
            !path.exists(),
            "temp file should be removed: {}",
            path.display()
        );
    }
    assert!(!abandoned_init_1.exists(), "abandoned init dir 1 removed");
    assert!(!abandoned_init_2.exists(), "abandoned init dir 2 removed");

    for path in &live_files {
        assert_eq!(
            fs::read(path).unwrap(),
            b"live-metadata",
            "live metadata file must remain intact: {}",
            path.display()
        );
    }
    assert!(ord_dir.join("config").is_file());

    #[cfg(unix)]
    {
        assert!(external_dir.is_dir(), "external symlink target dir intact");
        assert_eq!(
            fs::read(&external_sentinel).unwrap(),
            b"do not follow symlinks"
        );
        assert!(
            fs::symlink_metadata(&init_symlink).is_ok(),
            "symlink named .ord-init-* must not be removed"
        );
        assert!(
            fs::symlink_metadata(&config_temp_symlink).is_ok(),
            "symlink named config.tmp-* must not be removed"
        );
    }

    assert_ok(&ord.run(["verify"]), "verify after temp cleanup");
}

#[test]
fn gc_retains_tag_only_view_revision_and_passes_verify() {
    use pqvcs_cli::ops::record;
    use pqvcs_kernel::history::{Change, ChangeId, EntryKind, Tree, TreeEntry, View};
    use pqvcs_kernel::record::op_type;

    let ord = OrdHarness::new("gc-tag-only-view");
    common::init_repo(&ord);
    fs::write(ord.work().join("main.txt"), b"branch content\n").unwrap();
    assert_ok(&ord.run(["save", "-m", "main save"]), "save");

    // Store a revision + tree + blob reachable ONLY via `view.tags()` (never
    // placed in any branch, working_copy, or oplog `outputs`).
    let (tag_change_id, tag_tree_id, tag_blob_id) =
        common::with_write_repo(&ord, |repo, idx, signer| {
            let store = repo.store();
            let blob_bytes = Blob {
                content: b"tag-only historical payload\n".to_vec(),
            }
            .encode()
            .unwrap();
            let blob_id = store.put(&blob_bytes).unwrap();

            let tree_bytes = Tree::new(vec![TreeEntry {
                name: b"tagged.txt".to_vec(),
                kind: EntryKind::File,
                target: blob_id.clone(),
            }])
            .unwrap()
            .encode()
            .unwrap();
            let tree_id = store.put(&tree_bytes).unwrap();

            let change_bytes = Change {
                id: ChangeId::random().unwrap(),
                parents: vec![],
                predecessors: vec![],
                tree: tree_id.clone(),
                description: b"tag-only revision".to_vec(),
                time: SystemClock.now(),
            }
            .encode()
            .unwrap();
            let change_id = store.put(&change_bytes).unwrap();

            let current = common::current_view(repo, idx);
            let tagged_view = View::new_with_tags(
                current.working_copy.clone(),
                current.branches().to_vec(),
                vec![(b"release-tag-only".to_vec(), change_id.clone())],
            )
            .unwrap();
            record(repo, idx, signer, op_type::TAG, &tagged_view, &[], None).unwrap();

            (change_id, tree_id, blob_id)
        });

    let gc_out = ord.run(["gc", "--json"]);
    assert_ok(&gc_out, "gc with tag-only view");
    let stdout = String::from_utf8(gc_out.stdout).unwrap();
    assert!(
        stdout.contains("\"unreachable_removed\":0"),
        "tag-only objects must not be pruned as unreachable: {stdout}"
    );

    {
        let repo = Repo::open(&ord.work(), LockMode::Read).unwrap();
        assert!(repo.store().get(&tag_change_id).is_ok());
        assert!(repo.store().get(&tag_tree_id).is_ok());
        assert!(repo.store().get(&tag_blob_id).is_ok());
    }

    assert_ok(&ord.run(["verify"]), "verify after gc with tag-only view");
}

#[cfg(unix)]
fn dir_allocated_bytes(root: &Path) -> u64 {
    use std::os::unix::fs::MetadataExt;
    let mut bytes = 0u64;
    let mut stack = vec![root.to_path_buf()];
    while let Some(dir) = stack.pop() {
        let Ok(entries) = fs::read_dir(&dir) else {
            continue;
        };
        for entry in entries {
            let entry = entry.unwrap();
            let ft = entry.file_type().unwrap();
            if ft.is_dir() {
                stack.push(entry.path());
            } else if ft.is_file() {
                // `st_blocks` is in 512-byte units on POSIX/Unix.
                bytes =
                    bytes.saturating_add(entry.metadata().unwrap().blocks().saturating_mul(512));
            }
        }
    }
    bytes
}

fn count_pack_idx_files(repo_root: &Path) -> usize {
    let packs_dir = repo_root.join(".ord/objects/packs");
    let Ok(entries) = fs::read_dir(&packs_dir) else {
        return 0;
    };
    entries
        .filter_map(Result::ok)
        .filter(|e| e.path().extension().and_then(|s| s.to_str()) == Some("idx"))
        .count()
}

#[test]
fn save_auto_packs_loose_objects_past_threshold_and_reduces_disk_blocks() {
    let packed_ord = OrdHarness::shared("auto-pack-26-saves");
    let loose_ord = OrdHarness::shared("auto-pack-disabled-26-saves");
    assert_ok(&packed_ord.run(["init", "--no-git"]), "init packed");
    assert_ok(&loose_ord.run(["init", "--no-git"]), "init loose");

    // Disable auto-pack on the comparison repo so we can measure exact disk block savings.
    assert_ok(
        &loose_ord.run(["config", "set", "auto_pack_loose_objects", "0"]),
        "disable count threshold",
    );
    assert_ok(
        &loose_ord.run(["config", "set", "auto_pack_loose_bytes", "0"]),
        "disable byte threshold",
    );

    let populate_and_save = |ord: &OrdHarness| {
        let src_dir = ord.work().join("src");
        fs::create_dir_all(&src_dir).unwrap();
        for i in 0..20 {
            let mut content = String::with_capacity(4096);
            for line in 0..64 {
                content.push_str(&format!(
                    "pub fn mod_{i:02}_fn_{line:02}(x: u64) -> u64 {{ x.wrapping_add({i} + {line}) }}\n"
                ));
            }
            fs::write(src_dir.join(format!("mod_{i:02}.rs")), content).unwrap();
        }
        common::git::save_message_in_process(ord, "initial tree", false);
        // 40 more saves (41 total) cross the default 256 loose-object threshold
        // now that full-tree saves skip intermediate snapshot Change/View objects.
        for save_idx in 1..=40 {
            let target = src_dir.join(format!("mod_{:02}.rs", save_idx % 20));
            let mut text = fs::read_to_string(&target).unwrap();
            text.push_str(&format!("// edit {save_idx}\n"));
            fs::write(&target, text).unwrap();
            common::git::save_message_in_process(ord, &format!("save {save_idx}"), false);
        }
    };
    std::thread::scope(|scope| {
        scope.spawn(|| populate_and_save(&packed_ord));
        scope.spawn(|| populate_and_save(&loose_ord));
    });

    assert!(
        count_pack_idx_files(&packed_ord.work()) >= 1,
        "expected automatic packfile creation after crossing default 256 loose-object threshold"
    );
    assert_eq!(
        count_pack_idx_files(&loose_ord.work()),
        0,
        "disabled auto-pack should not create packfiles"
    );

    let packed_loose_count = {
        let repo = Repo::open(&packed_ord.work(), LockMode::Read).unwrap();
        repo.store().list_loose_objects().unwrap().len()
    };
    let loose_only_count = {
        let repo = Repo::open(&loose_ord.work(), LockMode::Read).unwrap();
        repo.store().list_loose_objects().unwrap().len()
    };
    assert!(
        loose_only_count >= 256,
        "expected >= 256 loose objects without auto-pack, got {loose_only_count}"
    );
    assert!(
        packed_loose_count < 32,
        "expected superseded loose objects removed after auto-pack, got {packed_loose_count}"
    );

    #[cfg(unix)]
    {
        let loose_blocks = dir_allocated_bytes(&loose_ord.work().join(".ord/objects"));
        let packed_blocks = dir_allocated_bytes(&packed_ord.work().join(".ord/objects"));
        assert!(
            packed_blocks.saturating_mul(5) < loose_blocks,
            "expected >80% disk block reduction in .ord/objects: loose={loose_blocks} packed={packed_blocks}"
        );
    }

    assert_ok(&packed_ord.run(["verify"]), "verify after auto-pack");
    assert_ok(&packed_ord.run(["log"]), "log after auto-pack");

    // Verify restore works seamlessly from auto-packed objects.
    let edited = packed_ord.work().join("src/mod_01.rs");
    let original = fs::read(&edited).unwrap();
    fs::write(&edited, b"clobbered\n").unwrap();
    assert_ok(
        &packed_ord.run(["restore", "src/mod_01.rs"]),
        "restore after auto-pack",
    );
    assert_eq!(fs::read(&edited).unwrap(), original);
}

#[test]
fn save_auto_pack_does_not_prune_unreachable_objects_or_discarded_sidecars() {
    let ord = OrdHarness::new("auto-pack-no-prune");
    assert_ok(&ord.run(["init", "--no-git"]), "init");
    assert_ok(
        &ord.run(["config", "set", "auto_pack_loose_objects", "1"]),
        "set threshold to 1",
    );

    // Plant an unreachable loose object and an aged .discarded-* sidecar.
    let unreachable_bytes = Blob {
        content: b"unreachable payload preserved by auto-pack".to_vec(),
    }
    .encode()
    .unwrap();
    let unreachable_id = {
        let repo = Repo::open(&ord.work(), LockMode::Write).unwrap();
        repo.store().put(&unreachable_bytes).unwrap()
    };
    let sidecar_path = ord.work().join(".ord/oplog.discarded-1000-0");
    fs::write(&sidecar_path, b"old recovery sidecar").unwrap();

    fs::write(ord.work().join("hello.txt"), b"hello world\n").unwrap();
    assert_ok(&ord.run(["save", "-m", "trigger auto-pack"]), "save");

    assert_eq!(count_pack_idx_files(&ord.work()), 1);
    assert!(
        sidecar_path.exists(),
        "auto-pack must not delete .discarded-* sidecars"
    );
    let repo = Repo::open(&ord.work(), LockMode::Read).unwrap();
    assert_eq!(
        repo.store().get(&unreachable_id).unwrap(),
        unreachable_bytes,
        "auto-pack must not prune unreachable objects"
    );
    drop(repo);
    assert_ok(&ord.run(["verify"]), "verify");
}

#[test]
fn save_auto_pack_respects_config_and_env_controls() {
    let ord = OrdHarness::new("auto-pack-controls");
    assert_ok(&ord.run(["init", "--no-git"]), "init");

    // Check defaults via `ord config get`.
    let get_count = ord.run(["config", "get", "auto_pack_loose_objects"]);
    assert_ok(&get_count, "config get auto_pack_loose_objects");
    assert_eq!(String::from_utf8_lossy(&get_count.stdout), "256\n");

    let get_bytes = ord.run(["config", "get", "auto_pack_loose_bytes"]);
    assert_ok(&get_bytes, "config get auto_pack_loose_bytes");
    assert_eq!(String::from_utf8_lossy(&get_bytes.stdout), "33554432\n");

    // Invalid values are rejected.
    let bad_val = ord.run(["config", "set", "auto_pack_loose_objects", "-1"]);
    assert_eq!(bad_val.status.code(), Some(1));

    // Set threshold to 1, but disable via ORD_AUTO_PACK=0 env var.
    assert_ok(
        &ord.run(["config", "set", "auto_pack_loose_objects", "1"]),
        "set threshold to 1",
    );
    fs::write(ord.work().join("a.txt"), b"alpha\n").unwrap();
    let mut cmd = ord.command(["save", "-m", "env disabled"]);
    cmd.env("ORD_AUTO_PACK", "0");
    let out = cmd.output().unwrap();
    assert_ok(&out, "save with ORD_AUTO_PACK=0");
    assert_eq!(
        count_pack_idx_files(&ord.work()),
        0,
        "ORD_AUTO_PACK=0 must disable auto-pack"
    );

    // Disable count threshold in config, trigger via ORD_AUTO_PACK_LOOSE_BYTES env var.
    assert_ok(
        &ord.run(["config", "set", "auto_pack_loose_objects", "0"]),
        "disable count threshold",
    );
    fs::write(ord.work().join("b.txt"), vec![b'x'; 4096]).unwrap();
    let mut cmd = ord.command(["save", "-m", "byte threshold"]);
    cmd.env("ORD_AUTO_PACK_LOOSE_BYTES", "1024");
    let out = cmd.output().unwrap();
    assert_ok(&out, "save with ORD_AUTO_PACK_LOOSE_BYTES=1024");
    assert_eq!(
        count_pack_idx_files(&ord.work()),
        1,
        "ORD_AUTO_PACK_LOOSE_BYTES must trigger auto-pack when loose bytes exceed threshold"
    );

    // Unset resets to defaults.
    let unset_count = ord.run(["config", "unset", "auto_pack_loose_objects"]);
    assert_ok(&unset_count, "config unset auto_pack_loose_objects");
    assert_eq!(
        String::from_utf8_lossy(&unset_count.stdout),
        "auto_pack_loose_objects = 256\n"
    );
    let unset_bytes = ord.run(["config", "unset", "auto_pack_loose_bytes"]);
    assert_ok(&unset_bytes, "config unset auto_pack_loose_bytes");
    assert_eq!(
        String::from_utf8_lossy(&unset_bytes.stdout),
        "auto_pack_loose_bytes = 33554432\n"
    );
    assert_ok(&ord.run(["verify"]), "verify");
}
