//! Integration tests for `ord gc` v2 pack consolidation, unreachable packed
//! object pruning, v1-to-v2 pack upgrade, and `--dry-run` parity.

use std::fs;
use std::path::Path;

use pqvcs_cli::repo::{LockMode, Repo};
use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::hash::ObjectId;
use pqvcs_kernel::object::Blob;
use pqvcs_kernel::store::pack::write_v1_pack;
use pqvcs_kernel::store::ObjectStore;

use pqvcs_cli_test_support::OrdHarness;

fn assert_ok(out: &std::process::Output, label: &str) {
    assert_eq!(
        out.status.code(),
        Some(0),
        "{label} failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr),
    );
}

fn count_pack_pairs(repo_root: &Path) -> (usize, usize) {
    let packs_dir = repo_root.join(".ord/objects/packs");
    let Ok(entries) = fs::read_dir(&packs_dir) else {
        return (0, 0);
    };
    let mut packs = 0usize;
    let mut idxs = 0usize;
    for entry in entries.flatten() {
        match entry.path().extension().and_then(|s| s.to_str()) {
            Some("pack") => packs += 1,
            Some("idx") => idxs += 1,
            _ => {}
        }
    }
    (packs, idxs)
}

#[test]
fn gc_consolidates_multiple_auto_packs_into_one_v2_pack_and_passes_verify() {
    let ord = OrdHarness::new("gc-consolidate-auto-packs");
    assert_ok(&ord.run_in_process(["init", "--no-git"]), "init");
    // Lower auto-pack threshold so repeated saves produce multiple packs quickly.
    assert_ok(
        &ord.run_in_process(["config", "set", "auto_pack_loose_objects", "8"]),
        "set auto_pack_loose_objects",
    );

    for i in 0..20 {
        fs::write(
            ord.work().join(format!("file_{i:02}.txt")),
            format!("initial content for file {i}\n"),
        )
        .unwrap();
    }
    assert_ok(&ord.run_in_process(["save", "-m", "initial"]), "save 0");

    for rev in 1..=12 {
        fs::write(
            ord.work().join(format!("file_{:02}.txt", rev % 20)),
            format!("updated content at rev {rev}\n"),
        )
        .unwrap();
        assert_ok(
            &ord.run_in_process(["save", "-m", &format!("save {rev}")]),
            "incremental save",
        );
    }

    let (packs_before, idxs_before) = count_pack_pairs(&ord.work());
    assert!(
        packs_before >= 2 && packs_before == idxs_before,
        "expected multiple auto-packs before gc, got packs={packs_before} idxs={idxs_before}"
    );

    // Dry-run must report the planned consolidation without modifying packs.
    let dry_out = ord.run_in_process(["gc", "--dry-run", "--json"]);
    assert_ok(&dry_out, "gc --dry-run --json");
    let dry_stdout = String::from_utf8(dry_out.stdout).unwrap();
    assert!(
        dry_stdout.contains(&format!("\"packs_consolidated\":{packs_before}")),
        "{dry_stdout}"
    );
    assert!(
        !dry_stdout.contains("\"pack_bytes_reclaimed\":0"),
        "expected non-zero pack_bytes_reclaimed in dry-run: {dry_stdout}"
    );
    assert_eq!(count_pack_pairs(&ord.work()), (packs_before, idxs_before));

    // Real GC consolidates all packs into one v2 packfile.
    let gc_out = ord.run_in_process(["gc", "--json"]);
    assert_ok(&gc_out, "gc --json");
    let gc_stdout = String::from_utf8(gc_out.stdout).unwrap();
    assert!(
        gc_stdout.contains(&format!("\"packs_consolidated\":{packs_before}")),
        "{gc_stdout}"
    );
    assert!(
        !gc_stdout.contains("\"pack_bytes_reclaimed\":0"),
        "expected non-zero pack_bytes_reclaimed: {gc_stdout}"
    );

    assert_eq!(count_pack_pairs(&ord.work()), (1, 1));
    let repo = Repo::open(&ord.work(), LockMode::Read).unwrap();
    let packs = repo.store().list_packs().unwrap();
    assert_eq!(packs.len(), 1);
    assert_eq!(packs[0].format_version, 2);
    drop(repo);

    assert_ok(&ord.run_in_process(["verify"]), "verify after gc");
    assert_ok(&ord.run_in_process(["log"]), "log after gc");
}

#[test]
fn gc_prunes_unreachable_packed_objects_and_upgrades_v1_packs() {
    let ord = OrdHarness::new("gc-prune-packed-and-upgrade-v1");
    assert_ok(&ord.run_in_process(["init", "--no-git"]), "init");
    fs::write(ord.work().join("tracked.txt"), b"tracked content\n").unwrap();
    assert_ok(&ord.run_in_process(["save", "-m", "initial"]), "save");

    // First GC packs all reachable objects into a v2 pack.
    assert_ok(&ord.run_in_process(["gc"]), "initial gc");
    assert_eq!(count_pack_pairs(&ord.work()), (1, 1));

    // Plant an unreachable object inside a legacy v1 packfile alongside the v2 pack.
    let unreachable_id = {
        let repo = Repo::open(&ord.work(), LockMode::Write).unwrap();
        let store = repo.store();
        let unreachable_blob = Blob {
            content: b"unreachable packed payload in v1 pack".repeat(32),
        }
        .encode()
        .unwrap();
        let id = ObjectId::of_encoded(store.alg(), &unreachable_blob);
        write_v1_pack(
            &store.packs_dir(),
            store.alg(),
            vec![(id.clone(), unreachable_blob)],
        )
        .unwrap();
        id
    };

    assert_eq!(count_pack_pairs(&ord.work()), (2, 2));

    // Confirm the unreachable object is currently readable from the v1 pack.
    {
        let repo = Repo::open(&ord.work(), LockMode::Read).unwrap();
        assert!(repo.store().contains(&unreachable_id).unwrap());
    }

    // `ord gc` consolidates both packs into one v2 pack and prunes the unreachable object.
    // Because the first v2 pack already has the exact deterministic content-addressed
    // name for the reachable set, only the superseded v1 pack is removed.
    let gc_out = ord.run_in_process(["gc", "--json"]);
    assert_ok(&gc_out, "gc consolidate & prune");
    let gc_stdout = String::from_utf8(gc_out.stdout).unwrap();
    assert!(
        gc_stdout.contains("\"packs_consolidated\":1"),
        "{gc_stdout}"
    );
    assert!(
        !gc_stdout.contains("\"pack_bytes_reclaimed\":0"),
        "{gc_stdout}"
    );

    assert_eq!(count_pack_pairs(&ord.work()), (1, 1));
    {
        let repo = Repo::open(&ord.work(), LockMode::Read).unwrap();
        let packs = repo.store().list_packs().unwrap();
        assert_eq!(packs.len(), 1);
        assert_eq!(packs[0].format_version, 2);
        assert!(
            !repo.store().contains(&unreachable_id).unwrap(),
            "unreachable packed object must be pruned during consolidation"
        );
    }

    assert_ok(&ord.run_in_process(["verify"]), "verify after prune");
}

#[test]
fn gc_upgrades_single_v1_pack_even_with_no_new_loose_objects() {
    let ord = OrdHarness::new("gc-upgrade-single-v1");
    assert_ok(&ord.run_in_process(["init", "--no-git"]), "init");
    fs::write(ord.work().join("hello.txt"), b"hello v1 pack\n").unwrap();
    assert_ok(&ord.run_in_process(["save", "-m", "initial"]), "save");

    // Replace all loose objects with a single legacy v1 packfile.
    {
        let repo = Repo::open(&ord.work(), LockMode::Write).unwrap();
        let store = repo.store();
        let loose = store.list_loose_objects().unwrap();
        let mut objs = Vec::with_capacity(loose.len());
        let mut ids = Vec::with_capacity(loose.len());
        for (id, _) in loose {
            let bytes = store.get(&id).unwrap();
            ids.push(id.clone());
            objs.push((id, bytes));
        }
        write_v1_pack(&store.packs_dir(), store.alg(), objs).unwrap();
        store.remove_loose_objects(&ids).unwrap();
        let packs = store.list_packs().unwrap();
        assert_eq!(packs.len(), 1);
        assert_eq!(packs[0].format_version, 1);
    }

    // Verify reads work seamlessly on v1 packs before GC.
    assert_ok(&ord.run_in_process(["verify"]), "verify on v1 pack");

    // `ord gc` upgrades the single v1 pack to v2.
    let gc_out = ord.run_in_process(["gc", "--json"]);
    assert_ok(&gc_out, "gc v1 upgrade");
    let gc_stdout = String::from_utf8(gc_out.stdout).unwrap();
    assert!(
        gc_stdout.contains("\"packs_consolidated\":1"),
        "{gc_stdout}"
    );

    {
        let repo = Repo::open(&ord.work(), LockMode::Read).unwrap();
        let packs = repo.store().list_packs().unwrap();
        assert_eq!(packs.len(), 1);
        assert_eq!(packs[0].format_version, 2);
    }

    assert_ok(&ord.run_in_process(["verify"]), "verify after v1 upgrade");
}
