use pqvcs_kernel::encoding::Canonical;
use std::collections::{BTreeMap, BTreeSet};
use std::fs;

use pqvcs_cli_core::repo::Repo;
use pqvcs_kernel::git::{GitId, GitLink, ObjectFormat};
use pqvcs_kernel::history::{ConflictOrigin, ConflictSide, EntryKind, MultiConflict};
use pqvcs_kernel::store::ObjectStore;

use super::{current_flat, tree_of, with};
use crate::test_support::{
    blob, current_tree, file, go, read, record_restore, root, setup, snap_changed as snap, write,
};
use pqvcs_cli_wc::wc::checkout::{checkout_with_state, conflict_render_probe, Ctx};
use pqvcs_cli_wc::wc::state::{self, Entry, PathState, WcRecord, WcState};
use pqvcs_cli_wc::wc::tree::TreeCache;

#[test]
fn conflict_entry_renders_at_most_once_per_checkout() {
    let mut f = setup();
    write(&f, "c.txt", b"base\n");
    assert!(snap(&mut f));

    let base_id = blob(&f, b"base\n");
    let left_id = blob(&f, b"left\n");
    let right_id = blob(&f, b"right\n");
    let conflict = MultiConflict {
        origin: ConflictOrigin::Merge,
        bases: vec![ConflictSide {
            kind: Some(EntryKind::File),
            target: Some(base_id),
        }],
        adds: vec![
            ConflictSide {
                kind: Some(EntryKind::File),
                target: Some(left_id),
            },
            ConflictSide {
                kind: Some(EntryKind::File),
                target: Some(right_id),
            },
        ],
    };
    let conflict_id = f
        .repo
        .store()
        .put(&conflict.encode_minimal().unwrap())
        .unwrap();
    let conflict_entry = Entry {
        kind: EntryKind::Conflict,
        target: conflict_id,
    };

    // First checkout: Step 3 pre-pass (holds_with_store) + Step 4 staging.
    let to_conflict = tree_of(
        &f,
        &with(current_flat(&f), "c.txt", Some(conflict_entry.clone())),
    );
    conflict_render_probe::reset();
    let r1 = go(&mut f, &to_conflict);
    assert_eq!(r1.written, vec![b"c.txt".to_vec()]);
    assert_eq!(
        conflict_render_probe::count(),
        1,
        "conflict must render at most once across pre-pass and Step 4 staging"
    );

    // Second checkout: disk already holds the rendered conflict (different
    // from tree -> exercises Step 3 holds_with_store + done_state).
    let rendered_bytes = read(&f, "c.txt").unwrap();
    let other_to = tree_of(
        &f,
        &with(current_flat(&f), "c.txt", Some(file(&f, b"tmp\n"))),
    );
    let _ = go(&mut f, &other_to);
    write(&f, "c.txt", &rendered_bytes);
    conflict_render_probe::reset();
    let r2 = go(&mut f, &to_conflict);
    assert!(r2.written.is_empty(), "{r2:?}");
    assert_eq!(
        conflict_render_probe::count(),
        1,
        "conflict already on disk must render at most once across holds_with_store and done_state"
    );
}

#[test]
fn case_folding_ctx_defers_folded_map_until_needed() {
    let f = setup();
    let config_path = f.repo.dir().join("config");
    let text = fs::read_to_string(&config_path).unwrap();
    let updated: String = text
        .lines()
        .map(|l| match l.split_once(" = ") {
            Some(("case_insensitive", _)) => "case_insensitive = true\n".to_owned(),
            _ => format!("{l}\n"),
        })
        .collect();
    fs::write(&config_path, updated).unwrap();
    let root_path = f.repo.root().to_path_buf();
    let id = blob(&f, b"hello");
    let root_tree = current_tree(&f);
    let parent = f.idx.ops()[0].output_view.clone();
    let pqvcs_cli_core::ops::test_support::Fixture {
        _dir,
        repo,
        mut idx,
        device,
        ..
    } = f;
    drop(repo);
    let repo = Repo::open(&root_path, pqvcs_cli_core::repo::LockMode::Write).unwrap();
    assert!(repo.config().name_folding().any());

    let mut state = WcState::default();
    state.records.insert(
        b"readme.txt".to_vec(),
        WcRecord {
            state: PathState::Normal(Entry {
                kind: EntryKind::File,
                target: id.clone(),
            }),
            size: 5,
            mtime_ns: 1,
            fingerprint: None,
        },
    );
    let cache = TreeCache::new(repo.store());
    let mut ctx = Ctx::new(
        &repo,
        &mut idx,
        &device,
        state,
        parent,
        &root_tree,
        &root_tree,
        BTreeSet::new(),
        cache,
        false,
        None,
    )
    .unwrap();

    // Ctx::new must not scan old.records eagerly on case-folding volumes.
    assert!(ctx.folded.is_none());
    // Exact-path match must not trigger folded map construction.
    assert!(ctx.is_stored(b"readme.txt", &id));
    assert!(ctx.folded.is_none());
    // Differently-cased lookup lazily populates folded map and matches.
    assert!(ctx.is_stored(b"README.TXT", &id));
    assert!(ctx.folded.is_some());
}

#[test]
fn submodule_exclusion_in_merged_plan_and_diff() {
    let mut f = setup();
    let git_id = GitId::new(ObjectFormat::Sha1, &[9; 20]).unwrap();
    let git_link_id = f
        .repo
        .store()
        .put(&GitLink { id: git_id }.encode().unwrap())
        .unwrap();
    let sub_entry = Entry {
        kind: EntryKind::Submodule,
        target: git_link_id,
    };

    // Direction 1: `from` has directory `sub/a.txt`, `to` has `sub` as Submodule.
    write(&f, "sub/a.txt", b"keep me");
    assert!(snap(&mut f));
    let to_sub = tree_of(&f, &with(BTreeMap::new(), "sub", Some(sub_entry.clone())));
    let r1 = go(&mut f, &to_sub);
    assert!(r1.removed.is_empty(), "{r1:?}");
    assert!(r1.written.is_empty(), "{r1:?}");
    assert_eq!(read(&f, "sub/a.txt").unwrap(), b"keep me");

    // Direction 2: `from` has `sub` as Submodule, `to` has directory `sub/b.txt`.
    let to_dir = tree_of(
        &f,
        &with(
            BTreeMap::new(),
            "sub/b.txt",
            Some(file(&f, b"should not write")),
        ),
    );
    let r2 = go(&mut f, &to_dir);
    assert!(r2.removed.is_empty(), "{r2:?}");
    assert!(r2.written.is_empty(), "{r2:?}");
    assert!(!root(&f).join("sub/b.txt").exists());
}

#[test]
fn checkout_with_state_reuses_preloaded_state_without_reloading() {
    let mut f = setup();
    write(&f, "a.txt", b"v1");
    assert!(snap(&mut f));

    let to = tree_of(&f, &with(current_flat(&f), "a.txt", Some(file(&f, b"v2"))));
    let from = record_restore(&mut f, &to);

    state::reset_load_count();
    let preloaded = WcState::load(&f.repo).unwrap();
    assert_eq!(state::load_count(), 1);

    let (report, updated) =
        checkout_with_state(&f.repo, &mut f.idx, &f.device, &from, &to, Some(preloaded)).unwrap();
    assert_eq!(
        state::load_count(),
        1,
        "checkout_with_state must reuse preloaded WcState without reloading from disk"
    );
    assert_eq!(report.written, vec![b"a.txt".to_vec()]);
    assert!(updated.records.contains_key(b"a.txt".as_slice()));
    assert_eq!(read(&f, "a.txt").unwrap(), b"v2");
}
