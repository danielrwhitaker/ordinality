use std::collections::BTreeSet;

use pqvcs_cli_git::BridgeContextGitExt;
use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::history::{Change, View};
use pqvcs_kernel::record::op_type;
use pqvcs_kernel::store::ObjectStore;
use pqvcs_keystore::KeyStore;

use super::*;
use crate::git::mapping::Mapping;
use crate::git::refs::GitState;
use crate::keys::{ensure_key_store_outside_repo, AgentCredentials, Signer};
use crate::wc::state::WcState;

#[test]
fn run_context_chains_c_flags_and_preserves_r_external_dir() {
    let root = crate::test_tmp::temp_root().join(format!(
        "ord-run-context-test-{}",
        hex::encode(pqvcs_kernel::history::ChangeId::random().unwrap().0)
    ));
    let a = root.join("a");
    let b = a.join("b");
    let file = root.join("file.txt");
    fs::create_dir_all(&b).unwrap();
    fs::write(&file, b"hi").unwrap();

    let default_ctx = RunContext::resolve_from(&root, &[], None).unwrap();
    assert_eq!(default_ctx.repo_dir(), root);
    assert_eq!(default_ctx.work_dir(), root);
    assert_eq!(default_ctx.external_dir(), root);
    assert_eq!(default_ctx.child_dir(), None);

    let chained_c =
        RunContext::resolve_from(&root, &[PathBuf::from("a"), PathBuf::from("b")], None).unwrap();
    assert_eq!(chained_c.repo_dir(), b);
    assert_eq!(chained_c.work_dir(), b);
    assert_eq!(chained_c.external_dir(), b);
    assert_eq!(chained_c.child_dir(), Some(b.as_path()));
    assert_eq!(
        chained_c.resolve_external(Path::new("out.ocp")),
        b.join("out.ocp")
    );

    let repo_flag = RunContext::resolve_from(&root, &[], Some(Path::new("a/b"))).unwrap();
    assert_eq!(repo_flag.repo_dir(), b);
    assert_eq!(repo_flag.work_dir(), b);
    assert_eq!(repo_flag.external_dir(), root);
    assert_eq!(repo_flag.child_dir(), None);
    assert_eq!(
        repo_flag.resolve_external(Path::new("out.ocp")),
        root.join("out.ocp")
    );

    assert!(RunContext::resolve_from(&root, &[PathBuf::from("missing")], None).is_err());
    assert!(RunContext::resolve_from(&root, &[PathBuf::from("file.txt")], None).is_err());
    assert!(RunContext::resolve_from(&root, &[], Some(Path::new("missing"))).is_err());
    assert!(RunContext::resolve_from(&root, &[], Some(Path::new("file.txt"))).is_err());
    assert!(RunContext::resolve_from(&root, &[PathBuf::from("a")], Some(Path::new("a"))).is_err());

    // Dot segments and relative caller_cwd still normalize via std::path::absolute.
    let with_cur_dir = root.join("a").join(".").join("b");
    let normalized_cur = RunContext::resolve_from(&with_cur_dir, &[], None).unwrap();
    assert_eq!(normalized_cur.repo_dir(), b);
    assert_eq!(normalized_cur.external_dir(), b);

    let with_dots = root.join("a").join(".").join("b").join("..");
    let expected_dots = std::path::absolute(&with_dots).unwrap();
    let normalized = RunContext::resolve_from(&with_dots, &[], None).unwrap();
    assert_eq!(normalized.repo_dir(), expected_dots);
    assert_eq!(normalized.external_dir(), expected_dots);

    let relative_ctx = RunContext::resolve_from(Path::new("."), &[], None).unwrap();
    assert!(relative_ctx.repo_dir().is_absolute());
    assert_eq!(
        relative_ctx.repo_dir(),
        std::path::absolute(Path::new(".")).unwrap()
    );

    let keys_dir = root.join("keys");
    let with_keys = default_ctx.with_key_store_dir(&keys_dir);
    assert_eq!(with_keys.key_store_dir(), Some(keys_dir.as_path()));
    assert_eq!(with_keys.key_store().unwrap().dir(), keys_dir.as_path());

    let _ = fs::remove_dir_all(&root);
}

#[test]
fn clean_prepare_and_finish_load_wc_state_once() {
    let mut f = crate::ops::test_support::fixture();
    crate::ops::test_support::init(&mut f);
    fs::write(f.repo.root().join("a.txt"), b"hello").unwrap();
    crate::wc::scan::snapshot_with(&f.repo, &mut f.idx, &f.device, &[]).unwrap();

    let meta = fs::metadata(f.repo.root().join("a.txt")).unwrap();
    let file_mtime_ms = crate::wc::state::mtime_ns(&meta) / 1_000_000;
    let mut s = WcState::load(&f.repo).unwrap();
    s.written_ms = file_mtime_ms + 10_000;
    s.save(&f.repo).unwrap();

    let key_dir = crate::ops::test_support::TestDir::new();
    let key_store = KeyStore::file(key_dir.0.clone());
    let verified_key_store = ensure_key_store_outside_repo(f.repo.root(), &key_store).unwrap();

    crate::wc::state::reset_load_count();
    let (report, mut bridge) =
        prepare(&f.repo, &mut f.idx, &f.device, &verified_key_store, &[]).unwrap();
    finish_with_context(&f.repo, &mut f.idx, &f.device, Some(&mut bridge)).unwrap();

    assert_eq!(
        crate::wc::state::load_count(),
        1,
        "clean prepare + finish_with_context must decode wc-state once"
    );
    assert!(report.op.is_none());
    assert!(bridge
        .wc_state()
        .is_some_and(|s| s.records.contains_key(&b"a.txt"[..])));
}

#[test]
fn prepare_invalidates_cached_wc_state_after_recovery_and_git_import() {
    use crate::wc::state::{Entry, PathState, WcRecord};
    use pqvcs_kernel::history::EntryKind;
    use pqvcs_kernel::object::Blob;

    let key_dir = crate::ops::test_support::TestDir::new();
    let key_store = KeyStore::file(key_dir.0.clone());

    // 1. retry_pending: pending removal resolved on disk updates returned WcState.
    {
        let mut f = crate::ops::test_support::fixture();
        crate::ops::test_support::init(&mut f);
        fs::write(f.repo.root().join("gone.txt"), b"old").unwrap();
        let blob_id = f
            .repo
            .store()
            .put(
                &Blob {
                    content: b"old".to_vec(),
                }
                .encode()
                .unwrap(),
            )
            .unwrap();
        let mut s = WcState::new(10_000);
        s.records.insert(
            b"gone.txt".to_vec(),
            WcRecord {
                state: PathState::Pending {
                    wanted: None,
                    disk: blob_id,
                    reason: crate::wc::state::reason::READ_ONLY.to_vec(),
                },
                size: 3,
                mtime_ns: 1,
                fingerprint: None,
            },
        );
        s.save(&f.repo).unwrap();

        crate::wc::state::reset_load_count();
        let verified_key_store = ensure_key_store_outside_repo(f.repo.root(), &key_store).unwrap();
        let (_, bridge) =
            prepare(&f.repo, &mut f.idx, &f.device, &verified_key_store, &[]).unwrap();
        assert!(!f.repo.root().join("gone.txt").exists());
        assert!(bridge
            .wc_state()
            .is_some_and(|s| !s.records.contains_key(&b"gone.txt"[..])));
        assert_eq!(
            crate::wc::state::load_count(),
            1,
            "retry_pending should pass its updated WcState directly to scan"
        );
    }

    // 2. checkout::resume: resuming a recorded checkout updates wc-state on disk
    //    and invalidates the cached state from retry_pending.
    {
        let mut f = crate::ops::test_support::fixture();
        crate::ops::test_support::init(&mut f);
        let old_view_id = f.idx.current_view().unwrap().clone();
        let old_view: View = load_object(&f.repo, &old_view_id).unwrap();
        let old_change: Change = load_object(&f.repo, &old_view.working_copy).unwrap();
        let from_tree = old_change.tree.clone();

        let blob_id = f
            .repo
            .store()
            .put(
                &Blob {
                    content: b"resumed".to_vec(),
                }
                .encode()
                .unwrap(),
            )
            .unwrap();
        let mut entries = std::collections::BTreeMap::new();
        entries.insert(
            b"resumed.txt".to_vec(),
            Entry {
                kind: EntryKind::File,
                target: blob_id,
            },
        );
        let to_tree = crate::wc::tree::build_tree(f.repo.store(), &entries).unwrap();
        let new_change = Change {
            id: old_change.id,
            parents: old_change.parents,
            predecessors: vec![old_view.working_copy],
            tree: to_tree.clone(),
            description: Vec::new(),
            time: 100,
        };
        let new_rev = f.repo.store().put(&new_change.encode().unwrap()).unwrap();
        let new_view = View::new(new_rev.clone(), Vec::new()).unwrap();
        crate::ops::record(
            &f.repo,
            &mut f.idx,
            &f.device,
            op_type::SNAPSHOT,
            &new_view,
            std::slice::from_ref(&new_rev),
            None,
        )
        .unwrap();
        crate::wc::checkout::begin(&f.repo, &from_tree, &to_tree).unwrap();

        crate::wc::state::reset_load_count();
        let verified_key_store = ensure_key_store_outside_repo(f.repo.root(), &key_store).unwrap();
        let (_, bridge) =
            prepare(&f.repo, &mut f.idx, &f.device, &verified_key_store, &[]).unwrap();
        assert_eq!(
            fs::read(f.repo.root().join("resumed.txt")).unwrap(),
            b"resumed"
        );
        assert!(bridge
            .wc_state()
            .is_some_and(|s| s.records.contains_key(&b"resumed.txt"[..])));
        assert!(
            crate::wc::state::load_count() >= 2,
            "checkout::resume must invalidate cached wc-state so scan reloads from disk"
        );
    }

    // 3. close_dead_runs: closing a dead agent run saves wc-state and invalidates cache.
    {
        let mut f = crate::ops::test_support::fixture();
        crate::ops::test_support::init(&mut f);
        let view_id = f.idx.current_view().unwrap().clone();
        let view: View = load_object(&f.repo, &view_id).unwrap();
        let run_id = [0x42u8; 16];
        let agent_key =
            pqvcs_kernel::crypto::KeyPair::generate(pqvcs_kernel::crypto::Profile::Default)
                .unwrap();
        let now = pqvcs_kernel::clock::Clock::now(&pqvcs_kernel::clock::SystemClock);
        let delegation_rec = pqvcs_kernel::record::DelegationRecord {
            delegator: f.device.key().key_id(),
            agent_public_key: agent_key.public().clone(),
            workload: b"local:agent".to_vec(),
            agent_run: run_id.to_vec(),
            scopes: vec![pqvcs_kernel::record::DelegationScope {
                repository: f.repo.config().repository.to_vec(),
                patterns: vec![b"**".to_vec()],
                actions: vec![pqvcs_kernel::record::ActionType::Land],
            }],
            not_before: now.saturating_sub(1_000),
            expiry: now.saturating_add(3_600_000),
        };
        let delegation = pqvcs_kernel::record::SignedRecord::sign(
            &delegation_rec,
            f.device.key(),
            pqvcs_kernel::crypto::Profile::Default,
        )
        .unwrap();
        let delegation_id = delegation.entry_id(f.repo.config().hash);
        let agent_signer = Signer::Agent {
            key: agent_key,
            delegation,
            delegation_id,
            run: run_id,
        };
        let run_dir = f.repo.dir().join("runs").join(hex::encode(run_id));
        fs::create_dir_all(&run_dir).unwrap();
        fs::write(run_dir.join("active"), b"").unwrap();
        crate::ops::record(
            &f.repo,
            &mut f.idx,
            &agent_signer,
            op_type::RUN_START,
            &view,
            &[],
            None,
        )
        .unwrap();
        fs::write(f.repo.root().join("agent.txt"), b"from-agent").unwrap();

        crate::wc::state::reset_load_count();
        let verified_key_store = ensure_key_store_outside_repo(f.repo.root(), &key_store).unwrap();
        let (_, bridge) =
            prepare(&f.repo, &mut f.idx, &f.device, &verified_key_store, &[]).unwrap();
        assert!(bridge
            .wc_state()
            .is_some_and(|s| s.records.contains_key(&b"agent.txt"[..])));
        assert!(
            crate::wc::state::load_count() >= 2,
            "close_dead_runs must invalidate cached wc-state so scan reloads from disk"
        );
    }

    // 4. colocated Git import: importing a new Git commit invalidates cached wc-state.
    {
        let home = crate::git::binary::test_support::TestDir::new("prepare-git-home");
        let mut env = crate::git::binary::test_support::EnvGuard::new();
        crate::git::binary::test_support::isolate_git_env(&mut env, home.path());

        let mut f = crate::ops::test_support::fixture();
        crate::ops::test_support::init(&mut f);
        let root = f.repo.root().to_path_buf();
        let run_git = |args: &[&str]| {
            let out = crate::git::binary::test_support::real_git(&root, args);
            assert!(out.status.success(), "git {args:?}: {out:?}");
        };
        run_git(&["init", "-q"]);
        run_git(&["symbolic-ref", "HEAD", "refs/heads/main"]);
        fs::write(
            f.repo.dir().join("git").join("config"),
            b"format = 1\nobject_format = sha1\n",
        )
        .unwrap_or_else(|_| {
            fs::create_dir_all(f.repo.dir().join("git")).unwrap();
            fs::write(
                f.repo.dir().join("git").join("config"),
                b"format = 1\nobject_format = sha1\n",
            )
            .unwrap();
        });
        fs::write(root.join("git.txt"), b"v1").unwrap();
        run_git(&["add", "git.txt"]);
        run_git(&["-c", "maintenance.auto=false", "commit", "-qm", "initial"]);

        crate::wc::state::reset_load_count();
        let verified_key_store = ensure_key_store_outside_repo(f.repo.root(), &key_store).unwrap();
        let (_, bridge) =
            prepare(&f.repo, &mut f.idx, &f.device, &verified_key_store, &[]).unwrap();
        assert!(bridge
            .wc_state()
            .is_some_and(|s| s.records.contains_key(&b"git.txt"[..])));
        assert!(
            crate::wc::state::load_count() >= 2,
            "colocated Git import must invalidate cached wc-state so scan reloads from disk"
        );
    }
}

#[test]
fn bridge_context_invalidates_stale_mapping_and_after_export() {
    use pqvcs_kernel::git::{GitSyncRecord, HeadState, ObjectFormat};
    use pqvcs_kernel::history::ChangeId;

    use crate::ops::record;
    use crate::ops::test_support::{fixture, init, revision, view};

    let mut f = fixture();
    let wc = init(&mut f);
    let mut ctx = BridgeContext::default();
    ctx.set_mapping(&f.idx, Mapping::empty());
    assert!(ctx.mapping(&f.idx).is_some());

    // Appending a new GitSyncRecord invalidates the cached mapping automatically.
    let rev = revision(&f.repo, ChangeId([7; 16]), None, b"sync");
    let sync = GitSyncRecord::new(
        ObjectFormat::Sha1,
        HeadState::Unborn(b"refs/heads/main".to_vec()),
        vec![],
        vec![],
        vec![rev.clone()],
    )
    .unwrap();
    let sync_id = f.repo.store().put(&sync.encode().unwrap()).unwrap();
    record(
        &f.repo,
        &mut f.idx,
        &f.device,
        op_type::GIT_EXPORT,
        &view(&wc, None),
        &[sync_id],
        None,
    )
    .unwrap();
    assert!(
        ctx.mapping(&f.idx).is_none(),
        "stale mapping must not be returned after git_syncs grows"
    );
    assert!(ctx.take_mapping(&f.idx).is_none());

    // invalidate_after_export clears mapping, git_state, and bridge_marked.
    ctx.set_mapping(&f.idx, Mapping::empty());
    ctx.set_git_state(GitState {
        head: HeadState::Unborn(b"refs/heads/main".to_vec()),
        head_commit: None,
        refs: std::collections::BTreeMap::new(),
        raw_tag_oids: std::collections::BTreeMap::new(),
    });
    ctx.set_bridge_marked(BTreeSet::from([b"a.txt".to_vec()]));
    ctx.invalidate_after_export();
    assert!(ctx.mapping(&f.idx).is_none());
    assert!(ctx.git_state().is_none());
    assert!(ctx.bridge_marked().is_none());
}

#[test]
fn status_json_and_save_allow_empty_validate_key_store_once() {
    let dir = crate::ops::test_support::TestDir::new();
    let root = dir.0.join("wc");
    fs::create_dir(&root).unwrap();
    let key_dir = crate::ops::test_support::TestDir::new();
    let key_store = KeyStore::file(key_dir.0.join("keys"));

    {
        let repo = Repo::init(
            &root,
            pqvcs_kernel::hash::HashAlgorithm::Sha384,
            pqvcs_kernel::crypto::Profile::Default,
        )
        .unwrap();
        let mut idx = open_index_write(&repo).unwrap();
        let device = crate::keys::device_signer(&repo, &key_store, &mut Vec::new()).unwrap();
        let tree_id = repo
            .store()
            .put(&pqvcs_kernel::history::Tree::empty().encode().unwrap())
            .unwrap();
        let change = pqvcs_kernel::history::Change {
            id: pqvcs_kernel::history::ChangeId::random().unwrap(),
            parents: Vec::new(),
            predecessors: Vec::new(),
            tree: tree_id,
            description: Vec::new(),
            time: 1_700_000_000_000,
        };
        let rev = repo.store().put(&change.encode().unwrap()).unwrap();
        let view = View::new(rev.clone(), Vec::new()).unwrap();
        crate::ops::record(
            &repo,
            &mut idx,
            &device,
            op_type::INIT,
            &view,
            std::slice::from_ref(&rev),
            None,
        )
        .unwrap();

        // 1. Dirty repo through LazySigner + prepare (forces LazySigner::resolve during snapshot).
        fs::write(root.join("dirty.txt"), b"changed").unwrap();
        pqvcs_cli_core::keys::reset_key_store_check_count();
        let signer = crate::keys::LazySigner::new(&repo, &key_store, 1_700_000_000_000).unwrap();
        let (report, mut bridge) = prepare(&repo, &mut idx, &signer, &signer, &[]).unwrap();
        finish_with_context(&repo, &mut idx, &signer, Some(&mut bridge)).unwrap();
        assert!(report.op.is_some());
        assert_eq!(
            pqvcs_cli_core::keys::key_store_check_count(),
            1,
            "LazySigner + prepare + resolve + finish must validate the key store once"
        );
    }

    let ctx = RunContext::resolve_from(&root, &[], None).unwrap();

    // 2. Clean `ord status --json` defers keystore validation (0 checks).
    pqvcs_cli_core::keys::reset_key_store_check_count();
    let json_ctx = ctx.clone().with_json(true);
    status::status(&status::StatusArgs { no_snapshot: false }, &json_ctx).unwrap();
    assert_eq!(
        pqvcs_cli_core::keys::key_store_check_count(),
        0,
        "clean ord status --json must not invoke ensure_key_store_outside_repo"
    );

    // 3. `ord save -m x --allow-empty` validates the key store once.
    pqvcs_cli_core::keys::reset_key_store_check_count();
    save::save_with_terminal_for_test(
        &save::SaveArgs {
            message: Some("x".to_owned()),
            include: Vec::new(),
            allow_empty: true,
            no_verify: false,
            amend: false,
            verbose: false,
            patch: false,
            paths: Vec::new(),
        },
        &ctx,
        &key_store,
        false,
    )
    .unwrap();
    assert_eq!(
        pqvcs_cli_core::keys::key_store_check_count(),
        1,
        "ord save -m x --allow-empty must invoke ensure_key_store_outside_repo once"
    );
}

#[test]
fn colocated_prepare_and_finish_with_context_reuses_wc_state_on_export() {
    use pqvcs_kernel::history::ChangeId;

    use crate::ops::record;
    use crate::ops::test_support::{fixture, init, revision, view};

    let mut f = fixture();
    let _wc = init(&mut f);
    let root = f.repo.root().to_path_buf();
    let key_dir = crate::ops::test_support::TestDir::new();
    let key_store = KeyStore::file(key_dir.0.clone());
    let verified = crate::keys::ensure_key_store_outside_repo(f.repo.root(), &key_store).unwrap();

    let home = crate::ops::test_support::TestDir::new();
    let run_git = |args: &[&str]| {
        let out = std::process::Command::new("git")
            .current_dir(&root)
            .env("HOME", &home.0)
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .env("GIT_CONFIG_GLOBAL", home.0.join("gitconfig"))
            .env("GIT_AUTHOR_NAME", "Test")
            .env("GIT_AUTHOR_EMAIL", "test@example.com")
            .env("GIT_COMMITTER_NAME", "Test")
            .env("GIT_COMMITTER_EMAIL", "test@example.com")
            .args(args)
            .output()
            .unwrap();
        assert!(out.status.success(), "git {args:?}: {out:?}");
    };
    run_git(&["init", "-q", "-b", "main"]);
    fs::create_dir_all(f.repo.dir().join("git")).unwrap();
    fs::write(
        f.repo.dir().join("git").join("config"),
        b"format = 1\nobject_format = sha1\n",
    )
    .unwrap();

    // First sync to establish steady state.
    let (_, mut first_bridge) = prepare(&f.repo, &mut f.idx, &f.device, &verified, &[]).unwrap();
    finish_with_context(&f.repo, &mut f.idx, &f.device, Some(&mut first_bridge)).unwrap();

    // Create a new saved revision and verify prepare + finish_with_context
    // exports cleanly while decoding wc-state only once.
    crate::wc::state::reset_load_count();
    let (_, mut bridge) = prepare(&f.repo, &mut f.idx, &f.device, &verified, &[]).unwrap();
    let current_view_id = f.idx.current_view().unwrap().clone();
    let current_view: View = load_object(&f.repo, &current_view_id).unwrap();
    let saved = revision(&f.repo, ChangeId([9; 16]), None, b"saved commit");
    let next_wc = revision(&f.repo, ChangeId([10; 16]), Some(&saved), b"");
    let next_view = view(&next_wc, Some(&saved));
    record(
        &f.repo,
        &mut f.idx,
        &f.device,
        op_type::SAVE,
        &next_view,
        &[saved, next_wc],
        None,
    )
    .unwrap();
    assert_ne!(current_view.working_copy, next_view.working_copy);

    finish_with_context(&f.repo, &mut f.idx, &f.device, Some(&mut bridge)).unwrap();
    assert_eq!(
        crate::wc::state::load_count(),
        1,
        "colocated prepare + save + finish_with_context must decode wc-state once"
    );
    assert!(
        bridge.git().is_some() && bridge.config().is_some(),
        "BridgeContext should retain Git and GitConfig after export"
    );
}

#[test]
fn run_context_key_store_agent_credentials_and_git_executable_overrides() {
    let f = crate::ops::test_support::fixture();
    let key_dir = crate::ops::test_support::TestDir::new();
    let explicit_store = KeyStore::file(key_dir.0.clone());

    let default_ctx = RunContext::resolve_from(f.repo.root(), &[], None).unwrap();
    assert_eq!(default_ctx.key_store_dir(), None);
    assert_eq!(default_ctx.agent_credentials(), None);
    assert_eq!(default_ctx.git_executable(), None);
    assert!(default_ctx.scope_git_executable().is_none());

    let (agent_pair, agent_secret) =
        pqvcs_kernel::crypto::KeyPair::generate_exportable(pqvcs_kernel::crypto::Profile::Default)
            .unwrap();
    let secret_text = agent_secret.to_text().unwrap();
    let run_id = [0xabu8; 16];
    let run_hex = hex::encode(run_id);
    let not_before = 1_800_000_000_000u64;
    let expiry = not_before + 3_600_000;
    let now = not_before + 1;
    let delegation_rec = pqvcs_kernel::record::DelegationRecord {
        delegator: f.device.key().key_id(),
        agent_public_key: agent_pair.public().clone(),
        workload: b"local:run-context-test".to_vec(),
        agent_run: run_id.to_vec(),
        scopes: vec![pqvcs_kernel::record::DelegationScope {
            repository: f.repo.config().repository.to_vec(),
            patterns: vec![b"**".to_vec()],
            actions: vec![pqvcs_kernel::record::ActionType::Land],
        }],
        not_before,
        expiry,
    };
    let delegation = pqvcs_kernel::record::SignedRecord::sign(
        &delegation_rec,
        f.device.key(),
        pqvcs_kernel::crypto::Profile::Default,
    )
    .unwrap();
    crate::keys::publish_delegation(&f.repo, &run_id, &delegation, f.device.key().public())
        .unwrap();

    let fake_git_path = key_dir.0.join("custom-git");
    let agent_ctx = default_ctx
        .clone()
        .with_key_store(&explicit_store)
        .with_agent_credentials(AgentCredentials::from_str_pair(
            &run_hex,
            secret_text.as_str(),
        ))
        .with_git_executable(&fake_git_path);
    assert_eq!(agent_ctx.key_store_dir(), Some(key_dir.0.as_path()));
    assert_eq!(agent_ctx.key_store().unwrap().dir(), key_dir.0.as_path());
    assert_eq!(agent_ctx.git_executable(), Some(fake_git_path.as_path()));
    assert!(agent_ctx.in_agent_run());

    let debug = format!("{agent_ctx:?}");
    assert!(
        debug.contains("<redacted>"),
        "RunContext Debug must show redaction marker: {debug}"
    );
    assert!(
        !debug.contains(secret_text.as_str()),
        "RunContext Debug must never expose Secret_Key_Text"
    );

    let resolved_store = agent_ctx.key_store().unwrap();
    let signer = agent_ctx.signer(&f.repo, &resolved_store, now).unwrap();
    assert_eq!(signer.key().key_id(), agent_pair.key_id());

    let device_ctx = default_ctx
        .with_key_store_dir(key_dir.0.clone())
        .without_agent_credentials();
    assert_eq!(
        device_ctx.agent_credentials(),
        Some(&AgentCredentials::DeviceOnly)
    );
    assert!(!device_ctx.in_agent_run());
    let device_lazy = device_ctx
        .lazy_signer(&f.repo, &resolved_store, now)
        .unwrap();
    assert!(!device_lazy.is_agent());
}

#[test]
fn prepare_rejects_keystore_inside_repo_without_matching_witness() {
    let mut f = crate::ops::test_support::fixture();
    crate::ops::test_support::init(&mut f);

    let inside_store = KeyStore::file(f.repo.root().join(".keys"));

    let assert_in_wc = |err: CliError| {
        assert!(
            matches!(err, CliError::KeyStoreInWorkingCopy { .. }),
            "{err:?}"
        );
    };

    // 1. Direct verification rejects inside_store.
    assert_in_wc(ensure_key_store_outside_repo(f.repo.root(), &inside_store).unwrap_err());

    // 2. A VerifiedKeyStore minted for another repository must NOT bypass the
    //    check when bound to f.repo or when key materialization runs.
    let other_dir = crate::ops::test_support::TestDir::new();
    let mismatched = ensure_key_store_outside_repo(&other_dir.0, &inside_store).unwrap();
    assert_in_wc(
        crate::keys::LazySigner::from_verified(&f.repo, mismatched.clone(), 0).unwrap_err(),
    );
    assert_in_wc(
        crate::keys::device_signer_verified(&f.repo, &mismatched, &mut Vec::new()).unwrap_err(),
    );
    assert_in_wc(crate::keys::existing_device_signer_verified(&f.repo, &mismatched).unwrap_err());

    // 3. In-repo LazySigner fails on dirty prepare without creating `.keys`.
    fs::write(f.repo.root().join("dirty.txt"), b"x").unwrap();
    let lazy_inside = crate::keys::LazySigner::new(&f.repo, &inside_store, 0).unwrap();
    assert_in_wc(prepare(&f.repo, &mut f.idx, &lazy_inside, &lazy_inside, &[]).unwrap_err());
    assert!(!f.repo.root().join(".keys").exists());

    // 4. LazySigner for (f.repo, outside_store) succeeds on dirty prepare.
    let outside_dir = crate::ops::test_support::TestDir::new();
    let outside_store = KeyStore::file(outside_dir.0.join("keys"));
    let lazy = crate::keys::LazySigner::new(&f.repo, &outside_store, 0).unwrap();
    prepare(&f.repo, &mut f.idx, &lazy, &lazy, &[]).unwrap();
}

#[test]
fn restore_decodes_wc_state_once_across_prepare_checkout_and_finish() {
    use pqvcs_kernel::clock::{Clock, SystemClock};
    use pqvcs_kernel::history::Change;
    use pqvcs_kernel::record::op_type;

    let mut f = crate::ops::test_support::fixture();
    crate::ops::test_support::init(&mut f);

    // Create v1 and save it so `@-` has `a.txt = "v1"`.
    fs::write(f.repo.root().join("a.txt"), b"v1").unwrap();
    crate::wc::scan::snapshot_with(&f.repo, &mut f.idx, &f.device, &[]).unwrap();

    let v1_view_id = f.idx.current_view().unwrap().clone();
    let v1_view: View = load_object(&f.repo, &v1_view_id).unwrap();
    let v1_change: Change = load_object(&f.repo, &v1_view.working_copy).unwrap();
    let next_wc = Change {
        id: pqvcs_kernel::history::ChangeId::random().unwrap(),
        parents: vec![v1_view.working_copy.clone()],
        predecessors: Vec::new(),
        tree: v1_change.tree.clone(),
        description: Vec::new(),
        time: SystemClock.now(),
    };
    let next_wc_id = f.repo.store().put(&next_wc.encode().unwrap()).unwrap();
    let next_view = View::new_with_tags(
        next_wc_id.clone(),
        v1_view.branches().to_vec(),
        v1_view.tags().to_vec(),
    )
    .unwrap();
    crate::ops::record(
        &f.repo,
        &mut f.idx,
        &f.device,
        op_type::SAVE,
        &next_view,
        &[v1_view.working_copy.clone(), next_wc_id],
        None,
    )
    .unwrap();

    // Modify `a.txt` on disk to "v2".
    fs::write(f.repo.root().join("a.txt"), b"v2").unwrap();

    let key_dir = crate::ops::test_support::TestDir::new();
    let key_store = KeyStore::file(key_dir.0.clone());
    let verified_key_store =
        crate::keys::ensure_key_store_outside_repo(f.repo.root(), &key_store).unwrap();

    // Mirror `ord restore --from @-`: prepare -> record -> checkout_with_state -> finish_with_context.
    crate::wc::state::reset_load_count();
    let (_snap_report, mut bridge) =
        prepare(&f.repo, &mut f.idx, &f.device, &verified_key_store, &[]).unwrap();

    let cur_view_id = f.idx.current_view().unwrap().clone();
    let cur_view: View = load_object(&f.repo, &cur_view_id).unwrap();
    let cur_change: Change = load_object(&f.repo, &cur_view.working_copy).unwrap();
    let restored_change = Change {
        id: cur_change.id,
        parents: cur_change.parents.clone(),
        predecessors: vec![cur_view.working_copy.clone()],
        tree: v1_change.tree.clone(),
        description: cur_change.description.clone(),
        time: SystemClock.now(),
    };
    let restored_id = f
        .repo
        .store()
        .put(&restored_change.encode().unwrap())
        .unwrap();
    let restored_view = View::new_with_tags(
        restored_id.clone(),
        cur_view.branches().to_vec(),
        cur_view.tags().to_vec(),
    )
    .unwrap();
    crate::wc::checkout::begin(&f.repo, &cur_change.tree, &v1_change.tree).unwrap();
    crate::ops::record(
        &f.repo,
        &mut f.idx,
        &f.device,
        op_type::RESTORE,
        &restored_view,
        std::slice::from_ref(&restored_id),
        None,
    )
    .unwrap();
    let (report, wc_state) = crate::wc::checkout::checkout_with_state(
        &f.repo,
        &mut f.idx,
        &f.device,
        &cur_change.tree,
        &v1_change.tree,
        bridge.take_wc_state(),
    )
    .unwrap();
    bridge.set_wc_state(wc_state);
    finish_with_context(&f.repo, &mut f.idx, &f.device, Some(&mut bridge)).unwrap();

    assert_eq!(
        crate::wc::state::load_count(),
        1,
        "ord restore must decode wc-state once across prepare(), checkout(), and finish_with_context()"
    );
    assert_eq!(report.written, vec![b"a.txt".to_vec()]);
    assert_eq!(fs::read(f.repo.root().join("a.txt")).unwrap(), b"v1");
    assert!(bridge
        .wc_state()
        .is_some_and(|s| s.records.contains_key(&b"a.txt"[..])));
}

#[test]
fn clean_status_after_git_export_skips_full_mapping_read_and_git_import_still_exports() {
    use pqvcs_kernel::clock::{Clock, SystemClock};

    let mut f = crate::ops::test_support::fixture();
    crate::ops::test_support::init(&mut f);
    let git_status = std::process::Command::new("git")
        .args(["init", "-q", "-b", "main"])
        .current_dir(f.repo.root())
        .status()
        .expect("git init");
    assert!(git_status.success());
    for (k, v) in [
        ("user.name", "Test User"),
        ("user.email", "test@example.com"),
    ] {
        let st = std::process::Command::new("git")
            .args(["config", k, v])
            .current_dir(f.repo.root())
            .status()
            .unwrap();
        assert!(st.success());
    }
    let git_dir = f.repo.dir().join("git");
    fs::create_dir_all(&git_dir).unwrap();
    fs::write(
        git_dir.join("config"),
        b"format = 1\nobject_format = sha1\n",
    )
    .unwrap();

    fs::write(f.repo.root().join("a.txt"), b"hello\n").unwrap();
    let key_dir = crate::ops::test_support::TestDir::new();
    let key_store = KeyStore::file(key_dir.0.clone());
    let verified = crate::keys::ensure_key_store_outside_repo(f.repo.root(), &key_store).unwrap();

    // Initial save + export so the latest Git sync operation is GIT_EXPORT and
    // .ord/git/mapping-cache is populated.
    let (_rep, mut first_bridge) = prepare(&f.repo, &mut f.idx, &f.device, &verified, &[]).unwrap();
    let cur_view_id = f.idx.current_view().unwrap().clone();
    let cur_view: View = load_object(&f.repo, &cur_view_id).unwrap();
    let cur_change: Change = load_object(&f.repo, &cur_view.working_copy).unwrap();
    let next_wc = Change {
        id: pqvcs_kernel::history::ChangeId::random().unwrap(),
        parents: vec![cur_view.working_copy.clone()],
        predecessors: Vec::new(),
        tree: cur_change.tree.clone(),
        description: Vec::new(),
        time: SystemClock.now(),
    };
    let next_wc_id = f.repo.store().put(&next_wc.encode().unwrap()).unwrap();
    let saved_view = View::new_with_tags(
        next_wc_id.clone(),
        vec![(b"main".to_vec(), cur_view.working_copy.clone())],
        Vec::new(),
    )
    .unwrap();
    crate::ops::record(
        &f.repo,
        &mut f.idx,
        &f.device,
        op_type::SAVE,
        &saved_view,
        &[cur_view.working_copy.clone(), next_wc_id],
        None,
    )
    .unwrap();
    finish_with_context(&f.repo, &mut f.idx, &f.device, Some(&mut first_bridge)).unwrap();
    assert_eq!(
        f.idx
            .ops()
            .iter()
            .rev()
            .find(|op| matches!(op.op_type, op_type::GIT_IMPORT | op_type::GIT_EXPORT))
            .map(|op| op.op_type),
        Some(op_type::GIT_EXPORT)
    );

    // Warm up clean status once so wc-state and mapping-cache are steady-state.
    let (_r, mut warm_bridge) =
        prepare_for_status(&f.repo, &mut f.idx, &f.device, &verified).unwrap();
    finish_with_context(&f.repo, &mut f.idx, &f.device, Some(&mut warm_bridge)).unwrap();

    // Part 1: Clean status after GIT_EXPORT must perform zero full mapping-cache reads.
    crate::git::mapping::reset_cache_read_counts();
    let (_r, mut clean_bridge) =
        prepare_for_status(&f.repo, &mut f.idx, &f.device, &verified).unwrap();
    assert!(
        clean_bridge.sync_point(&f.idx).is_some(),
        "clean prepare_for_status must retain header-only sync_point on BridgeContext"
    );
    finish_with_context(&f.repo, &mut f.idx, &f.device, Some(&mut clean_bridge)).unwrap();
    assert_eq!(
        crate::git::mapping::full_cache_read_count(),
        0,
        "clean status after GIT_EXPORT must not perform full mapping-cache reads"
    );

    // Part 2: Create a local unexported ord branch (without exporting it yet),
    // then make a Git commit so prepare_for_status runs GIT_IMPORT. The latest
    // sync op is now GIT_IMPORT, so finish_with_context must load the mapping
    // and export the unexported local branch to Git.
    let cur_view_id = f.idx.current_view().unwrap().clone();
    let cur_view: View = load_object(&f.repo, &cur_view_id).unwrap();
    let cur_change: Change = load_object(&f.repo, &cur_view.working_copy).unwrap();
    let local_rev = Change {
        id: pqvcs_kernel::history::ChangeId::random().unwrap(),
        parents: cur_change.parents.clone(),
        predecessors: Vec::new(),
        tree: cur_change.tree.clone(),
        description: b"unexported local branch".to_vec(),
        time: SystemClock.now(),
    };
    let local_rev_id = f.repo.store().put(&local_rev.encode().unwrap()).unwrap();
    let mut branches = cur_view.branches().to_vec();
    branches.push((b"local-only".to_vec(), local_rev_id.clone()));
    let branch_view = View::new_with_tags(
        cur_view.working_copy.clone(),
        branches,
        cur_view.tags().to_vec(),
    )
    .unwrap();
    crate::ops::record(
        &f.repo,
        &mut f.idx,
        &f.device,
        op_type::SAVE,
        &branch_view,
        &[local_rev_id, cur_view.working_copy.clone()],
        None,
    )
    .unwrap();

    fs::write(f.repo.root().join("git_side.txt"), b"from git\n").unwrap();
    assert!(std::process::Command::new("git")
        .args(["add", "git_side.txt"])
        .current_dir(f.repo.root())
        .status()
        .unwrap()
        .success());
    assert!(std::process::Command::new("git")
        .args(["commit", "-q", "-m", "git side commit"])
        .current_dir(f.repo.root())
        .status()
        .unwrap()
        .success());

    let (_r, mut import_bridge) =
        prepare_for_status(&f.repo, &mut f.idx, &f.device, &verified).unwrap();
    assert_eq!(
        f.idx
            .ops()
            .iter()
            .rev()
            .find(|op| matches!(op.op_type, op_type::GIT_IMPORT | op_type::GIT_EXPORT))
            .map(|op| op.op_type),
        Some(op_type::GIT_IMPORT)
    );
    finish_with_context(&f.repo, &mut f.idx, &f.device, Some(&mut import_bridge)).unwrap();
    assert_eq!(
        f.idx
            .ops()
            .iter()
            .rev()
            .find(|op| matches!(op.op_type, op_type::GIT_IMPORT | op_type::GIT_EXPORT))
            .map(|op| op.op_type),
        Some(op_type::GIT_EXPORT),
        "finish_with_context after GIT_IMPORT must export unexported local revisions"
    );
    let ref_check = std::process::Command::new("git")
        .args(["show-ref", "--verify", "--quiet", "refs/heads/local-only"])
        .current_dir(f.repo.root())
        .status()
        .unwrap();
    assert!(
        ref_check.success(),
        "unexported local-only branch must be exported to Git"
    );
}
