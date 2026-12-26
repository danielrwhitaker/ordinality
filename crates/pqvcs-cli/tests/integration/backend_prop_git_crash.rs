// Feature: m3-colocated-git, Property 10: A crash in the bridge loses nothing on either side
//!
//! Crash-safety property for the colocated Git bridge (design.md, "Property
//! 10" and "Crash safety"; requirements 13.1-13.4 and 8.8). Each case builds
//! a signed ord history in a real scratch Git repository, stops export at one
//! of the bridge's fault-injection write points, optionally runs a Git command
//! while the marker is present, then reruns the command path. The independent
//! checks use only the generated input and Git's own plumbing: no commit or
//! object may disappear, every pre-crash repository file state must still be
//! represented in the Repository, staged bytes must be rescued or otherwise
//! represented, the marker must be gone, the commit mapping must stay
//! functional, and `ord verify` plus `git fsck --strict` must pass.

#![cfg(feature = "fault-injection")]

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::Path;
use std::sync::OnceLock;

use pqvcs_cli::commands::save::record_save_commit;
use pqvcs_cli::commands::verify::verify_repo;
use pqvcs_cli::commands::BridgeContext;
use pqvcs_cli::git::binary::Git;
use pqvcs_cli::git::config::GitConfig;
use pqvcs_cli::git::{colocate, mapping, sync};
use pqvcs_cli::keys::Signer;
use pqvcs_cli::ops::{self, OpIndex};
use pqvcs_cli::repo::{LockMode, Repo};
use pqvcs_cli::test_env::EnvGuard;
use pqvcs_cli::wc::scan;
use pqvcs_cli::BridgeContextGitExt;
use pqvcs_cli_test_support::git::{git, git_ok, init_git_on_branch, ord_ok, RepoTemplate};
use pqvcs_cli_test_support::{self as common, OrdHarness};
use pqvcs_kernel::chunk::read_file;
use pqvcs_kernel::clock::{Clock, SystemClock};
use pqvcs_kernel::crypto::{KeyPair, Profile};
use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::git::{git_object_id, GitId, GitObjectType, ObjectFormat};
use pqvcs_kernel::hash::{HashAlgorithm, ObjectId};
use pqvcs_kernel::history::{Change, ChangeId, EntryKind, Tree, View};
use pqvcs_kernel::record::op_type;
use pqvcs_kernel::store::ObjectStore;

const FORMAT: ObjectFormat = ObjectFormat::Sha1;

/// Points every Git read the in-process bridge makes at the scratch home and
/// key directories. The external helpers also use command-scoped isolation;
/// this guard covers the Git children spawned inside `sync::export`.
fn isolate_process_environment(ord: &OrdHarness) -> EnvGuard {
    let mut env = EnvGuard::new();
    env.set("HOME", ord.dir());
    env.set("USERPROFILE", ord.dir());
    env.set("XDG_CONFIG_HOME", ord.dir().join(".config"));
    env.set("PQVCS_KEY_DIR", ord.key_dir());
    env.set("PQVCS_SIGN_KEY_DIR", ord.sign_key_dir());
    env.set("GIT_CONFIG_NOSYSTEM", "1");
    env.set("GIT_ATTR_NOSYSTEM", "1");
    env.set("LC_ALL", "C");
    env.set("GIT_AUTHOR_NAME", "Ord Crash Author");
    env.set("GIT_AUTHOR_EMAIL", "author@ord.invalid");
    env.set("GIT_COMMITTER_NAME", "Ord Crash Committer");
    env.set("GIT_COMMITTER_EMAIL", "committer@ord.invalid");
    for variable in [
        "GIT_DIR",
        "GIT_WORK_TREE",
        "GIT_COMMON_DIR",
        "GIT_INDEX_FILE",
        "GIT_OBJECT_DIRECTORY",
        "GIT_ALTERNATE_OBJECT_DIRECTORIES",
        "GIT_NAMESPACE",
        "GIT_CEILING_DIRECTORIES",
        "GIT_DISCOVERY_ACROSS_FILESYSTEM",
        "GIT_REPLACE_REF_BASE",
        "GIT_NO_REPLACE_OBJECTS",
        "GIT_CONFIG",
        "GIT_CONFIG_COUNT",
        "GIT_CONFIG_PARAMETERS",
        "GIT_CONFIG_GLOBAL",
        "GIT_CONFIG_SYSTEM",
        "GIT_DEFAULT_HASH",
        "GIT_DEFAULT_REF_FORMAT",
        "GIT_TEMPLATE_DIR",
        "ORD_AGENT_KEY",
        "ORD_AGENT_RUN",
        "ORD_GIT",
    ] {
        env.remove(variable);
    }
    env
}

/// Initializes a non-colocated repository in-process, matching `ord init --no-git`.
fn init_repo_in_process(ord: &OrdHarness, signer: &Signer) {
    let repo = Repo::init(&ord.work(), HashAlgorithm::Sha384, Profile::Default).unwrap();
    let (mut idx, _) = OpIndex::open(&repo).unwrap();
    let tree_id = repo.store().put(&Tree::empty().encode().unwrap()).unwrap();
    let change = Change {
        id: ChangeId::random().unwrap(),
        parents: Vec::new(),
        predecessors: Vec::new(),
        tree: tree_id,
        description: Vec::new(),
        time: SystemClock.now(),
    };
    let revision = repo.store().put(&change.encode().unwrap()).unwrap();
    let view = View::new(revision.clone(), Vec::new()).unwrap();
    ops::record(
        &repo,
        &mut idx,
        signer,
        op_type::INIT,
        &view,
        std::slice::from_ref(&revision),
        None,
    )
    .unwrap();
    scan::snapshot_with(&repo, &mut idx, signer, &[]).unwrap();
    drop(idx);
    drop(repo);
}

/// Snapshots the working copy and records `op_type::SAVE` in-process without
/// running `sync::export`, matching `ord save` on a non-colocated repository or
/// an unexported follow-up save while Git is unavailable.
fn save_in_process(ord: &OrdHarness, signer: &Signer, git_config: &GitConfig, message: &[u8]) {
    let repo = Repo::open(&ord.work(), LockMode::Write).unwrap();
    let (mut idx, _) = OpIndex::open(&repo).unwrap();
    let mut bridge = seeded_bridge_context(ord, git_config);
    let rules = pqvcs_cli_git::git_wc_rules(&repo, Some(&mut bridge)).unwrap();
    scan::snapshot_with_rules(&repo, &mut idx, signer, &[], &[], rules, None).unwrap();
    let view_id = idx.current_view().unwrap().clone();
    let view = View::decode(&repo.store().get(&view_id).unwrap()).unwrap();
    let current = Change::decode(&repo.store().get(&view.working_copy).unwrap()).unwrap();
    record_save_commit(
        &repo,
        &mut idx,
        signer,
        &view,
        &view.working_copy,
        &current,
        message,
    )
    .unwrap();
    drop(idx);
    drop(repo);
}

/// Verifies the repository in-process under a read lock and asserts a clean
/// operation log tail, matching `ord verify`.
fn verify_in_process(ord: &OrdHarness, seed: u64) {
    let repo = Repo::open(&ord.work(), LockMode::Read).unwrap();
    let summary = verify_repo(&repo).unwrap();
    assert_eq!(
        summary.report.unrecovered_tail_bytes, 0,
        "seed {seed:#x}: unexpected unrecovered operation log tail"
    );
}

fn flatten_tree(
    store: &dyn ObjectStore,
    tree: &ObjectId,
    prefix: &[u8],
    out: &mut BTreeSet<(Vec<u8>, Vec<u8>)>,
) {
    let tree = Tree::decode(&store.get(tree).unwrap()).unwrap();
    for entry in tree.entries() {
        let mut path = prefix.to_vec();
        if !path.is_empty() {
            path.push(b'/');
        }
        path.extend_from_slice(&entry.name);
        match entry.kind {
            EntryKind::Directory => flatten_tree(store, &entry.target, &path, out),
            EntryKind::File | EntryKind::Executable | EntryKind::Symlink => {
                out.insert((path, read_file(store, &entry.target).unwrap()));
            }
            EntryKind::Conflict | EntryKind::Submodule => {}
        }
    }
}

/// Every file payload reachable from every Revision the operation index
/// knows, independent of the implementation's export or rescue decisions.
fn repository_payloads(repo: &Repo, idx: &OpIndex) -> BTreeSet<(Vec<u8>, Vec<u8>)> {
    let mut revisions = Vec::new();
    for op in idx.ops() {
        revisions.extend(op.created.iter().cloned());
    }
    if let Some(view_id) = idx.current_view() {
        let view = View::decode(&repo.store().get(view_id).unwrap()).unwrap();
        revisions.extend(view.branches().iter().map(|(_, id)| id.clone()));
        revisions.push(view.working_copy);
    }

    let mut out = BTreeSet::new();
    for revision in revisions {
        let Ok(bytes) = repo.store().get(&revision) else {
            continue;
        };
        let Ok(change) = Change::decode(&bytes) else {
            continue;
        };
        flatten_tree(repo.store(), &change.tree, b"", &mut out);
    }
    out
}

/// All objects in the scratch `.git`, keyed by type. `cat-file` reads Git's
/// own object database, so this is the independent no-deletion oracle.
fn git_objects(ord: &OrdHarness) -> BTreeMap<String, String> {
    let out = git_ok(
        ord,
        &[
            "cat-file",
            "--batch-all-objects",
            "--batch-check=%(objectname) %(objecttype)",
        ],
    );
    String::from_utf8(out)
        .unwrap()
        .lines()
        .map(|line| {
            let (id, kind) = line.split_once(' ').unwrap();
            (id.to_owned(), kind.to_owned())
        })
        .collect()
}

fn is_lower_hex(s: &str, expected_len: usize) -> bool {
    s.len() == expected_len
        && s.bytes()
            .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
}

fn has_packfiles(objects_dir: &Path) -> bool {
    let pack_dir = objects_dir.join("pack");
    if !pack_dir.is_dir() {
        return false;
    }
    fs::read_dir(&pack_dir).unwrap().any(|entry| {
        let entry = entry.unwrap();
        entry.path().extension().and_then(|ext| ext.to_str()) == Some("pack")
    })
}

/// All object IDs currently stored in the scratch `.git`. Scans loose object
/// shards under `.git/objects/??/*` in-process when no packfiles exist, falling
/// back to `git cat-file --batch-all-objects` if a `.pack` file is present.
fn git_object_ids(ord: &OrdHarness) -> BTreeSet<String> {
    let objects_dir = ord.work().join(".git/objects");
    if has_packfiles(&objects_dir) {
        return git_objects(ord).into_keys().collect();
    }
    let mut ids = BTreeSet::new();
    for entry in fs::read_dir(&objects_dir).unwrap() {
        let entry = entry.unwrap();
        let shard_name = entry.file_name();
        let Some(shard) = shard_name.to_str() else {
            continue;
        };
        if !is_lower_hex(shard, 2) || !entry.file_type().unwrap().is_dir() {
            continue;
        }
        for obj in fs::read_dir(entry.path()).unwrap() {
            let obj = obj.unwrap();
            let obj_name = obj.file_name();
            let Some(rest) = obj_name.to_str() else {
                continue;
            };
            if is_lower_hex(rest, 38) {
                ids.insert(format!("{shard}{rest}"));
            }
        }
    }
    ids
}

fn reachable_commits(ord: &OrdHarness) -> BTreeSet<String> {
    let out = git_ok(ord, &["rev-list", "--all"]);
    String::from_utf8(out)
        .unwrap()
        .lines()
        .map(str::to_owned)
        .collect()
}

fn crash_point(seed: u64) -> sync::fault::Point {
    use sync::fault::Point;
    match seed % 11 {
        0 => Point::MarkerWritten,
        1 => Point::BeforeRefsTransaction,
        2 => Point::RefsWritten,
        3 => Point::HeadWritten,
        4 => Point::RescueRecorded,
        5 => Point::IndexCaptured,
        6 => Point::IndexReplacementStaged,
        7 => Point::IndexLockAcquired,
        8 => Point::IndexRenamed,
        9 => Point::IndexDone,
        _ => Point::OperationRecorded,
    }
}

fn write_case_files(ord: &OrdHarness, seed: u64) {
    let count = 1 + usize::try_from(seed % 3).unwrap();
    for i in 0..count {
        let path = if i == 1 && seed.is_multiple_of(2) {
            ord.work().join("nested/case-file.txt")
        } else {
            ord.work().join(format!("case-file-{i}.txt"))
        };
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent).unwrap();
        }
        fs::write(
            path,
            format!("seed {seed:#x} file {i}\n{:x}\n", seed.rotate_left(17)),
        )
        .unwrap();
    }
}

type RepositoryPayloads = BTreeSet<(Vec<u8>, Vec<u8>)>;

struct StagedInput {
    path: Vec<u8>,
    bytes: Vec<u8>,
    blob: String,
}

fn initialize_case_history(ord: &OrdHarness, signer: &Signer, git_config: &GitConfig, seed: u64) {
    write_case_files(ord, seed);
    save_in_process(ord, signer, git_config, b"crash property input");

    // Some cases put a commit and file state solely on the Git side before
    // colocation. The export then follows an import, and recovery must keep
    // both sides of that imported history as well as the export it interrupted.
    if (seed / 7) % 2 == 1 {
        fs::write(
            ord.work().join("git-only.txt"),
            format!("git-side input for seed {seed:#x}\n"),
        )
        .unwrap();
        git_ok(ord, &["add", "--", "git-only.txt"]);
        git_ok(
            ord,
            &["commit", "-q", "-m", "git-side input before colocation"],
        );
    }
}

fn seeded_bridge_context(ord: &OrdHarness, git_config: &GitConfig) -> BridgeContext {
    let mut bridge = BridgeContext::default();
    bridge.set_git(Git::find(&ord.work()).unwrap());
    bridge.set_config(git_config.clone());
    bridge
}

fn complete_prior_export(ord: &OrdHarness, signer: &Signer, git_config: &GitConfig) {
    let repo = Repo::open(&ord.work(), LockMode::Write).unwrap();
    let (mut idx, _) = OpIndex::open(&repo).unwrap();
    let mapping = mapping::load(&repo, &idx).unwrap();
    let mut bridge = seeded_bridge_context(ord, git_config);
    sync::export_with_context(&repo, &mut idx, signer, &mapping, Some(&mut bridge)).unwrap();
    drop(idx);
    drop(repo);
}

fn prepare_unexported_follow_up(
    ord: &OrdHarness,
    signer: &Signer,
    git_config: &GitConfig,
    seed: u64,
) {
    // Half of the cases crash the first export (`from = none`). The other
    // half first complete an export and then record another save without
    // exporting, so the crashed export has a previous Sync_Point and
    // exercises the ref/HEAD recovery rows rather than only repository setup.
    let second_export = (seed / 16) % 2 == 1;
    if !second_export {
        return;
    }
    complete_prior_export(ord, signer, git_config);
    fs::write(
        ord.work().join("later-case-file.txt"),
        format!("later save for seed {seed:#x}\n"),
    )
    .unwrap();
    save_in_process(ord, signer, git_config, b"unexported follow-up");
}

fn stage_rescue_input(ord: &OrdHarness, seed: u64) -> StagedInput {
    // A staged tree that is neither HEAD nor the ord working copy. It must
    // survive as a rescue if export resets the index, or remain staged when
    // Git interference makes recovery leave the index alone.
    let path = b"staged-rescue.txt".to_vec();
    let bytes = format!("staged bytes for seed {seed:#x}\n").into_bytes();
    let path_text = std::str::from_utf8(&path).unwrap();
    fs::write(ord.work().join(path_text), &bytes).unwrap();
    git_ok(ord, &["add", "--", path_text]);
    let blob = hex::encode(git_object_id(FORMAT, GitObjectType::Blob, &bytes).bytes());
    StagedInput { path, bytes, blob }
}

fn position_head_for_point(ord: &OrdHarness, point: &sync::fault::Point) {
    if point != &sync::fault::Point::HeadWritten {
        return;
    }
    // When HEAD already has the shape export would choose, an export can
    // move only its branch and never reach the HEAD write point. Start
    // from another unborn branch so every generated case really crashes
    // at the point it names.
    git_ok(ord, &["symbolic-ref", "HEAD", "refs/heads/other"]);
}

fn interrupt_export(
    ord: &OrdHarness,
    signer: &Signer,
    git_config: &GitConfig,
    seed: u64,
    point: &sync::fault::Point,
) -> RepositoryPayloads {
    let before_repo_payloads;
    {
        let repo = Repo::open(&ord.work(), LockMode::Write).unwrap();
        let (mut idx, _) = OpIndex::open(&repo).unwrap();
        before_repo_payloads = repository_payloads(&repo, &idx);
        let mapping = mapping::load(&repo, &idx).unwrap();
        let mut bridge = seeded_bridge_context(ord, git_config);
        let wanted = (*point).clone();
        sync::fault::set(move |actual| *actual == wanted);
        let result =
            sync::export_with_context(&repo, &mut idx, signer, &mapping, Some(&mut bridge));
        sync::fault::clear();
        let export_error =
            result.expect_err(&format!("seed {seed:#x}: export did not stop at {point:?}"));
        assert!(
            ord.work().join(".ord/git/export-pending").is_file(),
            "seed {seed:#x}: no export marker after {point:?}: {export_error:?}"
        );
    }
    before_repo_payloads
}

fn interfere_while_marked(ord: &OrdHarness, seed: u64) -> bool {
    // Optional Git interference while the marker is present. One class moves
    // only HEAD; the other creates a real commit that recovery must preserve
    // by the drift rule rather than overwrite. Returns `true` only when the
    // interference can write Git objects.
    match (seed / 8) % 4 {
        0 => {
            git_ok(ord, &["symbolic-ref", "HEAD", "refs/heads/topic"]);
            false
        }
        1 => {
            git_ok(
                ord,
                &[
                    "commit",
                    "-q",
                    "--allow-empty",
                    "-m",
                    &format!("interference {seed:#x}"),
                ],
            );
            true
        }
        _ => false,
    }
}

fn assert_git_objects_preserved(
    seed: u64,
    before: &BTreeSet<String>,
    has_object: impl Fn(&str) -> bool,
    actor: &str,
) {
    for id in before {
        assert!(
            has_object(id),
            "seed {seed:#x}: {actor} deleted object {id}"
        );
    }
}

fn recover_export(
    ord: &OrdHarness,
    signer: &Signer,
    git_config: &GitConfig,
    seed: u64,
    point: &sync::fault::Point,
) -> (RepositoryPayloads, mapping::Mapping) {
    let after_repo_payloads;
    let recovered_mapping;
    {
        let repo = Repo::open(&ord.work(), LockMode::Write).unwrap();
        let (mut idx, _) = OpIndex::open(&repo).unwrap();
        let mut bridge = seeded_bridge_context(ord, git_config);
        sync::resume_export_with_context(&repo, &mut idx, signer, &mut bridge).unwrap();
        assert!(
            !ord.work().join(".ord/git/export-pending").exists(),
            "seed {seed:#x}: marker left after recovery at {point:?}"
        );
        after_repo_payloads = repository_payloads(&repo, &idx);
        recovered_mapping = mapping::load(&repo, &idx).unwrap();
    }
    (after_repo_payloads, recovered_mapping)
}

fn assert_repository_payloads_preserved(
    seed: u64,
    before: &RepositoryPayloads,
    after: &RepositoryPayloads,
) {
    if let Some(missing) = before.difference(after).next() {
        panic!(
            "seed {seed:#x}: repository lost pre-crash state {} ({} bytes)",
            String::from_utf8_lossy(&missing.0),
            missing.1.len()
        );
    }
}

fn assert_staged_input_preserved(
    ord: &OrdHarness,
    seed: u64,
    staged: &StagedInput,
    after_repo_payloads: &RepositoryPayloads,
) {
    if after_repo_payloads.contains(&(staged.path.clone(), staged.bytes.clone())) {
        return;
    }
    let path_text = std::str::from_utf8(&staged.path).unwrap();
    let index_entry =
        String::from_utf8(git_ok(ord, &["ls-files", "--stage", "--", path_text])).unwrap();
    let still_staged = index_entry
        == format!(
            "100644 {} 0\t{}\n",
            staged.blob,
            String::from_utf8_lossy(&staged.path)
        );
    assert!(
        still_staged,
        "seed {seed:#x}: staged bytes were neither rescued nor left in Git's index; index entry {index_entry:?}"
    );
}

fn assert_commits_preserved(
    ord: &OrdHarness,
    seed: u64,
    before_recovery: &BTreeSet<String>,
    after_recovery: &BTreeMap<String, String>,
    recovered_mapping: &mapping::Mapping,
) {
    // A commit may survive either because a Git ref still reaches it or
    // because the bridge imported/exported its Git_Commit_Record into the
    // Repository. Reaching it only as a dangling object is not enough.
    let mut reachable: Option<BTreeSet<String>> = None;
    for id in before_recovery {
        if after_recovery.get(id).map(String::as_str) != Some("commit") {
            continue;
        }
        let git_id = GitId::new(FORMAT, &hex::decode(id).unwrap()).unwrap();
        if recovered_mapping.revision_for_git(&git_id).is_some() {
            continue;
        }
        let reachable = reachable.get_or_insert_with(|| reachable_commits(ord));
        assert!(
            reachable.contains(id),
            "seed {seed:#x}: commit {id} is neither reachable from a ref nor mapped in the Repository"
        );
    }
}

fn head_is_symbolic(ord: &OrdHarness) -> bool {
    fs::read_to_string(ord.work().join(".git/HEAD"))
        .map(|head| head.starts_with("ref: refs/"))
        .unwrap_or(false)
}

fn assert_fsck_and_commits_preserved(
    ord: &OrdHarness,
    seed: u64,
    before_recovery: &BTreeSet<String>,
    recovered_mapping: &mapping::Mapping,
) {
    let out = git(
        ord,
        [
            "fsck",
            "--strict",
            "--unreachable",
            "--no-reflogs",
            "--no-progress",
        ],
    );
    let stdout = String::from_utf8(out.stdout).unwrap();
    let stderr = String::from_utf8(out.stderr).unwrap();
    assert!(
        out.status.success(),
        "seed {seed:#x}: git fsck --strict failed: status={:?}\nstdout:\n{stdout}\nstderr:\n{stderr}",
        out.status
    );
    if stderr.contains("notice: No default references") || !head_is_symbolic(ord) {
        let after_recovery = git_objects(ord);
        assert_commits_preserved(
            ord,
            seed,
            before_recovery,
            &after_recovery,
            recovered_mapping,
        );
        return;
    }
    for line in stdout.lines() {
        let Some(id) = line
            .strip_prefix("unreachable commit ")
            .or_else(|| line.strip_prefix("dangling commit "))
        else {
            continue;
        };
        let id = id.trim();
        if !before_recovery.contains(id) {
            continue;
        }
        let git_id = GitId::new(FORMAT, &hex::decode(id).unwrap()).unwrap();
        assert!(
            recovered_mapping.revision_for_git(&git_id).is_some(),
            "seed {seed:#x}: commit {id} is neither reachable from a ref nor mapped in the Repository"
        );
    }
}

/// Runs one seeded crash case. The fault hook simulates the crash by making
/// export stop at the write point; dropping and reopening the repository then
/// exercises the same recovery path a fresh command takes.
fn run_case(
    seed: u64,
    ord: OrdHarness,
    signer: &Signer,
    git_config: &GitConfig,
    cli_verify_smoke: bool,
) {
    let _env = isolate_process_environment(&ord);

    initialize_case_history(&ord, signer, git_config, seed);
    prepare_unexported_follow_up(&ord, signer, git_config, seed);
    let staged = stage_rescue_input(&ord, seed);
    let point = crash_point(seed);
    position_head_for_point(&ord, &point);
    let before_repo_payloads = interrupt_export(&ord, signer, git_config, seed, &point);

    // Every object written before the crash, including the export objects that
    // Requirement 13.1 stores before the marker. Interference below may add
    // more objects before recovery; those are captured separately.
    let after_crash = git_object_ids(&ord);
    let before_recovery = if interfere_while_marked(&ord, seed) {
        let before = git_object_ids(&ord);
        assert_git_objects_preserved(
            seed,
            &after_crash,
            |id| before.contains(id),
            "Git interference",
        );
        before
    } else {
        after_crash
    };

    let (after_repo_payloads, recovered_mapping) =
        recover_export(&ord, signer, git_config, seed, &point);
    assert_repository_payloads_preserved(seed, &before_repo_payloads, &after_repo_payloads);
    assert_staged_input_preserved(&ord, seed, &staged, &after_repo_payloads);

    let after_recovery = git_object_ids(&ord);
    assert_git_objects_preserved(
        seed,
        &before_recovery,
        |id| after_recovery.contains(id),
        "recovery",
    );
    assert_fsck_and_commits_preserved(&ord, seed, &before_recovery, &recovered_mapping);

    verify_in_process(&ord, seed);
    if cli_verify_smoke {
        ord_ok(&ord, &["verify"]);
    }
}

const CRASH_SHARDS: usize = 8;

struct CrashTemplate {
    template: RepoTemplate,
    git_config: GitConfig,
}

static SHARED_SIGNER: OnceLock<Signer> = OnceLock::new();
static CRASH_TEMPLATE: OnceLock<CrashTemplate> = OnceLock::new();

fn shared_signer() -> &'static Signer {
    SHARED_SIGNER.get_or_init(|| Signer::Device(KeyPair::generate(Profile::Default).unwrap()))
}

fn shared_template() -> &'static CrashTemplate {
    CRASH_TEMPLATE.get_or_init(|| {
        let signer = shared_signer();
        let mut git_config = None;
        let template = RepoTemplate::new("git-crash-template", |ord| {
            init_git_on_branch(ord, "main");
            init_repo_in_process(ord, signer);
            let _env = isolate_process_environment(ord);
            let repo = Repo::open(&ord.work(), LockMode::Write).unwrap();
            let (_, _, config) = colocate::colocate_with_preflight(&repo, None).unwrap();
            git_config = config;
        });
        CrashTemplate {
            template,
            git_config: git_config.expect("template colocation should return GitConfig"),
        }
    })
}

fn bridge_crash_loses_nothing_on_either_side_shard(shard: usize) {
    let cases = common::shard_indices_with_offset(
        common::cases(100),
        shard,
        CRASH_SHARDS,
        common::shard_offset("backend_prop_git_crash"),
    );
    if cases.is_empty() {
        return;
    }
    let signer = shared_signer();
    let smoke_case = (shard == 0).then(|| cases[0]);
    let crash_template = shared_template();
    common::run_parallel(
        &cases,
        |case| format!("bridge crash safety case seed {case} failed"),
        |&case| {
            run_case(
                case,
                crash_template.template.instantiate("git-crash-property"),
                signer,
                &crash_template.git_config,
                smoke_case == Some(case),
            );
            Ok(())
        },
    )
    .unwrap_or_else(|failure| panic!("{failure}"));
}

// Feature: m3-colocated-git, Property 10: A crash in the bridge loses nothing on either side
#[test]
fn bridge_crash_loses_nothing_on_either_side_shard_0() {
    bridge_crash_loses_nothing_on_either_side_shard(0);
}

#[test]
fn bridge_crash_loses_nothing_on_either_side_shard_1() {
    bridge_crash_loses_nothing_on_either_side_shard(1);
}

#[test]
fn bridge_crash_loses_nothing_on_either_side_shard_2() {
    bridge_crash_loses_nothing_on_either_side_shard(2);
}

#[test]
fn bridge_crash_loses_nothing_on_either_side_shard_3() {
    bridge_crash_loses_nothing_on_either_side_shard(3);
}

#[test]
fn bridge_crash_loses_nothing_on_either_side_shard_4() {
    bridge_crash_loses_nothing_on_either_side_shard(4);
}

#[test]
fn bridge_crash_loses_nothing_on_either_side_shard_5() {
    bridge_crash_loses_nothing_on_either_side_shard(5);
}

#[test]
fn bridge_crash_loses_nothing_on_either_side_shard_6() {
    bridge_crash_loses_nothing_on_either_side_shard(6);
}

#[test]
fn bridge_crash_loses_nothing_on_either_side_shard_7() {
    bridge_crash_loses_nothing_on_either_side_shard(7);
}
