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

use crate::common::git::{git, isolate_git};
use crate::common::{self, checked_args, Sor};
use pqvcs_cli::git::{colocate, mapping, sync};
use pqvcs_cli::keys::device_signer;
use pqvcs_cli::ops::OpIndex;
use pqvcs_cli::repo::{LockMode, Repo};
use pqvcs_cli::test_env::EnvGuard;
use pqvcs_kernel::chunk::read_file;
use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::git::{GitId, ObjectFormat};
use pqvcs_kernel::hash::ObjectId;
use pqvcs_kernel::history::{Change, EntryKind, Tree, View};
use pqvcs_kernel::store::ObjectStore;
use pqvcs_keystore::KeyStore;

const FORMAT: ObjectFormat = ObjectFormat::Sha1;

/// Points every Git read the in-process bridge makes at the scratch home and
/// key directories. The external helpers also use command-scoped isolation;
/// this guard covers the Git children spawned inside `sync::export`.
fn isolate_process_environment(sor: &Sor) -> EnvGuard {
    let mut env = EnvGuard::new();
    env.set("HOME", sor.dir());
    env.set("USERPROFILE", sor.dir());
    env.set("XDG_CONFIG_HOME", sor.dir().join(".config"));
    env.set("PQVCS_KEY_DIR", sor.key_dir());
    env.set("PQVCS_SIGN_KEY_DIR", sor.sign_key_dir());
    env.set("GIT_CONFIG_NOSYSTEM", "1");
    env.set("GIT_ATTR_NOSYSTEM", "1");
    env.set("LC_ALL", "C");
    env.set("GIT_AUTHOR_NAME", "Sor Crash Author");
    env.set("GIT_AUTHOR_EMAIL", "author@ord.invalid");
    env.set("GIT_COMMITTER_NAME", "Sor Crash Committer");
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

fn git_ok(sor: &Sor, args: &[&str]) -> Vec<u8> {
    checked_args(git(sor, args), args)
}

fn sor_ok(sor: &Sor, args: &[&str]) {
    let mut command = sor.command(args);
    isolate_git(&mut command, sor);
    command.env_remove("ORD_GIT");
    checked_args(command.output().unwrap(), args);
}

/// Runs a ord command while colocation is configured but Git is temporarily
/// unavailable. This records an unexported save without editing the bridge
/// configuration or faking Git's answers.
fn sor_ok_without_git(sor: &Sor, args: &[&str]) {
    let mut command = sor.command(args);
    isolate_git(&mut command, sor);
    command.env("ORD_GIT", sor.dir().join("missing-git"));
    checked_args(command.output().unwrap(), args);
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
fn git_objects(sor: &Sor) -> BTreeMap<String, String> {
    let out = git_ok(
        sor,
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

fn reachable_commits(sor: &Sor) -> BTreeSet<String> {
    let out = git_ok(sor, &["rev-list", "--all"]);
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

fn write_case_files(sor: &Sor, seed: u64) {
    let count = 1 + usize::try_from(seed % 3).unwrap();
    for i in 0..count {
        let path = if i == 1 && seed.is_multiple_of(2) {
            sor.work().join("nested/case-file.txt")
        } else {
            sor.work().join(format!("case-file-{i}.txt"))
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

fn initialize_case_history(sor: &Sor, seed: u64) {
    git_ok(
        sor,
        &[
            "init",
            "--quiet",
            "--template=",
            "--object-format=sha1",
            "-b",
            "main",
        ],
    );
    sor_ok(sor, &["init", "--no-git"]);
    write_case_files(sor, seed);
    sor_ok(sor, &["save", "-m", "crash property input"]);

    // Some cases put a commit and file state solely on the Git side before
    // colocation. The export then follows an import, and recovery must keep
    // both sides of that imported history as well as the export it interrupted.
    if (seed / 7) % 2 == 1 {
        fs::write(
            sor.work().join("git-only.txt"),
            format!("git-side input for seed {seed:#x}\n"),
        )
        .unwrap();
        git_ok(sor, &["add", "--", "git-only.txt"]);
        git_ok(
            sor,
            &["commit", "-q", "-m", "git-side input before colocation"],
        );
    }
}

fn complete_prior_export(sor: &Sor) {
    let repo = Repo::open(&sor.work(), LockMode::Write).unwrap();
    let (mut idx, _) = OpIndex::open(&repo).unwrap();
    let signer = device_signer(&repo, &KeyStore::file(sor.key_dir()), &mut Vec::new()).unwrap();
    colocate::colocate(&repo).unwrap();
    let mapping = mapping::load(&repo, &idx).unwrap();
    sync::export(&repo, &mut idx, &signer, &mapping).unwrap();
    drop(idx);
    drop(repo);
}

fn prepare_unexported_follow_up(sor: &Sor, seed: u64) {
    // Half of the cases crash the first export (`from = none`). The other
    // half first complete an export and then record another save while Git is
    // unavailable, so the crashed export has a previous Sync_Point and
    // exercises the ref/HEAD recovery rows rather than only repository setup.
    let second_export = (seed / 16) % 2 == 1;
    if !second_export {
        return;
    }
    complete_prior_export(sor);
    fs::write(
        sor.work().join("later-case-file.txt"),
        format!("later save for seed {seed:#x}\n"),
    )
    .unwrap();
    sor_ok_without_git(sor, &["save", "-m", "unexported follow-up"]);
}

fn stage_rescue_input(sor: &Sor, seed: u64) -> StagedInput {
    // A staged tree that is neither HEAD nor the ord working copy. It must
    // survive as a rescue if export resets the index, or remain staged when
    // Git interference makes recovery leave the index alone.
    let path = b"staged-rescue.txt".to_vec();
    let bytes = format!("staged bytes for seed {seed:#x}\n").into_bytes();
    let path_text = std::str::from_utf8(&path).unwrap();
    fs::write(sor.work().join(path_text), &bytes).unwrap();
    git_ok(sor, &["add", "--", path_text]);
    let blob = String::from_utf8(git_ok(sor, &["hash-object", "--", path_text]))
        .unwrap()
        .trim()
        .to_owned();
    StagedInput { path, bytes, blob }
}

fn position_head_for_point(sor: &Sor, point: &sync::fault::Point) {
    if point != &sync::fault::Point::HeadWritten {
        return;
    }
    // When HEAD already has the shape export would choose, an export can
    // move only its branch and never reach the HEAD write point. Start
    // from another unborn branch so every generated case really crashes
    // at the point it names.
    git_ok(sor, &["symbolic-ref", "HEAD", "refs/heads/other"]);
}

fn interrupt_export(sor: &Sor, seed: u64, point: &sync::fault::Point) -> RepositoryPayloads {
    let before_repo_payloads;
    {
        let repo = Repo::open(&sor.work(), LockMode::Write).unwrap();
        let (mut idx, _) = OpIndex::open(&repo).unwrap();
        let signer = device_signer(&repo, &KeyStore::file(sor.key_dir()), &mut Vec::new()).unwrap();
        colocate::colocate(&repo).unwrap();
        before_repo_payloads = repository_payloads(&repo, &idx);
        let mapping = mapping::load(&repo, &idx).unwrap();
        let wanted = (*point).clone();
        sync::fault::set(move |actual| *actual == wanted);
        let result = sync::export(&repo, &mut idx, &signer, &mapping);
        sync::fault::clear();
        let export_error =
            result.expect_err(&format!("seed {seed:#x}: export did not stop at {point:?}"));
        assert!(
            sor.work().join(".sor/git/export-pending").is_file(),
            "seed {seed:#x}: no export marker after {point:?}: {export_error:?}"
        );
    }
    before_repo_payloads
}

fn interfere_while_marked(sor: &Sor, seed: u64) {
    // Optional Git interference while the marker is present. One class moves
    // only HEAD; the other creates a real commit that recovery must preserve
    // by the drift rule rather than overwrite.
    match (seed / 8) % 4 {
        0 => {
            git_ok(sor, &["symbolic-ref", "HEAD", "refs/heads/topic"]);
        }
        1 => {
            git_ok(
                sor,
                &[
                    "commit",
                    "-q",
                    "--allow-empty",
                    "-m",
                    &format!("interference {seed:#x}"),
                ],
            );
        }
        _ => {}
    }
}

fn assert_git_objects_preserved(
    seed: u64,
    before: &BTreeMap<String, String>,
    after: &BTreeMap<String, String>,
    actor: &str,
) {
    for (id, kind) in before {
        assert_eq!(
            after.get(id),
            Some(kind),
            "seed {seed:#x}: {actor} deleted object {id}"
        );
    }
}

fn recover_export(
    sor: &Sor,
    seed: u64,
    point: &sync::fault::Point,
) -> (RepositoryPayloads, mapping::Mapping) {
    let after_repo_payloads;
    let recovered_mapping;
    {
        let repo = Repo::open(&sor.work(), LockMode::Write).unwrap();
        let (mut idx, _) = OpIndex::open(&repo).unwrap();
        let signer = device_signer(&repo, &KeyStore::file(sor.key_dir()), &mut Vec::new()).unwrap();
        sync::resume_export(&repo, &mut idx, &signer).unwrap();
        assert!(
            !sor.work().join(".sor/git/export-pending").exists(),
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
    sor: &Sor,
    seed: u64,
    staged: &StagedInput,
    after_repo_payloads: &RepositoryPayloads,
) {
    let rescued = after_repo_payloads.contains(&(staged.path.clone(), staged.bytes.clone()));
    let path_text = std::str::from_utf8(&staged.path).unwrap();
    let index_entry =
        String::from_utf8(git_ok(sor, &["ls-files", "--stage", "--", path_text])).unwrap();
    let still_staged = index_entry
        == format!(
            "100644 {} 0\t{}\n",
            staged.blob,
            String::from_utf8_lossy(&staged.path)
        );
    assert!(
        rescued || still_staged,
        "seed {seed:#x}: staged bytes were neither rescued nor left in Git's index; index entry {index_entry:?}"
    );
}

fn assert_commits_preserved(
    sor: &Sor,
    seed: u64,
    before_recovery: &BTreeMap<String, String>,
    recovered_mapping: &mapping::Mapping,
) {
    // A commit may survive either because a Git ref still reaches it or
    // because the bridge imported/exported its Git_Commit_Record into the
    // Repository. Reaching it only as a dangling object is not enough.
    let reachable = reachable_commits(sor);
    for (id, kind) in before_recovery {
        if kind != "commit" || reachable.contains(id) {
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
fn run_case(seed: u64, sor: Sor) {
    let _env = isolate_process_environment(&sor);

    initialize_case_history(&sor, seed);
    prepare_unexported_follow_up(&sor, seed);
    let staged = stage_rescue_input(&sor, seed);
    let point = crash_point(seed);
    position_head_for_point(&sor, &point);
    let before_repo_payloads = interrupt_export(&sor, seed, &point);

    // Every object written before the crash, including the export objects that
    // Requirement 13.1 stores before the marker. Interference below may add
    // more objects before recovery; those are captured separately.
    let after_crash = git_objects(&sor);
    interfere_while_marked(&sor, seed);
    let before_recovery = git_objects(&sor);
    assert_git_objects_preserved(seed, &after_crash, &before_recovery, "Git interference");

    let (after_repo_payloads, recovered_mapping) = recover_export(&sor, seed, &point);
    assert_repository_payloads_preserved(seed, &before_repo_payloads, &after_repo_payloads);
    assert_staged_input_preserved(&sor, seed, &staged, &after_repo_payloads);

    let after_recovery = git_objects(&sor);
    assert_git_objects_preserved(seed, &before_recovery, &after_recovery, "recovery");
    assert_commits_preserved(&sor, seed, &before_recovery, &recovered_mapping);

    git_ok(&sor, &["fsck", "--strict"]);
    sor_ok(&sor, &["verify"]);
}

const CRASH_SHARDS: usize = 8;

fn bridge_crash_loses_nothing_on_either_side_shard(shard: usize) {
    let cases = common::shard_indices(common::cases(100), shard, CRASH_SHARDS);
    if cases.is_empty() {
        return;
    }
    let keys = Sor::key_holder("git-crash-keys");
    common::run_parallel(
        &cases,
        |case| format!("bridge crash safety case seed {case} failed"),
        |&case| {
            run_case(case, Sor::sharing_keys("git-crash-property", &keys));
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
