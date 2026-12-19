// Feature: m3-colocated-git, Property 13: Undo reaches across the bridge
//!
//! Requirements 12.2 and 12.3. Real Git supplies the commit, ref, HEAD and
//! status oracles in a scratch colocated repository. M2's reference undo model
//! computes the file state after every undo. The reference model predates the
//! bridge, so a changed git import is represented by its undo-equivalent M2
//! shape: one non-undo, plain-target operation whose input View is the current
//! state and whose output View is the imported state. `restore` is the model's
//! public constructor with exactly that shape; the actual operation types are
//! checked separately against the signed log. Unchanged imports and exports
//! are never added to the model.

use std::collections::BTreeMap;
use std::fs;
use std::path::Path;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::thread;

use pqvcs_cli::git::mapping;
use pqvcs_cli::repo::Repo;
use pqvcs_kernel::chunk::read_file;
use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::hash::ObjectId;
use pqvcs_kernel::history::{Change, EntryKind, Tree, View};
use pqvcs_kernel::record::op_type;
use pqvcs_kernel::store::ObjectStore;

use crate::common::{checked, inspect_read_only_clean, join, Rng, Sor};
use crate::git_common::{git, init_git, isolate_git};
use crate::reference::undo_model::{FileState, OpKind, UndoModel};

const A: &str = "a.txt";
const B: &str = "dir/b.txt";
const PATHS: [&str; 2] = [A, B];
const MAIN: &str = "refs/heads/main";

fn args(args: &[&str]) -> Vec<String> {
    args.iter().map(ToString::to_string).collect()
}

fn git_ok(sor: &Sor, argv: &[&str]) -> Vec<u8> {
    checked(git(sor, argv), "git", &args(argv))
}

fn sor_ok(sor: &Sor, argv: &[&str]) {
    let mut command = sor.command(argv);
    isolate_git(&mut command, sor);
    command.env_remove("ORD_GIT");
    checked(command.output().unwrap(), "ord", &args(argv));
}

fn write_work(sor: &Sor, path: &str, bytes: &[u8]) {
    let path = sor.work().join(path);
    fs::create_dir_all(path.parent().unwrap()).unwrap();
    fs::write(path, bytes).unwrap();
}

fn remove_work(sor: &Sor, path: &str) {
    match fs::remove_file(sor.work().join(path)) {
        Ok(()) => {}
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Err(error) => panic!("remove {path}: {error}"),
    }
}

fn copy_dir(from: &Path, to: &Path) {
    fs::create_dir_all(to).unwrap();
    for entry in fs::read_dir(from).unwrap() {
        let entry = entry.unwrap();
        let target = to.join(entry.file_name());
        if entry.file_type().unwrap().is_dir() {
            copy_dir(&entry.path(), &target);
        } else {
            fs::copy(entry.path(), &target).unwrap();
        }
    }
}

fn disk_files(root: &Path) -> FileState {
    let mut out = FileState::new();
    collect_disk(root, b"", &mut out);
    out
}

fn collect_disk(dir: &Path, prefix: &[u8], out: &mut FileState) {
    for entry in fs::read_dir(dir).unwrap() {
        let entry = entry.unwrap();
        let name = entry.file_name();
        let name = name.to_str().unwrap().as_bytes();
        if prefix.is_empty() && matches!(name, b".git" | b".sor") {
            continue;
        }
        let path = join(prefix, name);
        let file_type = entry.file_type().unwrap();
        if file_type.is_dir() {
            collect_disk(&entry.path(), &path, out);
        } else if file_type.is_file() {
            out.insert(path, fs::read(entry.path()).unwrap());
        } else {
            panic!("unexpected non-file entry in the generated working copy: {entry:?}");
        }
    }
}

fn load<T: Canonical>(repo: &Repo, id: &ObjectId) -> T {
    T::decode(&repo.store().get(id).unwrap()).unwrap()
}

fn files_in_view(repo: &Repo, view_id: &ObjectId) -> FileState {
    let view: View = load(repo, view_id);
    let change: Change = load(repo, &view.working_copy);
    let mut out = FileState::new();
    flatten_tree(repo, &change.tree, b"", &mut out);
    out
}

fn flatten_tree(repo: &Repo, tree_id: &ObjectId, prefix: &[u8], out: &mut FileState) {
    let tree: Tree = load(repo, tree_id);
    for entry in tree.entries() {
        let path = join(prefix, &entry.name);
        match entry.kind {
            EntryKind::Directory => flatten_tree(repo, &entry.target, &path, out),
            EntryKind::File => {
                out.insert(path, read_file(repo.store(), &entry.target).unwrap());
            }
            other => panic!("the generated trees contain no {other:?} entries"),
        }
    }
}

fn object_inventory(root: &Path) -> BTreeMap<String, Vec<u8>> {
    let objects = root.join(".sor").join("objects");
    let mut out = BTreeMap::new();
    if objects.exists() {
        collect_objects(&objects, &objects, &mut out);
    }
    out
}

fn collect_objects(dir: &Path, root: &Path, out: &mut BTreeMap<String, Vec<u8>>) {
    for entry in fs::read_dir(dir).unwrap() {
        let entry = entry.unwrap();
        let path = entry.path();
        if entry.file_type().unwrap().is_dir() {
            collect_objects(&path, root, out);
        } else {
            let rel = path
                .strip_prefix(root)
                .unwrap()
                .to_string_lossy()
                .into_owned();
            out.insert(rel, fs::read(&path).unwrap());
        }
    }
}

fn assert_objects_preserved(before: &BTreeMap<String, Vec<u8>>, sor: &Sor, context: &str) {
    let after = object_inventory(&sor.work());
    for (path, bytes) in before {
        assert_eq!(
            after.get(path),
            Some(bytes),
            "undo removed or changed object {path} in {context}"
        );
    }
}

fn content(path: &str, variant: u8) -> Vec<u8> {
    assert!(variant != 0);
    format!("{path} variant {variant}\n").into_bytes()
}

fn variant_of(files: &FileState, path: &str) -> u8 {
    let Some(bytes) = files.get(path.as_bytes()) else {
        return 0;
    };
    if *bytes == content(path, 1) {
        1
    } else if *bytes == content(path, 2) {
        2
    } else {
        panic!("{path} left the generated variant set: {bytes:?}")
    }
}

fn set_work(sor: &Sor, path: &str, variant: u8) {
    if variant == 0 {
        remove_work(sor, path);
    } else {
        write_work(sor, path, &content(path, variant));
    }
}

fn savepoint_for(path: &str, variant: u8) -> usize {
    match (path, variant) {
        (A | B, 0) => 0,
        (A | B, 1) => 1,
        (A | B, 2) => 2,
        _ => unreachable!("unknown generated variant {path} {variant}"),
    }
}

/// The template's one empty save is save point zero. The two nonempty save
/// points are model-only constructors for imported states; every undo in
/// every action shape targets a generated Operation before this setup history.
/// One save point per present variant is enough because imports restore one
/// path at a time. Sharing the template keeps the hundred cases inside the time
/// budget without reducing the case count.
fn setup_model() -> UndoModel {
    let mut model = UndoModel::new();
    model.save();
    for variant in 1..=2 {
        for path in PATHS {
            model.write(path.as_bytes(), &content(path, variant));
        }
        model.save();
    }
    assert_eq!(model.save_point_count(), 3);
    model.restore(0, &[]);
    assert!(model.current_files().is_empty());
    assert!(model.disk().is_empty());
    model
}

fn build_template() -> Sor {
    let sor = Sor::new("git-undo-template");
    init_git(&sor, "false");
    sor_ok(&sor, &["init"]);
    sor_ok(&sor, &["save", "--allow-empty", "-m", "empty save point"]);
    assert_eq!(
        git_ok(&sor, &["symbolic-ref", "HEAD"]),
        b"refs/heads/main\n"
    );
    sor
}

fn clone_template(template: &Sor, seed: u64) -> Sor {
    let sor = Sor::new(&format!("git-undo-case-{seed:016x}"));
    copy_dir(&template.work(), &sor.work());
    copy_dir(&template.key_dir(), &sor.key_dir());
    copy_dir(&template.sign_key_dir(), &sor.sign_key_dir());
    sor
}

#[derive(Clone, Copy, Debug)]
struct PendingImport {
    path: &'static str,
    variant: u8,
}

struct CaseState {
    model: UndoModel,
    pending: Option<PendingImport>,
    rng: Rng,
}

#[derive(Clone, Copy)]
struct StepContext {
    seed: u64,
    index: usize,
}

impl StepContext {
    fn message(self) -> String {
        format!("case {:016x} step {}", self.seed, self.index)
    }

    fn context(self, command: &str) -> String {
        format!("{command} at seed {:016x} step {}", self.seed, self.index)
    }
}

fn apply_pending_import(model: &mut UndoModel, pending: &mut Option<PendingImport>) -> bool {
    let Some(pending_import) = pending.take() else {
        return false;
    };
    let save_point = savepoint_for(pending_import.path, pending_import.variant);
    let positions = model.restore(save_point, &[pending_import.path.as_bytes().to_vec()]);
    assert_eq!(
        positions.len(),
        1,
        "the import model unexpectedly added a snapshot"
    );
    assert_eq!(model.ops()[positions[0]].kind, OpKind::Restore);
    true
}

fn choose_variant(rng: &mut Rng, current: u8) -> u8 {
    let choices: Vec<u8> = (0..=2).filter(|variant| *variant != current).collect();
    choices[rng.below(choices.len())]
}

fn do_git_commit(sor: &Sor, state: &mut CaseState, step: StepContext) {
    let path = state.pending.map_or_else(
        || PATHS[state.rng.below(PATHS.len())],
        |pending_import| pending_import.path,
    );
    let current = state.pending.map_or_else(
        || variant_of(state.model.disk(), path),
        |pending_import| pending_import.variant,
    );
    let variant = choose_variant(&mut state.rng, current);
    set_work(sor, path, variant);
    git_ok(sor, &["add", "--", path]);
    let message = step.message();
    git_ok(sor, &["commit", "-q", "-m", &message]);
    match &mut state.pending {
        Some(pending_import) => {
            pending_import.variant = variant;
        }
        None => {
            state.pending = Some(PendingImport { path, variant });
        }
    }
}

fn op_types_from(sor: &Sor, position: usize) -> Vec<u64> {
    inspect_read_only_clean(sor, |_, idx| {
        idx.ops()[position..].iter().map(|op| op.op_type).collect()
    })
}

fn check_undo_target(sor: &Sor, position: usize, import_pending: bool, context: &str) -> bool {
    inspect_read_only_clean(sor, |_, idx| {
        let undo = idx.ops()[position..]
            .iter()
            .find(|op| op.op_type == op_type::UNDO)
            .expect("undo operation missing");
        let target = idx.by_id(undo.second_input.as_ref().unwrap()).unwrap();
        assert_ne!(
            target.op_type,
            op_type::GIT_EXPORT,
            "undo targeted a git export in {context}"
        );
        if import_pending {
            assert_eq!(
                target.op_type,
                op_type::GIT_IMPORT,
                "plain undo did not take the fresh git import in {context}"
            );
        }
        target.op_type == op_type::GIT_IMPORT
    })
}

#[derive(Clone, Copy)]
struct CommandOpsCheck {
    before: usize,
    import_pending: bool,
    dirty_snapshot: bool,
    command: u64,
}

fn check_command_ops(sor: &Sor, check: CommandOpsCheck, context: &str) -> bool {
    let types = op_types_from(sor, check.before);
    let mut expected = Vec::new();
    if check.import_pending {
        expected.push(op_type::GIT_IMPORT);
    }
    if check.dirty_snapshot {
        expected.push(op_type::SNAPSHOT);
    }
    expected.push(check.command);
    if check.command != op_type::UNDO {
        expected.push(op_type::GIT_EXPORT);
    }
    let undo_without_noop_export = check.command == op_type::UNDO && types == expected;
    if check.command == op_type::UNDO {
        expected.push(op_type::GIT_EXPORT);
    }
    assert!(
        types == expected || undo_without_noop_export,
        "wrong operation sequence in {context}: {types:?}"
    );
    check.command == op_type::UNDO
        && check_undo_target(sor, check.before, check.import_pending, context)
}

struct GitOracle {
    refs: BTreeMap<String, String>,
    head: HeadOracle,
    files: FileState,
    parent_files: FileState,
}

enum HeadOracle {
    AttachedMain(String),
    Detached(String),
    Unborn,
}

fn oracle_data(sor: &Sor) -> GitOracle {
    inspect_read_only_clean(sor, |repo, idx| {
        let view: View = load(repo, idx.current_view().unwrap());
        let working: Change = load(repo, &view.working_copy);
        let mapping = mapping::load(repo, idx).unwrap();
        let mut refs = BTreeMap::new();
        for (branch, revision) in view.branches() {
            assert_eq!(branch, b"main", "the generated history has one branch");
            let id = mapping
                .git_for_revision(revision)
                .unwrap_or_else(|| panic!("revision {revision:?} has no Git commit"));
            refs.insert(MAIN.to_owned(), hex::encode(id.bytes()));
        }
        let parent_git = working
            .parents
            .first()
            .map(|parent| {
                mapping
                    .git_for_revision(parent)
                    .unwrap_or_else(|| panic!("working parent {parent:?} has no Git commit"))
            })
            .map(|id| hex::encode(id.bytes()));
        let head = match parent_git {
            None => HeadOracle::Unborn,
            Some(parent) if refs.get(MAIN) == Some(&parent) => HeadOracle::AttachedMain(parent),
            Some(parent) => HeadOracle::Detached(parent),
        };
        let mut files = FileState::new();
        flatten_tree(repo, &working.tree, b"", &mut files);
        let mut parent_files = FileState::new();
        if let Some(parent) = working.parents.first() {
            let parent_change: Change = load(repo, parent);
            flatten_tree(repo, &parent_change.tree, b"", &mut parent_files);
        }
        GitOracle {
            refs,
            head,
            files,
            parent_files,
        }
    })
}

fn actual_refs(sor: &Sor) -> BTreeMap<String, String> {
    let output = git_ok(sor, &["for-each-ref", "--format=%(refname) %(objectname)"]);
    std::str::from_utf8(&output)
        .unwrap()
        .lines()
        .map(|line| {
            let (name, id) = line.split_once(' ').unwrap();
            (name.to_owned(), id.to_owned())
        })
        .collect()
}

fn git_head(sor: &Sor) -> Option<String> {
    let output = git(sor, ["rev-parse", "--verify", "--quiet", "HEAD"]);
    if output.status.success() {
        Some(String::from_utf8_lossy(&output.stdout).trim().to_owned())
    } else {
        assert_eq!(output.status.code(), Some(1), "git rev-parse: {output:?}");
        None
    }
}

fn check_git_oracle(sor: &Sor, context: &str) {
    let oracle = oracle_data(sor);
    assert_eq!(
        actual_refs(sor),
        oracle.refs,
        "managed refs do not equal the export of the View in {context}"
    );
    check_head_oracle(sor, &oracle.head, context);
    check_head_tree_oracle(sor, &oracle, context);
    check_git_status_oracle(sor, &oracle, context);
}

fn check_head_oracle(sor: &Sor, head: &HeadOracle, context: &str) {
    match head {
        HeadOracle::AttachedMain(id) => {
            assert_eq!(
                git_ok(sor, &["symbolic-ref", "HEAD"]),
                b"refs/heads/main\n",
                "HEAD is not attached to main in {context}"
            );
            assert_eq!(
                git_head(sor).as_deref(),
                Some(id.as_str()),
                "HEAD commit mismatch in {context}"
            );
        }
        HeadOracle::Detached(id) => {
            assert_eq!(
                git_head(sor).as_deref(),
                Some(id.as_str()),
                "detached HEAD commit mismatch in {context}"
            );
        }
        HeadOracle::Unborn => {
            assert_eq!(git_head(sor), None, "HEAD should be unborn in {context}");
            assert_eq!(
                git_ok(sor, &["symbolic-ref", "HEAD"]),
                b"refs/heads/main\n",
                "unborn HEAD is not main in {context}"
            );
        }
    }
}

fn check_head_tree_oracle(sor: &Sor, oracle: &GitOracle, context: &str) {
    if git_head(sor).is_some() {
        let listing = git_ok(sor, &["ls-tree", "-r", "--name-only", "-z", "HEAD"]);
        let actual: Vec<Vec<u8>> = listing
            .split(|byte| *byte == 0)
            .filter(|path| !path.is_empty())
            .map(<[u8]>::to_vec)
            .collect();
        let expected: Vec<Vec<u8>> = oracle.parent_files.keys().cloned().collect();
        assert_eq!(actual, expected, "HEAD tree paths mismatch in {context}");
    }
}

fn tracked_status_entries(oracle: &GitOracle) -> Vec<String> {
    oracle
        .parent_files
        .iter()
        .filter_map(|(path, parent_bytes)| {
            let path = std::str::from_utf8(path).unwrap();
            match oracle.files.get(path.as_bytes()) {
                None => Some(format!(" D {path}")),
                Some(bytes) if bytes != parent_bytes => Some(format!(" M {path}")),
                Some(_) => None,
            }
        })
        .collect()
}

fn untracked_status_entries(oracle: &GitOracle) -> Vec<String> {
    oracle
        .files
        .keys()
        .filter(|path| !oracle.parent_files.contains_key(*path))
        .map(|path| format!("?? {}", std::str::from_utf8(path).unwrap()))
        .collect()
}

fn check_git_status_oracle(sor: &Sor, oracle: &GitOracle, context: &str) {
    let status = git_ok(
        sor,
        &[
            "status",
            "--porcelain=v1",
            "-z",
            "--untracked-files=all",
            "--no-renames",
        ],
    );
    let mut actual: Vec<String> = std::str::from_utf8(&status)
        .unwrap()
        .split_terminator('\0')
        .map(str::to_owned)
        .collect();
    actual.sort_unstable();
    let mut expected = tracked_status_entries(oracle);
    expected.extend(untracked_status_entries(oracle));
    expected.sort_unstable();
    assert_eq!(
        actual, expected,
        "Git status does not describe the View's working copy in {context}"
    );
}

fn check_model_state(sor: &Sor, model: &UndoModel, context: &str) {
    inspect_read_only_clean(sor, |repo, idx| {
        assert_eq!(
            disk_files(&sor.work()),
            *model.disk(),
            "working copy mismatch in {context}"
        );
        assert_eq!(
            files_in_view(repo, idx.current_view().unwrap()),
            *model.current_files(),
            "current View tree mismatch in {context}"
        );
    });
}

fn do_save(sor: &Sor, state: &mut CaseState, step: StepContext, dirty: bool) {
    let before = inspect_read_only_clean(sor, |_, idx| idx.ops().len());
    let imported = apply_pending_import(&mut state.model, &mut state.pending);
    if dirty {
        let path = PATHS[state.rng.below(PATHS.len())];
        let current = variant_of(state.model.disk(), path);
        let variant = choose_variant(&mut state.rng, current);
        set_work(sor, path, variant);
        if variant == 0 {
            state.model.remove(path.as_bytes());
        } else {
            state.model.write(path.as_bytes(), &content(path, variant));
        }
    }
    state.model.save();
    let message = step.message();
    sor_ok(sor, &["save", "--allow-empty", "-m", &message]);
    let context = step.context("save");
    assert!(
        !check_command_ops(
            sor,
            CommandOpsCheck {
                before,
                import_pending: imported,
                dirty_snapshot: dirty,
                command: op_type::SAVE,
            },
            &context,
        ),
        "a save was reported as an import-targeting undo"
    );
    check_model_state(sor, &state.model, &context);
}

fn do_undo(sor: &Sor, state: &mut CaseState, step: StepContext) -> bool {
    let before = inspect_read_only_clean(sor, |_, idx| idx.ops().len());
    let imported = apply_pending_import(&mut state.model, &mut state.pending);
    let positions = state.model.undo_plain();
    assert_eq!(
        state.model.ops()[*positions.last().unwrap()].kind,
        OpKind::Undo,
        "the model produced no undo Operation"
    );
    let objects = object_inventory(&sor.work());
    let old_head = git_head(sor);
    sor_ok(sor, &["undo"]);
    let context = step.context("undo");
    let import_undone = check_command_ops(
        sor,
        CommandOpsCheck {
            before,
            import_pending: imported,
            dirty_snapshot: false,
            command: op_type::UNDO,
        },
        &context,
    );
    assert_objects_preserved(&objects, sor, &context);
    if let Some(old_head) = old_head {
        let exists = git(sor, ["cat-file", "-e", old_head.as_str()]);
        assert!(
            exists.status.success(),
            "undone Git commit {old_head} is missing in {context}: {exists:?}"
        );
    }
    check_model_state(sor, &state.model, &context);
    check_git_oracle(sor, &context);
    import_undone
}

#[derive(Clone, Copy, Debug)]
enum Action {
    GitCommit,
    Save,
    DirtySave,
    Undo,
}

fn run_case(seed: u64, template: &Sor) -> bool {
    let sor = clone_template(template, seed);
    let mut state = CaseState {
        model: setup_model(),
        pending: None,
        rng: Rng::new(seed),
    };
    let mut undo_count = 0usize;
    let mut import_undo_count = 0usize;
    check_model_state(&sor, &state.model, "cloned template");

    let actions: &[Action] = match seed % 20 {
        16 => &[Action::GitCommit, Action::GitCommit, Action::Undo],
        17 => &[Action::GitCommit, Action::Save, Action::Undo, Action::Undo],
        18 => &[Action::GitCommit, Action::Save, Action::Undo],
        19 => &[Action::GitCommit, Action::DirtySave, Action::Undo],
        _ => &[Action::GitCommit, Action::Undo],
    };
    for (index, action) in actions.iter().copied().enumerate() {
        let step = StepContext { seed, index };
        match action {
            Action::GitCommit => do_git_commit(&sor, &mut state, step),
            Action::Save => do_save(&sor, &mut state, step, false),
            Action::DirtySave => do_save(&sor, &mut state, step, true),
            Action::Undo => {
                undo_count += 1;
                import_undo_count += usize::from(do_undo(&sor, &mut state, step));
            }
        }
    }
    assert!(undo_count > 0, "case {seed:016x} never ran undo");
    import_undo_count > 0
}

fn undo_reaches_across_the_bridge_shard(shard: usize) {
    let cases = crate::common::shard_indices(cases(), shard, 8);
    if cases.is_empty() {
        return;
    }
    let template = build_template();
    let import_undo_cases = AtomicUsize::new(0);
    let worker_count = crate::common::workers().min(cases.len());
    thread::scope(|scope| {
        let mut workers = Vec::new();
        for worker in 0..worker_count {
            let template = &template;
            let import_undo_cases = &import_undo_cases;
            let cases = &cases;
            workers.push(scope.spawn(move || {
                for &seed in cases.iter().skip(worker).step_by(worker_count) {
                    if run_case(seed, template) {
                        import_undo_cases.fetch_add(1, Ordering::Relaxed);
                    }
                }
            }));
        }
        for worker in workers {
            worker.join().unwrap();
        }
    });
    assert!(
        import_undo_cases.load(Ordering::Relaxed) > 0,
        "the generated cases never undid a fresh git import"
    );
}

// Feature: m3-colocated-git, Property 13: Undo reaches across the bridge
#[test]
fn undo_reaches_across_the_bridge_shard_0() {
    undo_reaches_across_the_bridge_shard(0);
}

#[test]
fn undo_reaches_across_the_bridge_shard_1() {
    undo_reaches_across_the_bridge_shard(1);
}

#[test]
fn undo_reaches_across_the_bridge_shard_2() {
    undo_reaches_across_the_bridge_shard(2);
}

#[test]
fn undo_reaches_across_the_bridge_shard_3() {
    undo_reaches_across_the_bridge_shard(3);
}

#[test]
fn undo_reaches_across_the_bridge_shard_4() {
    undo_reaches_across_the_bridge_shard(4);
}

#[test]
fn undo_reaches_across_the_bridge_shard_5() {
    undo_reaches_across_the_bridge_shard(5);
}

#[test]
fn undo_reaches_across_the_bridge_shard_6() {
    undo_reaches_across_the_bridge_shard(6);
}

#[test]
fn undo_reaches_across_the_bridge_shard_7() {
    undo_reaches_across_the_bridge_shard(7);
}

/// 100 cases, or fewer under `PROPTEST_CASES` (see `common::cases`).
fn cases() -> u32 {
    crate::common::cases(100)
}
