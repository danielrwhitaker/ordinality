// Feature: m3-colocated-git, Property 14: Agent runs cover Git commits
//! Property 14: Agent runs cover Git commits.
//!
//! Requirements 12.4 and 12.5. A small colocated repository is copied for
//! every seeded case; the real `ord agent` wrapper runs this test binary as
//! its child, the child makes real Git commits (with a real `ord status` in
//! half of the cases), and the outer test checks both the signed import
//! Operations and the undo-by-run result against M2's reference model.

use std::collections::BTreeSet;
use std::fs;
use std::path::Path;
use std::process::{Command, Output};
use std::sync::LazyLock;

use pqvcs_cli::ops::IndexedOp;
use pqvcs_cli::repo::Repo;
use pqvcs_kernel::chunk::read_file;
use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::git::{GitCommitRecord, GitSyncRecord};
use pqvcs_kernel::hash::ObjectId;
use pqvcs_kernel::history::{
    Change, Conflict as KernelConflict, ConflictOrigin, ConflictSide, EntryKind, Tree, View,
};
use pqvcs_kernel::record::{op_type, LocalOperationRecord, Payload};
use pqvcs_kernel::store::ObjectStore;

use crate::common::{binary, checked, inspect_read_only_clean, join, Rng, Sor};
use crate::git_common::{git, init_git, isolate_git};
use crate::reference::undo_run_model::{
    Conflict as ModelConflict, FileState, OpKind, ResultTree, Side, UndoRunModel,
};

const SHARED: &str = "shared.txt";
const REVERT: &str = "revert.txt";
const REMOVE: &str = "remove.txt";
const RESET: &str = "nested/reset.txt";
const DEVICE: &str = "device.txt";
const ADDED: &str = "added.txt";
const LATER: &str = "later.txt";
const PATHS: &[&str] = &[SHARED, REVERT, REMOVE, RESET, DEVICE, ADDED];

fn base_files() -> FileState {
    [
        (SHARED, "base shared\n"),
        (REVERT, "base revert\n"),
        (REMOVE, "base remove\n"),
        (RESET, "base nested reset\n"),
        (DEVICE, "base device\n"),
    ]
    .into_iter()
    .map(|(path, bytes)| (path.as_bytes().to_vec(), bytes.as_bytes().to_vec()))
    .collect()
}

#[derive(Debug, Clone)]
enum Edit {
    Write { path: &'static str, bytes: Vec<u8> },
    Remove { path: &'static str },
}

#[derive(Debug, Clone)]
struct CommitPlan {
    edits: Vec<Edit>,
    needs_add: bool,
    sor_after: bool,
}

#[derive(Debug)]
struct Scenario {
    before: FileState,
    commits: Vec<CommitPlan>,
    record_states: Vec<FileState>,
    after: FileState,
    later: FileState,
}

fn generated_bytes(rng: &mut Rng, case: u64, phase: usize, path: &str) -> Vec<u8> {
    let mut bytes =
        format!("case {case} phase {phase} {path} {:016x}", rng.next_u64()).into_bytes();
    if rng.chance(1, 2) {
        bytes.push(b'\n');
    }
    bytes
}

fn apply_edit(state: &mut FileState, edit: &Edit) {
    match edit {
        Edit::Write { path, bytes } => {
            state.insert(path.as_bytes().to_vec(), bytes.clone());
        }
        Edit::Remove { path } => {
            state.remove(path.as_bytes());
        }
    }
}

fn mutate(
    state: &FileState,
    rng: &mut Rng,
    case: u64,
    phase: usize,
    required: &'static str,
) -> Vec<Edit> {
    let count = rng.range(2, 3);
    let mut chosen = BTreeSet::new();
    let mut edits = Vec::new();
    for index in 0..count {
        let mut path = if index == 0 {
            required
        } else {
            *rng.pick(PATHS)
        };
        if chosen.contains(path) {
            path = *PATHS
                .iter()
                .find(|candidate| !chosen.contains(*candidate))
                .unwrap();
        }
        chosen.insert(path);
        let path_bytes = path.as_bytes();
        let remove = state.contains_key(path_bytes) && rng.chance(1, 5);
        if remove {
            edits.push(Edit::Remove { path });
        } else {
            edits.push(Edit::Write {
                path,
                bytes: generated_bytes(rng, case, phase, path),
            });
        }
    }
    edits
}

impl Scenario {
    fn generate(case: u64) -> Self {
        let mut rng = Rng::new(case);
        let before = base_files();
        let mut state = before.clone();
        let mut tracked = BTreeSet::from([SHARED, REVERT, REMOVE, RESET, DEVICE]);
        let commit_count = if matches!(case % 8, 1 | 7) { 2 } else { 1 };
        let required = match case % 4 {
            1 => REVERT,
            2 => SHARED,
            3 => REMOVE,
            _ => REVERT,
        };
        let mut commits = Vec::new();
        let mut record_states = Vec::new();
        for phase in 0..commit_count {
            let edits = mutate(&state, &mut rng, case, phase, required);
            let needs_add = edits
                .iter()
                .any(|edit| matches!(edit, Edit::Write { path, .. } if !tracked.contains(path)));
            for edit in &edits {
                apply_edit(&mut state, edit);
                match edit {
                    Edit::Write { path, .. } => {
                        tracked.insert(path);
                    }
                    Edit::Remove { path } => {
                        tracked.remove(path);
                    }
                }
            }
            let sor_after = phase == 0 && case % 8 == 1;
            commits.push(CommitPlan {
                edits,
                needs_add,
                sor_after,
            });
            record_states.push(state.clone());
        }
        let after = state;

        let mut later = after.clone();
        match case % 4 {
            1 => {
                later.insert(
                    REVERT.as_bytes().to_vec(),
                    before[REVERT.as_bytes()].clone(),
                );
            }
            2 => {
                later.insert(
                    SHARED.as_bytes().to_vec(),
                    generated_bytes(&mut rng, case, 90, SHARED),
                );
            }
            3 => {
                later.remove(REMOVE.as_bytes());
            }
            _ => {
                later.insert(
                    DEVICE.as_bytes().to_vec(),
                    generated_bytes(&mut rng, case, 91, DEVICE),
                );
            }
        }
        later.insert(
            LATER.as_bytes().to_vec(),
            generated_bytes(&mut rng, case, 92, LATER),
        );

        Self {
            before,
            commits,
            record_states,
            after,
            later,
        }
    }
}

#[derive(Debug)]
enum PlanStep {
    Write { path: String, bytes: Vec<u8> },
    Remove { path: String },
    Commit { message: String, needs_add: bool },
    SorStatus,
}

fn plan_steps(case: u64, scenario: &Scenario) -> Vec<PlanStep> {
    let mut out = Vec::new();
    for (phase, commit) in scenario.commits.iter().enumerate() {
        for edit in &commit.edits {
            match edit {
                Edit::Write { path, bytes } => out.push(PlanStep::Write {
                    path: (*path).to_owned(),
                    bytes: bytes.clone(),
                }),
                Edit::Remove { path } => out.push(PlanStep::Remove {
                    path: (*path).to_owned(),
                }),
            }
        }
        out.push(PlanStep::Commit {
            message: format!("case {case} commit {phase}"),
            needs_add: commit.needs_add,
        });
        if commit.sor_after {
            out.push(PlanStep::SorStatus);
        }
    }
    out
}

fn write_plan(path: &Path, steps: &[PlanStep]) {
    let mut text = String::new();
    for step in steps {
        match step {
            PlanStep::Write { path, bytes } => {
                text.push_str("W ");
                text.push_str(&hex::encode(path.as_bytes()));
                text.push(' ');
                text.push_str(&hex::encode(bytes));
                text.push('\n');
            }
            PlanStep::Remove { path } => {
                text.push_str("R ");
                text.push_str(&hex::encode(path.as_bytes()));
                text.push('\n');
            }
            PlanStep::Commit { message, needs_add } => {
                text.push_str(if *needs_add { "A " } else { "C " });
                text.push_str(&hex::encode(message.as_bytes()));
                text.push('\n');
            }
            PlanStep::SorStatus => text.push_str("S\n"),
        }
    }
    fs::write(path, text).unwrap();
}

fn decode_hex(text: &str) -> Vec<u8> {
    hex::decode(text).unwrap()
}

fn decode_text(text: &str) -> String {
    String::from_utf8(decode_hex(text)).unwrap()
}

fn run_child_git(work: &Path, args: &[&str]) -> Vec<u8> {
    let output = Command::new("git")
        .current_dir(work)
        .args(args)
        .output()
        .unwrap();
    checked(output, "git", args)
}

fn write_work_path(work: &Path, path: &str, bytes: &[u8]) {
    let path = work.join(path);
    fs::create_dir_all(path.parent().unwrap()).unwrap();
    fs::write(path, bytes).unwrap();
}

fn remove_work_path(work: &Path, path: &str) {
    let path = work.join(path);
    fs::remove_file(&path).unwrap();
    for parent in path.ancestors().skip(1) {
        if parent == work {
            break;
        }
        if fs::remove_dir(parent).is_err() {
            break;
        }
    }
}

/// The child work expected of an agent: edit files, commit them with real
/// Git, and optionally run one real `ord status` under the agent environment.
/// It is ignored in the outer run; `ord agent` invokes it through this test
/// binary with `--ignored`.
#[test]
#[ignore]
fn child_helper() {
    let Ok(plan) = std::env::var("ORD_PROP14_PLAN") else {
        return;
    };
    let work = std::env::current_dir().unwrap();
    for (line_number, line) in fs::read_to_string(plan).unwrap().lines().enumerate() {
        let mut fields = line.split(' ');
        let Some(kind) = fields.next() else {
            continue;
        };
        match kind {
            "W" => {
                let path = decode_text(fields.next().unwrap());
                let bytes = decode_hex(fields.next().unwrap());
                write_work_path(&work, &path, &bytes);
            }
            "R" => {
                let path = decode_text(fields.next().unwrap());
                remove_work_path(&work, &path);
            }
            "A" | "C" => {
                let message = decode_text(fields.next().unwrap());
                if kind == "A" {
                    run_child_git(&work, &["add", "-A", "--", "."]);
                }
                let args = if kind == "A" {
                    vec!["commit", "--quiet", "-m", message.as_str()]
                } else {
                    vec!["commit", "-a", "--quiet", "-m", message.as_str()]
                };
                run_child_git(&work, &args);
            }
            "S" => {
                let output = Command::new(binary())
                    .current_dir(&work)
                    .args(["status"])
                    .output()
                    .unwrap();
                checked(output, "ord", &["status"]);
            }
            other => panic!("unknown plan step {other} at line {}", line_number + 1),
        }
    }
}

fn run_ok(out: Output, command: &str) {
    assert_eq!(
        out.status.code(),
        Some(0),
        "{command} failed\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
}

fn sor_command(sor: &Sor, args: impl IntoIterator<Item = impl AsRef<std::ffi::OsStr>>) -> Command {
    let mut command = sor.command(args);
    isolate_git(&mut command, sor);
    command.env_remove("ORD_GIT");
    command
}

fn run_sor_ok(sor: &Sor, args: &[&str], context: &str) {
    run_ok(sor_command(sor, args).output().unwrap(), context);
}

fn git_ok(sor: &Sor, args: &[&str]) -> Vec<u8> {
    checked(git(sor, args), "git", args)
}

fn write_work(sor: &Sor, path: &str, bytes: &[u8]) {
    write_work_path(&sor.work(), path, bytes);
}

struct Template {
    sor: Sor,
    base_head: String,
}

fn build_template() -> Template {
    let sor = Sor::new("prop-git-agent-template");
    init_git(&sor, "false");
    git_ok(&sor, &["symbolic-ref", "HEAD", "refs/heads/main"]);
    run_sor_ok(&sor, &["init"], "ord init");
    for (path, bytes) in base_files() {
        write_work(&sor, std::str::from_utf8(&path).unwrap(), &bytes);
    }
    run_sor_ok(&sor, &["save", "-m", "property 14 base"], "ord save base");
    let head = git_ok(&sor, &["rev-parse", "--verify", "HEAD"]);
    let base_head = String::from_utf8(head).unwrap().trim().to_owned();
    assert_eq!(base_head.len(), 40);
    Template { sor, base_head }
}

fn template() -> &'static Template {
    static TEMPLATE: LazyLock<Template> = LazyLock::new(build_template);
    &TEMPLATE
}

fn copy_contents(source: &Path, target: &Path) {
    for entry in fs::read_dir(source).unwrap() {
        let entry = entry.unwrap();
        let source_path = entry.path();
        let target_path = target.join(entry.file_name());
        let file_type = entry.file_type().unwrap();
        if file_type.is_dir() {
            fs::create_dir_all(&target_path).unwrap();
            copy_contents(&source_path, &target_path);
        } else if file_type.is_file() {
            fs::copy(&source_path, &target_path).unwrap();
        } else {
            panic!("unexpected non-file template entry: {source_path:?}");
        }
    }
}

#[cfg(unix)]
fn make_private_key_copy(dir: &Path) {
    use std::os::unix::fs::PermissionsExt;
    fs::set_permissions(dir, fs::Permissions::from_mode(0o700)).unwrap();
    for entry in fs::read_dir(dir).unwrap() {
        let entry = entry.unwrap();
        if entry.file_type().unwrap().is_file() {
            fs::set_permissions(entry.path(), fs::Permissions::from_mode(0o600)).unwrap();
        }
    }
}

#[cfg(not(unix))]
fn make_private_key_copy(_dir: &Path) {}

fn copy_template(template: &Template, sor: &Sor) {
    copy_contents(&template.sor.work(), &sor.work());
    copy_contents(&template.sor.key_dir(), &sor.key_dir());
    copy_contents(&template.sor.sign_key_dir(), &sor.sign_key_dir());
    make_private_key_copy(&sor.key_dir());
    make_private_key_copy(&sor.sign_key_dir());
}

fn agent_command(sor: &Sor, plan: &Path) -> Command {
    let helper = std::env::current_exe().unwrap();
    let mut args: Vec<std::ffi::OsString> = ["agent", "--name", "prop14", "--hours", "1", "--"]
        .into_iter()
        .map(std::ffi::OsString::from)
        .collect();
    args.push(helper.into_os_string());
    for arg in [
        "prop_git_agent::child_helper",
        "--exact",
        "--ignored",
        "--nocapture",
    ] {
        args.push(std::ffi::OsString::from(arg));
    }
    let mut command = sor_command(sor, args);
    command.env("ORD_PROP14_PLAN", plan);
    command
}

fn disk_files(root: &Path) -> FileState {
    let mut out = FileState::new();
    collect_disk(root, b"", &mut out);
    out
}

fn collect_disk(dir: &Path, prefix: &[u8], out: &mut FileState) {
    for entry in fs::read_dir(dir).unwrap() {
        let entry = entry.unwrap();
        let os_name = entry.file_name();
        let name = os_name.to_str().unwrap().as_bytes();
        if prefix.is_empty() && (name == b".sor" || name == b".git") {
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

fn edit_work(sor: &Sor, before: &FileState, after: &FileState) {
    for path in before.keys().filter(|path| !after.contains_key(*path)) {
        remove_work_path(&sor.work(), std::str::from_utf8(path).unwrap());
    }
    for (path, bytes) in after {
        if before.get(path) != Some(bytes) {
            write_work(sor, std::str::from_utf8(path).unwrap(), bytes);
        }
    }
}

fn load<T: Canonical>(repo: &Repo, id: &ObjectId) -> T {
    T::decode(&repo.store().get(id).unwrap()).unwrap()
}

fn load_view(repo: &Repo, id: &ObjectId) -> View {
    load(repo, id)
}

fn load_change(repo: &Repo, id: &ObjectId) -> Change {
    load(repo, id)
}

fn tree_in_view(repo: &Repo, view_id: &ObjectId) -> ResultTree {
    let view = load_view(repo, view_id);
    let change = load_change(repo, &view.working_copy);
    let mut out = ResultTree::default();
    flatten_tree(repo, &change.tree, b"", &mut out);
    out
}

fn flatten_tree(repo: &Repo, tree_id: &ObjectId, prefix: &[u8], out: &mut ResultTree) {
    let tree = Tree::decode(&repo.store().get(tree_id).unwrap()).unwrap();
    assert!(prefix.is_empty() || !tree.entries().is_empty());
    for entry in tree.entries() {
        let path = join(prefix, &entry.name);
        match entry.kind {
            EntryKind::Directory => flatten_tree(repo, &entry.target, &path, out),
            EntryKind::File => {
                out.files
                    .insert(path, read_file(repo.store(), &entry.target).unwrap());
            }
            EntryKind::Conflict => {
                let conflict =
                    KernelConflict::decode(&repo.store().get(&entry.target).unwrap()).unwrap();
                assert_eq!(conflict.origin, ConflictOrigin::UndoRun);
                out.conflicts.insert(
                    path,
                    ModelConflict {
                        base: read_side(repo, &conflict.base),
                        current: read_side(repo, &conflict.current),
                        other: read_side(repo, &conflict.other),
                    },
                );
            }
            other => panic!("the generated trees contain no {other:?} entries"),
        }
    }
}

fn read_side(repo: &Repo, side: &ConflictSide) -> Option<Side> {
    match (side.kind, &side.target) {
        (None, None) => None,
        (Some(EntryKind::File), Some(target)) => {
            Some(Side::File(read_file(repo.store(), target).unwrap()))
        }
        (Some(EntryKind::Directory), Some(target)) => {
            let mut subtree = ResultTree::default();
            flatten_tree(repo, target, b"", &mut subtree);
            assert!(subtree.conflicts.is_empty());
            assert!(!subtree.files.is_empty());
            Some(Side::Directory(subtree.files))
        }
        _ => panic!("unexpected conflict side: {side:?}"),
    }
}

fn indexed_ops(sor: &Sor) -> Vec<IndexedOp> {
    inspect_read_only_clean(sor, |_, idx| idx.ops().to_vec())
}

fn git_head_id(sor: &Sor) -> String {
    let git_dir = sor.work().join(".git");
    let head = fs::read_to_string(git_dir.join("HEAD")).unwrap();
    let reference = head.trim().strip_prefix("ref: ").unwrap();
    let reference_path = git_dir.join(reference);
    if reference_path.exists() {
        return fs::read_to_string(reference_path)
            .unwrap()
            .trim()
            .to_owned();
    }
    fs::read_to_string(git_dir.join("packed-refs"))
        .unwrap()
        .lines()
        .find_map(|line| {
            let (id, name) = line.split_once(' ')?;
            (name == reference).then(|| id.to_owned())
        })
        .unwrap()
}

fn validate_agent_imports(sor: &Sor, base_head: &str, head_id: &str, expected_messages: &[String]) {
    inspect_read_only_clean(sor, |repo, idx| {
        let start = idx
            .ops()
            .iter()
            .find(|op| op.op_type == op_type::RUN_START)
            .unwrap();
        let end = idx
            .ops()
            .iter()
            .find(|op| op.position > start.position && op.op_type == op_type::RUN_END)
            .unwrap();
        let run = start.run.as_deref().unwrap();
        let agent_key = start.signer;
        assert_eq!(end.run.as_deref(), Some(run));
        assert_eq!(end.signer, agent_key);
        let imports: Vec<&IndexedOp> = idx
            .ops()
            .iter()
            .filter(|op| {
                op.position >= start.position
                    && op.position <= end.position
                    && op.op_type == op_type::GIT_IMPORT
            })
            .collect();
        assert!(!imports.is_empty(), "the run recorded no Git import");
        let sync_ids: Vec<ObjectId> = idx
            .records()
            .iter()
            .filter_map(|stored| {
                let payload = Payload::<LocalOperationRecord>::decode(&stored.payload).ok()?;
                (payload.record.operation_type == op_type::GIT_IMPORT)
                    .then(|| payload.record.outputs[1].clone())
            })
            .collect();
        assert_eq!(sync_ids.len(), imports.len());
        let mut recorded = Vec::new();
        for (import, sync_id) in imports.into_iter().zip(&sync_ids) {
            assert_eq!(import.signer, agent_key, "git import not agent-signed");
            assert_eq!(import.run.as_deref(), Some(run));
            let sync: GitSyncRecord = load(repo, sync_id);
            assert_eq!(import.created.len(), sync.commits.len());
            assert!(!sync.commits.is_empty());
            for commit_object in &sync.commits {
                let commit: GitCommitRecord = load(repo, commit_object);
                let body = String::from_utf8(commit.body).unwrap();
                recorded.push((hex::encode(commit.id.bytes()), body));
            }
        }
        assert_eq!(recorded.len(), expected_messages.len());
        let mut previous = base_head.to_owned();
        for ((id, body), expected_message) in recorded.iter().zip(expected_messages) {
            assert!(
                body.contains(&format!("parent {previous}\n")),
                "imported commit {id} does not have parent {previous}"
            );
            let expected_body = format!("{expected_message}\n");
            assert_eq!(
                body.split_once("\n\n").map(|(_, message)| message),
                Some(expected_body.as_str()),
                "imported commit {id} has the wrong message"
            );
            previous = id.clone();
        }
        assert_eq!(previous, head_id, "imported commits do not reach HEAD");
    });
}

fn only_run_hex(sor: &Sor) -> String {
    let runs = sor.work().join(".sor").join("runs");
    let names: Vec<String> = fs::read_dir(&runs)
        .unwrap()
        .map(|entry| {
            let entry = entry.unwrap();
            assert!(entry.file_type().unwrap().is_dir());
            entry.file_name().to_str().unwrap().to_owned()
        })
        .collect();
    assert_eq!(names.len(), 1, "expected exactly one run directory");
    names[0].clone()
}

fn validate_undo(sor: &Sor, start: &IndexedOp, expected: &ResultTree) {
    inspect_read_only_clean(sor, |repo, idx| {
        let undo: Vec<&IndexedOp> = idx
            .ops()
            .iter()
            .filter(|op| op.op_type == op_type::UNDO_RUN)
            .collect();
        assert_eq!(undo.len(), 1);
        assert_eq!(undo[0].second_input.as_ref(), Some(&start.op_id));
        assert_ne!(undo[0].signer, start.signer);
        assert_eq!(
            &tree_in_view(repo, idx.current_view().unwrap()),
            expected,
            "undo output View tree and conflict sides"
        );
    });
}

fn run_case(case: u64, template: &Template) {
    let scenario = Scenario::generate(case);
    let sor = Sor::new(&format!("prop-git-agent-{case}"));
    copy_template(template, &sor);
    let steps = plan_steps(case, &scenario);
    let plan = sor.dir().join("prop14-plan");
    write_plan(&plan, &steps);

    let out = agent_command(&sor, &plan).output().unwrap();
    run_ok(out, "ord agent with Git commits");
    assert_eq!(
        disk_files(&sor.work()),
        scenario.after,
        "working copy after agent run"
    );
    inspect_read_only_clean(&sor, |repo, idx| {
        assert_eq!(
            tree_in_view(repo, idx.current_view().unwrap()).files,
            scenario.after,
            "current View after agent run"
        );
    });

    let expected_messages: Vec<String> = scenario
        .commits
        .iter()
        .enumerate()
        .map(|(phase, _)| format!("case {case} commit {phase}"))
        .collect();
    let head_id = git_head_id(&sor);
    validate_agent_imports(&sor, &template.base_head, &head_id, &expected_messages);

    let mut model = UndoRunModel::new(&scenario.before);
    for state in &scenario.record_states {
        model.record(OpKind::Agent, state);
    }
    edit_work(&sor, &scenario.after, &scenario.later);
    assert_eq!(
        disk_files(&sor.work()),
        scenario.later,
        "later device edits"
    );
    let expected = model.undo(&scenario.later);
    let start = indexed_ops(&sor)
        .into_iter()
        .find(|op| op.op_type == op_type::RUN_START)
        .unwrap();
    let run_hex = only_run_hex(&sor);
    run_sor_ok(
        &sor,
        &["undo", "--run", &run_hex, "--yes"],
        "ord undo --run",
    );
    assert_eq!(
        disk_files(&sor.work()),
        expected.disk(),
        "undo --run checkout"
    );
    validate_undo(&sor, &start, &expected);
}

fn panic_message(payload: &(dyn std::any::Any + Send)) -> String {
    if let Some(message) = payload.downcast_ref::<&str>() {
        (*message).to_string()
    } else if let Some(message) = payload.downcast_ref::<String>() {
        message.clone()
    } else {
        "unknown panic".to_string()
    }
}

fn agent_runs_cover_git_commits_shard(shard: usize) {
    let cases = crate::common::shard_indices(crate::common::cases(100), shard, 8);
    if cases.is_empty() {
        return;
    }
    let template_ref = template();
    let next = std::sync::atomic::AtomicUsize::new(0);
    let failures = std::sync::Mutex::new(Vec::new());
    let worker_count = crate::common::workers().min(cases.len());
    std::thread::scope(|scope| {
        for _ in 0..worker_count {
            scope.spawn(|| loop {
                let index = next.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                let Some(&case) = cases.get(index) else {
                    break;
                };
                let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                    run_case(case, template_ref)
                }));
                if let Err(payload) = result {
                    failures
                        .lock()
                        .unwrap_or_else(|e| e.into_inner())
                        .push((case, panic_message(payload.as_ref())));
                }
            });
        }
    });
    let mut failures = failures.into_inner().unwrap_or_else(|e| e.into_inner());
    failures.sort_by_key(|(case, _)| *case);
    if let Some((case, message)) = failures.into_iter().next() {
        panic!("agent Git property case seed {case} failed: {message}");
    }
}

// Feature: m3-colocated-git, Property 14: Agent runs cover Git commits
#[test]
fn agent_runs_cover_git_commits_shard_0() {
    agent_runs_cover_git_commits_shard(0);
}

#[test]
fn agent_runs_cover_git_commits_shard_1() {
    agent_runs_cover_git_commits_shard(1);
}

#[test]
fn agent_runs_cover_git_commits_shard_2() {
    agent_runs_cover_git_commits_shard(2);
}

#[test]
fn agent_runs_cover_git_commits_shard_3() {
    agent_runs_cover_git_commits_shard(3);
}

#[test]
fn agent_runs_cover_git_commits_shard_4() {
    agent_runs_cover_git_commits_shard(4);
}

#[test]
fn agent_runs_cover_git_commits_shard_5() {
    agent_runs_cover_git_commits_shard(5);
}

#[test]
fn agent_runs_cover_git_commits_shard_6() {
    agent_runs_cover_git_commits_shard(6);
}

#[test]
fn agent_runs_cover_git_commits_shard_7() {
    agent_runs_cover_git_commits_shard(7);
}
