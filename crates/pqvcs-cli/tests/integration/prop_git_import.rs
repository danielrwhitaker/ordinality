// Feature: m3-colocated-git, Property 8: Import then export changes nothing in Git
//!
//! Generates small Git-side histories in a colocated repository, imports them
//! through an ordinary `ord status`, and checks the signed records against the
//! exact objects, refs, commit topology and trees real Git wrote.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::ffi::OsStr;
use std::fs;
use std::io::Write;
use std::process::{Command, Output, Stdio};

use pqvcs_cli::git::objects::parse_tree;
use pqvcs_cli::ops::OpIndex;
use pqvcs_cli::repo::{LockMode, Repo};
use pqvcs_kernel::chunk::read_file;
use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::git::{
    git_object_id, parse_commit_body, ForeignEntry, GitCommitRecord, GitId, GitLink, GitObjectType,
    GitSyncRecord, HeadState, ObjectFormat, Origin,
};
use pqvcs_kernel::hash::ObjectId;
use pqvcs_kernel::history::{check_entry_name, Change, ChangeId, EntryKind, Tree, View};
use pqvcs_kernel::record::{op_type, LocalOperationRecord};
use pqvcs_kernel::store::ObjectStore;
use proptest::prelude::*;

use crate::cli_git_colocate::{ok, GitProbe};
use crate::common::{self, checked, Rng, Sor};
use crate::git_common::{git, init_git, isolate_git};

const FORMAT: ObjectFormat = ObjectFormat::Sha1;

fn git_ok(sor: &Sor, args: &[&str]) -> Vec<u8> {
    checked(git(sor, args), "git", args)
}

fn git_text(sor: &Sor, args: &[&str]) -> String {
    String::from_utf8(git_ok(sor, args).trim_ascii_end().to_vec()).unwrap()
}

fn git_stdin<I, S>(sor: &Sor, args: I, input: &[u8]) -> Output
where
    I: IntoIterator<Item = S>,
    S: AsRef<OsStr>,
{
    let mut command = Command::new("git");
    command
        .current_dir(sor.work())
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    isolate_git(&mut command, sor);
    let mut child = command.spawn().expect("spawn Git with piped input");
    child
        .stdin
        .take()
        .expect("Git stdin")
        .write_all(input)
        .expect("write Git stdin");
    child.wait_with_output().expect("wait for Git")
}

fn write_worktree(sor: &Sor, path: &str, bytes: &[u8]) {
    let path = sor.work().join(path);
    fs::create_dir_all(path.parent().unwrap()).unwrap();
    fs::write(path, bytes).unwrap();
}

fn head_hex(sor: &Sor) -> String {
    git_text(sor, &["rev-parse", "--verify", "HEAD"])
}

fn current_branch(sor: &Sor) -> Option<String> {
    let out = git(sor, ["symbolic-ref", "-q", "--short", "HEAD"]);
    (out.status.success()).then(|| String::from_utf8(out.stdout.trim_ascii_end().to_vec()).unwrap())
}

struct History {
    rng: Rng,
    branches: BTreeSet<String>,
    commits: Vec<String>,
    counter: usize,
}

impl History {
    fn new(seed: u64, commits: Vec<String>) -> Self {
        Self {
            rng: Rng::from_raw_seed(seed ^ 0x69d7_30f4_2d91_5e5b),
            branches: BTreeSet::from(["main".to_owned()]),
            commits,
            counter: 0,
        }
    }

    fn commit_file(&mut self, sor: &Sor, label: &str) {
        self.counter += 1;
        let n = self.counter;
        let path = if n.is_multiple_of(3) {
            format!("dir{}/file-{n}.txt", n % 2)
        } else {
            format!("file-{n}.txt")
        };
        write_worktree(
            sor,
            &path,
            format!("{label} {n} {:016x}\n", self.rng.next_u64()).as_bytes(),
        );
        git_ok(sor, &["add", "--", &path]);
        git_ok(sor, &["commit", "-q", "-m", &format!("{label} {n}")]);
        let head = head_hex(sor);
        self.commits.push(head);
    }

    fn amend(&mut self, sor: &Sor, label: &str) {
        if self.rng.below_u64(2) == 0 {
            self.counter += 1;
            let n = self.counter;
            let path = format!("amend-{n}.txt");
            write_worktree(sor, &path, format!("{label} {n}\n").as_bytes());
            git_ok(sor, &["add", "--", &path]);
        }
        git_ok(
            sor,
            &[
                "commit",
                "--amend",
                "--allow-empty",
                "-q",
                "-m",
                &format!("{label} amend"),
            ],
        );
        let head = head_hex(sor);
        self.commits.push(head);
    }

    fn commit_special(&mut self, sor: &Sor) {
        self.counter += 1;
        let n = self.counter;
        let script = format!("tool-{n}.sh");
        write_worktree(sor, &script, b"#!/bin/sh\necho special\n");
        git_ok(sor, &["add", "--", &script]);
        git_ok(sor, &["update-index", "--chmod=+x", &script]);

        let blob = git_stdin(sor, ["hash-object", "-w", "--stdin"], b"foreign bytes\n");
        let blob = checked(blob, "git", &["hash-object"]);
        let blob = String::from_utf8(blob.trim_ascii_end().to_vec()).unwrap();
        let link_blob = git_stdin(sor, ["hash-object", "-w", "--stdin"], b"target\n");
        let link_blob = checked(link_blob, "git", &["hash-object"]);
        let link_blob = String::from_utf8(link_blob.trim_ascii_end().to_vec()).unwrap();
        let module = head_hex(sor);
        for (mode, id, path) in [
            ("100644", blob.as_str(), format!("docs/sor~1/data-{n}")),
            ("120000", link_blob.as_str(), format!("link-{n}")),
            ("160000", module.as_str(), format!("sub-{n}")),
        ] {
            let cacheinfo = format!("{mode},{id},{path}");
            git_ok(sor, &["update-index", "--add", "--cacheinfo", &cacheinfo]);
        }

        // `git commit` canonicalizes modes it writes from the index. Build the
        // root tree bytes directly for one valid name with the unsupported
        // mode 100600; `zz-` keeps the entry last in Git's sorted tree order.
        let base_tree = git_text(sor, &["write-tree"]);
        let mut tree_bytes = git_ok(sor, &["cat-file", "tree", &base_tree]);
        let odd_name = format!("zz-odd-{n}");
        tree_bytes.extend_from_slice(b"100600 ");
        tree_bytes.extend_from_slice(odd_name.as_bytes());
        tree_bytes.push(0);
        tree_bytes.extend_from_slice(&hex::decode(&blob).unwrap());
        let odd_tree = git_stdin(
            sor,
            ["hash-object", "-t", "tree", "-w", "--literally", "--stdin"],
            &tree_bytes,
        );
        let odd_tree = checked(odd_tree, "git", &["hash-object"]);
        let odd_tree = String::from_utf8(odd_tree.trim_ascii_end().to_vec()).unwrap();
        let parent = head_hex(sor);
        let message = format!("special {n}");
        let commit = git_ok(
            sor,
            &["commit-tree", &odd_tree, "-p", &parent, "-m", &message],
        );
        let commit = String::from_utf8(commit.trim_ascii_end().to_vec()).unwrap();
        git_ok(sor, &["update-ref", "HEAD", &commit]);
        git_ok(sor, &["reset", "-q", "--hard", "HEAD"]);
        self.commits.push(commit);
    }

    fn choose_target(&mut self) -> String {
        if self.rng.below_u64(2) == 0 && !self.branches.is_empty() {
            let at = self.rng.below_u64(self.branches.len() as u64) as usize;
            self.branches.iter().nth(at).unwrap().clone()
        } else {
            let at = self.rng.below_u64(self.commits.len() as u64) as usize;
            self.commits[at].clone()
        }
    }

    fn move_branch(&mut self, sor: &Sor) {
        let names = ["topic", "side", "alt"];
        let branch = names[self.rng.below_u64(names.len() as u64) as usize].to_owned();
        let target = self.choose_target();
        if current_branch(sor).as_deref() == Some(branch.as_str()) {
            git_ok(sor, &["reset", "-q", "--hard", &target]);
        } else {
            git_ok(sor, &["branch", "-f", &branch, &target]);
        }
        self.branches.insert(branch);
    }

    fn delete_branch(&mut self, sor: &Sor) {
        let current = current_branch(sor);
        let candidates = self
            .branches
            .iter()
            .filter(|branch| current.as_ref() != Some(*branch))
            .cloned()
            .collect::<Vec<_>>();
        if candidates.is_empty() {
            return;
        }
        let victim = candidates[self.rng.below_u64(candidates.len() as u64) as usize].clone();
        git_ok(sor, &["branch", "-q", "-D", &victim]);
        self.branches.remove(&victim);
    }

    fn checkout(&mut self, sor: &Sor) {
        let target = self.choose_target();
        git_ok(sor, &["checkout", "-q", &target]);
    }

    fn reset(&mut self, sor: &Sor) {
        let target = self.choose_target();
        git_ok(sor, &["reset", "-q", "--hard", &target]);
    }

    fn merge(&mut self, sor: &Sor) {
        let at = self.rng.below_u64(self.branches.len() as u64) as usize;
        let branch = self.branches.iter().nth(at).unwrap().clone();
        git_ok(
            sor,
            &[
                "merge",
                "--no-ff",
                "-q",
                "-m",
                &format!("merge {branch}"),
                &branch,
            ],
        );
        let head = head_hex(sor);
        self.commits.push(head);
    }
}

fn generate_history(sor: &Sor, seed: u64, base: String, setup_tip: String) {
    let exported_setup = setup_tip != base;
    let mut commits = vec![base];
    if !commits.contains(&setup_tip) {
        commits.push(setup_tip.clone());
    }
    let mut h = History::new(seed, commits);
    git_ok(sor, &["branch", "-f", "topic", "main"]);
    h.branches.insert("topic".to_owned());
    if exported_setup && h.rng.below_u64(10) < 7 {
        git_ok(sor, &["reset", "-q", "--hard", &setup_tip]);
        h.amend(sor, "exported setup");
    }

    h.commit_file(sor, "main line");
    if h.rng.below_u64(10) < 8 {
        git_ok(sor, &["checkout", "-q", "topic"]);
    }
    h.commit_file(sor, "branch line");
    if h.rng.below_u64(2) == 0 {
        h.amend(sor, "branch line");
    }
    if h.rng.below_u64(10) < 7 {
        if current_branch(sor).as_deref() == Some("topic") && h.rng.below_u64(2) == 0 {
            git_ok(sor, &["checkout", "-q", "main"]);
        }
        h.merge(sor);
    }
    h.move_branch(sor);
    h.reset(sor);
    h.checkout(sor);
    match h.rng.below_u64(100) {
        0..=29 => h.commit_file(sor, "final"),
        30..=49 => h.amend(sor, "final"),
        50..=74 => h.commit_special(sor),
        _ => h.commit_file(sor, "final"),
    }
    if h.rng.below_u64(100) < 35 {
        h.move_branch(sor);
    }
    if h.rng.below_u64(100) < 25 {
        h.delete_branch(sor);
    }
}

#[derive(Debug, PartialEq, Eq)]
struct Freeze {
    objects: BTreeMap<String, String>,
    refs: BTreeMap<String, String>,
    head: String,
}

fn object_catalog(sor: &Sor) -> BTreeMap<String, String> {
    let out = git_ok(
        sor,
        &[
            "cat-file",
            "--batch-all-objects",
            "--batch-check=%(objecttype) %(objectname)",
        ],
    );
    String::from_utf8(out)
        .unwrap()
        .lines()
        .filter_map(|line| {
            line.split_once(' ')
                .map(|(kind, id)| (id.to_owned(), kind.to_owned()))
        })
        .collect()
}

fn freeze(sor: &Sor) -> Freeze {
    let refs = git_ok(sor, &["for-each-ref", "--format=%(refname) %(objectname)"]);
    let refs = String::from_utf8(refs)
        .unwrap()
        .lines()
        .filter_map(|line| {
            line.split_once(' ')
                .map(|(name, id)| (name.to_owned(), id.to_owned()))
        })
        .collect();
    let head = fs::read_to_string(sor.work().join(".git/HEAD"))
        .unwrap()
        .trim_end()
        .to_owned();
    Freeze {
        objects: object_catalog(sor),
        refs,
        head,
    }
}

fn cat_file_batch(sor: &Sor, ids: &BTreeSet<String>) -> HashMap<String, (String, Vec<u8>)> {
    if ids.is_empty() {
        return HashMap::new();
    }
    let mut input = Vec::new();
    for id in ids {
        input.extend_from_slice(id.as_bytes());
        input.push(b'\n');
    }
    let output = git_stdin(sor, ["cat-file", "--batch"], &input);
    let output = checked(output, "git", &["cat-file", "--batch"]);
    let mut cursor = 0usize;
    let mut out = HashMap::new();
    for id in ids {
        let end = output[cursor..]
            .iter()
            .position(|b| *b == b'\n')
            .map(|p| cursor + p)
            .expect("cat-file header line");
        let header = std::str::from_utf8(&output[cursor..end]).unwrap();
        cursor = end + 1;
        let mut parts = header.split(' ');
        assert_eq!(parts.next(), Some(id.as_str()));
        let kind = parts.next().expect("cat-file object type").to_owned();
        assert_ne!(kind, "missing", "Git object {id} is missing");
        let size: usize = parts.next().expect("cat-file object size").parse().unwrap();
        let body = output[cursor..cursor + size].to_vec();
        cursor += size;
        assert_eq!(output[cursor], b'\n');
        cursor += 1;
        out.insert(id.clone(), (kind, body));
    }
    assert_eq!(cursor, output.len(), "unexpected cat-file output tail");
    out
}

fn git_id(hex: &str) -> GitId {
    GitId::new(FORMAT, &hex::decode(hex).unwrap()).unwrap()
}

fn hex_id(id: &GitId) -> String {
    hex::encode(id.bytes())
}

struct Oracle {
    graph: BTreeMap<String, Vec<String>>,
    objects: HashMap<String, (String, Vec<u8>)>,
}

fn commit_graph(sor: &Sor, freeze: &Freeze) -> BTreeMap<String, Vec<String>> {
    let mut tips: BTreeSet<String> = freeze.refs.values().cloned().collect();
    tips.insert(git_text(sor, &["rev-parse", "--verify", "HEAD"]));
    let mut args = vec!["rev-list", "--parents"];
    let tip_refs: Vec<&str> = tips.iter().map(String::as_str).collect();
    args.extend(tip_refs);
    let out = git_ok(sor, &args);
    let mut graph = BTreeMap::new();
    for line in String::from_utf8(out).unwrap().lines() {
        let mut parts = line.split_whitespace();
        if let Some(commit) = parts.next() {
            graph.insert(
                commit.to_owned(),
                parts.map(str::to_owned).collect::<Vec<_>>(),
            );
        }
    }
    graph
}

fn object_oracle(
    sor: &Sor,
    graph: &BTreeMap<String, Vec<String>>,
) -> HashMap<String, (String, Vec<u8>)> {
    let mut pending: BTreeSet<String> = graph.keys().cloned().collect();
    let mut objects = HashMap::new();
    while !pending.is_empty() {
        let batch = cat_file_batch(sor, &pending);
        pending = BTreeSet::new();
        for (id, (kind, body)) in &batch {
            match kind.as_str() {
                "commit" => {
                    let parsed = parse_commit_body(FORMAT, body).unwrap();
                    pending.insert(hex_id(&parsed.tree));
                }
                "tree" => {
                    for entry in parse_tree(FORMAT, body).unwrap() {
                        if entry.mode != 0o160000 {
                            pending.insert(hex_id(&entry.id));
                        }
                    }
                }
                _ => {}
            }
            assert!(
                !objects.contains_key(id),
                "duplicate cat-file answer for {id}"
            );
        }
        objects.extend(batch);
        pending.retain(|id| !objects.contains_key(id));
    }
    objects
}

fn oracle(sor: &Sor, freeze: &Freeze) -> Oracle {
    let graph = commit_graph(sor, freeze);
    let objects = object_oracle(sor, &graph);
    Oracle { graph, objects }
}

fn load<T: Canonical>(repo: &Repo, id: &ObjectId) -> T {
    T::decode(&repo.store().get(id).unwrap()).unwrap()
}

fn with_index<T>(sor: &Sor, inspect: impl FnOnce(&Repo, &OpIndex) -> T) -> T {
    let repo = Repo::open(&sor.work(), LockMode::Read).unwrap();
    let (idx, report) = OpIndex::open_read_only(&repo).unwrap();
    assert_eq!(report.unrecovered_tail_bytes, 0);
    inspect(&repo, &idx)
}

fn decoded_op(stored: &pqvcs_kernel::record::StoredRecord) -> LocalOperationRecord {
    stored
        .to_signed::<LocalOperationRecord>()
        .unwrap()
        .decode_record()
        .unwrap()
}

fn syncs(repo: &Repo, idx: &OpIndex) -> Vec<(usize, u64, GitSyncRecord)> {
    idx.ops()
        .iter()
        .zip(idx.records())
        .filter(|(op, _)| matches!(op.op_type, op_type::GIT_IMPORT | op_type::GIT_EXPORT))
        .map(|(op, stored)| {
            let raw = decoded_op(stored);
            (op.position, op.op_type, load(repo, &raw.outputs[1]))
        })
        .collect()
}

struct Before {
    ops: usize,
    by_git: HashMap<GitId, ObjectId>,
    latest: HashMap<ChangeId, ObjectId>,
    working: Change,
    wc_first_git: Option<GitId>,
}

fn before_state(sor: &Sor) -> Before {
    with_index(sor, |repo, idx| {
        let mut by_git = HashMap::new();
        let mut by_rev = HashMap::new();
        for (_, _, sync) in syncs(repo, idx) {
            for id in &sync.commits {
                let record: GitCommitRecord = load(repo, id);
                by_git.insert(record.id.clone(), record.revision.clone());
                by_rev.insert(record.revision.clone(), record.id.clone());
            }
        }
        let mut latest = HashMap::new();
        for revision in idx.revisions() {
            let change: Change = load(repo, revision);
            latest.insert(change.id, revision.clone());
        }
        let view: View = load(repo, idx.current_view().unwrap());
        let working: Change = load(repo, &view.working_copy);
        let wc_first_git = working
            .parents
            .first()
            .and_then(|revision| by_rev.get(revision))
            .cloned();
        Before {
            ops: idx.ops().len(),
            by_git,
            latest,
            working,
            wc_first_git,
        }
    })
}

struct ImportEvidence {
    sync: GitSyncRecord,
    export_sync: Option<GitSyncRecord>,
    view: View,
    all_records: Vec<GitCommitRecord>,
    ops: usize,
}

fn import_evidence(sor: &Sor, from: usize) -> ImportEvidence {
    with_index(sor, |repo, idx| {
        let new: Vec<_> = idx.ops().iter().zip(idx.records()).skip(from).collect();
        let op_types = new.iter().map(|(op, _)| op.op_type).collect::<Vec<_>>();
        assert!(
            op_types.iter().all(|kind| matches!(
                *kind,
                op_type::GIT_IMPORT | op_type::GIT_EXPORT | op_type::SNAPSHOT
            )),
            "unexpected operation types after the import: {op_types:?}"
        );
        let imports = new
            .iter()
            .filter(|(op, _)| op.op_type == op_type::GIT_IMPORT)
            .collect::<Vec<_>>();
        assert_eq!(imports.len(), 1, "new operations: {op_types:?}");
        let exports = new
            .iter()
            .filter(|(op, _)| op.op_type == op_type::GIT_EXPORT)
            .collect::<Vec<_>>();
        assert!(
            exports.len() <= 1,
            "more than one export followed the import: {op_types:?}"
        );
        let raw = decoded_op(imports[0].1);
        let sync: GitSyncRecord = load(repo, &raw.outputs[1]);
        let export_sync = exports.first().map(|(_, stored)| {
            let raw = decoded_op(stored);
            load::<GitSyncRecord>(repo, &raw.outputs[1])
        });
        let view: View = load(repo, &raw.outputs[0]);
        let mut all_records = Vec::new();
        for (_, _, old_sync) in syncs(repo, idx) {
            for id in &old_sync.commits {
                all_records.push(load::<GitCommitRecord>(repo, id));
            }
        }
        ImportEvidence {
            sync,
            export_sync,
            view,
            all_records,
            ops: idx.ops().len(),
        }
    })
}

fn branch_for_ref(name: &[u8]) -> Option<Vec<u8>> {
    if let Some(branch) = name.strip_prefix(b"refs/heads/") {
        return (!branch.is_empty()).then(|| branch.to_vec());
    }
    let parked = name.strip_prefix(b"refs/sor/parked/")?;
    let slash = parked.iter().rposition(|b| *b == b'/')?;
    let branch = parked.get(..slash)?;
    let number = parked.get(slash + 1..)?;
    (!branch.is_empty() && !number.is_empty() && number.iter().all(u8::is_ascii_digit))
        .then(|| [b"parked:", branch, b":", number].concat())
}

fn expected_head_state(freeze: &Freeze) -> HeadState {
    if let Some(name) = freeze.head.strip_prefix("ref: ") {
        if freeze.refs.contains_key(name) {
            HeadState::Attached(name.as_bytes().to_vec())
        } else {
            HeadState::Unborn(name.as_bytes().to_vec())
        }
    } else {
        HeadState::Detached(git_id(&freeze.head))
    }
}

struct TreeOracle {
    entries: BTreeMap<Vec<u8>, (u64, GitId)>,
    foreign: Vec<ForeignEntry>,
}

fn walk_git_tree(
    objects: &HashMap<String, (String, Vec<u8>)>,
    tree: &GitId,
    prefix: &[u8],
    out: &mut TreeOracle,
) {
    let body = &objects.get(&hex_id(tree)).unwrap().1;
    for entry in parse_tree(FORMAT, body).unwrap() {
        let mut path = prefix.to_vec();
        if !path.is_empty() {
            path.push(b'/');
        }
        path.extend_from_slice(&entry.name);
        let supported = matches!(
            entry.mode,
            0o040000 | 0o100644 | 0o100664 | 0o100755 | 0o120000 | 0o160000
        );
        if check_entry_name(&entry.name).is_err() || !supported {
            out.foreign.push(ForeignEntry {
                path,
                mode: u32::try_from(entry.mode).unwrap(),
                id: entry.id,
            });
            continue;
        }
        out.entries
            .insert(path.clone(), (entry.mode, entry.id.clone()));
        if entry.mode == 0o040000 {
            walk_git_tree(objects, &entry.id, &path, out);
        }
    }
}

fn git_tree_oracle(objects: &HashMap<String, (String, Vec<u8>)>, tree: &GitId) -> TreeOracle {
    let mut out = TreeOracle {
        entries: BTreeMap::new(),
        foreign: Vec::new(),
    };
    walk_git_tree(objects, tree, b"", &mut out);
    out.foreign.sort_by(|a, b| a.path.cmp(&b.path));
    out
}

fn flatten_sor(
    repo: &Repo,
    tree: &ObjectId,
    prefix: &[u8],
    out: &mut BTreeMap<Vec<u8>, (EntryKind, ObjectId)>,
) {
    let tree: Tree = load(repo, tree);
    for entry in tree.entries() {
        let mut path = prefix.to_vec();
        if !path.is_empty() {
            path.push(b'/');
        }
        path.extend_from_slice(&entry.name);
        out.insert(path.clone(), (entry.kind, entry.target.clone()));
        if entry.kind == EntryKind::Directory {
            flatten_sor(repo, &entry.target, &path, out);
        }
    }
}

fn check_tree(
    repo: &Repo,
    change: &Change,
    record: &GitCommitRecord,
    oracle: &Oracle,
) -> Result<(), TestCaseError> {
    let parsed = parse_commit_body(FORMAT, &record.body).unwrap();
    let expected = git_tree_oracle(&oracle.objects, &parsed.tree);
    prop_assert_eq!(record.foreign_entries(), expected.foreign.as_slice());

    let mut actual = BTreeMap::new();
    flatten_sor(repo, &change.tree, b"", &mut actual);
    prop_assert_eq!(
        actual.keys().collect::<Vec<_>>(),
        expected.entries.keys().collect::<Vec<_>>()
    );
    for (path, (mode, id)) in &expected.entries {
        let (kind, target) = actual.get(path).unwrap();
        match mode {
            0o040000 => prop_assert_eq!(*kind, EntryKind::Directory),
            0o100644 | 0o100664 | 0o100755 => {
                let wanted = if *mode == 0o100755 {
                    EntryKind::Executable
                } else {
                    EntryKind::File
                };
                prop_assert_eq!(*kind, wanted);
                let bytes = read_file(repo.store(), target).unwrap();
                prop_assert_eq!(
                    &bytes,
                    &oracle.objects.get(&hex_id(id)).unwrap().1,
                    "file bytes differ at {}",
                    String::from_utf8_lossy(path)
                );
            }
            0o120000 => {
                prop_assert_eq!(*kind, EntryKind::Symlink);
                let bytes = read_file(repo.store(), target).unwrap();
                prop_assert_eq!(&bytes, &oracle.objects.get(&hex_id(id)).unwrap().1);
            }
            0o160000 => {
                prop_assert_eq!(*kind, EntryKind::Submodule);
                let link: GitLink = load(repo, target);
                prop_assert_eq!(&link.id, id);
            }
            _ => unreachable!("unsupported modes are foreign"),
        }
    }
    Ok(())
}

fn validate_import(
    sor: &Sor,
    before: &Before,
    evidence: &ImportEvidence,
    freeze_before: &Freeze,
    oracle: &Oracle,
) -> Result<(), TestCaseError> {
    let mut by_git: HashMap<GitId, ObjectId> = before.by_git.clone();
    let mut duplicate_failures = Vec::new();
    for record in &evidence.all_records {
        if let Some(old) = by_git.get(&record.id) {
            if old != &record.revision {
                duplicate_failures.push((record.id.clone(), old.clone(), record.revision.clone()));
            }
        } else {
            by_git.insert(record.id.clone(), record.revision.clone());
        }
    }
    prop_assert!(
        duplicate_failures.is_empty(),
        "Git IDs with two revisions: {duplicate_failures:?}"
    );

    let expected_new: BTreeSet<String> = oracle
        .graph
        .keys()
        .filter(|id| !before.by_git.contains_key(&git_id(id)))
        .cloned()
        .collect();
    let actual_new: BTreeSet<String> = evidence
        .sync
        .commits
        .iter()
        .map(|id| with_index(sor, |repo, _| hex_id(&load::<GitCommitRecord>(repo, id).id)))
        .collect();
    let actual_new_count = actual_new.len();
    prop_assert_eq!(actual_new, expected_new);
    prop_assert_eq!(
        evidence.sync.commits.len(),
        actual_new_count,
        "one imported commit appears twice"
    );
    prop_assert_eq!(evidence.sync.commits.len(), evidence.sync.revisions.len());

    let sync_refs: BTreeMap<Vec<u8>, GitId> = evidence.sync.refs().iter().cloned().collect();
    let actual_refs: BTreeMap<Vec<u8>, GitId> = freeze_before
        .refs
        .iter()
        .filter_map(|(name, id)| {
            branch_for_ref(name.as_bytes()).map(|_| (name.as_bytes().to_vec(), git_id(id)))
        })
        .collect();
    prop_assert_eq!(&sync_refs, &actual_refs);
    let expected_head = expected_head_state(freeze_before);
    prop_assert_eq!(&evidence.sync.head, &expected_head);
    if let Some(export_sync) = &evidence.export_sync {
        prop_assert!(
            export_sync.commits.is_empty(),
            "the following export wrote commits"
        );
        let export_refs: BTreeMap<Vec<u8>, GitId> = export_sync.refs().iter().cloned().collect();
        prop_assert_eq!(&export_refs, &actual_refs);
        prop_assert_eq!(&export_sync.head, &expected_head);
    }

    let mut expected_branches = BTreeMap::new();
    for (name, id) in &freeze_before.refs {
        if let Some(branch) = branch_for_ref(name.as_bytes()) {
            let revision = by_git
                .get(&git_id(id))
                .expect("final managed ref has no mapped Revision")
                .clone();
            expected_branches.insert(branch, revision);
        }
    }
    let actual_branches: BTreeMap<Vec<u8>, ObjectId> =
        evidence.view.branches().iter().cloned().collect();
    prop_assert_eq!(actual_branches, expected_branches);

    let head_commit = git_text(sor, &["rev-parse", "--verify", "HEAD"]);
    let head_revision = by_git.get(&git_id(&head_commit)).unwrap();
    with_index(sor, |repo, _| {
        let working: Change = load(repo, &evidence.view.working_copy);
        prop_assert_eq!(working.parents.first(), Some(head_revision));
        let parent: Change = load(repo, head_revision);
        prop_assert_eq!(working.tree, parent.tree);
        Ok::<(), TestCaseError>(())
    })?;
    let imported: Vec<(GitCommitRecord, Change)> = with_index(sor, |repo, _| {
        evidence
            .sync
            .commits
            .iter()
            .zip(&evidence.sync.revisions)
            .map(|(record_id, revision_id)| {
                (
                    load::<GitCommitRecord>(repo, record_id),
                    load::<Change>(repo, revision_id),
                )
            })
            .collect()
    });
    let positions: HashMap<GitId, usize> = imported
        .iter()
        .enumerate()
        .map(|(position, (record, _))| (record.id.clone(), position))
        .collect();
    let mut latest = before.latest.clone();
    let mut known_ids: BTreeSet<ChangeId> = before.latest.keys().copied().collect();
    let mut working_taken = false;
    for (position, (record, change)) in imported.iter().enumerate() {
        let revision_id = &evidence.sync.revisions[position];
        prop_assert_eq!(&record.revision, revision_id);
        prop_assert_eq!(record.origin, Origin::Observed);
        prop_assert_eq!(
            git_object_id(FORMAT, GitObjectType::Commit, &record.body),
            record.id.clone()
        );
        let id_hex = hex_id(&record.id);
        let object = oracle.objects.get(&id_hex).unwrap();
        prop_assert_eq!(object.0.as_str(), "commit");
        prop_assert_eq!(&record.body, &object.1);

        let parsed = parse_commit_body(FORMAT, &record.body).unwrap();
        prop_assert_eq!(change.description.as_slice(), parsed.message);
        prop_assert_eq!(
            change.time,
            parsed.committer_time.unwrap() * 1_000,
            "committer time"
        );
        for parent in &parsed.parents {
            if let Some(old_position) = positions.get(parent) {
                prop_assert!(*old_position < position, "parent after child in import");
            }
        }
        let parents: Vec<ObjectId> = parsed
            .parents
            .iter()
            .map(|parent| {
                by_git
                    .get(parent)
                    .expect("small generated histories have no boundary parent")
                    .clone()
            })
            .collect();
        prop_assert_eq!(&change.parents, &parents);

        let takes_working = parsed.sor_change.is_none()
            && before.wc_first_git.is_some()
            && parsed.parents.first() == before.wc_first_git.as_ref()
            && !working_taken;
        if takes_working {
            working_taken = true;
        }
        let expected_change = parsed
            .sor_change
            .or_else(|| takes_working.then_some(before.working.id));
        if let Some(expected) = expected_change {
            prop_assert_eq!(change.id, expected);
        } else {
            prop_assert!(
                change.id != before.working.id,
                "more than one imported commit took the working copy's Change_ID"
            );
            prop_assert!(
                !known_ids.contains(&change.id),
                "a fresh Change_ID collided with an existing Change"
            );
        }
        let predecessor = latest.get(&change.id).cloned();
        let expected_predecessors = predecessor.into_iter().collect::<Vec<_>>();
        prop_assert_eq!(
            change.predecessors.as_slice(),
            expected_predecessors.as_slice()
        );
        latest.insert(change.id, revision_id.clone());
        known_ids.insert(change.id);

        with_index(sor, |repo, _| check_tree(repo, change, record, oracle))?;
    }
    Ok(())
}

fn run_sor(probe: &GitProbe, sor: &Sor, args: &[&str]) {
    ok(probe.command(sor, args));
}

fn run_case(seed: u64, keys: &Sor) -> Result<(), TestCaseError> {
    let sor = Sor::sharing_keys("git-import-prop", keys);
    init_git(&sor, "false");
    git_ok(&sor, &["symbolic-ref", "HEAD", "refs/heads/main"]);
    let probe = GitProbe::new(&sor);
    run_sor(&probe, &sor, &["init"]);

    write_worktree(&sor, "base.txt", format!("base {seed:016x}\n").as_bytes());
    git_ok(&sor, &["add", "--", "base.txt"]);
    git_ok(&sor, &["commit", "-q", "-m", "base"]);
    let base = head_hex(&sor);
    match seed % 10 {
        0..=3 => run_sor(&probe, &sor, &["status"]),
        4..=7 => run_sor(
            &probe,
            &sor,
            &["save", "--allow-empty", "-m", "setup export"],
        ),
        _ => {}
    }

    let setup_tip = head_hex(&sor);
    generate_history(&sor, seed, base, setup_tip);
    let freeze_before = freeze(&sor);
    let oracle = oracle(&sor, &freeze_before);
    let before = before_state(&sor);

    run_sor(&probe, &sor, &["status"]);
    let freeze_after = freeze(&sor);
    prop_assert_eq!(
        &freeze_after,
        &freeze_before,
        "Git changed across import/export"
    );
    let evidence = import_evidence(&sor, before.ops);
    validate_import(&sor, &before, &evidence, &freeze_before, &oracle)?;

    probe.clear();
    let before_ops = evidence.ops;
    run_sor(&probe, &sor, &["status"]);
    prop_assert_eq!(probe.starts(), "", "a no-change command started Git");
    let after_ops = with_index(&sor, |_, idx| idx.ops().len());
    prop_assert_eq!(
        after_ops,
        before_ops,
        "a no-change command recorded an operation"
    );
    prop_assert_eq!(
        freeze(&sor),
        freeze_before,
        "Git changed on the no-change command"
    );
    Ok(())
}

const IMPORT_SHARD_SEEDS: [u64; 8] = [
    0x1308_ac59_6e24_b7df,
    0x8de4_01b7_5c69_a2f3,
    0x52ab_9e70_d13c_4680,
    0xc671_285f_9a04_e3b5,
    0x39f4_7c12_85b0_6da8,
    0xa41d_56e8_2f73_90c1,
    0x7e80_b34a_c915_d26f,
    0xe52c_0983_47a6_1fb4,
];

// Stagger the 13-case remainder onto shards 4..7 so it complements
// prop_git_export (shards 0..3) and prop_git_index (shards 2..5).
const IMPORT_SHARD_OFFSET: usize = 4;

fn import_then_export_changes_nothing_in_git_shard(shard: usize) {
    let count = u32::try_from(
        common::shard_indices_with_offset(
            common::cases(100),
            shard,
            IMPORT_SHARD_SEEDS.len(),
            IMPORT_SHARD_OFFSET,
        )
        .len(),
    )
    .expect("shard case count fits in u32");
    if count == 0 && std::env::var_os("ORD_TEST_SEEDS").is_none() {
        return;
    }
    let keys = Sor::key_holder("git-import-keys");
    common::run_property_shard(
        count,
        IMPORT_SHARD_SEEDS[shard],
        || any::<u64>().no_shrink(),
        |&seed| run_case(seed, &keys),
    )
    .unwrap_or_else(|failure| panic!("{failure}"));
}

// Feature: m3-colocated-git, Property 8: Import then export changes nothing in Git
//
// 100 cases, sharing one Device_Key per shard and run in parallel. Each case
// owns its directory, Git probe and trace file, so cases share no state.
#[test]
fn import_then_export_changes_nothing_in_git_shard_0() {
    import_then_export_changes_nothing_in_git_shard(0);
}

#[test]
fn import_then_export_changes_nothing_in_git_shard_1() {
    import_then_export_changes_nothing_in_git_shard(1);
}

#[test]
fn import_then_export_changes_nothing_in_git_shard_2() {
    import_then_export_changes_nothing_in_git_shard(2);
}

#[test]
fn import_then_export_changes_nothing_in_git_shard_3() {
    import_then_export_changes_nothing_in_git_shard(3);
}

#[test]
fn import_then_export_changes_nothing_in_git_shard_4() {
    import_then_export_changes_nothing_in_git_shard(4);
}

#[test]
fn import_then_export_changes_nothing_in_git_shard_5() {
    import_then_export_changes_nothing_in_git_shard(5);
}

#[test]
fn import_then_export_changes_nothing_in_git_shard_6() {
    import_then_export_changes_nothing_in_git_shard(6);
}

#[test]
fn import_then_export_changes_nothing_in_git_shard_7() {
    import_then_export_changes_nothing_in_git_shard(7);
}
