// Feature: m3-colocated-git, Property 8: Import then export changes nothing in Git
//!
//! Generates small Git-side histories in a colocated repository, imports them
//! through an ordinary `ord status`, and checks the signed records against the
//! exact objects, refs, commit topology and trees real Git wrote.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::fs;
use std::io::Write;

use pqvcs_cli::commands::save::SaveArgs;
use pqvcs_cli::git::objects::parse_tree;
use pqvcs_cli::ops::OpIndex;
use pqvcs_cli::repo::{LockMode, Repo};
use pqvcs_kernel::chunk::read_file;
use pqvcs_kernel::git::{
    git_object_id, parse_commit_body, ForeignEntry, GitCommitRecord, GitId, GitLink, GitObjectType,
    GitSyncRecord, HeadState, ObjectFormat, Origin,
};
use pqvcs_kernel::hash::ObjectId;
use pqvcs_kernel::history::{check_entry_name, Change, ChangeId, EntryKind, Tree, View};
use pqvcs_kernel::record::{op_type, LocalOperationRecord};
use proptest::prelude::*;

use pqvcs_cli_test_support::git::{cat_file_batch_all, init_git, RepoTemplate};
use pqvcs_cli_test_support::git::{git_ok, git_stdin, init_default_in_process, GitProbe};
use pqvcs_cli_test_support::{self as common, checked, load, OrdHarness, Rng};

const FORMAT: ObjectFormat = ObjectFormat::Sha1;
const BASE_CONTENT: &[u8] = b"base\n";

fn git_text(ord: &OrdHarness, args: &[&str]) -> String {
    String::from_utf8(git_ok(ord, args).trim_ascii_end().to_vec()).unwrap()
}

fn write_worktree(ord: &OrdHarness, path: &str, bytes: &[u8]) {
    let path = ord.work().join(path);
    fs::create_dir_all(path.parent().unwrap()).unwrap();
    fs::write(path, bytes).unwrap();
}

fn head_hex(ord: &OrdHarness) -> String {
    git_text(ord, &["rev-parse", "--verify", "HEAD"])
}

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
enum CommitRef {
    Existing(String),
    Mark(usize),
    Special,
}

impl CommitRef {
    fn fast_import_token(&self) -> String {
        match self {
            Self::Existing(sha) => sha.clone(),
            Self::Mark(mark) => format!(":{mark}"),
            Self::Special => panic!("special commit is created after fast-import"),
        }
    }

    fn resolve(&self, marks: &HashMap<usize, String>, special_sha: Option<&str>) -> String {
        match self {
            Self::Existing(sha) => sha.clone(),
            Self::Mark(mark) => marks
                .get(mark)
                .unwrap_or_else(|| panic!("missing fast-import mark :{mark}"))
                .clone(),
            Self::Special => special_sha
                .expect("special commit SHA must exist")
                .to_owned(),
        }
    }
}

#[derive(Clone, Debug)]
enum TreeEntry {
    Inline { mode: &'static str, data: Vec<u8> },
    GitLink(CommitRef),
}

#[derive(Clone, Debug)]
enum Head {
    Attached(String),
    Detached(CommitRef),
}

#[derive(Clone, Debug)]
enum Target {
    Branch(String),
    Commit(CommitRef),
}

struct SpecialCommit {
    base_mark: usize,
    parent: CommitRef,
    n: usize,
}

struct FastImportCommit {
    mark: usize,
    parents: Vec<CommitRef>,
    message: String,
    timestamp: u64,
    tree: BTreeMap<String, TreeEntry>,
}

struct History {
    rng: Rng,
    branches: BTreeMap<String, CommitRef>,
    head: Head,
    commits: Vec<CommitRef>,
    parents: HashMap<CommitRef, Vec<CommitRef>>,
    trees: HashMap<CommitRef, BTreeMap<String, TreeEntry>>,
    queued: Vec<FastImportCommit>,
    special: Option<SpecialCommit>,
    next_mark: usize,
    counter: usize,
}

impl History {
    fn new(seed: u64, base: String, setup_tip: String) -> Self {
        let base_ref = CommitRef::Existing(base.clone());
        let setup_ref = CommitRef::Existing(setup_tip.clone());
        let mut base_tree = BTreeMap::new();
        base_tree.insert(
            "base.txt".to_owned(),
            TreeEntry::Inline {
                mode: "100644",
                data: BASE_CONTENT.to_vec(),
            },
        );
        let mut commits = vec![base_ref.clone()];
        let mut parents = HashMap::from([(base_ref.clone(), Vec::new())]);
        let mut trees = HashMap::from([(base_ref.clone(), base_tree.clone())]);
        if setup_tip != base {
            commits.push(setup_ref.clone());
            parents.insert(setup_ref.clone(), vec![base_ref]);
            trees.insert(setup_ref.clone(), base_tree);
        }
        Self {
            rng: Rng::from_raw_seed(seed ^ 0x69d7_30f4_2d91_5e5b),
            branches: BTreeMap::from([("main".to_owned(), setup_ref)]),
            head: Head::Attached("main".to_owned()),
            commits,
            parents,
            trees,
            queued: Vec::new(),
            special: None,
            next_mark: 1,
            counter: 0,
        }
    }

    fn head_commit(&self) -> CommitRef {
        match &self.head {
            Head::Attached(branch) => self
                .branches
                .get(branch)
                .unwrap_or_else(|| panic!("attached HEAD branch {branch} missing"))
                .clone(),
            Head::Detached(commit) => commit.clone(),
        }
    }

    fn current_branch(&self) -> Option<&str> {
        match &self.head {
            Head::Attached(branch) => Some(branch.as_str()),
            Head::Detached(_) => None,
        }
    }

    fn set_head_commit(&mut self, commit: CommitRef) {
        match &mut self.head {
            Head::Attached(branch) => {
                self.branches.insert(branch.clone(), commit);
            }
            Head::Detached(slot) => {
                *slot = commit;
            }
        }
    }

    fn emit_commit(
        &mut self,
        parents: Vec<CommitRef>,
        tree: BTreeMap<String, TreeEntry>,
        message: String,
    ) -> CommitRef {
        let mark = self.next_mark;
        self.next_mark += 1;
        let commit_ref = CommitRef::Mark(mark);
        let timestamp = 1_700_000_000 + mark as u64;
        self.parents.insert(commit_ref.clone(), parents.clone());
        self.trees.insert(commit_ref.clone(), tree.clone());
        self.queued.push(FastImportCommit {
            mark,
            parents,
            message,
            timestamp,
            tree,
        });
        commit_ref
    }

    fn commit_file(&mut self, label: &str) {
        self.counter += 1;
        let n = self.counter;
        let path = if n.is_multiple_of(3) {
            format!("dir{}/file-{n}.txt", n % 2)
        } else {
            format!("file-{n}.txt")
        };
        let bytes = format!("{label} {n} {:016x}\n", self.rng.next_u64()).into_bytes();
        let parent = self.head_commit();
        let mut tree = self.trees.get(&parent).unwrap().clone();
        tree.insert(
            path,
            TreeEntry::Inline {
                mode: "100644",
                data: bytes,
            },
        );
        let commit = self.emit_commit(vec![parent], tree, format!("{label} {n}"));
        self.set_head_commit(commit.clone());
        self.commits.push(commit);
    }

    fn amend(&mut self, label: &str) {
        let head = self.head_commit();
        let parents = self.parents.get(&head).unwrap().clone();
        let mut tree = self.trees.get(&head).unwrap().clone();
        if self.rng.below_u64(2) == 0 {
            self.counter += 1;
            let n = self.counter;
            let path = format!("amend-{n}.txt");
            tree.insert(
                path,
                TreeEntry::Inline {
                    mode: "100644",
                    data: format!("{label} {n}\n").into_bytes(),
                },
            );
        }
        let commit = self.emit_commit(parents, tree, format!("{label} amend"));
        self.set_head_commit(commit.clone());
        self.commits.push(commit);
    }

    fn commit_special(&mut self) {
        self.counter += 1;
        let n = self.counter;
        let parent = self.head_commit();
        let mut tree = self.trees.get(&parent).unwrap().clone();
        tree.insert(
            format!("tool-{n}.sh"),
            TreeEntry::Inline {
                mode: "100755",
                data: b"#!/bin/sh\necho special\n".to_vec(),
            },
        );
        tree.insert(
            format!("docs/ord~1/data-{n}"),
            TreeEntry::Inline {
                mode: "100644",
                data: b"foreign bytes\n".to_vec(),
            },
        );
        tree.insert(
            format!("link-{n}"),
            TreeEntry::Inline {
                mode: "120000",
                data: b"target\n".to_vec(),
            },
        );
        tree.insert(format!("sub-{n}"), TreeEntry::GitLink(parent.clone()));

        let base_mark = self.next_mark;
        self.next_mark += 1;
        let timestamp = 1_700_000_000 + base_mark as u64;
        self.queued.push(FastImportCommit {
            mark: base_mark,
            parents: vec![parent.clone()],
            message: format!("special base {n}"),
            timestamp,
            tree: tree.clone(),
        });
        self.parents
            .insert(CommitRef::Special, vec![parent.clone()]);
        self.trees.insert(CommitRef::Special, tree);
        self.special = Some(SpecialCommit {
            base_mark,
            parent,
            n,
        });
        self.set_head_commit(CommitRef::Special);
        self.commits.push(CommitRef::Special);
    }

    fn choose_target(&mut self) -> Target {
        if self.rng.below_u64(2) == 0 && !self.branches.is_empty() {
            let at = self.rng.below_u64(self.branches.len() as u64) as usize;
            Target::Branch(self.branches.keys().nth(at).unwrap().clone())
        } else {
            let at = self.rng.below_u64(self.commits.len() as u64) as usize;
            Target::Commit(self.commits[at].clone())
        }
    }

    fn resolve_target(&self, target: &Target) -> CommitRef {
        match target {
            Target::Branch(name) => self.branches.get(name).unwrap().clone(),
            Target::Commit(commit) => commit.clone(),
        }
    }

    fn move_branch(&mut self) {
        let names = ["topic", "side", "alt"];
        let branch = names[self.rng.below_u64(names.len() as u64) as usize].to_owned();
        let target = self.choose_target();
        let commit = self.resolve_target(&target);
        self.branches.insert(branch, commit);
    }

    fn delete_branch(&mut self) {
        let current = self.current_branch().map(str::to_owned);
        let candidates = self
            .branches
            .keys()
            .filter(|branch| current.as_ref() != Some(*branch))
            .cloned()
            .collect::<Vec<_>>();
        if candidates.is_empty() {
            return;
        }
        let victim = candidates[self.rng.below_u64(candidates.len() as u64) as usize].clone();
        self.branches.remove(&victim);
    }

    fn checkout(&mut self) {
        match self.choose_target() {
            Target::Branch(branch) => {
                self.head = Head::Attached(branch);
            }
            Target::Commit(commit) => {
                self.head = Head::Detached(commit);
            }
        }
    }

    fn reset(&mut self) {
        let target = self.choose_target();
        let commit = self.resolve_target(&target);
        self.set_head_commit(commit);
    }

    fn is_ancestor(&self, ancestor: &CommitRef, descendant: &CommitRef) -> bool {
        let mut stack = vec![descendant];
        let mut seen = HashSet::new();
        while let Some(current) = stack.pop() {
            if current == ancestor {
                return true;
            }
            if seen.insert(current)
                && let Some(parents) = self.parents.get(current)
            {
                stack.extend(parents.iter());
            }
        }
        false
    }

    fn merge(&mut self) {
        let at = self.rng.below_u64(self.branches.len() as u64) as usize;
        let branch = self.branches.keys().nth(at).unwrap().clone();
        let head = self.head_commit();
        let other = self.branches.get(&branch).unwrap().clone();
        if self.is_ancestor(&other, &head) {
            self.commits.push(head);
            return;
        }
        let mut tree = self.trees.get(&head).unwrap().clone();
        for (path, entry) in self.trees.get(&other).unwrap() {
            tree.insert(path.clone(), entry.clone());
        }
        let commit = self.emit_commit(vec![head, other], tree, format!("merge {branch}"));
        self.set_head_commit(commit.clone());
        self.commits.push(commit);
    }

    fn finish(self, ord: &OrdHarness) {
        let anchor_branch = self
            .branches
            .keys()
            .next()
            .expect("at least one surviving branch")
            .clone();
        let mut stream = Vec::new();
        for commit in &self.queued {
            if commit.parents.is_empty() {
                writeln!(stream, "reset refs/heads/{anchor_branch}\n").unwrap();
            }
            writeln!(stream, "commit refs/heads/{anchor_branch}").unwrap();
            writeln!(stream, "mark :{}", commit.mark).unwrap();
            writeln!(
                stream,
                "author Ord Test Author <author@ord.invalid> {} +0000",
                commit.timestamp
            )
            .unwrap();
            writeln!(
                stream,
                "committer Ord Test Committer <committer@ord.invalid> {} +0000",
                commit.timestamp
            )
            .unwrap();
            writeln!(stream, "data {}", commit.message.len()).unwrap();
            stream.extend_from_slice(commit.message.as_bytes());
            stream.push(b'\n');
            if let Some(first) = commit.parents.first() {
                writeln!(stream, "from {}", first.fast_import_token()).unwrap();
                for parent in &commit.parents[1..] {
                    writeln!(stream, "merge {}", parent.fast_import_token()).unwrap();
                }
            }
            writeln!(stream, "deleteall").unwrap();
            for (path, entry) in &commit.tree {
                match entry {
                    TreeEntry::Inline { mode, data } => {
                        writeln!(stream, "M {mode} inline {path}").unwrap();
                        writeln!(stream, "data {}", data.len()).unwrap();
                        stream.extend_from_slice(data);
                        stream.push(b'\n');
                    }
                    TreeEntry::GitLink(target) => {
                        writeln!(stream, "M 160000 {} {path}", target.fast_import_token()).unwrap();
                    }
                }
            }
            stream.push(b'\n');
        }
        for (branch, target) in &self.branches {
            if *target != CommitRef::Special {
                writeln!(
                    stream,
                    "reset refs/heads/{branch}\nfrom {}\n",
                    target.fast_import_token()
                )
                .unwrap();
            }
        }

        let need_marks =
            self.special.is_some() || matches!(self.head, Head::Detached(CommitRef::Mark(_)));
        let marks_path = ord.dir().join("fast-import-marks");
        let export_arg = format!("--export-marks={}", marks_path.display());
        let import_out = if need_marks {
            git_stdin(
                ord,
                ["fast-import", "--quiet", "--force", &export_arg],
                &stream,
            )
        } else {
            git_stdin(ord, ["fast-import", "--quiet", "--force"], &stream)
        };
        checked(import_out, "git", &["fast-import"]);

        let mut marks = HashMap::new();
        if need_marks {
            let text = fs::read_to_string(&marks_path).unwrap();
            for line in text.lines() {
                if let Some((mark, sha)) = line.split_once(' ') {
                    let id: usize = mark.strip_prefix(':').unwrap().parse().unwrap();
                    marks.insert(id, sha.to_owned());
                }
            }
        }

        let mut special_sha = None;
        if let Some(spec) = self.special {
            // `git fast-import` canonicalizes file modes. Build the root tree
            // bytes directly for one valid name with the unsupported mode
            // 100600; `zz-` keeps the entry last in Git's sorted tree order.
            let base_commit = marks.get(&spec.base_mark).unwrap();
            let base_tree_arg = format!("{base_commit}^{{tree}}");
            let mut tree_bytes = git_ok(ord, &["cat-file", "tree", &base_tree_arg]);
            let odd_name = format!("zz-odd-{}", spec.n);
            let blob_id = git_object_id(FORMAT, GitObjectType::Blob, b"foreign bytes\n");
            tree_bytes.extend_from_slice(b"100600 ");
            tree_bytes.extend_from_slice(odd_name.as_bytes());
            tree_bytes.push(0);
            tree_bytes.extend_from_slice(blob_id.bytes());
            let odd_tree = git_stdin(
                ord,
                ["hash-object", "-t", "tree", "-w", "--literally", "--stdin"],
                &tree_bytes,
            );
            let odd_tree = checked(odd_tree, "git", &["hash-object"]);
            let odd_tree = String::from_utf8(odd_tree.trim_ascii_end().to_vec()).unwrap();
            let parent_sha = spec.parent.resolve(&marks, None);
            let message = format!("special {}", spec.n);
            let commit = git_ok(
                ord,
                &["commit-tree", &odd_tree, "-p", &parent_sha, "-m", &message],
            );
            special_sha = Some(String::from_utf8(commit.trim_ascii_end().to_vec()).unwrap());
        }

        let mut ref_updates = Vec::new();
        for (branch, target) in &self.branches {
            if *target == CommitRef::Special {
                writeln!(
                    ref_updates,
                    "update refs/heads/{branch} {}",
                    special_sha.as_deref().unwrap()
                )
                .unwrap();
            }
        }
        if !self.branches.contains_key("main") {
            writeln!(ref_updates, "delete refs/heads/main").unwrap();
        }
        if !ref_updates.is_empty() {
            let out = git_stdin(ord, ["update-ref", "--stdin"], &ref_updates);
            checked(out, "git", &["update-ref", "--stdin"]);
        }

        let head_content = match &self.head {
            Head::Attached(branch) => format!("ref: refs/heads/{branch}\n"),
            Head::Detached(target) => {
                format!("{}\n", target.resolve(&marks, special_sha.as_deref()))
            }
        };
        fs::write(ord.work().join(".git/HEAD"), head_content).unwrap();
        git_ok(ord, &["reset", "-q", "--hard", "HEAD"]);
    }
}

fn generate_history(ord: &OrdHarness, seed: u64, base: String, setup_tip: String) {
    let exported_setup = setup_tip != base;
    let setup_ref = CommitRef::Existing(setup_tip.clone());
    let mut h = History::new(seed, base, setup_tip);
    h.branches.insert("topic".to_owned(), setup_ref.clone());
    if exported_setup && h.rng.below_u64(10) < 7 {
        h.set_head_commit(setup_ref);
        h.amend("exported setup");
    }

    h.commit_file("main line");
    if h.rng.below_u64(10) < 8 {
        h.head = Head::Attached("topic".to_owned());
    }
    h.commit_file("branch line");
    if h.rng.below_u64(2) == 0 {
        h.amend("branch line");
    }
    if h.rng.below_u64(10) < 7 {
        if h.current_branch() == Some("topic") && h.rng.below_u64(2) == 0 {
            h.head = Head::Attached("main".to_owned());
        }
        h.merge();
    }
    h.move_branch();
    h.reset();
    h.checkout();
    match h.rng.below_u64(100) {
        0..=29 => h.commit_file("final"),
        30..=49 => h.amend("final"),
        50..=74 => h.commit_special(),
        _ => h.commit_file("final"),
    }
    if h.rng.below_u64(100) < 35 {
        h.move_branch();
    }
    if h.rng.below_u64(100) < 25 {
        h.delete_branch();
    }
    h.finish(ord);
}

#[derive(Debug, PartialEq, Eq)]
struct Freeze {
    objects: BTreeMap<String, String>,
    refs: BTreeMap<String, String>,
    head: String,
}

fn object_catalog(ord: &OrdHarness) -> BTreeMap<String, String> {
    let out = git_ok(
        ord,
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

fn freeze_refs_and_head(ord: &OrdHarness) -> (BTreeMap<String, String>, String) {
    let refs = git_ok(ord, &["for-each-ref", "--format=%(refname) %(objectname)"]);
    let refs = String::from_utf8(refs)
        .unwrap()
        .lines()
        .filter_map(|line| {
            line.split_once(' ')
                .map(|(name, id)| (name.to_owned(), id.to_owned()))
        })
        .collect();
    let head = fs::read_to_string(ord.work().join(".git/HEAD"))
        .unwrap()
        .trim_end()
        .to_owned();
    (refs, head)
}

fn freeze(ord: &OrdHarness) -> Freeze {
    let (refs, head) = freeze_refs_and_head(ord);
    Freeze {
        objects: object_catalog(ord),
        refs,
        head,
    }
}

fn freeze_with_objects(ord: &OrdHarness) -> (Freeze, HashMap<String, (String, Vec<u8>)>) {
    let (refs, head) = freeze_refs_and_head(ord);
    let full_objects = cat_file_batch_all(ord).unwrap();
    let objects = full_objects
        .iter()
        .map(|(id, (kind, _))| (id.clone(), kind.clone()))
        .collect();
    (
        Freeze {
            objects,
            refs,
            head,
        },
        full_objects,
    )
}

fn resolve_head(freeze: &Freeze) -> String {
    if let Some(name) = freeze.head.strip_prefix("ref: ") {
        freeze
            .refs
            .get(name)
            .unwrap_or_else(|| panic!("HEAD points to unborn ref {name}"))
            .clone()
    } else {
        freeze.head.clone()
    }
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

fn commit_graph(ord: &OrdHarness, freeze: &Freeze) -> BTreeMap<String, Vec<String>> {
    let mut tips: BTreeSet<String> = freeze.refs.values().cloned().collect();
    tips.insert(resolve_head(freeze));
    let mut args = vec!["rev-list", "--parents"];
    let tip_refs: Vec<&str> = tips.iter().map(String::as_str).collect();
    args.extend(tip_refs);
    let out = git_ok(ord, &args);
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

fn with_index<T>(ord: &OrdHarness, inspect: impl FnOnce(&Repo, &OpIndex) -> T) -> T {
    let repo = Repo::open(&ord.work(), LockMode::Read).unwrap();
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
        .zip(idx.read_all_records().unwrap())
        .filter(|(op, _)| matches!(op.op_type, op_type::GIT_IMPORT | op_type::GIT_EXPORT))
        .map(|(op, stored)| {
            let raw = decoded_op(&stored);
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

fn before_state(ord: &OrdHarness) -> Before {
    with_index(ord, |repo, idx| {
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
        for revision in idx.revisions().unwrap() {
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

fn import_evidence(ord: &OrdHarness, from: usize) -> ImportEvidence {
    with_index(ord, |repo, idx| {
        let records = idx.read_all_records().unwrap();
        let new: Vec<_> = idx.ops().iter().zip(&records).skip(from).collect();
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
    let parked = name.strip_prefix(b"refs/ord/parked/")?;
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

fn flatten_ord(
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
            flatten_ord(repo, &entry.target, &path, out);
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
    flatten_ord(repo, &change.tree, b"", &mut actual);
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
    ord: &OrdHarness,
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
        .map(|id| with_index(ord, |repo, _| hex_id(&load::<GitCommitRecord>(repo, id).id)))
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

    let head_commit = resolve_head(freeze_before);
    let head_revision = by_git.get(&git_id(&head_commit)).unwrap();
    with_index(ord, |repo, _| {
        let working: Change = load(repo, &evidence.view.working_copy);
        prop_assert_eq!(working.parents.first(), Some(head_revision));
        let parent: Change = load(repo, head_revision);
        prop_assert_eq!(working.tree, parent.tree);
        Ok::<(), TestCaseError>(())
    })?;
    let imported: Vec<(GitCommitRecord, Change)> = with_index(ord, |repo, _| {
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

        let takes_working = parsed.ord_change.is_none()
            && before.wc_first_git.is_some()
            && parsed.parents.first() == before.wc_first_git.as_ref()
            && !working_taken;
        if takes_working {
            working_taken = true;
        }
        let expected_change = parsed
            .ord_change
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
        let expected_predecessors: Vec<_> = latest.get(&change.id).cloned().into_iter().collect();
        prop_assert_eq!(
            change.predecessors.as_slice(),
            expected_predecessors.as_slice()
        );
        latest.insert(change.id, revision_id.clone());
        known_ids.insert(change.id);

        with_index(ord, |repo, _| check_tree(repo, change, record, oracle))?;
    }
    Ok(())
}

fn run_case(seed: u64, template: &RepoTemplate, base: &str) -> Result<(), TestCaseError> {
    let ord = template.instantiate("git-import-prop");
    let probe = GitProbe::new(&ord);

    let setup_tip = match seed % 10 {
        0..=3 => {
            probe.status_in_process(&ord);
            base.to_owned()
        }
        4..=7 => {
            probe.save_in_process(
                &ord,
                &SaveArgs {
                    message: Some("setup export".to_owned()),
                    include: Vec::new(),
                    allow_empty: true,
                    amend: false,
                    no_verify: false,
                    verbose: false,
                    patch: false,
                    paths: Vec::new(),
                },
            );
            head_hex(&ord)
        }
        _ => base.to_owned(),
    };

    generate_history(&ord, seed, base.to_owned(), setup_tip);
    let (freeze_before, objects) = freeze_with_objects(&ord);
    let oracle = Oracle {
        graph: commit_graph(&ord, &freeze_before),
        objects,
    };
    let before = before_state(&ord);

    probe.status_in_process(&ord);
    let freeze_after = freeze(&ord);
    prop_assert_eq!(
        &freeze_after,
        &freeze_before,
        "Git changed across import/export"
    );
    let evidence = import_evidence(&ord, before.ops);
    validate_import(&ord, &before, &evidence, &freeze_before, &oracle)?;

    probe.clear();
    let before_ops = evidence.ops;
    probe.status_in_process(&ord);
    prop_assert_eq!(probe.starts(), "", "a no-change command started Git");
    let after_ops = with_index(&ord, |_, idx| idx.ops().len());
    prop_assert_eq!(
        after_ops,
        before_ops,
        "a no-change command recorded an operation"
    );
    prop_assert_eq!(
        freeze(&ord),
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
fn import_then_export_changes_nothing_in_git_shard(shard: usize) {
    let count = u32::try_from(
        common::shard_indices_with_offset(
            common::cases(100),
            shard,
            IMPORT_SHARD_SEEDS.len(),
            common::shard_offset("prop_git_import"),
        )
        .len(),
    )
    .expect("shard case count fits in u32");
    if count == 0 && std::env::var_os("ORD_TEST_SEEDS").is_none() {
        return;
    }
    let mut base = None;
    let template = RepoTemplate::new("git-import-template", |ord| {
        init_git(ord, "false");
        init_default_in_process(ord);
        write_worktree(ord, "base.txt", BASE_CONTENT);
        git_ok(ord, &["add", "--", "base.txt"]);
        git_ok(ord, &["commit", "-q", "-m", "base"]);
        base = Some(head_hex(ord));
    });
    let base = base.expect("base template recorded HEAD");
    common::run_property_shard(
        count,
        IMPORT_SHARD_SEEDS[shard],
        || any::<u64>().no_shrink(),
        |&seed| run_case(seed, &template, &base),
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
