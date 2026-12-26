// Feature: m3-colocated-git, Property 7: Exported history is what Git expects
//!
//! Checks small signed histories against the real Git object store, refs and
//! porcelain, using the signed View, immutable Trees and working bytes as inputs.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::fs::{self, OpenOptions};
use std::io::{ErrorKind, Write};
use std::path::Path;

use pqvcs_cli::git::objects::{parse_tree, tree_body, GitTreeEntry, LooseWriter};
use pqvcs_cli::keys::device_signer;
use pqvcs_cli::ops::{record, OpIndex};
use pqvcs_cli::repo::{LockMode, Repo};
use pqvcs_cli::wc::conflict;
use pqvcs_kernel::chunk::{read_file, store_file, ChunkerParams, CHUNK_THRESHOLD};
use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::git::{
    git_object_id, ForeignEntry, GitCommitRecord, GitId, GitLink, GitObjectType, GitSyncRecord,
    HeadState, ObjectFormat, Origin,
};
use pqvcs_kernel::hash::ObjectId;
use pqvcs_kernel::history::{
    Change, ChangeId, Conflict, ConflictOrigin, ConflictSide, EntryKind, Tree, TreeEntry, View,
};
use pqvcs_kernel::record::op_type;
use pqvcs_kernel::store::ObjectStore;
use pqvcs_keystore::KeyStore;
use proptest::prelude::*;

use pqvcs_cli_test_support::git::{cat_file_batch, RepoTemplate};
use pqvcs_cli_test_support::git::{git_ok, ord_ok, sync_records};
use pqvcs_cli_test_support::{self as common, load, OrdHarness};

const FORMAT: ObjectFormat = ObjectFormat::Sha1;
const MAIN: &str = "refs/heads/main";
const TOPIC: &str = "refs/heads/topic";
const IDENTITY: &str = "Export Test <export@ord.invalid>";
const STORY: &str = "story.txt";
const ATTRIBUTES: &[u8] = b"/story.txt text eol=lf\n";
const FOREIGN_PATH: &str = "ORD~17";

type Refs = BTreeMap<String, GitId>;
type GitEntries = BTreeMap<String, (u32, GitId)>;

fn put(repo: &Repo, object: &impl Canonical) -> ObjectId {
    repo.store().put(&object.encode().unwrap()).unwrap()
}

fn file(repo: &Repo, bytes: &[u8]) -> ObjectId {
    store_file(
        repo.store(),
        repo.config().hash,
        bytes,
        &ChunkerParams::default(),
    )
    .unwrap()
}

fn oid(text: &str) -> GitId {
    GitId::new(FORMAT, &hex::decode(text).unwrap()).unwrap()
}

fn git_hex(id: &GitId) -> String {
    hex::encode(id.bytes())
}

fn fixture_ref(ord: &OrdHarness, name: &str, id: &GitId) {
    let path = ord.work().join(".git").join(name);
    fs::create_dir_all(path.parent().unwrap()).unwrap();
    fs::write(path, format!("{}\n", git_hex(id))).unwrap();
}

fn fixture_revision(tag: u8, tree: ObjectId) -> Change {
    Change {
        id: ChangeId([tag; 16]),
        parents: vec![],
        predecessors: vec![],
        tree,
        description: format!("fixture revision {tag}\n").into_bytes(),
        time: 1_700_000_000_123,
    }
}

fn mode_fixture(repo: &Repo) -> ObjectId {
    let conflict = put(
        repo,
        &Conflict {
            origin: ConflictOrigin::UndoRun,
            current: ConflictSide::entry(EntryKind::File, file(repo, b"mine\n")),
            base: ConflictSide::entry(EntryKind::File, file(repo, b"base\n")),
            other: ConflictSide::absent(),
        },
    );
    let module = put(
        repo,
        &GitLink {
            id: GitId::new(FORMAT, &[7; 20]).unwrap(),
        },
    );
    let manifest = file(
        repo,
        &vec![b'x'; usize::try_from(CHUNK_THRESHOLD).unwrap() + 17],
    );
    let entries = [
        ("script", EntryKind::Executable, file(repo, b"echo hi\n")),
        ("link", EntryKind::Symlink, file(repo, b"script")),
        ("conflict", EntryKind::Conflict, conflict),
        ("submodule", EntryKind::Submodule, module),
        ("chunked", EntryKind::File, manifest),
    ]
    .into_iter()
    .map(|(name, kind, target)| TreeEntry {
        name: name.as_bytes().to_vec(),
        kind,
        target,
    })
    .collect();
    let tree = put(repo, &Tree::new(entries).unwrap());
    put(repo, &fixture_revision(3, tree))
}

#[derive(Clone)]
struct Observed {
    revision: ObjectId,
    foreign: ForeignEntry,
}

/// Installs a matching Git state and import record before activating the bridge.
/// The alternate parent tests parent order. The branch-only revision tests
/// non-file modes without requiring native symlinks or chmod on Windows.
fn seed_history(ord: &OrdHarness, writer: &LooseWriter) -> Observed {
    let repo = Repo::open(&ord.work(), LockMode::Write).unwrap();
    let (mut index, _) = OpIndex::open(&repo).unwrap();
    let view: View = load(&repo, index.current_view().unwrap());
    let initial: Change = load(&repo, &view.working_copy);
    let first = fixture_revision(1, initial.tree.clone());
    let revision = put(&repo, &first);
    let second = put(&repo, &fixture_revision(2, initial.tree.clone()));
    let branch_only = mode_fixture(&repo);

    let bytes = b"foreign bytes not representable in an ord Tree\n";
    fs::write(ord.work().join(FOREIGN_PATH), bytes).unwrap();
    let foreign = ForeignEntry {
        path: FOREIGN_PATH.as_bytes().to_vec(),
        mode: 0o100644,
        id: writer.write(GitObjectType::Blob, bytes).unwrap(),
    };
    let tree = tree_body(&[GitTreeEntry {
        mode: u64::from(foreign.mode),
        name: foreign.path.clone(),
        id: foreign.id.clone(),
    }])
    .unwrap();
    let tree_id = writer.write(GitObjectType::Tree, &tree).unwrap();
    let body = format!(
        "tree {}\nauthor {IDENTITY} 1700000000 +0000\ncommitter {IDENTITY} 1700000000 +0000\n\
         ord-change {}\n\n{}",
        git_hex(&tree_id),
        first.id.render(),
        std::str::from_utf8(&first.description).unwrap(),
    )
    .into_bytes();
    let commit = writer.write(GitObjectType::Commit, &body).unwrap();
    writer.flush().unwrap();
    for name in [MAIN, TOPIC] {
        fixture_ref(ord, name, &commit);
    }
    git_ok(ord, &["read-tree", &git_hex(&commit)]);

    let observed = GitCommitRecord::new(
        commit.clone(),
        body,
        revision.clone(),
        Origin::Observed,
        vec![foreign.clone()],
    )
    .unwrap();
    let sync = GitSyncRecord::new(
        FORMAT,
        HeadState::Attached(TOPIC.as_bytes().to_vec()),
        vec![
            (MAIN.as_bytes().to_vec(), commit.clone()),
            (TOPIC.as_bytes().to_vec(), commit),
        ],
        vec![put(&repo, &observed)],
        vec![revision.clone()],
    )
    .unwrap();
    let working = put(
        &repo,
        &Change {
            parents: vec![revision.clone(), second],
            ..initial
        },
    );
    let next = View::new(
        working,
        vec![
            (b"main".to_vec(), revision.clone()),
            (b"topic".to_vec(), revision.clone()),
            (b"parked:topic:1".to_vec(), branch_only),
        ],
    )
    .unwrap();
    let signer = device_signer(&repo, &KeyStore::file(ord.key_dir()), &mut Vec::new()).unwrap();
    record(
        &repo,
        &mut index,
        &signer,
        op_type::GIT_IMPORT,
        &next,
        &[put(&repo, &sync)],
        None,
    )
    .unwrap();
    Observed { revision, foreign }
}

fn setup(ord: &OrdHarness, seeded: bool) -> (Refs, Option<Observed>) {
    let initial_branch = if seeded { "topic" } else { "main" };
    git_ok(
        ord,
        &[
            "init",
            "--quiet",
            "--template=",
            "--object-format=sha1",
            "-b",
            initial_branch,
        ],
    );
    let dot_git = ord.work().join(".git");
    OpenOptions::new()
        .append(true)
        .open(dot_git.join("config"))
        .unwrap()
        .write_all(
            b"\n[core]\n\tautocrlf = false\n\teol = lf\n\tfilemode = false\n\n\
              [user]\n\tname = Export Test\n\temail = export@ord.invalid\n\n\
              [maintenance]\n\tauto = false\n\n\
              [gc]\n\tauto = 0\n",
        )
        .unwrap();
    ord_ok(ord, &["init", "--no-git"]);

    let writer = LooseWriter::new(dot_git.join("objects"), FORMAT);
    let sentinel = writer
        .write(GitObjectType::Blob, b"keep this ref\n")
        .unwrap();
    writer.flush().unwrap();
    let protected: Refs = ["refs/tags/fixture", "refs/ord/parked/topic/not-a-number"]
        .into_iter()
        .map(|name| {
            fixture_ref(ord, name, &sentinel);
            (name.to_owned(), sentinel.clone())
        })
        .collect();
    let observed = seeded.then(|| seed_history(ord, &writer));

    git_ok(ord, &["init", "--bare", "-q", "--template=", ".ord/.git"]);
    fs::create_dir_all(dot_git.join("info")).unwrap();
    fs::write(dot_git.join("info/exclude"), b"/.ord/\n*.local\n").unwrap();
    let bridge = ord.work().join(".ord/git");
    fs::create_dir_all(bridge.join("no-hooks")).unwrap();
    fs::write(bridge.join("config"), b"format = 1\nobject_format = sha1\n").unwrap();
    (protected, observed)
}

/// Models the fixture's `core.autocrlf=false`, `core.eol=lf` and
/// `/story.txt text eol=lf`: only `story.txt` is normalized on clean.
fn clean(path: &str, bytes: &[u8]) -> GitId {
    let mut normalized = Vec::new();
    let bytes = if path == STORY {
        let mut rest = bytes;
        while let Some((&byte, tail)) = rest.split_first() {
            if byte != b'\r' || !tail.starts_with(b"\n") {
                normalized.push(byte);
            }
            rest = tail;
        }
        normalized.as_slice()
    } else {
        bytes
    };
    git_object_id(FORMAT, GitObjectType::Blob, bytes)
}

#[derive(Default)]
struct OrdTree {
    leaves: GitEntries,
    dirs: BTreeMap<String, ObjectId>,
}

fn ord_tree(repo: &Repo, tree_id: &ObjectId, prefix: &str, result: &mut OrdTree) {
    let tree: Tree = load(repo, tree_id);
    for entry in tree.entries() {
        let name = std::str::from_utf8(&entry.name).unwrap();
        let path = format!("{prefix}{name}");
        let leaf = match entry.kind {
            EntryKind::Directory => {
                ord_tree(repo, &entry.target, &format!("{path}/"), result);
                result.dirs.insert(path, entry.target.clone());
                continue;
            }
            EntryKind::File | EntryKind::Executable => {
                let bytes = read_file(repo.store(), &entry.target).unwrap();
                let mode = if entry.kind == EntryKind::File {
                    0o100644
                } else {
                    0o100755
                };
                (mode, clean(&path, &bytes))
            }
            EntryKind::Symlink => {
                let bytes = read_file(repo.store(), &entry.target).unwrap();
                (0o120000, git_object_id(FORMAT, GitObjectType::Blob, &bytes))
            }
            EntryKind::Conflict => {
                let conflict = load(repo, &entry.target);
                let Some(bytes) = conflict::render(repo.store(), &conflict).unwrap() else {
                    continue;
                };
                (0o100644, git_object_id(FORMAT, GitObjectType::Blob, &bytes))
            }
            EntryKind::Submodule => {
                let link: GitLink = load(repo, &entry.target);
                (0o160000, link.id)
            }
        };
        result.leaves.insert(path, leaf);
    }
}

fn git_tree(trees: &HashMap<GitId, Vec<u8>>, tree_id: &GitId, prefix: &str, out: &mut GitEntries) {
    let body = trees
        .get(tree_id)
        .unwrap_or_else(|| panic!("missing Git tree object {}", git_hex(tree_id)));
    for entry in parse_tree(FORMAT, body).unwrap() {
        let name = std::str::from_utf8(&entry.name).unwrap();
        let path = format!("{prefix}{name}");
        let mode = u32::try_from(entry.mode).unwrap();
        assert!(
            out.insert(path.clone(), (mode, entry.id.clone())).is_none(),
            "duplicate Git tree path {path}",
        );
        if mode == 0o040000 {
            git_tree(trees, &entry.id, &format!("{path}/"), out);
        }
    }
}

#[derive(Clone)]
struct Verified {
    id: GitId,
    root: (ObjectId, GitId),
    dirs: BTreeMap<String, (ObjectId, GitId)>,
    leaves: GitEntries,
    foreign: Vec<ForeignEntry>,
}

fn verify_commit(
    repo: &Repo,
    commits: &HashMap<ObjectId, Verified>,
    trees: &HashMap<GitId, Vec<u8>>,
    observed: Option<&Observed>,
    record: &GitCommitRecord,
) -> Verified {
    let revision: Change = load(repo, &record.revision);
    let parents: Vec<_> = revision.parents.iter().map(|id| &commits[id]).collect();
    let parent = parents.first().copied();
    let (origin, foreign) = observed
        .filter(|fixture| fixture.revision == record.revision)
        .map_or_else(
            || {
                (
                    Origin::Exported,
                    parent.map_or(&[][..], |commit| commit.foreign.as_slice()),
                )
            },
            |fixture| (Origin::Observed, std::slice::from_ref(&fixture.foreign)),
        );
    assert_eq!(record.origin, origin);
    assert_eq!(record.foreign_entries(), foreign);

    let body = std::str::from_utf8(&record.body).unwrap();
    let (headers, message) = body.split_once("\n\n").unwrap();
    let mut lines = headers.lines();
    let root = oid(lines.next().unwrap().strip_prefix("tree ").unwrap());
    for parent in parents {
        let expected = format!("parent {}", git_hex(&parent.id));
        assert_eq!(lines.next(), Some(expected.as_str()));
    }
    let seconds = revision.time / 1000;
    for role in ["author", "committer"] {
        let expected = format!("{role} {IDENTITY} {seconds} +0000");
        assert_eq!(lines.next(), Some(expected.as_str()));
    }
    let header = format!("ord-change {}", revision.id.render());
    assert_eq!(lines.next(), Some(header.as_str()));
    assert_eq!(lines.next(), None);
    assert_eq!(message.as_bytes(), revision.description.as_slice());
    assert_eq!(
        git_object_id(FORMAT, GitObjectType::Commit, &record.body),
        record.id,
    );

    let mut expected = OrdTree::default();
    ord_tree(repo, &revision.tree, "", &mut expected);
    for entry in foreign {
        let path = std::str::from_utf8(&entry.path).unwrap().to_owned();
        assert!(expected
            .leaves
            .insert(path, (entry.mode, entry.id.clone()))
            .is_none());
    }
    let mut actual = GitEntries::new();
    git_tree(trees, &root, "", &mut actual);
    let dirs = expected
        .dirs
        .into_iter()
        .map(|(path, tree)| {
            let (mode, git) = actual.remove(&path).unwrap();
            assert_eq!(mode, 0o040000, "directory {path}");
            if let Some((_, old_git)) = parent
                .and_then(|commit| commit.dirs.get(&path))
                .filter(|(old_tree, _)| *old_tree == tree)
            {
                assert_eq!(*old_git, git, "unchanged directory {path}");
            }
            (path, (tree, git))
        })
        .collect();
    assert_eq!(actual, expected.leaves, "Git leaves for {:?}", revision.id);
    if let Some(parent) = parent.filter(|parent| parent.root.0 == revision.tree) {
        assert_eq!(parent.root.1, root, "unchanged root tree");
    }
    Verified {
        id: record.id.clone(),
        root: (revision.tree, root),
        dirs,
        leaves: actual,
        foreign: foreign.to_vec(),
    }
}

fn exportable(repo: &Repo, view: &View, working: &Change) -> HashSet<ObjectId> {
    let mut pending = working.parents.clone();
    pending.extend(view.branches().iter().map(|(_, id)| id.clone()));
    let mut revisions = HashSet::new();
    while let Some(id) = pending.pop() {
        if revisions.insert(id.clone()) {
            pending.extend(load::<Change>(repo, &id).parents);
        }
    }
    revisions
}

fn ref_name(name: &[u8]) -> String {
    let name = std::str::from_utf8(name).unwrap();
    if let Some(parked) = name.strip_prefix("parked:") {
        let (branch, number) = parked.rsplit_once(':').unwrap();
        format!("refs/ord/parked/{branch}/{number}")
    } else {
        format!("refs/heads/{name}")
    }
}

fn actual_refs(ord: &OrdHarness) -> Refs {
    let lines = git_ok(ord, &["for-each-ref", "--format=%(refname) %(objectname)"]);
    std::str::from_utf8(&lines)
        .unwrap()
        .lines()
        .map(|line| {
            let (name, id) = line.split_once(' ').unwrap();
            (name.to_owned(), oid(id))
        })
        .collect()
}

fn check_head(
    ord: &OrdHarness,
    previous: &HeadState,
    parent: Option<&Verified>,
    refs: &Refs,
) -> HeadState {
    let head = if let Some(parent) = parent {
        let previously_attached = match previous {
            HeadState::Attached(name) => Some(std::str::from_utf8(name).unwrap()),
            _ => None,
        };
        let branch = previously_attached
            .into_iter()
            .chain([MAIN])
            .find(|name| refs.get(*name) == Some(&parent.id));
        branch.map_or_else(
            || HeadState::Detached(parent.id.clone()),
            |name| HeadState::Attached(name.as_bytes().to_vec()),
        )
    } else {
        assert!(!refs.contains_key(MAIN), "main is not unborn");
        HeadState::Unborn(MAIN.as_bytes().to_vec())
    };
    let raw = match &head {
        HeadState::Attached(name) | HeadState::Unborn(name) => {
            format!("ref: {}", std::str::from_utf8(name).unwrap())
        }
        HeadState::Detached(id) => git_hex(id),
    };
    let actual = fs::read_to_string(ord.work().join(".git/HEAD")).unwrap();
    assert_eq!(
        actual.trim_end(),
        raw,
        "HEAD does not follow the attach rule"
    );
    head
}

fn working_files(root: &Path, prefix: &str, files: &mut BTreeMap<String, GitId>) {
    for entry in fs::read_dir(root).unwrap() {
        let entry = entry.unwrap();
        let name = entry.file_name();
        let name = name.to_str().unwrap();
        if prefix.is_empty() && matches!(name, ".git" | ".ord") {
            continue;
        }
        let path = format!("{prefix}{name}");
        if entry.file_type().unwrap().is_dir() {
            working_files(&entry.path(), &format!("{path}/"), files);
        } else {
            let id = clean(&path, &fs::read(entry.path()).unwrap());
            files.insert(path, id);
        }
    }
}

fn status_porcelain(ord: &OrdHarness) -> Vec<u8> {
    git_ok(
        ord,
        &[
            "--no-optional-locks",
            "status",
            "--porcelain=v1",
            "-z",
            "--untracked-files=all",
            "--no-renames",
        ],
    )
}

/// Git can report a changed raw size without rehashing, even on `--refresh`.
/// Invalidate just the stat data of the verified, ordinary stage-zero entry.
fn refresh_story_stat(ord: &OrdHarness, mode: u32, blob: &GitId) {
    let id = git_hex(blob);
    let entry = git_ok(ord, &["ls-files", "-v", "--stage", "--", STORY]);
    assert_eq!(
        std::str::from_utf8(&entry).unwrap().trim_end(),
        format!("H {mode:06o} {id} 0\t{STORY}"),
        "story index entry disagrees with HEAD",
    );
    git_ok(
        ord,
        &[
            "update-index",
            "--cacheinfo",
            &format!("{mode:06o},{id},{STORY}"),
        ],
    );
    git_ok(ord, &["update-index", "-q", "--refresh"]);
}

fn check_status(ord: &OrdHarness, parent: Option<&Verified>) {
    let empty = GitEntries::new();
    let tracked = parent.map_or(&empty, |commit| &commit.leaves);
    let mut working = BTreeMap::new();
    working_files(&ord.work(), "", &mut working);
    let clean_story = tracked
        .get(STORY)
        .filter(|(_, blob)| working.get(STORY) == Some(blob));
    let mut expected = Vec::new();
    for (path, (_, blob)) in tracked {
        match working.remove(path) {
            None => expected.push(format!(" D {path}")),
            Some(id) if id != *blob => expected.push(format!(" M {path}")),
            Some(_) => {}
        }
    }
    for path in working.keys() {
        if !path.ends_with(".ignored") && !path.ends_with(".local") {
            expected.push(format!("?? {path}"));
        }
    }
    let mut output = status_porcelain(ord);
    let modified_story = format!(" M {STORY}");
    if let Some((mode, blob)) = clean_story.filter(|_| {
        output
            .split(|byte| *byte == 0)
            .any(|row| row == modified_story.as_bytes())
    }) {
        refresh_story_stat(ord, *mode, blob);
        output = status_porcelain(ord);
    }
    expected.sort_unstable();
    let mut actual: Vec<_> = std::str::from_utf8(&output)
        .unwrap()
        .split_terminator('\0')
        .collect();
    actual.sort_unstable();
    assert_eq!(
        actual,
        expected.iter().map(String::as_str).collect::<Vec<_>>(),
        "Git porcelain disagrees with the working bytes",
    );
}

fn object_catalog(ord: &OrdHarness) -> (HashSet<GitId>, Vec<String>) {
    let catalog = git_ok(
        ord,
        &[
            "cat-file",
            "--batch-all-objects",
            "--batch-check=%(objecttype) %(objectname)",
        ],
    );
    let mut commits = HashSet::new();
    let mut trees = Vec::new();
    for row in std::str::from_utf8(&catalog).unwrap().lines() {
        if let Some(id) = row.strip_prefix("commit ") {
            commits.insert(oid(id));
        } else if let Some(id) = row.strip_prefix("tree ") {
            trees.push(id.to_owned());
        }
    }
    (commits, trees)
}

#[derive(Clone)]
struct OracleState {
    protected: Refs,
    observed: Option<Observed>,
    head: HeadState,
    verified: HashMap<ObjectId, Verified>,
    trees: HashMap<GitId, Vec<u8>>,
}

struct Oracle<'a> {
    ord: &'a OrdHarness,
    protected: Refs,
    observed: Option<Observed>,
    head: HeadState,
    verified: HashMap<ObjectId, Verified>,
    trees: HashMap<GitId, Vec<u8>>,
}

impl<'a> Oracle<'a> {
    fn new(ord: &'a OrdHarness, seeded: bool, protected: Refs, observed: Option<Observed>) -> Self {
        let head = if seeded {
            HeadState::Attached(TOPIC.as_bytes().to_vec())
        } else {
            HeadState::Unborn(MAIN.as_bytes().to_vec())
        };
        Self {
            ord,
            protected,
            observed,
            head,
            verified: HashMap::new(),
            trees: HashMap::new(),
        }
    }

    fn from_state(ord: &'a OrdHarness, state: OracleState) -> Self {
        Self {
            ord,
            protected: state.protected,
            observed: state.observed,
            head: state.head,
            verified: state.verified,
            trees: state.trees,
        }
    }

    fn into_state(self) -> OracleState {
        OracleState {
            protected: self.protected,
            observed: self.observed,
            head: self.head,
            verified: self.verified,
            trees: self.trees,
        }
    }

    fn check_fsck(&self) {
        // These repositories never get a commit-graph or multi-pack index, so
        // skip the two verify processes fsck would start for them.
        git_ok(
            self.ord,
            &[
                "-c",
                "core.commitGraph=false",
                "-c",
                "core.multiPackIndex=false",
                "fsck",
                "--strict",
            ],
        );
    }

    fn check(&mut self, step: &str) -> Option<ObjectId> {
        let repo = Repo::open(&self.ord.work(), LockMode::Read).unwrap();
        let (index, _) = OpIndex::open_read_only(&repo).unwrap();
        let view: View = load(&repo, index.current_view().unwrap());
        let working: Change = load(&repo, &view.working_copy);
        let exportable = exportable(&repo, &view, &working);

        let mut recorded = HashSet::new();
        let mut ids = HashSet::new();
        let mut unverified = Vec::new();
        let mut last_sync = None;
        for sync in sync_records(&repo, &index) {
            for id in &sync.commits {
                let commit: GitCommitRecord = load(&repo, id);
                assert!(
                    recorded.insert(commit.revision.clone()),
                    "revision exported twice",
                );
                assert!(
                    ids.insert(commit.id.clone()),
                    "commit used by multiple revisions",
                );
                assert_ne!(
                    commit.revision, view.working_copy,
                    "working-copy revision exported",
                );
                if let Some(previous) = self.verified.get(&commit.revision) {
                    assert_eq!(previous.id, commit.id);
                } else {
                    assert!(
                        exportable.contains(&commit.revision),
                        "non-exportable revision"
                    );
                    unverified.push(commit);
                }
            }
            last_sync = Some(sync);
        }
        assert!(
            exportable.is_subset(&recorded),
            "{step}: exportable revision missing"
        );
        let (commits, tree_ids) = object_catalog(self.ord);
        assert_eq!(
            commits, ids,
            "{step}: Git contains missing or unrecorded commits, including dangling ones",
        );

        if !unverified.is_empty() {
            let missing_trees: Vec<String> = tree_ids
                .into_iter()
                .filter(|hex| !self.trees.contains_key(&oid(hex)))
                .collect();
            for (hex, (kind, body)) in cat_file_batch(self.ord, &missing_trees).unwrap() {
                assert_eq!(
                    kind, "tree",
                    "{step}: unexpected object type for tree {hex}"
                );
                self.trees.insert(oid(&hex), body);
            }
            for commit in unverified {
                let verified = verify_commit(
                    &repo,
                    &self.verified,
                    &self.trees,
                    self.observed.as_ref(),
                    &commit,
                );
                self.verified.insert(commit.revision, verified);
            }
        }

        let managed: Refs = view
            .branches()
            .iter()
            .map(|(name, id)| (ref_name(name), self.verified[id].id.clone()))
            .collect();
        let mut expected = self.protected.clone();
        expected.extend(managed.clone());
        assert_eq!(
            actual_refs(self.ord),
            expected,
            "{step}: refs disagree with the View",
        );
        let first = working.parents.first();
        let parent = first.map(|id| &self.verified[id]);
        self.head = check_head(self.ord, &self.head, parent, &managed);
        let sync = last_sync.expect("colocated command must have recorded a sync point");
        assert_eq!(sync.head, self.head);
        assert_eq!(
            sync.refs(),
            managed
                .into_iter()
                .map(|(name, id)| (name.into_bytes(), id))
                .collect::<Vec<_>>(),
        );
        check_status(self.ord, parent);
        first.cloned()
    }
}

/// The base has no branch CLI. Record a signed branch-only View edit before
/// running the ordinary writing `ord status` command to snapshot and export it.
fn move_branches(ord: &OrdHarness, anchor: &ObjectId, remove_main: bool) {
    let repo = Repo::open(&ord.work(), LockMode::Write).unwrap();
    let (mut index, _) = OpIndex::open(&repo).unwrap();
    let view: View = load(&repo, index.current_view().unwrap());
    let working: Change = load(&repo, &view.working_copy);
    let revision = put(
        &repo,
        &Change {
            predecessors: vec![view.working_copy.clone()],
            ..working
        },
    );
    let mut branches = view.branches().to_vec();
    branches.retain(|(name, _)| name.as_slice() != b"main");
    if !remove_main {
        branches.push((b"main".to_vec(), anchor.clone()));
    }
    branches.push((b"parked:topic:2".to_vec(), anchor.clone()));
    let next = View::new(revision.clone(), branches).unwrap();
    let signer = device_signer(&repo, &KeyStore::file(ord.key_dir()), &mut Vec::new()).unwrap();
    record(
        &repo,
        &mut index,
        &signer,
        op_type::RESTORE,
        &next,
        &[revision],
        None,
    )
    .unwrap();
}

#[derive(Clone, Copy, Debug)]
enum Step {
    Save,
    Restore,
    Move,
}

fn edit(ord: &OrdHarness, position: usize, input: u64) {
    let story = ord.work().join(STORY);
    match input % 3 {
        0 => match fs::read_to_string(&story) {
            Ok(bytes) => {
                let lf = bytes.replace("\r\n", "\n");
                let edited = if lf == bytes {
                    lf.replace('\n', "\r\n")
                } else {
                    lf
                };
                fs::write(&story, edited).unwrap();
            }
            Err(error) if error.kind() == ErrorKind::NotFound => {}
            Err(error) => panic!("read {STORY}: {error}"),
        },
        1 => fs::write(story, format!("edit {position}\r\n{input:x}\n")).unwrap(),
        _ => match fs::remove_file(story) {
            Ok(()) => {}
            Err(error) if error.kind() == ErrorKind::NotFound => {}
            Err(error) => panic!("remove {STORY}: {error}"),
        },
    }
    fs::write(
        ord.work().join(format!("draft {position}.txt")),
        format!("{input:x}\r\n"),
    )
    .unwrap();
}

fn write_static_fixtures(ord: &OrdHarness) {
    fs::create_dir(ord.work().join("stable")).unwrap();
    for (name, bytes) in [
        (".gitattributes", ATTRIBUTES),
        (".gitignore", b"*.ignored\n"),
        ("stable/keep.txt", b"keep these CRLFs\r\n"),
        ("scratch.ignored", b"ignored by .gitignore\n"),
        ("scratch.local", b"ignored by info/exclude\n"),
    ] {
        fs::write(ord.work().join(name), bytes).unwrap();
    }
}

struct ExportTemplates {
    unseeded: (RepoTemplate, OracleState),
    seeded: (RepoTemplate, OracleState),
}

impl ExportTemplates {
    fn new() -> Self {
        let mut unseeded_state = None;
        let unseeded_repo = RepoTemplate::new("git-export-template-unseeded", |ord| {
            let (protected, observed) = setup(ord, false);
            assert!(observed.is_none());
            let mut oracle = Oracle::new(ord, false, protected, observed);
            ord_ok(ord, &["git", "sync"]);
            oracle.check("initial sync");
            write_static_fixtures(ord);
            unseeded_state = Some(oracle.into_state());
        });
        let mut seeded_state = None;
        let seeded_repo =
            RepoTemplate::sharing_keys("git-export-template-seeded", unseeded_repo.ord(), |ord| {
                let (protected, observed) = setup(ord, true);
                assert!(observed.is_some());
                let mut oracle = Oracle::new(ord, true, protected, observed);
                ord_ok(ord, &["git", "sync"]);
                oracle.check("initial sync");
                write_static_fixtures(ord);
                seeded_state = Some(oracle.into_state());
            });
        Self {
            unseeded: (
                unseeded_repo,
                unseeded_state.expect("unseeded template state"),
            ),
            seeded: (seeded_repo, seeded_state.expect("seeded template state")),
        }
    }

    fn instantiate(&self, seeded: bool) -> (OrdHarness, OracleState) {
        let (template, state) = if seeded { &self.seeded } else { &self.unseeded };
        (template.instantiate("git-export"), state.clone())
    }
}

/// Runs one case in `ord` starting from a pre-synced template with static
/// fixtures already written and `state` populated from the initial sync check.
fn run_case_from_synced(seed: u64, ord: OrdHarness, state: OracleState) {
    use Step::{Move, Restore, Save};
    const ORDERS: [[Step; 3]; 6] = [
        [Save, Restore, Move],
        [Save, Move, Restore],
        [Restore, Save, Move],
        [Restore, Move, Save],
        [Move, Save, Restore],
        [Move, Restore, Save],
    ];
    let mut oracle = Oracle::from_state(&ord, state);

    fs::write(ord.work().join(STORY), format!("first {seed:x}\r\n")).unwrap();
    ord_ok(&ord, &["save", "-m", "first"]);
    let anchor = oracle.check("first save").unwrap();

    let mut story_in_parent = true;
    let order = ORDERS[usize::try_from(seed % 6).unwrap()];
    for (position, step) in order.into_iter().enumerate() {
        let input = seed.rotate_right(u32::try_from(13 * (position + 1)).unwrap());
        edit(&ord, position, input);
        match step {
            Save => {
                ord_ok(&ord, &["save", "--allow-empty", "-m", "next"]);
                story_in_parent = ord.work().join(STORY).exists();
            }
            Restore => {
                let path = if input & 1 == 0 && (story_in_parent || ord.work().join(STORY).exists())
                {
                    STORY
                } else {
                    "stable/keep.txt"
                };
                ord_ok(&ord, &["restore", "--from", "@-", path]);
            }
            Move => {
                move_branches(&ord, &anchor, input & 1 == 0);
                ord_ok(&ord, &["status"]);
            }
        }
        oracle.check(&format!("seed {seed:#018x}, step {position}: {step:?}"));
    }
    oracle.check_fsck();
}

/// Runs one seeded case in `ord` from scratch, including initial `git sync`,
/// initial oracle verification, and static fixture writes.
fn run_case_with_setup(
    seed: u64,
    ord: OrdHarness,
    seeded: bool,
    protected: Refs,
    observed: Option<Observed>,
) {
    let state = {
        let mut oracle = Oracle::new(&ord, seeded, protected, observed);
        ord_ok(&ord, &["git", "sync"]);
        oracle.check("initial sync");
        write_static_fixtures(&ord);
        oracle.into_state()
    };
    run_case_from_synced(seed, ord, state);
}

#[test]
fn crlf_only_edit_after_save_and_restore_is_clean() {
    let seed: u64 = 8_475_185_118_070_501_896;
    let seeded = seed.rotate_right(8).is_multiple_of(4);
    let ord = OrdHarness::new("git-export");
    let (protected, observed) = setup(&ord, seeded);
    run_case_with_setup(seed, ord, seeded, protected, observed);
}

const EXPORT_SHARD_SEEDS: [u64; 8] = [
    0xbf38_126d_e450_97ca,
    0x45c9_fea0_8361_d27b,
    0x81e4_5a30_69cf_0b28,
    0x2a70_d693_ce18_5bf4,
    0x7c19_4e82_b50a_3d6f,
    0xd3a6_08f1_942e_75c1,
    0x59b2_e74c_018d_f63a,
    0x1e84_c35b_7a90_42ed,
];

fn exported_history_is_what_git_expects_shard(shard: usize) {
    let count = u32::try_from(
        common::shard_indices_with_offset(
            common::cases(100),
            shard,
            EXPORT_SHARD_SEEDS.len(),
            common::shard_offset("prop_git_export"),
        )
        .len(),
    )
    .expect("shard case count fits in u32");
    if count == 0 && std::env::var_os("ORD_TEST_SEEDS").is_none() {
        return;
    }
    let templates = ExportTemplates::new();
    common::run_property_shard(
        count,
        EXPORT_SHARD_SEEDS[shard],
        || any::<u64>().no_shrink(),
        |&seed| {
            let seeded = seed.rotate_right(8).is_multiple_of(4);
            let (ord, state) = templates.instantiate(seeded);
            run_case_from_synced(seed, ord, state);
            Ok(())
        },
    )
    .unwrap_or_else(|failure| panic!("{failure}"));
}

// Feature: m3-colocated-git, Property 7: Exported history is what Git expects
//
// 100 cases across 8 shards, sharing one Device_Key per shard and run in parallel.
#[test]
fn exported_history_is_what_git_expects_shard_0() {
    exported_history_is_what_git_expects_shard(0);
}

#[test]
fn exported_history_is_what_git_expects_shard_1() {
    exported_history_is_what_git_expects_shard(1);
}

#[test]
fn exported_history_is_what_git_expects_shard_2() {
    exported_history_is_what_git_expects_shard(2);
}

#[test]
fn exported_history_is_what_git_expects_shard_3() {
    exported_history_is_what_git_expects_shard(3);
}

#[test]
fn exported_history_is_what_git_expects_shard_4() {
    exported_history_is_what_git_expects_shard(4);
}

#[test]
fn exported_history_is_what_git_expects_shard_5() {
    exported_history_is_what_git_expects_shard(5);
}

#[test]
fn exported_history_is_what_git_expects_shard_6() {
    exported_history_is_what_git_expects_shard(6);
}

#[test]
fn exported_history_is_what_git_expects_shard_7() {
    exported_history_is_what_git_expects_shard(7);
}
