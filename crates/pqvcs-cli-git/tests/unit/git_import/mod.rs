use pqvcs_cli_core::keys::SignerProvider;
use pqvcs_cli_core::repo::Repo;
use pqvcs_cli_core::wc::state::{Entry, PathState, WcState};
use pqvcs_cli_core::wc::tree::TreeCache;
use pqvcs_cli_core::CliError;
use pqvcs_cli_git::git::attributes::{Attributes, AttributesLoader};
use pqvcs_cli_git::git::binary::Git;
use pqvcs_cli_git::git::config::{self, GitConfig};
use pqvcs_cli_git::git::convert::AttributeScratch;
use pqvcs_cli_git::git::import::fast_files::{fast_files_state_with_mapping, FastFilesRead};
use pqvcs_cli_git::git::import::import_tree::{flatten_tree, flatten_tree_cached};
use pqvcs_cli_git::git::import::move_checkout::{
    checkout_tree_for_move, CheckoutMove, TargetTreeReuse,
};
use pqvcs_cli_git::git::import::probe::ProbeCache;
use pqvcs_cli_git::git::import::probe::{
    attribute_probe_tree, take_attribute_probe_tree_reads, take_conversion_dir_enters,
};
use pqvcs_cli_git::git::import::tree_budget::{
    take_tree_budget_reads, validate_git_tree_budget, TreeBudgetCache,
};
use pqvcs_cli_git::git::import::tree_cache::{take_parsed_git_tree_misses, ParsedGitTreeCache};
use pqvcs_cli_git::git::import::walk::foreign_warning;
use pqvcs_cli_git::git::objects::{CatFile, GitTreeEntry};
use pqvcs_cli_git::git::refs::{self, GitState};
use pqvcs_cli_git::git::{GitUnavailablePolicy, MAX_GIT_CONFIG_BYTES, MAX_SHALLOW_FILE_BYTES};
use pqvcs_kernel::chunk::{store_file, ChunkerParams};
use pqvcs_kernel::git::{
    git_object_id, parse_commit_body, GitId, GitObjectType, ObjectFormat, Origin,
};
use pqvcs_kernel::hash::ObjectId;
use pqvcs_kernel::history::{ChangeId, Tree, TreeEntry};
use pqvcs_kernel::store::ObjectStore;
use pqvcs_kernel::KernelError;
use std::collections::{BTreeMap, BTreeSet, HashMap};

use pqvcs_cli_core::ops::test_support::{fixture, init};
use pqvcs_cli_core::wc::state::WcRecord;
use pqvcs_cli_git::git::binary::test_support::{isolate_git_env, real_git, EnvGuard};
use pqvcs_cli_git::git::import::{
    available_commit_tree, filter_wc_state, flatten_git_tree, has_pending_import, import,
    import_with_context_and_policy, load, prepare_import, revision_reaches, shallow_commits, store,
    store_blob, take_checkout_move_git_tree_reads, take_checkout_move_ord_tree_loads,
    take_flatten_tree_calls, AttrReuse, Conversion, GitTreeShape, IMPORT_LIMIT_ENV,
};
use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::git::{GitCommitRecord, GitLink, GitSyncRecord};
use pqvcs_kernel::history::{Change, EntryKind, View};
use std::fs;
use std::io::Write;
use std::process::Command;

fn git(root: &std::path::Path, args: &[&str]) -> Vec<u8> {
    let out = real_git(root, args);
    assert!(out.status.success(), "git {args:?}: {out:?}");
    out.stdout
}

fn git_stdin(root: &std::path::Path, args: &[&str], input: &[u8]) -> Vec<u8> {
    let mut command = Command::new("git");
    pqvcs_cli_core::env::apply_to_command(&mut command);
    let mut child = command
        .current_dir(root)
        .args(args)
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .spawn()
        .unwrap();
    child.stdin.as_mut().unwrap().write_all(input).unwrap();
    let out = child.wait_with_output().unwrap();
    assert!(out.status.success(), "git {args:?}: {out:?}");
    out.stdout
}

fn root(f: &pqvcs_cli_core::ops::test_support::Fixture) -> std::path::PathBuf {
    f._dir.0.clone()
}

fn init_git(f: &pqvcs_cli_core::ops::test_support::Fixture) {
    let root = root(f);
    git(&root, &["init", "-q"]);
    git(&root, &["symbolic-ref", "HEAD", "refs/heads/main"]);
}

fn commit_empty(f: &pqvcs_cli_core::ops::test_support::Fixture, message: &str) -> String {
    let root = root(f);
    git(
        &root,
        &[
            "-c",
            "maintenance.auto=false",
            "commit",
            "--allow-empty",
            "-qm",
            message,
        ],
    );
    text(&git(&root, &["rev-parse", "HEAD"]))
}

fn text(bytes: &[u8]) -> String {
    std::str::from_utf8(bytes).unwrap().trim().to_string()
}

fn import_now(f: &mut pqvcs_cli_core::ops::test_support::Fixture) {
    import(&f.repo, &mut f.idx, &f.device).unwrap();
}

fn latest_sync(f: &pqvcs_cli_core::ops::test_support::Fixture) -> GitSyncRecord {
    let id = f.idx.git_syncs().last().unwrap();
    GitSyncRecord::decode(&f.repo.store().get(id).unwrap()).unwrap()
}

fn object<T: Canonical>(f: &pqvcs_cli_core::ops::test_support::Fixture, id: &ObjectId) -> T {
    T::decode(&f.repo.store().get(id).unwrap()).unwrap()
}

fn change(f: &pqvcs_cli_core::ops::test_support::Fixture, id: &ObjectId) -> Change {
    object(f, id)
}

fn flat(
    f: &pqvcs_cli_core::ops::test_support::Fixture,
    tree: &ObjectId,
) -> BTreeMap<Vec<u8>, Entry> {
    let mut out = BTreeMap::new();
    flatten_tree(f.repo.store(), tree, b"", &mut out).unwrap();
    out
}

fn start_repo(name: &str) -> (pqvcs_cli_core::ops::test_support::Fixture, EnvGuard) {
    let _ = name;
    let mut f = fixture();
    let mut env = EnvGuard::new();
    isolate_git_env(&mut env, &f._dir.0);
    env.remove("ORD_GIT");
    init(&mut f);
    init_git(&f);
    (f, env)
}

fn commit_tree(
    f: &pqvcs_cli_core::ops::test_support::Fixture,
    parent: &str,
    message: &str,
) -> String {
    let root = root(f);
    let tree = text(&git(&root, &["rev-parse", &format!("{parent}^{{tree}}")]));
    text(&git(
        &root,
        &["commit-tree", &tree, "-p", parent, "-m", message],
    ))
}

fn branch_revision(f: &pqvcs_cli_core::ops::test_support::Fixture, branch: &[u8]) -> ObjectId {
    current_view(f)
        .branches()
        .iter()
        .find(|(name, _)| name == branch)
        .map(|(_, revision)| revision.clone())
        .unwrap()
}

fn mapped_git(f: &pqvcs_cli_core::ops::test_support::Fixture, revision: &ObjectId) -> String {
    let mapping = pqvcs_cli_git::git::mapping::load(&f.repo, &f.idx).unwrap();
    hex::encode(mapping.git_for_revision(revision).unwrap().bytes())
}

fn build_shared_subtree_dag(root: &std::path::Path, levels: usize) -> (GitId, GitId) {
    let blob_hex = text(&git_stdin(
        root,
        &["hash-object", "-w", "--stdin"],
        b"marker\n",
    ));
    let mut tree_hex = text(&git_stdin(
        root,
        &["mktree"],
        format!("100644 blob {blob_hex}\tf.txt\n").as_bytes(),
    ));
    for _ in 0..levels {
        tree_hex = text(&git_stdin(
            root,
            &["mktree"],
            format!("040000 tree {tree_hex}\ta\n040000 tree {tree_hex}\tb\n").as_bytes(),
        ));
    }
    let commit_hex = text(&git(
        root,
        &["commit-tree", &tree_hex, "-m", "shared-subtree DAG"],
    ));
    git(root, &["update-ref", "refs/heads/main", &commit_hex]);
    (parse_git_id(&tree_hex), parse_git_id(&commit_hex))
}

fn build_nested_git_tree(root: &std::path::Path, levels: usize) -> (GitId, GitId) {
    let mut stream = String::with_capacity(levels * 2 + 160);
    stream.push_str(
        "commit refs/heads/main\n\
         mark :1\n\
         committer Test <test@example.com> 0 +0000\n\
         data 16\n\
         deep nested tree\n\
         M 100644 inline ",
    );
    for _ in 0..levels {
        stream.push_str("d/");
    }
    stream.push_str(
        "f.txt\n\
         data 5\n\
         deep\n\
         \n\
         get-mark :1\n\
         ls :1 \"\"\n\
         done\n",
    );
    let out = text(&git_stdin(
        root,
        &["fast-import", "--quiet", "--done"],
        stream.as_bytes(),
    ));
    let mut lines = out.lines();
    let commit_hex = lines.next().expect("fast-import commit mark").trim();
    let tree_line = lines.next().expect("fast-import root tree");
    let tree_hex = tree_line
        .strip_prefix("040000 tree ")
        .expect("fast-import tree line prefix")
        .trim();
    (parse_git_id(tree_hex), parse_git_id(commit_hex))
}

fn current_view(f: &pqvcs_cli_core::ops::test_support::Fixture) -> View {
    object(f, f.idx.current_view().unwrap())
}

fn parse_git_id(hex_str: &str) -> GitId {
    let bytes = hex::decode(hex_str.trim()).unwrap();
    GitId::new(ObjectFormat::Sha1, &bytes).unwrap()
}

fn collect_object_files(objects_dir: &std::path::Path) -> BTreeSet<std::path::PathBuf> {
    let mut out = BTreeSet::new();
    let mut stack = vec![objects_dir.to_path_buf()];
    while let Some(dir) = stack.pop() {
        let Ok(entries) = fs::read_dir(&dir) else {
            continue;
        };
        for entry in entries.flatten() {
            let path = entry.path();
            if path.is_dir() {
                stack.push(path);
            } else {
                out.insert(path);
            }
        }
    }
    out
}

/// Reference implementation of the flat-merge checkout semantics for parity tests.
#[allow(clippy::too_many_arguments)]
fn reference_checkout_tree_for_move(
    repo: &Repo,
    git_bin: &Git,
    cfg: &GitConfig,
    reader: &mut CatFile,
    empty_tree: &ObjectId,
    old_commit: Option<&GitId>,
    new_commit: &GitId,
    old_working_tree: &ObjectId,
    fallback_tree: &ObjectId,
) -> ObjectId {
    let old_git_tree = match old_commit {
        None => None,
        Some(commit) => {
            let Some(tree) = available_commit_tree(reader, commit).unwrap() else {
                return fallback_tree.clone();
            };
            Some(tree)
        }
    };
    let body = pqvcs_cli_git::git::import::walk::object(reader, new_commit, GitObjectType::Commit)
        .unwrap();
    let parsed = parse_commit_body(new_commit.format(), &body).unwrap();
    let mut probe_cache = HashMap::new();
    let mut budget_cache = TreeBudgetCache::new();
    let mut tree_cache = ParsedGitTreeCache::default();
    let probe = attribute_probe_tree(
        repo,
        repo.store(),
        reader,
        cfg.object_format,
        &parsed.tree,
        old_git_tree.as_ref(),
        Some(old_working_tree),
        &mut probe_cache,
        &mut tree_cache,
    )
    .unwrap();
    let attr_tree = probe.unwrap_or_else(|| empty_tree.clone());
    let attrs = Attributes::from_tree(repo, &attr_tree, cfg).unwrap();
    let mut scratch = AttributeScratch::new(repo, cfg);
    let mut conversion = Conversion {
        repo,
        store: repo.store(),
        git: git_bin,
        cfg,
        attrs: &attrs,
        attr_reuse: AttrReuse::Ignore,
        reader,
        budget_cache: &mut budget_cache,
        tree_cache: &mut tree_cache,
        inherited: &[],
        scratch: &mut scratch,
        foreign: Vec::new(),
        warnings: Vec::new(),
        pending_smudge: Vec::new(),
        pending_trees: Vec::new(),
    };
    let converted = conversion
        .directory(
            &parsed.tree,
            b"",
            old_git_tree.as_ref(),
            Some(old_working_tree),
            new_commit,
        )
        .unwrap();

    let flatten_keep = |tree_id: &ObjectId| -> BTreeMap<Vec<u8>, Entry> {
        let root: Tree = load(repo.store(), tree_id).unwrap();
        let mut out = BTreeMap::new();
        pqvcs_cli_core::wc::tree::flatten(
            repo.store(),
            &root,
            &mut out,
            None,
            pqvcs_cli_core::wc::tree::EmptyDirs::Keep,
        )
        .unwrap();
        out
    };
    let converted_flat = flatten_keep(&converted);
    let old_working_flat = flatten_keep(old_working_tree);
    let mut hybrid = old_working_flat.clone();
    let mut old_shape = GitTreeShape::default();
    if let Some(tree) = old_git_tree.as_ref() {
        flatten_git_tree(
            reader,
            cfg.object_format,
            tree,
            b"",
            true,
            &mut budget_cache,
            &mut tree_cache,
            &mut old_shape,
        )
        .unwrap();
    }
    let mut new_shape = GitTreeShape::default();
    flatten_git_tree(
        reader,
        cfg.object_format,
        &parsed.tree,
        b"",
        true,
        &mut budget_cache,
        &mut tree_cache,
        &mut new_shape,
    )
    .unwrap();

    let mut paths = BTreeSet::new();
    paths.extend(old_shape.leaves.keys().cloned());
    paths.extend(new_shape.leaves.keys().cloned());
    let mut updated_target_paths = BTreeSet::new();
    for path in paths {
        if old_shape.leaves.get(&path) == new_shape.leaves.get(&path) {
            continue;
        }
        if new_shape.leaves.contains_key(&path) {
            updated_target_paths.insert(path.clone());
        }
        if let Some(entry) = converted_flat.get(&path) {
            hybrid.insert(path.clone(), entry.clone());
        } else {
            hybrid.remove(&path);
        }
    }
    let local_only: Vec<Vec<u8>> = old_working_flat
        .into_keys()
        .filter(|p| !old_shape.leaves.contains_key(p) && !new_shape.leaves.contains_key(p))
        .collect();
    for path in local_only {
        let mut prefix = path.clone();
        prefix.push(b'/');
        let has_desc = updated_target_paths
            .range(prefix.clone()..)
            .next()
            .is_some_and(|cand| cand.starts_with(&prefix));
        let has_anc = path.iter().enumerate().any(|(i, b)| {
            *b == b'/'
                && path
                    .get(..i)
                    .is_some_and(|anc| updated_target_paths.contains(anc))
        });
        if has_desc || has_anc {
            hybrid.remove(&path);
        }
    }
    hybrid.retain(|_, entry| entry.kind != EntryKind::Directory);
    for path in &new_shape.empty_dirs {
        let mut prefix = path.clone();
        prefix.push(b'/');
        let blocked = hybrid.contains_key(path)
            || hybrid
                .range(prefix.clone()..)
                .next()
                .is_some_and(|(cand, _)| cand.starts_with(&prefix))
            || path.iter().enumerate().any(|(i, b)| {
                *b == b'/' && path.get(..i).is_some_and(|anc| hybrid.contains_key(anc))
            });
        if !blocked {
            hybrid.insert(
                path.clone(),
                Entry {
                    kind: EntryKind::Directory,
                    target: empty_tree.clone(),
                },
            );
        }
    }
    pqvcs_cli_core::wc::tree::build_tree(repo.store(), &hybrid).unwrap()
}

struct FailingSigner;

impl SignerProvider for FailingSigner {
    fn resolve(&self) -> Result<&pqvcs_cli_core::keys::Signer, CliError> {
        Err(CliError::Io {
            path: std::path::PathBuf::from("signer"),
            source: std::io::Error::other("injected signer failure"),
        })
    }
}

fn seed_special_wc_state(repo: &Repo, before: &BTreeMap<Vec<u8>, Entry>) -> Vec<u8> {
    let mut state = WcState::new(10);
    if let Some(entry) = before.get(b"same.txt".as_slice()) {
        state.records.insert(
            b"same.txt".to_vec(),
            WcRecord {
                state: PathState::Unmaterialized {
                    entry: entry.clone(),
                    reason: b"keep".to_vec(),
                },
                size: 0,
                mtime_ns: 0,
                fingerprint: None,
            },
        );
    }
    state.records.insert(
        b"changed.txt".to_vec(),
        WcRecord {
            state: PathState::Unmaterialized {
                entry: before[b"changed.txt".as_slice()].clone(),
                reason: b"unmat".to_vec(),
            },
            size: 0,
            mtime_ns: 0,
            fingerprint: None,
        },
    );
    state.records.insert(
        b"pending.txt".to_vec(),
        WcRecord {
            state: PathState::Pending {
                wanted: Some(before[b"pending.txt".as_slice()].clone()),
                disk: before[b"pending.txt".as_slice()].target.clone(),
                reason: b"pending".to_vec(),
            },
            size: 1,
            mtime_ns: 1,
            fingerprint: None,
        },
    );
    state.records.insert(
        b"conflict.txt".to_vec(),
        WcRecord {
            state: PathState::ConflictWritten {
                conflict: before[b"conflict.txt".as_slice()].target.clone(),
                written: None,
            },
            size: 0,
            mtime_ns: 0,
            fingerprint: None,
        },
    );
    state.save(repo).unwrap();
    fs::read(pqvcs_cli_core::wc::state::path(repo)).unwrap()
}

fn fast_files_state(repo: &Repo, format: pqvcs_kernel::git::ObjectFormat) -> Option<GitState> {
    let dirs = pqvcs_cli_git::git::colocate::resolve_git_dirs(repo.root()).ok()?;
    match fast_files_state_with_mapping(repo, &dirs.git_dir, &dirs.common_dir, format, None, None) {
        FastFilesRead::State(state) => Some(state),
        FastFilesRead::Fallback { .. } | FastFilesRead::Skipped => None,
    }
}

mod filter_reuse_tests;
mod lazy_tests;
mod overlay_tree_tests;
mod part_1;
mod part_2;
mod part_3;
mod sync_point_tests;
mod worktree_tests;
