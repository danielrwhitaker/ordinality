//! Read-only submodule state report (M9 R16).
//!
//! A submodule path is a `GitLink` entry in the Tree. Ord never writes the
//! path; this module only reads the submodule's `HEAD` so `ord status` can
//! tell the user to run `git submodule update`.

use std::fs;
use std::io::Read;
use std::path::{Path, PathBuf};

use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::git::GitLink;
use pqvcs_kernel::history::EntryKind;
use pqvcs_kernel::store::ObjectStore;

use pqvcs_cli_core::error::CliError;
use pqvcs_cli_core::wc::state::Entry;

/// Bound for the small Git files read here (`.git`, `HEAD`, a ref).
const MAX_SMALL_FILE: u64 = 4096;
/// Bound for `packed-refs`.
const MAX_PACKED_REFS: u64 = 4 * 1024 * 1024;

/// What the working tree holds at one submodule path.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SubmoduleWorktree {
    /// Missing or empty directory: `git submodule update --init` was not run.
    NotCheckedOut,
    /// A submodule checkout whose `HEAD` is this commit (lowercase hex).
    At(String),
    /// A checkout whose `HEAD` could not be read.
    Unreadable,
    /// Something other than a directory sits at the path.
    NotADirectory,
}

/// One submodule path: the commit the Tree records and what is on disk.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SubmoduleState {
    /// Tree path of the submodule.
    pub path: Vec<u8>,
    /// Recorded commit, lowercase hex.
    pub recorded: String,
    /// Working-tree observation.
    pub worktree: SubmoduleWorktree,
}

impl SubmoduleState {
    /// One status line (without the path), naming the Git command to run.
    pub fn describe(&self) -> String {
        let short = |hex: &str| hex.chars().take(12).collect::<String>();
        match &self.worktree {
            SubmoduleWorktree::NotCheckedOut => format!(
                "not checked out (recorded {}); run: ord git submodule update --init",
                short(&self.recorded)
            ),
            SubmoduleWorktree::At(head) if *head == self.recorded => {
                format!("at recorded commit {}", short(&self.recorded))
            }
            SubmoduleWorktree::At(head) => format!(
                "checked out at {}, recorded {}; run: ord git submodule update",
                short(head),
                short(&self.recorded)
            ),
            SubmoduleWorktree::Unreadable => format!(
                "checkout HEAD unreadable (recorded {})",
                short(&self.recorded)
            ),
            SubmoduleWorktree::NotADirectory => format!(
                "path is not a directory (recorded {})",
                short(&self.recorded)
            ),
        }
    }
}

/// Reports every `Submodule` entry of `entries` against the work tree at
/// `root`. Reads only; never writes under a submodule path.
pub fn report<'a, I, P>(
    store: &dyn ObjectStore,
    root: &Path,
    entries: I,
) -> Result<Vec<SubmoduleState>, CliError>
where
    I: IntoIterator<Item = (P, &'a Entry)>,
    P: AsRef<[u8]>,
{
    let mut out = Vec::new();
    for (path, entry) in entries {
        if entry.kind != EntryKind::Submodule {
            continue;
        }
        let path = path.as_ref();
        let link =
            GitLink::decode(&store.get(&entry.target)?).map_err(pqvcs_kernel::KernelError::from)?;
        out.push(SubmoduleState {
            path: path.to_vec(),
            recorded: hex::encode(link.id.bytes()),
            worktree: observe(&join_tree_path(root, path)),
        });
    }
    Ok(out)
}

fn join_tree_path(root: &Path, path: &[u8]) -> PathBuf {
    let text = String::from_utf8_lossy(path);
    root.join(text.replace('/', std::path::MAIN_SEPARATOR_STR))
}

/// Observes one submodule directory without following it into Git.
pub fn observe(dir: &Path) -> SubmoduleWorktree {
    let meta = match fs::symlink_metadata(dir) {
        Ok(meta) => meta,
        Err(_) => return SubmoduleWorktree::NotCheckedOut,
    };
    if !meta.is_dir() {
        return SubmoduleWorktree::NotADirectory;
    }
    let dot_git = dir.join(".git");
    let git_dir = match fs::symlink_metadata(&dot_git) {
        Ok(m) if m.is_dir() => dot_git,
        Ok(m) if m.is_file() => match read_gitdir_file(dir, &dot_git) {
            Some(path) => path,
            None => return SubmoduleWorktree::Unreadable,
        },
        Ok(_) => return SubmoduleWorktree::Unreadable,
        Err(_) => {
            let empty = fs::read_dir(dir).map(|mut it| it.next().is_none());
            return match empty {
                Ok(true) => SubmoduleWorktree::NotCheckedOut,
                _ => SubmoduleWorktree::Unreadable,
            };
        }
    };
    match read_head(&git_dir) {
        Some(head) => SubmoduleWorktree::At(head),
        None => SubmoduleWorktree::Unreadable,
    }
}

fn read_small(path: &Path, limit: u64) -> Option<String> {
    let mut text = String::new();
    fs::File::open(path)
        .ok()?
        .take(limit)
        .read_to_string(&mut text)
        .ok()?;
    Some(text)
}

fn read_gitdir_file(dir: &Path, dot_git: &Path) -> Option<PathBuf> {
    let text = read_small(dot_git, MAX_SMALL_FILE)?;
    let target = text.lines().next()?.strip_prefix("gitdir:")?.trim();
    let target = Path::new(target);
    Some(if target.is_absolute() {
        target.to_path_buf()
    } else {
        dir.join(target)
    })
}

fn is_hex_id(text: &str) -> bool {
    matches!(text.len(), 40 | 64) && text.bytes().all(|b| b.is_ascii_hexdigit())
}

fn read_head(git_dir: &Path) -> Option<String> {
    let head = read_small(&git_dir.join("HEAD"), MAX_SMALL_FILE)?;
    let head = head.trim();
    if is_hex_id(head) {
        return Some(head.to_ascii_lowercase());
    }
    let name = head.strip_prefix("ref:")?.trim();
    if name.split('/').any(|part| part.is_empty() || part == "..") {
        return None;
    }
    if let Some(text) = read_small(&git_dir.join(name), MAX_SMALL_FILE) {
        let id = text.trim();
        return is_hex_id(id).then(|| id.to_ascii_lowercase());
    }
    let packed = read_small(&git_dir.join("packed-refs"), MAX_PACKED_REFS)?;
    packed.lines().find_map(|line| {
        let (id, r) = line.split_once(' ')?;
        (r == name && is_hex_id(id)).then(|| id.to_ascii_lowercase())
    })
}
