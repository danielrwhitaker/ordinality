//! Cached last-index state and remembered `skip-worktree` persistence under `.ord/git/`.

use std::collections::BTreeSet;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};

use pqvcs_cli_core::repo::Repo;
use pqvcs_cli_core::CliError;
use pqvcs_kernel::git::{GitId, ObjectFormat};
use pqvcs_kernel::hash::HashAlgorithm;

use super::super::binary::Git;
use super::super::config::{GitConfig, RefStorage};
use super::{IndexSnapshot, SKIP_WORKTREE_FILE};
use crate::git::atomic_write::{atomic_write_with_retry, WriteDurability};

/// The rebuildable last-index cache file inside `.ord/git/`.
const LAST_INDEX_STATE_FILE: &str = "last-index-state";

/// Path to the optional last-index cache under `.ord/git/`.
pub(super) fn last_index_state_path(git: &Git) -> PathBuf {
    git.work_tree()
        .join(".ord")
        .join("git")
        .join(LAST_INDEX_STATE_FILE)
}

/// Reads the optional last-index cache. The file is only an optimization: if
/// it is absent, unreadable or malformed, the caller falls back to Git.
fn read_last_index_state(path: &Path) -> Option<(Vec<u8>, GitId)> {
    let text = fs::read_to_string(path).ok()?;
    let mut digest = None;
    let mut tree = None;
    for line in text.lines() {
        if let Some(value) = line.strip_prefix("state-sha384 = ") {
            digest = hex::decode(value).ok();
        } else if let Some(value) = line.strip_prefix("tree = ") {
            let bytes = hex::decode(value).ok()?;
            let format = match bytes.len() {
                20 => ObjectFormat::Sha1,
                32 => ObjectFormat::Sha256,
                _ => return None,
            };
            tree = GitId::new(format, &bytes).ok();
        }
    }
    Some((digest?, tree?))
}

/// A digest binding the tree ID to the exact index bytes. Binding both is
/// essential: a cache file whose tree field alone was edited or corrupted must
/// never make an unrelated index look clean.
fn index_state_digest(index: &[u8], tree: &GitId) -> Vec<u8> {
    let mut data = b"pqvcs/git-index-state/v1\0".to_vec();
    data.extend_from_slice(&(tree.bytes().len() as u64).to_be_bytes());
    data.extend_from_slice(tree.bytes());
    data.extend_from_slice(&(index.len() as u64).to_be_bytes());
    data.extend_from_slice(index);
    HashAlgorithm::Sha384.digest(&data)
}

/// The cached target tree when `snapshot` is byte-for-byte the index the
/// Bridge installed for `old_head_tree` after its last reset.
#[doc(hidden)]
pub fn cached_index_tree(
    git: &Git,
    snapshot: &IndexSnapshot,
    old_head_tree: Option<&GitId>,
) -> Option<GitId> {
    let bytes = snapshot.bytes.as_ref()?;
    let (digest, tree) = read_last_index_state(&last_index_state_path(git))?;
    if Some(&tree) != old_head_tree || digest != index_state_digest(bytes, &tree) {
        return None;
    }
    Some(tree)
}

/// Writes the last-index cache atomically. The digest is SHA-384 regardless
/// of Git's object format; it identifies index bytes and their tree together.
#[doc(hidden)]
pub fn write_last_index_state(path: &Path, index: &[u8], tree: &GitId) -> Result<(), CliError> {
    let text = format!(
        "format = 1\nstate-sha384 = {}\ntree = {}\n",
        hex::encode(index_state_digest(index, tree)),
        hex::encode(tree.bytes())
    );
    // The cache is rebuildable, so it does not pay for file and directory
    // fsyncs. The rename is still atomic to concurrent readers; after a power
    // loss the file may be absent or malformed, both of which fall back to Git.
    atomic_write_with_retry(path, text.as_bytes(), WriteDurability::NONE)
}

#[doc(hidden)]
pub fn state_path(repo: &Repo) -> PathBuf {
    repo.dir().join("git").join(SKIP_WORKTREE_FILE)
}

#[cfg(debug_assertions)]
std::thread_local! {
    static READ_MARKED_CALLS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
    static REPLACEMENT_REF_PROBE_CALLS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

#[cfg(debug_assertions)]
#[doc(hidden)]
pub fn reset_read_marked_count() {
    READ_MARKED_CALLS.with(|count| count.set(0));
}

#[cfg(debug_assertions)]
#[doc(hidden)]
pub fn read_marked_count() -> usize {
    READ_MARKED_CALLS.with(std::cell::Cell::get)
}

#[cfg(debug_assertions)]
#[doc(hidden)]
pub fn reset_replacement_ref_probe_count() {
    REPLACEMENT_REF_PROBE_CALLS.with(|count| count.set(0));
}

#[cfg(debug_assertions)]
#[doc(hidden)]
pub fn replacement_ref_probe_count() -> usize {
    REPLACEMENT_REF_PROBE_CALLS.with(std::cell::Cell::get)
}

/// Reads the remembered skip-worktree set; empty when the file is missing.
/// NUL-separated paths have no invalid encoding, so any content parses.
pub fn read_marked(path: &Path) -> Result<BTreeSet<Vec<u8>>, CliError> {
    #[cfg(debug_assertions)]
    READ_MARKED_CALLS.with(|count| count.set(count.get().saturating_add(1)));
    let bytes = match fs::read(path) {
        Ok(bytes) => bytes,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(BTreeSet::new()),
        Err(e) => return Err(CliError::io(path, e)),
    };
    Ok(bytes
        .split(|&b| b == 0)
        .filter(|p| !p.is_empty())
        .map(<[u8]>::to_vec)
        .collect())
}

/// Writes the remembered skip-worktree set, NUL-separated and sorted,
/// through a temporary file renamed into place.
pub fn write_marked(path: &Path, marked: &BTreeSet<Vec<u8>>) -> Result<(), CliError> {
    let mut bytes = Vec::new();
    for path in marked {
        bytes.extend_from_slice(path);
        bytes.push(0);
    }
    atomic_write_with_retry(path, &bytes, WriteDurability::FULL)
}

/// Whether Git replacement refs might affect a replacement-aware command in
/// this repository. Errs on the side of `true` whenever it cannot tell.
pub(crate) fn replacement_refs_may_apply(git: &Git, cfg: &GitConfig) -> bool {
    if !matches!(cfg.ref_storage, RefStorage::Files) {
        return true;
    }
    loose_replacement_refs_may_apply_in(git.common_dir())
}

/// Conservative check for whether Git replacement refs might apply when
/// [`GitConfig`] is unavailable. Treats reftable repositories (or unreadable
/// metadata) as potentially having replacement refs.
pub(crate) fn replacement_refs_may_apply_without_config(git: &Git) -> bool {
    let common = git.common_dir();
    match common.join("reftable").try_exists() {
        Ok(false) => {}
        _ => return true,
    }
    loose_replacement_refs_may_apply_in(common)
}

fn loose_replacement_refs_may_apply_in(common: &Path) -> bool {
    #[cfg(debug_assertions)]
    REPLACEMENT_REF_PROBE_CALLS.with(|count| count.set(count.get().saturating_add(1)));
    match fs::read_dir(common.join("refs").join("replace")) {
        Ok(mut entries) => {
            if entries.next().is_some() {
                return true;
            }
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => {}
        Err(_) => return true,
    }
    match fs::read(common.join("packed-refs")) {
        Ok(bytes) => bytes
            .windows(b" refs/replace/".len())
            .any(|w| w == b" refs/replace/"),
        Err(e) if e.kind() == io::ErrorKind::NotFound => false,
        Err(_) => true,
    }
}
