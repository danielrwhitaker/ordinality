//! One module per command (design.md, "CLI: commands"). Each command's
//! arguments are defined next to it, so `main.rs` only dispatches.

pub mod agent;
pub mod config;
pub mod git;
pub mod hosted;
pub mod init;
pub mod log;
pub mod proof_create;
pub mod proof_show;
pub mod proof_verify;
pub mod resolve;
pub mod restore;
pub mod save;
pub mod status;
pub(crate) mod tree_path;
pub mod undo;
pub mod undo_run;
pub mod verify;
pub mod version;
pub mod who;

use std::collections::HashSet;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};

use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::hash::ObjectId;
use pqvcs_kernel::history::{Change, View};
use pqvcs_kernel::record::op_type;
use pqvcs_kernel::store::ObjectStore;
use pqvcs_kernel::KernelError;
use pqvcs_keystore::KeyStore;

use crate::error::CliError;
use crate::git::mapping::{self, Mapping};
use crate::keys::Signer;
use crate::ops::OpIndex;
use crate::repo::Repo;
use crate::wc;
use crate::wc::scan::SnapshotReport;

/// Explicit directory context for running an `ord` command without mutating the
/// process working directory (`std::env::set_current_dir`).
///
/// - Default (neither `-C` nor `-R`): `repo_dir` and `external_dir` both equal
///   the caller's current directory; child commands inherit the caller's cwd.
/// - `-C <path>` (repeatable, Git-style): resolves each path relative to the
///   previous directory, validates that each step is an existing directory, and
///   uses that directory for repository discovery, repository-relative paths,
///   external paths, and `ord agent` child working directory.
/// - `-R` / `--repository <path>` (Jujutsu-style): validates and uses the
///   target directory for repository discovery and repository-relative paths,
///   while preserving the caller's current directory for external paths (such
///   as proof bundle outputs and `PQVCS_KEY_DIR`) and `ord agent` child
///   working directory.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RunContext {
    repo_dir: PathBuf,
    external_dir: PathBuf,
    child_dir: Option<PathBuf>,
}

impl RunContext {
    /// Builds a context from the process's current working directory with no
    /// `-C` or `-R` overrides.
    pub fn current() -> Result<Self, CliError> {
        Self::resolve(&[], None)
    }

    /// Resolves a context from global `-C` directories and/or `-R`/`--repository`
    /// without calling `std::env::set_current_dir`.
    pub fn resolve(directories: &[PathBuf], repository: Option<&Path>) -> Result<Self, CliError> {
        let caller_cwd = std::env::current_dir().map_err(|source| CliError::Io {
            path: PathBuf::from("<current directory>"),
            source,
        })?;
        Self::resolve_from(&caller_cwd, directories, repository)
    }

    /// Resolves a context starting from an explicit caller working directory.
    pub fn resolve_from(
        caller_cwd: &Path,
        directories: &[PathBuf],
        repository: Option<&Path>,
    ) -> Result<Self, CliError> {
        if !directories.is_empty() && repository.is_some() {
            return Err(KernelError::InvalidParams(
                "-C and -R/--repository cannot be used together",
            )
            .into());
        }
        let caller_abs = std::path::absolute(caller_cwd).map_err(|source| CliError::Io {
            path: caller_cwd.to_path_buf(),
            source,
        })?;
        if !directories.is_empty() {
            let mut effective = caller_abs;
            for dir in directories {
                effective = if dir.is_absolute() {
                    dir.clone()
                } else {
                    effective.join(dir)
                };
                ensure_existing_dir(&effective)?;
            }
            let effective = std::path::absolute(&effective).map_err(|source| CliError::Io {
                path: effective,
                source,
            })?;
            return Ok(Self {
                repo_dir: effective.clone(),
                external_dir: effective.clone(),
                child_dir: Some(effective),
            });
        }
        if let Some(repo_path) = repository {
            let candidate = if repo_path.is_absolute() {
                repo_path.to_path_buf()
            } else {
                caller_abs.join(repo_path)
            };
            ensure_existing_dir(&candidate)?;
            let repo_dir = std::path::absolute(&candidate).map_err(|source| CliError::Io {
                path: candidate,
                source,
            })?;
            return Ok(Self {
                repo_dir,
                external_dir: caller_abs,
                child_dir: None,
            });
        }
        Ok(Self {
            repo_dir: caller_abs.clone(),
            external_dir: caller_abs,
            child_dir: None,
        })
    }

    /// Directory passed to [`Repo::open`] for repository discovery.
    pub fn repo_dir(&self) -> &Path {
        &self.repo_dir
    }

    /// Effective working directory for resolving repository-relative paths.
    pub fn work_dir(&self) -> &Path {
        &self.repo_dir
    }

    /// Base directory for resolving external file paths (caller cwd under
    /// default and `-R`; effective `-C` directory under `-C`).
    pub fn external_dir(&self) -> &Path {
        &self.external_dir
    }

    /// Working directory override for `ord agent` child commands (`Some` under
    /// `-C`, `None` otherwise so the child inherits the caller's cwd).
    pub fn child_dir(&self) -> Option<&Path> {
        self.child_dir.as_deref()
    }

    /// Resolves an external path against [`Self::external_dir`] when relative.
    pub fn resolve_external(&self, path: &Path) -> PathBuf {
        if path.is_absolute() {
            path.to_path_buf()
        } else {
            self.external_dir.join(path)
        }
    }
}

fn ensure_existing_dir(path: &Path) -> Result<(), CliError> {
    let metadata = fs::metadata(path).map_err(|source| CliError::Io {
        path: path.to_path_buf(),
        source,
    })?;
    if !metadata.is_dir() {
        return Err(CliError::Io {
            path: path.to_path_buf(),
            source: io::Error::new(
                io::ErrorKind::NotADirectory,
                "target path is not a directory",
            ),
        });
    }
    Ok(())
}

/// What every writing command does before its own work, in this order
/// (M3 design.md, "Architecture"): retry Pending_Paths, resume a pending
/// Checkout, resume a colocated Git export, close dead Agent_Runs (signed by
/// the Device_Key from `key_store`), import from colocated Git, then Snapshot.
/// `include` is `ord save --include`'s paths, relative to the root and
/// `/`-separated, and empty for every other command.
pub fn prepare(
    repo: &Repo,
    idx: &mut OpIndex,
    signer: &Signer,
    key_store: &KeyStore,
    include: &[Vec<u8>],
) -> Result<SnapshotReport, CliError> {
    crate::keys::ensure_key_store_outside_repo(repo.root(), key_store)?;
    wc::checkout::retry_pending(repo, idx, signer)?;
    wc::checkout::resume(repo, idx, signer)?;
    let colocated = has_colocated_git(repo);
    if colocated {
        crate::git::sync::resume_export(repo, idx, signer)?;
    }
    agent::close_dead_runs(repo, idx, key_store, signer)?;
    if colocated {
        crate::git::sync::import_before_snapshot(repo, idx, signer)?;
    }
    wc::scan::snapshot_with(repo, idx, signer, include)
}

/// Whether the Bridge runs for this Repository (Requirement 4.8).
fn has_colocated_git(repo: &Repo) -> bool {
    crate::git::colocate::is_colocated(repo)
}

fn load_object<T: Canonical>(repo: &Repo, id: &ObjectId) -> Result<T, CliError> {
    Ok(T::decode(&repo.store().get(id)?).map_err(KernelError::from)?)
}

/// Whether any Revision reachable from the View, apart from the working-copy
/// change itself, has no mapped Git commit. Mapped revisions end the walk,
/// matching export's ancestry search.
fn mapping_lacks_exportable_revision(
    repo: &Repo,
    idx: &OpIndex,
    mapping: &Mapping,
    view: &View,
) -> Result<bool, CliError> {
    let working: Change = load_object(repo, &view.working_copy)?;
    let mut work: Vec<ObjectId> = working.parents.clone();
    work.extend(view.branches().iter().map(|(_, revision)| revision.clone()));
    let mut seen = HashSet::new();
    while let Some(revision) = work.pop() {
        if !seen.insert(revision.clone()) {
            continue;
        }
        if idx
            .creator(&revision)
            .is_some_and(|operation| operation.undone)
        {
            continue;
        }
        if mapping.git_for_revision(&revision).is_some() {
            continue;
        }
        return Ok(true);
    }
    Ok(false)
}

/// Whether this successful writing command needs a Git export: the first
/// sync, a View different from the last Git sync boundary, or an Exportable
/// Revision missing from the mapping.
fn export_needed(repo: &Repo, idx: &OpIndex, mapping: &Mapping) -> Result<bool, CliError> {
    if mapping.sync_point().is_none() {
        return Ok(true);
    }
    let current_id = idx.current_view().ok_or(KernelError::InvalidParams(
        "Git export needs a current view",
    ))?;
    let changed_since_import = idx
        .ops()
        .iter()
        .rev()
        .find(|op| matches!(op.op_type, op_type::GIT_IMPORT | op_type::GIT_EXPORT))
        .is_none_or(|op| op.output_view != *current_id);
    if changed_since_import {
        return Ok(true);
    }
    if crate::git::sync::marks_need_update(repo)? {
        return Ok(true);
    }
    let view: View = load_object(repo, current_id)?;
    mapping_lacks_exportable_revision(repo, idx, mapping, &view)
}

/// Completes a successful writing command while its repository lock is held:
/// export to colocated Git when the View, skip-worktree marks, or exportable
/// revision set requires it. Read-only commands never call this hook.
pub fn finish(repo: &Repo, idx: &mut OpIndex, signer: &Signer) -> Result<(), CliError> {
    if !has_colocated_git(repo) {
        return Ok(());
    }
    let mapping = mapping::load(repo, idx)?;
    if export_needed(repo, idx, &mapping)? {
        crate::git::sync::export(repo, idx, signer, &mapping)?;
    }
    Ok(())
}

/// Runs an explicit Git export for `ord git sync`, bypassing the fast-path
/// View/mapping gate so deferred ref updates retry once a blocking Git
/// operation finishes.
pub fn finish_sync(repo: &Repo, idx: &mut OpIndex, signer: &Signer) -> Result<(), CliError> {
    if !has_colocated_git(repo) {
        return Ok(());
    }
    let mapping = mapping::load(repo, idx)?;
    crate::git::sync::export(repo, idx, signer, &mapping)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn run_context_chains_c_flags_and_preserves_r_external_dir() {
        let root = std::env::temp_dir().join(format!(
            "ord-run-context-test-{}",
            hex::encode(pqvcs_kernel::history::ChangeId::random().unwrap().0)
        ));
        let a = root.join("a");
        let b = a.join("b");
        let file = root.join("file.txt");
        fs::create_dir_all(&b).unwrap();
        fs::write(&file, b"hi").unwrap();

        let default_ctx = RunContext::resolve_from(&root, &[], None).unwrap();
        assert_eq!(default_ctx.repo_dir(), root);
        assert_eq!(default_ctx.work_dir(), root);
        assert_eq!(default_ctx.external_dir(), root);
        assert_eq!(default_ctx.child_dir(), None);

        let chained_c =
            RunContext::resolve_from(&root, &[PathBuf::from("a"), PathBuf::from("b")], None)
                .unwrap();
        assert_eq!(chained_c.repo_dir(), b);
        assert_eq!(chained_c.work_dir(), b);
        assert_eq!(chained_c.external_dir(), b);
        assert_eq!(chained_c.child_dir(), Some(b.as_path()));
        assert_eq!(
            chained_c.resolve_external(Path::new("out.ocp")),
            b.join("out.ocp")
        );

        let repo_flag = RunContext::resolve_from(&root, &[], Some(Path::new("a/b"))).unwrap();
        assert_eq!(repo_flag.repo_dir(), b);
        assert_eq!(repo_flag.work_dir(), b);
        assert_eq!(repo_flag.external_dir(), root);
        assert_eq!(repo_flag.child_dir(), None);
        assert_eq!(
            repo_flag.resolve_external(Path::new("out.ocp")),
            root.join("out.ocp")
        );

        assert!(RunContext::resolve_from(&root, &[PathBuf::from("missing")], None).is_err());
        assert!(RunContext::resolve_from(&root, &[PathBuf::from("file.txt")], None).is_err());
        assert!(RunContext::resolve_from(&root, &[], Some(Path::new("missing"))).is_err());
        assert!(RunContext::resolve_from(&root, &[], Some(Path::new("file.txt"))).is_err());
        assert!(
            RunContext::resolve_from(&root, &[PathBuf::from("a")], Some(Path::new("a"))).is_err()
        );

        let _ = fs::remove_dir_all(&root);
    }
}
