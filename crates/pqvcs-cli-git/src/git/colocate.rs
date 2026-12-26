//! Setting up a Git repository beside ord at the same working-copy root.

use std::ffi::OsStr;
use std::fs::{self, File};
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};

use pqvcs_kernel::git::ObjectFormat;
use pqvcs_kernel::regular_file::{read_bounded, BoundedFile};

use super::atomic_write::{atomic_write_with_retry, WriteDurability};
use super::binary::Git;
use super::config::{self, FoundGitConfig, GitConfig};
use super::MAX_BRIDGE_CONFIG_BYTES;
use pqvcs_cli_core::repo::Repo;
use pqvcs_cli_core::CliError;

/// The bridge format version in `.ord/git/config`.
const FORMAT: &str = "1";
/// The line that hides the Repo_Dir from Git.
#[doc(hidden)]
pub const EXCLUDE_LINE: &[u8] = b"/.ord/";
/// Maximum bytes read from `.git/info/exclude` before refusing as oversized.
#[doc(hidden)]
pub const MAX_EXCLUDE_BYTES: usize = 1 << 20;
/// Maximum bytes read from a `.git` gitfile or linked-worktree metadata file.
const MAX_GITFILE_BYTES: u64 = 4096;
#[cfg(windows)]
use pqvcs_cli_core::helpers::is_reparse_point;
pub(crate) use pqvcs_cli_core::helpers::{
    is_real_dir_metadata, is_real_file, strip_windows_verbatim_prefix,
};

/// Resolved Git directories for a primary repository or a validated linked Git
/// worktree.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResolvedGitDirs {
    /// Per-worktree Git directory (`.git` for primary, `<common>/worktrees/<name>`
    /// for a linked worktree).
    pub git_dir: PathBuf,
    /// Shared common Git directory (`.git` for both primary and linked worktrees).
    pub common_dir: PathBuf,
    /// Whether `<root>/.git` is a linked Git worktree gitfile.
    pub is_linked_worktree: bool,
}

/// Checks that `path` is owned by the current user on Unix.
#[cfg(unix)]
fn check_git_owner(path: &Path, meta: &fs::Metadata) -> Result<(), CliError> {
    use std::os::unix::fs::MetadataExt;
    let euid = rustix::process::geteuid().as_raw();
    if meta.uid() != euid {
        return Err(CliError::NotColocatable(
            ".git worktree target is not owned by the current user",
        ));
    }
    let _ = path;
    Ok(())
}

#[cfg(not(unix))]
fn check_git_owner(_path: &Path, _meta: &fs::Metadata) -> Result<(), CliError> {
    Ok(())
}

/// Reads a bounded regular file (rejecting symlinks and Windows reparse points)
/// and verifies ownership on Unix.
fn read_validated_git_meta_file(path: &Path) -> Result<String, CliError> {
    let meta = fs::symlink_metadata(path).map_err(|source| {
        if source.kind() == io::ErrorKind::NotFound {
            CliError::NotColocatable(".git is a file (submodule or unsupported gitfile)")
        } else {
            CliError::io(path, source)
        }
    })?;
    if meta.file_type().is_symlink() {
        return Err(CliError::NotColocatable(
            ".git worktree metadata file is a symlink",
        ));
    }
    #[cfg(windows)]
    if is_reparse_point(&meta) {
        return Err(CliError::NotColocatable(
            ".git worktree metadata file is a reparse point or junction",
        ));
    }
    if !meta.is_file() {
        return Err(CliError::NotColocatable(
            ".git worktree metadata file is not a regular file",
        ));
    }
    check_git_owner(path, &meta)?;
    match read_bounded(path, MAX_GITFILE_BYTES) {
        Ok(BoundedFile::Bytes(bytes)) => {
            let text = std::str::from_utf8(&bytes).map_err(|_| {
                CliError::NotColocatable(".git worktree metadata file is not valid UTF-8")
            })?;
            Ok(text.to_owned())
        }
        Ok(BoundedFile::TooLarge) => Err(CliError::NotColocatable(
            ".git worktree metadata file exceeds size limit",
        )),
        Ok(BoundedFile::NotRegular) => Err(CliError::NotColocatable(
            ".git worktree metadata file is not a regular file",
        )),
        Ok(BoundedFile::NotFound) => Err(CliError::NotColocatable(
            ".git is a file (submodule or unsupported gitfile)",
        )),
        Err(source) => Err(CliError::io(path, source)),
    }
}

/// Validates that `dir` is a real, owned local directory (not a symlink or
/// Windows reparse point).
fn validate_owned_real_dir(dir: &Path) -> Result<(), CliError> {
    match fs::symlink_metadata(dir) {
        Ok(meta) if meta.file_type().is_symlink() => Err(CliError::NotColocatable(
            ".git worktree target is a symlink; expected a local directory",
        )),
        #[cfg(windows)]
        Ok(meta) if is_reparse_point(&meta) => Err(CliError::NotColocatable(
            ".git worktree target is a reparse point or junction; expected a local directory",
        )),
        Ok(meta) if is_real_dir_metadata(&meta) => {
            check_git_owner(dir, &meta)?;
            Ok(())
        }
        Ok(_) => Err(CliError::NotColocatable(
            ".git worktree target is not a directory",
        )),
        Err(source) if source.kind() == io::ErrorKind::NotFound => Err(CliError::NotColocatable(
            ".git worktree target directory is missing",
        )),
        Err(source) => Err(CliError::io(dir, source)),
    }
}

/// Validates a linked Git worktree `.git` gitfile at `dot_git` under `root` and
/// returns its per-worktree `git_dir` and shared `common_dir`.
///
/// Rejects symlinks, Windows reparse points, submodules (which lack a
/// `commondir` under `<common>/worktrees/<name>`), arbitrary gitfiles, and
/// cross-owner targets.
fn resolve_linked_worktree_gitfile(
    root: &Path,
    dot_git: &Path,
) -> Result<ResolvedGitDirs, CliError> {
    let raw = read_validated_git_meta_file(dot_git)?;
    let line = raw
        .strip_suffix('\n')
        .unwrap_or(&raw)
        .strip_suffix('\r')
        .unwrap_or(raw.strip_suffix('\n').unwrap_or(&raw));
    if line.contains('\n') || line.contains('\r') || line.contains('\0') {
        return Err(CliError::NotColocatable(
            ".git file has invalid multi-line or NUL content",
        ));
    }
    let Some(target_str) = line.strip_prefix("gitdir: ") else {
        return Err(CliError::NotColocatable(
            ".git file does not contain a valid gitdir pointer",
        ));
    };
    if target_str.is_empty() {
        return Err(CliError::NotColocatable(
            ".git file has an empty gitdir pointer",
        ));
    }
    let target_path = Path::new(target_str);
    let resolved_git_dir = if target_path.is_absolute() {
        target_path.to_path_buf()
    } else {
        root.join(target_path)
    };
    let git_dir =
        std::path::absolute(&resolved_git_dir).map_err(|s| CliError::io(&resolved_git_dir, s))?;
    validate_owned_real_dir(&git_dir)?;

    // Standard linked Git worktrees have a `commondir` file pointing to the
    // shared `.git` directory; submodules do not.
    let commondir_raw = read_validated_git_meta_file(&git_dir.join("commondir"))?;
    let commondir_str = commondir_raw.trim_end_matches(['\r', '\n']);
    if commondir_str.is_empty() || commondir_str.contains('\n') || commondir_str.contains('\0') {
        return Err(CliError::NotColocatable(
            ".git worktree commondir file is invalid",
        ));
    }
    let common_candidate = if Path::new(commondir_str).is_absolute() {
        PathBuf::from(commondir_str)
    } else {
        git_dir.join(commondir_str)
    };
    let common_dir = fs::canonicalize(&common_candidate).map_err(|_| {
        CliError::NotColocatable(".git worktree common directory cannot be resolved")
    })?;
    validate_owned_real_dir(&common_dir)?;

    // Verify `git_dir` is a direct child of `<common_dir>/worktrees`.
    let canonical_git_dir = fs::canonicalize(&git_dir)
        .map_err(|_| CliError::NotColocatable(".git worktree directory cannot be canonicalized"))?;
    let expected_worktrees_parent = common_dir.join("worktrees");
    if canonical_git_dir.parent() != Some(expected_worktrees_parent.as_path()) {
        return Err(CliError::NotColocatable(
            ".git is a file (submodule or non-standard worktree layout)",
        ));
    }

    // Verify `<git_dir>/gitdir` back-pointer matches `<root>/.git`.
    let back_raw = read_validated_git_meta_file(&git_dir.join("gitdir"))?;
    let back_str = back_raw.trim_end_matches(['\r', '\n']);
    let back_path = if Path::new(back_str).is_absolute() {
        PathBuf::from(back_str)
    } else {
        git_dir.join(back_str)
    };
    let canonical_back = fs::canonicalize(&back_path)
        .map_err(|_| CliError::NotColocatable(".git worktree back-pointer is invalid"))?;
    let canonical_dot_git = fs::canonicalize(dot_git)
        .map_err(|_| CliError::NotColocatable(".git file cannot be canonicalized"))?;
    if canonical_back != canonical_dot_git {
        return Err(CliError::NotColocatable(
            ".git worktree back-pointer does not match this checkout",
        ));
    }

    Ok(ResolvedGitDirs {
        git_dir: strip_windows_verbatim_prefix(&canonical_git_dir).into_owned(),
        common_dir: strip_windows_verbatim_prefix(&common_dir).into_owned(),
        is_linked_worktree: true,
    })
}

/// Validates `<root>/.git` and resolves its per-worktree `git_dir` and shared
/// `common_dir`. Accepts both standard `.git` directories and validated linked
/// Git worktree `.git` gitfiles.
pub fn resolve_git_dirs(root: &Path) -> Result<ResolvedGitDirs, CliError> {
    let dot_git = root.join(".git");
    match fs::symlink_metadata(&dot_git) {
        Ok(meta) if is_real_dir_metadata(&meta) => {
            let dot_git = strip_windows_verbatim_prefix(&dot_git).into_owned();
            Ok(ResolvedGitDirs {
                git_dir: dot_git.clone(),
                common_dir: dot_git,
                is_linked_worktree: false,
            })
        }
        Ok(meta) if meta.file_type().is_symlink() => Err(CliError::NotColocatable(
            ".git is a symlink; expected a local .git directory",
        )),
        #[cfg(windows)]
        Ok(meta) if is_reparse_point(&meta) => Err(CliError::NotColocatable(
            ".git is a reparse point or junction; expected a local .git directory",
        )),
        Ok(meta) if meta.is_file() => resolve_linked_worktree_gitfile(root, &dot_git),
        Ok(_) => Err(CliError::NotColocatable(".git is not a directory")),
        Err(source) if source.kind() == io::ErrorKind::NotFound => Err(CliError::NotColocatable(
            ".git directory is missing in colocated repository",
        )),
        Err(source) => Err(CliError::io(&dot_git, source)),
    }
}

/// Validates that `git_dir` exists and is a real local directory (or a
/// validated linked Git worktree `.git` gitfile), never a symlink, Windows
/// reparse point/junction, or submodule gitfile.
pub(crate) fn validate_git_dir(git_dir: &Path) -> Result<(), CliError> {
    match fs::symlink_metadata(git_dir) {
        Ok(meta) if is_real_dir_metadata(&meta) => Ok(()),
        Ok(meta) if meta.file_type().is_symlink() => Err(CliError::NotColocatable(
            ".git is a symlink; expected a local .git directory",
        )),
        #[cfg(windows)]
        Ok(meta) if is_reparse_point(&meta) => Err(CliError::NotColocatable(
            ".git is a reparse point or junction; expected a local .git directory",
        )),
        Ok(meta) if meta.is_file() => {
            let root = git_dir.parent().ok_or(CliError::NotColocatable(
                ".git is a file (a linked worktree or a submodule)",
            ))?;
            resolve_linked_worktree_gitfile(root, git_dir).map(|_| ())
        }
        Ok(_) => Err(CliError::NotColocatable(".git is not a directory")),
        Err(source) if source.kind() == io::ErrorKind::NotFound => Err(CliError::NotColocatable(
            ".git directory is missing in colocated repository",
        )),
        Err(source) => Err(CliError::io(git_dir, source)),
    }
}

/// Validates `<root>/.git` and returns its resolved Git directory path.
pub fn validate_dot_git(root: &Path) -> Result<PathBuf, CliError> {
    resolve_git_dirs(root).map(|dirs| dirs.git_dir)
}

/// Rejects unsupported Git layouts (`core.bare = true` or `core.worktree`).
pub(crate) fn validate_supported_layout(git_config: &GitConfig) -> Result<(), CliError> {
    if let Some(layout) = UnsupportedLayout::of(git_config) {
        return Err(CliError::NotColocatable(layout.reason(false)));
    }
    Ok(())
}

/// Attaches the `ord init --no-git` hint to unsupported-layout errors returned
/// during [`preflight_init`].
fn with_no_git_hint(error: CliError) -> CliError {
    match error {
        CliError::NotColocatable(reason) if reason == UnsupportedLayout::Bare.reason(false) => {
            CliError::NotColocatable(UnsupportedLayout::Bare.reason(true))
        }
        CliError::NotColocatable(reason) if reason == UnsupportedLayout::Worktree.reason(false) => {
            CliError::NotColocatable(UnsupportedLayout::Worktree.reason(true))
        }
        other => other,
    }
}

/// Whether `root` has a regular `.ord/git/config` bridge metadata file.
pub(crate) fn is_colocated_at(root: &Path) -> bool {
    is_real_file(&root.join(".ord").join("git").join("config"))
}

/// The contents of `.ord/git/config`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BridgeConfig {
    /// The Colocated_Git's object format.
    pub object_format: ObjectFormat,
}

#[cfg(debug_assertions)]
std::thread_local! {
    static BRIDGE_CONFIG_ACCESSES: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

/// Resets the thread-local `.ord/git/config` access counter for tests.
#[cfg(debug_assertions)]
#[doc(hidden)]
pub fn reset_config_access_count() {
    BRIDGE_CONFIG_ACCESSES.with(|c| c.set(0));
}

/// Returns the number of `.ord/git/config` stat/read accesses (`is_colocated`
/// and `read_config`) recorded on the current thread.
#[cfg(debug_assertions)]
#[doc(hidden)]
pub fn config_access_count() -> usize {
    BRIDGE_CONFIG_ACCESSES.with(std::cell::Cell::get)
}

/// Whether the Repository was colocated: `.ord/git/config` is present
/// (Requirement 4.8). It is written last, so a setup that stopped early
/// leaves the Bridge off.
pub fn is_colocated(repo: &Repo) -> bool {
    #[cfg(debug_assertions)]
    BRIDGE_CONFIG_ACCESSES.with(|c| c.set(c.get().saturating_add(1)));
    is_real_file(&config_path(repo))
}

/// Reads `.ord/git/config`, or `None` when the Repository isn't colocated.
pub fn read_config(repo: &Repo) -> Result<Option<BridgeConfig>, CliError> {
    #[cfg(debug_assertions)]
    BRIDGE_CONFIG_ACCESSES.with(|c| c.set(c.get().saturating_add(1)));
    let path = config_path(repo);
    match read_bounded(&path, MAX_BRIDGE_CONFIG_BYTES) {
        Ok(BoundedFile::Bytes(bytes)) => parse_config(&bytes).map(Some),
        Ok(BoundedFile::NotFound) => Ok(None),
        Ok(BoundedFile::NotRegular) => {
            Err(CliError::GitData(".ord/git/config is not a regular file"))
        }
        Ok(BoundedFile::TooLarge) => Err(CliError::GitData(".ord/git/config exceeds size limit")),
        Err(source) => Err(CliError::io(path.as_path(), source)),
    }
}

/// Validated Git binary and optional configuration discovered during
/// [`preflight_init`], reused by [`colocate_with_preflight`] so `ord init --git`
/// runs discovery and `git config --list` once.
#[derive(Debug)]
pub struct PreflightGit {
    git: Git,
    probed: Option<config::ProbedConfig>,
}

/// Runs the deterministic Git layout and history refusals of [`colocate`]
/// that need no Repository, so `ord init` can refuse before it publishes
/// `.ord` and `ord init --no-git` works right after a refusal. An unusable
/// Git binary passes as `Ok(None)`; a missing `.git` returns the discovered
/// `Git` handle so `colocate_after_init` skips a second discovery pass.
pub fn preflight_init(root: &Path) -> Result<Option<PreflightGit>, CliError> {
    let Ok(git) = Git::find(root) else {
        return Ok(None);
    };
    let dot_git = root.join(".git");
    match fs::symlink_metadata(&dot_git) {
        Ok(meta) if is_real_dir_metadata(&meta) => {}
        Ok(meta) if meta.file_type().is_symlink() => {
            return Err(CliError::NotColocatable(
                ".git is a symlink; run `ord init --no-git` to skip colocation",
            ));
        }
        Ok(meta) if meta.is_file() => {
            if resolve_linked_worktree_gitfile(root, &dot_git).is_err() {
                return Err(CliError::NotColocatable(
                    ".git is a file (a submodule or unsupported gitfile); run `ord init --no-git` to skip colocation",
                ));
            }
        }
        Ok(_) => {
            return Err(CliError::NotColocatable(
                ".git is not a directory; run `ord init --no-git` to skip colocation",
            ))
        }
        Err(source) if source.kind() == io::ErrorKind::NotFound => {
            return Ok(Some(PreflightGit { git, probed: None }));
        }
        Err(source) => return Err(CliError::io(dot_git.as_path(), source)),
    }
    // Reading the configuration runs Git's ownership check before the
    // history probe, which names the Git directory explicitly.
    let probed = config::probe_uncached(&git, root).map_err(with_no_git_hint)?;
    if let Some(layout) = UnsupportedLayout::of(probed.config()) {
        return Err(CliError::NotColocatable(layout.reason(true)));
    }
    Ok(Some(PreflightGit {
        git,
        probed: Some(probed),
    }))
}

/// A Git configuration colocation refuses (Requirement 4.5), checked before
/// any history probe by both [`preflight_init`] and [`colocate`].
#[derive(Debug, Clone, Copy)]
enum UnsupportedLayout {
    Bare,
    Worktree,
}

impl UnsupportedLayout {
    fn of(git_config: &GitConfig) -> Option<Self> {
        if git_config.bare {
            Some(Self::Bare)
        } else if git_config.worktree.is_some() {
            Some(Self::Worktree)
        } else {
            None
        }
    }

    fn reason(self, no_git_hint: bool) -> &'static str {
        match (self, no_git_hint) {
            (Self::Bare, false) => "the Git repository is bare",
            (Self::Bare, true) => {
                "the Git repository is bare; run `ord init --no-git` to skip colocation"
            }
            (Self::Worktree, false) => "the Git repository sets core.worktree",
            (Self::Worktree, true) => {
                "the Git repository sets core.worktree; run `ord init --no-git` to skip colocation"
            }
        }
    }
}

/// Sets up colocation at the Repository's root (Requirements 4.2 to 4.5) and
/// returns the written `.ord/git/config`; a Repository that is already
/// colocated is left as it is. Every check runs before anything is written to
/// `.git`. Needs no signer: the first sync is recorded later by
/// `commands::finish`.
pub fn colocate(repo: &Repo) -> Result<BridgeConfig, CliError> {
    colocate_with_preflight(repo, None).map(|(bridge, _, _)| bridge)
}

/// Ensures `<root>/.git` exists as a local directory, running `git init -b main`
/// if it is missing. Returns `Ok(true)` when this call created `.git`.
fn ensure_dot_git_for_colocate(git: &Git, root: &Path, dot_git: &Path) -> Result<bool, CliError> {
    match fs::symlink_metadata(dot_git) {
        Ok(meta) if is_real_dir_metadata(&meta) => Ok(false),
        Ok(meta) if meta.file_type().is_symlink() => Err(CliError::NotColocatable(
            ".git is a symlink; expected a local .git directory",
        )),
        Ok(meta) if meta.is_file() => resolve_linked_worktree_gitfile(root, dot_git).map(|_| false),
        Ok(_) => Err(CliError::NotColocatable(".git is not a directory")),
        Err(source) if source.kind() == io::ErrorKind::NotFound => {
            git.init(&[OsStr::new("-b"), OsStr::new("main")], root)?;
            Ok(true)
        }
        Err(source) => Err(CliError::io(dot_git, source)),
    }
}

/// Same as [`colocate`], reusing a [`PreflightGit`] probe when available so
/// `ord init --git` does not repeat `rev-parse` or `git config --list`.
/// Returns the written [`BridgeConfig`] along with any discovered `Git` and
/// `GitConfig` for downstream reuse in the same command.
pub fn colocate_with_preflight(
    repo: &Repo,
    preflight: Option<PreflightGit>,
) -> Result<(BridgeConfig, Option<Git>, Option<GitConfig>), CliError> {
    if let Some(existing) = read_config(repo)? {
        return Ok((existing, None, None));
    }
    let dot_git = repo.root().join(".git");
    let (git, git_config) = match preflight {
        Some(PreflightGit {
            git,
            probed: Some(probed),
        }) => {
            ensure_dot_git_for_colocate(&git, repo.root(), &dot_git)?;
            if let Some(layout) = UnsupportedLayout::of(probed.config()) {
                return Err(CliError::NotColocatable(layout.reason(false)));
            }
            config::write_probed_cache(repo, &probed)?;
            (git, probed.into_config())
        }
        Some(PreflightGit { git, probed: None }) => {
            let created_dot_git = ensure_dot_git_for_colocate(&git, repo.root(), &dot_git)?;
            let git_config = if created_dot_git {
                config::read_after_init(&git, repo)?
            } else {
                config::read(&git, repo)?
            };
            if let Some(layout) = UnsupportedLayout::of(&git_config) {
                return Err(CliError::NotColocatable(layout.reason(false)));
            }
            (git, git_config)
        }
        None => {
            let (git, git_config) = match fs::symlink_metadata(&dot_git) {
                Ok(meta) if is_real_dir_metadata(&meta) => match config::find_and_read(repo)? {
                    FoundGitConfig::Ready(git, git_config) => (git, *git_config),
                    FoundGitConfig::Unavailable(unavailable) => {
                        return Err(CliError::NotColocatable(unavailable.0));
                    }
                },
                _ => {
                    let git = Git::find(repo.root())
                        .map_err(|unavailable| CliError::NotColocatable(unavailable.0))?;
                    let created_dot_git = ensure_dot_git_for_colocate(&git, repo.root(), &dot_git)?;
                    let git_config = if created_dot_git {
                        config::read_after_init(&git, repo)?
                    } else {
                        config::read(&git, repo)?
                    };
                    (git, git_config)
                }
            };
            if let Some(layout) = UnsupportedLayout::of(&git_config) {
                return Err(CliError::NotColocatable(layout.reason(false)));
            }
            (git, git_config)
        }
    };
    let bridge_dir = repo.dir().join("git");
    let no_hooks = bridge_dir.join("no-hooks");
    fs::create_dir_all(&no_hooks).map_err(|source| CliError::io(no_hooks.as_path(), source))?;
    git.init(
        &[OsStr::new("--bare"), OsStr::new("--template=")],
        &repo.dir().join(".git"),
    )?;
    let resolved_git = resolve_git_dirs(repo.root())?;
    add_exclude(&resolved_git.common_dir)?;
    let bridge = BridgeConfig {
        object_format: git_config.object_format,
    };
    write_config(&bridge_dir, &bridge)?;
    Ok((bridge, Some(git), Some(git_config)))
}

/// Adds `/.ord/` to the common Git directory's `info/exclude` for `root`
/// (supporting both primary `.git` directories and validated linked Git
/// worktrees).
pub fn add_exclude_for_root(root: &Path) -> Result<(), CliError> {
    let resolved = resolve_git_dirs(root)?;
    add_exclude(&resolved.common_dir)
}

#[doc(hidden)]
pub fn config_path(repo: &Repo) -> PathBuf {
    repo.dir().join("git").join("config")
}

/// Appends `/.ord/` to `.git/info/exclude` unless a line already equals it.
fn add_exclude(dot_git: &Path) -> Result<(), CliError> {
    let path = dot_git.join("info").join("exclude");
    let mut file = open_exclude_file(dot_git, &path)?;
    let mut existing = Vec::new();
    Read::take(&mut file, (MAX_EXCLUDE_BYTES as u64).saturating_add(1))
        .read_to_end(&mut existing)
        .map_err(|source| CliError::io(path.as_path(), source))?;
    if existing.len() > MAX_EXCLUDE_BYTES {
        return Err(CliError::io(
            &path,
            io::Error::new(
                io::ErrorKind::InvalidData,
                "exclude file exceeds maximum size",
            ),
        ));
    }
    let present = existing
        .split(|&byte| byte == b'\n')
        .any(|line| line.strip_suffix(b"\r").unwrap_or(line) == EXCLUDE_LINE);
    if present {
        return Ok(());
    }
    let mut addition = Vec::new();
    if !existing.is_empty() && !existing.ends_with(b"\n") {
        addition.push(b'\n');
    }
    addition.extend_from_slice(EXCLUDE_LINE);
    addition.push(b'\n');
    file.write_all(&addition)
        .and_then(|()| file.sync_all())
        .map_err(|source| CliError::io(path.as_path(), source))
}

/// Validates `.git/info` without following symlinks and opens `.git/info/exclude`
/// once for both reading and appending, refusing symlinks, reparse points, and
/// non-regular files.
#[cfg(unix)]
fn open_exclude_file(dot_git: &Path, exclude_path: &Path) -> Result<File, CliError> {
    use rustix::fs::{mkdirat, open, openat, Mode, OFlags};
    use rustix::io::Errno;

    let info = dot_git.join("info");
    let dot_git_fd = open(
        dot_git,
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .map_err(|source| CliError::io(dot_git, io::Error::from(source)))?;
    match mkdirat(&dot_git_fd, "info", Mode::RWXU | Mode::RWXG | Mode::RWXO) {
        Ok(()) | Err(Errno::EXIST) => {}
        Err(source) => return Err(CliError::io(info.as_path(), io::Error::from(source))),
    }
    let info_fd = openat(
        &dot_git_fd,
        "info",
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .map_err(|source| CliError::io(info.as_path(), io::Error::from(source)))?;
    let exclude_fd = openat(
        &info_fd,
        "exclude",
        OFlags::RDWR
            | OFlags::CREATE
            | OFlags::APPEND
            | OFlags::NOFOLLOW
            | OFlags::NONBLOCK
            | OFlags::CLOEXEC,
        Mode::RUSR | Mode::WUSR | Mode::RGRP | Mode::WGRP | Mode::ROTH | Mode::WOTH,
    )
    .map_err(|source| CliError::io(exclude_path, io::Error::from(source)))?;
    let file = File::from(exclude_fd);
    let metadata = file
        .metadata()
        .map_err(|source| CliError::io(exclude_path, source))?;
    if !metadata.is_file() {
        return Err(CliError::io(
            exclude_path,
            io::Error::new(io::ErrorKind::InvalidData, "expected a regular file"),
        ));
    }
    Ok(file)
}

#[cfg(windows)]
fn open_exclude_file(dot_git: &Path, exclude_path: &Path) -> Result<File, CliError> {
    use std::fs::OpenOptions;
    use std::os::windows::fs::{MetadataExt, OpenOptionsExt};

    const FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x0020_0000;
    const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0000_0400;

    let info = dot_git.join("info");
    match fs::symlink_metadata(&info) {
        Ok(meta) => {
            if !meta.is_dir() || meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
                return Err(CliError::io(
                    &info,
                    io::Error::new(io::ErrorKind::InvalidData, "expected a directory"),
                ));
            }
        }
        Err(source) if source.kind() == io::ErrorKind::NotFound => {
            fs::create_dir(&info).map_err(|source| CliError::io(info.as_path(), source))?;
        }
        Err(source) => return Err(CliError::io(info.as_path(), source)),
    }
    let file = OpenOptions::new()
        .read(true)
        .append(true)
        .create(true)
        .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
        .open(exclude_path)
        .map_err(|source| CliError::io(exclude_path, source))?;
    let metadata = file
        .metadata()
        .map_err(|source| CliError::io(exclude_path, source))?;
    if !metadata.is_file() || metadata.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
        return Err(CliError::io(
            exclude_path,
            io::Error::new(io::ErrorKind::InvalidData, "expected a regular file"),
        ));
    }
    Ok(file)
}

#[cfg(not(any(unix, windows)))]
fn open_exclude_file(dot_git: &Path, exclude_path: &Path) -> Result<File, CliError> {
    use std::fs::OpenOptions;

    let info = dot_git.join("info");
    match fs::symlink_metadata(&info) {
        Ok(meta) if meta.is_dir() => {}
        Ok(_) => {
            return Err(CliError::io(
                &info,
                io::Error::new(io::ErrorKind::InvalidData, "expected a directory"),
            ));
        }
        Err(source) if source.kind() == io::ErrorKind::NotFound => {
            fs::create_dir(&info).map_err(|source| CliError::io(info.as_path(), source))?;
        }
        Err(source) => return Err(CliError::io(info.as_path(), source)),
    }
    let file = OpenOptions::new()
        .read(true)
        .append(true)
        .create(true)
        .open(exclude_path)
        .map_err(|source| CliError::io(exclude_path, source))?;
    let metadata = file
        .metadata()
        .map_err(|source| CliError::io(exclude_path, source))?;
    if !metadata.is_file() {
        return Err(CliError::io(
            exclude_path,
            io::Error::new(io::ErrorKind::InvalidData, "expected a regular file"),
        ));
    }
    Ok(file)
}

/// Writes `.ord/git/config` through a flushed temporary file and a rename.
#[doc(hidden)]
pub fn write_config(bridge_dir: &Path, bridge: &BridgeConfig) -> Result<(), CliError> {
    atomic_write_with_retry(
        &bridge_dir.join("config"),
        render_config(bridge).as_bytes(),
        WriteDurability::FULL,
    )
}

#[doc(hidden)]
pub fn render_config(bridge: &BridgeConfig) -> String {
    format!(
        "format = {FORMAT}\nobject_format = {}\n",
        format_name(bridge.object_format)
    )
}

/// Parses `key = value` lines in the fixed order, LF endings, refusing
/// unknown, repeated or missing keys.
#[doc(hidden)]
pub fn parse_config(bytes: &[u8]) -> Result<BridgeConfig, CliError> {
    const MALFORMED: CliError = CliError::GitData("malformed .ord/git/config");
    let text = std::str::from_utf8(bytes).map_err(|_| MALFORMED)?;
    let mut lines = text.strip_suffix('\n').ok_or(MALFORMED)?.split('\n');
    let format = lines
        .next()
        .and_then(|line| line.strip_prefix("format = "))
        .ok_or(MALFORMED)?;
    let object_format = lines
        .next()
        .and_then(|line| line.strip_prefix("object_format = "))
        .ok_or(MALFORMED)?;
    if lines.next().is_some() {
        return Err(MALFORMED);
    }
    if format != FORMAT {
        return Err(CliError::GitData("unsupported .ord/git/config format"));
    }
    let object_format = match object_format {
        "sha1" => ObjectFormat::Sha1,
        "sha256" => ObjectFormat::Sha256,
        _ => return Err(MALFORMED),
    };
    Ok(BridgeConfig { object_format })
}

fn format_name(format: ObjectFormat) -> &'static str {
    match format {
        ObjectFormat::Sha1 => "sha1",
        ObjectFormat::Sha256 => "sha256",
    }
}
