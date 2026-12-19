//! `ord init [--git | --no-git] [--strict] [--sha512] [<directory>]` (Requirement 6).

use std::fs;
use std::io::{self, Write};
use std::path::{Path, PathBuf};

use clap::Args;
use pqvcs_kernel::clock::{Clock, SystemClock};
use pqvcs_kernel::crypto::keys::Profile;
use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::hash::{HashAlgorithm, ObjectId};
use pqvcs_kernel::history::{Change, ChangeId, Tree, View};
use pqvcs_kernel::record::op_type;
use pqvcs_kernel::store::ObjectStore;
use pqvcs_kernel::KernelError;
use pqvcs_keystore::KeyStore;

use super::RunContext;
use crate::error::CliError;
use crate::keys::{device_signer, ensure_key_store_outside_repo};
use crate::ops::{record, OpIndex};
use crate::repo::{flush_dir, validate_repo_owner, LockMode, Repo};
use crate::wc::scan;

/// Arguments of `ord init`.
#[derive(Debug, Args)]
pub struct InitArgs {
    /// Enable Git colocation (the default).
    #[arg(long, conflicts_with = "no_git")]
    pub git: bool,
    /// Opt out of Git colocation.
    #[arg(long)]
    pub no_git: bool,
    /// Use the Strict_Profile (ML-DSA-87 only) instead of the default composite profile.
    #[arg(long)]
    pub strict: bool,
    /// Use SHA-512 instead of SHA-384 for object IDs.
    #[arg(long)]
    pub sha512: bool,
    /// Directory to initialize (defaults to the current directory).
    #[arg(value_name = "DIRECTORY")]
    pub directory: Option<PathBuf>,
}

/// Creates a repository in the target directory (defaulting to the current
/// directory), records its init Operation and takes the first Snapshot.
pub fn init(args: &InitArgs, ctx: &RunContext) -> Result<(), CliError> {
    let hash = if args.sha512 {
        HashAlgorithm::Sha512
    } else {
        HashAlgorithm::Sha384
    };
    let profile = if args.strict {
        Profile::Strict
    } else {
        Profile::Default
    };
    let root = match &args.directory {
        Some(dir) => ctx.resolve_external(dir),
        None => ctx.repo_dir().to_path_buf(),
    };
    prepare_target_dir(&root)?;
    let target = root.join(".sor");
    if exists(&target)? {
        return Err(CliError::RepositoryExists(target));
    }
    let key_store = KeyStore::device_default()?;
    ensure_key_store_outside_repo(&root, &key_store)?;
    if !args.no_git {
        crate::git::colocate::preflight_init(&root)?;
    }
    let staging = make_staging_dir(&root)?;
    let op = match build_repository(&staging, &key_store, hash, profile) {
        Ok(op) => op,
        Err(error) => {
            let _ = fs::remove_dir_all(&staging);
            return Err(error);
        }
    };
    let staged_repo = staging.join(".sor");
    if let Err(error) = validate_repo_owner(&staged_repo) {
        let _ = fs::remove_dir_all(&staging);
        return Err(error);
    }
    if let Err(source) = fs::rename(&staged_repo, &target) {
        let error = match exists(&target) {
            Ok(true) => CliError::RepositoryExists(target.clone()),
            _ => io_error(&target, source),
        };
        let _ = fs::remove_dir_all(&staging);
        return Err(error);
    }

    let result = (|| {
        flush_dir(&root)?;
        fs::remove_dir(&staging).map_err(|source| io_error(&staging, source))?;
        finish_snapshot(&root, &key_store, !args.no_git)
    })();
    if let Err(source) = result {
        return Err(CliError::RecordedThenFailed {
            op: id_prefix(&op),
            source: Box::new(source),
        });
    }
    Ok(())
}

/// Ensures `root` exists as a directory, creating missing parent directories
/// when needed and rejecting non-directory targets with an I/O error.
fn prepare_target_dir(root: &Path) -> Result<(), CliError> {
    match fs::metadata(root) {
        Ok(metadata) if metadata.is_dir() => Ok(()),
        Ok(_) => Err(io_error(
            root,
            io::Error::new(
                io::ErrorKind::NotADirectory,
                "target path exists and is not a directory",
            ),
        )),
        Err(source) if source.kind() == io::ErrorKind::NotFound => {
            fs::create_dir_all(root).map_err(|err| io_error(root, err))
        }
        Err(source) => Err(io_error(root, source)),
    }
}

/// Builds the complete `.sor` inside a temporary root. `Repo::init` owns the
/// empty-layout dance; closing it here lets the finished `.sor` be renamed to
/// the real root as one atomic directory entry.
fn build_repository(
    staging_root: &Path,
    key_store: &KeyStore,
    hash: HashAlgorithm,
    profile: Profile,
) -> Result<ObjectId, CliError> {
    let repo = Repo::init(staging_root, hash, profile)?;
    let (mut idx, _) = OpIndex::open(&repo)?;
    let mut stderr = io::stderr();
    let signer = device_signer(&repo, key_store, &mut stderr)?;

    let tree = Tree::empty().encode()?;
    let tree_id = repo.store().put(&tree)?;
    let change = Change {
        id: ChangeId::random()?,
        parents: Vec::new(),
        predecessors: Vec::new(),
        tree: tree_id,
        description: Vec::new(),
        time: SystemClock.now(),
    };
    let revision = repo.store().put(&change.encode()?)?;
    let view = View::new(revision.clone(), Vec::new())?;
    record(
        &repo,
        &mut idx,
        &signer,
        op_type::INIT,
        &view,
        std::slice::from_ref(&revision),
        None,
    )
}

/// Opens the renamed repository, colocates with Git unless the user opted
/// out, runs the first Snapshot and lets `finish` record the first sync.
/// When the Git binary cannot run, initialization still succeeds and the one
/// warning names the explicit retry command (Requirement 4).
fn finish_snapshot(cwd: &Path, key_store: &KeyStore, colocate: bool) -> Result<(), CliError> {
    let repo = Repo::open(cwd, LockMode::Write)?;
    let (mut idx, _) = OpIndex::open(&repo)?;
    let mut stderr = io::stderr();
    let signer = device_signer(&repo, key_store, &mut stderr)?;
    if colocate {
        colocate_after_init(&repo)?;
        crate::git::sync::import_before_snapshot(&repo, &mut idx, &signer)?;
    }
    let report = scan::snapshot_with(&repo, &mut idx, &signer, &[])?;
    for warning in &report.warnings {
        write_warning(&warning.to_string());
    }
    write_stdout("initialized ord repository\n")?;
    super::finish(&repo, &mut idx, &signer)
}

/// Preflights Git discovery for `ord init` so an unusable Git binary leaves
/// the bridge off with a warning instead of making initialization fail.
fn colocate_after_init(repo: &Repo) -> Result<(), CliError> {
    if let Err(unavailable) = crate::git::binary::Git::find(repo.root()) {
        write_warning(&format!(
            "Git colocation is off: {}; run `ord git colocate` after installing or repairing Git",
            unavailable.0
        ));
        return Ok(());
    }
    crate::git::colocate::colocate(repo).map(|_| ())
}

fn make_staging_dir(root: &Path) -> Result<PathBuf, CliError> {
    for _ in 0..16 {
        let random = ChangeId::random()?;
        let path = root.join(format!(".sor-init-{}", hex::encode(random.0)));
        match fs::create_dir(&path) {
            Ok(()) => return Ok(path),
            Err(source) if source.kind() == io::ErrorKind::AlreadyExists => {}
            Err(source) => return Err(io_error(&path, source)),
        }
    }
    Err(KernelError::InvalidParams("no free temporary directory name").into())
}

fn exists(path: &Path) -> Result<bool, CliError> {
    match fs::symlink_metadata(path) {
        Ok(_) => Ok(true),
        Err(source) if source.kind() == io::ErrorKind::NotFound => Ok(false),
        Err(source) => Err(io_error(path, source)),
    }
}

fn io_error(path: &Path, source: io::Error) -> CliError {
    CliError::Io {
        path: path.to_path_buf(),
        source,
    }
}

fn id_prefix(id: &ObjectId) -> String {
    let hex = hex::encode(id.digest());
    let prefix: String = hex.chars().take(12).collect();
    format!("{}:{prefix}", id.alg().name())
}

fn write_stdout(text: &str) -> Result<(), CliError> {
    let mut out = io::stdout().lock();
    out.write_all(text.as_bytes())
        .and_then(|()| out.flush())
        .map_err(|source| CliError::Io {
            path: PathBuf::from("<standard output>"),
            source,
        })
}

fn write_warning(text: &str) {
    let mut err = io::stderr().lock();
    let _ = writeln!(err, "ord: warning: {text}");
}
