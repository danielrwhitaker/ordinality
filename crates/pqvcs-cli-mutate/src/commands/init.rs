//! `ord init [--git | --no-git] [--strict] [--sha512] [<directory>]` (Requirement 6).

use std::collections::BTreeMap;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};

use clap::Args;
use pqvcs_cli_core::keys::{device_signer_for_profile, VerifiedKeyStore};
use pqvcs_cli_git::BridgeContextGitExt;
use pqvcs_kernel::atomic_rename::rename_with_retry;
use pqvcs_kernel::clock::{Clock, SystemClock};
use pqvcs_kernel::crypto::keys::Profile;
use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::hash::{HashAlgorithm, ObjectId};
use pqvcs_kernel::history::{Change, ChangeId, Tree, View};
use pqvcs_kernel::record::op_type;
use pqvcs_kernel::store::ObjectStore;
use pqvcs_kernel::KernelError;

use super::save::id_prefix;
use super::RunContext;
use crate::display::escape;
use crate::error::CliError;
use crate::json;
use crate::keys::{ensure_key_store_outside_repo, Signer};
use crate::ops::{record, OpIndex};
use crate::prefs::{
    local_preferences_path, read_preferences_if_exists, validate_raw_value, write_preferences,
    LayeredPreferences, PrefKey,
};
use crate::repo::{flush_dir, LockMode, Repo};
use crate::temp_name;
use crate::term::{Presentation, Style};
use crate::wc::scan;
use crate::wc::tree::{flatten, EmptyDirs};

const KEY_PREFIX_CHARS: usize = 12;

/// Stable schema tag for `ord init --json` payloads.
pub(crate) const INIT_JSON_SCHEMA: &str = "pqvcs/init/v1";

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
    let _git_guard = ctx.scope_git_executable();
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
    let target = root.join(".ord");
    if exists(&target)? {
        return Err(CliError::RepositoryExists(target));
    }
    let key_store = ctx.key_store()?;
    let verified_key_store = ensure_key_store_outside_repo(&root, &key_store)?;
    let preflight = if !args.no_git {
        crate::git::colocate::preflight_init(&root)?
    } else {
        None
    };
    let staging = make_staging_dir(&root)?;
    let (op, signer) = match build_repository(&staging, &verified_key_store, hash, profile, ctx) {
        Ok(result) => result,
        Err(error) => {
            let _ = fs::remove_dir_all(&staging);
            return Err(error);
        }
    };
    let staged_repo = staging.join(".ord");
    if let Err(source) = rename_with_retry(&staged_repo, &target) {
        let error = match exists(&target) {
            Ok(true) => CliError::RepositoryExists(target.clone()),
            _ => CliError::io(target.as_path(), source),
        };
        let _ = fs::remove_dir_all(&staging);
        return Err(error);
    }

    let result = (|| {
        flush_dir(&root)?;
        fs::remove_dir(&staging).map_err(|source| CliError::io(staging.as_path(), source))?;
        finish_snapshot(
            &root,
            &op,
            &signer,
            !args.no_git,
            preflight,
            ctx.is_json(),
            ctx,
        )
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
        Ok(_) => Err(CliError::io(
            root,
            io::Error::new(
                io::ErrorKind::NotADirectory,
                "target path exists and is not a directory",
            ),
        )),
        Err(source) if source.kind() == io::ErrorKind::NotFound => {
            fs::create_dir_all(root).map_err(|err| CliError::io(root, err))
        }
        Err(source) => Err(CliError::io(root, source)),
    }
}

/// Builds the complete `.ord` inside a temporary root. `Repo::init` owns the
/// empty-layout dance; closing it here lets the finished `.ord` be renamed to
/// the real root as one atomic directory entry.
fn build_repository(
    staging_root: &Path,
    key_store: &VerifiedKeyStore<'_>,
    hash: HashAlgorithm,
    profile: Profile,
    ctx: &RunContext,
) -> Result<(ObjectId, Signer), CliError> {
    let repo = Repo::init(staging_root, hash, profile)?;
    let mut idx = super::open_index_write(&repo)?;
    let mut stderr = ctx.stderr_writer();
    let signer = device_signer_for_profile(profile, key_store, &mut stderr)?;

    let (revision, view) = repo.with_store_batch(|batch| {
        let tree = Tree::empty().encode()?;
        let tree_id = batch.put(&tree)?;
        let change = Change {
            id: ChangeId::random()?,
            parents: Vec::new(),
            predecessors: Vec::new(),
            tree: tree_id,
            description: Vec::new(),
            time: SystemClock.now(),
        };
        let revision = batch.put(&change.encode()?)?;
        let view = View::new(revision.clone(), Vec::new())?;
        batch.put(&view.encode()?)?;
        Ok::<_, CliError>((revision, view))
    })?;
    let op = record(
        &repo,
        &mut idx,
        &signer,
        op_type::INIT,
        &view,
        std::slice::from_ref(&revision),
        None,
    )?;
    Ok((op, signer))
}

/// Opens the renamed repository, colocates with Git unless the user opted
/// out, runs the first Snapshot and lets `finish` record the first sync.
/// When the Git binary cannot run, initialization still succeeds and the one
/// warning names the explicit retry command (Requirement 4).
fn finish_snapshot(
    cwd: &Path,
    init_op: &ObjectId,
    signer: &Signer,
    colocate: bool,
    preflight: Option<crate::git::colocate::PreflightGit>,
    as_json: bool,
    ctx: &RunContext,
) -> Result<(), CliError> {
    let presentation = ctx.presentation();
    let repo = Repo::open(cwd, LockMode::Write)?;
    let mut idx = super::open_index_write(&repo)?;
    let mut bridge = super::BridgeContext::default();
    if colocate {
        if let Some((git, config)) = colocate_after_init(&repo, preflight, presentation)? {
            import_git_identity(&repo, &config, presentation)?;
            bridge.set_git(git);
            bridge.set_config(config);
        }
        crate::git::sync::import_before_snapshot_with_context(
            &repo,
            &mut idx,
            signer,
            &mut bridge,
        )?;
    }
    let report = scan::snapshot_with_context(&repo, &mut idx, signer, &[], &mut bridge)?;
    for warning in &report.warnings {
        presentation.warn(&warning.to_string());
    }
    let colocated = colocate && crate::git::colocate::is_colocated(&repo);
    let git_status = if !colocate {
        "off (skipped with --no-git)"
    } else if colocated {
        "active"
    } else {
        "off (git unavailable)"
    };
    let profile = match repo.config().profile {
        Profile::Default => "default",
        Profile::Strict => "strict",
    };
    let hash_name = match repo.config().hash {
        HashAlgorithm::Sha384 => "sha384",
        HashAlgorithm::Sha512 => "sha512",
    };
    let full_key_id = hex::encode(signer.key().key_id().as_bytes());
    let key_prefix: String = full_key_id.chars().take(KEY_PREFIX_CHARS).collect();
    let tracked_files = count_tracked_files(&repo, &idx)?;
    if as_json {
        super::finish_with_context(&repo, &mut idx, signer, Some(&mut bridge))?;
        let git_status_code = if !colocate {
            "off_no_git"
        } else if colocated {
            "active"
        } else {
            "off_git_unavailable"
        };
        let out = json::success_stream("init", 320, |w| {
            w.object(|obj| {
                obj.field_str("schema", INIT_JSON_SCHEMA);
                obj.field_str("root", &repo.root().to_string_lossy());
                obj.field_str("op_id", &init_op.render());
                obj.field_bool("colocated", colocated);
                obj.field_str("git_colocation", git_status_code);
                obj.field_str("signing_profile", profile);
                obj.field_str("hash", hash_name);
                obj.field_str("device_key_id", &full_key_id);
                obj.field_u64("tracked_files", tracked_files as u64);
            });
        });
        return ctx.print_stdout(&out);
    }
    if !presentation.is_quiet() {
        let mut text = format_init_summary(
            repo.root(),
            git_status,
            colocated,
            profile,
            &key_prefix,
            tracked_files,
            presentation.style(),
        );
        if colocated {
            text.push_str(&super::git::format_colocation_interop_notices(
                &repo,
                &idx,
                bridge.git().map(|g| g.git_dir()),
                bridge.config(),
            )?);
        }
        ctx.print_human(&text)?;
    }
    super::finish_with_context(&repo, &mut idx, signer, Some(&mut bridge))
}

/// Imports Git `user.name` and `user.email` into repository-local preferences
/// when neither user-global nor repository-local preferences already define
/// them. Non-UTF-8 or invalid single-line values are skipped with a warning so
/// initialization still succeeds.
fn import_git_identity(
    repo: &Repo,
    config: &crate::git::config::GitConfig,
    presentation: Presentation,
) -> Result<(), CliError> {
    let layered = LayeredPreferences::load(Some(repo.dir()))?;
    let local_path = local_preferences_path(repo.dir());
    let mut local_prefs = read_preferences_if_exists(&local_path)?;
    let mut imported = Vec::new();

    for (key, raw_opt) in [
        (PrefKey::UserName, config.name.as_deref()),
        (PrefKey::UserEmail, config.email.as_deref()),
    ] {
        if layered.configured_get(&key).is_some() {
            continue;
        }
        let Some(raw) = raw_opt else {
            continue;
        };
        if raw.is_empty() {
            continue;
        }
        let key_str = key.as_key_string();
        let Ok(text) = std::str::from_utf8(raw) else {
            presentation.warn(&format!(
                "skipped importing Git {key_str}: value is not valid UTF-8"
            ));
            continue;
        };
        if text.trim().is_empty() || validate_raw_value(&key_str, text).is_err() {
            presentation.warn(&format!(
                "skipped importing Git {key_str}: value is not a valid single-line preference"
            ));
            continue;
        }
        if local_prefs.set(key, text.to_owned()).is_ok() {
            imported.push(key_str);
        }
    }

    if !imported.is_empty() {
        write_preferences(&local_path, &local_prefs)?;
        presentation.verbose(&format!(
            "imported Git identity into repository preferences: {}",
            imported.join(", ")
        ));
    }
    Ok(())
}

fn format_init_summary(
    root: &Path,
    git_status: &str,
    colocated: bool,
    profile: &str,
    key_prefix: &str,
    tracked_files: usize,
    style: Style,
) -> String {
    let root_shown = escape(root.as_os_str().as_encoded_bytes());
    let styled_status = if colocated {
        style.ok(git_status)
    } else if git_status.contains("unavailable") {
        style.warning(git_status)
    } else {
        style.dim(git_status)
    };
    format!(
        "{} {}\n\
         \x20 {} {styled_status}\n\
         \x20 {} {profile}\n\
         \x20 {} {}\n\
         \x20 {} {tracked_files}\n\
         {} {}\n",
        style.ok("initialized ord repository at"),
        style.path(&root_shown),
        style.header("git colocation:"),
        style.header("signing profile:"),
        style.header("device key:"),
        style.revision_id_unique(key_prefix),
        style.header("tracked files:"),
        style.header("next:"),
        style.dim("ord status, ord save -m \"<message>\", ord agent -- <cmd>, ord proof create, ord verify"),
    )
}

fn count_tracked_files(repo: &Repo, idx: &OpIndex) -> Result<usize, CliError> {
    let Some(view_id) = idx.current_view() else {
        return Ok(0);
    };
    let view = View::decode(&repo.store().get(view_id)?).map_err(KernelError::from)?;
    let change =
        Change::decode(&repo.store().get(&view.working_copy)?).map_err(KernelError::from)?;
    let tree = Tree::decode(&repo.store().get(&change.tree)?).map_err(KernelError::from)?;
    let mut entries = BTreeMap::new();
    flatten(repo.store(), &tree, &mut entries, None, EmptyDirs::Omit)?;
    Ok(entries.len())
}

/// Preflights Git discovery for `ord init` so an unusable Git binary leaves
/// the bridge off with a warning instead of making initialization fail.
fn colocate_after_init(
    repo: &Repo,
    preflight: Option<crate::git::colocate::PreflightGit>,
    presentation: Presentation,
) -> Result<Option<(crate::git::binary::Git, crate::git::config::GitConfig)>, CliError> {
    if preflight.is_none()
        && let Err(unavailable) = crate::git::binary::Git::find(repo.root())
    {
        presentation.warn(&format!(
            "Git colocation is off: {}; run `ord git colocate` after installing or repairing Git",
            unavailable.0
        ));
        return Ok(None);
    }
    let (_, git, config) = crate::git::colocate::colocate_with_preflight(repo, preflight)?;
    Ok(git.zip(config))
}

fn make_staging_dir(root: &Path) -> Result<PathBuf, CliError> {
    temp_name::create_prefixed_temp_dir(root, temp_name::INIT_DIR_PREFIX)
        .map_err(|(path, source)| CliError::io(path, source))
}

fn exists(path: &Path) -> Result<bool, CliError> {
    match fs::symlink_metadata(path) {
        Ok(_) => Ok(true),
        Err(source) if source.kind() == io::ErrorKind::NotFound => Ok(false),
        Err(source) => Err(CliError::io(path, source)),
    }
}
#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn format_init_summary_preserves_plain_and_emits_ansi_when_colored() {
        let root = Path::new("/tmp/demo-repo");
        let plain = format_init_summary(
            root,
            "active",
            true,
            "default",
            "000000000001",
            3,
            Style::plain(),
        );
        assert_eq!(
            plain,
            concat!(
                "initialized ord repository at /tmp/demo-repo\n",
                "  git colocation: active\n",
                "  signing profile: default\n",
                "  device key: 000000000001\n",
                "  tracked files: 3\n",
                "next: ord status, ord save -m \"<message>\", ord agent -- <cmd>, ord proof create, ord verify\n",
            )
        );
        assert!(!plain.contains('\x1b'));

        let colored = format_init_summary(
            root,
            "active",
            true,
            "default",
            "000000000001",
            3,
            Style::colored(),
        );
        assert!(colored.contains("\x1b[1;32minitialized ord repository at\x1b[0m"));
        assert!(colored.contains("\x1b[35m/tmp/demo-repo\x1b[0m"));
        assert!(colored.contains("\x1b[1mgit colocation:\x1b[0m \x1b[1;32mactive\x1b[0m"));
        assert!(colored.contains("\x1b[1;34m000000000001\x1b[0m"));
        assert!(colored.contains("\x1b[1mnext:\x1b[0m"));
        assert!(colored.contains(
            "\x1b[2mord status, ord save -m \"<message>\", ord agent -- <cmd>, ord proof create, ord verify\x1b[0m"
        ));

        let off = format_init_summary(
            root,
            "off (skipped with --no-git)",
            false,
            "strict",
            "000000000002",
            0,
            Style::colored(),
        );
        assert!(off.contains("\x1b[2moff (skipped with --no-git)\x1b[0m"));
    }
}
