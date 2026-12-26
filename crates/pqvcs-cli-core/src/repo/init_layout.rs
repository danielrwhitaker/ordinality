//! Repository initialization layout and filesystem capability probes.

use std::fs::{self, File};
use std::io::{self, Write};
use std::path::{Path, PathBuf};

use pqvcs_kernel::crypto::keys::Profile;
use pqvcs_kernel::hash::HashAlgorithm;

use crate::error::CliError;
use crate::repo_workspace::OPLOG_LOCK_FILE;
use crate::temp_name;
use crate::wc::portable::Normalization;

use super::{
    flush_dir, random16, Config, DEFAULT_AUTO_PACK_LOOSE_BYTES, DEFAULT_AUTO_PACK_LOOSE_OBJECTS,
    DEFAULT_GIT_PROVENANCE_TRAILERS, DEFAULT_HOOK_TIMEOUT_SECONDS, DEFAULT_MAX_NEW_FILE_SIZE,
    FORMAT,
};

/// Finds out whether names under `dir` are case-insensitive: creates
/// `case-probe-<lowercase letters>` there, looks up its uppercase form,
/// and removes it (Requirement 6.4).
pub fn case_probe(dir: &Path) -> Result<bool, CliError> {
    let (path, file, letters) =
        temp_name::create_temp_file_alpha(dir, |letters| format!("case-probe-{letters}"))
            .map_err(|(err_path, source)| CliError::io(err_path, source))?;
    drop(file);
    let upper = dir.join(format!("case-probe-{letters}").to_uppercase());
    let found = match fs::symlink_metadata(&upper) {
        Ok(_) => Ok(true),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(false),
        Err(e) => Err(CliError::io(upper.as_path(), e)),
    };
    fs::remove_file(&path).map_err(|e| CliError::io(path.as_path(), e))?;
    found
}

/// Finds out how names under `dir` treat canonical equivalents. A composed
/// Latin NFC name looked up by its decomposed spelling detects whether any
/// normalization folding exists. If it does, U+F900 looked up as U+8C48
/// separates APFS-style full canonical equivalence from HFS+, whose TN1150
/// decomposition table excludes the CJK compatibility ideographs. Both probe
/// files are removed (Requirement 6.4).
pub fn normalization_probe(dir: &Path) -> Result<Normalization, CliError> {
    let (path, file, letters) =
        temp_name::create_temp_file_alpha(dir, |letters| format!("norm-probe-{letters}-\u{e9}"))
            .map_err(|(err_path, source)| CliError::io(err_path, source))?;
    drop(file);
    let decomposed = dir.join(format!("norm-probe-{letters}-e\u{301}"));
    let latin = match fs::symlink_metadata(&decomposed) {
        Ok(_) => Ok(true),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(false),
        Err(e) => Err(CliError::io(decomposed.as_path(), e)),
    };
    fs::remove_file(&path).map_err(|e| CliError::io(path.as_path(), e))?;
    if !latin? {
        return Ok(Normalization::None);
    }

    let (path, file, letters) =
        temp_name::create_temp_file_alpha(dir, |letters| format!("norm-probe-{letters}-\u{f900}"))
            .map_err(|(err_path, source)| CliError::io(err_path, source))?;
    drop(file);
    let unified = dir.join(format!("norm-probe-{letters}-\u{8c48}"));
    let cjk = match fs::symlink_metadata(&unified) {
        Ok(_) => Ok(true),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(false),
        Err(e) => Err(CliError::io(unified.as_path(), e)),
    };
    fs::remove_file(&path).map_err(|e| CliError::io(path.as_path(), e))?;
    Ok(if cjk? {
        Normalization::Canonical
    } else {
        Normalization::Hfs
    })
}

/// Takes the name `.ord` just before the rename (Requirement 6.5, issue #31).
///
/// `rename` replaces an empty directory on Unix, and on Windows too (std's
/// rename uses POSIX semantics there; the Windows run showed it), so a
/// rival's empty `.ord` would be silently replaced. Creating `.ord` with
/// `create_dir` fails if anything is there; the rename then replaces only
/// this empty claim.
// shortcut: on NTFS (checked on Windows 11) std's rename uses POSIX semantics
// and replaces the empty claim. On a Windows volume without POSIX rename (FAT,
// exFAT), std falls back to a rename that can't replace a directory, so init
// there reports an I/O error and removes its claim; a retry without the claim
// could replace a rival's `.ord` on NTFS, so there is none. Upgrade if std
// gains a no-replace rename.
#[doc(hidden)]
pub fn claim(target: &Path) -> Result<(), CliError> {
    match fs::create_dir(target) {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {
            Err(CliError::RepositoryExists(target.to_path_buf()))
        }
        Err(e) => Err(CliError::io(target, e)),
    }
}

/// Removes the claim after a failed rename. `remove_dir` removes only an
/// empty directory, so nothing put in it since is lost.
#[doc(hidden)]
pub fn unclaim(target: &Path) {
    let _ = fs::remove_dir(target);
}

/// Creates a new `.ord-init-<suffix>` directory in `root`, never reusing one.
#[doc(hidden)]
pub fn make_init_dir(root: &Path) -> Result<PathBuf, CliError> {
    temp_name::create_prefixed_temp_dir(root, temp_name::INIT_DIR_PREFIX)
        .map_err(|(path, source)| CliError::io(path, source))
}

/// Builds and flushes the empty layout inside `temp`.
#[doc(hidden)]
pub fn build_layout(temp: &Path, hash: HashAlgorithm, profile: Profile) -> Result<(), CliError> {
    let config = Config {
        format: FORMAT,
        repository: random16()?,
        hash,
        profile,
        case_insensitive: case_probe(temp)?,
        normalization: normalization_probe(temp)?,
        max_new_file_size: DEFAULT_MAX_NEW_FILE_SIZE,
        git_provenance_trailers: DEFAULT_GIT_PROVENANCE_TRAILERS,
        mergetool: None,
        pre_save_hook: None,
        commit_msg_hook: None,
        post_save_hook: None,
        pre_push_hook: None,
        allow_tracked_pre_save_hook: false,
        allow_tracked_hooks: false,
        git_pre_commit_hook: false,
        git_hooks: false,
        git_pre_push_hook: false,
        hook_timeout_seconds: DEFAULT_HOOK_TIMEOUT_SECONDS,
        lock_timeout_ms: None,
        auto_pack_loose_objects: DEFAULT_AUTO_PACK_LOOSE_OBJECTS,
        auto_pack_loose_bytes: DEFAULT_AUTO_PACK_LOOSE_BYTES,
    };
    create_flushed(&temp.join("config"), config.render().as_bytes())?;
    // An empty file is an empty Operation_Log.
    create_flushed(&temp.join("oplog"), b"")?;
    create_flushed(&temp.join("lock"), b"")?;
    create_flushed(&temp.join(OPLOG_LOCK_FILE), b"")?;
    for name in ["objects", "signers", "runs"] {
        let path = temp.join(name);
        fs::create_dir(&path).map_err(|e| CliError::io(path.as_path(), e))?;
    }
    flush_dir(temp)
}

/// Creates `path` (it must not exist), writes `bytes` and flushes the file.
#[doc(hidden)]
pub fn create_flushed(path: &Path, bytes: &[u8]) -> Result<(), CliError> {
    let mut file = File::create_new(path).map_err(|e| CliError::io(path, e))?;
    file.write_all(bytes)
        .and_then(|()| file.sync_all())
        .map_err(|e| CliError::io(path, e))
}
