//! In-process compare-and-swap ref and `HEAD` updater for `RefStorage::Files`.
//!
//! Uses standard Git `.lock` files (`O_CREAT | O_EXCL`), verifies expected old
//! values under the locks, atomically renames updated refs into place, and
//! appends byte-compatible reflog entries. Shared refs, `packed-refs`, and
//! per-ref logs are routed through `common_dir`, while `HEAD` and `logs/HEAD`
//! use `git_dir` so linked worktrees are handled in process. Any unsupported
//! scenario (reftable, case-folded collisions or mixed-case `HEAD` on
//! `core.ignorecase=true` repos, deletions of refs present in `packed-refs`,
//! lock contention, or malformed ref files) falls back to the existing
//! `git update-ref --stdin -z` subprocess path.

use std::collections::{BTreeMap, HashSet};
use std::fs::{self, File, OpenOptions};
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use pqvcs_kernel::atomic_rename::rename_with_retry;
use pqvcs_kernel::git::{GitId, HeadState, ObjectFormat};
use pqvcs_kernel::regular_file::{read_bounded, BoundedFile};

use super::super::binary::Git;
use super::super::config::{GitConfig, RefStorage};
use super::txn::head_link_matches;
use super::{
    byte_lines, exact_loose_ref_spelling, files_ignorecase, find_folded_ref, loose_ref_path,
    packed_refs, parse_git_id, valid_head_ref_name, HeadLink, HeadUpdate, RefError, RefUpdate,
    MAX_PACKED_REFS_BYTES, MAX_REF_FILE_BYTES,
};
use pqvcs_cli_core::wc::portable::fold_key;
use pqvcs_cli_core::CliError;

/// Outcome of attempting an in-process `RefStorage::Files` ref transaction.
pub(super) enum FilesTxnOutcome {
    /// All ref and `HEAD` updates were applied atomically in process.
    Applied,
    /// The transaction could not be handled in process (e.g. `packed-refs`
    /// deletion, case-folded collision, lock contention, or unsupported config)
    /// and must fall back to the `git` subprocess path.
    FallbackToGit,
}

/// Same as [`super::transaction`], returning `true` when all requested updates
/// ran in a single atomic transaction (or no updates were needed) and `false`
/// when ref updates and `HEAD` were applied in separate steps.
pub(crate) fn transaction_reporting_atomic(
    cfg: &GitConfig,
    git: &Git,
    updates: &[RefUpdate],
    head: Option<&HeadUpdate>,
    message: &str,
) -> Result<bool, RefError> {
    super::transaction_reporting_atomic_with_barrier(cfg, git, updates, head, message, false)
}

pub(super) fn finish_txn_barriers(
    cfg: &GitConfig,
    git: &Git,
    updates: &[RefUpdate],
    head: Option<&HeadUpdate>,
    snapshot: Option<&super::barriers::BarrierSnapshot>,
    defer_barrier: bool,
) -> Result<(), RefError> {
    if !updates.is_empty() {
        super::super::sync::fault::hit(super::super::sync::fault::Point::BeforeRefsBarrier)
            .map_err(RefError::Cli)?;
    }
    if head.is_some() {
        super::super::sync::fault::hit(super::super::sync::fault::Point::BeforeHeadBarrier)
            .map_err(RefError::Cli)?;
    }
    if !defer_barrier {
        super::barriers::flush_transaction_dirs_scoped(cfg, git, updates, head, snapshot)
            .map_err(RefError::Cli)?;
    }
    Ok(())
}

struct LockFile {
    lock_path: PathBuf,
    target_path: PathBuf,
    file: Option<File>,
    armed: bool,
}

impl LockFile {
    fn acquire(target_path: PathBuf) -> Result<Result<Self, io::ErrorKind>, CliError> {
        let mut lock_os = target_path.as_os_str().to_os_string();
        lock_os.push(".lock");
        let lock_path = PathBuf::from(lock_os);
        match OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&lock_path)
        {
            Ok(file) => Ok(Ok(Self {
                lock_path,
                target_path,
                file: Some(file),
                armed: true,
            })),
            Err(e)
                if matches!(
                    e.kind(),
                    io::ErrorKind::AlreadyExists
                        | io::ErrorKind::NotFound
                        | io::ErrorKind::NotADirectory
                        | io::ErrorKind::IsADirectory
                ) =>
            {
                Ok(Err(e.kind()))
            }
            Err(e) => Err(CliError::io(&lock_path, e)),
        }
    }

    fn write_and_close(&mut self, bytes: &[u8]) -> Result<(), CliError> {
        let Some(mut file) = self.file.take() else {
            return Err(CliError::GitData("ref lock file already closed"));
        };
        file.write_all(bytes)
            .map_err(|e| CliError::io(&self.lock_path, e))?;
        drop(file);
        Ok(())
    }

    fn commit(mut self) -> Result<(), CliError> {
        drop(self.file.take());
        rename_with_retry(&self.lock_path, &self.target_path)
            .map_err(|e| CliError::io(&self.target_path, e))?;
        self.armed = false;
        Ok(())
    }

    fn release(mut self) {
        drop(self.file.take());
        if self.armed {
            let _ = fs::remove_file(&self.lock_path);
            self.armed = false;
        }
    }
}

impl Drop for LockFile {
    fn drop(&mut self) {
        drop(self.file.take());
        if self.armed {
            let _ = fs::remove_file(&self.lock_path);
            self.armed = false;
        }
    }
}

enum LooseRefRead {
    Missing,
    Direct(GitId),
    Symbolic,
    Malformed,
}

fn read_loose_ref(path: &Path, format: ObjectFormat) -> Result<LooseRefRead, CliError> {
    match read_bounded(path, MAX_REF_FILE_BYTES) {
        Ok(BoundedFile::Bytes(data)) => {
            if data.starts_with(b"ref:") {
                return Ok(LooseRefRead::Symbolic);
            }
            let lines = byte_lines(&data);
            let [line] = lines.as_slice() else {
                return Ok(LooseRefRead::Malformed);
            };
            match parse_git_id(format, line) {
                Some(id) => Ok(LooseRefRead::Direct(id)),
                None => Ok(LooseRefRead::Malformed),
            }
        }
        Ok(BoundedFile::NotFound) => Ok(LooseRefRead::Missing),
        Ok(BoundedFile::NotRegular) | Ok(BoundedFile::TooLarge) => Ok(LooseRefRead::Malformed),
        Err(e) if e.kind() == io::ErrorKind::NotADirectory => Ok(LooseRefRead::Missing),
        Err(e) => Err(CliError::io(path, e)),
    }
}

fn read_head_link_raw(git_dir: &Path, format: ObjectFormat) -> Result<Option<HeadLink>, CliError> {
    let head_path = git_dir.join("HEAD");
    let data = match read_bounded(&head_path, MAX_REF_FILE_BYTES) {
        Ok(BoundedFile::Bytes(data)) => data,
        Ok(BoundedFile::NotFound | BoundedFile::NotRegular | BoundedFile::TooLarge) => {
            return Ok(None);
        }
        Err(e) => return Err(CliError::io(&head_path, e)),
    };
    let lines = byte_lines(&data);
    let [line] = lines.as_slice() else {
        return Ok(None);
    };
    if let Some(target) = line.strip_prefix(b"ref: ") {
        if !valid_head_ref_name(target) {
            return Ok(None);
        }
        Ok(Some(HeadLink::Symbolic(target.to_vec())))
    } else {
        Ok(parse_git_id(format, line).map(HeadLink::Detached))
    }
}

/// Checks whether creating `name` would collide with an existing directory
/// entry or ancestor regular file under `common_dir` (Git D/F conflict).
fn has_loose_df_conflict(common_dir: &Path, name: &[u8]) -> Result<bool, CliError> {
    let mut cur = common_dir.to_path_buf();
    let components: Vec<&[u8]> = name.split(|&b| b == b'/').collect();
    for (i, comp) in components.iter().enumerate() {
        let Some(os) = super::os_name(comp) else {
            return Err(CliError::GitData("Git ref name is not representable"));
        };
        cur.push(os);
        let is_last = i.saturating_add(1) == components.len();
        match fs::symlink_metadata(&cur) {
            Ok(meta) => {
                if !is_last && !meta.is_dir() {
                    return Ok(true);
                }
                if is_last && meta.is_dir() {
                    return Ok(true);
                }
            }
            Err(e)
                if matches!(
                    e.kind(),
                    io::ErrorKind::NotFound | io::ErrorKind::NotADirectory
                ) =>
            {
                break;
            }
            Err(e) => return Err(CliError::io(&cur, e)),
        }
    }
    Ok(false)
}

fn has_packed_df_conflict(packed: &BTreeMap<Vec<u8>, GitId>, name: &[u8]) -> bool {
    for existing in packed.keys() {
        if existing.len() > name.len()
            && existing.starts_with(name)
            && existing.get(name.len()) == Some(&b'/')
        {
            return true;
        }
        if name.len() > existing.len()
            && name.starts_with(existing)
            && name.get(existing.len()) == Some(&b'/')
        {
            return true;
        }
    }
    false
}

fn has_folded_packed_df_conflict(packed: &BTreeMap<Vec<u8>, GitId>, name: &[u8]) -> bool {
    let folded_name = fold_key(name);
    for existing in packed.keys() {
        let folded_existing = fold_key(existing);
        if folded_existing.len() > folded_name.len()
            && folded_existing.starts_with(&folded_name)
            && folded_existing.get(folded_name.len()) == Some(&b'/')
        {
            return true;
        }
        if folded_name.len() > folded_existing.len()
            && folded_name.starts_with(&folded_existing)
            && folded_name.get(folded_existing.len()) == Some(&b'/')
        {
            return true;
        }
    }
    false
}

/// Returns `true` when an existing loose ref or directory component under
/// `common_dir` collides case-insensitively with `name` using different
/// on-disk spelling.
fn has_case_colliding_loose_ref(common_dir: &Path, name: &[u8]) -> Result<bool, CliError> {
    let target_path = loose_ref_path(common_dir, name)?;
    match fs::symlink_metadata(&target_path) {
        Ok(_) => {
            if !exact_loose_ref_spelling(common_dir, name)? {
                return Ok(true);
            }
        }
        Err(e)
            if matches!(
                e.kind(),
                io::ErrorKind::NotFound | io::ErrorKind::NotADirectory
            ) => {}
        Err(e) => return Err(CliError::io(&target_path, e)),
    }

    let mut dir = common_dir.to_path_buf();
    for component in name.split(|&b| b == b'/') {
        let entries = match fs::read_dir(&dir) {
            Ok(entries) => entries,
            Err(e)
                if matches!(
                    e.kind(),
                    io::ErrorKind::NotFound | io::ErrorKind::NotADirectory
                ) =>
            {
                return Ok(false);
            }
            Err(e) => return Err(CliError::io(&dir, e)),
        };
        let wanted_folded = fold_key(component);
        let mut exact_exists = false;
        for entry in entries {
            let entry = entry.map_err(|e| CliError::io(&dir, e))?;
            let Some(entry_bytes) = super::os_bytes(&entry.file_name()) else {
                continue;
            };
            if entry_bytes == component {
                exact_exists = true;
            } else if fold_key(&entry_bytes) == wanted_folded {
                return Ok(true);
            }
        }
        if !exact_exists {
            return Ok(false);
        }
        let Some(os) = super::os_name(component) else {
            return Err(CliError::GitData("Git ref name is not representable"));
        };
        dir.push(os);
    }
    Ok(false)
}

fn load_packed_refs_if_present(
    common_dir: &Path,
    format: ObjectFormat,
) -> Result<Option<BTreeMap<Vec<u8>, GitId>>, CliError> {
    let packed_path = common_dir.join("packed-refs");
    match read_bounded(&packed_path, MAX_PACKED_REFS_BYTES) {
        Ok(BoundedFile::Bytes(data)) => match packed_refs(&data, format) {
            Ok((refs, _)) => Ok(Some(refs)),
            Err(()) => Ok(None),
        },
        Ok(BoundedFile::NotFound) => Ok(Some(BTreeMap::new())),
        Ok(BoundedFile::NotRegular | BoundedFile::TooLarge) => Ok(None),
        Err(e) => Err(CliError::io(&packed_path, e)),
    }
}

/// Attempts to apply `updates` and optional `head` atomically in process for
/// `RefStorage::Files`.
pub(super) fn try_apply_files_transaction(
    cfg: &GitConfig,
    git: &Git,
    updates: &[RefUpdate],
    head: Option<&HeadUpdate>,
    reason: &str,
) -> Result<FilesTxnOutcome, RefError> {
    if !matches!(cfg.ref_storage, RefStorage::Files)
        || crate::git::binary::has_executable_override()
    {
        return Ok(FilesTxnOutcome::FallbackToGit);
    }

    let git_dir = git.git_dir();
    let common_dir = git.common_dir();
    let ignorecase = files_ignorecase(cfg);

    // Validate HEAD target ref name before acquiring any locks.
    if let Some(h) = head
        && let HeadState::Attached(name) | HeadState::Unborn(name) = &h.new
        && !valid_head_ref_name(name)
    {
        return Err(RefError::Cli(CliError::GitData(
            "invalid Git HEAD ref name",
        )));
    }

    // Reject duplicate ref names (or folded duplicates on ignorecase repos)
    // in a single transaction by falling back.
    let mut seen_names = HashSet::with_capacity(updates.len());
    let mut seen_folded = ignorecase.then(|| HashSet::with_capacity(updates.len()));
    let mut has_deletions = false;
    for u in updates {
        if !seen_names.insert(u.name.as_slice()) {
            return Ok(FilesTxnOutcome::FallbackToGit);
        }
        if let Some(folded) = seen_folded.as_mut()
            && !folded.insert(fold_key(&u.name))
        {
            return Ok(FilesTxnOutcome::FallbackToGit);
        }
        if u.new.is_none() && u.old.is_some() {
            has_deletions = true;
        }
    }

    // Load packed-refs from common_dir before checking whether any deletion
    // targets a packed ref.
    let Some(packed) =
        load_packed_refs_if_present(common_dir, cfg.object_format).map_err(RefError::Cli)?
    else {
        return Ok(FilesTxnOutcome::FallbackToGit);
    };

    if has_deletions {
        let deletes_packed = updates.iter().any(|u| {
            u.new.is_none()
                && u.old.is_some()
                && (packed.contains_key(&u.name)
                    || (ignorecase && find_folded_ref(&packed, &u.name).is_some()))
        });
        if deletes_packed {
            return Ok(FilesTxnOutcome::FallbackToGit);
        }
    }

    // Sort update references by ref name for deterministic lock ordering.
    let mut sorted_updates: Vec<&RefUpdate> = updates.iter().collect();
    sorted_updates.sort_by(|a, b| a.name.cmp(&b.name));

    if ignorecase {
        for &update in &sorted_updates {
            let wanted = fold_key(&update.name);
            if packed
                .keys()
                .any(|name| name.as_slice() != update.name.as_slice() && fold_key(name) == wanted)
            {
                return Ok(FilesTxnOutcome::FallbackToGit);
            }
            if update.old.is_none() && has_folded_packed_df_conflict(&packed, &update.name) {
                return Ok(FilesTxnOutcome::FallbackToGit);
            }
            if has_case_colliding_loose_ref(common_dir, &update.name).map_err(RefError::Cli)? {
                return Ok(FilesTxnOutcome::FallbackToGit);
            }
        }
    }

    // Step 1: Acquire HEAD.lock (if requested) and all ref .lock files.
    let mut head_lock = if head.is_some() {
        match LockFile::acquire(git_dir.join("HEAD")).map_err(RefError::Cli)? {
            Ok(lock) => Some(lock),
            Err(_) => return Ok(FilesTxnOutcome::FallbackToGit),
        }
    } else {
        None
    };

    let mut ref_locks: Vec<(&RefUpdate, LockFile)> = Vec::with_capacity(sorted_updates.len());
    for &update in &sorted_updates {
        if has_loose_df_conflict(common_dir, &update.name).map_err(RefError::Cli)? {
            return Err(RefError::Moved);
        }
        if update.old.is_none() && has_packed_df_conflict(&packed, &update.name) {
            return Err(RefError::Moved);
        }
        let target_path = loose_ref_path(common_dir, &update.name).map_err(RefError::Cli)?;
        if let Some(parent) = target_path.parent()
            && let Err(e) = fs::create_dir_all(parent)
        {
            if matches!(
                e.kind(),
                io::ErrorKind::AlreadyExists | io::ErrorKind::NotADirectory
            ) {
                return Err(RefError::Moved);
            }
            return Err(RefError::Cli(CliError::io(parent, e)));
        }
        match LockFile::acquire(target_path).map_err(RefError::Cli)? {
            Ok(lock) => ref_locks.push((update, lock)),
            Err(_) => return Ok(FilesTxnOutcome::FallbackToGit),
        }
    }

    // Step 2: Verify all expected old values under the acquired locks (CAS).
    let current_head_link = if head.is_some() {
        let Some(link) = read_head_link_raw(git_dir, cfg.object_format).map_err(RefError::Cli)?
        else {
            return Ok(FilesTxnOutcome::FallbackToGit);
        };
        if let Some(h) = head {
            if !head_link_matches(&link, &h.old, ignorecase) {
                return Err(RefError::Moved);
            }
            if ignorecase && !head_link_matches(&link, &h.old, false) {
                return Ok(FilesTxnOutcome::FallbackToGit);
            }
        }
        Some(link)
    } else {
        let link = read_head_link_raw(git_dir, cfg.object_format).map_err(RefError::Cli)?;
        if ignorecase
            && let Some(HeadLink::Symbolic(branch)) = link.as_ref()
            && updates
                .iter()
                .any(|u| u.name != *branch && fold_key(&u.name) == fold_key(branch))
        {
            return Ok(FilesTxnOutcome::FallbackToGit);
        }
        link
    };

    let mut ref_actual_old: Vec<Option<GitId>> = Vec::with_capacity(ref_locks.len());
    for &(update, ref lock) in &ref_locks {
        let current = match read_loose_ref(&lock.target_path, cfg.object_format)
            .map_err(RefError::Cli)?
        {
            LooseRefRead::Direct(id) => {
                if ignorecase
                    && !exact_loose_ref_spelling(common_dir, &update.name).map_err(RefError::Cli)?
                {
                    return Ok(FilesTxnOutcome::FallbackToGit);
                }
                Some(id)
            }
            LooseRefRead::Missing => packed.get(&update.name).cloned(),
            LooseRefRead::Symbolic | LooseRefRead::Malformed => {
                return Ok(FilesTxnOutcome::FallbackToGit);
            }
        };
        if current != update.old {
            return Err(RefError::Moved);
        }
        ref_actual_old.push(current);
    }

    // Resolve old HEAD commit OID before modifying refs, for HEAD reflog.
    let old_head_oid = resolve_head_oid(
        current_head_link.as_ref(),
        common_dir,
        cfg.object_format,
        &packed,
    );

    // Step 3: Write new contents into each .lock file.
    for (update, lock) in &mut ref_locks {
        if let Some(new_id) = &update.new {
            let line = format!("{}\n", hex::encode(new_id.bytes()));
            lock.write_and_close(line.as_bytes())
                .map_err(RefError::Cli)?;
        }
    }

    let head_needs_write = if let (Some(h), Some(link)) = (head, current_head_link.as_ref()) {
        !head_link_matches(link, &h.new, false)
    } else {
        false
    };
    if head_needs_write && let (Some(h), Some(lock)) = (head, head_lock.as_mut()) {
        let content = match &h.new {
            HeadState::Attached(name) | HeadState::Unborn(name) => {
                let mut buf = Vec::with_capacity(name.len().saturating_add(6));
                buf.extend_from_slice(b"ref: ");
                buf.extend_from_slice(name);
                buf.push(b'\n');
                buf
            }
            HeadState::Detached(id) => format!("{}\n", hex::encode(id.bytes())).into_bytes(),
        };
        lock.write_and_close(&content).map_err(RefError::Cli)?;
    }

    // Step 4: Commit all ref updates and HEAD.
    for (update, lock) in ref_locks {
        match (&update.new, &update.old) {
            (Some(_), _) => {
                lock.commit().map_err(RefError::Cli)?;
            }
            (None, Some(_)) => {
                let target = lock.target_path.clone();
                match fs::remove_file(&target) {
                    Ok(()) => {}
                    Err(e) if e.kind() == io::ErrorKind::NotFound => {}
                    Err(e) => return Err(RefError::Cli(CliError::io(&target, e))),
                }
                lock.release();
            }
            (None, None) => {
                lock.release();
            }
        }
    }

    if let Some(lock) = head_lock {
        if head_needs_write {
            lock.commit().map_err(RefError::Cli)?;
        } else {
            lock.release();
        }
    }

    // Step 5: Append reflogs (best-effort; recovery never depends on reflogs).
    let (committer_name, committer_email) = reflog_identity(cfg);
    let timestamp = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();
    let sanitized_reason = sanitize_reflog_message(reason);

    for (pos, &update) in sorted_updates.iter().enumerate() {
        let old_id = ref_actual_old.get(pos).and_then(Option::as_ref);
        match &update.new {
            Some(new_id) => {
                if should_write_reflog(common_dir, &update.name) {
                    let _ = append_reflog_entry(
                        common_dir,
                        &update.name,
                        cfg.object_format,
                        old_id,
                        Some(new_id),
                        &committer_name,
                        &committer_email,
                        timestamp,
                        &sanitized_reason,
                    );
                }
            }
            None if update.old.is_some() => {
                if let Ok(log_path) = loose_ref_path(&common_dir.join("logs"), &update.name) {
                    let _ = fs::remove_file(&log_path);
                }
            }
            None => {}
        }
    }

    // Update .git/logs/HEAD when HEAD itself changed or its attached branch moved.
    if head_needs_write {
        if let Some(h) = head {
            let new_head_oid = match &h.new {
                HeadState::Detached(id) => Some(id.clone()),
                HeadState::Attached(name) | HeadState::Unborn(name) => updates
                    .iter()
                    .find(|u| u.name == *name)
                    .map(|u| u.new.clone())
                    .unwrap_or_else(|| {
                        resolve_ref_oid(name, common_dir, cfg.object_format, &packed)
                    }),
            };
            let _ = append_reflog_entry(
                git_dir,
                b"HEAD",
                cfg.object_format,
                old_head_oid.as_ref(),
                new_head_oid.as_ref(),
                &committer_name,
                &committer_email,
                timestamp,
                &sanitized_reason,
            );
        }
    } else if let Some(HeadLink::Symbolic(branch)) = current_head_link.as_ref()
        && let Some(u) = updates
            .iter()
            .find(|u| u.name == *branch && u.new.is_some())
    {
        let _ = append_reflog_entry(
            git_dir,
            b"HEAD",
            cfg.object_format,
            u.old.as_ref(),
            u.new.as_ref(),
            &committer_name,
            &committer_email,
            timestamp,
            &sanitized_reason,
        );
    }

    Ok(FilesTxnOutcome::Applied)
}

fn resolve_ref_oid(
    name: &[u8],
    common_dir: &Path,
    format: ObjectFormat,
    packed: &BTreeMap<Vec<u8>, GitId>,
) -> Option<GitId> {
    let path = loose_ref_path(common_dir, name).ok()?;
    match read_loose_ref(&path, format).ok()? {
        LooseRefRead::Direct(id) => Some(id),
        LooseRefRead::Missing => packed.get(name).cloned(),
        LooseRefRead::Symbolic | LooseRefRead::Malformed => None,
    }
}

fn resolve_head_oid(
    link: Option<&HeadLink>,
    common_dir: &Path,
    format: ObjectFormat,
    packed: &BTreeMap<Vec<u8>, GitId>,
) -> Option<GitId> {
    match link? {
        HeadLink::Detached(id) => Some(id.clone()),
        HeadLink::Symbolic(name) => resolve_ref_oid(name, common_dir, format, packed),
    }
}

fn should_write_reflog(common_dir: &Path, name: &[u8]) -> bool {
    if name.starts_with(b"refs/heads/")
        || name.starts_with(b"refs/remotes/")
        || name.starts_with(b"refs/notes/")
    {
        return true;
    }
    loose_ref_path(&common_dir.join("logs"), name)
        .ok()
        .is_some_and(|p| p.is_file())
}

fn sanitize_ident_field(raw: &[u8], fallback: &str) -> String {
    let text = String::from_utf8_lossy(raw);
    let cleaned: String = text
        .chars()
        .filter(|&c| !matches!(c, '<' | '>' | '\n' | '\r'))
        .collect();
    let trimmed = cleaned.trim();
    if trimmed.is_empty() {
        fallback.to_owned()
    } else {
        trimmed.to_owned()
    }
}

fn reflog_identity(cfg: &GitConfig) -> (String, String) {
    let name = cfg.name.as_deref().map_or_else(
        || "Ordinality".to_owned(),
        |n| sanitize_ident_field(n, "Ordinality"),
    );
    let email = cfg.email.as_deref().map_or_else(
        || "ordinality@localhost".to_owned(),
        |e| sanitize_ident_field(e, "ordinality@localhost"),
    );
    (name, email)
}

fn sanitize_reflog_message(reason: &str) -> String {
    reason
        .chars()
        .map(|c| if matches!(c, '\n' | '\r') { ' ' } else { c })
        .collect()
}

#[allow(clippy::too_many_arguments)]
fn append_reflog_entry(
    git_dir: &Path,
    ref_name: &[u8],
    format: ObjectFormat,
    old_id: Option<&GitId>,
    new_id: Option<&GitId>,
    name: &str,
    email: &str,
    timestamp: u64,
    message: &str,
) -> io::Result<()> {
    let log_path = if ref_name == b"HEAD" {
        git_dir.join("logs").join("HEAD")
    } else {
        loose_ref_path(&git_dir.join("logs"), ref_name)
            .map_err(|_| io::Error::other("unrepresentable reflog path"))?
    };
    if let Some(parent) = log_path.parent() {
        fs::create_dir_all(parent)?;
    }
    let zero_len = format.digest_len().saturating_mul(2);
    let old_hex = old_id.map_or_else(|| "0".repeat(zero_len), |id| hex::encode(id.bytes()));
    let new_hex = new_id.map_or_else(|| "0".repeat(zero_len), |id| hex::encode(id.bytes()));
    let line = format!("{old_hex} {new_hex} {name} <{email}> {timestamp} +0000\t{message}\n");
    let mut file = OpenOptions::new()
        .create(true)
        .append(true)
        .open(&log_path)?;
    file.write_all(line.as_bytes())
}
