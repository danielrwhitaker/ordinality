//! Directory traversal and per-entry scanning for [`Scan`].

use std::fs::{self, Metadata};
use std::io;
use std::path::Path;

use pqvcs_cli_core::error::CliError;
use pqvcs_kernel::chunk::{
    read_blob_from_reader, read_small_file_blob, SmallFileBlob, CHUNK_THRESHOLD,
};
use pqvcs_kernel::history::{check_entry_name, EntryKind};
use pqvcs_kernel::regular_file::open_read_only;
use pqvcs_kernel::KernelError;

use crate::wc::file_kind;
use crate::wc::portable::is_hfs_repository_alias;
use crate::wc::state::{
    fingerprint_of_metadata, mtime_ns, Entry, PathState, WcFingerprint, WcRecord,
};
use crate::wc::tree::join;

use super::batch::{file_fingerprint, FileOutcome, Read};
use super::helpers::{
    has_nested_repository, list_dir, nested_repository, symlink_metadata, Warning,
};
use super::paths::{folded_path_key, os_bytes, store_blob, under};
use super::{Scan, ScopeMatch};

impl<'a> Scan<'a> {
    /// Steps 1 to 3 for the directory `abs`, at `rel` (`b""` for the root).
    /// `ignored` says whether an ancestor is ignored. `in_scope` is `true`
    /// when the entire subtree under `rel` is within [`Scan::path_scope`].
    pub(super) fn walk(
        &mut self,
        abs: &Path,
        rel: &[u8],
        ignored: bool,
        in_scope: bool,
    ) -> Result<(), CliError> {
        let names = match list_dir(abs) {
            Ok(n) => n,
            Err(e) if !rel.is_empty() && e.kind() == io::ErrorKind::NotFound => {
                self.unmark_seen(rel);
                return Ok(());
            }
            Err(e) => {
                // An execute-only (`0111`) nested repository fails `list_dir`
                // with `PermissionDenied` but still allows `symlink_metadata`
                // on `.ord`/`.git`. Fall back to `nested_repository` on
                // non-root `list_dir` failures so `Warning::NestedRepository`
                // and tracked-entry retention still fire.
                if !rel.is_empty() && matches!(nested_repository(abs), Ok(true)) {
                    if self.tracked_under(rel) {
                        self.kept.push(rel.to_vec());
                        self.warn(Warning::NestedRepository { path: rel.to_vec() });
                    }
                    return Ok(());
                }
                self.unreadable(rel, &e);
                return Ok(());
            }
        };
        if !rel.is_empty() {
            let is_nested = match has_nested_repository(abs, &names) {
                Ok(nested) => nested,
                Err(e) => {
                    self.unreadable(rel, &e);
                    return Ok(());
                }
            };
            if is_nested {
                if self.tracked_under(rel) {
                    self.kept.push(rel.to_vec());
                    self.warn(Warning::NestedRepository { path: rel.to_vec() });
                }
                return Ok(());
            }
        }
        // A `.gitignore` this directory can't read would let ignored files in,
        // so the whole directory is kept as it was instead.
        // Gate the probe on a case-insensitive listing check, then open by
        // name so the disk's own name rules apply: a case-insensitive disk
        // finds `.GitIgnore` too, as Git does there.
        let mut pushed_scope = false;
        if !ignored
            && names.iter().any(|entry| {
                entry
                    .name
                    .as_deref()
                    .is_some_and(|n| n.eq_ignore_ascii_case(b".gitignore"))
            })
        {
            let file = abs.join(".gitignore");
            match symlink_metadata(&file).and_then(|m| {
                if m.is_file() {
                    fs::read(&file).map(Some)
                } else {
                    Ok(None)
                }
            }) {
                Ok(Some(c)) => {
                    if rel.is_empty() {
                        self.rules.add_file(b"", &c);
                    } else {
                        pushed_scope = self.rules.push_scope(rel, &c);
                    }
                }
                Ok(None) => {}
                Err(e) if e.kind() == io::ErrorKind::NotFound => {}
                Err(e) => {
                    self.unreadable(rel, &format_args!(".gitignore: {e}"));
                    return Ok(());
                }
            }
        }
        let mut result = Ok(());
        for mut dir_entry in names {
            let Some(name) = dir_entry.name.take() else {
                if in_scope {
                    let lossy = dir_entry.os.to_string_lossy().into_owned().into_bytes();
                    self.warn(Warning::BadName {
                        path: join(rel, &lossy),
                    });
                }
                continue;
            };
            if name == b".ord"
                || name == b".git"
                || (rel.is_empty() && name.starts_with(b".ord-init-"))
            {
                continue;
            }
            let path = join(rel, &name);
            let entry_scope = if in_scope {
                ScopeMatch::InScope
            } else {
                self.scope_match(&path)
            };
            if entry_scope == ScopeMatch::Outside {
                continue;
            }
            let hfs_alias = is_hfs_repository_alias(&name);
            if check_entry_name(&name).is_err() || hfs_alias {
                if hfs_alias && self.tracked_under(&path) {
                    self.kept.push(path.clone());
                }
                self.warn(Warning::BadName { path });
                continue;
            }
            let basename_start = path.len().saturating_sub(name.len());
            let cached_ft = dir_entry.file_type;
            let cached_meta = dir_entry.take_metadata();
            let entry_res = if entry_scope == ScopeMatch::AncestorOnly {
                self.descend_ancestor_dir(
                    &abs.join(&dir_entry.os),
                    path,
                    basename_start,
                    ignored,
                    cached_ft,
                    cached_meta,
                )
            } else {
                self.entry(
                    &abs.join(&dir_entry.os),
                    path,
                    basename_start,
                    ignored,
                    cached_ft,
                    cached_meta,
                )
            };
            if let Err(e) = entry_res {
                result = Err(e);
                break;
            }
        }
        if pushed_scope {
            self.rules.pop_scope();
        }
        result
    }

    /// Descends into a proper ancestor directory of [`Scan::path_scope`]
    /// without scanning non-directory entries at the ancestor path itself.
    fn descend_ancestor_dir(
        &mut self,
        abs: &Path,
        path: Vec<u8>,
        basename_start: usize,
        ignored: bool,
        cached_ft: Option<fs::FileType>,
        cached_meta: Option<Metadata>,
    ) -> Result<(), CliError> {
        if self.is_skipped(&path) {
            return Ok(());
        }
        if let Some(ft) = cached_ft {
            if ft.is_dir() && !ft.is_symlink() {
                self.mark_seen(&path);
                return self.entry_dir(abs, path, basename_start, ignored, false);
            }
            return Ok(());
        }
        let meta = match cached_meta {
            Some(m) => m,
            None => match symlink_metadata(abs) {
                Ok(m) => m,
                Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(()),
                Err(e) => {
                    self.mark_seen(&path);
                    self.unreadable(&path, &e);
                    return Ok(());
                }
            },
        };
        let ft = meta.file_type();
        if ft.is_dir() && !ft.is_symlink() {
            self.mark_seen(&path);
            return self.entry_dir(abs, path, basename_start, ignored, false);
        }
        Ok(())
    }

    /// Whether `path` matches a skip-worktree or preserved-conflict entry
    /// (exact or under the volume's `NameFolding`).
    fn is_skipped(&self, path: &[u8]) -> bool {
        if self.skip_paths.is_empty() {
            return false;
        }
        if self.skip_paths.contains(path) {
            return true;
        }
        self.folding.any()
            && self
                .skip_folded
                .contains(&folded_path_key(self.folding, path))
    }

    /// Directory handling for Step 3: submodule non-descent, ignore filtering,
    /// and recursive walk.
    fn entry_dir(
        &mut self,
        abs: &Path,
        path: Vec<u8>,
        basename_start: usize,
        ignored: bool,
        in_scope: bool,
    ) -> Result<(), CliError> {
        // A Submodule_Entry is kept whole and its path is not entered,
        // whatever the submodule checkout holds (Requirement 11.2). Check
        // for nested-repository markers directly here so checked-out
        // submodules still emit `Warning::NestedRepository` without
        // listing their contents.
        if self
            .old
            .get(&path)
            .is_some_and(|entry| entry.kind == EntryKind::Submodule)
        {
            match nested_repository(abs) {
                Ok(false) => {}
                Ok(true) => {
                    if self.tracked_under(&path) {
                        self.kept.push(path.clone());
                        self.warn(Warning::NestedRepository { path });
                    }
                }
                Err(e) => self.unreadable(&path, &e),
            }
            return Ok(());
        }
        let basename = path.get(basename_start..).unwrap_or(&path);
        let ignored = ignored
            || self
                .rules
                .is_ignored_in_scope_with_basename(&path, basename, true);
        if ignored && !self.tracked_under(&path) {
            return Ok(());
        }
        self.walk(abs, &path, ignored, in_scope)
    }

    /// Step 3 for one directory entry.
    fn entry(
        &mut self,
        abs: &Path,
        path: Vec<u8>,
        basename_start: usize,
        ignored: bool,
        cached_ft: Option<fs::FileType>,
        cached_meta: Option<Metadata>,
    ) -> Result<(), CliError> {
        // Git's sparse checkout or `ord resolve`'s preserved conflict list owns
        // this path. It is added back from the Tree in step 4, whatever is or
        // is not on disk here.
        if self.is_skipped(&path) {
            return Ok(());
        }
        let mut prechecked = None;
        if let Some(ft) = cached_ft {
            if ft.is_dir() && !ft.is_symlink() {
                self.mark_seen(&path);
                return self.entry_dir(abs, path, basename_start, ignored, true);
            }
            if ft.is_file() || ft.is_symlink() {
                // A file or link has nothing below it, so only an entry or a
                // Checkout record at exactly this path makes it tracked.
                let old_entry = self.old.get(&path);
                let old_rec = self.old_state.records.get(&path);
                // Empty-directory markers are Git round-trip metadata, not
                // tracked file content, so they do not make a replacement file
                // tracked.
                let has_nondirectory_entry =
                    old_entry.is_some_and(|entry| entry.kind != EntryKind::Directory);
                let checkout_record =
                    old_rec.is_some_and(|r| !matches!(r.state, PathState::Normal(_)));
                let basename = path.get(basename_start..).unwrap_or(&path);
                if !has_nondirectory_entry
                    && !checkout_record
                    && (ignored
                        || self
                            .rules
                            .is_ignored_in_scope_with_basename(&path, basename, false))
                {
                    return Ok(());
                }
                prechecked = Some((old_entry, old_rec));
            }
        }
        let meta = match cached_meta {
            Some(m) => m,
            None => match symlink_metadata(abs) {
                Ok(m) => m,
                Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(()),
                Err(e) => {
                    self.mark_seen(&path);
                    self.unreadable(&path, &e);
                    return Ok(());
                }
            },
        };
        self.mark_seen(&path);
        let ft = meta.file_type();
        if ft.is_dir() && !ft.is_symlink() {
            return self.entry_dir(abs, path, basename_start, ignored, true);
        }
        let (old_entry, old_rec) = match prechecked {
            Some(pair) => pair,
            None => {
                // A file or link has nothing below it, so only an entry or a
                // Checkout record at exactly this path makes it tracked.
                let old_entry = self.old.get(&path);
                let old_rec = self.old_state.records.get(&path);
                // Empty-directory markers are Git round-trip metadata, not
                // tracked file content, so they do not make a replacement file
                // tracked.
                let has_nondirectory_entry =
                    old_entry.is_some_and(|entry| entry.kind != EntryKind::Directory);
                let checkout_record =
                    old_rec.is_some_and(|r| !matches!(r.state, PathState::Normal(_)));
                let basename = path.get(basename_start..).unwrap_or(&path);
                if !has_nondirectory_entry
                    && !checkout_record
                    && (ignored
                        || self
                            .rules
                            .is_ignored_in_scope_with_basename(&path, basename, false))
                {
                    return Ok(());
                }
                (old_entry, old_rec)
            }
        };
        // Step 4 keeps an Unmaterialized_Path's entry over whatever is here,
        // file, link or anything else, and warns.
        if matches!(
            old_rec.map(|r| &r.state),
            Some(PathState::Unmaterialized { .. })
        ) {
            return Ok(());
        }
        if ft.is_symlink() {
            self.symlink(abs, path, &meta, old_rec)
        } else if ft.is_file() {
            self.file(abs, path, &meta, old_entry, old_rec)
        } else {
            // A socket, device or FIFO: nothing to read, so the previous
            // entry stays rather than reading as deleted.
            self.kept.push(path.clone());
            self.warn(Warning::OtherKind { path });
            Ok(())
        }
    }

    fn symlink(
        &mut self,
        abs: &Path,
        path: Vec<u8>,
        meta: &Metadata,
        old_rec: Option<&WcRecord>,
    ) -> Result<(), CliError> {
        let mtime = mtime_ns(meta);
        let fp = fingerprint_of_metadata(meta);
        if let Some(rec) = old_rec
            && let PathState::Normal(entry) = &rec.state
            && entry.kind == EntryKind::Symlink
            && self.old_state.is_fresh(rec, meta.len(), mtime, fp)
        {
            let entry = entry.clone();
            self.record(
                path,
                PathState::Normal(entry.clone()),
                entry,
                meta.len(),
                mtime,
                None,
            );
            return Ok(());
        }
        let target = match fs::read_link(abs) {
            Ok(t) => t,
            Err(e) if e.kind() == io::ErrorKind::NotFound => {
                self.unmark_seen(&path);
                return Ok(());
            }
            Err(e) => {
                self.unreadable(&path, &e);
                return Ok(());
            }
        };
        let Some(bytes) = os_bytes(target.as_os_str()) else {
            self.unreadable(&path, &"the link target isn't valid Unicode");
            return Ok(());
        };
        let target = store_blob(self.batch, &bytes)?;
        let entry = Entry {
            kind: EntryKind::Symlink,
            target,
        };
        self.record(
            path,
            PathState::Normal(entry.clone()),
            entry,
            meta.len(),
            mtime,
            None,
        );
        Ok(())
    }

    pub(super) fn record(
        &mut self,
        path: Vec<u8>,
        state: PathState,
        entry: Entry,
        size: u64,
        mtime_ns: u64,
        fingerprint: Option<WcFingerprint>,
    ) {
        self.record_state_only(
            &path,
            WcRecord {
                state,
                size,
                mtime_ns,
                fingerprint,
            },
        );
        self.new.insert(path, entry);
    }

    pub(super) fn file(
        &mut self,
        abs: &Path,
        path: Vec<u8>,
        meta: &Metadata,
        old_entry: Option<&'a Entry>,
        old_rec: Option<&'a WcRecord>,
    ) -> Result<(), CliError> {
        let mtime = mtime_ns(meta);
        let rec = old_rec;
        let state = rec.map(|r| &r.state);
        let kind = file_kind::classify_regular_file(meta, old_entry.map(|e| e.kind));
        let git_link_target =
            if self.symlinks_as_files && !matches!(state, Some(PathState::SymlinkAsFile { .. })) {
                old_entry
                    .filter(|entry| entry.kind == EntryKind::Symlink)
                    .map(|entry| entry.target.clone())
            } else {
                None
            };
        let known = match (rec, state) {
            (Some(r), Some(PathState::Normal(e))) if e.kind == kind => Some((r, &e.target)),
            (Some(r), Some(s)) if !matches!(s, PathState::Normal(_)) => {
                s.disk_content().map(|id| (r, id))
            }
            _ => None,
        };
        // Pending_Paths, conflicts and links written as files are Checkout's
        // own, so the size cap is only for plain untracked files.
        let has_nondirectory_entry =
            old_entry.is_some_and(|entry| entry.kind != EntryKind::Directory);
        if matches!(state, None | Some(PathState::Normal(_)))
            && !has_nondirectory_entry
            && self.max_new != 0
            && meta.len() > self.max_new
            && !self.include.iter().any(|p| under(&path, p))
        {
            self.report.too_large.push((path, meta.len()));
            return Ok(());
        }
        // Fast path: unchanged file matching its WC_State record (Requirement 8.7).
        if let Some((rec, id)) = known {
            let current_fp = fingerprint_of_metadata(meta);
            if self.old_state.is_fresh(rec, meta.len(), mtime, current_fp) {
                let fp = file_fingerprint(abs, meta, meta.len(), mtime);
                self.apply_file_outcome(
                    FileOutcome {
                        path,
                        size: meta.len(),
                        mtime,
                        fingerprint: fp,
                        kind,
                        git_link_target,
                        old_state: state,
                    },
                    id.clone(),
                )?;
                return Ok(());
            }
        }
        #[cfg(any(test, debug_assertions))]
        super::helpers::note_file_open();
        let mut file = match open_read_only(abs) {
            Ok(f) => f,
            Err(e) if e.kind() == io::ErrorKind::NotFound => {
                self.unmark_seen(&path);
                return Ok(());
            }
            Err(e) => {
                self.unreadable(&path, &e);
                return Ok(());
            }
        };
        // A link target is always one blob, whatever its size (Requirement 8.4).
        let link = matches!(state, Some(PathState::SymlinkAsFile { .. }));
        if link {
            let (encoded, size) = match read_blob_from_reader(&mut file, meta.len()) {
                Ok(pair) => pair,
                Err(KernelError::Io(e)) if e.kind() == io::ErrorKind::NotFound => {
                    self.unmark_seen(&path);
                    return Ok(());
                }
                Err(KernelError::Io(e)) => {
                    self.unreadable(&path, &e);
                    return Ok(());
                }
                Err(err) => return Err(err.into()),
            };
            let fp = file_fingerprint(abs, meta, size, mtime);
            return self.enqueue_small_file(
                encoded,
                FileOutcome {
                    path,
                    size,
                    mtime,
                    fingerprint: fp,
                    kind,
                    git_link_target,
                    old_state: state,
                },
            );
        }
        if meta.len() < CHUNK_THRESHOLD {
            match read_small_file_blob(&mut file, meta.len()) {
                Ok(SmallFileBlob::Blob { encoded, len: size }) => {
                    let fp = file_fingerprint(abs, meta, size, mtime);
                    return self.enqueue_small_file(
                        encoded,
                        FileOutcome {
                            path,
                            size,
                            mtime,
                            fingerprint: fp,
                            kind,
                            git_link_target,
                            old_state: state,
                        },
                    );
                }
                Ok(SmallFileBlob::ReachedThreshold { prefix }) => {
                    let (id, size) = match self.store_streamed_file(&path, Some(prefix), file)? {
                        Read::Stored(id, size) => (id, size),
                        Read::Gone | Read::Failed => return Ok(()),
                    };
                    let fp = file_fingerprint(abs, meta, size, mtime);
                    self.apply_file_outcome(
                        FileOutcome {
                            path,
                            size,
                            mtime,
                            fingerprint: fp,
                            kind,
                            git_link_target,
                            old_state: state,
                        },
                        id,
                    )?;
                    return Ok(());
                }
                Err(e) if e.kind() == io::ErrorKind::NotFound => {
                    self.unmark_seen(&path);
                    return Ok(());
                }
                Err(e) => {
                    self.unreadable(&path, &e);
                    return Ok(());
                }
            }
        }
        let (id, size) = match self.store_streamed_file(&path, None, file)? {
            Read::Stored(id, size) => (id, size),
            Read::Gone | Read::Failed => return Ok(()),
        };
        let fp = file_fingerprint(abs, meta, size, mtime);
        self.apply_file_outcome(
            FileOutcome {
                path,
                size,
                mtime,
                fingerprint: fp,
                kind,
                git_link_target,
                old_state: state,
            },
            id,
        )?;
        Ok(())
    }
}
