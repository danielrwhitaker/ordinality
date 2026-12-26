//! Working-copy inspection, single-read recheck, parent creation, removal and file staging on [`Ctx`].

#[cfg(unix)]
use std::ffi::OsStr;
use std::fs::{self, File};
#[cfg(any(unix, windows))]
use std::io::Read;
use std::io::{self, Write};
#[cfg(unix)]
use std::os::fd::BorrowedFd;
use std::path::{Path, PathBuf};

use pqvcs_kernel::chunk::read_file_to_writer;
#[cfg(any(unix, windows))]
use pqvcs_kernel::chunk::store_file;
#[cfg(unix)]
use pqvcs_kernel::chunk::ChunkerParams;
#[cfg(unix)]
use rustix::fs::{
    fstat, openat, readlinkat, statat, unlinkat, AtFlags, FileType, Mode as FsMode, OFlags,
    Stat as UnixStat,
};
#[cfg(unix)]
use rustix::io::Errno;

#[cfg(not(target_os = "linux"))]
use super::dir_cache::note_ancestor_lookup;
use super::dir_cache::note_file_read;
#[cfg(unix)]
use super::dir_cache::{
    abs_path_or_root, is_non_dir_errno, stat_exec_bit, stat_of_unix, DirLookup,
};
#[cfg(any(unix, windows))]
use super::dir_cache::{FileFingerprint, PrepassFile};
use super::{
    abs_path, fault, is_busy, remove_entry, set_exec, state, wait_for_retry, CliError, Ctx, Disk,
    Entry, ObjectId, ObjectStore, Point, BACKOFF_MS, MAX_PREALLOC_FILE_BYTES,
};
#[cfg(not(target_os = "linux"))]
use super::{ancestors, is_dir_link, is_real_dir, Stat};
#[cfg(unix)]
use super::{os_name, split_last, Repo, WcState};
#[cfg(not(target_os = "linux"))]
use crate::wc::file_kind;

impl<'a> Ctx<'a> {
    /// Path-based fallback for `inspect` on non-Unix platforms (and non-Linux
    /// Unix when an ancestor directory is search-only).
    #[cfg(not(target_os = "linux"))]
    pub(super) fn inspect_via_path_with_store(
        &mut self,
        store: &dyn ObjectStore,
        path: &[u8],
        with_content: bool,
        allow_settled: bool,
    ) -> Result<Disk, CliError> {
        #[cfg(not(windows))]
        let _ = allow_settled;
        let root = self.repo.root();
        #[cfg(not(unix))]
        let mut exact_chain = true;
        for a in ancestors(path) {
            #[cfg(not(unix))]
            if exact_chain && self.dir_cache.is_verified(a) {
                continue;
            }
            let Some(abs) = abs_path(root, a) else {
                return Ok(Disk::Absent);
            };
            note_ancestor_lookup();
            match fs::symlink_metadata(&abs) {
                Ok(m) if is_real_dir(&m) => {
                    #[cfg(not(unix))]
                    {
                        if self.is_alias(a)? {
                            return Ok(Disk::Alias);
                        }
                        if exact_chain
                            && self.folding.any()
                            && self.other_alias_of(a, &abs)?.is_some()
                        {
                            exact_chain = false;
                        }
                        if exact_chain {
                            self.dir_cache.mark_verified(a);
                        }
                    }
                }
                Ok(_) => return Ok(Disk::Blocked(a.to_vec())),
                Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(Disk::Absent),
                Err(e) => return Err(CliError::io(abs.as_path(), e)),
            }
        }
        let Some(abs) = abs_path(root, path) else {
            return Ok(Disk::Absent);
        };
        #[cfg(windows)]
        if with_content && allow_settled {
            if self.is_alias(path)? {
                return Ok(Disk::Alias);
            }
            if let Some(disk) = Self::try_settled_prepass_windows(
                self.repo,
                &self.old,
                self.observed_ns,
                &mut self.prepass_files,
                &abs,
                path,
            )? {
                return Ok(disk);
            }
        }
        let m = match fs::symlink_metadata(&abs) {
            Ok(m) => m,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(Disk::Absent),
            Err(e) => return Err(CliError::io(abs.as_path(), e)),
        };
        #[cfg(not(unix))]
        if self.is_alias(path)? {
            return Ok(Disk::Alias);
        }
        let stat = Stat::of(&m);
        let ft = m.file_type();
        Ok(if ft.is_symlink() {
            Disk::Link {
                stat,
                content: if with_content {
                    self.content_with_store(store, path, &abs, &m, true)?
                } else {
                    None
                },
                dir_link: is_dir_link(&m),
            }
        } else if ft.is_dir() {
            Disk::Dir(stat)
        } else if ft.is_file() {
            #[cfg(windows)]
            if with_content
                && let Ok(Some((mut file, info))) =
                    pqvcs_cli_core::windows_file_info::open_regular_file_read_nofollow(&abs)
            {
                let stat = Stat {
                    kind: 1,
                    len: info.size,
                    mtime: info.mtime_ns,
                    readonly: info.is_readonly(),
                };
                let fp = FileFingerprint::from_windows_info(&info);
                let cap = usize::try_from(info.size)
                    .unwrap_or(0)
                    .min(MAX_PREALLOC_FILE_BYTES);
                let mut buf = Vec::with_capacity(cap);
                note_file_read();
                let content = match file.read_to_end(&mut buf) {
                    Ok(_) => Some(store_file(
                        store,
                        self.repo.config().hash,
                        &buf,
                        &self.params,
                    )?),
                    Err(_) => {
                        Self::recorded_content_in(&self.old, path, stat.len, stat.mtime, false)
                    }
                };
                let disk = Disk::File {
                    stat,
                    content,
                    exec: false,
                };
                if matches!(
                    disk,
                    Disk::File {
                        content: Some(_),
                        ..
                    }
                ) {
                    let observed_ns = self.observed_ns;
                    self.prepass_files.insert(
                        path.to_vec(),
                        PrepassFile {
                            fingerprint: fp,
                            observed_ns,
                            disk: disk.clone(),
                        },
                    );
                }
                return Ok(disk);
            }
            Disk::File {
                stat,
                content: if with_content {
                    self.content_with_store(store, path, &abs, &m, false)?
                } else {
                    None
                },
                exec: file_kind::owner_exec_bit(&m),
            }
        } else {
            Disk::Other(stat)
        })
    }

    #[cfg(unix)]
    #[allow(clippy::too_many_arguments)]
    pub(super) fn inspect_unix_stat(
        repo: &Repo,
        store: &dyn ObjectStore,
        old: &WcState,
        params: &ChunkerParams,
        parent_fd: BorrowedFd<'_>,
        name_os: &OsStr,
        path: &[u8],
        st: &UnixStat,
        with_content: bool,
    ) -> Result<Disk, CliError> {
        let stat = stat_of_unix(st);
        #[allow(clippy::unnecessary_cast)]
        let ft = FileType::from_raw_mode(st.st_mode as _);
        Ok(match ft {
            FileType::Symlink => {
                let content = if with_content {
                    match readlinkat(parent_fd, name_os, Vec::new()) {
                        Ok(target) => Some(store_file(
                            store,
                            repo.config().hash,
                            &target.into_bytes(),
                            params,
                        )?),
                        Err(_) => Self::recorded_content_in(old, path, stat.len, stat.mtime, true),
                    }
                } else {
                    None
                };
                Disk::Link {
                    stat,
                    content,
                    dir_link: false,
                }
            }
            FileType::Directory => Disk::Dir(stat),
            FileType::RegularFile => Disk::File {
                stat,
                content: if with_content {
                    Self::recorded_content_in(old, path, stat.len, stat.mtime, false)
                } else {
                    None
                },
                exec: stat_exec_bit(st),
            },
            _ => Disk::Other(stat),
        })
    }

    /// Looks at the disk at `path`, walking its parents without following
    /// any link. `with_content` also stores what a file or link holds.
    pub(super) fn inspect(&mut self, path: &[u8], with_content: bool) -> Result<Disk, CliError> {
        let store = self.repo.store();
        self.inspect_with_store(store, path, with_content)
    }

    /// Test helper: inspects `path` and reports whether it resolved to `Disk::Alias`.
    #[cfg(windows)]
    #[doc(hidden)]
    pub fn inspect_is_alias(&mut self, path: &[u8], with_content: bool) -> Result<bool, CliError> {
        Ok(matches!(self.inspect(path, with_content)?, Disk::Alias))
    }

    /// Like [`Self::inspect`], writing any stored objects into `store` (for
    /// example an [`FsStoreBatch`] during Step 3 prepass or Step 4 rescue).
    pub(super) fn inspect_with_store(
        &mut self,
        store: &dyn ObjectStore,
        path: &[u8],
        with_content: bool,
    ) -> Result<Disk, CliError> {
        self.inspect_with_store_inner(store, path, with_content, true)
    }

    fn inspect_with_store_inner(
        &mut self,
        store: &dyn ObjectStore,
        path: &[u8],
        with_content: bool,
        allow_settled: bool,
    ) -> Result<Disk, CliError> {
        #[cfg(not(unix))]
        {
            self.inspect_via_path_with_store(store, path, with_content, allow_settled)
        }
        #[cfg(unix)]
        {
            let (parent, name) = split_last(path);
            let Some(name_os) = os_name(name) else {
                return Ok(Disk::Absent);
            };
            let repo = self.repo;
            let root = repo.root();
            let lookup = self.dir_cache.resolve(root, parent)?;
            let parent_fd = match lookup {
                DirLookup::Dir(fd) => fd,
                DirLookup::Unnameable | DirLookup::Absent => return Ok(Disk::Absent),
                DirLookup::Blocked(a) => return Ok(Disk::Blocked(a)),
                #[cfg(not(target_os = "linux"))]
                DirLookup::SearchOnly => {
                    return self.inspect_via_path_with_store(store, path, with_content, false)
                }
            };

            if !with_content {
                return match statat(parent_fd, name_os, AtFlags::SYMLINK_NOFOLLOW) {
                    Ok(st) => Self::inspect_unix_stat(
                        repo,
                        store,
                        &self.old,
                        &self.params,
                        parent_fd,
                        name_os,
                        path,
                        &st,
                        false,
                    ),
                    Err(Errno::NOENT) => Ok(Disk::Absent),
                    Err(e) => Err(CliError::io(
                        abs_path_or_root(root, path),
                        io::Error::from(e),
                    )),
                };
            }

            if allow_settled
                && let Some(disk) = Self::try_settled_prepass(
                    repo,
                    &self.old,
                    self.observed_ns,
                    &mut self.prepass_files,
                    parent_fd,
                    name_os,
                    path,
                )?
            {
                return Ok(disk);
            }

            // Open regular files once via `openat(O_RDONLY | O_NOFOLLOW | O_CLOEXEC)`
            // (with `O_NONBLOCK` so FIFOs never block), capture `fstat`, and read
            // bytes from that same FD.
            match openat(
                parent_fd,
                name_os,
                OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC,
                FsMode::empty(),
            ) {
                Ok(fd) => {
                    let st = fstat(&fd)
                        .map_err(|e| CliError::io(abs_path_or_root(root, path), e.into()))?;
                    #[allow(clippy::unnecessary_cast)]
                    let ft = FileType::from_raw_mode(st.st_mode as _);
                    if ft == FileType::RegularFile {
                        let stat = stat_of_unix(&st);
                        let exec = stat_exec_bit(&st);
                        let fp = FileFingerprint::from_stat(&st);
                        let cap = usize::try_from(st.st_size)
                            .unwrap_or(0)
                            .min(MAX_PREALLOC_FILE_BYTES);
                        let mut buf = Vec::with_capacity(cap);
                        let mut file = File::from(fd);
                        note_file_read();
                        let content = match file.read_to_end(&mut buf) {
                            Ok(_) => {
                                Some(store_file(store, repo.config().hash, &buf, &self.params)?)
                            }
                            Err(_) => Self::recorded_content_in(
                                &self.old, path, stat.len, stat.mtime, false,
                            ),
                        };
                        let disk = Disk::File {
                            stat,
                            content,
                            exec,
                        };
                        if matches!(
                            disk,
                            Disk::File {
                                content: Some(_),
                                ..
                            }
                        ) {
                            let observed_ns = self.observed_ns;
                            self.prepass_files.insert(
                                path.to_vec(),
                                PrepassFile {
                                    fingerprint: fp,
                                    observed_ns,
                                    disk: disk.clone(),
                                },
                            );
                        }
                        Ok(disk)
                    } else {
                        drop(fd);
                        Self::inspect_unix_stat(
                            repo,
                            store,
                            &self.old,
                            &self.params,
                            parent_fd,
                            name_os,
                            path,
                            &st,
                            true,
                        )
                    }
                }
                Err(Errno::NOENT) => Ok(Disk::Absent),
                Err(e)
                    if is_non_dir_errno(e)
                        || matches!(
                            e,
                            Errno::ACCESS
                                | Errno::PERM
                                | Errno::NXIO
                                | Errno::OPNOTSUPP
                                | Errno::ISDIR
                        ) =>
                {
                    match statat(parent_fd, name_os, AtFlags::SYMLINK_NOFOLLOW) {
                        Ok(st) => Self::inspect_unix_stat(
                            repo,
                            store,
                            &self.old,
                            &self.params,
                            parent_fd,
                            name_os,
                            path,
                            &st,
                            true,
                        ),
                        Err(Errno::NOENT) => Ok(Disk::Absent),
                        Err(err) => Err(CliError::io(
                            abs_path_or_root(root, path),
                            io::Error::from(err),
                        )),
                    }
                }
                Err(e) => Err(CliError::io(
                    abs_path_or_root(root, path),
                    io::Error::from(e),
                )),
            }
        }
    }

    /// The pre-pass for one path: stores what the disk holds and says
    /// whether it must be rescued. `None` when it can't be stored, so the
    /// path must not be touched.
    pub(super) fn prepass_content(
        &mut self,
        path: &[u8],
        disk: &Disk,
        rescue: &mut Vec<(Vec<u8>, Entry)>,
    ) -> Option<()> {
        match disk {
            Disk::Absent | Disk::Blocked(_) | Disk::Alias | Disk::Dir(_) => Some(()),
            Disk::Other(_) => None,
            Disk::File { content, .. } | Disk::Link { content, .. } => {
                let id = content.as_ref()?;
                if !self.is_stored(path, id) {
                    rescue.push((path.to_vec(), self.disk_entry(path, disk)?));
                }
                self.known.insert(path.to_vec(), id.clone());
                Some(())
            }
        }
    }

    /// Just before `path` is replaced or removed: verifies the disk entry
    /// again, and rescues in its own Operation anything that changed since the
    /// pre-pass and isn't stored (Requirement 9.4). On Unix and Windows,
    /// non-racy regular files whose fingerprint matches Step 3 reuse the Step
    /// 3 read; all other cases force a full read and hash. `None` when what is
    /// there now can't be stored, so it must not be touched. `retrying` is
    /// true after a backoff wait following a busy error, where the fault point
    /// already fired.
    pub(super) fn recheck_attempt(
        &mut self,
        path: &[u8],
        retrying: bool,
    ) -> Result<Option<Disk>, CliError> {
        if !retrying {
            fault::hit(Point::BeforeReplace(path.to_vec()))?;
            #[cfg(any(unix, windows))]
            if let Some(disk) = self.try_reuse_prepass(path)? {
                return Ok(Some(disk));
            }
        }
        let batch = self.repo.store().batch();
        let disk = self.inspect_with_store_inner(&batch, path, true, false)?;
        match &disk {
            Disk::File { content, .. } | Disk::Link { content, .. } => {
                let Some(id) = content.clone() else {
                    return Ok(None);
                };
                if !self.is_stored(path, &id) {
                    let entry = self.disk_entry(path, &disk);
                    self.rescue_with_batch(
                        batch,
                        entry.map(|e| (path.to_vec(), e)).into_iter().collect(),
                    )?;
                }
                self.known.insert(path.to_vec(), id);
                Ok(Some(disk))
            }
            Disk::Other(_) => Ok(None),
            _ => Ok(Some(disk)),
        }
    }

    /// Removes a non-directory entry (or Windows directory link) at `path`
    /// without following symlinks, routing through the verified parent FD on
    /// Unix.
    pub(super) fn unlink_entry(
        &mut self,
        path: &[u8],
        abs: &Path,
        dir_link: bool,
    ) -> io::Result<()> {
        #[cfg(unix)]
        {
            let _ = dir_link;
            let (parent, name) = split_last(path);
            let name_os = os_name(name)
                .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "unnameable path"))?;
            let root = self.repo.root();
            match self.dir_cache.resolve(root, parent) {
                Ok(DirLookup::Dir(parent_fd)) => {
                    unlinkat(parent_fd, name_os, AtFlags::empty()).map_err(io::Error::from)
                }
                Ok(DirLookup::Absent | DirLookup::Unnameable | DirLookup::Blocked(_)) => {
                    Err(io::Error::new(io::ErrorKind::NotFound, "parent absent"))
                }
                #[cfg(not(target_os = "linux"))]
                Ok(DirLookup::SearchOnly) => remove_entry(abs, false),
                Err(CliError::Io { source, .. }) => Err(source),
                Err(_) => remove_entry(abs, false),
            }
        }
        #[cfg(not(unix))]
        {
            let _ = path;
            remove_entry(abs, dir_link)
        }
    }

    /// Removes an empty real directory at `path` without following symlinks,
    /// routing through the verified parent FD on Unix.
    pub(super) fn rmdir_entry(&mut self, path: &[u8], abs: &Path) -> io::Result<()> {
        #[cfg(unix)]
        {
            let (parent, name) = split_last(path);
            let name_os = os_name(name)
                .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "unnameable path"))?;
            let root = self.repo.root();
            match self.dir_cache.resolve(root, parent) {
                Ok(DirLookup::Dir(parent_fd)) => {
                    unlinkat(parent_fd, name_os, AtFlags::REMOVEDIR).map_err(io::Error::from)
                }
                Ok(DirLookup::Absent | DirLookup::Unnameable | DirLookup::Blocked(_)) => {
                    Err(io::Error::new(io::ErrorKind::NotFound, "parent absent"))
                }
                #[cfg(not(target_os = "linux"))]
                Ok(DirLookup::SearchOnly) => fs::remove_dir(abs),
                Err(CliError::Io { source, .. }) => Err(source),
                Err(_) => fs::remove_dir(abs),
            }
        }
        #[cfg(not(unix))]
        {
            let _ = path;
            fs::remove_dir(abs)
        }
    }

    /// Prunes an empty real directory at `dir` if it exists, matches exact
    /// disk casing, and is empty. Invalidates cached directory state on
    /// removal.
    pub(super) fn remove_empty_dir(&mut self, dir: &[u8]) -> Result<bool, CliError> {
        let Some(abs) = abs_path(self.root(), dir) else {
            return Ok(false);
        };
        if !matches!(self.inspect(dir, false)?, Disk::Dir(_)) {
            return Ok(false);
        }
        if self.actual_disk_path(dir)?.is_some() {
            return Ok(false);
        }
        if self.rmdir_entry(dir, &abs).is_ok() {
            self.invalidate_dir_cache(dir);
            #[cfg(any(unix, windows))]
            self.prepass_files.remove(dir);
            Ok(true)
        } else {
            Ok(false)
        }
    }

    /// Removes a file or link the source Tree had at `path` (Requirement 9.12).
    pub(super) fn remove(&mut self, path: &[u8]) -> Result<(), CliError> {
        let Some(abs) = abs_path(self.root(), path) else {
            self.next_remove(path);
            return Ok(());
        };
        let mut waits = BACKOFF_MS.iter();
        let mut retrying = false;
        loop {
            let Some(disk) = self.recheck_attempt(path, retrying)? else {
                self.leave(path);
                return Ok(());
            };
            if !disk.is_absent() && self.actual_disk_path(path)?.is_some() {
                self.next_remove(path);
                return Ok(());
            }
            let (dir_link, readonly) = match &disk {
                Disk::File { stat, .. } => (false, stat.readonly),
                Disk::Link { dir_link, .. } => (*dir_link, false),
                Disk::Other(_) => {
                    self.leave(path);
                    return Ok(());
                }
                _ => {
                    self.next_remove(path);
                    return Ok(());
                }
            };
            if readonly {
                self.pending(path, None, state::reason::READ_ONLY);
                return Ok(());
            }
            match self.unlink_entry(path, &abs, dir_link) {
                Ok(()) => {
                    if dir_link {
                        self.invalidate_dir_cache(path);
                    }
                    #[cfg(any(unix, windows))]
                    self.prepass_files.remove(path);
                    self.note_dirty_parent(&abs);
                    self.next_remove(path);
                    self.note_listing(path, false);
                    self.report.removed.push(path.to_vec());
                    return Ok(());
                }
                Err(e) if e.kind() == io::ErrorKind::NotFound => {
                    if dir_link {
                        self.invalidate_dir_cache(path);
                    }
                    #[cfg(any(unix, windows))]
                    self.prepass_files.remove(path);
                    self.next_remove(path);
                    self.note_listing(path, false);
                    return Ok(());
                }
                Err(e) if is_busy(&e) => {
                    if self.retry
                        && let Some(&ms) = waits.next()
                    {
                        fault::hit(Point::RetryWait(path.to_vec()))?;
                        wait_for_retry(ms);
                        retrying = true;
                        continue;
                    }
                    self.pending(path, None, state::reason::IN_USE);
                    return Ok(());
                }
                Err(e) => return Err(CliError::io(abs.as_path(), e)),
            }
        }
    }

    /// Removes the file or link at `path` that is where a directory or a
    /// differently cased name must go, rescuing it first if it isn't
    /// stored. `false` when it can't be removed.
    pub(super) fn clear_in_the_way(&mut self, path: &[u8]) -> Result<bool, CliError> {
        let Some(abs) = abs_path(self.root(), path) else {
            return Ok(false);
        };
        let mut waits = BACKOFF_MS.iter();
        let mut retrying = false;
        loop {
            let Some(disk) = self.recheck_attempt(path, retrying)? else {
                return Ok(false);
            };
            let dir_link = match &disk {
                Disk::Absent => return Ok(true),
                Disk::File { stat, .. } if stat.readonly => return Ok(false),
                Disk::File { .. } => false,
                Disk::Link { dir_link, .. } => *dir_link,
                _ => return Ok(false),
            };
            if !self.known.contains_key(path) {
                return Ok(false);
            }
            self.persist_dirty_parent(path)?;
            match self.unlink_entry(path, &abs, dir_link) {
                Ok(()) => {
                    if dir_link {
                        self.invalidate_dir_cache(path);
                    }
                    #[cfg(any(unix, windows))]
                    self.prepass_files.remove(path);
                    self.note_dirty_parent(&abs);
                    self.next_remove(path);
                    self.note_listing(path, false);
                    self.report.removed.push(path.to_vec());
                    return Ok(true);
                }
                Err(e) if e.kind() == io::ErrorKind::NotFound => {
                    if dir_link {
                        self.invalidate_dir_cache(path);
                    }
                    #[cfg(any(unix, windows))]
                    self.prepass_files.remove(path);
                    self.note_listing(path, false);
                    return Ok(true);
                }
                Err(e) if is_busy(&e) => {
                    if self.retry
                        && let Some(&ms) = waits.next()
                    {
                        fault::hit(Point::RetryWait(path.to_vec()))?;
                        wait_for_retry(ms);
                        retrying = true;
                        continue;
                    }
                    return Ok(false);
                }
                Err(e) => return Err(CliError::io(abs.as_path(), e)),
            }
        }
    }

    /// Stages `bytes` into a temporary file next to `abs` without calling
    /// `sync_all()` yet, returning the temporary path and open `File` handle
    /// so the caller can flush a batch concurrently before renaming
    /// (Requirements 9.2, 9.9). Removes the temporary file if staging fails.
    pub(super) fn stage_file(
        &mut self,
        path: &[u8],
        abs: &Path,
        bytes: &[u8],
        exec: bool,
    ) -> io::Result<(PathBuf, File)> {
        let temp = self.temp_path(abs);
        #[cfg(unix)]
        {
            let (parent, _) = split_last(path);
            let temp_name = temp
                .file_name()
                .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "missing temp name"))?;
            let root = self.repo.root();
            let opened = match self.dir_cache.resolve(root, parent) {
                Ok(DirLookup::Dir(parent_fd)) => {
                    let create_res = openat(
                        parent_fd,
                        temp_name,
                        OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::CLOEXEC,
                        FsMode::RUSR
                            | FsMode::WUSR
                            | FsMode::RGRP
                            | FsMode::WGRP
                            | FsMode::ROTH
                            | FsMode::WOTH,
                    )
                    .map_err(io::Error::from)
                    .and_then(|fd| {
                        let mut f = File::from(fd);
                        f.write_all(bytes)?;
                        if exec {
                            set_exec(&f, true)?;
                        }
                        Ok(f)
                    });
                    if create_res.is_err() {
                        let _ = unlinkat(parent_fd, temp_name, AtFlags::empty());
                    }
                    create_res
                }
                Ok(DirLookup::Absent | DirLookup::Unnameable | DirLookup::Blocked(_)) => {
                    Err(io::Error::new(io::ErrorKind::NotFound, "parent absent"))
                }
                #[cfg(not(target_os = "linux"))]
                Ok(DirLookup::SearchOnly) => {
                    let result = File::create_new(&temp).and_then(|mut f| {
                        f.write_all(bytes)?;
                        set_exec(&f, exec)?;
                        Ok(f)
                    });
                    if result.is_err() {
                        let _ = fs::remove_file(&temp);
                    }
                    result
                }
                Err(CliError::Io { source, .. }) => Err(source),
                Err(_) => Err(io::Error::other("failed to resolve parent directory")),
            };
            opened.map(|file| (temp, file))
        }
        #[cfg(not(unix))]
        {
            let _ = path;
            let result = File::create_new(&temp).and_then(|mut f| {
                f.write_all(bytes)?;
                set_exec(&f, exec)?;
                Ok(f)
            });
            match result {
                Ok(file) => Ok((temp, file)),
                Err(e) => {
                    let _ = fs::remove_file(&temp);
                    Err(e)
                }
            }
        }
    }
    /// Streams a stored object's verified bytes directly into a staged
    /// temporary file next to `abs` via [`read_file_to_writer`], without
    /// buffering the whole file in memory. Removes the temporary file if
    /// reading, verification, writing, or permission update fails mid-stream.
    pub(super) fn stage_object_file(
        &mut self,
        path: &[u8],
        abs: &Path,
        target: &ObjectId,
        exec: bool,
    ) -> Result<Result<(PathBuf, File, usize), io::Error>, CliError> {
        struct TrackedWriter<'a> {
            file: &'a mut File,
            written: usize,
            write_err: Option<io::Error>,
        }

        impl Write for TrackedWriter<'_> {
            fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
                match self.file.write(buf) {
                    Ok(n) => {
                        self.written = self.written.saturating_add(n);
                        Ok(n)
                    }
                    Err(e) => {
                        let kind = e.kind();
                        let msg = e.to_string();
                        self.write_err = Some(e);
                        Err(io::Error::new(kind, msg))
                    }
                }
            }

            fn flush(&mut self) -> io::Result<()> {
                self.file.flush()
            }
        }

        let temp = self.temp_path(abs);

        #[cfg(unix)]
        let (mut file, cleanup_via_fd) = {
            let (parent, _) = split_last(path);
            let Some(temp_name) = temp.file_name() else {
                return Ok(Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "missing temp name",
                )));
            };
            let root = self.repo.root();
            match self.dir_cache.resolve(root, parent) {
                Ok(DirLookup::Dir(parent_fd)) => match openat(
                    parent_fd,
                    temp_name,
                    OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::CLOEXEC,
                    FsMode::RUSR
                        | FsMode::WUSR
                        | FsMode::RGRP
                        | FsMode::WGRP
                        | FsMode::ROTH
                        | FsMode::WOTH,
                ) {
                    Ok(fd) => (File::from(fd), true),
                    Err(e) => return Ok(Err(io::Error::from(e))),
                },
                Ok(DirLookup::Absent | DirLookup::Unnameable | DirLookup::Blocked(_)) => {
                    return Ok(Err(io::Error::new(
                        io::ErrorKind::NotFound,
                        "parent absent",
                    )));
                }
                #[cfg(not(target_os = "linux"))]
                Ok(DirLookup::SearchOnly) => match File::create_new(&temp) {
                    Ok(f) => (f, false),
                    Err(e) => return Ok(Err(e)),
                },
                Err(CliError::Io { source, .. }) => return Ok(Err(source)),
                Err(_) => {
                    return Ok(Err(io::Error::other("failed to resolve parent directory")));
                }
            }
        };

        #[cfg(not(unix))]
        let mut file = {
            let _ = path;
            match File::create_new(&temp) {
                Ok(f) => f,
                Err(e) => return Ok(Err(e)),
            }
        };

        let cleanup = |ctx: &mut Self| {
            #[cfg(not(unix))]
            let _ = ctx;
            #[cfg(unix)]
            if cleanup_via_fd {
                let (parent, _) = split_last(path);
                if let Some(temp_name) = temp.file_name() {
                    let root = ctx.repo.root();
                    if let Ok(DirLookup::Dir(parent_fd)) = ctx.dir_cache.resolve(root, parent) {
                        let _ = unlinkat(parent_fd, temp_name, AtFlags::empty());
                        return;
                    }
                }
            }
            let _ = fs::remove_file(&temp);
        };

        let mut writer = TrackedWriter {
            file: &mut file,
            written: 0,
            write_err: None,
        };
        let stream_res = read_file_to_writer(self.store(), target, &mut writer);
        let written = writer.written;
        let write_err = writer.write_err;
        if let Err(err) = stream_res {
            drop(file);
            cleanup(self);
            if let Some(io_e) = write_err {
                return Ok(Err(io_e));
            }
            return Err(err.into());
        }
        let exec_res = if cfg!(unix) && !exec {
            Ok(())
        } else {
            set_exec(&file, exec)
        };
        if let Err(e) = exec_res {
            drop(file);
            cleanup(self);
            return Ok(Err(e));
        }
        Ok(Ok((temp, file, written)))
    }
}
