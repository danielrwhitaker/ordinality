//! Ancestor directory creation and name-folding alias clearing for [`Ctx`].

use std::fs;
use std::io;

#[cfg(unix)]
use rustix::fs::{mkdirat, Mode as FsMode};

#[cfg(not(unix))]
use super::dir_cache::note_ancestor_lookup;
use super::dir_cache::note_dir_cache_invalidation;
#[cfg(unix)]
use super::dir_cache::DirLookup;
#[cfg(not(unix))]
use super::is_real_dir;
#[cfg(unix)]
use super::os_name;
use super::{
    abs_path, ancestors, fault, is_busy, reason, reason_of, split_last, wait_for_retry, CliError,
    Ctx, Point, Problem, BACKOFF_MS,
};

impl<'a> Ctx<'a> {
    /// Invalidates cached ancestor directory entries at and below `rel`,
    /// evicting folded aliases on name-folding volumes.
    #[doc(hidden)]
    pub fn invalidate_dir_cache(&mut self, rel: &[u8]) {
        note_dir_cache_invalidation();
        self.dir_cache.invalidate(rel, self.folding);
    }

    /// Checks whether `rel` (`b""` for the working-copy root) is currently a
    /// real directory on disk, reusing `dir_cache`.
    #[doc(hidden)]
    pub fn is_real_dir_cached(&mut self, rel: &[u8]) -> Result<bool, CliError> {
        if rel.is_empty() {
            return Ok(true);
        }
        #[cfg(unix)]
        {
            let root = self.repo.root();
            match self.dir_cache.resolve(root, rel)? {
                DirLookup::Dir(_) => Ok(true),
                #[cfg(not(target_os = "linux"))]
                DirLookup::SearchOnly => Ok(true),
                DirLookup::Unnameable | DirLookup::Absent | DirLookup::Blocked(_) => Ok(false),
            }
        }
        #[cfg(not(unix))]
        {
            if self.dir_cache.is_verified(rel) {
                return Ok(true);
            }
            let root = self.root().to_path_buf();
            let mut exact_chain = true;
            for anc in ancestors(rel).chain(std::iter::once(rel)) {
                if exact_chain && self.dir_cache.is_verified(anc) {
                    continue;
                }
                let Some(abs) = abs_path(&root, anc) else {
                    return Ok(false);
                };
                note_ancestor_lookup();
                match fs::symlink_metadata(&abs) {
                    Ok(m) if is_real_dir(&m) => {
                        if self.is_alias(anc)? {
                            return Ok(false);
                        }
                        if exact_chain
                            && self.folding.any()
                            && self.other_alias_of(anc, &abs)?.is_some()
                        {
                            exact_chain = false;
                        }
                        if exact_chain {
                            self.dir_cache.mark_verified(anc);
                        }
                    }
                    Ok(_) => return Ok(false),
                    Err(e)
                        if matches!(
                            e.kind(),
                            io::ErrorKind::NotFound | io::ErrorKind::NotADirectory
                        ) =>
                    {
                        return Ok(false);
                    }
                    Err(e) => return Err(CliError::io(abs.as_path(), e)),
                }
            }
            Ok(true)
        }
    }

    /// Removes an empty wrong-case or normalization-alias ancestor directory so
    /// the target spelling can be created in its place. Never touches a
    /// non-empty directory; returns `false` if removal fails.
    #[doc(hidden)]
    pub fn clear_alias_dir(&mut self, path: &[u8]) -> Result<bool, CliError> {
        let Some(abs) = abs_path(self.root(), path) else {
            return Ok(false);
        };
        let mut waits = BACKOFF_MS.iter();
        loop {
            self.persist_dirty_parent(path)?;
            self.invalidate_dir_cache(path);
            match fs::remove_dir(&abs) {
                Ok(()) => {
                    self.note_dirty_parent(&abs);
                    self.note_listing(path, false);
                    self.listings.remove(path);
                    return Ok(true);
                }
                Err(e) if e.kind() == io::ErrorKind::NotFound => {
                    self.note_listing(path, false);
                    self.listings.remove(path);
                    return Ok(true);
                }
                Err(e) if is_busy(&e) => {
                    if self.retry
                        && let Some(&ms) = waits.next()
                    {
                        fault::hit(Point::RetryWait(path.to_vec()))?;
                        wait_for_retry(ms);
                        continue;
                    }
                    return Ok(false);
                }
                Err(_) => return Ok(false),
            }
        }
    }

    /// Makes every parent of `path` a real directory (Requirement 9.3):
    /// a missing one is created with `mkdirat`/`create_dir`; anything else is
    /// removed first, as a link and never through it. `Err(reason)` when it
    /// can't.
    #[doc(hidden)]
    pub fn make_parents(&mut self, path: &[u8]) -> Result<Result<(), Vec<u8>>, CliError> {
        #[cfg(unix)]
        {
            let (parent, _) = split_last(path);
            if parent.is_empty() {
                return Ok(Ok(()));
            }
            let root = self.root().to_path_buf();
            // Fast path: if the full parent chain is already verified and cached,
            // no ancestor syscalls are needed. On name-folding volumes (APFS/HFS+),
            // only take the fast path once the parent chain has been verified for
            // exact on-disk spelling.
            if !self.folding.any() {
                match self.dir_cache.resolve(&root, parent)? {
                    DirLookup::Dir(_) => return Ok(Ok(())),
                    DirLookup::Unnameable => return Ok(Err(reason_of(Problem::NotUtf8))),
                    DirLookup::Absent | DirLookup::Blocked(_) => {}
                    #[cfg(not(target_os = "linux"))]
                    DirLookup::SearchOnly => return Ok(Ok(())),
                }
            } else if self.dir_cache.is_exact_verified(parent) {
                return Ok(Ok(()));
            }

            let ancs: Vec<Vec<u8>> = ancestors(path).map(<[u8]>::to_vec).collect();
            for a in ancs {
                if self.folding.any() && self.dir_cache.is_exact_verified(&a) {
                    continue;
                }
                match self.dir_cache.resolve(&root, &a)? {
                    DirLookup::Dir(_) => {
                        if self.folding.any() {
                            let Some(abs) = abs_path(&root, &a) else {
                                return Ok(Err(reason_of(Problem::NotUtf8)));
                            };
                            if let Some(other) = self.other_alias_of(&a, &abs)? {
                                self.invalidate_dir_cache(&a);
                                if !self.clear_alias_dir(&other)? {
                                    return Ok(Err(reason::PATH_IN_THE_WAY.to_vec()));
                                }
                            } else {
                                self.dir_cache.mark_exact_verified(&a);
                                continue;
                            }
                        } else {
                            continue;
                        }
                    }
                    DirLookup::Unnameable => return Ok(Err(reason_of(Problem::NotUtf8))),
                    #[cfg(not(target_os = "linux"))]
                    DirLookup::SearchOnly => {
                        if self.folding.any() {
                            let Some(abs) = abs_path(&root, &a) else {
                                return Ok(Err(reason_of(Problem::NotUtf8)));
                            };
                            if let Some(other) = self.other_alias_of(&a, &abs)? {
                                self.invalidate_dir_cache(&a);
                                if !self.clear_alias_dir(&other)? {
                                    return Ok(Err(reason::PATH_IN_THE_WAY.to_vec()));
                                }
                            } else {
                                continue;
                            }
                        } else {
                            continue;
                        }
                    }
                    DirLookup::Blocked(blocker) => {
                        if blocker != a {
                            return Ok(Err(reason::PATH_IN_THE_WAY.to_vec()));
                        }
                        if !self.clear_in_the_way(&a)? {
                            return Ok(Err(reason::PATH_IN_THE_WAY.to_vec()));
                        }
                    }
                    DirLookup::Absent => {}
                }
                let Some(abs) = abs_path(&root, &a) else {
                    return Ok(Err(reason_of(Problem::NotUtf8)));
                };
                self.persist_dirty_parent(&a)?;
                let (anc_parent, comp) = split_last(&a);
                let Some(comp_os) = os_name(comp) else {
                    return Ok(Err(reason_of(Problem::NotUtf8)));
                };
                let mk_res = match self.dir_cache.resolve(&root, anc_parent)? {
                    DirLookup::Dir(parent_fd) => mkdirat(
                        parent_fd,
                        comp_os,
                        FsMode::RWXU | FsMode::RWXG | FsMode::RWXO,
                    )
                    .map_err(io::Error::from),
                    #[cfg(not(target_os = "linux"))]
                    DirLookup::SearchOnly => fs::create_dir(&abs),
                    DirLookup::Unnameable => return Ok(Err(reason_of(Problem::NotUtf8))),
                    DirLookup::Absent | DirLookup::Blocked(_) => {
                        return Ok(Err(reason::PATH_IN_THE_WAY.to_vec()));
                    }
                };
                match mk_res {
                    Ok(()) => {
                        self.note_dirty_parent(&abs);
                        self.note_listing(&a, true);
                        // Cache the newly created directory FD immediately.
                        if matches!(self.dir_cache.resolve(&root, &a)?, DirLookup::Dir(_))
                            && self.folding.any()
                        {
                            self.dir_cache.mark_exact_verified(&a);
                        }
                    }
                    Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {
                        match self.dir_cache.resolve(&root, &a)? {
                            DirLookup::Dir(_) => {
                                if self.folding.any() {
                                    self.listings.remove(split_last(&a).0);
                                    if self.other_alias_of(&a, &abs)?.is_some() {
                                        return Ok(Err(reason::PATH_IN_THE_WAY.to_vec()));
                                    }
                                    self.dir_cache.mark_exact_verified(&a);
                                }
                            }
                            #[cfg(not(target_os = "linux"))]
                            DirLookup::SearchOnly => {
                                if self.folding.any() {
                                    self.listings.remove(split_last(&a).0);
                                    if self.other_alias_of(&a, &abs)?.is_some() {
                                        return Ok(Err(reason::PATH_IN_THE_WAY.to_vec()));
                                    }
                                }
                            }
                            _ => return Ok(Err(reason::PATH_IN_THE_WAY.to_vec())),
                        }
                    }
                    Err(e) => return Err(CliError::io(abs.as_path(), e)),
                }
            }
            Ok(Ok(()))
        }
        #[cfg(not(unix))]
        {
            let root = self.root().to_path_buf();
            let ancs: Vec<Vec<u8>> = ancestors(path).map(<[u8]>::to_vec).collect();
            for a in ancs {
                if self.dir_cache.is_verified(&a) {
                    continue;
                }
                let Some(abs) = abs_path(&root, &a) else {
                    return Ok(Err(reason_of(Problem::NotUtf8)));
                };
                note_ancestor_lookup();
                match fs::symlink_metadata(&abs) {
                    Ok(m) if is_real_dir(&m) => {
                        if self.is_alias(&a)? {
                            return Ok(Err(reason_of(Problem::ShortNameAlias)));
                        }
                        if self.folding.any() {
                            if let Some(other) = self.other_alias_of(&a, &abs)? {
                                if !self.clear_alias_dir(&other)? {
                                    return Ok(Err(reason::PATH_IN_THE_WAY.to_vec()));
                                }
                            } else {
                                self.dir_cache.mark_verified(&a);
                                continue;
                            }
                        } else {
                            self.dir_cache.mark_verified(&a);
                            continue;
                        }
                    }
                    Ok(_) => {
                        if !self.clear_in_the_way(&a)? {
                            return Ok(Err(reason::PATH_IN_THE_WAY.to_vec()));
                        }
                    }
                    Err(e) if e.kind() == io::ErrorKind::NotFound => {}
                    Err(e) => return Err(CliError::io(abs.as_path(), e)),
                }
                self.persist_dirty_parent(&a)?;
                match fs::create_dir(&abs) {
                    Ok(()) => {
                        self.dir_cache.mark_verified(&a);
                        self.note_dirty_parent(&abs);
                        self.note_listing(&a, true);
                    }
                    Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {
                        if !fs::symlink_metadata(&abs).is_ok_and(|m| is_real_dir(&m)) {
                            return Ok(Err(reason::PATH_IN_THE_WAY.to_vec()));
                        }
                        self.listings.remove(split_last(&a).0);
                        if self.is_alias(&a)? {
                            return Ok(Err(reason_of(Problem::ShortNameAlias)));
                        }
                        if self.folding.any() && self.other_alias_of(&a, &abs)?.is_some() {
                            return Ok(Err(reason::PATH_IN_THE_WAY.to_vec()));
                        }
                        self.dir_cache.mark_verified(&a);
                    }
                    Err(e) => return Err(CliError::io(abs.as_path(), e)),
                }
            }
            Ok(Ok(()))
        }
    }
}
