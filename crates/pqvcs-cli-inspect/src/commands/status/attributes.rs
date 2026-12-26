//! Lazy Git attributes loader for `ord status` using flattened snapshot entries.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use pqvcs_kernel::store::ObjectStore;

use crate::error::CliError;
use crate::git::attributes::Attributes;
use crate::git::config::GitConfig;
use crate::repo::Repo;
use crate::wc::state::Entry;

/// Lazily loads Git attributes from already-flattened working-copy entries
/// without walking directory [`Tree`](pqvcs_kernel::history::Tree) objects.
pub(super) struct LazyStatusAttributes<'a> {
    repo: &'a Repo,
    entries: &'a BTreeMap<Vec<u8>, Entry>,
    config: &'a GitConfig,
    common_dir: Option<PathBuf>,
    pub(super) loaded: Option<Option<Attributes>>,
}

impl<'a> LazyStatusAttributes<'a> {
    #[cfg(test)]
    pub(super) fn new(
        repo: &'a Repo,
        entries: &'a BTreeMap<Vec<u8>, Entry>,
        config: &'a GitConfig,
    ) -> Self {
        Self {
            repo,
            entries,
            config,
            common_dir: None,
            loaded: None,
        }
    }

    pub(super) fn with_common_dir(
        repo: &'a Repo,
        entries: &'a BTreeMap<Vec<u8>, Entry>,
        config: &'a GitConfig,
        common_dir: PathBuf,
    ) -> Self {
        Self {
            repo,
            entries,
            config,
            common_dir: Some(common_dir),
            loaded: None,
        }
    }

    pub(super) fn common_dir(&self) -> Option<&Path> {
        self.common_dir.as_deref()
    }

    /// Cheap gate before loading attributes on a clean working copy: returns
    /// `true` if attributes are already loaded, if `entries` contains any
    /// `.gitattributes` file, or if `.git/info/attributes` or
    /// `core.attributesFile` exists as a non-empty regular file.
    pub(super) fn may_have_lfs_attributes(&self) -> bool {
        if self.loaded.is_some() {
            return true;
        }
        if Attributes::entries_have_gitattributes(self.entries) {
            return true;
        }
        let info_path = match &self.common_dir {
            Some(dir) => dir.join("info/attributes"),
            None => crate::git::colocate::resolve_git_dirs(self.repo.root())
                .map(|d| d.common_dir.join("info/attributes"))
                .unwrap_or_else(|_| self.repo.root().join(".git/info/attributes")),
        };
        if std::fs::symlink_metadata(&info_path).is_ok_and(|m| m.is_file() && m.len() > 0) {
            return true;
        }
        if let Some(file) = &self.config.attributes_file {
            let global_path = self.repo.root().join(file);
            if std::fs::metadata(&global_path).is_ok_and(|m| m.is_file() && m.len() > 0) {
                return true;
            }
        }
        false
    }

    pub(super) fn get(
        &mut self,
        store: &dyn ObjectStore,
    ) -> Result<Option<(&Attributes, &GitConfig)>, CliError> {
        if self.loaded.is_none() {
            self.loaded = Some(match &self.common_dir {
                Some(dir) => {
                    status_attributes_in_git_dir(self.repo, store, self.entries, self.config, dir)?
                }
                None => status_attributes(self.repo, store, self.entries, self.config)?,
            });
        }
        Ok(self
            .loaded
            .as_ref()
            .and_then(|opt| opt.as_ref())
            .map(|attrs| (attrs, self.config)))
    }
}

/// Git attributes for the line-ending annotation, or `None` when an attribute
/// file cannot be read (for example `core.attributesFile` naming a
/// directory, which Git itself ignores). Status then keeps the plain
/// line-endings label instead of failing.
pub(super) fn status_attributes(
    repo: &Repo,
    store: &dyn ObjectStore,
    entries: &BTreeMap<Vec<u8>, Entry>,
    config: &GitConfig,
) -> Result<Option<Attributes>, CliError> {
    match Attributes::from_entries_in(repo, store, entries, config) {
        Ok(attrs) => Ok(Some(attrs)),
        Err(CliError::Io { .. }) => Ok(None),
        Err(other) => Err(other),
    }
}

fn status_attributes_in_git_dir(
    repo: &Repo,
    store: &dyn ObjectStore,
    entries: &BTreeMap<Vec<u8>, Entry>,
    config: &GitConfig,
    common_dir: &Path,
) -> Result<Option<Attributes>, CliError> {
    match Attributes::from_entries_in_git_dir(repo, store, entries, config, common_dir) {
        Ok(attrs) => Ok(Some(attrs)),
        Err(CliError::Io { .. }) => Ok(None),
        Err(other) => Err(other),
    }
}
