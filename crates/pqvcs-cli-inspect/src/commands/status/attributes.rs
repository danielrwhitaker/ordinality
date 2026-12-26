//! Lazy Git attributes loader for `ord status` using flattened snapshot entries.

use pqvcs_kernel::store::ObjectStore;

use crate::error::CliError;
use crate::git::attributes::Attributes;
use crate::git::config::GitConfig;
use crate::repo::Repo;
use crate::wc::state::FlatEntries;

/// Lazily loads Git attributes from already-flattened working-copy entries
/// without walking directory [`Tree`](pqvcs_kernel::history::Tree) objects.
pub(super) struct LazyStatusAttributes<'a> {
    repo: &'a Repo,
    entries: &'a FlatEntries,
    config: &'a GitConfig,
    pub(super) loaded: Option<Option<Attributes>>,
}

impl<'a> LazyStatusAttributes<'a> {
    pub(super) fn new(repo: &'a Repo, entries: &'a FlatEntries, config: &'a GitConfig) -> Self {
        Self {
            repo,
            entries,
            config,
            loaded: None,
        }
    }

    pub(super) fn get(
        &mut self,
        store: &dyn ObjectStore,
    ) -> Result<Option<(&Attributes, &GitConfig)>, CliError> {
        if self.loaded.is_none() {
            self.loaded = Some(status_attributes(
                self.repo,
                store,
                self.entries,
                self.config,
            )?);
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
    entries: &FlatEntries,
    config: &GitConfig,
) -> Result<Option<Attributes>, CliError> {
    match Attributes::from_entries_in(repo, store, entries.iter(), config) {
        Ok(attrs) => Ok(Some(attrs)),
        Err(CliError::Io { .. }) => Ok(None),
        Err(other) => Err(other),
    }
}
