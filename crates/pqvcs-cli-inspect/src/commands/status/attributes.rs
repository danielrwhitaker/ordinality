//! Lazy Git attributes loader for `ord status` using flattened snapshot entries.

use std::collections::BTreeMap;

use pqvcs_kernel::store::ObjectStore;

use crate::error::CliError;
use crate::git::attributes::Attributes;
use crate::git::config::GitConfig;
use crate::repo::Repo;
use crate::wc::state::Entry;

/// Lazily loads Git attributes from already-flattened working-copy entries
/// without walking directory [`Tree`](pqvcs_kernel::history::Tree) objects.
#[doc(hidden)]
#[allow(missing_debug_implementations)]
pub struct LazyStatusAttributes<'a> {
    repo: &'a Repo,
    entries: &'a BTreeMap<Vec<u8>, Entry>,
    config: &'a GitConfig,
    #[doc(hidden)]
    pub loaded: Option<Option<Attributes>>,
}

impl<'a> LazyStatusAttributes<'a> {
    #[doc(hidden)]
    pub fn new(
        repo: &'a Repo,
        entries: &'a BTreeMap<Vec<u8>, Entry>,
        config: &'a GitConfig,
    ) -> Self {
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
#[doc(hidden)]
pub fn status_attributes(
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
