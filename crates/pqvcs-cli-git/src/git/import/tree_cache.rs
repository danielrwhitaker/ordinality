use std::collections::{HashMap, VecDeque};
use std::rc::Rc;

use super::{
    object, parse_tree, CatFile, CliError, GitId, GitObjectType, GitTreeEntry, ObjectFormat,
};

pub(super) const MAX_PARSED_GIT_TREES: usize = 4_096;
pub(super) const MAX_PARSED_GIT_TREE_ENTRIES: usize = 262_144;

#[cfg(debug_assertions)]
std::thread_local! {
    static PARSED_GIT_TREE_MISSES: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

#[cfg(debug_assertions)]
fn record_parsed_git_tree_miss() {
    PARSED_GIT_TREE_MISSES.with(|count| count.set(count.get().saturating_add(1)));
}

#[cfg(debug_assertions)]
#[doc(hidden)]
pub fn take_parsed_git_tree_misses() -> usize {
    PARSED_GIT_TREE_MISSES.with(|count| count.replace(0))
}

/// Bounded session cache of parsed Git tree entries keyed by [`GitId`].
/// Shared across `attribute_probe_tree`, `validate_git_tree_budget`,
/// `Conversion::enter_directory`, `flatten_git_tree`, and staged index rescue
/// so each changed Git tree is read over `CatFile` and parsed at most once.
#[derive(Debug)]
#[doc(hidden)]
pub struct ParsedGitTreeCache {
    #[doc(hidden)]
    pub entries: HashMap<GitId, Rc<[GitTreeEntry]>>,
    pub(super) order: VecDeque<(GitId, usize)>,
    #[doc(hidden)]
    pub total_entries: usize,
    max_trees: usize,
    max_entries: usize,
}

impl Default for ParsedGitTreeCache {
    fn default() -> Self {
        Self::with_limits(MAX_PARSED_GIT_TREES, MAX_PARSED_GIT_TREE_ENTRIES)
    }
}

impl ParsedGitTreeCache {
    #[doc(hidden)]
    pub fn with_limits(max_trees: usize, max_entries: usize) -> Self {
        Self {
            entries: HashMap::new(),
            order: VecDeque::new(),
            total_entries: 0,
            max_trees,
            max_entries,
        }
    }

    fn insert_parsed(&mut self, tree_id: &GitId, parsed: &Rc<[GitTreeEntry]>) {
        let count = parsed.len();
        if self.max_trees > 0 && count <= self.max_entries {
            while self.entries.len() >= self.max_trees
                || self.total_entries.saturating_add(count) > self.max_entries
            {
                let Some((evicted_id, evicted_count)) = self.order.pop_front() else {
                    break;
                };
                if self.entries.remove(&evicted_id).is_some() {
                    self.total_entries = self.total_entries.saturating_sub(evicted_count);
                }
            }
            self.entries.insert(tree_id.clone(), Rc::clone(parsed));
            self.order.push_back((tree_id.clone(), count));
            self.total_entries = self.total_entries.saturating_add(count);
        }
    }

    #[doc(hidden)]
    pub fn get_or_parse(
        &mut self,
        reader: &mut CatFile,
        format: ObjectFormat,
        tree_id: &GitId,
    ) -> Result<Rc<[GitTreeEntry]>, CliError> {
        if let Some(cached) = self.entries.get(tree_id) {
            return Ok(Rc::clone(cached));
        }
        #[cfg(debug_assertions)]
        record_parsed_git_tree_miss();
        let body = object(reader, tree_id, GitObjectType::Tree)?;
        let parsed: Rc<[GitTreeEntry]> = Rc::from(parse_tree(format, &body)?);
        self.insert_parsed(tree_id, &parsed);
        Ok(parsed)
    }

    #[doc(hidden)]
    pub fn get_or_parse_optional(
        &mut self,
        reader: &mut CatFile,
        format: ObjectFormat,
        tree_id: &GitId,
    ) -> Result<Option<Rc<[GitTreeEntry]>>, CliError> {
        if let Some(cached) = self.entries.get(tree_id) {
            return Ok(Some(Rc::clone(cached)));
        }
        match reader.read(tree_id)? {
            Some((GitObjectType::Tree, body)) => {
                #[cfg(debug_assertions)]
                record_parsed_git_tree_miss();
                let parsed: Rc<[GitTreeEntry]> = Rc::from(parse_tree(format, &body)?);
                self.insert_parsed(tree_id, &parsed);
                Ok(Some(parsed))
            }
            Some(_) => Err(CliError::GitData(
                "unexpected Git object type during import",
            )),
            None => Ok(None),
        }
    }
}
