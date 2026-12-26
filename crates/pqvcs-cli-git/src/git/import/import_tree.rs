use std::collections::BTreeMap;

#[cfg(debug_assertions)]
use super::record_flatten_tree_call;
use super::{
    join, validate_ord_tree_budget_cached, CliError, Entry, EntryKind, ObjectId, ObjectStore,
    TreeBudget, TreeCache,
};

#[doc(hidden)]
pub fn flatten_tree(
    object_store: &dyn ObjectStore,
    tree: &ObjectId,
    prefix: &[u8],
    out: &mut BTreeMap<Vec<u8>, Entry>,
) -> Result<(), CliError> {
    #[cfg(debug_assertions)]
    record_flatten_tree_call();
    let mut cache = TreeCache::new(object_store);
    flatten_tree_cached(&mut cache, tree, prefix, out)
}

#[doc(hidden)]
pub fn flatten_tree_cached(
    cache: &mut TreeCache<'_>,
    tree: &ObjectId,
    prefix: &[u8],
    out: &mut BTreeMap<Vec<u8>, Entry>,
) -> Result<(), CliError> {
    validate_ord_tree_budget_cached(cache, tree, prefix)?;
    let mut budget = TreeBudget::default();
    let mut work = vec![(tree.clone(), prefix.to_vec())];
    while let Some((tree_id, dir_prefix)) = work.pop() {
        let tree = cache.load(&tree_id)?;
        budget.enter(&tree, &dir_prefix)?;
        let mut subdirs = Vec::new();
        for entry in tree.entries() {
            let path = join(&dir_prefix, &entry.name);
            out.insert(
                path.clone(),
                Entry {
                    kind: entry.kind,
                    target: entry.target.clone(),
                },
            );
            if entry.kind == EntryKind::Directory {
                subdirs.push((entry.target.clone(), path));
            }
        }
        work.extend(subdirs.into_iter().rev());
    }
    Ok(())
}
