use std::cmp::Ordering;
use std::collections::BTreeMap;
use std::ffi::OsStr;
use std::fs;
use std::ops::Bound;
use std::path::Path;

use super::{
    is_hfs_repository_alias, join, list_dir, CliError, DomainTag, Encoder, Entry, NameFolding,
    ObjectId, ObjectStore,
};

pub(super) fn diff_flat_entries(
    old: &BTreeMap<Vec<u8>, Entry>,
    new: &BTreeMap<Vec<u8>, Entry>,
) -> BTreeMap<Vec<u8>, Option<Entry>> {
    let mut delta = BTreeMap::new();
    let mut old_iter = old.iter().peekable();
    let mut new_iter = new.iter().peekable();
    while let (Some(&(old_path, old_entry)), Some(&(new_path, new_entry))) =
        (old_iter.peek(), new_iter.peek())
    {
        match old_path.cmp(new_path) {
            Ordering::Less => {
                old_iter.next();
                delta.insert(old_path.clone(), None);
            }
            Ordering::Greater => {
                new_iter.next();
                delta.insert(new_path.clone(), Some(new_entry.clone()));
            }
            Ordering::Equal => {
                old_iter.next();
                new_iter.next();
                if old_entry != new_entry {
                    delta.insert(new_path.clone(), Some(new_entry.clone()));
                }
            }
        }
    }
    for (old_path, _) in old_iter {
        delta.insert(old_path.clone(), None);
    }
    for (new_path, new_entry) in new_iter {
        delta.insert(new_path.clone(), Some(new_entry.clone()));
    }
    delta
}

/// `path` as a warning names it: relative to the root when it is inside it,
/// `/`-separated.
pub(super) fn shown_path(root: &Path, path: &Path, case_insensitive: bool) -> Vec<u8> {
    let rel =
        pqvcs_cli_core::helpers::strip_repo_prefix(path, root, case_insensitive).unwrap_or(path);
    let mut bytes = rel.as_os_str().as_encoded_bytes().to_vec();
    if cfg!(windows) {
        for b in &mut bytes {
            if *b == b'\\' {
                *b = b'/';
            }
        }
    }
    bytes
}

/// Folds each `/`-separated component of `path` using `folding`.
pub(super) fn folded_path_key(folding: NameFolding, path: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(path.len());
    for (i, comp) in path.split(|&b| b == b'/').enumerate() {
        if i > 0 {
            out.push(b'/');
        }
        out.extend_from_slice(&folding.key(comp));
    }
    out
}

/// Resolves one `include` path against actual on-disk directory entries for
/// volumes that fold names (case-insensitive or Unicode-normalizing): prefers
/// an exact match per component and falls back to an unambiguous folded match.
/// Leaves the path unchanged when no unambiguous match exists or when an
/// intermediate component is not a real directory (never traverses symlinks).
pub(super) fn resolve_include_path(root: &Path, path: &[u8], folding: NameFolding) -> Vec<u8> {
    if path.is_empty() {
        return Vec::new();
    }
    let mut dir = root.to_path_buf();
    let mut resolved = Vec::with_capacity(path.len());
    let mut comps = path.split(|&b| b == b'/').peekable();
    while let Some(comp) = comps.next() {
        let Ok(entries) = list_dir(&dir) else {
            return path.to_vec();
        };
        let matched = if let Some(entry) = entries
            .iter()
            .find(|entry| entry.name.as_deref() == Some(comp))
        {
            (comp, &entry.os)
        } else {
            let wanted = folding.key(comp);
            let mut folded = entries.iter().filter_map(|entry| {
                let name = entry.name.as_deref()?;
                (folding.key(name) == wanted).then_some((name, &entry.os))
            });
            let Some(first) = folded.next() else {
                return path.to_vec();
            };
            if folded.next().is_some() {
                return path.to_vec();
            }
            first
        };
        if is_hfs_repository_alias(matched.0) {
            return path.to_vec();
        }
        if !resolved.is_empty() {
            resolved.push(b'/');
        }
        resolved.extend_from_slice(matched.0);
        if comps.peek().is_some() {
            dir.push(matched.1);
            let Ok(meta) = fs::symlink_metadata(&dir) else {
                return path.to_vec();
            };
            let ft = meta.file_type();
            if !ft.is_dir() || ft.is_symlink() {
                return path.to_vec();
            }
        }
    }
    resolved
}

/// Whether `path` is `prefix` or below it; every path is below the root `b""`.
pub(super) fn under(path: &[u8], prefix: &[u8]) -> bool {
    prefix.is_empty()
        || path
            .strip_prefix(prefix)
            .is_some_and(|rest| rest.is_empty() || rest.first() == Some(&b'/'))
}

/// Every proper ancestor directory of `path`, shallowest first.
pub(super) fn ancestors(path: &[u8]) -> impl Iterator<Item = &[u8]> {
    path.iter()
        .enumerate()
        .filter(|&(_, &b)| b == b'/')
        .filter_map(|(i, _)| path.get(..i))
}

/// Iterates `(key, value)` pairs of `map` at `path` and below it without
/// heap allocation for paths under 512 bytes.
pub(super) fn iter_under<'a, V>(
    map: &'a BTreeMap<Vec<u8>, V>,
    path: &'a [u8],
) -> impl Iterator<Item = (&'a Vec<u8>, &'a V)> + 'a {
    const STACK_CAP: usize = 512;
    let exact = if path.is_empty() {
        None
    } else {
        map.get_key_value(path)
    };
    let sub_range = if path.is_empty() {
        map.range::<[u8], _>(..)
    } else if let Some(lo_len) = path.len().checked_add(1).filter(|&n| n <= STACK_CAP) {
        let mut lo_buf = [0u8; STACK_CAP];
        if let Some(head) = lo_buf.get_mut(..path.len()) {
            head.copy_from_slice(path);
        }
        if let Some(sep) = lo_buf.get_mut(path.len()) {
            *sep = b'/';
        }
        let lo = lo_buf.get(..lo_len).unwrap_or(&[]);
        map.range::<[u8], _>((Bound::Included(lo), Bound::Unbounded))
    } else {
        let lo = join(path, b"");
        map.range::<[u8], _>((Bound::Included(lo.as_slice()), Bound::Unbounded))
    };
    exact.into_iter().chain(sub_range.take_while(move |(k, _)| {
        path.is_empty() || (k.starts_with(path) && k.get(path.len()) == Some(&b'/'))
    }))
}

/// Whether `map` has any key at `path` or below it without heap allocation.
pub(super) fn has_key_under<V>(map: &BTreeMap<Vec<u8>, V>, path: &[u8]) -> bool {
    iter_under(map, path).next().is_some()
}

/// The keys of `map` at `path` and below it.
pub(super) fn keys_under<V>(map: &BTreeMap<Vec<u8>, V>, path: &[u8]) -> Vec<Vec<u8>> {
    iter_under(map, path).map(|(k, _)| k.clone()).collect()
}

/// A file name as Tree bytes: the raw bytes on Unix, UTF-8 elsewhere, or
/// `None` when the name isn't valid Unicode (Requirement 10.6).
#[cfg(unix)]
pub(super) fn os_bytes(s: &OsStr) -> Option<Vec<u8>> {
    use std::os::unix::ffi::OsStrExt;
    Some(s.as_bytes().to_vec())
}

#[cfg(not(unix))]
pub(super) fn os_bytes(s: &OsStr) -> Option<Vec<u8>> {
    s.to_str().map(|s| s.as_bytes().to_vec())
}

/// Stores `data` as one Blob, never chunked: symlink targets (Requirement 8.4).
pub(super) fn store_blob(store: &dyn ObjectStore, data: &[u8]) -> Result<ObjectId, CliError> {
    let cap = if u32::try_from(data.len()).is_ok() {
        DomainTag::BLOB
            .name()
            .len()
            .checked_add(5)
            .and_then(|n| n.checked_add(data.len()))
            .unwrap_or(0)
    } else {
        0
    };
    let mut e = Encoder::with_capacity(DomainTag::BLOB, cap);
    e.bytes(data);
    Ok(store.put(&e.finish()?)?)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn shown_path_strips_repo_root_and_falls_back_outside_root() {
        let f = pqvcs_cli_core::ops::test_support::fixture();
        let base = f.repo.root();
        let repo_root = base.join("ScanRepo");
        std::fs::create_dir(&repo_root).unwrap();

        let inside = repo_root.join(".git").join("info").join("exclude");
        assert_eq!(shown_path(&repo_root, &inside, false), b".git/info/exclude");

        let outside = base.join("ScanRepo-other").join("exclude");
        assert_eq!(
            shown_path(&repo_root, &outside, true),
            outside
                .as_os_str()
                .as_encoded_bytes()
                .iter()
                .map(|&b| if cfg!(windows) && b == b'\\' { b'/' } else { b })
                .collect::<Vec<u8>>()
        );

        #[cfg(unix)]
        {
            use std::os::unix::fs::symlink;

            let alias = base.join("scanrepo");
            if symlink(&repo_root, &alias).is_ok() {
                let via_alias = alias.join(".git").join("info").join("exclude");
                assert_eq!(
                    shown_path(&repo_root, &via_alias, true),
                    b".git/info/exclude"
                );
                assert_eq!(
                    shown_path(&repo_root, &via_alias, false),
                    via_alias.as_os_str().as_encoded_bytes()
                );
            }
        }

        #[cfg(windows)]
        {
            use std::path::PathBuf;

            let canon = std::fs::canonicalize(&repo_root).unwrap();
            let canon_str = canon.to_str().unwrap();
            let plain_str = canon_str.strip_prefix(r"\\?\").unwrap_or(canon_str);
            let plain_root = PathBuf::from(plain_str);
            let verbatim_file = PathBuf::from(format!(r"\\?\{plain_str}"))
                .join(".git")
                .join("info")
                .join("exclude");
            assert_eq!(
                shown_path(&plain_root, &verbatim_file, false),
                b".git/info/exclude"
            );
        }
    }
}
