//! Helpers shared by the M9 tests: a before/after digest of everything a
//! read-only command must leave alone (`READONLY` in `docs/m9/tasks.md`).

use std::collections::hash_map::DefaultHasher;
use std::collections::BTreeMap;
use std::fs;
use std::hash::{Hash, Hasher};
use std::path::Path;

/// One digest per path under `root`, keyed by the path with `/` separators so
/// the key set is the same on Windows and Linux. File entries hash the bytes,
/// links hash their target, and directories are recorded by name. Modification
/// times are ignored: a read-only command may not change content, and an
/// unchanged rewrite is not a change a user can see.
pub fn tree_digest(root: &Path) -> BTreeMap<String, u64> {
    let mut out = BTreeMap::new();
    walk(root, root, &mut out);
    out
}

fn walk(root: &Path, dir: &Path, out: &mut BTreeMap<String, u64>) {
    for entry in fs::read_dir(dir).unwrap() {
        let path = entry.unwrap().path();
        let key = path
            .strip_prefix(root)
            .unwrap()
            .components()
            .map(|part| part.as_os_str().to_string_lossy().into_owned())
            .collect::<Vec<_>>()
            .join("/");
        let meta = fs::symlink_metadata(&path).unwrap();
        let mut hasher = DefaultHasher::new();
        if meta.file_type().is_symlink() {
            "link".hash(&mut hasher);
            fs::read_link(&path).unwrap().hash(&mut hasher);
        } else if meta.is_dir() {
            "dir".hash(&mut hasher);
            out.insert(key, hasher.finish());
            walk(root, &path, out);
            continue;
        } else {
            "file".hash(&mut hasher);
            fs::read(&path).unwrap().hash(&mut hasher);
        }
        out.insert(key, hasher.finish());
    }
}

/// Lists what differs between two digests, for a readable failure message.
pub fn digest_diff(before: &BTreeMap<String, u64>, after: &BTreeMap<String, u64>) -> Vec<String> {
    let mut diff = Vec::new();
    for (path, digest) in before {
        match after.get(path) {
            None => diff.push(format!("removed {path}")),
            Some(other) if other != digest => diff.push(format!("changed {path}")),
            Some(_) => {}
        }
    }
    diff.extend(
        after
            .keys()
            .filter(|path| !before.contains_key(*path))
            .map(|path| format!("added {path}")),
    );
    diff
}
