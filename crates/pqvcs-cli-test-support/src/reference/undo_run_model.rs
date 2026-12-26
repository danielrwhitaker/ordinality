//! A pure reference model for undo by agent run (design.md, Property 17).
//!
//! A View is a map from `/`-separated file paths to bytes. Directories are
//! implicit until a conflict needs to preserve a whole subtree as a side.

use std::collections::{BTreeMap, BTreeSet};

pub type FileState = BTreeMap<Vec<u8>, Vec<u8>>;

#[derive(Debug, PartialEq, Eq)]
pub enum Side {
    File(Vec<u8>),
    Directory(FileState),
}

#[derive(Debug, PartialEq, Eq)]
pub struct Conflict {
    pub base: Option<Side>,
    pub current: Option<Side>,
    pub other: Option<Side>,
}

#[derive(Debug, Default, PartialEq, Eq)]
pub struct ResultTree {
    pub files: FileState,
    pub conflicts: BTreeMap<Vec<u8>, Conflict>,
}

impl ResultTree {
    /// Conflict files are a checkout representation, not the stored sides.
    pub fn disk(&self) -> FileState {
        let mut disk = self.files.clone();
        for (path, conflict) in &self.conflicts {
            if let Some(bytes) = conflict.file_bytes() {
                disk.insert(path.clone(), bytes);
            }
        }
        disk
    }
}

impl Conflict {
    fn file_bytes(&self) -> Option<Vec<u8>> {
        let sections = [
            ("<<<<<<< current\n", &self.current),
            ("||||||| after agent run\n", &self.base),
            ("=======\n", &self.other),
        ];
        let mut text = String::new();
        for (marker, side) in sections {
            text.push_str(marker);
            let bytes = match side {
                None => continue,
                Some(Side::File(bytes)) if !bytes.contains(&0) => bytes,
                _ => return self.current_file(),
            };
            let Ok(contents) = std::str::from_utf8(bytes) else {
                return self.current_file();
            };
            text.push_str(contents);
            if !contents.is_empty() && !contents.ends_with('\n') {
                text.push('\n');
            }
        }
        text.push_str(">>>>>>> before agent run\n");
        Some(text.into_bytes())
    }

    fn current_file(&self) -> Option<Vec<u8>> {
        match &self.current {
            Some(Side::File(bytes)) => Some(bytes.clone()),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, Copy)]
pub enum OpKind {
    Agent,
    Device,
    RunClosed,
}

/// Replay only the Operations in the run window, then compare its two
/// boundary states to the current state. Later Operations never add paths to
/// the set owned by the run.
pub struct UndoRunModel {
    before: FileState,
    after: FileState,
    changed: BTreeSet<Vec<u8>>,
}

impl UndoRunModel {
    pub fn new(before: &FileState) -> Self {
        Self {
            before: before.clone(),
            after: before.clone(),
            changed: BTreeSet::new(),
        }
    }

    pub fn record(&mut self, kind: OpKind, output: &FileState) {
        if matches!(kind, OpKind::Agent | OpKind::RunClosed) {
            self.changed.extend(
                self.after
                    .keys()
                    .chain(output.keys())
                    .filter(|path| self.after.get(*path) != output.get(*path))
                    .cloned(),
            );
        }
        self.after.clone_from(output);
    }

    pub fn undo(&self, current: &FileState) -> ResultTree {
        let mut files = FileState::new();
        let mut conflict_paths = BTreeSet::<Vec<u8>>::new();
        let paths: BTreeSet<_> = self.changed.iter().chain(current.keys()).collect();
        for path in paths {
            let before = self.before.get(path);
            let after = self.after.get(path);
            let now = current.get(path);
            let result = if !self.changed.contains(path) || before == after || now == before {
                now
            } else if now == after {
                before
            } else {
                conflict_paths.insert(path.clone());
                continue;
            };
            if let Some(bytes) = result {
                files.insert(path.clone(), bytes.clone());
            }
        }

        self.merge_shapes(&files, &conflict_paths, current)
    }

    /// A leaf and its descendants cannot coexist. Walk potential leaves in
    /// path order (ancestors first); a conflict at an ancestor owns that whole
    /// subtree and keeps each original side, including directory contents.
    fn merge_shapes(
        &self,
        files: &FileState,
        conflict_paths: &BTreeSet<Vec<u8>>,
        current: &FileState,
    ) -> ResultTree {
        let mut out = ResultTree::default();
        let leaves: BTreeSet<_> = files.keys().chain(conflict_paths.iter()).collect();
        for &path in &leaves {
            if out.conflicts.keys().any(|root| below(path, root).is_some()) {
                continue;
            }
            if conflict_paths.contains(path)
                || leaves.iter().any(|&child| below(child, path).is_some())
            {
                out.conflicts.insert(
                    path.clone(),
                    Conflict {
                        base: side_at(&self.after, path),
                        current: side_at(current, path),
                        other: side_at(&self.before, path),
                    },
                );
            } else if let Some(bytes) = files.get(path) {
                out.files.insert(path.clone(), bytes.clone());
            }
        }
        out
    }
}

fn side_at(state: &FileState, path: &[u8]) -> Option<Side> {
    if let Some(bytes) = state.get(path) {
        return Some(Side::File(bytes.clone()));
    }
    let subtree: FileState = state
        .iter()
        .filter_map(|(child, bytes)| below(child, path).map(|rel| (rel.to_vec(), bytes.clone())))
        .collect();
    (!subtree.is_empty()).then_some(Side::Directory(subtree))
}

fn below<'a>(path: &'a [u8], root: &[u8]) -> Option<&'a [u8]> {
    path.strip_prefix(root)?.strip_prefix(b"/")
}
