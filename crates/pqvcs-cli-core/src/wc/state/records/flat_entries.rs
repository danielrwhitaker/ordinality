//! Arena-backed flattened tree entries (`FlatEntries`).

use std::borrow::Borrow;
use std::cmp::Ordering;
use std::collections::BTreeMap;
use std::ops::Range;

use super::{span_slice, ArenaIter, PathArenaMap};
use crate::wc::state::Entry;

/// Sorted map of `/`-separated tree paths to flattened [`Entry`] values backed
/// by a contiguous path byte arena and sorted span vector.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct FlatEntries {
    inner: PathArenaMap<Entry>,
}

impl FlatEntries {
    /// An empty flattened entry store.
    pub fn new() -> Self {
        Self {
            inner: PathArenaMap::new(),
        }
    }

    /// Appends a `(path, entry)` pair during tree flattening. Call
    /// [`Self::finish_unsorted`] once all entries have been pushed.
    pub(crate) fn push_unsorted(&mut self, path: &[u8], entry: Entry) {
        self.inner.push_raw(path, entry);
    }

    /// Restores strictly ascending path byte order after bulk insertion.
    pub(crate) fn finish_unsorted(&mut self) {
        self.inner.sort_entries_if_needed();
    }

    /// Number of stored entries.
    pub fn len(&self) -> usize {
        self.inner.len()
    }

    /// Whether there are no stored entries.
    pub fn is_empty(&self) -> bool {
        self.inner.is_empty()
    }

    /// Returns the `(path, entry)` pair at sorted position `idx`, if in bounds.
    pub fn get_index(&self, idx: usize) -> Option<(&[u8], &Entry)> {
        self.inner.get_index(idx)
    }

    /// Binary-searches for `key`, returning its index if present.
    pub fn index_of<Q: Borrow<[u8]> + ?Sized>(&self, key: &Q) -> Option<usize> {
        self.inner.index_of(key.borrow())
    }

    /// Returns a reference to the entry for `key`, if present.
    pub fn get<Q: Borrow<[u8]> + ?Sized>(&self, key: &Q) -> Option<&Entry> {
        self.inner.get(key.borrow())
    }

    /// Whether `key` is present.
    pub fn contains_key<Q: Borrow<[u8]> + ?Sized>(&self, key: &Q) -> bool {
        self.inner.index_of(key.borrow()).is_some()
    }

    /// Inserts `key` -> `value`, returning the previous entry if `key` existed.
    pub fn insert(&mut self, key: impl AsRef<[u8]>, value: Entry) -> Option<Entry> {
        self.inner.insert(key.as_ref(), value)
    }

    /// Removes `key`, returning its entry if it was present.
    pub fn remove<Q: Borrow<[u8]> + ?Sized>(&mut self, key: &Q) -> Option<Entry> {
        self.inner.remove(key.borrow())
    }

    /// Iterates over `(&[u8], &Entry)` pairs in ascending path order.
    pub fn iter(&self) -> impl DoubleEndedIterator<Item = (&[u8], &Entry)> + ExactSizeIterator {
        self.inner.iter()
    }

    /// Iterates over paths in ascending order.
    pub fn keys(&self) -> impl DoubleEndedIterator<Item = &[u8]> + ExactSizeIterator {
        self.inner.keys()
    }

    /// Returns the index range of strict descendants of `path` (keys starting
    /// with `path/`). When `path` is empty, returns `0..self.len()`.
    pub fn descendant_indices(&self, path: &[u8]) -> Range<usize> {
        self.inner.descendant_indices(path)
    }

    /// Returns the first index in `start..end` whose path is not under `prefix/`.
    pub(crate) fn partition_point_after_prefix(
        &self,
        prefix: &[u8],
        start: usize,
        end: usize,
    ) -> usize {
        self.inner.partition_point_after_prefix(prefix, start, end)
    }

    /// Iterates over `(&[u8], &Entry)` pairs at `path` and strictly below it.
    pub fn iter_under<'a>(
        &'a self,
        path: &[u8],
    ) -> impl Iterator<Item = (&'a [u8], &'a Entry)> + 'a {
        let exact = if path.is_empty() {
            None
        } else {
            self.index_of(path).and_then(|idx| self.get_index(idx))
        };
        let desc = self.descendant_indices(path);
        let slice = self.inner.entries.get(desc).unwrap_or(&[]);
        let sub = ArenaIter {
            path_bytes: &self.inner.path_bytes,
            inner: slice.iter(),
        };
        exact.into_iter().chain(sub)
    }

    /// Returns whether any entry at `path` or below it satisfies `pred`.
    pub fn any_under(&self, path: &[u8], pred: impl FnMut(&Entry) -> bool) -> bool {
        self.inner.any_under(path, pred)
    }

    /// Applies a sorted `entry_delta` (`Some(entry)` upsert, `None` delete) in
    /// place so two full entry collections never coexist.
    pub fn apply_entry_delta(&mut self, delta: &BTreeMap<Vec<u8>, Option<Entry>>) {
        if delta.is_empty() {
            return;
        }
        const SMALL_DELTA_THRESHOLD: usize = 16;
        if delta.len() <= SMALL_DELTA_THRESHOLD {
            for (path, change) in delta {
                match change {
                    Some(entry) => {
                        self.insert(path.as_slice(), entry.clone());
                    }
                    None => {
                        self.remove(path.as_slice());
                    }
                }
            }
            return;
        }

        let old = std::mem::take(&mut self.inner);
        let mut out = PathArenaMap::with_capacity(old.len().saturating_add(delta.len()));
        out.path_bytes.reserve(old.live_path_bytes);
        let old_bytes = old.path_bytes;
        let mut old_iter = old.entries.into_iter().peekable();
        let mut delta_iter = delta.iter().peekable();

        while old_iter.peek().is_some() || delta_iter.peek().is_some() {
            let next_cmp = match (old_iter.peek(), delta_iter.peek()) {
                (Some((os, _)), Some((dk, _))) => span_slice(&old_bytes, *os).cmp(dk.as_slice()),
                (Some(_), None) => Ordering::Less,
                (None, Some(_)) => Ordering::Greater,
                (None, None) => break,
            };
            match next_cmp {
                Ordering::Less => {
                    if let Some((os, ov)) = old_iter.next() {
                        out.push_raw(span_slice(&old_bytes, os), ov);
                    }
                }
                Ordering::Equal => {
                    let _ = old_iter.next();
                    if let Some((dk, Some(dv))) = delta_iter.next() {
                        out.push_raw(dk.as_slice(), dv.clone());
                    }
                }
                Ordering::Greater => {
                    if let Some((dk, Some(dv))) = delta_iter.next() {
                        out.push_raw(dk.as_slice(), dv.clone());
                    }
                }
            }
        }
        self.inner = out;
    }
}

impl From<BTreeMap<Vec<u8>, Entry>> for FlatEntries {
    fn from(map: BTreeMap<Vec<u8>, Entry>) -> Self {
        let mut out = Self {
            inner: PathArenaMap::with_capacity(map.len()),
        };
        for (k, v) in map {
            out.inner.push_raw(&k, v);
        }
        out
    }
}
