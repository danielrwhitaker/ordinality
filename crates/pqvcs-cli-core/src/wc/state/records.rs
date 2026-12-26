//! Contiguous path-arena sorted-`Vec` storage for [`super::WcState`] records
//! and flattened tree entries.
//!
//! Stores all path bytes in a single contiguous `Vec<u8>` arena with `(start,
//! end)` spans alongside values in strictly ascending path order, eliminating
//! one heap allocation per tracked path while supporting O(log N) binary-search
//! lookup, prefix-range queries, and linear-time sorted delta merges.

use std::borrow::Borrow;
use std::cmp::Ordering;
use std::collections::BTreeMap;
use std::fmt;
use std::ops::{Bound, Range, RangeBounds};

use super::WcRecord;

/// Byte span `[start, end)` within a contiguous path arena.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct PathSpan {
    start: usize,
    end: usize,
}

impl PathSpan {
    #[inline]
    fn len(self) -> usize {
        self.end.saturating_sub(self.start)
    }
}

/// Stack buffer size used to construct `path/` and `path0` prefix bounds
/// without heap allocation on the common path.
const PREFIX_STACK_CAP: usize = 512;

/// Minimum arena size in bytes before dead-byte compaction is considered.
const COMPACT_MIN_BYTES: usize = 4096;

/// Contiguous path-arena sorted map backing [`WcRecords`] and [`FlatEntries`].
#[derive(Clone)]
struct PathArenaMap<V> {
    path_bytes: Vec<u8>,
    entries: Vec<(PathSpan, V)>,
    live_path_bytes: usize,
}

impl<V> Default for PathArenaMap<V> {
    fn default() -> Self {
        Self::new()
    }
}

impl<V: fmt::Debug> fmt::Debug for PathArenaMap<V> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_list().entries(self.iter()).finish()
    }
}

impl<V: PartialEq> PartialEq for PathArenaMap<V> {
    fn eq(&self, other: &Self) -> bool {
        self.entries.len() == other.entries.len()
            && self
                .iter()
                .zip(other.iter())
                .all(|((p1, v1), (p2, v2))| p1 == p2 && v1 == v2)
    }
}

impl<V: Eq> Eq for PathArenaMap<V> {}

#[inline]
fn span_slice(path_bytes: &[u8], span: PathSpan) -> &[u8] {
    path_bytes.get(span.start..span.end).unwrap_or(&[])
}

impl<V> PathArenaMap<V> {
    fn new() -> Self {
        Self {
            path_bytes: Vec::new(),
            entries: Vec::new(),
            live_path_bytes: 0,
        }
    }

    fn with_capacity(capacity: usize) -> Self {
        Self {
            path_bytes: Vec::new(),
            entries: Vec::with_capacity(capacity),
            live_path_bytes: 0,
        }
    }

    fn len(&self) -> usize {
        self.entries.len()
    }

    fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    fn clear(&mut self) {
        self.path_bytes.clear();
        self.entries.clear();
        self.live_path_bytes = 0;
    }

    #[inline]
    fn append_path(&mut self, key: &[u8]) -> PathSpan {
        let start = self.path_bytes.len();
        self.path_bytes.extend_from_slice(key);
        let end = self.path_bytes.len();
        self.live_path_bytes = self.live_path_bytes.saturating_add(key.len());
        PathSpan { start, end }
    }

    fn push_raw(&mut self, key: &[u8], value: V) {
        let span = self.append_path(key);
        self.entries.push((span, value));
    }

    fn last_key(&self) -> Option<&[u8]> {
        let &(span, _) = self.entries.last()?;
        Some(span_slice(&self.path_bytes, span))
    }

    fn sort_entries_if_needed(&mut self) {
        let path_bytes = &self.path_bytes;
        let already_sorted = self
            .entries
            .windows(2)
            .all(|w| match (w.first(), w.get(1)) {
                (Some((a, _)), Some((b, _))) => {
                    span_slice(path_bytes, *a) < span_slice(path_bytes, *b)
                }
                _ => true,
            });
        if !already_sorted {
            self.entries.sort_by(|(a, _), (b, _)| {
                span_slice(path_bytes, *a).cmp(span_slice(path_bytes, *b))
            });
        }
    }

    fn get_index(&self, idx: usize) -> Option<(&[u8], &V)> {
        let (span, v) = self.entries.get(idx)?;
        Some((span_slice(&self.path_bytes, *span), v))
    }

    fn index_of(&self, needle: &[u8]) -> Option<usize> {
        let path_bytes = &self.path_bytes;
        self.entries
            .binary_search_by(|(span, _)| span_slice(path_bytes, *span).cmp(needle))
            .ok()
    }

    fn get(&self, needle: &[u8]) -> Option<&V> {
        let idx = self.index_of(needle)?;
        self.entries.get(idx).map(|(_, v)| v)
    }

    fn get_mut(&mut self, needle: &[u8]) -> Option<&mut V> {
        let idx = self.index_of(needle)?;
        self.entries.get_mut(idx).map(|(_, v)| v)
    }

    fn insert(&mut self, key: &[u8], value: V) -> Option<V> {
        let path_bytes = &self.path_bytes;
        match self
            .entries
            .binary_search_by(|(span, _)| span_slice(path_bytes, *span).cmp(key))
        {
            Ok(i) => self
                .entries
                .get_mut(i)
                .map(|(_, v)| std::mem::replace(v, value)),
            Err(i) => {
                let span = self.append_path(key);
                self.entries.insert(i, (span, value));
                None
            }
        }
    }

    fn remove(&mut self, needle: &[u8]) -> Option<V> {
        let idx = self.index_of(needle)?;
        let (span, val) = self.entries.remove(idx);
        self.live_path_bytes = self.live_path_bytes.saturating_sub(span.len());
        self.maybe_compact();
        Some(val)
    }

    fn retain(&mut self, mut f: impl FnMut(&[u8], &mut V) -> bool) {
        let path_bytes = &self.path_bytes;
        let mut live = self.live_path_bytes;
        self.entries.retain_mut(|(span, v)| {
            let key = span_slice(path_bytes, *span);
            if f(key, v) {
                true
            } else {
                live = live.saturating_sub(span.len());
                false
            }
        });
        self.live_path_bytes = live;
        self.maybe_compact();
    }

    fn maybe_compact(&mut self) {
        if self.path_bytes.len() <= COMPACT_MIN_BYTES
            || self.live_path_bytes.saturating_mul(2) >= self.path_bytes.len()
        {
            return;
        }
        let mut new_bytes = Vec::with_capacity(self.live_path_bytes);
        for (span, _) in &mut self.entries {
            let start = new_bytes.len();
            new_bytes.extend_from_slice(span_slice(&self.path_bytes, *span));
            let end = new_bytes.len();
            *span = PathSpan { start, end };
        }
        self.path_bytes = new_bytes;
        self.live_path_bytes = self.path_bytes.len();
    }

    fn range_indices<R: RangeBounds<[u8]>>(&self, bounds: R) -> Range<usize> {
        let path_bytes = &self.path_bytes;
        let lo = match bounds.start_bound() {
            Bound::Unbounded => 0,
            Bound::Included(k) => self
                .entries
                .partition_point(|(span, _)| span_slice(path_bytes, *span) < k),
            Bound::Excluded(k) => self
                .entries
                .partition_point(|(span, _)| span_slice(path_bytes, *span) <= k),
        };
        let hi = match bounds.end_bound() {
            Bound::Unbounded => self.entries.len(),
            Bound::Included(k) => self
                .entries
                .partition_point(|(span, _)| span_slice(path_bytes, *span) <= k),
            Bound::Excluded(k) => self
                .entries
                .partition_point(|(span, _)| span_slice(path_bytes, *span) < k),
        };
        if lo > hi {
            lo..lo
        } else {
            lo..hi
        }
    }

    fn drain_indices(&mut self, range: Range<usize>) {
        if range.is_empty() {
            return;
        }
        for (span, _) in self.entries.drain(range) {
            self.live_path_bytes = self.live_path_bytes.saturating_sub(span.len());
        }
        self.maybe_compact();
    }

    fn retain_in_indices(&mut self, range: Range<usize>, mut keep: impl FnMut(&[u8], &V) -> bool) {
        if range.is_empty() {
            return;
        }
        let path_bytes = &self.path_bytes;
        let mut live = self.live_path_bytes;
        let mut idx = 0usize;
        self.entries.retain(|(span, v)| {
            let cur = idx;
            idx = idx.saturating_add(1);
            if cur >= range.start && cur < range.end {
                if keep(span_slice(path_bytes, *span), v) {
                    true
                } else {
                    live = live.saturating_sub(span.len());
                    false
                }
            } else {
                true
            }
        });
        self.live_path_bytes = live;
        self.maybe_compact();
    }

    fn descendant_indices(&self, path: &[u8]) -> Range<usize> {
        if path.is_empty() {
            return 0..self.entries.len();
        }
        if let Some(bound_len) = path.len().checked_add(1).filter(|&n| n <= PREFIX_STACK_CAP) {
            let mut lo_buf = [0u8; PREFIX_STACK_CAP];
            let mut hi_buf = [0u8; PREFIX_STACK_CAP];
            if let Some(head) = lo_buf.get_mut(..path.len()) {
                head.copy_from_slice(path);
            }
            if let Some(sep) = lo_buf.get_mut(path.len()) {
                *sep = b'/';
            }
            if let Some(head) = hi_buf.get_mut(..path.len()) {
                head.copy_from_slice(path);
            }
            if let Some(sep) = hi_buf.get_mut(path.len()) {
                *sep = b'0';
            }
            let lo = lo_buf.get(..bound_len).unwrap_or(&[]);
            let hi = hi_buf.get(..bound_len).unwrap_or(&[]);
            return self.range_indices((Bound::Included(lo), Bound::Excluded(hi)));
        }
        let mut lo = Vec::with_capacity(path.len().saturating_add(1));
        lo.extend_from_slice(path);
        lo.push(b'/');
        let mut hi = Vec::with_capacity(path.len().saturating_add(1));
        hi.extend_from_slice(path);
        hi.push(b'0');
        self.range_indices((
            Bound::Included(lo.as_slice()),
            Bound::Excluded(hi.as_slice()),
        ))
    }

    fn partition_point_after_prefix(&self, prefix: &[u8], start: usize, end: usize) -> usize {
        let Some(slice) = self.entries.get(start..end) else {
            return end;
        };
        let path_bytes = &self.path_bytes;
        let offset = if let Some(bound_len) = prefix
            .len()
            .checked_add(1)
            .filter(|&n| n <= PREFIX_STACK_CAP)
        {
            let mut hi_buf = [0u8; PREFIX_STACK_CAP];
            if let Some(head) = hi_buf.get_mut(..prefix.len()) {
                head.copy_from_slice(prefix);
            }
            if let Some(sep) = hi_buf.get_mut(prefix.len()) {
                *sep = b'0';
            }
            let hi = hi_buf.get(..bound_len).unwrap_or(&[]);
            slice.partition_point(|(span, _)| span_slice(path_bytes, *span) < hi)
        } else {
            let mut hi = Vec::with_capacity(prefix.len().saturating_add(1));
            hi.extend_from_slice(prefix);
            hi.push(b'0');
            slice.partition_point(|(span, _)| span_slice(path_bytes, *span) < hi.as_slice())
        };
        start.saturating_add(offset)
    }

    fn keys_under(&self, path: &[u8]) -> Vec<Vec<u8>> {
        if path.is_empty() {
            return self.keys().map(<[u8]>::to_vec).collect();
        }
        let desc = self.descendant_indices(path);
        let mut keys = Vec::with_capacity(desc.len().saturating_add(1));
        if let Some(slice) = self.entries.get(desc) {
            for (span, _) in slice {
                keys.push(span_slice(&self.path_bytes, *span).to_vec());
            }
        }
        if self.index_of(path).is_some() {
            keys.push(path.to_vec());
        }
        keys
    }

    fn any_under(&self, path: &[u8], mut pred: impl FnMut(&V) -> bool) -> bool {
        if path.is_empty() {
            return self.entries.iter().any(|(_, v)| pred(v));
        }
        if let Some(val) = self.get(path)
            && pred(val)
        {
            return true;
        }
        let desc = self.descendant_indices(path);
        self.entries
            .get(desc)
            .is_some_and(|slice| slice.iter().any(|(_, v)| pred(v)))
    }

    fn iter(&self) -> ArenaIter<'_, V> {
        ArenaIter {
            path_bytes: &self.path_bytes,
            inner: self.entries.iter(),
        }
    }

    fn iter_mut(&mut self) -> ArenaIterMut<'_, V> {
        ArenaIterMut {
            path_bytes: &self.path_bytes,
            inner: self.entries.iter_mut(),
        }
    }

    fn keys(&self) -> ArenaKeys<'_, V> {
        ArenaKeys {
            path_bytes: &self.path_bytes,
            inner: self.entries.iter(),
        }
    }

    fn range<R: RangeBounds<[u8]>>(&self, bounds: R) -> ArenaIter<'_, V> {
        let idx = self.range_indices(bounds);
        let slice = self.entries.get(idx).unwrap_or(&[]);
        ArenaIter {
            path_bytes: &self.path_bytes,
            inner: slice.iter(),
        }
    }
}

#[derive(Debug)]
struct ArenaIter<'a, V> {
    path_bytes: &'a [u8],
    inner: std::slice::Iter<'a, (PathSpan, V)>,
}

impl<'a, V> Iterator for ArenaIter<'a, V> {
    type Item = (&'a [u8], &'a V);

    fn next(&mut self) -> Option<Self::Item> {
        self.inner
            .next()
            .map(|(span, v)| (span_slice(self.path_bytes, *span), v))
    }

    fn size_hint(&self) -> (usize, Option<usize>) {
        self.inner.size_hint()
    }
}

impl<V> DoubleEndedIterator for ArenaIter<'_, V> {
    fn next_back(&mut self) -> Option<Self::Item> {
        self.inner
            .next_back()
            .map(|(span, v)| (span_slice(self.path_bytes, *span), v))
    }
}

impl<V> ExactSizeIterator for ArenaIter<'_, V> {}

#[derive(Debug)]
struct ArenaIterMut<'a, V> {
    path_bytes: &'a [u8],
    inner: std::slice::IterMut<'a, (PathSpan, V)>,
}

impl<'a, V> Iterator for ArenaIterMut<'a, V> {
    type Item = (&'a [u8], &'a mut V);

    fn next(&mut self) -> Option<Self::Item> {
        self.inner
            .next()
            .map(|(span, v)| (span_slice(self.path_bytes, *span), v))
    }

    fn size_hint(&self) -> (usize, Option<usize>) {
        self.inner.size_hint()
    }
}

impl<V> DoubleEndedIterator for ArenaIterMut<'_, V> {
    fn next_back(&mut self) -> Option<Self::Item> {
        self.inner
            .next_back()
            .map(|(span, v)| (span_slice(self.path_bytes, *span), v))
    }
}

impl<V> ExactSizeIterator for ArenaIterMut<'_, V> {}

#[derive(Debug)]
struct ArenaKeys<'a, V> {
    path_bytes: &'a [u8],
    inner: std::slice::Iter<'a, (PathSpan, V)>,
}

impl<'a, V> Iterator for ArenaKeys<'a, V> {
    type Item = &'a [u8];

    fn next(&mut self) -> Option<Self::Item> {
        self.inner
            .next()
            .map(|(span, _)| span_slice(self.path_bytes, *span))
    }

    fn size_hint(&self) -> (usize, Option<usize>) {
        self.inner.size_hint()
    }
}

impl<V> DoubleEndedIterator for ArenaKeys<'_, V> {
    fn next_back(&mut self) -> Option<Self::Item> {
        self.inner
            .next_back()
            .map(|(span, _)| span_slice(self.path_bytes, *span))
    }
}

impl<V> ExactSizeIterator for ArenaKeys<'_, V> {}

/// Sorted map of `/`-separated working-copy paths to [`WcRecord`]s backed by a
/// contiguous path byte arena and sorted span vector.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct WcRecords {
    inner: PathArenaMap<WcRecord>,
}

impl WcRecords {
    /// An empty record collection.
    pub fn new() -> Self {
        Self {
            inner: PathArenaMap::new(),
        }
    }

    /// An empty record collection with space for `capacity` entries.
    pub fn with_capacity(capacity: usize) -> Self {
        Self {
            inner: PathArenaMap::with_capacity(capacity),
        }
    }

    /// Appends a `(path, record)` pair during decoding, returning `false` if
    /// `path` is not strictly greater than the previous path.
    pub(crate) fn push_decoded(&mut self, path: &[u8], record: WcRecord) -> bool {
        let in_order = self.inner.last_key().is_none_or(|prev| prev < path);
        self.inner.push_raw(path, record);
        in_order
    }

    /// Number of stored records.
    pub fn len(&self) -> usize {
        self.inner.len()
    }

    /// Whether there are no stored records.
    pub fn is_empty(&self) -> bool {
        self.inner.is_empty()
    }

    /// Removes all records.
    pub fn clear(&mut self) {
        self.inner.clear();
    }

    /// Returns the `(path, record)` pair at sorted position `idx`, if in bounds.
    pub fn get_index(&self, idx: usize) -> Option<(&[u8], &WcRecord)> {
        self.inner.get_index(idx)
    }

    /// Binary-searches for `key`, returning its index if present.
    pub fn index_of<Q: Borrow<[u8]> + ?Sized>(&self, key: &Q) -> Option<usize> {
        self.inner.index_of(key.borrow())
    }

    /// Returns a reference to the record for `key`, if present.
    pub fn get<Q: Borrow<[u8]> + ?Sized>(&self, key: &Q) -> Option<&WcRecord> {
        self.inner.get(key.borrow())
    }

    /// Returns a mutable reference to the record for `key`, if present.
    pub fn get_mut<Q: Borrow<[u8]> + ?Sized>(&mut self, key: &Q) -> Option<&mut WcRecord> {
        self.inner.get_mut(key.borrow())
    }

    /// Whether `key` is present.
    pub fn contains_key<Q: Borrow<[u8]> + ?Sized>(&self, key: &Q) -> bool {
        self.inner.index_of(key.borrow()).is_some()
    }

    /// Inserts `key` -> `value`, returning the previous record if `key` existed.
    pub fn insert(&mut self, key: Vec<u8>, value: WcRecord) -> Option<WcRecord> {
        self.inner.insert(&key, value)
    }

    /// Removes `key`, returning its record if it was present.
    pub fn remove<Q: Borrow<[u8]> + ?Sized>(&mut self, key: &Q) -> Option<WcRecord> {
        self.inner.remove(key.borrow())
    }

    /// Retains only the entries for which `f` returns `true`.
    pub fn retain(&mut self, f: impl FnMut(&[u8], &mut WcRecord) -> bool) {
        self.inner.retain(f);
    }

    /// Iterates over `(&[u8], &WcRecord)` pairs in ascending path order.
    pub fn iter(&self) -> Iter<'_> {
        Iter {
            inner: self.inner.iter(),
        }
    }

    /// Iterates over `(&[u8], &mut WcRecord)` pairs in ascending path order.
    pub fn iter_mut(&mut self) -> IterMut<'_> {
        IterMut {
            inner: self.inner.iter_mut(),
        }
    }

    /// Iterates over paths in ascending order.
    pub fn keys(&self) -> Keys<'_> {
        Keys {
            inner: self.inner.keys(),
        }
    }

    /// Iterates over records in ascending path order.
    pub fn values(&self) -> Values<'_> {
        Values {
            inner: self.inner.entries.iter(),
        }
    }

    /// Iterates over mutable records in ascending path order.
    pub fn values_mut(&mut self) -> ValuesMut<'_> {
        ValuesMut {
            inner: self.inner.entries.iter_mut(),
        }
    }

    /// Computes the index range `[lo, hi)` corresponding to `bounds`.
    pub fn range_indices<R: RangeBounds<[u8]>>(&self, bounds: R) -> Range<usize> {
        self.inner.range_indices(bounds)
    }

    /// Iterates over `(&[u8], &WcRecord)` pairs whose path falls within `bounds`.
    pub fn range<R: RangeBounds<[u8]>>(&self, bounds: R) -> Iter<'_> {
        Iter {
            inner: self.inner.range(bounds),
        }
    }

    /// Removes all entries in the index range `range` in a single shift.
    pub fn drain_indices(&mut self, range: Range<usize>) {
        self.inner.drain_indices(range);
    }

    /// Retains entries in `range` where `keep` returns `true`, removing the
    /// rest in a single O(N) pass.
    pub fn retain_in_indices(
        &mut self,
        range: Range<usize>,
        keep: impl FnMut(&[u8], &WcRecord) -> bool,
    ) {
        self.inner.retain_in_indices(range, keep);
    }

    /// Returns the index range of strict descendants of `path` (i.e., keys
    /// starting with `path/`). When `path` is empty, returns `0..self.len()`.
    pub fn descendant_indices(&self, path: &[u8]) -> Range<usize> {
        self.inner.descendant_indices(path)
    }

    /// Returns all keys at `path` and below it.
    pub fn keys_under(&self, path: &[u8]) -> Vec<Vec<u8>> {
        self.inner.keys_under(path)
    }

    /// Returns whether any record at `path` or below it satisfies `pred`, without
    /// allocating a key list.
    pub fn any_under(&self, path: &[u8], pred: impl FnMut(&WcRecord) -> bool) -> bool {
        self.inner.any_under(path, pred)
    }

    /// Applies a batch of record upserts and deletions while maintaining
    /// strictly ascending path order.
    ///
    /// Small deltas update in place via binary search; larger deltas perform a
    /// single linear-time sorted merge into a compact arena.
    pub fn apply_delta(&mut self, upserts: &[(Vec<u8>, WcRecord)], deletes: &[Vec<u8>]) {
        if upserts.is_empty() && deletes.is_empty() {
            return;
        }
        const SMALL_DELTA_THRESHOLD: usize = 16;
        if upserts.len().saturating_add(deletes.len()) <= SMALL_DELTA_THRESHOLD {
            for path in deletes {
                self.remove(path);
            }
            for (path, rec) in upserts {
                self.inner.insert(path.as_slice(), rec.clone());
            }
            return;
        }

        // Prepare sorted, deduplicated deletes and upserts (last upsert wins).
        let mut sorted_deletes: Vec<&[u8]> = deletes.iter().map(Vec::as_slice).collect();
        sorted_deletes.sort_unstable();
        sorted_deletes.dedup();

        let mut sorted_upserts: Vec<(usize, &[u8], &WcRecord)> = upserts
            .iter()
            .enumerate()
            .map(|(i, (k, v))| (i, k.as_slice(), v))
            .collect();
        sorted_upserts.sort_by(|a, b| a.1.cmp(b.1).then_with(|| a.0.cmp(&b.0)));
        let mut dedup_upserts: Vec<(&[u8], &WcRecord)> = Vec::with_capacity(sorted_upserts.len());
        for (_, k, v) in sorted_upserts {
            if let Some(last) = dedup_upserts.last_mut()
                && last.0 == k
            {
                last.1 = v;
                continue;
            }
            dedup_upserts.push((k, v));
        }

        let old = std::mem::take(&mut self.inner);
        let mut out = PathArenaMap::with_capacity(old.len().saturating_add(dedup_upserts.len()));
        out.path_bytes.reserve(old.live_path_bytes);
        let old_bytes = old.path_bytes;
        let mut old_iter = old.entries.into_iter().peekable();
        let mut del_iter = sorted_deletes.into_iter().peekable();
        let mut ups_iter = dedup_upserts.into_iter().peekable();

        while old_iter.peek().is_some() || ups_iter.peek().is_some() {
            let next_cmp = match (old_iter.peek(), ups_iter.peek()) {
                (Some((os, _)), Some((uk, _))) => span_slice(&old_bytes, *os).cmp(uk),
                (Some(_), None) => Ordering::Less,
                (None, Some(_)) => Ordering::Greater,
                (None, None) => break,
            };
            match next_cmp {
                Ordering::Less => {
                    if let Some((os, ov)) = old_iter.next() {
                        let ok = span_slice(&old_bytes, os);
                        while del_iter.peek().is_some_and(|&d| d < ok) {
                            let _ = del_iter.next();
                        }
                        if del_iter.peek().is_some_and(|&d| d == ok) {
                            let _ = del_iter.next();
                        } else {
                            out.push_raw(ok, ov);
                        }
                    }
                }
                Ordering::Equal => {
                    let _ = old_iter.next();
                    if let Some((uk, uv)) = ups_iter.next() {
                        out.push_raw(uk, uv.clone());
                    }
                }
                Ordering::Greater => {
                    if let Some((uk, uv)) = ups_iter.next() {
                        out.push_raw(uk, uv.clone());
                    }
                }
            }
        }
        self.inner = out;
    }
}

impl<Q: Borrow<[u8]> + ?Sized> std::ops::Index<&Q> for WcRecords {
    type Output = WcRecord;

    #[allow(clippy::expect_used)]
    fn index(&self, key: &Q) -> &Self::Output {
        self.get(key).expect("no entry found for key")
    }
}

impl From<BTreeMap<Vec<u8>, WcRecord>> for WcRecords {
    fn from(map: BTreeMap<Vec<u8>, WcRecord>) -> Self {
        let mut out = Self::with_capacity(map.len());
        for (k, v) in map {
            out.inner.push_raw(&k, v);
        }
        out
    }
}

impl FromIterator<(Vec<u8>, WcRecord)> for WcRecords {
    fn from_iter<T: IntoIterator<Item = (Vec<u8>, WcRecord)>>(iter: T) -> Self {
        let mut indexed: Vec<(usize, Vec<u8>, WcRecord)> = iter
            .into_iter()
            .enumerate()
            .map(|(i, (k, v))| (i, k, v))
            .collect();
        indexed.sort_by(|a, b| a.1.cmp(&b.1).then_with(|| a.0.cmp(&b.0)));
        let mut out = Self::with_capacity(indexed.len());
        let mut dedup: Vec<(Vec<u8>, WcRecord)> = Vec::with_capacity(indexed.len());
        for (_, k, v) in indexed {
            if let Some(last) = dedup.last_mut()
                && last.0 == k
            {
                last.1 = v;
                continue;
            }
            dedup.push((k, v));
        }
        for (k, v) in dedup {
            out.inner.push_raw(&k, v);
        }
        out
    }
}

/// Borrowing iterator over `(&[u8], &WcRecord)` in ascending path order.
#[derive(Debug)]
pub struct Iter<'a> {
    inner: ArenaIter<'a, WcRecord>,
}

impl<'a> Iterator for Iter<'a> {
    type Item = (&'a [u8], &'a WcRecord);

    fn next(&mut self) -> Option<Self::Item> {
        self.inner.next()
    }

    fn size_hint(&self) -> (usize, Option<usize>) {
        self.inner.size_hint()
    }
}

impl DoubleEndedIterator for Iter<'_> {
    fn next_back(&mut self) -> Option<Self::Item> {
        self.inner.next_back()
    }
}

impl ExactSizeIterator for Iter<'_> {}

impl<'a> IntoIterator for &'a WcRecords {
    type Item = (&'a [u8], &'a WcRecord);
    type IntoIter = Iter<'a>;

    fn into_iter(self) -> Self::IntoIter {
        self.iter()
    }
}

/// Mutably borrowing iterator over `(&[u8], &mut WcRecord)` in ascending path order.
#[derive(Debug)]
pub struct IterMut<'a> {
    inner: ArenaIterMut<'a, WcRecord>,
}

impl<'a> Iterator for IterMut<'a> {
    type Item = (&'a [u8], &'a mut WcRecord);

    fn next(&mut self) -> Option<Self::Item> {
        self.inner.next()
    }

    fn size_hint(&self) -> (usize, Option<usize>) {
        self.inner.size_hint()
    }
}

impl DoubleEndedIterator for IterMut<'_> {
    fn next_back(&mut self) -> Option<Self::Item> {
        self.inner.next_back()
    }
}

impl ExactSizeIterator for IterMut<'_> {}

impl<'a> IntoIterator for &'a mut WcRecords {
    type Item = (&'a [u8], &'a mut WcRecord);
    type IntoIter = IterMut<'a>;

    fn into_iter(self) -> Self::IntoIter {
        self.iter_mut()
    }
}

/// Borrowing iterator over `&[u8]` paths in ascending order.
#[derive(Debug)]
pub struct Keys<'a> {
    inner: ArenaKeys<'a, WcRecord>,
}

impl<'a> Iterator for Keys<'a> {
    type Item = &'a [u8];

    fn next(&mut self) -> Option<Self::Item> {
        self.inner.next()
    }

    fn size_hint(&self) -> (usize, Option<usize>) {
        self.inner.size_hint()
    }
}

impl DoubleEndedIterator for Keys<'_> {
    fn next_back(&mut self) -> Option<Self::Item> {
        self.inner.next_back()
    }
}

impl ExactSizeIterator for Keys<'_> {}

/// Borrowing iterator over `&WcRecord` values in ascending path order.
#[derive(Debug)]
pub struct Values<'a> {
    inner: std::slice::Iter<'a, (PathSpan, WcRecord)>,
}

impl<'a> Iterator for Values<'a> {
    type Item = &'a WcRecord;

    fn next(&mut self) -> Option<Self::Item> {
        self.inner.next().map(|(_, v)| v)
    }

    fn size_hint(&self) -> (usize, Option<usize>) {
        self.inner.size_hint()
    }
}

impl DoubleEndedIterator for Values<'_> {
    fn next_back(&mut self) -> Option<Self::Item> {
        self.inner.next_back().map(|(_, v)| v)
    }
}

impl ExactSizeIterator for Values<'_> {}

/// Mutably borrowing iterator over `&mut WcRecord` values in ascending path order.
#[derive(Debug)]
pub struct ValuesMut<'a> {
    inner: std::slice::IterMut<'a, (PathSpan, WcRecord)>,
}

impl<'a> Iterator for ValuesMut<'a> {
    type Item = &'a mut WcRecord;

    fn next(&mut self) -> Option<Self::Item> {
        self.inner.next().map(|(_, v)| v)
    }

    fn size_hint(&self) -> (usize, Option<usize>) {
        self.inner.size_hint()
    }
}

impl DoubleEndedIterator for ValuesMut<'_> {
    fn next_back(&mut self) -> Option<Self::Item> {
        self.inner.next_back().map(|(_, v)| v)
    }
}

impl ExactSizeIterator for ValuesMut<'_> {}

mod flat_entries;
pub use flat_entries::FlatEntries;

#[cfg(test)]
mod records_tests;
