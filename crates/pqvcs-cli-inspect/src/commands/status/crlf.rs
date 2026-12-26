//! Streaming CRLF-only comparison for `ord status`.

use std::io::{self, Read};

use crate::git::attributes::Attributes;
use crate::git::config::GitConfig;
use crate::git::convert::{self, Cleaned};

/// Fixed stack buffer size used when streaming files in `ord status`.
const STREAM_BUF_SIZE: usize = 8192;

/// Returns whether two raw file lengths could possibly have equal CRLF-normalized
/// lengths.
///
/// Folding `\r\n` to `\n` shrinks a file of length `L` to at most `L` and at
/// least `ceil(L / 2)` bytes, so two files can match after normalization only
/// when their `[ceil(L / 2), L]` intervals overlap.
#[doc(hidden)]
pub fn lengths_compatible(before_len: u64, after_len: u64) -> bool {
    before_len.div_ceil(2) <= after_len && after_len.div_ceil(2) <= before_len
}

/// Streams two readers and returns `Ok(true)` iff their raw bytes differ while
/// their CRLF-normalized bytes are identical.
///
/// Short-circuits on the first normalized mismatch or EOF length mismatch.
#[doc(hidden)]
pub fn readers_differ_only_in_crlf<R1: Read, R2: Read>(before: R1, after: R2) -> io::Result<bool> {
    streams_differ_only_in_crlf::<R1, R2, STREAM_BUF_SIZE>(before, after)
}

/// Streams two readers using fixed `N`-byte stack buffers and returns `Ok(true)`
/// iff their raw bytes differ while their CRLF-normalized bytes are identical.
#[doc(hidden)]
pub fn streams_differ_only_in_crlf<R1: Read, R2: Read, const N: usize>(
    before: R1,
    after: R2,
) -> io::Result<bool> {
    let mut stream_a = NormalizedStream::<R1, N>::new(before);
    let mut stream_b = NormalizedStream::<R2, N>::new(after);
    let mut saw_raw_diff = false;

    loop {
        let (consumed, raw_diff) = match (stream_a.peek()?, stream_b.peek()?) {
            (None, None) => return Ok(saw_raw_diff),
            (Some(_), None) | (None, Some(_)) => return Ok(false),
            (Some((slice_a, folded_a)), Some((slice_b, folded_b))) => {
                let n = slice_a.len().min(slice_b.len());
                if slice_a.get(..n) != slice_b.get(..n) {
                    return Ok(false);
                }
                (n, folded_a != folded_b)
            }
        };
        if raw_diff {
            saw_raw_diff = true;
        }
        stream_a.consume(consumed);
        stream_b.consume(consumed);
    }
}

#[derive(Clone, Copy)]
enum ReadySegment {
    None,
    /// Unmodified CR-free bytes from `buf[start..end]`.
    Raw {
        start: usize,
        end: usize,
    },
    /// A literal `\r` not followed by `\n` (including trailing `\r` at EOF).
    LoneCr,
    /// A `\r\n` sequence folded to `\n`.
    FoldedLf,
}

struct NormalizedStream<R, const N: usize> {
    reader: R,
    buf: [u8; N],
    pos: usize,
    len: usize,
    eof: bool,
    pending_cr: bool,
    ready: ReadySegment,
}

impl<R: Read, const N: usize> NormalizedStream<R, N> {
    fn new(reader: R) -> Self {
        Self {
            reader,
            buf: [0u8; N],
            pos: 0,
            len: 0,
            eof: false,
            pending_cr: false,
            ready: ReadySegment::None,
        }
    }

    fn ensure_buffered(&mut self) -> io::Result<bool> {
        if self.pos < self.len {
            return Ok(true);
        }
        if self.eof {
            return Ok(false);
        }
        loop {
            match self.reader.read(&mut self.buf) {
                Ok(0) => {
                    self.eof = true;
                    return Ok(false);
                }
                Ok(n) => {
                    self.pos = 0;
                    self.len = n;
                    return Ok(true);
                }
                Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
                Err(err) => return Err(err),
            }
        }
    }

    fn advance(&mut self) -> io::Result<()> {
        loop {
            if self.pending_cr {
                if !self.ensure_buffered()? {
                    self.pending_cr = false;
                    self.ready = ReadySegment::LoneCr;
                    return Ok(());
                }
                let next = self.buf.get(self.pos).copied();
                self.pending_cr = false;
                if next == Some(b'\n') {
                    self.pos = self.pos.saturating_add(1);
                    self.ready = ReadySegment::FoldedLf;
                } else {
                    self.ready = ReadySegment::LoneCr;
                }
                return Ok(());
            }

            if !self.ensure_buffered()? {
                self.ready = ReadySegment::None;
                return Ok(());
            }

            let Some(rem) = self.buf.get(self.pos..self.len) else {
                self.ready = ReadySegment::None;
                return Ok(());
            };
            match rem.iter().position(|&b| b == b'\r') {
                None => {
                    let start = self.pos;
                    let end = self.len;
                    self.pos = end;
                    self.ready = ReadySegment::Raw { start, end };
                    return Ok(());
                }
                Some(0) => {
                    self.pos = self.pos.saturating_add(1);
                    self.pending_cr = true;
                }
                Some(offset) => {
                    let start = self.pos;
                    let end = start.saturating_add(offset);
                    self.pos = end;
                    self.ready = ReadySegment::Raw { start, end };
                    return Ok(());
                }
            }
        }
    }

    /// Returns the next non-empty normalized slice and whether it represents a
    /// folded `\r\n` sequence (`true`) or raw bytes (`false`).
    fn peek(&mut self) -> io::Result<Option<(&[u8], bool)>> {
        if matches!(self.ready, ReadySegment::None) {
            self.advance()?;
        }
        Ok(match self.ready {
            ReadySegment::None => None,
            ReadySegment::Raw { start, end } => self.buf.get(start..end).map(|s| (s, false)),
            ReadySegment::LoneCr => Some((b"\r", false)),
            ReadySegment::FoldedLf => Some((b"\n", true)),
        })
    }

    fn consume(&mut self, n: usize) {
        if n == 0 {
            return;
        }
        match &mut self.ready {
            ReadySegment::None => {}
            ReadySegment::Raw { start, end } => {
                *start = start.saturating_add(n);
                if *start >= *end {
                    self.ready = ReadySegment::None;
                }
            }
            ReadySegment::LoneCr | ReadySegment::FoldedLf => {
                self.ready = ReadySegment::None;
            }
        }
    }
}

/// Whether Git's clean conversion makes the before and after blobs equal.
/// `None` means Git itself would have to run a filter, so no such claim is made.
pub(super) fn clean_removes_difference(
    attrs: &Attributes,
    config: &GitConfig,
    path: &[u8],
    before: &[u8],
    after: &[u8],
) -> Option<bool> {
    let path_attrs = attrs.for_path(path).ok()?;
    let Cleaned::Bytes(before_clean) =
        convert::clean(&path_attrs, config, before, Some(&[])).ok()?
    else {
        return None;
    };
    let parent = convert::needs_parent(&path_attrs, config, after).then_some(before);
    let Cleaned::Bytes(after_clean) = convert::clean(&path_attrs, config, after, parent).ok()?
    else {
        return None;
    };
    Some(before_clean == after_clean)
}
