//! Pattern parsing and segment matching for `.gitignore` and Git exclude files.

/// Inline segment buffer capacity for multi-segment `**` patterns before
/// spilling to a heap `Vec`.
const INLINE_SEGS: usize = 32;

/// One matcher for a single byte of a path segment.
#[derive(Debug, Clone, PartialEq, Eq)]
#[doc(hidden)]
#[allow(missing_debug_implementations)]
pub enum Tok {
    Lit(u8),
    /// `?`
    Any,
    /// `*`
    Star,
    /// `[...]`: the inclusive ranges, and whether the class is negated.
    Class {
        negated: bool,
        ranges: Vec<(u8, u8)>,
    },
}

/// Matcher for one path segment (contains no `/`).
#[derive(Debug, Clone)]
#[doc(hidden)]
pub enum SegMatcher {
    /// `*`
    Any,
    /// Plain literal bytes with no wildcards.
    Literal(Box<[u8]>),
    /// `prefix*`
    Prefix(Box<[u8]>),
    /// `*suffix`
    Suffix(Box<[u8]>),
    /// `prefix*suffix`
    PrefixSuffix {
        prefix: Box<[u8]>,
        suffix: Box<[u8]>,
    },
    /// General glob containing `?`, `[...]`, or multiple `*`s.
    Glob(Box<[Tok]>),
}

impl SegMatcher {
    fn from_toks(toks: Vec<Tok>) -> Self {
        if toks.as_slice() == [Tok::Star] {
            return Self::Any;
        }
        let mut star_idx: Option<usize> = None;
        let mut simple = true;
        for (i, tok) in toks.iter().enumerate() {
            match tok {
                Tok::Lit(_) => {}
                Tok::Star if star_idx.is_none() => star_idx = Some(i),
                _ => {
                    simple = false;
                    break;
                }
            }
        }
        if !simple {
            return Self::Glob(toks.into_boxed_slice());
        }
        match star_idx {
            None => Self::Literal(collect_lits(&toks)),
            Some(0) => Self::Suffix(collect_lits(toks.get(1..).unwrap_or_default())),
            Some(i) if i.saturating_add(1) == toks.len() => {
                Self::Prefix(collect_lits(toks.get(..i).unwrap_or_default()))
            }
            Some(i) => Self::PrefixSuffix {
                prefix: collect_lits(toks.get(..i).unwrap_or_default()),
                suffix: collect_lits(toks.get(i.saturating_add(1)..).unwrap_or_default()),
            },
        }
    }

    pub(super) fn matches(&self, seg: &[u8], ignore_case: bool) -> bool {
        match self {
            Self::Any => true,
            Self::Literal(lit) => bytes_eq(seg, lit.as_ref(), ignore_case),
            Self::Prefix(pre) => bytes_starts_with(seg, pre.as_ref(), ignore_case),
            Self::Suffix(suf) => bytes_ends_with(seg, suf.as_ref(), ignore_case),
            Self::PrefixSuffix { prefix, suffix } => {
                seg.len() >= prefix.len().saturating_add(suffix.len())
                    && bytes_starts_with(seg, prefix.as_ref(), ignore_case)
                    && bytes_ends_with(seg, suffix.as_ref(), ignore_case)
            }
            Self::Glob(toks) => star_match(
                toks,
                seg,
                |t| *t == Tok::Star,
                |t, b| tok_matches(t, b, ignore_case),
            ),
        }
    }
}

fn bytes_eq(a: &[u8], b: &[u8], ignore_case: bool) -> bool {
    if ignore_case {
        a.eq_ignore_ascii_case(b)
    } else {
        a == b
    }
}

fn bytes_starts_with(haystack: &[u8], prefix: &[u8], ignore_case: bool) -> bool {
    if ignore_case {
        haystack
            .get(..prefix.len())
            .is_some_and(|head| head.eq_ignore_ascii_case(prefix))
    } else {
        haystack.starts_with(prefix)
    }
}

fn bytes_ends_with(haystack: &[u8], suffix: &[u8], ignore_case: bool) -> bool {
    if ignore_case {
        haystack
            .len()
            .checked_sub(suffix.len())
            .and_then(|start| haystack.get(start..))
            .is_some_and(|tail| tail.eq_ignore_ascii_case(suffix))
    } else {
        haystack.ends_with(suffix)
    }
}

/// Stack-buffered ASCII lowercase key for hash lookups when `ignore_case` is true.
#[doc(hidden)]
#[allow(missing_debug_implementations)]
pub enum FoldedBytes<'a> {
    Borrowed(&'a [u8]),
    Inline([u8; 128], usize),
    Heap(Vec<u8>),
}

impl<'a> FoldedBytes<'a> {
    pub(super) fn new(bytes: &'a [u8], ignore_case: bool) -> Self {
        if !ignore_case || !bytes.iter().any(u8::is_ascii_uppercase) {
            return Self::Borrowed(bytes);
        }
        let mut buf = [0u8; 128];
        if let Some(dst) = buf.get_mut(..bytes.len()) {
            dst.copy_from_slice(bytes);
            dst.make_ascii_lowercase();
            return Self::Inline(buf, bytes.len());
        }
        Self::Heap(bytes.to_ascii_lowercase())
    }

    pub(super) fn as_slice(&self) -> &[u8] {
        match self {
            Self::Borrowed(s) => s,
            Self::Inline(buf, len) => buf.get(..*len).unwrap_or_default(),
            Self::Heap(v) => v.as_slice(),
        }
    }
}

fn collect_lits(toks: &[Tok]) -> Box<[u8]> {
    toks.iter()
        .filter_map(|t| match t {
            Tok::Lit(b) => Some(*b),
            _ => None,
        })
        .collect::<Vec<u8>>()
        .into_boxed_slice()
}

/// One matcher for a segment of a path inside a `**` pattern.
#[derive(Debug, Clone)]
#[doc(hidden)]
#[allow(missing_debug_implementations)]
pub enum Seg {
    /// `**` as a whole segment: zero or more segments.
    AnyDepth,
    Matcher(SegMatcher),
}

/// Specialized shape of a parsed `.gitignore` pattern.
#[derive(Debug, Clone)]
#[doc(hidden)]
pub enum PatternKind {
    /// Unanchored single segment (or `**/seg`): matches only the final
    /// segment (basename) of the relative path.
    Basename(SegMatcher),
    /// Anchored single segment (e.g. `/build`): matches only a single-segment
    /// relative path directly under the `.gitignore`'s directory.
    RootSingle(SegMatcher),
    /// Anchored multi-segment pattern with no `**` (e.g. `src/gen/*.rs`).
    Fixed(Vec<SegMatcher>),
    /// Multi-segment pattern containing `**` (e.g. `a/**/b`, `out/**`).
    General(Vec<Seg>),
}

/// One line of a `.gitignore`, parsed.
#[derive(Debug, Clone)]
#[doc(hidden)]
pub struct Pattern {
    pub(super) kind: PatternKind,
    pub(super) negated: bool,
    pub(super) dir_only: bool,
}

/// Lazily split path segments for `PatternKind::General`, using a stack array
/// for normal depths so common paths allocate nothing.
#[doc(hidden)]
#[allow(missing_debug_implementations)]
pub struct SegsBuf<'a> {
    inline: [&'a [u8]; INLINE_SEGS],
    len: usize,
    heap: Vec<&'a [u8]>,
    initialized: bool,
}

impl<'a> SegsBuf<'a> {
    fn new() -> Self {
        Self {
            inline: [b"".as_slice(); INLINE_SEGS],
            len: 0,
            heap: Vec::new(),
            initialized: false,
        }
    }

    fn get_or_init(&mut self, rel: &'a [u8]) -> &[&'a [u8]] {
        if !self.initialized {
            self.initialized = true;
            let mut iter = rel.split(|&b| b == b'/');
            while let Some(part) = iter.next() {
                if let Some(slot) = self.inline.get_mut(self.len) {
                    *slot = part;
                    self.len = self.len.saturating_add(1);
                } else {
                    let mut vec = Vec::with_capacity(INLINE_SEGS.saturating_add(8));
                    vec.extend_from_slice(&self.inline);
                    vec.push(part);
                    vec.extend(iter);
                    self.heap = vec;
                    break;
                }
            }
        }
        if !self.heap.is_empty() {
            self.heap.as_slice()
        } else {
            self.inline.get(..self.len).unwrap_or_default()
        }
    }
}

/// The patterns in the bytes of a file in gitignore format, whether a
/// `.gitignore` or one of Git's exclude files: a leading UTF-8 BOM and CRLF
/// line endings are handled, and blank lines and comments skipped.
#[doc(hidden)]
pub fn file_patterns(contents: &[u8]) -> impl Iterator<Item = Pattern> + '_ {
    let contents = contents.strip_prefix(b"\xef\xbb\xbf").unwrap_or(contents);
    contents
        .split(|&b| b == b'\n')
        .filter_map(|line| parse_line(line.strip_suffix(b"\r").unwrap_or(line)))
}

impl Pattern {
    pub(super) fn matches<'a>(
        &self,
        rel: &'a [u8],
        basename: &[u8],
        has_slash: bool,
        segs_buf: &mut Option<SegsBuf<'a>>,
        ignore_case: bool,
    ) -> bool {
        match &self.kind {
            PatternKind::Basename(m) => m.matches(basename, ignore_case),
            PatternKind::RootSingle(m) => !has_slash && m.matches(rel, ignore_case),
            PatternKind::Fixed(matchers) => {
                if !has_slash {
                    return false;
                }
                let mut parts = rel.split(|&b| b == b'/');
                for m in matchers {
                    let Some(part) = parts.next() else {
                        return false;
                    };
                    if !m.matches(part, ignore_case) {
                        return false;
                    }
                }
                parts.next().is_none()
            }
            PatternKind::General(segs) => {
                if let Some(Seg::Matcher(first_m)) = segs.first() {
                    let first_seg = if has_slash {
                        rel.split(|&b| b == b'/').next().unwrap_or(rel)
                    } else {
                        rel
                    };
                    if !first_m.matches(first_seg, ignore_case) {
                        return false;
                    }
                }
                if let Some(Seg::Matcher(last_m)) = segs.last()
                    && !last_m.matches(basename, ignore_case)
                {
                    return false;
                }
                let path_segs = segs_buf.get_or_insert_with(SegsBuf::new).get_or_init(rel);
                star_match(
                    segs,
                    path_segs,
                    |s| matches!(s, Seg::AnyDepth),
                    |s, seg| match s {
                        Seg::AnyDepth => false,
                        Seg::Matcher(m) => m.matches(seg, ignore_case),
                    },
                )
            }
        }
    }
}

fn tok_matches(tok: &Tok, byte: &u8, ignore_case: bool) -> bool {
    match tok {
        Tok::Lit(l) => {
            if ignore_case {
                l.eq_ignore_ascii_case(byte)
            } else {
                l == byte
            }
        }
        Tok::Any => true,
        Tok::Star => false,
        Tok::Class { negated, ranges } => {
            let matched = if ignore_case {
                let lo_b = byte.to_ascii_lowercase();
                let up_b = byte.to_ascii_uppercase();
                ranges
                    .iter()
                    .any(|&(lo, hi)| (lo <= lo_b && lo_b <= hi) || (lo <= up_b && up_b <= hi))
            } else {
                ranges.iter().any(|&(lo, hi)| lo <= *byte && *byte <= hi)
            };
            matched != *negated
        }
    }
}

/// Matches all of `text` against `pat`, where a pattern item for which
/// `is_star` holds matches any number of text items (including none) and
/// every other item matches exactly one text item for which `eq` holds.
/// Remembers only the last star, so it runs in O(pattern x text) even on
/// hostile patterns.
fn star_match<P, T>(
    pat: &[P],
    text: &[T],
    is_star: impl Fn(&P) -> bool,
    eq: impl Fn(&P, &T) -> bool,
) -> bool {
    let (mut p, mut t) = (0usize, 0usize);
    // Pattern and text positions to resume from when the next item fails.
    let mut resume: Option<(usize, usize)> = None;
    loop {
        if t >= text.len() {
            while pat.get(p).is_some_and(&is_star) {
                p = p.saturating_add(1);
            }
            return p >= pat.len();
        }
        match (pat.get(p), text.get(t)) {
            (Some(item), _) if is_star(item) => {
                p = p.saturating_add(1);
                resume = Some((p, t));
            }
            (Some(item), Some(unit)) if eq(item, unit) => {
                p = p.saturating_add(1);
                t = t.saturating_add(1);
            }
            _ => match resume {
                Some((rp, rt)) => {
                    let next = rt.saturating_add(1);
                    resume = Some((rp, next));
                    p = rp;
                    t = next;
                }
                None => return false,
            },
        }
    }
}

/// Parses one line (no line ending) into a pattern; `None` for a blank line,
/// a comment, and a pattern that can never match (an unclosed `[` or a
/// trailing `\`).
fn parse_line(line: &[u8]) -> Option<Pattern> {
    let line = trim_trailing_spaces(line);
    if line.first().is_none_or(|&b| b == b'#') {
        return None;
    }
    let (negated, body) = match line.strip_prefix(b"!") {
        Some(rest) => (true, rest),
        None => (false, line),
    };
    let (dir_only, body) = match body.strip_suffix(b"/") {
        Some(rest) => (true, rest),
        None => (false, body),
    };
    let anchored = body.contains(&b'/');
    let body = body.strip_prefix(b"/").unwrap_or(body);
    if body.is_empty() {
        return None;
    }
    let mut segs = Vec::new();
    if !anchored {
        segs.push(Seg::AnyDepth);
    }
    for part in body.split(|&b| b == b'/') {
        let seg = if part == b"**" {
            if matches!(segs.last(), Some(Seg::AnyDepth)) {
                continue;
            }
            Seg::AnyDepth
        } else {
            Seg::Matcher(SegMatcher::from_toks(parse_glob(part)?))
        };
        segs.push(seg);
    }
    // A trailing `**` matches what is inside, not the directory itself: at
    // least one segment, then any number more.
    if matches!(segs.last(), Some(Seg::AnyDepth)) {
        segs.pop();
        segs.push(Seg::Matcher(SegMatcher::Any));
        segs.push(Seg::AnyDepth);
    }
    let kind = classify_segs(segs);
    Some(Pattern {
        kind,
        negated,
        dir_only,
    })
}

fn classify_segs(mut segs: Vec<Seg>) -> PatternKind {
    if segs.len() == 2
        && matches!(segs.first(), Some(Seg::AnyDepth))
        && let Some(Seg::Matcher(m)) = segs.pop()
    {
        return PatternKind::Basename(m);
    }
    if segs.len() == 1
        && let Some(Seg::Matcher(m)) = segs.pop()
    {
        return PatternKind::RootSingle(m);
    }
    if !segs.iter().any(|s| matches!(s, Seg::AnyDepth)) {
        let matchers = segs
            .into_iter()
            .filter_map(|s| match s {
                Seg::Matcher(m) => Some(m),
                Seg::AnyDepth => None,
            })
            .collect();
        return PatternKind::Fixed(matchers);
    }
    PatternKind::General(segs)
}

/// Drops trailing spaces unless a `\` escapes them.
fn trim_trailing_spaces(line: &[u8]) -> &[u8] {
    let mut first_trailing_space: Option<usize> = None;
    let mut i = 0usize;
    while let Some(&b) = line.get(i) {
        match b {
            b' ' => {
                first_trailing_space.get_or_insert(i);
            }
            b'\\' => {
                i = i.saturating_add(1);
                if i >= line.len() {
                    return line;
                }
                first_trailing_space = None;
            }
            _ => first_trailing_space = None,
        }
        i = i.saturating_add(1);
    }
    first_trailing_space
        .and_then(|n| line.get(..n))
        .unwrap_or(line)
}

/// Parses the bytes of one path segment into byte matchers.
fn parse_glob(segment: &[u8]) -> Option<Vec<Tok>> {
    let mut toks = Vec::new();
    let mut rest = segment;
    while let Some((&c, tail)) = rest.split_first() {
        rest = tail;
        match c {
            b'*' => {
                if toks.last() != Some(&Tok::Star) {
                    toks.push(Tok::Star);
                }
            }
            b'?' => toks.push(Tok::Any),
            b'[' => {
                let (class, after) = parse_class(rest)?;
                toks.push(class);
                rest = after;
            }
            b'\\' => {
                let (&escaped, after) = rest.split_first()?;
                toks.push(Tok::Lit(escaped));
                rest = after;
            }
            _ => toks.push(Tok::Lit(c)),
        }
    }
    Some(toks)
}

/// Parses a `[...]` class whose `[` is already consumed. A `]` first in the
/// class is a member; `a-z` is a range; `\` escapes. Returns the class and
/// the bytes after its `]`, or `None` when it is never closed.
fn parse_class(mut rest: &[u8]) -> Option<(Tok, &[u8])> {
    let mut negated = false;
    if let Some((b'!' | b'^', tail)) = rest.split_first() {
        negated = true;
        rest = tail;
    }
    let mut ranges = Vec::new();
    let mut first = true;
    loop {
        let (&c, tail) = rest.split_first()?;
        rest = tail;
        if c == b']' && !first {
            return Some((Tok::Class { negated, ranges }, rest));
        }
        first = false;
        let lo = if c == b'\\' {
            let (&escaped, tail) = rest.split_first()?;
            rest = tail;
            escaped
        } else {
            c
        };
        let mut hi = lo;
        if let Some((b'-', after_dash)) = rest.split_first()
            && let Some((&h, tail)) = after_dash.split_first()
        {
            if h == b'\\' {
                let (&escaped, tail) = tail.split_first()?;
                hi = escaped;
                rest = tail;
            } else if h != b']' {
                hi = h;
                rest = tail;
            }
        }
        ranges.push((lo, hi));
    }
}
