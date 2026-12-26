//! Windows and portability rules (Requirement 10).
//!
//! Names in a Tree are bytes. Some names can't be written faithfully to a
//! Windows disk, or to any case-insensitive disk. These functions say which,
//! and why, without touching the disk. The 8.3 short-name alias check needs
//! the disk, so it lives in checkout, not here.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::hash::{Hash, Hasher};
use std::ops::Bound;
use std::path::{Path, PathBuf};

use unicode_normalization::UnicodeNormalization;

#[cfg(unix)]
use std::ffi::OsStr;
#[cfg(unix)]
use std::os::unix::ffi::OsStrExt as _;
#[cfg(windows)]
use std::os::windows::ffi::OsStrExt as _;

/// Why a path can't be (or may not be) written faithfully on another disk.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Problem {
    /// Equal to an earlier name after per-character simple uppercase.
    CaseClash,
    /// A Windows device name such as `NUL` or `COM1`, with or without an extension.
    ReservedName,
    /// Contains `<`, `>`, `:`, `"`, `/`, `\`, `|`, `?`, `*` or a byte below 32.
    BadCharacter,
    /// Ends in a space or a period.
    TrailingDotOrSpace,
    /// Not valid UTF-8, so it has no Windows (UTF-16) spelling.
    NotUtf8,
    /// Longer than 255 UTF-16 code units.
    ComponentTooLong,
    /// A name that is another file's 8.3 short name (found by checkout only).
    ShortNameAlias,
    /// A path longer than 260 characters.
    PathTooLong,
}

impl Problem {
    /// The reason as shown to the user and recorded in the WC_State.
    pub fn reason(self) -> &'static str {
        match self {
            Self::CaseClash => "case clash",
            Self::ReservedName => "reserved name",
            Self::BadCharacter => "bad character",
            Self::TrailingDotOrSpace => "trailing dot or space",
            Self::NotUtf8 => "not UTF-8",
            Self::ComponentTooLong => "name too long",
            Self::ShortNameAlias => "short-name alias",
            Self::PathTooLong => "path too long",
        }
    }
}

/// The longest path Win32 accepts without long-path opt-in, in UTF-16 code
/// units (Requirement 10.9).
const MAX_PATH_CHARS: usize = 260;

/// The longest name NTFS accepts, in UTF-16 code units (Requirement 10.2).
const MAX_NAME_UNITS: usize = 255;

/// Returns whether `name` folds to `.ord` or `.git` under HFS+ ignorable-codepoint
/// and case-folding rules.
pub fn is_hfs_repository_alias(name: &[u8]) -> bool {
    pqvcs_path_guard::is_hfs_repository_alias(name)
}

/// Why Windows can't hold `name` as a file name, or `None` when it can.
///
/// When several reasons apply, the first of this list is returned: not UTF-8,
/// bad character, reserved name, trailing dot or space, name too long.
/// `ShortNameAlias` is never returned (it needs the disk).
pub fn windows_name_problem(name: &[u8]) -> Option<Problem> {
    let Ok(text) = std::str::from_utf8(name) else {
        return Some(Problem::NotUtf8);
    };
    if text.bytes().any(|b| {
        b < 32
            || matches!(
                b,
                b'<' | b'>' | b':' | b'"' | b'/' | b'\\' | b'|' | b'?' | b'*'
            )
    }) {
        return Some(Problem::BadCharacter);
    }
    if pqvcs_path_guard::is_windows_reserved_device(text.as_bytes()) {
        return Some(Problem::ReservedName);
    }
    if text.ends_with(' ') || text.ends_with('.') {
        return Some(Problem::TrailingDotOrSpace);
    }
    if text.len() > MAX_NAME_UNITS && text.encode_utf16().count() > MAX_NAME_UNITS {
        return Some(Problem::ComponentTooLong);
    }
    None
}

/// Folds each character to its Unicode simple uppercase: the character's
/// `to_uppercase` when that is exactly one character, otherwise the character
/// itself (Requirements 2.9, 10.1).
///
/// Delegates to [`pqvcs_path_guard::fold`] so kernel, CLI, and server crates
/// share one canonical implementation.
pub fn fold(name: &str) -> String {
    pqvcs_path_guard::fold(name)
}

/// The comparison key of a name on a case-insensitive disk: [`fold`] for
/// UTF-8, ASCII uppercase otherwise.
pub fn fold_key(name: &[u8]) -> Vec<u8> {
    if name.is_ascii() {
        return name.to_ascii_uppercase();
    }
    match std::str::from_utf8(name) {
        Ok(s) => fold(s).into_bytes(),
        Err(_) => name.to_ascii_uppercase(),
    }
}

/// HFS+'s decomposed spelling: the Unicode 3.2/kernel decomposition tables
/// of `fs-mac-unicode`, including TN1150's excluded ranges, canonical ordering
/// and pass-through of supplementary UTF-16 surrogate pairs. The input is a
/// valid `str`, so conversion back to UTF-8 cannot fail; the fallback only
/// keeps this total if the table contract ever changes.
fn hfs_nfd(s: &str) -> String {
    let units = fs_mac_unicode::hfs_unicode::decompose_str(s);
    String::from_utf16(&units).unwrap_or_else(|_| s.to_owned())
}

/// How a volume treats canonically equivalent Unicode names.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash)]
pub enum Normalization {
    /// Canonically equivalent byte strings name distinct entries.
    #[default]
    None,
    /// Full canonical decomposition, as APFS compares names.
    Canonical,
    /// HFS+'s decomposition: canonical decomposition except the ranges TN1150
    /// excludes (U+2000..=U+2FFF, U+F900..=U+FAFF and U+2F800..=U+2FAFF).
    Hfs,
}

impl Normalization {
    /// Whether canonically equivalent byte strings can name one entry.
    pub fn insensitive(self) -> bool {
        self != Self::None
    }

    /// The `.ord/config` spelling of this rule.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::None => "none",
            Self::Canonical => "canonical",
            Self::Hfs => "hfs",
        }
    }

    /// The decomposed spelling this normalization compares.
    fn decompose(self, s: &str) -> String {
        match self {
            Self::None => s.to_owned(),
            Self::Canonical => s.nfd().collect(),
            Self::Hfs => hfs_nfd(s),
        }
    }
}

/// How a volume compares names, from the case and normalization probes
/// (Requirements 6.4, 10.1). NTFS ignores case only; APFS and HFS+ ignore
/// both case and their own Unicode normalization rule.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash)]
pub struct NameFolding {
    /// Names equal after [`fold`] name one entry.
    pub case: bool,
    /// The canonical-equivalence rule the volume applies.
    pub normalization: Normalization,
}

impl NameFolding {
    /// Whether two different byte strings can name one entry.
    pub fn any(self) -> bool {
        self.case || self.normalization.insensitive()
    }

    /// The comparison key of `name`: names with equal keys name one entry on
    /// the volume. Case folding works on the original spelling unless the
    /// volume also normalizes; then the name is decomposed before and after
    /// folding, so `j\u{30c}`, `J\u{30c}` and `\u{1f0}` share a key.
    /// Names that aren't UTF-8 fold ASCII only.
    pub fn key(self, name: &[u8]) -> Vec<u8> {
        let Ok(s) = std::str::from_utf8(name) else {
            return if self.case {
                name.to_ascii_uppercase()
            } else {
                name.to_vec()
            };
        };
        if !self.normalization.insensitive() {
            return if self.case {
                fold(s).into_bytes()
            } else {
                name.to_vec()
            };
        }
        let decomposed = self.normalization.decompose(s);
        if !self.case {
            return decomposed.into_bytes();
        }
        let folded = fold(&decomposed);
        self.normalization.decompose(&folded).into_bytes()
    }
}

/// The indices, in ascending order, of the names that lose a case clash:
/// each group of names equal after [`fold`] keeps its first name in byte
/// order (for equal bytes, its lowest index), and the others are returned.
pub fn case_clashes(names: &[&[u8]]) -> Vec<usize> {
    if names.len() < 2 {
        return Vec::new();
    }
    let mut order: Vec<usize> = (0..names.len()).collect();
    order.sort_by_key(|&i| (names.get(i).copied().unwrap_or_default(), i));
    let mut seen = BTreeSet::new();
    let mut losers = Vec::new();
    for i in order {
        let key = fold_key(names.get(i).copied().unwrap_or_default());
        if !seen.insert(key) {
            losers.push(i);
        }
    }
    losers.sort_unstable();
    losers
}

/// The tree path as an operating-system path. Unix names are bytes, so this
/// conversion is exact there. Windows names are Unicode; a byte string that is
/// not UTF-8 has no spelling there, but such a path already has
/// [`Problem::NotUtf8`] ahead of any length warning.
#[cfg(unix)]
fn tree_os_path(path: &[u8]) -> Option<PathBuf> {
    Some(PathBuf::from(OsStr::from_bytes(path)))
}

/// The tree path as an operating-system path; see the Unix copy above.
#[cfg(windows)]
fn tree_os_path(path: &[u8]) -> Option<PathBuf> {
    std::str::from_utf8(path).ok().map(PathBuf::from)
}

/// The tree path as an operating-system path on a platform other than Unix or
/// Windows; see the Unix copy above.
#[cfg(not(any(unix, windows)))]
fn tree_os_path(path: &[u8]) -> Option<PathBuf> {
    std::str::from_utf8(path).ok().map(PathBuf::from)
}

/// UTF-16 units in valid UTF-8 runs of `bytes`. Bytes outside those runs have
/// no UTF-16 spelling; count each as one unit rather than collapsing them into
/// replacement characters. Such a tree path is already [`Problem::NotUtf8`],
/// so this matters only for a non-UTF-8 repository root on a Unix disk.
#[cfg(not(windows))]
#[doc(hidden)]
pub fn exact_utf16_units(bytes: &[u8]) -> usize {
    let mut units = 0usize;
    let mut rest = bytes;
    while !rest.is_empty() {
        match std::str::from_utf8(rest) {
            Ok(valid) => {
                units = units.saturating_add(valid.encode_utf16().count());
                rest = &[];
            }
            Err(error) => {
                let valid_len = error.valid_up_to();
                if let Some(valid) = rest.get(..valid_len)
                    && let Ok(valid) = std::str::from_utf8(valid)
                {
                    units = units.saturating_add(valid.encode_utf16().count());
                }
                let invalid_len = error
                    .error_len()
                    .unwrap_or_else(|| rest.len().saturating_sub(valid_len));
                units = units.saturating_add(invalid_len);
                rest = rest
                    .get(valid_len.saturating_add(invalid_len)..)
                    .unwrap_or_default();
            }
        }
    }
    units
}

/// The exact length of an OS path in UTF-16 code units on Windows.
#[cfg(windows)]
fn os_path_units(path: &Path) -> usize {
    path.as_os_str().encode_wide().count()
}

/// The exact length of an OS path in UTF-16 code units wherever its bytes are
/// valid UTF-8, without lossy replacement where they are not.
#[cfg(not(windows))]
fn os_path_units(path: &Path) -> usize {
    exact_utf16_units(path.as_os_str().as_encoded_bytes())
}

/// Whether `root` joined to the repository-relative `path` is over the Win32
/// path-length warning limit.
fn path_too_long(root: &Path, path: &[u8]) -> bool {
    tree_os_path(path)
        .map(|relative| root.join(relative))
        .is_some_and(|joined| os_path_units(&joined) > MAX_PATH_CHARS)
}

/// Fast path for [`path_too_long`] using the precomputed UTF-16 unit length of
/// `root` plus any join separator (`os_path_units(&root.join("x")) - 1`).
fn path_too_long_with_base(root: &Path, base_units: usize, path: &[u8]) -> bool {
    if path.is_empty()
        || path.starts_with(b"/")
        || (cfg!(windows) && (path.starts_with(b"\\") || path.get(1) == Some(&b':')))
    {
        return path_too_long(root, path);
    }
    // UTF-16 code unit length never exceeds byte length (valid UTF-8 encodes
    // 1..=4 bytes into 1..=2 UTF-16 units, and invalid Unix bytes count as 1).
    if base_units.saturating_add(path.len()) <= MAX_PATH_CHARS {
        return false;
    }
    #[cfg(unix)]
    let path_units = exact_utf16_units(path);
    #[cfg(not(unix))]
    let path_units = match std::str::from_utf8(path) {
        Ok(text) => text.encode_utf16().count(),
        Err(_) => return false,
    };
    base_units.saturating_add(path_units) > MAX_PATH_CHARS
}

/// Zero-allocation wrapper that hashes and compares ASCII byte slices
/// case-insensitively (matching `to_ascii_uppercase`).
#[derive(Clone, Copy)]
struct AsciiFolded<'a>(&'a [u8]);

impl PartialEq for AsciiFolded<'_> {
    #[inline]
    fn eq(&self, other: &Self) -> bool {
        self.0.eq_ignore_ascii_case(other.0)
    }
}

impl Eq for AsciiFolded<'_> {}

impl Hash for AsciiFolded<'_> {
    #[inline]
    fn hash<H: Hasher>(&self, state: &mut H) {
        self.0.len().hash(state);
        for &b in self.0 {
            b.to_ascii_uppercase().hash(state);
        }
    }
}

/// Linear-scan threshold for ASCII sibling checks before promoting to a
/// zero-allocation `HashMap<AsciiFolded, &[u8]>`.
const ASCII_LINEAR_LIMIT: usize = 16;

/// Tracks sibling names seen directly under one directory in byte order and
/// reports whether a name loses a case clash against an earlier sibling.
///
/// Uses a zero-allocation ASCII fast path whenever all siblings in the
/// directory are ASCII, falling back to Unicode [`fold_key`] only for
/// directories containing a non-ASCII sibling name.
enum SiblingTracker<'a> {
    /// Up to [`ASCII_LINEAR_LIMIT`] distinct ASCII winning sibling names.
    AsciiSmall(Vec<&'a [u8]>),
    /// Larger ASCII-only directory: maps case-insensitive key to winning bytes.
    AsciiMap(HashMap<AsciiFolded<'a>, &'a [u8]>),
    /// Directory containing at least one non-ASCII sibling: maps `fold_key` to
    /// winning bytes.
    Unicode(HashMap<Vec<u8>, &'a [u8]>),
}

impl<'a> SiblingTracker<'a> {
    fn new() -> Self {
        Self::AsciiSmall(Vec::new())
    }

    fn clear(&mut self) {
        match self {
            Self::AsciiSmall(v) => v.clear(),
            Self::AsciiMap(m) => {
                m.clear();
            }
            Self::Unicode(_) => {
                *self = Self::AsciiSmall(Vec::new());
            }
        }
    }

    /// Registers `name` (encountered in byte order among potentially clashing
    /// siblings) and returns `true` if `name` loses a case clash against a
    /// distinct earlier sibling.
    fn register(&mut self, name: &'a [u8]) -> bool {
        if !name.is_ascii() {
            self.promote_to_unicode();
        }
        match self {
            Self::AsciiSmall(winners) => {
                for &winner in winners.iter() {
                    if winner.eq_ignore_ascii_case(name) {
                        return winner != name;
                    }
                }
                if winners.len() < ASCII_LINEAR_LIMIT {
                    winners.push(name);
                    return false;
                }
                let mut map = HashMap::with_capacity(winners.len().saturating_mul(2));
                for winner in winners.drain(..) {
                    map.insert(AsciiFolded(winner), winner);
                }
                map.insert(AsciiFolded(name), name);
                *self = Self::AsciiMap(map);
                false
            }
            Self::AsciiMap(map) => {
                if let Some(&winner) = map.get(&AsciiFolded(name)) {
                    winner != name
                } else {
                    map.insert(AsciiFolded(name), name);
                    false
                }
            }
            Self::Unicode(map) => {
                let key = fold_key(name);
                if let Some(&winner) = map.get(&key) {
                    winner != name
                } else {
                    map.insert(key, name);
                    false
                }
            }
        }
    }

    fn promote_to_unicode(&mut self) {
        match self {
            Self::Unicode(_) => {}
            Self::AsciiSmall(winners) => {
                let mut map = HashMap::with_capacity(winners.len().saturating_add(4));
                for winner in winners.drain(..) {
                    map.insert(fold_key(winner), winner);
                }
                *self = Self::Unicode(map);
            }
            Self::AsciiMap(ascii_map) => {
                let mut map = HashMap::with_capacity(ascii_map.len().saturating_add(4));
                for (_, winner) in ascii_map.drain() {
                    map.insert(fold_key(winner), winner);
                }
                *self = Self::Unicode(map);
            }
        }
    }
}

/// Active directory frame on the single-pass sorted-path scan stack.
struct DirFrame<'a> {
    name: &'a [u8],
    bad_problem: Option<Problem>,
    is_clash_loser: bool,
    siblings: SiblingTracker<'a>,
}

impl<'a> DirFrame<'a> {
    fn root() -> Self {
        Self {
            name: b"",
            bad_problem: None,
            is_clash_loser: false,
            siblings: SiblingTracker::new(),
        }
    }

    fn reset(&mut self, name: &'a [u8], bad_problem: Option<Problem>, is_clash_loser: bool) {
        self.name = name;
        self.bad_problem = bad_problem;
        self.is_clash_loser = is_clash_loser;
        self.siblings.clear();
    }
}

/// Single-pass scan over paths yielded in lexicographical byte order.
///
/// Because `fold` maps each Unicode scalar value to one scalar value (and
/// invalid UTF-8 uses length-preserving ASCII uppercase), no two distinct
/// clashing sibling names can be a prefix of one another; they must differ at
/// a byte before either ends, so the byte-order winner always precedes every
/// loser under the same parent directory.
fn scan_sorted_paths<'a, F>(
    root: &Path,
    base_units: usize,
    paths: impl Iterator<Item = (usize, &'a [u8])>,
    mut on_warning: F,
) where
    F: FnMut(usize, &'a [u8], Problem),
{
    let mut stack: Vec<DirFrame<'a>> = Vec::with_capacity(16);
    let mut pool: Vec<DirFrame<'a>> = Vec::with_capacity(16);
    stack.push(DirFrame::root());

    for (orig_idx, path) in paths {
        let mut depth = 0usize;
        let mut start = 0usize;
        let mut matched_prefix = true;

        loop {
            let rest = path.get(start..).unwrap_or_default();
            let slash = rest.iter().position(|&b| b == b'/');
            let end = start.saturating_add(slash.unwrap_or(rest.len()));
            let name = path.get(start..end).unwrap_or_default();
            let is_leaf = slash.is_none();

            if !is_leaf {
                let next_depth = depth.saturating_add(1);
                if matched_prefix
                    && stack
                        .get(next_depth)
                        .is_some_and(|frame| frame.name == name)
                {
                    depth = next_depth;
                    start = end.saturating_add(1);
                    continue;
                }
                matched_prefix = false;
                while stack.len() > next_depth {
                    if let Some(frame) = stack.pop() {
                        pool.push(frame);
                    }
                }
                let (parent_bad, parent_clash, comp_lost_clash) = match stack.last_mut() {
                    Some(parent) => (
                        parent.bad_problem,
                        parent.is_clash_loser,
                        parent.siblings.register(name),
                    ),
                    None => (None, false, false),
                };
                let bad_problem = parent_bad.or_else(|| windows_name_problem(name));
                let is_clash_loser = parent_clash || comp_lost_clash;
                let mut frame = pool.pop().unwrap_or_else(DirFrame::root);
                frame.reset(name, bad_problem, is_clash_loser);
                stack.push(frame);
                depth = next_depth;
                start = end.saturating_add(1);
            } else {
                let keep_len = depth.saturating_add(1);
                while stack.len() > keep_len {
                    if let Some(frame) = stack.pop() {
                        pool.push(frame);
                    }
                }
                let (parent_bad, parent_clash, comp_lost_clash) = match stack.last_mut() {
                    Some(parent) => (
                        parent.bad_problem,
                        parent.is_clash_loser,
                        parent.siblings.register(name),
                    ),
                    None => (None, false, false),
                };
                let problem = parent_bad
                    .or_else(|| windows_name_problem(name))
                    .or_else(|| (parent_clash || comp_lost_clash).then_some(Problem::CaseClash))
                    .or_else(|| {
                        path_too_long_with_base(root, base_units, path)
                            .then_some(Problem::PathTooLong)
                    });
                if let Some(problem) = problem {
                    on_warning(orig_idx, path, problem);
                }
                break;
            }
        }
    }
}

/// The Portability_Warnings for paths about to be recorded (Requirements
/// 10.1, 10.2, 10.9): one `(path, problem)` per flagged path, in input order.
/// `tree_paths` are repository-relative; `root` is the repository root.
///
/// A path is flagged for the first of: a component with a
/// [`windows_name_problem`] (the first such component from the root), a
/// component that loses a case clash against a sibling of the same parent (a
/// losing directory flags every path below it), or a length over
/// `MAX_PATH_CHARS` (260) UTF-16 code units once joined to `root`, measured as the
/// operating system will see the path.
pub fn portability_warnings<'a>(root: &Path, tree_paths: &[&'a [u8]]) -> Vec<(&'a [u8], Problem)> {
    if tree_paths.is_empty() {
        return Vec::new();
    }
    let base_units = os_path_units(&root.join("x")).saturating_sub(1);
    let is_sorted = tree_paths.is_sorted();
    if is_sorted {
        let mut out = Vec::new();
        scan_sorted_paths(
            root,
            base_units,
            tree_paths.iter().copied().enumerate(),
            |_, path, problem| out.push((path, problem)),
        );
        return out;
    }

    let mut order: Vec<usize> = (0..tree_paths.len()).collect();
    order.sort_by_key(|&idx| (tree_paths.get(idx).copied().unwrap_or_default(), idx));
    let mut flagged: Vec<(usize, &'a [u8], Problem)> = Vec::new();
    scan_sorted_paths(
        root,
        base_units,
        order
            .into_iter()
            .map(|idx| (idx, tree_paths.get(idx).copied().unwrap_or_default())),
        |orig_idx, path, problem| flagged.push((orig_idx, path, problem)),
    );
    flagged.sort_unstable_by_key(|(orig_idx, _, _)| *orig_idx);
    flagged
        .into_iter()
        .map(|(_, path, problem)| (path, problem))
        .collect()
}

/// Zero-allocation iterator over the components of a `/`-separated path as
/// `(parent prefix, name, prefix including name)`.
struct Components<'a> {
    path: &'a [u8],
    start: usize,
    done: bool,
}

impl<'a> Iterator for Components<'a> {
    type Item = (&'a [u8], &'a [u8], &'a [u8]);

    fn next(&mut self) -> Option<Self::Item> {
        if self.done {
            return None;
        }
        let rest = self.path.get(self.start..).unwrap_or_default();
        let found = rest.iter().position(|&b| b == b'/');
        let end = self.start.saturating_add(found.unwrap_or(rest.len()));
        let item = (
            self.path
                .get(..self.start.saturating_sub(1))
                .unwrap_or_default(),
            self.path.get(self.start..end).unwrap_or_default(),
            self.path.get(..end).unwrap_or_default(),
        );
        if found.is_none() {
            self.done = true;
        } else {
            self.start = end.saturating_add(1);
        }
        Some(item)
    }
}

/// The components of `path` as `(parent prefix, name, prefix including name)`.
fn components(path: &[u8]) -> Components<'_> {
    Components {
        path,
        start: 0,
        done: false,
    }
}

/// The byte immediately following `b'/'` (`0x2F` -> `0x30`, i.e. `b'0'`), used
/// as the exclusive upper bound for keys sharing a `parent/` prefix in a sorted
/// `BTreeMap<Vec<u8>, _>`.
const SLASH_NEXT: u8 = b'0';
const _: () = assert!(b'/' + 1 == SLASH_NEXT);

/// Collects the sorted, deduplicated direct child component names under
/// `parent` from `new` using bounded `BTreeMap::range` lookups that skip over
/// deeper subtrees in `O(log N)` per child directory.
fn collect_direct_children<'a, V>(
    new: &'a BTreeMap<Vec<u8>, V>,
    parent: &[u8],
    out: &mut Vec<&'a [u8]>,
) {
    out.clear();
    let (mut start_bound, end_bound, prefix_len) = if parent.is_empty() {
        (Bound::Unbounded, Bound::Unbounded, 0usize)
    } else {
        let len = parent.len().saturating_add(1);
        let mut lower = Vec::with_capacity(len);
        lower.extend_from_slice(parent);
        lower.push(b'/');
        let mut upper = Vec::with_capacity(len);
        upper.extend_from_slice(parent);
        upper.push(SLASH_NEXT);
        (Bound::Included(lower), Bound::Excluded(upper), len)
    };

    loop {
        let mut next_start: Option<Vec<u8>> = None;
        let range_start = match &start_bound {
            Bound::Included(v) => Bound::Included(v.as_slice()),
            Bound::Excluded(v) => Bound::Excluded(v.as_slice()),
            Bound::Unbounded => Bound::Unbounded,
        };
        let range_end = match &end_bound {
            Bound::Included(v) => Bound::Included(v.as_slice()),
            Bound::Excluded(v) => Bound::Excluded(v.as_slice()),
            Bound::Unbounded => Bound::Unbounded,
        };
        for (key, _) in new.range::<[u8], _>((range_start, range_end)) {
            let Some(rest) = key.get(prefix_len..) else {
                break;
            };
            if let Some(slash) = rest.iter().position(|&b| b == b'/') {
                if parent.is_empty() && slash == 0 {
                    // Leading `/` yields two root-parent components in `components()`.
                    out.push(b"");
                    if let Some(after_slash) = rest.get(1..) {
                        let next_name = match after_slash.iter().position(|&b| b == b'/') {
                            Some(next_slash) => after_slash.get(..next_slash).unwrap_or_default(),
                            None => after_slash,
                        };
                        out.push(next_name);
                    }
                    continue;
                }
                if let Some(name) = rest.get(..slash) {
                    out.push(name);
                }
                let child_end = prefix_len.saturating_add(slash);
                if let Some(child_prefix) = key.get(..child_end) {
                    let mut jump = Vec::with_capacity(child_prefix.len().saturating_add(1));
                    jump.extend_from_slice(child_prefix);
                    jump.push(SLASH_NEXT);
                    next_start = Some(jump);
                    break;
                }
            } else {
                out.push(rest);
            }
        }
        match next_start {
            Some(jump) => start_bound = Bound::Included(jump),
            None => break,
        }
    }

    out.sort_unstable();
    out.dedup();
}

/// Incremental Portability_Warnings for paths newly added in `new` relative to
/// `old` (Requirements 10.1, 10.2, 10.9): returns the exact same
/// `(path, problem)` pairs and order as filtering
/// [`portability_warnings`] over all keys of `new` by `!old.contains_key(path)`,
/// while inspecting only the added paths and their touched parent directories.
pub fn portability_warnings_for_added<'a, V>(
    root: &Path,
    old: &BTreeMap<Vec<u8>, V>,
    new: &'a BTreeMap<Vec<u8>, V>,
) -> Vec<(&'a [u8], Problem)> {
    let mut added: Vec<&'a [u8]> = Vec::new();
    let mut old_iter = old.keys().peekable();
    for new_key in new.keys() {
        while let Some(&old_key) = old_iter.peek() {
            if old_key < new_key {
                old_iter.next();
            } else {
                break;
            }
        }
        if old_iter.peek().copied() != Some(new_key) {
            added.push(new_key.as_slice());
        }
    }
    if added.is_empty() {
        return Vec::new();
    }

    let mut touched_parents: HashSet<&'a [u8]> = HashSet::new();
    let mut checked_names: HashSet<&'a [u8]> = HashSet::new();
    let mut bad_names: HashMap<&'a [u8], Problem> = HashMap::new();
    for &path in &added {
        for (parent, name, _) in components(path) {
            touched_parents.insert(parent);
            if checked_names.insert(name)
                && let Some(problem) = windows_name_problem(name)
            {
                bad_names.insert(name, problem);
            }
        }
    }

    let mut losing_prefixes: HashSet<Vec<u8>> = HashSet::new();
    let mut seen_folded: HashSet<Vec<u8>> = HashSet::new();
    let mut siblings: Vec<&'a [u8]> = Vec::new();
    for parent in touched_parents {
        collect_direct_children(new, parent, &mut siblings);
        if siblings.len() < 2 {
            continue;
        }
        seen_folded.clear();
        for &name in &siblings {
            if !seen_folded.insert(fold_key(name)) {
                let mut prefix = Vec::with_capacity(
                    parent
                        .len()
                        .saturating_add(usize::from(!parent.is_empty()))
                        .saturating_add(name.len()),
                );
                prefix.extend_from_slice(parent);
                if !parent.is_empty() {
                    prefix.push(b'/');
                }
                prefix.extend_from_slice(name);
                losing_prefixes.insert(prefix);
            }
        }
    }

    let base_units = os_path_units(&root.join("x")).saturating_sub(1);
    let check_bad = !bad_names.is_empty();
    let check_clashes = !losing_prefixes.is_empty();
    let mut out = Vec::new();
    for &path in &added {
        let problem = (check_bad)
            .then(|| components(path).find_map(|(_, name, _)| bad_names.get(name).copied()))
            .flatten()
            .or_else(|| {
                (check_clashes
                    && components(path).any(|(_, _, prefix)| losing_prefixes.contains(prefix)))
                .then_some(Problem::CaseClash)
            })
            .or_else(|| {
                path_too_long_with_base(root, base_units, path).then_some(Problem::PathTooLong)
            });
        if let Some(problem) = problem {
            out.push((path, problem));
        }
    }
    out
}
