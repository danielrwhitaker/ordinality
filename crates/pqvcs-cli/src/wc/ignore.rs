//! The `.gitignore` pattern rules (Requirement 8.5) and Git's own
//! repository-wide exclude files (Requirement 5.1).
//!
//! The pattern format of gitignore(5), matched on bytes. A pattern file
//! applies to the paths below its own directory; deeper files override
//! shallower ones, later patterns override earlier ones, and nothing can be
//! re-included once a parent directory is excluded.
//!
//! A Repository with a Colocated_Git also reads `.git/info/exclude` and the
//! file `core.excludesFile` names (see [`git_excludes`]). gitignore(5) puts
//! both below every `.gitignore`, `core.excludesFile` below `.git/info/exclude`.
//!
//! `shortcut: no POSIX classes such as [:alpha:] inside [...], and a / inside
//! [...] splits the pattern like any other /; add them if a real .gitignore
//! needs them.`

use std::collections::HashMap;
use std::path::{Path, PathBuf};

use pqvcs_kernel::regular_file::{read_bounded, read_bounded_following_symlinks, BoundedFile};

use crate::git::MAX_GIT_CONFIG_BYTES;

/// Inline segment buffer capacity for multi-segment `**` patterns before
/// spilling to a heap `Vec`.
const INLINE_SEGS: usize = 32;

/// One matcher for a single byte of a path segment.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Tok {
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
enum SegMatcher {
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

    fn matches(&self, seg: &[u8]) -> bool {
        match self {
            Self::Any => true,
            Self::Literal(lit) => seg == lit.as_ref(),
            Self::Prefix(pre) => seg.starts_with(pre.as_ref()),
            Self::Suffix(suf) => seg.ends_with(suf.as_ref()),
            Self::PrefixSuffix { prefix, suffix } => {
                seg.len() >= prefix.len().saturating_add(suffix.len())
                    && seg.starts_with(prefix.as_ref())
                    && seg.ends_with(suffix.as_ref())
            }
            Self::Glob(toks) => star_match(toks, seg, |t| *t == Tok::Star, tok_matches),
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
enum Seg {
    /// `**` as a whole segment: zero or more segments.
    AnyDepth,
    Matcher(SegMatcher),
}

/// Specialized shape of a parsed `.gitignore` pattern.
#[derive(Debug, Clone)]
enum PatternKind {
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
struct Pattern {
    kind: PatternKind,
    negated: bool,
    dir_only: bool,
}

/// Lazily split path segments for `PatternKind::General`, using a stack array
/// for normal depths so common paths allocate nothing.
struct SegsBuf<'a> {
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

/// Which of Git's repository-wide exclude files a pattern came from.
///
/// gitignore(5) orders them below every `.gitignore`, `.git/info/exclude`
/// below `core.excludesFile` (Requirement 5.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ExcludeSource {
    /// The Repository's `.git/info/exclude`.
    InfoExclude,
    /// The file `core.excludesFile` names, by default
    /// `$XDG_CONFIG_HOME/git/ignore` or `~/.config/git/ignore`.
    ExcludesFile,
}

/// The `.gitignore` files read so far: root rules plus any nested directory
/// rules keyed by their repository-relative directory path (`/ `-separated,
/// empty for the root), and Git's repository-wide files from
/// [`IgnoreRules::add_exclude_file`].
#[derive(Debug, Clone, Default)]
pub struct IgnoreRules {
    root: Vec<Pattern>,
    nested: HashMap<Vec<u8>, Vec<Pattern>>,
    /// `.git/info/exclude` (Requirement 5.1), below every `.gitignore`.
    info_exclude: Vec<Pattern>,
    /// `core.excludesFile` (Requirement 5.1), below `.git/info/exclude`.
    excludes_file: Vec<Pattern>,
    /// Longest directory key in `nested`, used to skip hash lookups for deeper
    /// ancestor prefixes that cannot exist in `nested`.
    max_nested_dir_len: usize,
}

impl IgnoreRules {
    /// No rules: nothing is ignored.
    pub fn new() -> Self {
        Self::default()
    }

    /// Whether no patterns have been loaded.
    pub fn is_empty(&self) -> bool {
        self.root.is_empty()
            && self.nested.is_empty()
            && self.info_exclude.is_empty()
            && self.excludes_file.is_empty()
    }

    /// Adds the contents of one of Git's repository-wide exclude files
    /// (Requirement 5.1). Its patterns are anchored at the root and apply
    /// below every `.gitignore`; `core.excludesFile` applies below
    /// `.git/info/exclude`, as gitignore(5) orders them.
    pub fn add_exclude_file(&mut self, source: ExcludeSource, contents: &[u8]) {
        let list = match source {
            ExcludeSource::InfoExclude => &mut self.info_exclude,
            ExcludeSource::ExcludesFile => &mut self.excludes_file,
        };
        list.extend(file_patterns(contents));
    }

    /// Adds the contents of the `.gitignore` in `dir` (`b""` for the root,
    /// otherwise `a/b` with no leading or trailing `/`). A second file for
    /// the same directory is read after the first.
    pub fn add_file(&mut self, dir: &[u8], contents: &[u8]) {
        let patterns = file_patterns(contents);
        if dir.is_empty() {
            self.root.extend(patterns);
            return;
        }
        let mut parsed = patterns.peekable();
        if parsed.peek().is_none() {
            return;
        }
        if dir.len() > self.max_nested_dir_len {
            self.max_nested_dir_len = dir.len();
        }
        if let Some(list) = self.nested.get_mut(dir) {
            list.extend(parsed);
        } else {
            self.nested.insert(dir.to_vec(), parsed.collect());
        }
    }

    /// Whether the rules ignore `path` (relative to the root, `/`-separated,
    /// no leading or trailing `/`); `is_dir` says whether it is a directory.
    /// A path below an ignored directory is ignored.
    pub fn is_ignored(&self, path: &[u8], is_dir: bool) -> bool {
        if path.is_empty() || self.is_empty() {
            return false;
        }
        let mut prev_slash: Option<usize> = None;
        for (i, &b) in path.iter().enumerate() {
            if b == b'/' {
                if let Some(parent) = path.get(..i) {
                    if !parent.is_empty() && self.verdict_at(parent, prev_slash, true) {
                        return true;
                    }
                }
                prev_slash = Some(i);
            }
        }
        self.verdict_at(path, prev_slash, is_dir)
    }

    /// Whether the rules ignore `path` directly, assuming no ancestor
    /// directory of `path` is ignored.
    ///
    /// Use this during a top-down directory walk that skips ignored
    /// directories instead of descending into them: it avoids re-checking
    /// every ancestor directory on each entry.
    pub fn is_ignored_entry(&self, path: &[u8], is_dir: bool) -> bool {
        if path.is_empty() || self.is_empty() {
            return false;
        }
        let last_slash = path.iter().rposition(|&b| b == b'/');
        self.verdict_at(path, last_slash, is_dir)
    }

    /// The last matching pattern's answer for exactly `path`, deepest file
    /// first; `false` when none matches.
    fn verdict_at(&self, path: &[u8], last_slash: Option<usize>, is_dir: bool) -> bool {
        let basename = match last_slash {
            Some(idx) => path.get(idx.saturating_add(1)..).unwrap_or_default(),
            None => path,
        };
        if !self.nested.is_empty() {
            if let Some(last) = last_slash {
                // Walk ancestor directories deepest-first by scanning `/` from
                // the right, stopping hash lookups once `i` exceeds the
                // longest nested `.gitignore` directory path.
                let scan_end = last.min(self.max_nested_dir_len);
                for i in (1..=scan_end).rev() {
                    if path.get(i) == Some(&b'/') {
                        let Some(dir) = path.get(..i) else { continue };
                        let Some(rel) = path.get(i.saturating_add(1)..) else {
                            continue;
                        };
                        if rel.is_empty() {
                            continue;
                        }
                        if let Some(list) = self.nested.get(dir) {
                            let rel_has_slash = i < last;
                            if let Some(answer) =
                                verdict_in_list(list, rel, basename, rel_has_slash, is_dir)
                            {
                                return answer;
                            }
                        }
                    }
                }
            }
        }
        if !self.root.is_empty() {
            if let Some(answer) =
                verdict_in_list(&self.root, path, basename, last_slash.is_some(), is_dir)
            {
                return answer;
            }
        }
        // Git's own files come last: either can hold a negation that a
        // `.gitignore` overrides, but not the other way round.
        for list in [self.info_exclude.as_slice(), self.excludes_file.as_slice()] {
            if let Some(answer) =
                verdict_in_list(list, path, basename, last_slash.is_some(), is_dir)
            {
                return answer;
            }
        }
        false
    }
}

/// The patterns in the bytes of a file in gitignore format, whether a
/// `.gitignore` or one of Git's exclude files: a leading UTF-8 BOM and CRLF
/// line endings are handled, and blank lines and comments skipped.
fn file_patterns(contents: &[u8]) -> impl Iterator<Item = Pattern> + '_ {
    let contents = contents.strip_prefix(b"\xef\xbb\xbf").unwrap_or(contents);
    contents
        .split(|&b| b == b'\n')
        .filter_map(|line| parse_line(line.strip_suffix(b"\r").unwrap_or(line)))
}

/// The exclude files Git contributes to the Repository at `root`, lowest
/// precedence first, or `None` when `root` has no Colocated_Git.
///
/// A Repository is colocated when `<root>/.git` is a directory and colocation
/// wrote `<sor_dir>/git/config` (Requirement 4.4). Until it did, no Repository
/// is colocated and a Snapshot reads no Git file at all.
pub fn git_excludes(root: &Path, sor_dir: &Path) -> Option<Vec<(ExcludeSource, PathBuf)>> {
    if !root.join(".git").is_dir() || !sor_dir.join("git").join("config").is_file() {
        return None;
    }
    let mut files = Vec::with_capacity(2);
    if let Some(path) = user_excludes_file(root) {
        files.push((ExcludeSource::ExcludesFile, path));
    }
    files.push((
        ExcludeSource::InfoExclude,
        root.join(".git").join("info").join("exclude"),
    ));
    Some(files)
}

/// What Git's configuration says about `core.excludesFile`.
#[derive(Debug, Clone, PartialEq, Eq)]
enum ExcludesSetting {
    /// An empty value: Git reads no exclude file.
    Off,
    /// The file the value names.
    File(PathBuf),
}

/// The file `core.excludesFile` names: the value Git's configuration files
/// set, or Git's default when none does.
fn user_excludes_file(root: &Path) -> Option<PathBuf> {
    match configured_excludes_file(root) {
        Some(ExcludesSetting::File(path)) => Some(path),
        Some(ExcludesSetting::Off) => None,
        None => default_excludes_file(),
    }
}

/// `shortcut: core.excludesFile is parsed from the Git configuration files
/// here rather than through git/config.rs, which needs a Git and so may start
/// a process, and a Snapshot that changes nothing must start none. The cost is
/// that only this key is read and that include.path and includeIf are not
/// followed, so a value set in an included file is missed; and a value that
/// `git -c` or GIT_CONFIG_* options would override is not seen.`
///
/// The last `core.excludesFile` set, later files winning as Git orders them.
fn configured_excludes_file(root: &Path) -> Option<ExcludesSetting> {
    let mut value = None;
    let files = config_files(root);
    for (file, follow_symlinks) in &files {
        let read = if *follow_symlinks {
            read_bounded_following_symlinks(file, MAX_GIT_CONFIG_BYTES)
        } else {
            read_bounded(file, MAX_GIT_CONFIG_BYTES)
        };
        let Ok(BoundedFile::Bytes(contents)) = read else {
            continue;
        };
        if let Some(setting) = excludes_value(&contents) {
            value = Some(setting);
        }
    }
    value
}

/// Git's configuration files in the order it reads them, so that a value in a
/// later file overrides an earlier one. A file that is missing, as most of
/// them are, contributes nothing.
///
/// The boolean indicates whether symlinks are followed: system and user-level
/// global config files may be symlinks (for example, managed dotfiles), while
/// the repository-local `.git/config` is untrusted and must not follow symlinks.
fn config_files(root: &Path) -> Vec<(PathBuf, bool)> {
    let mut files = Vec::new();
    if crate::env::var_os("GIT_CONFIG_NOSYSTEM").is_none() {
        match crate::env::var_os("GIT_CONFIG_SYSTEM") {
            Some(path) if !path.is_empty() => files.push((PathBuf::from(path), true)),
            Some(_) => {}
            None => files.extend(system_config_file().map(|path| (path, true))),
        }
    }
    match crate::env::var_os("GIT_CONFIG_GLOBAL") {
        Some(path) if !path.is_empty() => files.push((PathBuf::from(path), true)),
        Some(_) => {}
        None => {
            if let Some(dir) = xdg_config_dir() {
                files.push((dir.join("git").join("config"), true));
            }
            if let Some(home) = home_dir() {
                files.push((home.join(".gitconfig"), true));
            }
        }
    }
    files.push((root.join(".git").join("config"), false));
    files
}

/// Git's system-wide configuration file.
#[cfg(windows)]
fn system_config_file() -> Option<PathBuf> {
    crate::env::var_os("PROGRAMDATA")
        .filter(|v| !v.is_empty())
        .map(|dir| PathBuf::from(dir).join("Git").join("config"))
}

/// Git's system-wide configuration file.
#[cfg(not(windows))]
fn system_config_file() -> Option<PathBuf> {
    Some(PathBuf::from("/etc/gitconfig"))
}

/// `$XDG_CONFIG_HOME`, when set to a non-empty value.
fn xdg_config_home() -> Option<PathBuf> {
    crate::env::var_os("XDG_CONFIG_HOME")
        .filter(|v| !v.is_empty())
        .map(PathBuf::from)
}

/// `$XDG_CONFIG_HOME`, or `~/.config` when it is not set, as Git falls back.
fn xdg_config_dir() -> Option<PathBuf> {
    xdg_config_home().or_else(|| home_dir().map(|home| home.join(".config")))
}

/// The user's home directory as Git finds it: `HOME`, else `USERPROFILE`.
fn home_dir() -> Option<PathBuf> {
    crate::env::var_os("HOME")
        .filter(|v| !v.is_empty())
        .or_else(|| crate::env::var_os("USERPROFILE").filter(|v| !v.is_empty()))
        .map(PathBuf::from)
}

/// Git's default exclude file: `$XDG_CONFIG_HOME/git/ignore`, else
/// `~/.config/git/ignore`.
fn default_excludes_file() -> Option<PathBuf> {
    xdg_config_dir().map(|dir| dir.join("git").join("ignore"))
}

/// The `core.excludesFile` value in one Git configuration file, if it sets it.
fn excludes_value(contents: &[u8]) -> Option<ExcludesSetting> {
    let text = String::from_utf8_lossy(contents);
    let mut section = String::new();
    let mut found = None;
    for line in logical_lines(&text) {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') || line.starts_with(';') {
            continue;
        }
        if let Some(rest) = line.strip_prefix('[') {
            // Only a plain `[core]` holds this key: `[core "sub"]` holds
            // `core.sub.*` ones instead.
            let name = rest.split(']').next().unwrap_or_default().trim();
            section = if name.is_empty() || name.contains(char::is_whitespace) {
                String::new()
            } else {
                name.to_ascii_lowercase()
            };
            continue;
        }
        if section != "core" {
            continue;
        }
        let (key, value) = split_key_value(line);
        if !key.eq_ignore_ascii_case("excludesFile") {
            continue;
        }
        let value = unquote(strip_comment(value.unwrap_or_default()).trim());
        found = Some(if value.is_empty() {
            ExcludesSetting::Off
        } else {
            ExcludesSetting::File(expand_tilde(&value))
        });
    }
    found
}

/// The file's lines, a line ending in `\` joined to the next one.
fn logical_lines(text: &str) -> Vec<String> {
    let mut lines = Vec::new();
    let mut joined = String::new();
    for raw in text.lines() {
        let line = raw.trim_end();
        match line.strip_suffix('\\') {
            Some(head) => joined.push_str(head),
            None => {
                joined.push_str(line);
                lines.push(std::mem::take(&mut joined));
            }
        }
    }
    if !joined.is_empty() {
        lines.push(joined);
    }
    lines
}

/// Splits one configuration line at its `=`, or else at its first run of
/// whitespace, into the key and the value after it.
fn split_key_value(line: &str) -> (&str, Option<&str>) {
    if let Some(i) = line.find('=') {
        let key = line.get(..i).unwrap_or_default().trim_end();
        let value = line.get(i.saturating_add(1)..).unwrap_or_default();
        return (key, Some(value));
    }
    match line.split_once(char::is_whitespace) {
        Some((key, value)) => (key, Some(value)),
        None => (line, None),
    }
}

/// Drops a trailing comment: a `#` or `;` that starts the value or follows
/// whitespace, outside double quotes.
fn strip_comment(value: &str) -> &str {
    let mut quoted = false;
    let mut escaped = false;
    let mut after_space = true;
    for (i, c) in value.char_indices() {
        if escaped {
            escaped = false;
        } else if quoted && c == '\\' {
            escaped = true;
        } else if c == '"' {
            quoted = !quoted;
        } else if !quoted && after_space && (c == '#' || c == ';') {
            return value.get(..i).unwrap_or(value);
        }
        after_space = c.is_whitespace();
    }
    value
}

/// Removes Git's double quotes around a value and the escapes inside them.
fn unquote(value: &str) -> String {
    let Some(inner) = value.strip_prefix('"').and_then(|v| v.strip_suffix('"')) else {
        return value.to_string();
    };
    let mut out = String::with_capacity(inner.len());
    let mut escaped = false;
    for c in inner.chars() {
        if escaped {
            out.push(match c {
                'n' => '\n',
                't' => '\t',
                'b' => '\u{8}',
                other => other,
            });
            escaped = false;
        } else if c == '\\' {
            escaped = true;
        } else {
            out.push(c);
        }
    }
    out
}

/// An absolute path for a configured one, with a leading `~` made the user's
/// home directory.
fn expand_tilde(value: &str) -> PathBuf {
    if value == "~" {
        return home_dir().unwrap_or_else(|| PathBuf::from(value));
    }
    let rest = value
        .strip_prefix("~/")
        .or_else(|| value.strip_prefix("~\\"));
    match rest {
        Some(rest) => home_dir().map_or_else(|| PathBuf::from(value), |home| home.join(rest)),
        None => PathBuf::from(value),
    }
}

fn verdict_in_list(
    list: &[Pattern],
    rel: &[u8],
    basename: &[u8],
    has_slash: bool,
    is_dir: bool,
) -> Option<bool> {
    let mut segs_buf = SegsBuf::new();
    for p in list.iter().rev() {
        if !is_dir && p.dir_only {
            continue;
        }
        if p.matches(rel, basename, has_slash, &mut segs_buf) {
            return Some(!p.negated);
        }
    }
    None
}

impl Pattern {
    fn matches<'a>(
        &self,
        rel: &'a [u8],
        basename: &[u8],
        has_slash: bool,
        segs_buf: &mut SegsBuf<'a>,
    ) -> bool {
        match &self.kind {
            PatternKind::Basename(m) => m.matches(basename),
            PatternKind::RootSingle(m) => !has_slash && m.matches(rel),
            PatternKind::Fixed(matchers) => {
                if !has_slash {
                    return false;
                }
                let mut parts = rel.split(|&b| b == b'/');
                for m in matchers {
                    let Some(part) = parts.next() else {
                        return false;
                    };
                    if !m.matches(part) {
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
                    if !first_m.matches(first_seg) {
                        return false;
                    }
                }
                if let Some(Seg::Matcher(last_m)) = segs.last() {
                    if !last_m.matches(basename) {
                        return false;
                    }
                }
                let path_segs = segs_buf.get_or_init(rel);
                star_match(
                    segs,
                    path_segs,
                    |s| matches!(s, Seg::AnyDepth),
                    |s, seg| match s {
                        Seg::AnyDepth => false,
                        Seg::Matcher(m) => m.matches(seg),
                    },
                )
            }
        }
    }
}

fn tok_matches(tok: &Tok, byte: &u8) -> bool {
    match tok {
        Tok::Lit(l) => l == byte,
        Tok::Any => true,
        Tok::Star => false,
        Tok::Class { negated, ranges } => {
            ranges.iter().any(|&(lo, hi)| lo <= *byte && *byte <= hi) != *negated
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
    if segs.len() == 2 && matches!(segs.first(), Some(Seg::AnyDepth)) {
        if let Some(Seg::Matcher(m)) = segs.pop() {
            return PatternKind::Basename(m);
        }
    }
    if segs.len() == 1 {
        if let Some(Seg::Matcher(m)) = segs.pop() {
            return PatternKind::RootSingle(m);
        }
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
        if let Some((b'-', after_dash)) = rest.split_first() {
            if let Some((&h, tail)) = after_dash.split_first() {
                if h == b'\\' {
                    let (&escaped, tail) = tail.split_first()?;
                    hi = escaped;
                    rest = tail;
                } else if h != b']' {
                    hi = h;
                    rest = tail;
                }
            }
        }
        ranges.push((lo, hi));
    }
}

#[cfg(test)]
mod tests {
    use std::fs;

    use super::*;
    use crate::git::binary::test_support::{isolate_git_env, EnvGuard, TestDir};

    fn rules(files: &[(&str, &str)]) -> IgnoreRules {
        let mut r = IgnoreRules::new();
        for (dir, contents) in files {
            r.add_file(dir.as_bytes(), contents.as_bytes());
        }
        r
    }

    fn ignored(r: &IgnoreRules, path: &str) -> bool {
        r.is_ignored(path.as_bytes(), false)
    }

    fn ignored_dir(r: &IgnoreRules, path: &str) -> bool {
        r.is_ignored(path.as_bytes(), true)
    }

    #[test]
    fn star_and_negation() {
        let r = rules(&[("", "*.o\n!keep.o\n")]);
        assert!(ignored(&r, "a.o"));
        assert!(ignored(&r, "x/y/a.o"));
        assert!(!ignored(&r, "keep.o"));
        assert!(!ignored(&r, "x/keep.o"));
        assert!(!ignored(&r, "a.c"));
    }

    #[test]
    fn anchored_and_directory_only() {
        let r = rules(&[("", "/build\ndoc/\n")]);
        assert!(ignored(&r, "build"));
        assert!(!ignored(&r, "src/build"));
        assert!(ignored_dir(&r, "doc"));
        assert!(ignored_dir(&r, "src/doc"));
        assert!(!ignored(&r, "doc"));
        assert!(ignored(&r, "doc/a.txt"));
    }

    #[test]
    fn double_star() {
        let r = rules(&[("", "**/logs\na/**/b\nout/**\n")]);
        assert!(ignored(&r, "logs"));
        assert!(ignored(&r, "x/y/logs"));
        assert!(ignored(&r, "a/b"));
        assert!(ignored(&r, "a/x/y/b"));
        assert!(!ignored(&r, "b"));
        assert!(!ignored_dir(&r, "out"));
        assert!(ignored(&r, "out/x"));
    }

    #[test]
    fn escapes_comments_and_spaces() {
        let r = rules(&[("", "\\#name\n# comment\n\\!bang\ntrail \nkeep\\ \n\n")]);
        assert!(ignored(&r, "#name"));
        assert!(!ignored(&r, "# comment"));
        assert!(ignored(&r, "!bang"));
        assert!(ignored(&r, "trail"));
        assert!(!ignored(&r, "trail "));
        assert!(ignored(&r, "keep "));
        assert!(!ignored(&r, "keep"));
    }

    #[test]
    fn classes_and_question_mark() {
        let r = rules(&[("", "[a-c]x\n[!a-c]y\n[]]z\nq?\n")]);
        assert!(ignored(&r, "bx"));
        assert!(!ignored(&r, "dx"));
        assert!(ignored(&r, "dy"));
        assert!(!ignored(&r, "ay"));
        assert!(ignored(&r, "]z"));
        assert!(ignored(&r, "q1"));
        assert!(!ignored(&r, "q"));
        // `?` is one byte, not one character.
        assert!(!ignored(&r, "q\u{e9}"));
        // Never closed: matches nothing.
        let r = rules(&[("", "[ab\n")]);
        assert!(!ignored(&r, "[ab"));
    }

    #[test]
    fn deeper_files_and_parent_directories() {
        let r = rules(&[("", "*.log\n"), ("sub", "!keep.log\n/only\n")]);
        assert!(ignored(&r, "a.log"));
        assert!(!ignored(&r, "sub/keep.log"));
        assert!(ignored(&r, "sub/other.log"));
        assert!(ignored(&r, "sub/only"));
        assert!(!ignored(&r, "only"));
        assert!(!ignored(&r, "sub/x/only"));
        // A file can't come back once its directory is excluded.
        let r = rules(&[("", "/gen/\n"), ("gen", "!keep\n")]);
        assert!(ignored(&r, "gen/keep"));
        assert!(!ignored(&r, "gen"));
    }

    #[test]
    fn is_ignored_entry_skips_ancestor_check() {
        let r = rules(&[
            ("", "/gen/\n*.log\n"),
            ("gen", "!keep\n"),
            ("sub", "!keep.log\n"),
        ]);
        // When the parent directory is ignored, `is_ignored` returns true while
        // `is_ignored_entry` evaluates only `gen/keep` itself.
        assert!(r.is_ignored(b"gen/keep", false));
        assert!(!r.is_ignored_entry(b"gen/keep", false));
        // When no ancestor is ignored, both agree.
        assert_eq!(
            r.is_ignored(b"sub/keep.log", false),
            r.is_ignored_entry(b"sub/keep.log", false)
        );
        assert_eq!(
            r.is_ignored(b"sub/other.log", false),
            r.is_ignored_entry(b"sub/other.log", false)
        );
    }

    #[test]
    fn prefix_suffix_and_empty_fast_paths() {
        let r = IgnoreRules::new();
        assert!(r.is_empty());
        assert!(!r.is_ignored(b"anything", false));
        assert!(!r.is_ignored_entry(b"anything", false));

        let r = rules(&[("", "temp-*\nfoo*.bar\n*\n!keep.txt\n")]);
        assert!(!r.is_empty());
        assert!(ignored(&r, "temp-123"));
        assert!(ignored(&r, "a/b/foo123.bar"));
        assert!(ignored(&r, "foo.bar"));
        assert!(!ignored(&r, "keep.txt"));
        // Prefix+suffix overlap must not match shorter string.
        let r2 = rules(&[("", "ab*bc\n")]);
        assert!(!ignored(&r2, "abc"));
        assert!(ignored(&r2, "abbc"));
        assert!(ignored(&r2, "abxbc"));
    }

    #[test]
    fn bytes_crlf_and_bom() {
        let r = rules(&[("", "\u{feff}a\r\nb\r\n")]);
        assert!(ignored(&r, "a") && ignored(&r, "b"));
        let mut r = IgnoreRules::new();
        r.add_file(b"", b"\xff\xfe\n");
        assert!(r.is_ignored(b"\xff\xfe", false));
        assert!(!r.is_ignored(b"\xff", false));
    }

    #[test]
    fn git_excludes_sit_below_every_gitignore() {
        let mut r = IgnoreRules::new();
        r.add_exclude_file(ExcludeSource::ExcludesFile, b"*.log\nlocal-only\n*.tmp\n");
        r.add_exclude_file(
            ExcludeSource::InfoExclude,
            b"!local-only\nsecret/\n!*.tmp\n",
        );
        r.add_file(b"", b"!keep.log\n");
        r.add_file(b"sub", b"!sub.log\n");
        // `core.excludesFile` ignores these, anywhere in the tree.
        assert!(ignored(&r, "a.log"));
        assert!(ignored(&r, "deep/a.log"));
        // A `.gitignore` negation overrides both of Git's files.
        assert!(!ignored(&r, "keep.log"));
        // `.git/info/exclude` beats `core.excludesFile`: its negation wins.
        assert!(!ignored(&r, "local-only"));
        assert!(!ignored(&r, "x.tmp"));
        // A directory and its contents.
        assert!(ignored_dir(&r, "secret"));
        assert!(ignored(&r, "secret/key"));
        // A nested `.gitignore` beats `core.excludesFile` as well.
        assert!(!ignored(&r, "sub/sub.log"));
        assert!(ignored(&r, "sub/other.log"));
    }

    #[test]
    fn exclude_file_crlf_and_bom() {
        let contents = b"\xef\xbb\xbf*.log\r\n!keep.log\r\nx\r\n";
        let mut r = IgnoreRules::new();
        r.add_exclude_file(ExcludeSource::InfoExclude, contents);
        assert!(ignored(&r, "a.log"));
        assert!(!ignored(&r, "keep.log"));
        assert!(ignored(&r, "x"));
        // The carriage return is part of the line ending, not of the pattern.
        assert!(!ignored(&r, "x\r"));
    }

    #[test]
    fn git_excludes_need_a_colocated_repository() {
        let dir = TestDir::new("excludes");
        let home = TestDir::new("excludes-home");
        let mut env = EnvGuard::new();
        isolate_git_env(&mut env, home.path());
        let root = dir.path();
        let sor = root.join(".sor");
        fs::create_dir_all(root.join(".git").join("info")).unwrap();
        fs::create_dir_all(sor.join("git")).unwrap();
        // `.git` alone: not colocated yet, so no Git file is read.
        assert!(git_excludes(root, &sor).is_none());
        fs::write(sor.join("git").join("config"), b"format = 1\n").unwrap();
        // The excludes file first, `.git/info/exclude` last so it wins.
        let user = home.path().join(".config/git/ignore");
        let info = root.join(".git/info/exclude");
        assert_eq!(
            git_excludes(root, &sor),
            Some(vec![
                (ExcludeSource::ExcludesFile, user),
                (ExcludeSource::InfoExclude, info),
            ])
        );
        // A `.git` that is a file names another repository, so this one isn't
        // colocated either (Requirement 4.5).
        let other = TestDir::new("excludes-file");
        let other_sor = other.path().join(".sor");
        fs::create_dir_all(other_sor.join("git")).unwrap();
        fs::write(other.path().join(".git"), b"gitdir: ../elsewhere\n").unwrap();
        fs::write(other_sor.join("git").join("config"), b"format = 1\n").unwrap();
        assert!(git_excludes(other.path(), &other_sor).is_none());
    }

    #[test]
    fn excludes_file_comes_from_git_configuration() {
        let home = TestDir::new("cfg-home");
        let repo = TestDir::new("cfg-repo");
        let mut env = EnvGuard::new();
        isolate_git_env(&mut env, home.path());
        let git_dir = repo.path().join(".git");
        fs::create_dir_all(&git_dir).unwrap();
        // Nothing configured: Git's default path.
        let default = Some(home.path().join(".config/git/ignore"));
        assert_eq!(user_excludes_file(repo.path()), default);
        // A global value, with `~` and a comment after it.
        fs::write(
            home.path().join(".gitconfig"),
            b"[core]\n\texcludesFile = ~/mine.txt ; my list\n",
        )
        .unwrap();
        let mine = Some(home.path().join("mine.txt"));
        assert_eq!(user_excludes_file(repo.path()), mine);
        // A relative value stays relative, as Git takes it, and the
        // Repository's own config wins over the global one.
        fs::write(
            git_dir.join("config"),
            b"[core]\n\texcludesFile = rel-ignore\n",
        )
        .unwrap();
        let rel = Some(PathBuf::from("rel-ignore"));
        assert_eq!(user_excludes_file(repo.path()), rel);
        // `$XDG_CONFIG_HOME/git/config` is read, but `~/.gitconfig` after it,
        // so the global file keeps winning while it sets the key.
        fs::write(git_dir.join("config"), b"").unwrap();
        let xdg_dir = home.path().join(".config").join("git");
        fs::create_dir_all(&xdg_dir).unwrap();
        fs::write(
            xdg_dir.join("config"),
            b"[core]\nexcludesFile = xdg-ignore\n",
        )
        .unwrap();
        let xdg = Some(PathBuf::from("xdg-ignore"));
        assert_eq!(user_excludes_file(repo.path()), mine);
        fs::remove_file(home.path().join(".gitconfig")).unwrap();
        assert_eq!(user_excludes_file(repo.path()), xdg);
        fs::write(
            home.path().join(".gitconfig"),
            b"[core]\nexcludesFile = home\n",
        )
        .unwrap();
        let home_value = Some(PathBuf::from("home"));
        assert_eq!(user_excludes_file(repo.path()), home_value);
        // Only `core.excludesFile` counts, and only inside `[core]`.
        fs::write(
            home.path().join(".gitconfig"),
            b"[user]\nexcludesFile = no\n",
        )
        .unwrap();
        assert_eq!(user_excludes_file(repo.path()), xdg);
        // An empty value turns the file off, as git-config(1) says.
        fs::write(git_dir.join("config"), b"[core]\nexcludesFile =\n").unwrap();
        assert_eq!(user_excludes_file(repo.path()), None);
        // Without `$XDG_CONFIG_HOME`, `~/.config/git/config` is read instead.
        env.remove("XDG_CONFIG_HOME");
        fs::write(git_dir.join("config"), b"").unwrap();
        assert_eq!(user_excludes_file(repo.path()), xdg);
    }

    #[test]
    fn quoted_exclude_path_with_escaped_quote_keeps_later_comment_marker() {
        let value = r#""file\" #name" # trailing comment"#;
        let stripped = strip_comment(value);
        assert_eq!(unquote(stripped.trim()), "file\" #name");
    }

    #[test]
    fn configured_exclude_path_round_trips_quote_and_comment_marker() {
        let home = TestDir::new("quoted-excludes-home");
        let repo = TestDir::new("quoted-excludes-repo");
        let mut env = EnvGuard::new();
        isolate_git_env(&mut env, home.path());
        fs::create_dir_all(repo.path().join(".git")).unwrap();
        let filename = home.path().join("quoted\" #ignore");
        let encoded = filename
            .to_string_lossy()
            .replace('\\', "\\\\")
            .replace('"', "\\\"");
        fs::write(
            home.path().join(".gitconfig"),
            format!("[core]\nexcludesFile = \"{encoded}\" ; trailing comment\n"),
        )
        .unwrap();
        assert_eq!(user_excludes_file(repo.path()), Some(filename));
    }

    #[test]
    fn default_excludes_file_follows_xdg_then_home() {
        let home = TestDir::new("xdg-home");
        let mut env = EnvGuard::new();
        isolate_git_env(&mut env, home.path());
        env.set("XDG_CONFIG_HOME", home.path().join("xdg"));
        let xdg = Some(home.path().join("xdg").join("git").join("ignore"));
        assert_eq!(default_excludes_file(), xdg);
        env.remove("XDG_CONFIG_HOME");
        let config = Some(home.path().join(".config").join("git").join("ignore"));
        assert_eq!(default_excludes_file(), config);
        env.remove("HOME");
        env.set("USERPROFILE", home.path().join("profile"));
        let profile = home.path().join("profile").join(".config").join("git");
        assert_eq!(default_excludes_file(), Some(profile.join("ignore")));
        env.remove("USERPROFILE");
        assert_eq!(default_excludes_file(), None);
    }

    #[cfg(windows)]
    #[test]
    fn the_system_config_comes_from_programdata() {
        let dir = TestDir::new("system-cfg");
        let mut env = EnvGuard::new();
        isolate_git_env(&mut env, dir.path());
        env.remove("GIT_CONFIG_NOSYSTEM");
        env.set("PROGRAMDATA", dir.path());
        let expected = Some(dir.path().join("Git").join("config"));
        assert_eq!(system_config_file(), expected);
    }

    #[test]
    fn hostile_pattern_is_fast() {
        let pattern = format!("{}x\n", "*a".repeat(40));
        let r = rules(&[("", pattern.as_str())]);
        assert!(!ignored(&r, &"a".repeat(2000)));
        let deep = "**/a/".repeat(30) + "z";
        let r = rules(&[("", deep.as_str())]);
        assert!(!ignored(&r, &"a/".repeat(500)));
    }

    #[test]
    fn configured_excludes_file_handles_oversized_non_regular_and_global_symlinks() {
        let home = TestDir::new("ignore-bounded-home");
        let repo = TestDir::new("ignore-bounded-repo");
        fs::create_dir_all(repo.path().join(".git")).unwrap();
        let mut env = EnvGuard::new();
        isolate_git_env(&mut env, home.path());

        let repo_cfg = repo.path().join(".git").join("config");
        fs::File::create(&repo_cfg)
            .unwrap()
            .set_len(MAX_GIT_CONFIG_BYTES + 1)
            .unwrap();
        assert_eq!(configured_excludes_file(repo.path()), None);
        fs::remove_file(&repo_cfg).unwrap();

        #[cfg(unix)]
        {
            use rustix::fs::{mkfifoat, Mode, CWD};
            use std::os::unix::fs::symlink;

            // Symlinked global config to a regular file still works.
            let target_global = home.path().join("real-gitconfig");
            let custom_excl = home.path().join("custom.ignore");
            fs::write(
                &target_global,
                format!("[core]\n\texcludesFile = {}\n", custom_excl.display()),
            )
            .unwrap();
            let global_link = home.path().join(".gitconfig");
            symlink(&target_global, &global_link).unwrap();
            assert_eq!(
                configured_excludes_file(repo.path()),
                Some(ExcludesSetting::File(custom_excl.clone()))
            );

            // FIFO and symlink to /dev/null at repo .git/config do not hang and are skipped.
            mkfifoat(CWD, &repo_cfg, Mode::RUSR | Mode::WUSR).unwrap();
            assert_eq!(
                configured_excludes_file(repo.path()),
                Some(ExcludesSetting::File(custom_excl.clone()))
            );
            fs::remove_file(&repo_cfg).unwrap();
            symlink("/dev/null", &repo_cfg).unwrap();
            assert_eq!(
                configured_excludes_file(repo.path()),
                Some(ExcludesSetting::File(custom_excl))
            );
            fs::remove_file(&repo_cfg).unwrap();

            // Symlinked global config pointing to a FIFO or /dev/null does not hang and is skipped.
            let fifo_global = home.path().join("fifo-global");
            mkfifoat(CWD, &fifo_global, Mode::RUSR | Mode::WUSR).unwrap();
            fs::remove_file(&global_link).unwrap();
            symlink(&fifo_global, &global_link).unwrap();
            assert_eq!(configured_excludes_file(repo.path()), None);
        }
    }
}
