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

#[doc(hidden)]
pub mod git_excludes;
#[doc(hidden)]
pub mod pattern;

use git_excludes::user_excludes_file;
use pattern::{file_patterns, FoldedBytes, Pattern, PatternKind, SegMatcher, SegsBuf};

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

/// Highest-index matching rule verdict for an indexed literal or extension key.
#[derive(Debug, Clone, Copy, Default)]
struct RuleVerdict {
    /// Highest matching rule index that applies to both files and directories
    /// (`dir_only == false`): `(rule_index, ignored)`.
    any: Option<(usize, bool)>,
    /// Highest matching rule index that applies to directories (both
    /// `dir_only == true` and `dir_only == false`): `(rule_index, ignored)`.
    dir: Option<(usize, bool)>,
}

impl RuleVerdict {
    fn record(&mut self, idx: usize, ignored: bool, dir_only: bool) {
        self.dir = Some((idx, ignored));
        if !dir_only {
            self.any = Some((idx, ignored));
        }
    }

    fn get(self, is_dir: bool) -> Option<(usize, bool)> {
        if is_dir {
            self.dir
        } else {
            self.any
        }
    }
}

/// A fallback pattern paired with its 0-based file order index.
#[derive(Debug, Clone)]
struct IndexedPattern {
    idx: usize,
    pattern: Pattern,
}

/// Indexed pattern list for one `.gitignore` or Git exclude file layer.
///
/// Common unanchored basename literals (`foo`) and leading-dot extension
/// suffixes (`*.o`, `*.gen.rs`) are indexed in hash maps with their highest
/// matching 0-based rule index; all other patterns live in a compact fallback
/// vector scanned in reverse until the fallback index drops below the best
/// indexed match.
#[derive(Debug, Clone, Default)]
struct RuleList {
    count: usize,
    literals: HashMap<Box<[u8]>, RuleVerdict>,
    extensions: HashMap<Box<[u8]>, RuleVerdict>,
    /// Whether any key in `extensions` contains a `.` after its leading `.`
    /// (e.g. `.gen.rs`). When `false`, only the final `.` in a basename can
    /// match an extension key.
    has_multi_dot_ext: bool,
    fallback: Vec<IndexedPattern>,
}

impl RuleList {
    fn is_empty(&self) -> bool {
        self.count == 0
    }

    fn extend(&mut self, patterns: impl IntoIterator<Item = Pattern>, ignore_case: bool) {
        for pattern in patterns {
            let idx = self.count;
            self.count = self.count.saturating_add(1);
            let ignored = !pattern.negated;
            let dir_only = pattern.dir_only;
            match pattern.kind {
                PatternKind::Basename(SegMatcher::Literal(mut lit)) => {
                    if ignore_case {
                        lit.make_ascii_lowercase();
                    }
                    self.literals
                        .entry(lit)
                        .or_default()
                        .record(idx, ignored, dir_only);
                }
                PatternKind::Basename(SegMatcher::Suffix(mut suf)) if suf.starts_with(b".") => {
                    if suf.get(1..).is_some_and(|rest| rest.contains(&b'.')) {
                        self.has_multi_dot_ext = true;
                    }
                    if ignore_case {
                        suf.make_ascii_lowercase();
                    }
                    self.extensions
                        .entry(suf)
                        .or_default()
                        .record(idx, ignored, dir_only);
                }
                kind => {
                    self.fallback.push(IndexedPattern {
                        idx,
                        pattern: Pattern {
                            kind,
                            negated: pattern.negated,
                            dir_only,
                        },
                    });
                }
            }
        }
    }

    fn verdict(
        &self,
        rel: &[u8],
        basename: &[u8],
        has_slash: bool,
        is_dir: bool,
        ignore_case: bool,
    ) -> Option<bool> {
        if self.is_empty() {
            return None;
        }
        let mut best: Option<(usize, bool)> = None;
        if !self.literals.is_empty() || !self.extensions.is_empty() {
            let folded = FoldedBytes::new(basename, ignore_case);
            let key = folded.as_slice();
            if !self.literals.is_empty()
                && let Some(slot) = self.literals.get(key)
            {
                update_best(&mut best, slot.get(is_dir));
            }
            if !self.extensions.is_empty() {
                if self.has_multi_dot_ext {
                    for (i, &b) in key.iter().enumerate() {
                        if b == b'.'
                            && let Some(ext) = key.get(i..)
                            && let Some(slot) = self.extensions.get(ext)
                        {
                            update_best(&mut best, slot.get(is_dir));
                        }
                    }
                } else if let Some(dot) = key.iter().rposition(|&b| b == b'.')
                    && let Some(ext) = key.get(dot..)
                    && let Some(slot) = self.extensions.get(ext)
                {
                    update_best(&mut best, slot.get(is_dir));
                }
            }
        }
        if !self.fallback.is_empty() {
            let mut segs_buf: Option<SegsBuf<'_>> = None;
            for entry in self.fallback.iter().rev() {
                if best.is_some_and(|(best_idx, _)| entry.idx < best_idx) {
                    break;
                }
                if !is_dir && entry.pattern.dir_only {
                    continue;
                }
                if entry
                    .pattern
                    .matches(rel, basename, has_slash, &mut segs_buf, ignore_case)
                {
                    return Some(!entry.pattern.negated);
                }
            }
        }
        best.map(|(_, ignored)| ignored)
    }
}

fn update_best(best: &mut Option<(usize, bool)>, candidate: Option<(usize, bool)>) {
    if let Some((idx, ignored)) = candidate
        && best.is_none_or(|(best_idx, _)| idx > best_idx)
    {
        *best = Some((idx, ignored));
    }
}

/// An active nested `.gitignore` layer pushed onto the top-down walk stack.
#[derive(Debug, Clone)]
struct ScopedRules {
    /// Byte offset into repository-relative paths where the path relative to
    /// this `.gitignore`'s directory begins (`0` for root, `dir.len() + 1` for
    /// a nested directory).
    rel_offset: usize,
    rules: RuleList,
}

/// The `.gitignore` files read so far: root rules plus any nested directory
/// rules keyed by their repository-relative directory path (`/ `-separated,
/// empty for the root), optional top-down walk-stack scopes, and Git's
/// repository-wide files from [`IgnoreRules::add_exclude_file`].
#[derive(Debug, Clone, Default)]
pub struct IgnoreRules {
    ignore_case: bool,
    root: RuleList,
    nested: HashMap<Vec<u8>, RuleList>,
    /// Active nested `.gitignore` scopes pushed during a top-down directory
    /// walk via [`IgnoreRules::push_scope`].
    walk_stack: Vec<ScopedRules>,
    /// `.git/info/exclude` (Requirement 5.1), below every `.gitignore`.
    info_exclude: RuleList,
    /// `core.excludesFile` (Requirement 5.1), below `.git/info/exclude`.
    excludes_file: RuleList,
    /// Longest directory key in `nested`, used to skip hash lookups for deeper
    /// ancestor prefixes that cannot exist in `nested`.
    max_nested_dir_len: usize,
}

impl IgnoreRules {
    /// No rules: nothing is ignored (case-sensitive by default).
    pub fn new() -> Self {
        Self::default()
    }

    /// No rules, matching patterns ASCII case-insensitively when `ignore_case`
    /// is true (matching Git's `core.ignorecase` / `WM_CASEFOLD` semantics).
    pub fn with_ignore_case(ignore_case: bool) -> Self {
        Self {
            ignore_case,
            ..Self::default()
        }
    }

    /// Whether no patterns have been loaded.
    pub fn is_empty(&self) -> bool {
        self.root.is_empty()
            && self.nested.is_empty()
            && self.walk_stack.is_empty()
            && self.info_exclude.is_empty()
            && self.excludes_file.is_empty()
    }

    /// Adds the contents of one of Git's repository-wide exclude files
    /// (Requirement 5.1). Its patterns are anchored at the root and apply
    /// below every `.gitignore`; `core.excludesFile` applies below
    /// `.git/info/exclude`, as gitignore(5) orders them.
    pub fn add_exclude_file(&mut self, source: ExcludeSource, contents: &[u8]) {
        let ignore_case = self.ignore_case;
        let list = match source {
            ExcludeSource::InfoExclude => &mut self.info_exclude,
            ExcludeSource::ExcludesFile => &mut self.excludes_file,
        };
        list.extend(file_patterns(contents), ignore_case);
    }

    /// Adds the contents of the `.gitignore` in `dir` (`b""` for the root,
    /// otherwise `a/b` with no leading or trailing `/`). A second file for
    /// the same directory is read after the first.
    pub fn add_file(&mut self, dir: &[u8], contents: &[u8]) {
        let patterns = file_patterns(contents);
        if dir.is_empty() {
            self.root.extend(patterns, self.ignore_case);
            return;
        }
        let mut parsed = patterns.peekable();
        if parsed.peek().is_none() {
            return;
        }
        if dir.len() > self.max_nested_dir_len {
            self.max_nested_dir_len = dir.len();
        }
        let key = FoldedBytes::new(dir, self.ignore_case);
        if let Some(list) = self.nested.get_mut(key.as_slice()) {
            list.extend(parsed, self.ignore_case);
        } else {
            let mut list = RuleList::default();
            list.extend(parsed, self.ignore_case);
            self.nested.insert(key.as_slice().to_vec(), list);
        }
    }

    /// Pushes a `.gitignore` layer for `dir` onto the top-down walk stack.
    ///
    /// Returns `true` when at least one pattern was parsed and pushed (so the
    /// caller must balance it with [`IgnoreRules::pop_scope`] on directory
    /// exit), or `false` when `contents` held no patterns.
    pub fn push_scope(&mut self, dir: &[u8], contents: &[u8]) -> bool {
        let mut rules = RuleList::default();
        rules.extend(file_patterns(contents), self.ignore_case);
        if rules.is_empty() {
            return false;
        }
        let rel_offset = if dir.is_empty() {
            0
        } else {
            dir.len().saturating_add(1)
        };
        self.walk_stack.push(ScopedRules { rel_offset, rules });
        true
    }

    /// Pops the most recently pushed walk-stack `.gitignore` scope.
    pub fn pop_scope(&mut self) {
        self.walk_stack.pop();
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
                if let Some(parent) = path.get(..i)
                    && !parent.is_empty()
                    && self.verdict_at(parent, prev_slash, true)
                {
                    return true;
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

    /// Evaluates `path` directly against the active walk-stack scopes (deepest
    /// first), then root `.gitignore`, `.git/info/exclude`, and
    /// `core.excludesFile`, avoiding ancestor `/` scanning and `nested` hash
    /// lookups.
    ///
    /// Callers must push nested `.gitignore` layers with
    /// [`IgnoreRules::push_scope`] upon entering a directory and pop them with
    /// [`IgnoreRules::pop_scope`] upon leaving, and must skip ignored ancestor
    /// directories during the walk.
    pub fn is_ignored_in_scope(&self, path: &[u8], is_dir: bool) -> bool {
        if path.is_empty() || self.is_empty() {
            return false;
        }
        let basename = match path.iter().rposition(|&b| b == b'/') {
            Some(idx) => path.get(idx.saturating_add(1)..).unwrap_or_default(),
            None => path,
        };
        self.verdict_in_scope(path, basename, is_dir)
    }

    /// Like [`IgnoreRules::is_ignored_in_scope`], taking the pre-sliced final
    /// path segment `basename` so callers that already know the entry name
    /// avoid scanning `path` for `/`.
    pub fn is_ignored_in_scope_with_basename(
        &self,
        path: &[u8],
        basename: &[u8],
        is_dir: bool,
    ) -> bool {
        if path.is_empty() || self.is_empty() {
            return false;
        }
        self.verdict_in_scope(path, basename, is_dir)
    }

    fn verdict_in_scope(&self, path: &[u8], basename: &[u8], is_dir: bool) -> bool {
        for scope in self.walk_stack.iter().rev() {
            let Some(rel) = path.get(scope.rel_offset..) else {
                continue;
            };
            if rel.is_empty() {
                continue;
            }
            let rel_has_slash = rel.len() > basename.len();
            if let Some(answer) =
                scope
                    .rules
                    .verdict(rel, basename, rel_has_slash, is_dir, self.ignore_case)
            {
                return answer;
            }
        }
        let has_slash = path.len() > basename.len();
        if let Some(answer) = self
            .root
            .verdict(path, basename, has_slash, is_dir, self.ignore_case)
        {
            return answer;
        }
        // Git's own files come last: either can hold a negation that a
        // `.gitignore` overrides, but not the other way round.
        for list in [&self.info_exclude, &self.excludes_file] {
            if let Some(answer) = list.verdict(path, basename, has_slash, is_dir, self.ignore_case)
            {
                return answer;
            }
        }
        false
    }

    /// The last matching pattern's answer for exactly `path`, deepest file
    /// first; `false` when none matches.
    fn verdict_at(&self, path: &[u8], last_slash: Option<usize>, is_dir: bool) -> bool {
        let basename = match last_slash {
            Some(idx) => path.get(idx.saturating_add(1)..).unwrap_or_default(),
            None => path,
        };
        if !self.nested.is_empty()
            && let Some(last) = last_slash
        {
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
                    let dir_key = FoldedBytes::new(dir, self.ignore_case);
                    if let Some(list) = self.nested.get(dir_key.as_slice()) {
                        let rel_has_slash = i < last;
                        if let Some(answer) =
                            list.verdict(rel, basename, rel_has_slash, is_dir, self.ignore_case)
                        {
                            return answer;
                        }
                    }
                }
            }
        }
        if let Some(answer) = self.root.verdict(
            path,
            basename,
            last_slash.is_some(),
            is_dir,
            self.ignore_case,
        ) {
            return answer;
        }
        // Git's own files come last: either can hold a negation that a
        // `.gitignore` overrides, but not the other way round.
        for list in [&self.info_exclude, &self.excludes_file] {
            if let Some(answer) = list.verdict(
                path,
                basename,
                last_slash.is_some(),
                is_dir,
                self.ignore_case,
            ) {
                return answer;
            }
        }
        false
    }
}

/// The exclude files Git contributes to the Repository at `root`, lowest
/// precedence first, or `None` when `root` has no Colocated_Git.
///
/// A Repository is colocated when `<root>/.git` is a directory and colocation
/// wrote `<ord_dir>/git/config` (Requirement 4.4). Until it did, no Repository
/// is colocated and a Snapshot reads no Git file at all.
pub fn git_excludes(root: &Path, ord_dir: &Path) -> Option<Vec<(ExcludeSource, PathBuf)>> {
    if !crate::helpers::is_real_dir(&root.join(".git"))
        || !crate::helpers::is_real_file(&ord_dir.join("git").join("config"))
    {
        return None;
    }
    Some(exclude_file_list(root, user_excludes_file(root)))
}

fn exclude_file_list(root: &Path, excludes_file: Option<PathBuf>) -> Vec<(ExcludeSource, PathBuf)> {
    let mut files = Vec::with_capacity(2);
    if let Some(path) = excludes_file {
        files.push((ExcludeSource::ExcludesFile, path));
    }
    files.push((
        ExcludeSource::InfoExclude,
        root.join(".git").join("info").join("exclude"),
    ));
    files
}
