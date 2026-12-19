//! Revision resolution: `@`, local branches, prefixes, and first-parent offsets
//! (Requirements 11.6, 11.7).
//!
//! - `@` is the Working_Copy_Change's Revision in the current View.
//! - Any branch name in [`View::branches`] resolves to its Revision; exact
//!   branch matching runs before suffix splitting and before prefix matching,
//!   so names containing `-`, `~`, `/`, `:` or `k`–`z` letters resolve directly.
//! - A Change_ID prefix (letters `k` to `z`, at least 4) names that Change's
//!   latest Revision among all Revisions the Operation_Log names as created,
//!   Rescue_Revisions included.
//! - A Revision prefix (lowercase hex, at least 6, optionally after the
//!   Repository's hash name and a colon, such as `sha384:`) names the
//!   Revision whose digest starts with it.
//! - Any base revision may be followed by repeated `-` suffixes (such as `@-`,
//!   `@--`, `topic-`) or `~N` offsets with `N >= 1` (such as `@~2`, `main~3`),
//!   walking `Change.parents.first()` for each step.
//!
//! An unknown name or out-of-bounds parent walk is [`CliError::UnknownRevision`];
//! a prefix that matches more than one is [`CliError::AmbiguousRevision`] with
//! up to five candidates.
//!
//! shortcut: prefixes read every created Revision's Change from the store on
//! each call; add a Change_ID index to [`OpIndex`] if that shows in timings.

use std::collections::HashSet;

use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::hash::ObjectId;
use pqvcs_kernel::history::{Change, ChangeId, View};
use pqvcs_kernel::store::ObjectStore;
use pqvcs_kernel::KernelError;

use crate::display::escape;
use crate::error::CliError;
use crate::ops::OpIndex;
use crate::repo::Repo;

/// Shortest Change_ID prefix accepted.
pub const MIN_CHANGE_PREFIX: usize = 4;
/// Shortest Revision prefix accepted, in hex digits.
pub const MIN_REVISION_PREFIX: usize = 6;
/// Most candidates listed for an ambiguous prefix.
const MAX_CANDIDATES: usize = 5;

/// The Revision `expr` names.
pub fn resolve(repo: &Repo, idx: &OpIndex, expr: &str) -> Result<ObjectId, CliError> {
    let unknown = || CliError::UnknownRevision(expr.to_owned());
    if expr.is_empty() {
        return Err(unknown());
    }
    let view = current_view(repo, idx)?;
    let mut remaining = expr;
    let mut steps: usize = 0;
    loop {
        if let Some(base) = resolve_exact_base(view.as_ref(), remaining) {
            return walk_first_parents(repo, base, steps, expr);
        }
        if let Some(prefix) = remaining.strip_suffix('-') {
            if prefix.is_empty() {
                return Err(unknown());
            }
            steps = steps.checked_add(1).ok_or_else(unknown)?;
            remaining = prefix;
            continue;
        }
        if let Some((prefix, count)) = strip_tilde_offset(remaining) {
            if prefix.is_empty() {
                return Err(unknown());
            }
            steps = steps.checked_add(count).ok_or_else(unknown)?;
            remaining = prefix;
            continue;
        }
        let base = resolve_prefix_base(repo, idx, remaining, expr)?;
        return walk_first_parents(repo, base, steps, expr);
    }
}

/// Resolves `@` or an exact branch name in `view`.
fn resolve_exact_base(view: Option<&View>, name: &str) -> Option<ObjectId> {
    let view = view?;
    if name == "@" {
        return Some(view.working_copy.clone());
    }
    view.branch(name.as_bytes()).cloned()
}

/// Strips a trailing `~N` offset with `N >= 1` (ASCII digits only).
fn strip_tilde_offset(expr: &str) -> Option<(&str, usize)> {
    let (prefix, digits) = expr.rsplit_once('~')?;
    if digits.is_empty() || !digits.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let count: usize = digits.parse().ok()?;
    (count > 0).then_some((prefix, count))
}

/// Resolves a Change_ID or Revision prefix base.
fn resolve_prefix_base(
    repo: &Repo,
    idx: &OpIndex,
    base: &str,
    full_expr: &str,
) -> Result<ObjectId, CliError> {
    if let Some(nibbles) = ChangeId::parse_prefix(base) {
        if nibbles.len() >= MIN_CHANGE_PREFIX {
            return by_change_prefix(repo, idx, base, full_expr, &nibbles);
        }
    } else if let Some(digits) = revision_digits(repo, base) {
        return by_revision_prefix(idx, base, full_expr, digits);
    }
    Err(CliError::UnknownRevision(full_expr.to_owned()))
}

/// Walks `steps` first-parent hops from `start`.
fn walk_first_parents(
    repo: &Repo,
    mut current: ObjectId,
    steps: usize,
    expr: &str,
) -> Result<ObjectId, CliError> {
    for _ in 0..steps {
        current = load_change(repo, &current)?
            .parents
            .into_iter()
            .next()
            .ok_or_else(|| CliError::UnknownRevision(expr.to_owned()))?;
    }
    Ok(current)
}

/// The hex digits of a Revision prefix, or `None` if `expr` isn't one.
fn revision_digits<'a>(repo: &Repo, expr: &'a str) -> Option<&'a str> {
    let name = repo.config().hash.name();
    let digits = match expr.split_once(':') {
        Some((n, d)) if n == name => d,
        Some(_) => return None,
        None => expr,
    };
    let is_hex = digits
        .bytes()
        .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b));
    (is_hex && digits.len() >= MIN_REVISION_PREFIX).then_some(digits)
}

fn by_revision_prefix(
    idx: &OpIndex,
    prefix: &str,
    full_expr: &str,
    digits: &str,
) -> Result<ObjectId, CliError> {
    let matches: Vec<&ObjectId> = idx
        .revisions()
        .iter()
        .filter(|r| hex::encode(r.digest()).starts_with(digits))
        .collect();
    match matches.as_slice() {
        [one] => Ok((*one).clone()),
        [] => Err(CliError::UnknownRevision(full_expr.to_owned())),
        many => Err(CliError::AmbiguousRevision {
            prefix: prefix.to_owned(),
            candidates: many
                .iter()
                .take(MAX_CANDIDATES)
                .map(|r| r.render())
                .collect(),
        }),
    }
}

fn by_change_prefix(
    repo: &Repo,
    idx: &OpIndex,
    prefix: &str,
    full_expr: &str,
    nibbles: &[u8],
) -> Result<ObjectId, CliError> {
    // Each matching Change_ID with its latest Revision, in first-seen order.
    let mut found: Vec<(ChangeId, ObjectId)> = Vec::new();
    for rev in idx.revisions() {
        let id = load_change(repo, rev)?.id;
        let digits = id.0.iter().flat_map(|b| [b >> 4, b & 0x0f]);
        if !digits.zip(nibbles).all(|(a, b)| a == *b) {
            continue;
        }
        match found.iter_mut().find(|(c, _)| *c == id) {
            Some(entry) => entry.1 = rev.clone(),
            None => found.push((id, rev.clone())),
        }
    }
    match found.as_slice() {
        [(_, latest)] => Ok(latest.clone()),
        [] => Err(CliError::UnknownRevision(full_expr.to_owned())),
        many => Err(CliError::AmbiguousRevision {
            prefix: prefix.to_owned(),
            candidates: many
                .iter()
                .take(MAX_CANDIDATES)
                .map(|(c, _)| c.render())
                .collect(),
        }),
    }
}

/// The current View, from the store, or `None` for an empty Operation_Log.
fn current_view(repo: &Repo, idx: &OpIndex) -> Result<Option<View>, CliError> {
    let Some(id) = idx.current_view() else {
        return Ok(None);
    };
    let bytes = repo.store().get(id)?;
    Ok(Some(View::decode(&bytes).map_err(KernelError::from)?))
}

fn load_change(repo: &Repo, id: &ObjectId) -> Result<Change, CliError> {
    let bytes = repo.store().get(id)?;
    Ok(Change::decode(&bytes).map_err(KernelError::from)?)
}

/// Metadata lookup used by revset predicates such as `author(...)`.
pub trait RevsetContext {
    /// Text fields searched by `author(text)` for `id` (such as the verified
    /// signer label and any unverified Git author metadata).
    fn author_fields(&mut self, id: &ObjectId) -> Result<Vec<String>, CliError>;
}

/// A [`RevsetContext`] that provides no author metadata (used when author
/// matching is not needed).
#[derive(Debug, Default)]
pub struct NoAuthorContext;

impl RevsetContext for NoAuthorContext {
    fn author_fields(&mut self, _id: &ObjectId) -> Result<Vec<String>, CliError> {
        Ok(Vec::new())
    }
}

/// All Revisions reachable from `view.working_copy` and every branch in
/// `View::branches`, following every parent in `Change.parents`.
pub fn all_reachable(repo: &Repo, idx: &OpIndex) -> Result<HashSet<ObjectId>, CliError> {
    let Some(view) = current_view(repo, idx)? else {
        return Ok(HashSet::new());
    };
    let mut roots = Vec::with_capacity(view.branches().len().saturating_add(1));
    roots.push(view.working_copy.clone());
    for (_, rev) in view.branches() {
        roots.push(rev.clone());
    }
    ancestors_of(repo, roots)
}

/// All Revisions reachable from `roots` (inclusive), walking every parent in
/// `Change.parents`.
pub fn ancestors_of(
    repo: &Repo,
    roots: impl IntoIterator<Item = ObjectId>,
) -> Result<HashSet<ObjectId>, CliError> {
    let mut seen = HashSet::new();
    let mut stack: Vec<ObjectId> = roots.into_iter().collect();
    while let Some(id) = stack.pop() {
        if !seen.insert(id.clone()) {
            continue;
        }
        let change = load_change(repo, &id)?;
        for parent in change.parents {
            if !seen.contains(&parent) {
                stack.push(parent);
            }
        }
    }
    Ok(seen)
}

/// Evaluates a composable revset expression to its exact set of Revisions.
///
/// Supports single-revision atoms (`@`, exact branches, prefixes, `-`/`~N`
/// offsets), ranges (`A..B`, `..B`, `A..`), functions (`all()`, `heads()`,
/// `ancestors(x)`, `description(text)`, `author(text)`), parentheses, and set
/// operators (`|`, `&`, `~`).
pub fn resolve_set(
    repo: &Repo,
    idx: &OpIndex,
    expr: &str,
    ctx: &mut impl RevsetContext,
) -> Result<HashSet<ObjectId>, CliError> {
    let view = current_view(repo, idx)?;
    let ast = parse_revset(expr, view.as_ref())?;
    let mut eval = Evaluator {
        repo,
        idx,
        ctx,
        all_cache: None,
    };
    eval.eval(&ast)
}

/// Evaluates a revset expression for `ord log -r`: a bare single-revision
/// expression (such as `main`, `@~2`, or `parked:HEAD:1`) expands to
/// `ancestors(rev)` so `ord log -r REV` walks history from `REV`, while
/// compound expressions (`A..B`, `all()`, `heads()`, `description(...)`,
/// `author(...)`, `|`, `&`, `~`, etc.) evaluate to their exact set.
pub fn resolve_log_set(
    repo: &Repo,
    idx: &OpIndex,
    expr: &str,
    ctx: &mut impl RevsetContext,
) -> Result<HashSet<ObjectId>, CliError> {
    let view = current_view(repo, idx)?;
    let ast = parse_revset(expr, view.as_ref())?;
    let effective = match ast {
        RevsetExpr::Symbol(sym) => RevsetExpr::Ancestors(Box::new(RevsetExpr::Symbol(sym))),
        other => other,
    };
    let mut eval = Evaluator {
        repo,
        idx,
        ctx,
        all_cache: None,
    };
    eval.eval(&effective)
}

/// Parsed revset AST.
#[derive(Debug, Clone, PartialEq, Eq)]
enum RevsetExpr {
    Symbol(String),
    All,
    Heads(Option<Box<RevsetExpr>>),
    Ancestors(Box<RevsetExpr>),
    Description(String),
    Author(String),
    Range {
        from: Option<Box<RevsetExpr>>,
        to: Option<Box<RevsetExpr>>,
    },
    Union(Box<RevsetExpr>, Box<RevsetExpr>),
    Intersect(Box<RevsetExpr>, Box<RevsetExpr>),
    Diff(Box<RevsetExpr>, Box<RevsetExpr>),
}

/// Parses `input` into a [`RevsetExpr`], checking exact branch names in `view`
/// before operator splitting.
fn parse_revset(input: &str, view: Option<&View>) -> Result<RevsetExpr, CliError> {
    let trimmed = input.trim();
    if trimmed.is_empty() {
        return Err(CliError::InvalidRevset(
            "empty revset expression".to_owned(),
        ));
    }
    // Exact branch name (or offset on an exact branch name) takes priority over
    // operator ambiguity so branches containing `-`, `~`, `/`, `:` resolve cleanly.
    if is_exact_branch_or_offset(view, trimmed) {
        return Ok(RevsetExpr::Symbol(trimmed.to_owned()));
    }
    let mut parser = Parser {
        rest: trimmed,
        view,
    };
    let expr = parser.parse_union()?;
    parser.skip_ws();
    if !parser.rest.is_empty() {
        return Err(CliError::InvalidRevset(format!(
            "unexpected trailing token '{}'",
            escape(parser.rest.as_bytes())
        )));
    }
    Ok(expr)
}

/// Whether `word` is an exact branch name in `view` (or an exact branch name
/// followed by `-` / `~N` parent offsets).
fn is_exact_branch_or_offset(view: Option<&View>, word: &str) -> bool {
    let Some(view) = view else {
        return false;
    };
    let mut remaining = word;
    loop {
        if view.branch(remaining.as_bytes()).is_some() {
            return true;
        }
        if let Some(prefix) = remaining.strip_suffix('-') {
            if prefix.is_empty() {
                return false;
            }
            remaining = prefix;
            continue;
        }
        if let Some((prefix, _)) = strip_tilde_offset(remaining) {
            if prefix.is_empty() {
                return false;
            }
            remaining = prefix;
            continue;
        }
        return false;
    }
}

struct Parser<'a> {
    rest: &'a str,
    view: Option<&'a View>,
}

impl<'a> Parser<'a> {
    fn skip_ws(&mut self) {
        self.rest = self.rest.trim_start();
    }

    /// Precedence 1 (lowest): `a | b | c`
    fn parse_union(&mut self) -> Result<RevsetExpr, CliError> {
        let mut lhs = self.parse_intersect_diff()?;
        loop {
            self.skip_ws();
            if let Some(after) = self.rest.strip_prefix('|') {
                self.rest = after;
                let rhs = self.parse_intersect_diff()?;
                lhs = RevsetExpr::Union(Box::new(lhs), Box::new(rhs));
            } else {
                break;
            }
        }
        Ok(lhs)
    }

    /// Precedence 2: `a & b`, `a ~ b`
    fn parse_intersect_diff(&mut self) -> Result<RevsetExpr, CliError> {
        let mut lhs = self.parse_range()?;
        loop {
            self.skip_ws();
            if let Some(after) = self.rest.strip_prefix('&') {
                self.rest = after;
                let rhs = self.parse_range()?;
                lhs = RevsetExpr::Intersect(Box::new(lhs), Box::new(rhs));
            } else if let Some(after) = self.rest.strip_prefix('~') {
                self.rest = after;
                let rhs = self.parse_range()?;
                lhs = RevsetExpr::Diff(Box::new(lhs), Box::new(rhs));
            } else {
                break;
            }
        }
        Ok(lhs)
    }

    /// Precedence 3: `a..b`, `..b`, `a..`
    fn parse_range(&mut self) -> Result<RevsetExpr, CliError> {
        self.skip_ws();
        if let Some(after) = self.rest.strip_prefix("..") {
            self.rest = after;
            self.skip_ws();
            if self.rest.is_empty()
                || self.rest.starts_with(['|', '&', '~', ')'])
                || self.rest.starts_with("..")
            {
                return Err(CliError::InvalidRevset(
                    "expected revision after '..'".to_owned(),
                ));
            }
            let to = self.parse_primary()?;
            self.skip_ws();
            if self.rest.starts_with("..") {
                return Err(CliError::InvalidRevset(
                    "chained '..' range operators are not allowed".to_owned(),
                ));
            }
            return Ok(RevsetExpr::Range {
                from: None,
                to: Some(Box::new(to)),
            });
        }

        let lhs = self.parse_primary()?;
        self.skip_ws();
        if let Some(after) = self.rest.strip_prefix("..") {
            self.rest = after;
            self.skip_ws();
            if self.rest.starts_with("..") {
                return Err(CliError::InvalidRevset(
                    "chained '..' range operators are not allowed".to_owned(),
                ));
            }
            let to = if self.rest.is_empty() || self.rest.starts_with(['|', '&', '~', ')']) {
                None
            } else {
                let rhs = self.parse_primary()?;
                self.skip_ws();
                if self.rest.starts_with("..") {
                    return Err(CliError::InvalidRevset(
                        "chained '..' range operators are not allowed".to_owned(),
                    ));
                }
                Some(Box::new(rhs))
            };
            return Ok(RevsetExpr::Range {
                from: Some(Box::new(lhs)),
                to,
            });
        }
        Ok(lhs)
    }

    /// Precedence 4 (highest): `(expr)`, functions, or single-revision symbols.
    fn parse_primary(&mut self) -> Result<RevsetExpr, CliError> {
        self.skip_ws();
        if self.rest.is_empty() {
            return Err(CliError::InvalidRevset(
                "unexpected end of revset expression".to_owned(),
            ));
        }
        if let Some(after) = self.rest.strip_prefix('(') {
            self.rest = after;
            let inner = self.parse_union()?;
            self.skip_ws();
            let Some(after_close) = self.rest.strip_prefix(')') else {
                return Err(CliError::InvalidRevset("unclosed '('".to_owned()));
            };
            self.rest = after_close;
            return Ok(inner);
        }
        if self.rest.starts_with(['|', '&', '~', ')']) {
            let ch = self.rest.chars().next().unwrap_or('?');
            return Err(CliError::InvalidRevset(format!("unexpected '{ch}'")));
        }

        // Scan up to the next whitespace, delimiter, or `..`.
        let word_end = find_word_end(self.rest);
        let word = self
            .rest
            .get(..word_end)
            .ok_or_else(|| CliError::InvalidRevset("malformed revset token".to_owned()))?;
        let after_word = self.rest.get(word_end..).unwrap_or("");

        if let Some(after_lparen) = after_word.strip_prefix('(') {
            self.rest = after_lparen;
            return self.parse_function(word);
        }

        // Exact branch name (or branch + parent offset) wins before splitting on `~`.
        if is_exact_branch_or_offset(self.view, word) {
            self.rest = after_word;
            return Ok(RevsetExpr::Symbol(word.to_owned()));
        }

        // Split on the first `~` that is NOT a `~N` parent offset (where N is ASCII digits).
        if let Some(tilde_pos) = find_diff_tilde(word) {
            let prefix = word.get(..tilde_pos).unwrap_or("");
            if prefix.is_empty() {
                return Err(CliError::InvalidRevset("unexpected '~'".to_owned()));
            }
            self.rest = self.rest.get(tilde_pos..).unwrap_or("");
            return Ok(RevsetExpr::Symbol(prefix.to_owned()));
        }

        self.rest = after_word;
        Ok(RevsetExpr::Symbol(word.to_owned()))
    }

    fn parse_function(&mut self, name: &str) -> Result<RevsetExpr, CliError> {
        match name {
            "all" => {
                self.skip_ws();
                let Some(after) = self.rest.strip_prefix(')') else {
                    return Err(CliError::InvalidRevset(
                        "all() does not take arguments".to_owned(),
                    ));
                };
                self.rest = after;
                Ok(RevsetExpr::All)
            }
            "heads" => {
                self.skip_ws();
                if let Some(after) = self.rest.strip_prefix(')') {
                    self.rest = after;
                    return Ok(RevsetExpr::Heads(None));
                }
                let inner = self.parse_union()?;
                self.skip_ws();
                let Some(after) = self.rest.strip_prefix(')') else {
                    return Err(CliError::InvalidRevset(
                        "expected ')' after heads(...) argument".to_owned(),
                    ));
                };
                self.rest = after;
                Ok(RevsetExpr::Heads(Some(Box::new(inner))))
            }
            "ancestors" => {
                self.skip_ws();
                if self.rest.starts_with(')') {
                    return Err(CliError::InvalidRevset(
                        "ancestors(...) requires an argument".to_owned(),
                    ));
                }
                let inner = self.parse_union()?;
                self.skip_ws();
                let Some(after) = self.rest.strip_prefix(')') else {
                    return Err(CliError::InvalidRevset(
                        "expected ')' after ancestors(...) argument".to_owned(),
                    ));
                };
                self.rest = after;
                Ok(RevsetExpr::Ancestors(Box::new(inner)))
            }
            "description" => {
                let text = self.parse_string_arg("description")?;
                Ok(RevsetExpr::Description(text))
            }
            "author" => {
                let text = self.parse_string_arg("author")?;
                Ok(RevsetExpr::Author(text))
            }
            other => Err(CliError::InvalidRevset(format!(
                "unknown revset function '{}'",
                escape(other.as_bytes())
            ))),
        }
    }

    /// Parses a single quoted or unquoted text argument up to `)`.
    fn parse_string_arg(&mut self, func_name: &str) -> Result<String, CliError> {
        self.skip_ws();
        if let Some(after_quote) = self.rest.strip_prefix('"') {
            return self.parse_quoted_arg(after_quote, '"', func_name);
        }
        if let Some(after_quote) = self.rest.strip_prefix('\'') {
            return self.parse_quoted_arg(after_quote, '\'', func_name);
        }
        let Some(close_pos) = self.rest.find(')') else {
            return Err(CliError::InvalidRevset(format!(
                "unclosed '(' in {func_name}(...)"
            )));
        };
        let raw = self.rest.get(..close_pos).unwrap_or("").trim();
        if raw.is_empty() {
            return Err(CliError::InvalidRevset(format!(
                "{func_name}(...) requires a text argument"
            )));
        }
        self.rest = self.rest.get(close_pos.saturating_add(1)..).unwrap_or("");
        Ok(raw.to_owned())
    }

    fn parse_quoted_arg(
        &mut self,
        src: &'a str,
        quote: char,
        func_name: &str,
    ) -> Result<String, CliError> {
        let mut out = String::new();
        let mut chars = src.char_indices();
        let mut end_idx: Option<usize> = None;
        while let Some((idx, ch)) = chars.next() {
            if ch == '\\' {
                let Some((_, escaped)) = chars.next() else {
                    return Err(CliError::InvalidRevset(format!(
                        "unterminated escape in {func_name}(...)"
                    )));
                };
                out.push(escaped);
            } else if ch == quote {
                end_idx = Some(idx.saturating_add(ch.len_utf8()));
                break;
            } else {
                out.push(ch);
            }
        }
        let Some(after_quote_idx) = end_idx else {
            return Err(CliError::InvalidRevset(format!(
                "unterminated string literal in {func_name}(...)"
            )));
        };
        self.rest = src.get(after_quote_idx..).unwrap_or("");
        self.skip_ws();
        let Some(after_close) = self.rest.strip_prefix(')') else {
            return Err(CliError::InvalidRevset(format!(
                "expected ')' after {func_name}(...) string argument"
            )));
        };
        self.rest = after_close;
        Ok(out)
    }
}

/// Byte offset where a symbol/function word ends (before whitespace, `(`, `)`,
/// `|`, `&`, or `..`).
fn find_word_end(s: &str) -> usize {
    let bytes = s.as_bytes();
    let mut i = 0usize;
    while let Some(&b) = bytes.get(i) {
        if b.is_ascii_whitespace() || matches!(b, b'(' | b')' | b'|' | b'&') {
            break;
        }
        if b == b'.' && bytes.get(i.saturating_add(1)) == Some(&b'.') {
            break;
        }
        i = i.saturating_add(1);
    }
    i
}

/// Finds the byte index of the first `~` in `word` that is NOT followed by a
/// positive ASCII integer offset (such as `~1` or `~2-`).
fn find_diff_tilde(word: &str) -> Option<usize> {
    let bytes = word.as_bytes();
    let mut i = 0usize;
    while let Some(&b) = bytes.get(i) {
        if b == b'~' {
            let mut j = i.saturating_add(1);
            let mut has_digit = false;
            while let Some(&d) = bytes.get(j) {
                if d.is_ascii_digit() {
                    has_digit = true;
                    j = j.saturating_add(1);
                } else {
                    break;
                }
            }
            let valid_offset = has_digit
                && match bytes.get(j) {
                    None => true,
                    Some(b'-' | b'~') => true,
                    Some(_) => false,
                };
            if !valid_offset {
                return Some(i);
            }
            i = j;
            continue;
        }
        i = i.saturating_add(1);
    }
    None
}

struct Evaluator<'a, C: RevsetContext> {
    repo: &'a Repo,
    idx: &'a OpIndex,
    ctx: &'a mut C,
    all_cache: Option<HashSet<ObjectId>>,
}

impl<C: RevsetContext> Evaluator<'_, C> {
    fn all(&mut self) -> Result<HashSet<ObjectId>, CliError> {
        if let Some(cached) = &self.all_cache {
            return Ok(cached.clone());
        }
        let set = all_reachable(self.repo, self.idx)?;
        self.all_cache = Some(set.clone());
        Ok(set)
    }

    fn eval(&mut self, expr: &RevsetExpr) -> Result<HashSet<ObjectId>, CliError> {
        match expr {
            RevsetExpr::Symbol(sym) => {
                let id = resolve(self.repo, self.idx, sym)?;
                let mut set = HashSet::with_capacity(1);
                set.insert(id);
                Ok(set)
            }
            RevsetExpr::All => self.all(),
            RevsetExpr::Heads(inner) => {
                let base = match inner {
                    Some(sub) => self.eval(sub)?,
                    None => self.all()?,
                };
                let mut non_heads = HashSet::new();
                for id in &base {
                    let change = load_change(self.repo, id)?;
                    for parent in change.parents {
                        if base.contains(&parent) {
                            non_heads.insert(parent);
                        }
                    }
                }
                Ok(base
                    .into_iter()
                    .filter(|id| !non_heads.contains(id))
                    .collect())
            }
            RevsetExpr::Ancestors(inner) => {
                let roots = self.eval(inner)?;
                ancestors_of(self.repo, roots)
            }
            RevsetExpr::Description(query) => {
                let needle = query.to_lowercase();
                let universe = self.all()?;
                let mut matched = HashSet::new();
                for id in universe {
                    let change = load_change(self.repo, &id)?;
                    let escaped = escape(&change.description);
                    if escaped.to_lowercase().contains(&needle) {
                        matched.insert(id);
                    }
                }
                Ok(matched)
            }
            RevsetExpr::Author(query) => {
                let needle = query.to_lowercase();
                let universe = self.all()?;
                let mut matched = HashSet::new();
                for id in universe {
                    let fields = self.ctx.author_fields(&id)?;
                    if fields
                        .iter()
                        .any(|field| field.to_lowercase().contains(&needle))
                    {
                        matched.insert(id);
                    }
                }
                Ok(matched)
            }
            RevsetExpr::Range { from, to } => {
                let upper = match to {
                    Some(sub) => {
                        let roots = self.eval(sub)?;
                        ancestors_of(self.repo, roots)?
                    }
                    None => self.all()?,
                };
                let lower = match from {
                    Some(sub) => {
                        let roots = self.eval(sub)?;
                        ancestors_of(self.repo, roots)?
                    }
                    None => HashSet::new(),
                };
                Ok(upper.into_iter().filter(|id| !lower.contains(id)).collect())
            }
            RevsetExpr::Union(lhs, rhs) => {
                let mut left = self.eval(lhs)?;
                let right = self.eval(rhs)?;
                left.extend(right);
                Ok(left)
            }
            RevsetExpr::Intersect(lhs, rhs) => {
                let left = self.eval(lhs)?;
                let right = self.eval(rhs)?;
                Ok(left.into_iter().filter(|id| right.contains(id)).collect())
            }
            RevsetExpr::Diff(lhs, rhs) => {
                let left = self.eval(lhs)?;
                let right = self.eval(rhs)?;
                Ok(left.into_iter().filter(|id| !right.contains(id)).collect())
            }
        }
    }
}

/// Signature-dependent tests: they record signed Operations, so they run in
/// both builds (the `backend_tests` marker of issue #20).
#[cfg(test)]
mod backend_tests {
    use pqvcs_kernel::record::op_type;

    use super::*;
    use crate::ops::record;
    use crate::ops::test_support::*;

    fn change_with_prefix(first: u8) -> ChangeId {
        let mut id = ChangeId::random().unwrap();
        id.0[0] = first;
        id
    }

    #[test]
    fn at_at_minus_and_main() {
        let mut f = fixture();
        init(&mut f);
        let parent = revision(&f.repo, ChangeId::random().unwrap(), None, b"p");
        let wc = revision(&f.repo, ChangeId::random().unwrap(), Some(&parent), b"wc");
        record(
            &f.repo,
            &mut f.idx,
            &f.device,
            op_type::SAVE,
            &view(&wc, Some(&parent)),
            &[parent.clone(), wc.clone()],
            None,
        )
        .unwrap();
        assert_eq!(resolve(&f.repo, &f.idx, "@").unwrap(), wc);
        assert_eq!(resolve(&f.repo, &f.idx, "@-").unwrap(), parent);
        assert_eq!(resolve(&f.repo, &f.idx, "main").unwrap(), parent);
    }

    #[test]
    fn at_minus_and_main_unset_are_unknown() {
        let mut f = fixture();
        init(&mut f);
        for expr in ["@-", "main"] {
            let err = resolve(&f.repo, &f.idx, expr).unwrap_err();
            assert!(matches!(err, CliError::UnknownRevision(e) if e == expr));
        }
    }

    #[test]
    fn change_prefix_names_the_latest_revision_including_rescues() {
        let mut f = fixture();
        init(&mut f);
        let c = change_with_prefix(0x12);
        let (_, first) = snapshot(&mut f, c, b"1");
        let (_, second) = snapshot(&mut f, c, b"2");
        assert_ne!(first, second);
        let prefix = &c.render()[..6];
        assert_eq!(resolve(&f.repo, &f.idx, prefix).unwrap(), second);

        // A Rescue_Revision has its own Change_ID and resolves by it.
        let rescued = change_with_prefix(0x34);
        let rescue = revision(&f.repo, rescued, Some(&second), b"rescued");
        let v = f.idx.current_view().cloned().unwrap();
        let v = View::decode(&f.repo.store().get(&v).unwrap()).unwrap();
        record(
            &f.repo,
            &mut f.idx,
            &f.device,
            op_type::RESCUE,
            &v,
            std::slice::from_ref(&rescue),
            None,
        )
        .unwrap();
        assert_eq!(resolve(&f.repo, &f.idx, &rescued.render()).unwrap(), rescue);
    }

    #[test]
    fn ambiguous_change_prefix_lists_candidates() {
        let mut f = fixture();
        init(&mut f);
        let a = change_with_prefix(0xab);
        let mut b = change_with_prefix(0xab);
        b.0[1] = a.0[1];
        snapshot(&mut f, a, b"a");
        snapshot(&mut f, b, b"b");
        let prefix = &a.render()[..4];
        match resolve(&f.repo, &f.idx, prefix).unwrap_err() {
            CliError::AmbiguousRevision {
                prefix: p,
                candidates,
            } => {
                assert_eq!(p, prefix);
                assert!(candidates.contains(&a.render()));
                assert!(candidates.contains(&b.render()));
            }
            other => panic!("expected ambiguity, got {other}"),
        }
    }

    #[test]
    fn revision_prefix_with_and_without_the_hash_name() {
        let mut f = fixture();
        init(&mut f);
        let (_, rev) = snapshot(&mut f, ChangeId::random().unwrap(), b"r");
        let hex = hex::encode(rev.digest());
        assert_eq!(resolve(&f.repo, &f.idx, &hex[..8]).unwrap(), rev);
        let named = format!("sha384:{}", &hex[..8]);
        assert_eq!(resolve(&f.repo, &f.idx, &named).unwrap(), rev);
        assert_eq!(resolve(&f.repo, &f.idx, &rev.render()).unwrap(), rev);
        for bad in [&hex[..5], "sha512:abcdef12", "ABCDEF12"] {
            let err = resolve(&f.repo, &f.idx, bad).unwrap_err();
            assert!(matches!(err, CliError::UnknownRevision(_)), "{bad}: {err}");
        }
    }

    #[test]
    fn ambiguous_revision_prefix_lists_at_most_five_candidates() {
        let mut f = fixture();
        init(&mut f);
        for i in 0..6u8 {
            snapshot(&mut f, ChangeId::random().unwrap(), &[i]);
        }
        assert_eq!(f.idx.revisions().len(), 7);
        // The empty prefix (below the minimum, so asked of the matcher
        // directly) matches all seven Revisions.
        match by_revision_prefix(&f.idx, "x", "x", "").unwrap_err() {
            CliError::AmbiguousRevision { prefix, candidates } => {
                assert_eq!(prefix, "x");
                let first: Vec<String> =
                    f.idx.revisions()[..5].iter().map(|r| r.render()).collect();
                assert_eq!(candidates, first);
            }
            other => panic!("expected ambiguity, got {other}"),
        }
    }

    #[test]
    fn short_or_unknown_prefixes_are_unknown() {
        let mut f = fixture();
        init(&mut f);
        let c = change_with_prefix(0x56);
        snapshot(&mut f, c, b"x");
        for expr in [&c.render()[..3], "kkkkkkkk", "@@", ""] {
            let err = resolve(&f.repo, &f.idx, expr).unwrap_err();
            assert!(matches!(err, CliError::UnknownRevision(_)), "{expr}: {err}");
        }
    }

    #[test]
    fn resolves_non_main_hyphenated_parked_and_kz_branch_names() {
        let mut f = fixture();
        init(&mut f);
        let r0 = revision(&f.repo, ChangeId::random().unwrap(), None, b"r0");
        let r1 = revision(&f.repo, ChangeId::random().unwrap(), Some(&r0), b"r1");
        let r2 = revision(&f.repo, ChangeId::random().unwrap(), Some(&r1), b"r2");
        let r3 = revision(&f.repo, ChangeId::random().unwrap(), Some(&r2), b"r3");
        // A Change_ID whose rendered prefix starts with "work".
        let nibbles = ChangeId::parse_prefix("work").unwrap();
        let mut work_change = ChangeId::random().unwrap();
        work_change.0[0] = (nibbles[0] << 4) | nibbles[1];
        work_change.0[1] = (nibbles[2] << 4) | nibbles[3];
        assert!(work_change.render().starts_with("work"));
        let r_collision = revision(&f.repo, work_change, Some(&r0), b"collision");
        let wc = revision(&f.repo, ChangeId::random().unwrap(), Some(&r3), b"wc");

        for rev in [&r0, &r1, &r2, &r_collision] {
            record(
                &f.repo,
                &mut f.idx,
                &f.device,
                op_type::SNAPSHOT,
                &view(rev, None),
                std::slice::from_ref(rev),
                None,
            )
            .unwrap();
        }
        let v = View::new(
            wc.clone(),
            vec![
                (b"main".to_vec(), r1.clone()),
                (b"topic".to_vec(), r2.clone()),
                (b"fix-auth".to_vec(), r3.clone()),
                (b"parked:HEAD:1".to_vec(), r2.clone()),
                (b"release/v1~rc1".to_vec(), r1.clone()),
                (b"work".to_vec(), r3.clone()),
            ],
        )
        .unwrap();
        record(
            &f.repo,
            &mut f.idx,
            &f.device,
            op_type::SAVE,
            &v,
            &[r3.clone(), wc.clone()],
            None,
        )
        .unwrap();

        assert_eq!(resolve(&f.repo, &f.idx, "main").unwrap(), r1);
        assert_eq!(resolve(&f.repo, &f.idx, "topic").unwrap(), r2);
        assert_eq!(resolve(&f.repo, &f.idx, "fix-auth").unwrap(), r3);
        assert_eq!(resolve(&f.repo, &f.idx, "parked:HEAD:1").unwrap(), r2);
        assert_eq!(resolve(&f.repo, &f.idx, "release/v1~rc1").unwrap(), r1);
        // Exact branch "work" beats Change_ID prefix "work" (k-z collision).
        assert_eq!(resolve(&f.repo, &f.idx, "work").unwrap(), r3);
        // Full Change_ID still resolves the colliding revision.
        assert_eq!(
            resolve(&f.repo, &f.idx, &work_change.render()).unwrap(),
            r_collision
        );
    }

    #[test]
    fn resolves_chained_parent_and_tilde_offsets_and_rejects_invalid_ones() {
        let mut f = fixture();
        init(&mut f);
        let r0 = revision(&f.repo, ChangeId::random().unwrap(), None, b"r0");
        let r1 = revision(&f.repo, ChangeId::random().unwrap(), Some(&r0), b"r1");
        let r2 = revision(&f.repo, ChangeId::random().unwrap(), Some(&r1), b"r2");
        let r3 = revision(&f.repo, ChangeId::random().unwrap(), Some(&r2), b"r3");
        let c3 = Change::decode(&f.repo.store().get(&r3).unwrap())
            .unwrap()
            .id;
        let wc = revision(&f.repo, ChangeId::random().unwrap(), Some(&r3), b"wc");

        for rev in [&r0, &r1, &r2] {
            record(
                &f.repo,
                &mut f.idx,
                &f.device,
                op_type::SNAPSHOT,
                &view(rev, None),
                std::slice::from_ref(rev),
                None,
            )
            .unwrap();
        }
        let v = View::new(
            wc.clone(),
            vec![
                (b"main".to_vec(), r3.clone()),
                (b"fix-auth".to_vec(), r3.clone()),
                (b"parked:HEAD:1".to_vec(), r2.clone()),
            ],
        )
        .unwrap();
        record(
            &f.repo,
            &mut f.idx,
            &f.device,
            op_type::SAVE,
            &v,
            &[r3.clone(), wc.clone()],
            None,
        )
        .unwrap();

        assert_eq!(resolve(&f.repo, &f.idx, "@-").unwrap(), r3);
        assert_eq!(resolve(&f.repo, &f.idx, "@--").unwrap(), r2);
        assert_eq!(resolve(&f.repo, &f.idx, "@---").unwrap(), r1);
        assert_eq!(resolve(&f.repo, &f.idx, "@----").unwrap(), r0);
        assert_eq!(resolve(&f.repo, &f.idx, "@~1").unwrap(), r3);
        assert_eq!(resolve(&f.repo, &f.idx, "@~2").unwrap(), r2);
        assert_eq!(resolve(&f.repo, &f.idx, "@~4").unwrap(), r0);
        assert_eq!(resolve(&f.repo, &f.idx, "@-~2").unwrap(), r1);
        assert_eq!(resolve(&f.repo, &f.idx, "@~2-").unwrap(), r1);

        assert_eq!(resolve(&f.repo, &f.idx, "main-").unwrap(), r2);
        assert_eq!(resolve(&f.repo, &f.idx, "main~3").unwrap(), r0);
        assert_eq!(resolve(&f.repo, &f.idx, "fix-auth-").unwrap(), r2);
        assert_eq!(resolve(&f.repo, &f.idx, "fix-auth--").unwrap(), r1);
        assert_eq!(resolve(&f.repo, &f.idx, "fix-auth~2").unwrap(), r1);
        assert_eq!(resolve(&f.repo, &f.idx, "parked:HEAD:1~2").unwrap(), r0);

        // Change_ID and Revision prefixes also accept offsets.
        let change_expr = format!("{}~2", &c3.render()[..6]);
        assert_eq!(resolve(&f.repo, &f.idx, &change_expr).unwrap(), r1);
        let rev_expr = format!("{}~2", &hex::encode(r3.digest())[..8]);
        assert_eq!(resolve(&f.repo, &f.idx, &rev_expr).unwrap(), r1);

        // Walking past root and invalid suffixes fail cleanly with UnknownRevision.
        for bad in [
            "@-----",
            "@~5",
            "main~4",
            "parked:HEAD:1~3",
            "@~0",
            "main~0",
            "@~",
            "@~abc",
            "@~-1",
            "@~+1",
            "@~999999999999999999999999999999",
            "~1",
            "-",
            "--",
        ] {
            let err = resolve(&f.repo, &f.idx, bad).unwrap_err();
            assert!(
                matches!(err, CliError::UnknownRevision(ref e) if e == bad),
                "{bad}: {err}"
            );
        }
    }

    fn merge_revision(
        repo: &Repo,
        parents: Vec<ObjectId>,
        description: &[u8],
        time: u64,
    ) -> ObjectId {
        let empty = repo
            .store()
            .put(
                &pqvcs_kernel::history::Tree::new(vec![])
                    .unwrap()
                    .encode()
                    .unwrap(),
            )
            .unwrap();
        let change = Change {
            id: ChangeId::random().unwrap(),
            parents,
            predecessors: vec![],
            tree: empty,
            description: description.to_vec(),
            time,
        };
        repo.store().put(&change.encode().unwrap()).unwrap()
    }

    struct MapAuthorContext(std::collections::HashMap<ObjectId, Vec<String>>);

    impl RevsetContext for MapAuthorContext {
        fn author_fields(&mut self, id: &ObjectId) -> Result<Vec<String>, CliError> {
            Ok(self.0.get(id).cloned().unwrap_or_default())
        }
    }

    #[test]
    fn resolve_set_evaluates_ranges_merges_functions_and_operators() {
        let mut f = fixture();
        init(&mut f);
        // DAG:
        //   r0 (root)
        //   ├─ a1 (desc: "base main")
        //   │   └─ a2 (desc: "fix auth")
        //   └─ b1 (desc: "feature work")
        //   m (parents: [a2, b1], desc: "merge feature fix")
        //   c1 (parent: r0, desc: "side branch")
        let r0 = merge_revision(&f.repo, vec![], b"root", 100);
        let a1 = merge_revision(&f.repo, vec![r0.clone()], b"base main", 200);
        let a2 = merge_revision(&f.repo, vec![a1.clone()], b"fix auth", 300);
        let b1 = merge_revision(&f.repo, vec![r0.clone()], b"feature work", 250);
        let m = merge_revision(
            &f.repo,
            vec![a2.clone(), b1.clone()],
            b"merge feature fix",
            400,
        );
        let c1 = merge_revision(&f.repo, vec![r0.clone()], b"side branch", 350);

        for rev in [&r0, &a1, &a2, &b1, &c1] {
            record(
                &f.repo,
                &mut f.idx,
                &f.device,
                op_type::SNAPSHOT,
                &view(rev, None),
                std::slice::from_ref(rev),
                None,
            )
            .unwrap();
        }
        let v = View::new(
            m.clone(),
            vec![
                (b"main".to_vec(), a1.clone()),
                (b"release/v1~rc1".to_vec(), c1.clone()),
                (b"fix-auth".to_vec(), a2.clone()),
            ],
        )
        .unwrap();
        record(
            &f.repo,
            &mut f.idx,
            &f.device,
            op_type::SNAPSHOT,
            &v,
            std::slice::from_ref(&m),
            None,
        )
        .unwrap();

        let mut author_map = std::collections::HashMap::new();
        author_map.insert(r0.clone(), vec!["you 111111111111".to_owned()]);
        author_map.insert(a1.clone(), vec!["you 111111111111".to_owned()]);
        author_map.insert(a2.clone(), vec!["agent a1a1a1a1 ci-bot".to_owned()]);
        author_map.insert(
            b1.clone(),
            vec![
                "other device 222222222222".to_owned(),
                "Alice <alice@example.com>".to_owned(),
            ],
        );
        author_map.insert(m.clone(), vec!["you 111111111111".to_owned()]);
        author_map.insert(c1.clone(), vec!["agent b2b2b2b2 reviewer".to_owned()]);
        let mut ctx = MapAuthorContext(author_map);

        let set = |revs: &[&ObjectId]| -> HashSet<ObjectId> {
            revs.iter().map(|r| (*r).clone()).collect()
        };

        // all() includes everything reachable from @ and all View::branches, including non-first merge parent b1.
        assert_eq!(
            resolve_set(&f.repo, &f.idx, "all()", &mut ctx).unwrap(),
            set(&[&r0, &a1, &a2, &b1, &m, &c1])
        );

        // heads() returns maximal nodes: m and c1 (a1 and a2 are ancestors of m).
        assert_eq!(
            resolve_set(&f.repo, &f.idx, "heads()", &mut ctx).unwrap(),
            set(&[&m, &c1])
        );

        // main..@ includes a2, b1 (non-first merge parent!), and m, excluding a1 and r0.
        assert_eq!(
            resolve_set(&f.repo, &f.idx, "main..@", &mut ctx).unwrap(),
            set(&[&a2, &b1, &m])
        );

        // ancestors(main) = {a1, r0}.
        assert_eq!(
            resolve_set(&f.repo, &f.idx, "ancestors(main)", &mut ctx).unwrap(),
            set(&[&a1, &r0])
        );

        // description(fix) matches a2 and m (case-insensitive).
        assert_eq!(
            resolve_set(&f.repo, &f.idx, "description(FIX)", &mut ctx).unwrap(),
            set(&[&a2, &m])
        );

        // Quoted description with spaces.
        assert_eq!(
            resolve_set(&f.repo, &f.idx, "description(\"feature work\")", &mut ctx).unwrap(),
            set(&[&b1])
        );

        // author(agent) matches a2 and c1; author(alice) matches unverified git author on b1.
        assert_eq!(
            resolve_set(&f.repo, &f.idx, "author(agent)", &mut ctx).unwrap(),
            set(&[&a2, &c1])
        );
        assert_eq!(
            resolve_set(&f.repo, &f.idx, "author(alice)", &mut ctx).unwrap(),
            set(&[&b1])
        );
        assert_eq!(
            resolve_set(&f.repo, &f.idx, "author(\"other device\")", &mut ctx).unwrap(),
            set(&[&b1])
        );

        // Set operators: &, |, ~, and parentheses.
        assert_eq!(
            resolve_set(&f.repo, &f.idx, "main..@ & description(fix)", &mut ctx).unwrap(),
            set(&[&a2, &m])
        );
        assert_eq!(
            resolve_set(&f.repo, &f.idx, "main..@ & author(agent)", &mut ctx).unwrap(),
            set(&[&a2])
        );
        assert_eq!(
            resolve_set(&f.repo, &f.idx, "main | fix-auth", &mut ctx).unwrap(),
            set(&[&a1, &a2])
        );
        assert_eq!(
            resolve_set(&f.repo, &f.idx, "all() ~ ancestors(@)", &mut ctx).unwrap(),
            set(&[&c1])
        );
        assert_eq!(
            resolve_set(&f.repo, &f.idx, "(main | fix-auth) ~ main", &mut ctx).unwrap(),
            set(&[&a2])
        );

        // Exact branch names containing `~`, `-`, `/` resolve cleanly alone and inside expressions.
        assert_eq!(
            resolve_set(&f.repo, &f.idx, "release/v1~rc1", &mut ctx).unwrap(),
            set(&[&c1])
        );
        assert_eq!(
            resolve_set(&f.repo, &f.idx, "release/v1~rc1..@", &mut ctx).unwrap(),
            set(&[&a1, &a2, &b1, &m])
        );
        assert_eq!(
            resolve_set(&f.repo, &f.idx, "fix-auth~1..fix-auth", &mut ctx).unwrap(),
            set(&[&a2])
        );

        // resolve_log_set expands bare symbols to ancestors(symbol), while keeping compound sets exact.
        assert_eq!(
            resolve_log_set(&f.repo, &f.idx, "main", &mut ctx).unwrap(),
            set(&[&a1, &r0])
        );
        assert_eq!(
            resolve_log_set(&f.repo, &f.idx, "heads()", &mut ctx).unwrap(),
            set(&[&m, &c1])
        );
    }

    #[test]
    fn resolve_set_rejects_invalid_syntax_cleanly() {
        let mut f = fixture();
        init(&mut f);
        let mut ctx = NoAuthorContext;
        for bad in [
            "",
            "   ",
            "..",
            "@..",
            "| @",
            "@ |",
            "@ &",
            "@ ~",
            "(@",
            "@)",
            "a..b..c",
            "all(@)",
            "ancestors()",
            "description()",
            "author()",
            "description(\"unterminated",
            "author('unterminated",
            "description(abc",
            "unknown_fn(@)",
            "@ @",
        ] {
            // Note: `@..` is valid unary range-from; skip it from invalid list below.
            if bad == "@.." {
                assert!(resolve_set(&f.repo, &f.idx, bad, &mut ctx).is_ok());
                continue;
            }
            let err = resolve_set(&f.repo, &f.idx, bad, &mut ctx).unwrap_err();
            assert!(
                matches!(err, CliError::InvalidRevset(_)),
                "expected InvalidRevset for {bad:?}, got {err:?}"
            );
        }
    }
}
