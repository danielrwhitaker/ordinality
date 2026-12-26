//! Revision resolution: `@`, local branches, prefixes, and parent offsets
//! (Requirements 11.6, 11.7).
//!
//! - `@` is the Working_Copy_Change's Revision in the current View.
//! - Any branch name in [`View::branches`] resolves to its Revision; exact
//!   branch matching runs before suffix splitting and before prefix matching,
//!   so names containing `-`, `~`, `^`, `/`, `:` or `k`–`z` letters resolve directly.
//! - A Change_ID prefix (letters `k` to `z`, at least 4) names that Change's
//!   latest Revision among all Revisions the Operation_Log names as created,
//!   Rescue_Revisions included.
//! - A Revision prefix (lowercase hex, at least 6, optionally after the
//!   Repository's hash name and a colon, such as `sha384:`) names the
//!   Revision whose digest starts with it.
//! - `run:<prefix>` resolves an Agent_Run by Run_ID hex prefix to the run's
//!   after-run working-copy Revision (and `run:<prefix>:before` resolves to
//!   the pre-run working-copy Revision, useful when a run spans multiple
//!   changes). Exact branch matching runs first, so branches literally named
//!   `run:...` still win.
//! - Any base revision may be followed by repeated `-` suffixes (such as `@-`,
//!   `@--`, `topic-`, `run:<prefix>-`), `~N` offsets with `N >= 1` (such as
//!   `@~2`, `main~3`, `run:<prefix>~2`) walking `Change.parents.first()`, or
//!   `^` / `^N` parent selectors with `N >= 1` (such as `@^`, `@^1`, `@^2`)
//!   selecting the 1-indexed parent.
//!
//! An unknown name or out-of-bounds parent walk is [`CliError::UnknownRevision`];
//! a prefix that matches more than one is [`CliError::AmbiguousRevision`] with
//! up to five candidates.
//!
//! shortcut: prefixes read every created Revision's Change from the store on
//! each call; add a Change_ID index to [`OpIndex`] if that shows in timings.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet, VecDeque};

use pqvcs_cli_core::diag::{closest_match, format_span_diagnostic};
use pqvcs_kernel::clock::{Clock, SystemClock};
use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::git::GitSyncRecord;
use pqvcs_kernel::hash::{HashAlgorithm, ObjectId};
use pqvcs_kernel::history::{Change, ChangeId, Tree, View};
use pqvcs_kernel::store::ObjectStore;
use pqvcs_kernel::KernelError;

use crate::diff_search::DiffFilter;
use crate::display::{escape, utf8_or_escape};
use crate::error::CliError;
use crate::ops::OpIndex;
use crate::prefs::{LayeredPreferences, MAX_REVSET_ALIAS_DEPTH};
use crate::repo::Repo;
use crate::tree_path::{self, TreeEntry};
use crate::wc::tree::TreeCache;
use crate::wc::tree_merge;

/// All 17 built-in revset function names, used for typo hints and help.
pub const REVSET_FUNCTIONS: &[&str] = &[
    "all",
    "heads",
    "ancestors",
    "descendants",
    "children",
    "parents",
    "conflicts",
    "files",
    "diff_contains",
    "empty",
    "merges",
    "description",
    "author",
    "agent",
    "mine",
    "after",
    "before",
];

/// Shortest Change_ID prefix accepted.
pub const MIN_CHANGE_PREFIX: usize = 4;
/// Shortest Revision prefix accepted, in hex digits.
pub const MIN_REVISION_PREFIX: usize = 6;
/// Most candidates listed for an ambiguous prefix.
const MAX_CANDIDATES: usize = 5;

/// One parent-selection suffix step parsed from a single-revision expression.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ParentStep {
    /// Walk `Change.parents.first()` this many times (`-` or `~N`).
    First(usize),
    /// Select the 1-indexed parent `Change.parents[n - 1]` (`^` or `^N`).
    Nth(usize),
}

/// Result of resolving a single-revision expression, including whether it
/// directly targets the live working-copy tip `@` (as opposed to an ancestor
/// such as `@~1`, a branch, a tag, or a hex/change ID).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResolvedRevision {
    /// Resolved revision object ID.
    pub id: ObjectId,
    /// `true` when the expression resolves directly to the live working-copy
    /// tip `@` (including through revset aliases) with no parent-offset walk.
    pub targets_working_copy: bool,
}

/// The Revision `expr` names.
pub fn resolve(repo: &Repo, idx: &OpIndex, expr: &str) -> Result<ObjectId, CliError> {
    let view = current_view_from(repo.store(), idx)?;
    resolve_with(repo, repo.store(), idx, view.as_ref(), expr)
}

/// The Revision `expr` names, reading objects from `store` and using `view` as
/// the effective current [`View`] (so dry-run overlays see unsaved edits).
pub fn resolve_with(
    repo: &Repo,
    store: &dyn ObjectStore,
    idx: &OpIndex,
    view: Option<&View>,
    expr: &str,
) -> Result<ObjectId, CliError> {
    resolve_with_metadata(repo, store, idx, view, expr).map(|resolved| resolved.id)
}

/// Like [`resolve_with`], also returning whether `expr` directly targets the
/// live working-copy tip `@` (including via revset aliases) rather than an
/// immutable ancestor, branch, tag, or revision/change ID.
pub fn resolve_with_metadata(
    repo: &Repo,
    store: &dyn ObjectStore,
    idx: &OpIndex,
    view: Option<&View>,
    expr: &str,
) -> Result<ResolvedRevision, CliError> {
    let remotes = current_remote_branches(repo, store, idx)?;
    let aliases = LayeredPreferences::load(Some(repo.dir()))?.revset_aliases();
    let mut seen = BTreeSet::new();
    let mut cache = HashMap::new();
    resolve_with_aliases_cached(
        store,
        repo.config().hash,
        repo.workspace_name().as_bytes(),
        idx,
        view,
        &remotes,
        expr,
        &aliases,
        &mut seen,
        0,
        &mut cache,
    )
}

#[allow(clippy::too_many_arguments)]
fn resolve_with_aliases_cached(
    store: &dyn ObjectStore,
    hash: HashAlgorithm,
    workspace_name: &[u8],
    idx: &OpIndex,
    view: Option<&View>,
    remotes: &BTreeMap<Vec<u8>, ObjectId>,
    expr: &str,
    aliases: &BTreeMap<String, String>,
    seen: &mut BTreeSet<String>,
    depth: usize,
    cache: &mut HashMap<ObjectId, Change>,
) -> Result<ResolvedRevision, CliError> {
    let unknown = || CliError::UnknownRevision(expr.to_owned());
    if expr.is_empty() {
        return Err(unknown());
    }
    let mut remaining = expr;
    let mut steps: Vec<ParentStep> = Vec::new();
    loop {
        if let Some(base) = resolve_exact_base(workspace_name, view, remotes, remaining) {
            let targets_working_copy = remaining == "@" && steps.is_empty();
            let id = walk_parents(store, base, &steps, expr, cache)?;
            return Ok(ResolvedRevision {
                id,
                targets_working_copy,
            });
        }
        if let Some(target) = aliases.get(remaining) {
            if !seen.insert(remaining.to_owned()) {
                return Err(CliError::InvalidRevset(format!(
                    "recursive revset alias '{}'",
                    escape(remaining.as_bytes())
                )));
            }
            if depth >= MAX_REVSET_ALIAS_DEPTH {
                seen.remove(remaining);
                return Err(CliError::InvalidRevset(format!(
                    "revset alias expansion exceeded maximum depth ({MAX_REVSET_ALIAS_DEPTH})"
                )));
            }
            let base = resolve_with_aliases_cached(
                store,
                hash,
                workspace_name,
                idx,
                view,
                remotes,
                target.trim(),
                aliases,
                seen,
                depth.saturating_add(1),
                cache,
            );
            seen.remove(remaining);
            let base = base?;
            let id = walk_parents(store, base.id, &steps, expr, cache)?;
            return Ok(ResolvedRevision {
                id,
                targets_working_copy: base.targets_working_copy && steps.is_empty(),
            });
        }
        if let Some(prefix) = remaining.strip_suffix('-') {
            if prefix.is_empty() {
                return Err(unknown());
            }
            steps.push(ParentStep::First(1));
            remaining = prefix;
            continue;
        }
        if let Some((prefix, count)) = strip_tilde_offset(remaining) {
            if prefix.is_empty() {
                return Err(unknown());
            }
            steps.push(ParentStep::First(count));
            remaining = prefix;
            continue;
        }
        if let Some((prefix, parent_idx)) = strip_caret_offset(remaining) {
            if prefix.is_empty() {
                return Err(unknown());
            }
            steps.push(ParentStep::Nth(parent_idx));
            remaining = prefix;
            continue;
        }
        let base = match resolve_prefix_base(store, hash, idx, view, remaining, expr, cache) {
            Ok(id) => id,
            Err(CliError::UnknownRevision(_)) if !remaining.starts_with("run:") => {
                return Err(unknown_revision_with_suggestion(
                    remaining, expr, view, remotes, aliases,
                ));
            }
            Err(other) => return Err(other),
        };
        let id = walk_parents(store, base, &steps, expr, cache)?;
        return Ok(ResolvedRevision {
            id,
            targets_working_copy: false,
        });
    }
}

/// Formats [`CliError::UnknownRevision`] with a closest-match suggestion from
/// local branches, remote branches, tags, and revset aliases when one is within
/// edit distance 2.
fn unknown_revision_with_suggestion(
    base: &str,
    full_expr: &str,
    view: Option<&View>,
    remotes: &BTreeMap<Vec<u8>, ObjectId>,
    aliases: &BTreeMap<String, String>,
) -> CliError {
    let Some(suggestion) = suggest_revision_symbol(base, view, remotes, aliases) else {
        return CliError::UnknownRevision(full_expr.to_owned());
    };
    CliError::UnknownRevision(format!(
        "{} (did you mean '{}'?)",
        escape(full_expr.as_bytes()),
        escape(suggestion.as_bytes())
    ))
}

fn suggest_revision_symbol(
    base: &str,
    view: Option<&View>,
    remotes: &BTreeMap<Vec<u8>, ObjectId>,
    aliases: &BTreeMap<String, String>,
) -> Option<String> {
    if base.is_empty() || base.contains(['~', '^']) {
        return None;
    }
    if let Some(tag_query) = base.strip_prefix("tag:") {
        let view = view?;
        let candidates: Vec<String> = view
            .tags()
            .iter()
            .map(|(name, _)| utf8_or_escape(name).into_owned())
            .collect();
        return closest_match(tag_query, candidates.iter().map(String::as_str), 2)
            .map(|m| format!("tag:{m}"));
    }
    if let Some((prefix, remote_query)) = base
        .strip_prefix("remote:")
        .map(|q| ("remote:", q))
        .or_else(|| {
            base.strip_prefix("refs/remotes/")
                .map(|q| ("refs/remotes/", q))
        })
    {
        let candidates: Vec<String> = remotes
            .keys()
            .map(|name| utf8_or_escape(name).into_owned())
            .collect();
        return closest_match(remote_query, candidates.iter().map(String::as_str), 2)
            .map(|m| format!("{prefix}{m}"));
    }
    let mut candidates: Vec<String> = Vec::new();
    if let Some(view) = view {
        for (name, _) in view.branches() {
            candidates.push(utf8_or_escape(name).into_owned());
        }
        for (name, _) in view.tags() {
            candidates.push(utf8_or_escape(name).into_owned());
        }
    }
    for name in remotes.keys() {
        candidates.push(utf8_or_escape(name).into_owned());
    }
    for name in aliases.keys() {
        candidates.push(name.clone());
    }
    closest_match(base, candidates.iter().map(String::as_str), 2).map(str::to_owned)
}

/// Resolves `@`, `tag:<name>`, `remote:<name>`, `refs/remotes/<name>`, or an
/// exact local branch, tag, or remote-tracking branch name.
/// When a local branch collides with a tag or remote-tracking ref, the local
/// branch takes precedence; `tag:<name>`, `remote:<name>`, and
/// `refs/remotes/<name>` disambiguate explicitly.
fn resolve_exact_base(
    workspace_name: &[u8],
    view: Option<&View>,
    remotes: &BTreeMap<Vec<u8>, ObjectId>,
    name: &str,
) -> Option<ObjectId> {
    if let Some(remote_name) = name
        .strip_prefix("remote:")
        .or_else(|| name.strip_prefix("refs/remotes/"))
    {
        return remotes.get(remote_name.as_bytes()).cloned();
    }
    if let Some(view) = view {
        if name == "@" {
            return view.workspace(workspace_name).cloned();
        }
        if let Some(tag_name) = name.strip_prefix("tag:") {
            return view.tag(tag_name.as_bytes()).cloned();
        }
        if let Some(rev) = view
            .branch(name.as_bytes())
            .or_else(|| view.tag(name.as_bytes()))
        {
            return Some(rev.clone());
        }
    }
    remotes.get(name.as_bytes()).cloned()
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

/// Strips a trailing `^` (parent 1) or `^N` offset with `N >= 1` (ASCII digits only).
fn strip_caret_offset(expr: &str) -> Option<(&str, usize)> {
    if let Some(prefix) = expr.strip_suffix('^') {
        return Some((prefix, 1));
    }
    let (prefix, digits) = expr.rsplit_once('^')?;
    if digits.is_empty() || !digits.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let parent_idx: usize = digits.parse().ok()?;
    (parent_idx > 0).then_some((prefix, parent_idx))
}

/// Resolves a `run:<prefix>`, Change_ID, or Revision prefix base.
fn resolve_prefix_base(
    store: &dyn ObjectStore,
    hash: HashAlgorithm,
    idx: &OpIndex,
    view: Option<&View>,
    base: &str,
    full_expr: &str,
    cache: &mut HashMap<ObjectId, Change>,
) -> Result<ObjectId, CliError> {
    if let Some(run_spec) = base.strip_prefix("run:") {
        return by_run_prefix(store, idx, run_spec, full_expr);
    }
    if let Some(nibbles) = ChangeId::parse_prefix(base) {
        if nibbles.len() >= MIN_CHANGE_PREFIX {
            return by_change_prefix(store, idx, view, base, full_expr, &nibbles, cache);
        }
    } else if let Some(digits) = revision_digits(hash, base) {
        return by_revision_prefix(idx, view, base, full_expr, digits);
    }
    Err(CliError::UnknownRevision(full_expr.to_owned()))
}

/// Resolves `run:<prefix>` to the run's after-run working-copy Revision, or
/// `run:<prefix>:before` to its pre-run working-copy Revision.
fn by_run_prefix(
    store: &dyn ObjectStore,
    idx: &OpIndex,
    run_spec: &str,
    full_expr: &str,
) -> Result<ObjectId, CliError> {
    let (prefix, before) = match run_spec.strip_suffix(":before") {
        Some(prefix) => (prefix, true),
        None => (run_spec, false),
    };
    let start = crate::ops::resolve_run(idx, prefix)?;
    let view_id = if before {
        start
            .input_view
            .as_ref()
            .ok_or_else(|| CliError::UnknownRevision(full_expr.to_owned()))?
    } else {
        let end = crate::ops::run_end(idx, start);
        &end.output_view
    };
    let bytes = store.get(view_id)?;
    let view = View::decode(&bytes).map_err(KernelError::from)?;
    Ok(view.working_copy)
}

/// Applies parent steps (stored in reverse right-to-left strip order) starting
/// from `start`.
fn walk_parents(
    store: &dyn ObjectStore,
    mut current: ObjectId,
    reversed_steps: &[ParentStep],
    expr: &str,
    cache: &mut HashMap<ObjectId, Change>,
) -> Result<ObjectId, CliError> {
    for &step in reversed_steps.iter().rev() {
        match step {
            ParentStep::First(count) => {
                for _ in 0..count {
                    current = load_change_cached(store, &current, cache)?
                        .parents
                        .first()
                        .cloned()
                        .ok_or_else(|| CliError::UnknownRevision(expr.to_owned()))?;
                }
            }
            ParentStep::Nth(parent_idx) => {
                let zero_idx = parent_idx
                    .checked_sub(1)
                    .ok_or_else(|| CliError::UnknownRevision(expr.to_owned()))?;
                current = load_change_cached(store, &current, cache)?
                    .parents
                    .get(zero_idx)
                    .cloned()
                    .ok_or_else(|| CliError::UnknownRevision(expr.to_owned()))?;
            }
        }
    }
    Ok(current)
}

/// The hex digits of a Revision prefix, or `None` if `expr` isn't one.
fn revision_digits(hash: HashAlgorithm, expr: &str) -> Option<&str> {
    let name = hash.name();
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
    view: Option<&View>,
    prefix: &str,
    full_expr: &str,
    digits: &str,
) -> Result<ObjectId, CliError> {
    let extra_wc = view
        .map(|v| &v.working_copy)
        .filter(|wc| !idx.revisions().contains(wc));
    let matches: Vec<&ObjectId> = idx
        .revisions()
        .iter()
        .chain(extra_wc)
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
    store: &dyn ObjectStore,
    idx: &OpIndex,
    view: Option<&View>,
    prefix: &str,
    full_expr: &str,
    nibbles: &[u8],
    cache: &mut HashMap<ObjectId, Change>,
) -> Result<ObjectId, CliError> {
    // Each matching Change_ID with its latest Revision, in first-seen order.
    let extra_wc = view
        .map(|v| &v.working_copy)
        .filter(|wc| !idx.revisions().contains(wc));
    let mut found: Vec<(ChangeId, ObjectId)> = Vec::new();
    for rev in idx.revisions().iter().chain(extra_wc) {
        let id = load_change_cached(store, rev, cache)?.id;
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
fn current_view_from(store: &dyn ObjectStore, idx: &OpIndex) -> Result<Option<View>, CliError> {
    let Some(id) = idx.current_view() else {
        return Ok(None);
    };
    let bytes = store.get(id)?;
    Ok(Some(View::decode(&bytes).map_err(KernelError::from)?))
}

fn load_change_cached<'a>(
    store: &dyn ObjectStore,
    id: &ObjectId,
    cache: &'a mut HashMap<ObjectId, Change>,
) -> Result<&'a Change, CliError> {
    if !cache.contains_key(id) {
        let bytes = store.get(id)?;
        let change = Change::decode(&bytes).map_err(KernelError::from)?;
        cache.insert(id.clone(), change);
    }
    cache
        .get(id)
        .ok_or_else(|| KernelError::NotFound(id.clone()).into())
}

/// Remote-tracking refs from the latest `GitSyncRecord`, mapped to Revisions.
fn current_remote_branches(
    repo: &Repo,
    store: &dyn ObjectStore,
    idx: &OpIndex,
) -> Result<BTreeMap<Vec<u8>, ObjectId>, CliError> {
    let Some(latest_sync_id) = idx.git_syncs().last() else {
        return Ok(BTreeMap::new());
    };
    let latest_sync =
        GitSyncRecord::decode(&store.get(latest_sync_id)?).map_err(KernelError::from)?;
    if !latest_sync
        .refs()
        .iter()
        .any(|(name, _)| crate::git::drift::remote_branch_for_ref(name).is_some())
    {
        return Ok(BTreeMap::new());
    }
    Ok(crate::git::mapping::load(repo, idx)?.remote_branches())
}

/// Metadata lookup used by revset predicates such as `author(...)`, `mine()`,
/// and `agent(...)`.
pub trait RevsetContext {
    /// Text fields searched by `author(text)` for `id` (such as the verified
    /// signer label and any unverified Git author metadata).
    fn author_fields(&mut self, id: &ObjectId) -> Result<Vec<String>, CliError>;

    /// Whether `id` was created by an Operation signed by this computer's
    /// local `Device_Key` (never true for agent runs or unverified Git author
    /// metadata).
    fn is_mine(&mut self, _id: &ObjectId) -> Result<bool, CliError> {
        Ok(false)
    }

    /// Agent metadata for `id` when it was created by an Operation signed
    /// under an `Agent_Run` (never matches unverified Git author metadata).
    /// Returns `Some(fields)` containing the run ID hex, escaped workload ID
    /// (when available), and agent signer label; returns `None` for non-agent
    /// revisions.
    fn agent_fields(&mut self, _id: &ObjectId) -> Result<Option<Vec<String>>, CliError> {
        Ok(None)
    }
}

/// A [`RevsetContext`] that provides no author, device-key, or agent metadata.
#[derive(Debug, Default)]
pub struct NoAuthorContext;

impl RevsetContext for NoAuthorContext {
    fn author_fields(&mut self, _id: &ObjectId) -> Result<Vec<String>, CliError> {
        Ok(Vec::new())
    }
}

mod date;
pub use date::{parse_date_spec, DateBound, DateSpec};

/// Parses a repository-relative path string for `files(path)` and
/// `diff_contains(..., path)` into path components.
///
/// Both `/` and `\` are treated as path separators across platforms so
/// Windows-style relative paths work consistently in revset queries.
/// Literal backslashes in filenames are not supported (matching prior
/// rejection of `\`). Absolute paths (leading `/` or `\`), Windows
/// drive-letter prefixes (such as `C:\...` or `C:...`), empty paths, and
/// `..` traversal components are rejected.
fn parse_revset_path(raw: &str) -> Result<Vec<Vec<u8>>, CliError> {
    let trimmed = raw.trim();
    let invalid = || {
        CliError::InvalidRevset(format!(
            "invalid path '{}' in files(...)",
            escape(trimmed.as_bytes())
        ))
    };
    if trimmed.is_empty()
        || trimmed.starts_with('/')
        || trimmed.starts_with('\\')
        || has_windows_drive_prefix(trimmed)
    {
        return Err(invalid());
    }
    let mut parts: Vec<Vec<u8>> = Vec::new();
    for comp in trimmed.split(['/', '\\']) {
        match comp {
            "" | "." => continue,
            ".." => return Err(invalid()),
            other => parts.push(other.as_bytes().to_vec()),
        }
    }
    if parts.is_empty() {
        return Err(invalid());
    }
    Ok(parts)
}

fn has_windows_drive_prefix(s: &str) -> bool {
    let bytes = s.as_bytes();
    matches!(
        (bytes.first(), bytes.get(1)),
        (Some(drive), Some(b':')) if drive.is_ascii_alphabetic()
    )
}

/// All Revisions reachable from `view.working_copy`, every branch in
/// `View::branches`, and every tag in `View::tags`, following every parent in
/// `Change.parents`.
pub fn all_reachable(repo: &Repo, idx: &OpIndex) -> Result<HashSet<ObjectId>, CliError> {
    let mut cache = HashMap::new();
    all_reachable_cached(repo, repo.store(), idx, &mut cache)
}

/// All Revisions reachable from `view` using `store`.
pub fn all_reachable_with(
    store: &dyn ObjectStore,
    view: Option<&View>,
) -> Result<HashSet<ObjectId>, CliError> {
    let mut cache = HashMap::new();
    all_reachable_with_remotes_cached(store, view, &BTreeMap::new(), &mut cache)
}

/// All Revisions reachable from `view.working_copy`, every branch in
/// `View::branches`, and every tag in `View::tags`, populating `cache` so
/// callers can reuse decoded `Change` structs without re-reading from `store`.
pub fn all_reachable_cached(
    repo: &Repo,
    store: &dyn ObjectStore,
    idx: &OpIndex,
    cache: &mut HashMap<ObjectId, Change>,
) -> Result<HashSet<ObjectId>, CliError> {
    let view = current_view_from(store, idx)?;
    let remotes = current_remote_branches(repo, store, idx)?;
    all_reachable_with_remotes_cached(store, view.as_ref(), &remotes, cache)
}

fn all_reachable_with_remotes_cached(
    store: &dyn ObjectStore,
    view: Option<&View>,
    remotes: &BTreeMap<Vec<u8>, ObjectId>,
    cache: &mut HashMap<ObjectId, Change>,
) -> Result<HashSet<ObjectId>, CliError> {
    let Some(view) = view else {
        return Ok(HashSet::new());
    };
    let mut roots = Vec::with_capacity(
        view.branches()
            .len()
            .saturating_add(view.tags().len())
            .saturating_add(view.workspaces().len())
            .saturating_add(remotes.len())
            .saturating_add(1),
    );
    roots.push(view.working_copy.clone());
    for (_, rev) in view.workspaces() {
        roots.push(rev.clone());
    }
    for (_, rev) in view.branches() {
        roots.push(rev.clone());
    }
    for (_, rev) in view.tags() {
        roots.push(rev.clone());
    }
    for rev in remotes.values() {
        roots.push(rev.clone());
    }
    ancestors_of_cached(store, roots, cache)
}

/// All Revisions reachable from `roots` (inclusive), walking every parent in
/// `Change.parents`.
pub fn ancestors_of(
    repo: &Repo,
    roots: impl IntoIterator<Item = ObjectId>,
) -> Result<HashSet<ObjectId>, CliError> {
    ancestors_of_with(repo.store(), roots)
}

/// All Revisions reachable from `roots` (inclusive), reading `Change` objects
/// from `store`.
pub fn ancestors_of_with(
    store: &dyn ObjectStore,
    roots: impl IntoIterator<Item = ObjectId>,
) -> Result<HashSet<ObjectId>, CliError> {
    let mut cache = HashMap::new();
    ancestors_of_cached(store, roots, &mut cache)
}

/// All Revisions reachable from `roots` (inclusive), populating `cache` so
/// each visited `Change` is decoded once and reused by callers.
pub fn ancestors_of_cached(
    store: &dyn ObjectStore,
    roots: impl IntoIterator<Item = ObjectId>,
    cache: &mut HashMap<ObjectId, Change>,
) -> Result<HashSet<ObjectId>, CliError> {
    let mut seen = HashSet::new();
    let mut stack: Vec<ObjectId> = roots.into_iter().collect();
    while let Some(id) = stack.pop() {
        if !seen.insert(id.clone()) {
            continue;
        }
        let parents = load_change_cached(store, &id, cache)?.parents.clone();
        for parent in parents {
            if !seen.contains(&parent) {
                stack.push(parent);
            }
        }
    }
    Ok(seen)
}

/// Evaluates a composable revset expression to its exact set of Revisions.
///
/// Supports single-revision atoms (`@`, exact branches, prefixes, `-`/`~N`/`^N`
/// offsets), ranges (`A..B`, `..B`, `A..`), functions (`all()`, `heads([x])`,
/// `ancestors(x)`, `descendants(x)`, `children(x)`, `parents(x)`,
/// `conflicts()`, `files(path)`, `diff_contains(pattern[, path])`, `empty()`,
/// `merges()`, `description(text)`, `author(text)`, `agent([query])`,
/// `mine()`, `after(date)`, `before(date)`), parentheses, and set operators
/// (`|`, `&`, `~`).
pub fn resolve_set(
    repo: &Repo,
    idx: &OpIndex,
    expr: &str,
    ctx: &mut impl RevsetContext,
) -> Result<HashSet<ObjectId>, CliError> {
    let view = current_view_from(repo.store(), idx)?;
    resolve_set_with(repo, repo.store(), idx, view.as_ref(), expr, ctx)
}

/// Evaluates a composable revset expression using `store` and an explicit
/// effective [`View`].
pub fn resolve_set_with(
    repo: &Repo,
    store: &dyn ObjectStore,
    idx: &OpIndex,
    view: Option<&View>,
    expr: &str,
    ctx: &mut impl RevsetContext,
) -> Result<HashSet<ObjectId>, CliError> {
    let mut cache = HashMap::new();
    let remotes = current_remote_branches(repo, store, idx)?;
    let aliases = LayeredPreferences::load(Some(repo.dir()))?.revset_aliases();
    let mut seen = BTreeSet::new();
    let ast = parse_revset_with_aliases(expr, view, &remotes, &aliases, &mut seen, 0)?;
    let mut eval = Evaluator {
        store,
        hash: repo.config().hash,
        workspace_name: repo.workspace_name().as_bytes(),
        idx,
        view,
        remotes: &remotes,
        ctx,
        aliases: &aliases,
        all_cache: None,
        changes: &mut cache,
        children_cache: None,
        now_ms: SystemClock.now(),
    };
    eval.eval(&ast)
}

/// Evaluates a revset expression for `ord log -r`: a bare single-revision
/// expression (such as `main`, `@~2`, `@^2`, or `parked:HEAD:1`) expands to
/// `ancestors(rev)` so `ord log -r REV` walks history from `REV`, while
/// compound expressions (`A..B`, `all()`, `heads()`, `description(...)`,
/// `author(...)`, `conflicts()`, `|`, `&`, `~`, etc.) evaluate to their exact set.
pub fn resolve_log_set(
    repo: &Repo,
    idx: &OpIndex,
    expr: &str,
    ctx: &mut impl RevsetContext,
) -> Result<HashSet<ObjectId>, CliError> {
    let aliases = LayeredPreferences::load(Some(repo.dir()))?.revset_aliases();
    let mut cache = HashMap::new();
    resolve_log_set_cached(repo, repo.store(), idx, expr, &aliases, ctx, &mut cache)
}

/// Evaluates a revset expression for `ord log -r`, populating `cache` with
/// every `Change` decoded during evaluation.
pub fn resolve_log_set_cached(
    repo: &Repo,
    store: &dyn ObjectStore,
    idx: &OpIndex,
    expr: &str,
    aliases: &BTreeMap<String, String>,
    ctx: &mut impl RevsetContext,
    cache: &mut HashMap<ObjectId, Change>,
) -> Result<HashSet<ObjectId>, CliError> {
    let view = current_view_from(store, idx)?;
    let remotes = current_remote_branches(repo, store, idx)?;
    let mut seen = BTreeSet::new();
    let ast = parse_revset_with_aliases(expr, view.as_ref(), &remotes, aliases, &mut seen, 0)?;
    let effective = match ast {
        RevsetExpr::Symbol(sym) => RevsetExpr::Ancestors(Box::new(RevsetExpr::Symbol(sym))),
        other => other,
    };
    let mut eval = Evaluator {
        store,
        hash: repo.config().hash,
        workspace_name: repo.workspace_name().as_bytes(),
        idx,
        view: view.as_ref(),
        remotes: &remotes,
        ctx,
        aliases,
        all_cache: None,
        changes: cache,
        children_cache: None,
        now_ms: SystemClock.now(),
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
    Descendants(Box<RevsetExpr>),
    Children(Box<RevsetExpr>),
    Parents(Box<RevsetExpr>),
    Conflicts,
    Files(Vec<Vec<u8>>),
    DiffContains {
        pattern: String,
        path: Option<Vec<Vec<u8>>>,
    },
    Empty,
    Merges,
    Description(String),
    Author(String),
    Agent(Option<String>),
    Mine,
    After(DateSpec),
    Before(DateSpec),
    Range {
        from: Option<Box<RevsetExpr>>,
        to: Option<Box<RevsetExpr>>,
    },
    Union(Box<RevsetExpr>, Box<RevsetExpr>),
    Intersect(Box<RevsetExpr>, Box<RevsetExpr>),
    Diff(Box<RevsetExpr>, Box<RevsetExpr>),
}

/// Parses `input` into a [`RevsetExpr`], checking exact branch and remote ref
/// names before operator splitting and revset alias expansion.
fn parse_revset_with_aliases(
    input: &str,
    view: Option<&View>,
    remotes: &BTreeMap<Vec<u8>, ObjectId>,
    aliases: &BTreeMap<String, String>,
    seen: &mut BTreeSet<String>,
    depth: usize,
) -> Result<RevsetExpr, CliError> {
    let trimmed = input.trim();
    if trimmed.is_empty() {
        return Err(CliError::InvalidRevset(format_span_diagnostic(
            input,
            0,
            input.len(),
            "empty revset expression",
            Some("provide a revision or revset such as '@', 'main', or 'all()'"),
        )));
    }
    // Exact branch or remote ref name (or offset on one) takes priority over
    // operator ambiguity and revset aliases so names containing `-`, `~`,
    // `/`, `:` resolve cleanly.
    if is_exact_ref_or_offset(view, remotes, trimmed) {
        return Ok(RevsetExpr::Symbol(trimmed.to_owned()));
    }
    let mut parser = Parser {
        source: input,
        offset: 0,
        view,
        remotes,
        aliases,
        seen,
        depth,
    };
    let expr = parser.parse_union()?;
    parser.skip_ws();
    if !parser.rest().is_empty() {
        return Err(parser.error_at(
            parser.offset,
            parser.source.len(),
            &format!(
                "unexpected trailing token '{}'",
                escape(parser.rest().as_bytes())
            ),
            Some("check operators ('|', '&', '~', '..') or run 'ord help revsets'"),
        ));
    }
    Ok(expr)
}

/// Whether `word` is an exact branch or remote-tracking ref name (or followed
/// by `-` / `~N` / `^` / `^N` parent offsets).
fn is_exact_ref_or_offset(
    view: Option<&View>,
    remotes: &BTreeMap<Vec<u8>, ObjectId>,
    word: &str,
) -> bool {
    let mut remaining = word;
    loop {
        let is_branch = view.is_some_and(|v| v.branch(remaining.as_bytes()).is_some());
        let is_remote = remotes.contains_key(remaining.as_bytes())
            || remaining
                .strip_prefix("remote:")
                .or_else(|| remaining.strip_prefix("refs/remotes/"))
                .is_some_and(|r| remotes.contains_key(r.as_bytes()));
        if is_branch || is_remote {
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
        if let Some((prefix, _)) = strip_caret_offset(remaining) {
            if prefix.is_empty() {
                return false;
            }
            remaining = prefix;
            continue;
        }
        return false;
    }
}

/// A parsed string argument paired with its `[start, end)` byte span in the source.
type SpannedString = (String, usize, usize);

struct Parser<'a> {
    source: &'a str,
    offset: usize,
    view: Option<&'a View>,
    remotes: &'a BTreeMap<Vec<u8>, ObjectId>,
    aliases: &'a BTreeMap<String, String>,
    seen: &'a mut BTreeSet<String>,
    depth: usize,
}

impl<'a> Parser<'a> {
    fn rest(&self) -> &'a str {
        self.source.get(self.offset..).unwrap_or("")
    }

    fn advance(&mut self, bytes: usize) {
        self.offset = self.offset.saturating_add(bytes).min(self.source.len());
    }

    fn eat(&mut self, prefix: &str) -> bool {
        if self.rest().starts_with(prefix) {
            self.advance(prefix.len());
            true
        } else {
            false
        }
    }

    fn skip_ws(&mut self) {
        let rest = self.rest();
        let trimmed = rest.trim_start();
        self.advance(rest.len().saturating_sub(trimmed.len()));
    }

    fn error_at(&self, start: usize, end: usize, message: &str, hint: Option<&str>) -> CliError {
        CliError::InvalidRevset(format_span_diagnostic(
            self.source,
            start,
            end,
            message,
            hint,
        ))
    }

    /// Precedence 1 (lowest): `a | b | c`
    fn parse_union(&mut self) -> Result<RevsetExpr, CliError> {
        let mut lhs = self.parse_intersect_diff()?;
        loop {
            self.skip_ws();
            if self.eat("|") {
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
            if self.eat("&") {
                let rhs = self.parse_range()?;
                lhs = RevsetExpr::Intersect(Box::new(lhs), Box::new(rhs));
            } else if self.eat("~") {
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
        let op_start = self.offset;
        if self.eat("..") {
            let op_end = self.offset;
            self.skip_ws();
            if self.rest().is_empty()
                || self.rest().starts_with(['|', '&', '~', ')'])
                || self.rest().starts_with("..")
            {
                return Err(self.error_at(
                    op_start,
                    op_end,
                    "expected revision after '..'",
                    Some("use '..B' for ancestors of B or 'A..B' for a range"),
                ));
            }
            let to = self.parse_primary()?;
            self.skip_ws();
            if self.rest().starts_with("..") {
                return Err(self.error_at(
                    self.offset,
                    self.offset.saturating_add(2),
                    "chained '..' range operators are not allowed",
                    Some("group sub-expressions with parentheses or combine ranges with '|' / '&'"),
                ));
            }
            return Ok(RevsetExpr::Range {
                from: None,
                to: Some(Box::new(to)),
            });
        }

        let lhs = self.parse_primary()?;
        self.skip_ws();
        if self.eat("..") {
            self.skip_ws();
            if self.rest().starts_with("..") {
                return Err(self.error_at(
                    self.offset,
                    self.offset.saturating_add(2),
                    "chained '..' range operators are not allowed",
                    Some("group sub-expressions with parentheses or combine ranges with '|' / '&'"),
                ));
            }
            let to = if self.rest().is_empty() || self.rest().starts_with(['|', '&', '~', ')']) {
                None
            } else {
                let rhs = self.parse_primary()?;
                self.skip_ws();
                if self.rest().starts_with("..") {
                    return Err(self.error_at(
                        self.offset,
                        self.offset.saturating_add(2),
                        "chained '..' range operators are not allowed",
                        Some(
                            "group sub-expressions with parentheses or combine ranges with '|' / '&'",
                        ),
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
        if self.rest().is_empty() {
            return Err(self.error_at(
                self.offset,
                self.offset,
                "unexpected end of revset expression",
                Some("expected a revision, function call, or '(...)'"),
            ));
        }
        if self.rest().starts_with('(') {
            let lparen = self.offset;
            self.advance(1);
            let inner = self.parse_union()?;
            self.skip_ws();
            if !self.eat(")") {
                return Err(self.error_at(
                    lparen,
                    lparen.saturating_add(1),
                    "unclosed '('",
                    Some("add a matching ')' to close the group"),
                ));
            }
            return Ok(inner);
        }
        if self.rest().starts_with(['|', '&', '~', ')']) {
            let ch = self.rest().chars().next().unwrap_or('?');
            let mut utf8_buf = [0u8; 4];
            let ch_escaped = escape(ch.encode_utf8(&mut utf8_buf).as_bytes());
            return Err(self.error_at(
                self.offset,
                self.offset.saturating_add(ch.len_utf8()),
                &format!("unexpected '{ch_escaped}'"),
                Some("expected a revision, function call, or '(...)'"),
            ));
        }

        // Scan up to the next whitespace, delimiter, or `..`.
        let word_start = self.offset;
        let word_len = find_word_end(self.rest());
        let word_end = word_start.saturating_add(word_len);
        let word = self.source.get(word_start..word_end).ok_or_else(|| {
            self.error_at(
                word_start,
                self.source.len(),
                "malformed revset token",
                Some("run 'ord help revsets' for supported syntax"),
            )
        })?;
        let after_word = self.source.get(word_end..).unwrap_or("");

        if after_word.starts_with('(') {
            let lparen = word_end;
            self.offset = lparen.saturating_add(1);
            return self.parse_function(word, word_start, word_end, lparen);
        }

        // Exact branch or remote ref name (or + parent offset) wins before splitting on `~`.
        if is_exact_ref_or_offset(self.view, self.remotes, word) {
            self.offset = word_end;
            return Ok(RevsetExpr::Symbol(word.to_owned()));
        }

        // Expand exact revset alias (when not shadowed by a branch, tag, or remote ref).
        if resolve_exact_base(View::DEFAULT_WORKSPACE, self.view, self.remotes, word).is_none()
            && let Some(target) = self.aliases.get(word)
        {
            if !self.seen.insert(word.to_owned()) {
                return Err(self.error_at(
                    word_start,
                    word_end,
                    &format!("recursive revset alias '{}'", escape(word.as_bytes())),
                    Some("remove the cycle from your revset alias definition"),
                ));
            }
            if self.depth >= MAX_REVSET_ALIAS_DEPTH {
                self.seen.remove(word);
                return Err(self.error_at(
                    word_start,
                    word_end,
                    &format!(
                        "revset alias expansion exceeded maximum depth ({MAX_REVSET_ALIAS_DEPTH})"
                    ),
                    Some("simplify nested revset alias definitions"),
                ));
            }
            let expanded = parse_revset_with_aliases(
                target,
                self.view,
                self.remotes,
                self.aliases,
                self.seen,
                self.depth.saturating_add(1),
            );
            self.seen.remove(word);
            self.offset = word_end;
            return expanded;
        }

        // Split on the first `~` that is NOT a `~N` parent offset (where N is ASCII digits).
        if let Some(tilde_pos) = find_diff_tilde(word) {
            let prefix = word.get(..tilde_pos).unwrap_or("");
            if prefix.is_empty() {
                return Err(self.error_at(
                    word_start,
                    word_start.saturating_add(1),
                    "unexpected '~'",
                    Some("use 'A ~ B' for set difference or 'A~N' for Nth first-parent"),
                ));
            }
            self.offset = word_start.saturating_add(tilde_pos);
            return Ok(RevsetExpr::Symbol(prefix.to_owned()));
        }

        self.offset = word_end;
        Ok(RevsetExpr::Symbol(word.to_owned()))
    }

    fn parse_zero_arg(&mut self, name: &str) -> Result<(), CliError> {
        self.skip_ws();
        if self.eat(")") {
            return Ok(());
        }
        let end = self
            .rest()
            .find(')')
            .map_or(self.source.len(), |pos| self.offset.saturating_add(pos));
        Err(self.error_at(
            self.offset,
            end.max(self.offset.saturating_add(1)),
            &format!("{name}() does not take arguments"),
            Some(&format!("call '{name}()' with empty parentheses")),
        ))
    }

    fn parse_single_expr_arg(&mut self, name: &str, lparen: usize) -> Result<RevsetExpr, CliError> {
        self.skip_ws();
        if self.rest().starts_with(')') {
            return Err(self.error_at(
                self.offset,
                self.offset.saturating_add(1),
                &format!("{name}(...) requires an argument"),
                Some(&format!("pass a revision or revset, e.g. '{name}(@)'")),
            ));
        }
        let inner = self.parse_union()?;
        self.skip_ws();
        if !self.eat(")") {
            return Err(self.error_at(
                lparen,
                lparen.saturating_add(1),
                &format!("expected ')' after {name}(...) argument"),
                Some("add a matching ')' to close the function call"),
            ));
        }
        Ok(inner)
    }

    fn parse_function(
        &mut self,
        name: &str,
        name_start: usize,
        name_end: usize,
        lparen: usize,
    ) -> Result<RevsetExpr, CliError> {
        match name {
            "all" => {
                self.parse_zero_arg("all")?;
                Ok(RevsetExpr::All)
            }
            "heads" => {
                self.skip_ws();
                if self.eat(")") {
                    return Ok(RevsetExpr::Heads(None));
                }
                let inner = self.parse_union()?;
                self.skip_ws();
                if !self.eat(")") {
                    return Err(self.error_at(
                        lparen,
                        lparen.saturating_add(1),
                        "expected ')' after heads(...) argument",
                        Some("add a matching ')' to close heads(...)"),
                    ));
                }
                Ok(RevsetExpr::Heads(Some(Box::new(inner))))
            }
            "ancestors" => Ok(RevsetExpr::Ancestors(Box::new(
                self.parse_single_expr_arg("ancestors", lparen)?,
            ))),
            "descendants" => Ok(RevsetExpr::Descendants(Box::new(
                self.parse_single_expr_arg("descendants", lparen)?,
            ))),
            "children" => Ok(RevsetExpr::Children(Box::new(
                self.parse_single_expr_arg("children", lparen)?,
            ))),
            "parents" => Ok(RevsetExpr::Parents(Box::new(
                self.parse_single_expr_arg("parents", lparen)?,
            ))),
            "conflicts" => {
                self.parse_zero_arg("conflicts")?;
                Ok(RevsetExpr::Conflicts)
            }
            "files" => {
                let (raw, arg_start, arg_end) = self.parse_string_arg("files", lparen)?;
                let parts = parse_revset_path(&raw).map_err(|_| {
                    self.error_at(
                        arg_start,
                        arg_end,
                        &format!(
                            "invalid path '{}' in files(...)",
                            escape(raw.trim().as_bytes())
                        ),
                        Some("provide a non-empty repository-relative path without '..' or '\\'"),
                    )
                })?;
                Ok(RevsetExpr::Files(parts))
            }
            "diff_contains" => {
                let (pattern, path_opt) =
                    self.parse_one_or_two_string_args("diff_contains", lparen)?;
                let path = match path_opt {
                    Some((path_raw, path_start, path_end)) => Some(
                        parse_revset_path(&path_raw).map_err(|_| {
                            self.error_at(
                                path_start,
                                path_end,
                                &format!(
                                    "invalid path '{}' in diff_contains(...)",
                                    escape(path_raw.trim().as_bytes())
                                ),
                                Some("provide a non-empty repository-relative path without '..' or '\\'"),
                            )
                        })?,
                    ),
                    None => None,
                };
                Ok(RevsetExpr::DiffContains { pattern, path })
            }
            "empty" => {
                self.parse_zero_arg("empty")?;
                Ok(RevsetExpr::Empty)
            }
            "merges" => {
                self.parse_zero_arg("merges")?;
                Ok(RevsetExpr::Merges)
            }
            "description" => {
                let (text, _, _) = self.parse_string_arg("description", lparen)?;
                Ok(RevsetExpr::Description(text))
            }
            "author" => {
                let (text, _, _) = self.parse_string_arg("author", lparen)?;
                Ok(RevsetExpr::Author(text))
            }
            "agent" => {
                self.skip_ws();
                if self.eat(")") {
                    return Ok(RevsetExpr::Agent(None));
                }
                let (text, arg_start, arg_end) = self.parse_string_arg("agent", lparen)?;
                if text.is_empty() {
                    return Err(self.error_at(
                        arg_start,
                        arg_end,
                        "agent(...) query cannot be empty",
                        Some("call 'agent()' for all agent revisions or pass a non-empty workload/run query"),
                    ));
                }
                Ok(RevsetExpr::Agent(Some(text)))
            }
            "mine" => {
                self.parse_zero_arg("mine")?;
                Ok(RevsetExpr::Mine)
            }
            "after" => {
                let (raw, arg_start, arg_end) = self.parse_string_arg("after", lparen)?;
                let spec = parse_date_spec(&raw).map_err(|_| {
                    self.error_at(
                        arg_start,
                        arg_end,
                        &format!(
                            "invalid date or duration '{}'",
                            escape(raw.trim().as_bytes())
                        ),
                        Some("use YYYY-MM-DD, RFC 3339 UTC, relative duration (e.g. '7d', '2h'), or 'today'"),
                    )
                })?;
                Ok(RevsetExpr::After(spec))
            }
            "before" => {
                let (raw, arg_start, arg_end) = self.parse_string_arg("before", lparen)?;
                let spec = parse_date_spec(&raw).map_err(|_| {
                    self.error_at(
                        arg_start,
                        arg_end,
                        &format!(
                            "invalid date or duration '{}'",
                            escape(raw.trim().as_bytes())
                        ),
                        Some("use YYYY-MM-DD, RFC 3339 UTC, relative duration (e.g. '7d', '2h'), or 'today'"),
                    )
                })?;
                Ok(RevsetExpr::Before(spec))
            }
            other => {
                let hint = match closest_match(other, REVSET_FUNCTIONS.iter().copied(), 2) {
                    Some(suggestion) => format!("did you mean '{suggestion}'?"),
                    None => {
                        "run 'ord help revsets' to see all supported revset functions".to_owned()
                    }
                };
                Err(self.error_at(
                    name_start,
                    name_end,
                    &format!("unknown revset function '{}'", escape(other.as_bytes())),
                    Some(&hint),
                ))
            }
        }
    }

    /// Parses a single quoted or unquoted text argument up to `)`, returning
    /// `(value, arg_start, arg_end)`.
    fn parse_string_arg(
        &mut self,
        func_name: &str,
        lparen: usize,
    ) -> Result<(String, usize, usize), CliError> {
        self.skip_ws();
        let arg_start = self.offset;
        if self.eat("\"") {
            return self.parse_quoted_arg(arg_start, '"', func_name);
        }
        if self.eat("'") {
            return self.parse_quoted_arg(arg_start, '\'', func_name);
        }
        let Some(close_pos) = self.rest().find(')') else {
            return Err(self.error_at(
                lparen,
                lparen.saturating_add(1),
                &format!("unclosed '(' in {func_name}(...)"),
                Some("add a matching ')' to close the function call"),
            ));
        };
        let raw_slice = self.rest().get(..close_pos).unwrap_or("");
        let raw = raw_slice.trim();
        let arg_end = arg_start.saturating_add(close_pos);
        if raw.is_empty() {
            return Err(self.error_at(
                arg_start,
                arg_end.max(arg_start.saturating_add(1)),
                &format!("{func_name}(...) requires a text argument"),
                Some(&format!("pass a value inside '{func_name}(...)'")),
            ));
        }
        self.offset = arg_end.saturating_add(1);
        Ok((raw.to_owned(), arg_start, arg_end))
    }

    fn parse_quoted_arg(
        &mut self,
        quote_start: usize,
        quote: char,
        func_name: &str,
    ) -> Result<(String, usize, usize), CliError> {
        let content_start = self.offset;
        let src = self.rest();
        let mut out = String::new();
        let mut chars = src.char_indices();
        let mut end_idx: Option<usize> = None;
        while let Some((idx, ch)) = chars.next() {
            if ch == '\\' {
                let Some((_, escaped)) = chars.next() else {
                    return Err(self.error_at(
                        content_start.saturating_add(idx),
                        self.source.len(),
                        &format!("unterminated escape in {func_name}(...)"),
                        Some("complete the escape sequence and close the string literal"),
                    ));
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
            return Err(self.error_at(
                quote_start,
                self.source.len(),
                &format!("unterminated string literal in {func_name}(...)"),
                Some(&format!("add a closing {quote} to terminate the string")),
            ));
        };
        let arg_end = content_start.saturating_add(after_quote_idx);
        self.offset = arg_end;
        self.skip_ws();
        if !self.eat(")") {
            return Err(self.error_at(
                self.offset,
                self.offset.saturating_add(1),
                &format!("expected ')' after {func_name}(...) string argument"),
                Some("add a matching ')' after the closing quote"),
            ));
        }
        Ok((out, quote_start, arg_end))
    }

    /// Parses one required string argument and an optional comma-separated
    /// second string argument up to `)`.
    fn parse_one_or_two_string_args(
        &mut self,
        func_name: &str,
        lparen: usize,
    ) -> Result<(String, Option<SpannedString>), CliError> {
        let first = self.parse_string_item(func_name, lparen)?;
        self.skip_ws();
        if self.eat(")") {
            return Ok((first, None));
        }
        if !self.eat(",") {
            return Err(self.error_at(
                self.offset,
                self.offset.saturating_add(1),
                &format!("expected ',' or ')' after {func_name}(...) argument"),
                Some("separate optional arguments with ',' or close with ')'"),
            ));
        }
        let second = self.parse_string_arg(func_name, lparen)?;
        Ok((first, Some(second)))
    }

    /// Parses a single quoted or unquoted string argument, stopping before
    /// `,` or `)` without consuming the delimiter.
    fn parse_string_item(&mut self, func_name: &str, lparen: usize) -> Result<String, CliError> {
        self.skip_ws();
        let arg_start = self.offset;
        if self.eat("\"") {
            return self.parse_quoted_item(arg_start, '"', func_name);
        }
        if self.eat("'") {
            return self.parse_quoted_item(arg_start, '\'', func_name);
        }
        let Some(delim_pos) = self.rest().find([',', ')']) else {
            return Err(self.error_at(
                lparen,
                lparen.saturating_add(1),
                &format!("unclosed '(' in {func_name}(...)"),
                Some("add a matching ')' to close the function call"),
            ));
        };
        let raw = self.rest().get(..delim_pos).unwrap_or("").trim();
        let arg_end = arg_start.saturating_add(delim_pos);
        if raw.is_empty() {
            return Err(self.error_at(
                arg_start,
                arg_end.max(arg_start.saturating_add(1)),
                &format!("{func_name}(...) requires a text argument"),
                Some(&format!("pass a value inside '{func_name}(...)'")),
            ));
        }
        self.offset = arg_end;
        Ok(raw.to_owned())
    }

    fn parse_quoted_item(
        &mut self,
        quote_start: usize,
        quote: char,
        func_name: &str,
    ) -> Result<String, CliError> {
        let content_start = self.offset;
        let src = self.rest();
        let mut out = String::new();
        let mut chars = src.char_indices();
        let mut end_idx: Option<usize> = None;
        while let Some((idx, ch)) = chars.next() {
            if ch == '\\' {
                let Some((_, escaped)) = chars.next() else {
                    return Err(self.error_at(
                        content_start.saturating_add(idx),
                        self.source.len(),
                        &format!("unterminated escape in {func_name}(...)"),
                        Some("complete the escape sequence and close the string literal"),
                    ));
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
            return Err(self.error_at(
                quote_start,
                self.source.len(),
                &format!("unterminated string literal in {func_name}(...)"),
                Some(&format!("add a closing {quote} to terminate the string")),
            ));
        };
        self.offset = content_start.saturating_add(after_quote_idx);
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
                    Some(b'-' | b'~' | b'^') => true,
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
    store: &'a dyn ObjectStore,
    hash: HashAlgorithm,
    workspace_name: &'a [u8],
    idx: &'a OpIndex,
    view: Option<&'a View>,
    remotes: &'a BTreeMap<Vec<u8>, ObjectId>,
    ctx: &'a mut C,
    aliases: &'a BTreeMap<String, String>,
    all_cache: Option<HashSet<ObjectId>>,
    changes: &'a mut HashMap<ObjectId, Change>,
    children_cache: Option<HashMap<ObjectId, Vec<ObjectId>>>,
    now_ms: u64,
}

impl<C: RevsetContext> Evaluator<'_, C> {
    fn all(&mut self) -> Result<HashSet<ObjectId>, CliError> {
        if let Some(cached) = &self.all_cache {
            return Ok(cached.clone());
        }
        let set =
            all_reachable_with_remotes_cached(self.store, self.view, self.remotes, self.changes)?;
        self.all_cache = Some(set.clone());
        Ok(set)
    }

    fn children_map(&mut self) -> Result<HashMap<ObjectId, Vec<ObjectId>>, CliError> {
        if let Some(cached) = &self.children_cache {
            return Ok(cached.clone());
        }
        let universe = self.all()?;
        let mut map: HashMap<ObjectId, Vec<ObjectId>> = HashMap::new();
        for rev in &universe {
            let parents = load_change_cached(self.store, rev, self.changes)?
                .parents
                .clone();
            for parent in parents {
                map.entry(parent).or_default().push(rev.clone());
            }
        }
        for kids in map.values_mut() {
            kids.sort_by(|a, b| a.digest().cmp(b.digest()));
            kids.dedup();
        }
        self.children_cache = Some(map.clone());
        Ok(map)
    }

    fn eval(&mut self, expr: &RevsetExpr) -> Result<HashSet<ObjectId>, CliError> {
        match expr {
            RevsetExpr::Symbol(sym) => {
                let mut seen = BTreeSet::new();
                let resolved = resolve_with_aliases_cached(
                    self.store,
                    self.hash,
                    self.workspace_name,
                    self.idx,
                    self.view,
                    self.remotes,
                    sym,
                    self.aliases,
                    &mut seen,
                    0,
                    self.changes,
                )?;
                let mut set = HashSet::with_capacity(1);
                set.insert(resolved.id);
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
                    let parents = load_change_cached(self.store, id, self.changes)?
                        .parents
                        .clone();
                    for parent in parents {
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
                ancestors_of_cached(self.store, roots, self.changes)
            }
            RevsetExpr::Descendants(inner) => {
                let seeds = self.eval(inner)?;
                let children = self.children_map()?.clone();
                let mut out: HashSet<ObjectId> = HashSet::with_capacity(seeds.len());
                let mut queue: VecDeque<ObjectId> = VecDeque::with_capacity(seeds.len());
                for seed in seeds {
                    if out.insert(seed.clone()) {
                        queue.push_back(seed);
                    }
                }
                while let Some(cur) = queue.pop_front() {
                    if let Some(kids) = children.get(&cur) {
                        for kid in kids {
                            if out.insert(kid.clone()) {
                                queue.push_back(kid.clone());
                            }
                        }
                    }
                }
                Ok(out)
            }
            RevsetExpr::Children(inner) => {
                let seeds = self.eval(inner)?;
                let children = self.children_map()?.clone();
                let mut out = HashSet::new();
                for seed in &seeds {
                    if let Some(kids) = children.get(seed) {
                        for kid in kids {
                            out.insert(kid.clone());
                        }
                    }
                }
                Ok(out)
            }
            RevsetExpr::Parents(inner) => {
                let seeds = self.eval(inner)?;
                let mut out = HashSet::new();
                for seed in &seeds {
                    let parents = load_change_cached(self.store, seed, self.changes)?
                        .parents
                        .clone();
                    for parent in parents {
                        out.insert(parent);
                    }
                }
                Ok(out)
            }
            RevsetExpr::Conflicts => {
                let universe = self.all()?;
                let mut matched = HashSet::new();
                for id in universe {
                    let tree = load_change_cached(self.store, &id, self.changes)?
                        .tree
                        .clone();
                    if tree_merge::first_conflict_path(self.store, &tree)?.is_some() {
                        matched.insert(id);
                    }
                }
                Ok(matched)
            }
            RevsetExpr::Files(path_names) => {
                let universe = self.all()?;
                let mut lookup_cache: HashMap<ObjectId, TreeEntry> = HashMap::new();
                let mut matched = HashSet::new();
                for id in universe {
                    let (tree, parents) = {
                        let change = load_change_cached(self.store, &id, self.changes)?;
                        (change.tree.clone(), change.parents.clone())
                    };
                    let here =
                        cached_tree_lookup(self.store, &tree, path_names, &mut lookup_cache)?;
                    let changed = if parents.is_empty() {
                        here.is_some()
                    } else {
                        let mut differs_from_all = true;
                        for parent_id in &parents {
                            let parent_tree =
                                load_change_cached(self.store, parent_id, self.changes)?
                                    .tree
                                    .clone();
                            let before = cached_tree_lookup(
                                self.store,
                                &parent_tree,
                                path_names,
                                &mut lookup_cache,
                            )?;
                            if here == before {
                                differs_from_all = false;
                                break;
                            }
                        }
                        differs_from_all
                    };
                    if changed {
                        matched.insert(id);
                    }
                }
                Ok(matched)
            }
            RevsetExpr::DiffContains { pattern, path } => {
                let filter = DiffFilter::from_regex(pattern)?;
                let universe = self.all()?;
                let mut tree_cache = TreeCache::new(self.store);
                let path_filters = path.as_slice();
                let mut matched = HashSet::new();
                for id in universe {
                    if filter.matches_revision_id(
                        self.store,
                        &id,
                        self.changes,
                        &mut tree_cache,
                        path_filters,
                    )? {
                        matched.insert(id);
                    }
                }
                Ok(matched)
            }
            RevsetExpr::Empty => {
                let universe = self.all()?;
                let mut matched = HashSet::new();
                for id in universe {
                    let (tree, parents) = {
                        let change = load_change_cached(self.store, &id, self.changes)?;
                        (change.tree.clone(), change.parents.clone())
                    };
                    let is_empty = if parents.is_empty() {
                        let bytes = self.store.get(&tree)?;
                        let decoded = Tree::decode(&bytes).map_err(KernelError::from)?;
                        decoded.entries().is_empty()
                    } else {
                        let mut matches_parent = false;
                        for parent_id in &parents {
                            let parent_tree =
                                load_change_cached(self.store, parent_id, self.changes)?
                                    .tree
                                    .clone();
                            if tree == parent_tree {
                                matches_parent = true;
                                break;
                            }
                        }
                        matches_parent
                    };
                    if is_empty {
                        matched.insert(id);
                    }
                }
                Ok(matched)
            }
            RevsetExpr::Merges => {
                let universe = self.all()?;
                let mut matched = HashSet::new();
                for id in universe {
                    let change = load_change_cached(self.store, &id, self.changes)?;
                    if change.parents.len() > 1 {
                        matched.insert(id);
                    }
                }
                Ok(matched)
            }
            RevsetExpr::Description(query) => {
                let needle = query.to_lowercase();
                let universe = self.all()?;
                let mut matched = HashSet::new();
                for id in universe {
                    let change = load_change_cached(self.store, &id, self.changes)?;
                    let text = utf8_or_escape(&change.description);
                    if text.to_lowercase().contains(&needle) {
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
            RevsetExpr::Agent(query) => {
                let needle = query.as_ref().map(|q| q.to_lowercase());
                let universe = self.all()?;
                let mut matched = HashSet::new();
                for id in universe {
                    let Some(fields) = self.ctx.agent_fields(&id)? else {
                        continue;
                    };
                    let ok = match &needle {
                        None => true,
                        Some(n) => fields.iter().any(|field| field.to_lowercase().contains(n)),
                    };
                    if ok {
                        matched.insert(id);
                    }
                }
                Ok(matched)
            }
            RevsetExpr::Mine => {
                let universe = self.all()?;
                let mut matched = HashSet::new();
                for id in universe {
                    if self.ctx.is_mine(&id)? {
                        matched.insert(id);
                    }
                }
                Ok(matched)
            }
            RevsetExpr::After(spec) => {
                let threshold = spec.to_millis(self.now_ms, DateBound::Start);
                let universe = self.all()?;
                let mut matched = HashSet::new();
                for id in universe {
                    let change = load_change_cached(self.store, &id, self.changes)?;
                    if change.time >= threshold {
                        matched.insert(id);
                    }
                }
                Ok(matched)
            }
            RevsetExpr::Before(spec) => {
                let threshold = spec.to_millis(self.now_ms, DateBound::Start);
                let universe = self.all()?;
                let mut matched = HashSet::new();
                for id in universe {
                    let change = load_change_cached(self.store, &id, self.changes)?;
                    if change.time < threshold {
                        matched.insert(id);
                    }
                }
                Ok(matched)
            }
            RevsetExpr::Range { from, to } => {
                let upper = match to {
                    Some(sub) => {
                        let roots = self.eval(sub)?;
                        ancestors_of_cached(self.store, roots, self.changes)?
                    }
                    None => self.all()?,
                };
                let lower = match from {
                    Some(sub) => {
                        let roots = self.eval(sub)?;
                        ancestors_of_cached(self.store, roots, self.changes)?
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

fn cached_tree_lookup(
    store: &dyn ObjectStore,
    root: &ObjectId,
    names: &[Vec<u8>],
    cache: &mut HashMap<ObjectId, TreeEntry>,
) -> Result<TreeEntry, CliError> {
    if let Some(entry) = cache.get(root) {
        return Ok(entry.clone());
    }
    let entry = tree_path::lookup_in_store(store, root, names)?;
    cache.insert(root.clone(), entry.clone());
    Ok(entry)
}

/// Signature-dependent tests: they record signed Operations, so they run in
/// both builds (the `backend_tests` marker of issue #20).
#[cfg(test)]
mod backend_tests;
