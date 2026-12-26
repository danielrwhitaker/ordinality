//! Reusable, lazily populated [`RevsetResolver`] for a single command
//! invocation.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};

use pqvcs_kernel::clock::{Clock, SystemClock};
use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::git::GitSyncRecord;
use pqvcs_kernel::hash::ObjectId;
use pqvcs_kernel::history::{Change, ChangeId, View};
use pqvcs_kernel::store::ObjectStore;
use pqvcs_kernel::KernelError;

use crate::display::escape;
use crate::error::CliError;
use crate::ops::OpIndex;
use crate::prefs::{LayeredPreferences, MAX_REVSET_ALIAS_DEPTH};
use crate::repo::Repo;

use super::{
    all_reachable_with_remotes_cached, by_change_prefix, by_revision_prefix, can_be_revset_alias,
    current_view_from, load_change_cached, parse_revset_with_aliases, resolve_prefix_base,
    revision_digits, strip_caret_offset, strip_tilde_offset, unknown_revision_with_suggestion,
    walk_parents, Evaluator, ParentStep, RevsetContext, RevsetExpr, MIN_CHANGE_PREFIX,
};

/// Lazily loaded or caller-borrowed [`View`].
enum LazyView<'a> {
    Unloaded,
    Owned(Option<View>),
    Borrowed(Option<&'a View>),
}

impl LazyView<'_> {
    fn as_ref(&self) -> Option<&View> {
        match self {
            Self::Unloaded => None,
            Self::Owned(view) => view.as_ref(),
            Self::Borrowed(view) => *view,
        }
    }
}

/// Lazily loaded or caller-borrowed revset alias map.
enum LazyAliases<'a> {
    Unloaded,
    Owned(BTreeMap<String, String>),
    Borrowed(&'a BTreeMap<String, String>),
}

impl LazyAliases<'_> {
    fn as_ref(&self) -> Option<&BTreeMap<String, String>> {
        match self {
            Self::Unloaded => None,
            Self::Owned(map) => Some(map),
            Self::Borrowed(map) => Some(map),
        }
    }
}

/// Reusable, lazily populated revset resolver for a single command invocation.
///
/// Caches the effective [`View`], decoded [`Change`] objects, remote-tracking
/// branch names/revisions, and revset aliases so repeated revision lookups in a
/// command share work while built-in literals (`@`, `@-`, local branches, tags,
/// `run:<prefix>`, and unambiguous Revision or Change_ID prefixes) avoid
/// loading preferences or decoding `.ord/git/mapping-cache`.
///
/// Strictly read-only for preferences and Git sync metadata so dry-run overlays
/// passing a custom `store` and `view` work without side effects.
pub struct RevsetResolver<'a> {
    pub(super) repo: &'a Repo,
    pub(super) store: &'a dyn ObjectStore,
    idx: &'a OpIndex,
    view: LazyView<'a>,
    remote_ref_names: Option<BTreeSet<Vec<u8>>>,
    remote_branches: Option<BTreeMap<Vec<u8>, ObjectId>>,
    aliases: LazyAliases<'a>,
    pub(super) changes: HashMap<ObjectId, Change>,
    all_reachable_cache: Option<HashSet<ObjectId>>,
    children_cache: Option<HashMap<ObjectId, Vec<ObjectId>>>,
    #[cfg(test)]
    prefs_loads: usize,
    #[cfg(test)]
    mapping_loads: usize,
}

impl std::fmt::Debug for RevsetResolver<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RevsetResolver")
            .field("view_loaded", &!matches!(self.view, LazyView::Unloaded))
            .field("remote_ref_names_loaded", &self.remote_ref_names.is_some())
            .field("remote_branches_loaded", &self.remote_branches.is_some())
            .field(
                "aliases_loaded",
                &!matches!(self.aliases, LazyAliases::Unloaded),
            )
            .field("cached_changes", &self.changes.len())
            .field("all_reachable_cached", &self.all_reachable_cache.is_some())
            .finish_non_exhaustive()
    }
}

impl<'a> RevsetResolver<'a> {
    /// Creates a resolver that reads from `repo.store()` and loads the current
    /// [`View`] lazily from `idx`.
    pub fn new(repo: &'a Repo, idx: &'a OpIndex) -> Self {
        Self::with_store(repo, repo.store(), idx)
    }

    /// Creates a resolver that reads objects from `store` and loads the current
    /// [`View`] lazily from `idx`.
    pub fn with_store(repo: &'a Repo, store: &'a dyn ObjectStore, idx: &'a OpIndex) -> Self {
        Self {
            repo,
            store,
            idx,
            view: LazyView::Unloaded,
            remote_ref_names: None,
            remote_branches: None,
            aliases: LazyAliases::Unloaded,
            changes: HashMap::new(),
            all_reachable_cache: None,
            children_cache: None,
            #[cfg(test)]
            prefs_loads: 0,
            #[cfg(test)]
            mapping_loads: 0,
        }
    }

    /// Creates a resolver that reads objects from `store` and uses `view` as
    /// the effective current [`View`] (for dry-run or working-copy overlays).
    pub fn with_view(
        repo: &'a Repo,
        store: &'a dyn ObjectStore,
        idx: &'a OpIndex,
        view: Option<&'a View>,
    ) -> Self {
        Self {
            repo,
            store,
            idx,
            view: LazyView::Borrowed(view),
            remote_ref_names: None,
            remote_branches: None,
            aliases: LazyAliases::Unloaded,
            changes: HashMap::new(),
            all_reachable_cache: None,
            children_cache: None,
            #[cfg(test)]
            prefs_loads: 0,
            #[cfg(test)]
            mapping_loads: 0,
        }
    }

    /// Supplies pre-loaded revset aliases so this resolver does not re-read
    /// preferences files.
    pub fn with_borrowed_aliases(mut self, aliases: &'a BTreeMap<String, String>) -> Self {
        self.aliases = LazyAliases::Borrowed(aliases);
        self
    }

    /// Supplies pre-loaded remote-tracking branches so callers that already
    /// loaded Git mapping state (such as `ord log --all`) do not decode
    /// `.ord/git/mapping-cache` a second time.
    pub fn with_remote_branches(mut self, remote_branches: BTreeMap<Vec<u8>, ObjectId>) -> Self {
        self.remote_ref_names = Some(remote_branches.keys().cloned().collect());
        self.remote_branches = Some(remote_branches);
        self
    }

    /// Resolves a single-revision expression `expr` to its [`ObjectId`].
    pub fn resolve(&mut self, expr: &str) -> Result<ObjectId, CliError> {
        let mut seen = BTreeSet::new();
        self.resolve_single_inner(expr, &mut seen, 0)
    }

    /// Evaluates a composable revset expression `expr` to its exact set of
    /// Revisions.
    pub fn resolve_set(
        &mut self,
        expr: &str,
        ctx: &mut impl RevsetContext,
    ) -> Result<HashSet<ObjectId>, CliError> {
        let mut seen = BTreeSet::new();
        let ast = parse_revset_with_aliases(self, expr, &mut seen, 0)?;
        let mut eval = Evaluator {
            resolver: self,
            ctx,
            now_ms: SystemClock.now(),
        };
        eval.eval(&ast)
    }

    /// Evaluates a revset expression for `ord log -r`: a bare single-revision
    /// expression expands to `ancestors(rev)`, while compound expressions
    /// evaluate to their exact set.
    pub fn resolve_log_set(
        &mut self,
        expr: &str,
        ctx: &mut impl RevsetContext,
    ) -> Result<HashSet<ObjectId>, CliError> {
        let mut seen = BTreeSet::new();
        let ast = parse_revset_with_aliases(self, expr, &mut seen, 0)?;
        let effective = match ast {
            RevsetExpr::Symbol(sym) => RevsetExpr::Ancestors(Box::new(RevsetExpr::Symbol(sym))),
            other => other,
        };
        let mut eval = Evaluator {
            resolver: self,
            ctx,
            now_ms: SystemClock.now(),
        };
        eval.eval(&effective)
    }

    /// All Revisions reachable from `view.working_copy`, workspaces, local
    /// branches, tags, and remote-tracking branches, caching the result and
    /// decoded [`Change`] objects for reuse.
    pub fn all_reachable(&mut self) -> Result<HashSet<ObjectId>, CliError> {
        if let Some(cached) = &self.all_reachable_cache {
            return Ok(cached.clone());
        }
        self.ensure_view()?;
        self.ensure_remote_branches()?;
        let empty = BTreeMap::new();
        let remotes = self.remote_branches.as_ref().unwrap_or(&empty);
        let set = all_reachable_with_remotes_cached(
            self.store,
            self.view.as_ref(),
            remotes,
            &mut self.changes,
        )?;
        self.all_reachable_cache = Some(set.clone());
        Ok(set)
    }

    /// Loads and caches the [`Change`] for `id`.
    pub fn load_change(&mut self, id: &ObjectId) -> Result<&Change, CliError> {
        load_change_cached(self.store, id, &mut self.changes)
    }

    /// Returns a shared reference to the decoded [`Change`] cache.
    pub fn changes(&self) -> &HashMap<ObjectId, Change> {
        &self.changes
    }

    /// Returns a mutable reference to the decoded [`Change`] cache.
    pub fn changes_mut(&mut self) -> &mut HashMap<ObjectId, Change> {
        &mut self.changes
    }

    /// Consumes the resolver and returns the decoded [`Change`] cache.
    pub fn into_changes(self) -> HashMap<ObjectId, Change> {
        self.changes
    }

    #[cfg(test)]
    pub(super) fn prefs_loads(&self) -> usize {
        self.prefs_loads
    }

    #[cfg(test)]
    pub(super) fn mapping_loads(&self) -> usize {
        self.mapping_loads
    }

    fn ensure_view(&mut self) -> Result<(), CliError> {
        if matches!(self.view, LazyView::Unloaded) {
            let loaded = current_view_from(self.store, self.idx)?;
            self.view = LazyView::Owned(loaded);
        }
        Ok(())
    }

    fn ensure_remote_ref_names(&mut self) -> Result<(), CliError> {
        if self.remote_ref_names.is_some() {
            return Ok(());
        }
        let mut names = BTreeSet::new();
        if let Some(latest_sync_id) = self.idx.git_syncs().last() {
            let latest_sync = GitSyncRecord::decode(&self.store.get(latest_sync_id)?)
                .map_err(KernelError::from)?;
            for (name, _) in latest_sync.refs() {
                if pqvcs_kernel::git::is_remote_tracking_ref_name(name)
                    && let Some(short) = name.strip_prefix(b"refs/remotes/")
                {
                    names.insert(short.to_vec());
                }
            }
        }
        self.remote_ref_names = Some(names);
        Ok(())
    }

    fn has_remote_ref_name(&mut self, name: &[u8]) -> Result<bool, CliError> {
        // Every `<remote>/<branch>` name returned by `remote_branch_for_ref`
        // contains `/`, so names without `/` cannot be remote-tracking refs.
        if !name.contains(&b'/') {
            return Ok(false);
        }
        self.ensure_remote_ref_names()?;
        Ok(self
            .remote_ref_names
            .as_ref()
            .is_some_and(|names| names.contains(name)))
    }

    fn ensure_remote_branches(&mut self) -> Result<(), CliError> {
        if self.remote_branches.is_some() {
            return Ok(());
        }
        self.ensure_remote_ref_names()?;
        if self
            .remote_ref_names
            .as_ref()
            .is_none_or(BTreeSet::is_empty)
        {
            self.remote_branches = Some(BTreeMap::new());
            return Ok(());
        }
        #[cfg(test)]
        {
            self.mapping_loads = self.mapping_loads.saturating_add(1);
        }
        let branches =
            pqvcs_cli_bridge_api::current_remote_branches(self.repo, self.store, self.idx)?;
        self.remote_branches = Some(branches);
        Ok(())
    }

    fn lookup_remote_branch(&mut self, name: &[u8]) -> Result<Option<ObjectId>, CliError> {
        if !self.has_remote_ref_name(name)? {
            return Ok(None);
        }
        self.ensure_remote_branches()?;
        Ok(self
            .remote_branches
            .as_ref()
            .and_then(|remotes| remotes.get(name).cloned()))
    }

    fn ensure_aliases(&mut self) -> Result<(), CliError> {
        if matches!(self.aliases, LazyAliases::Unloaded) {
            #[cfg(test)]
            {
                self.prefs_loads = self.prefs_loads.saturating_add(1);
            }
            let loaded = LayeredPreferences::load(Some(self.repo.dir()))?.revset_aliases();
            self.aliases = LazyAliases::Owned(loaded);
        }
        Ok(())
    }

    pub(super) fn alias_target(&mut self, name: &str) -> Result<Option<String>, CliError> {
        if !can_be_revset_alias(name) {
            return Ok(None);
        }
        self.ensure_aliases()?;
        Ok(self
            .aliases
            .as_ref()
            .and_then(|aliases| aliases.get(name).cloned()))
    }

    /// Resolves `@`, `tag:<name>`, or an exact local branch or tag in `View`
    /// without loading preferences or remote branches.
    pub(super) fn resolve_local_exact_base(&self, name: &str) -> Option<ObjectId> {
        let view = self.view.as_ref()?;
        if name == "@" {
            return view
                .workspace(self.repo.workspace_name().as_bytes())
                .cloned();
        }
        if let Some(tag_name) = name.strip_prefix("tag:") {
            return view.tag(tag_name.as_bytes()).cloned();
        }
        view.branch(name.as_bytes())
            .or_else(|| view.tag(name.as_bytes()))
            .cloned()
    }

    /// Resolves `remote:<name>`, `refs/remotes/<name>`, `@`, `tag:<name>`, or
    /// an exact local branch, tag, or remote-tracking branch name.
    fn resolve_exact_base(&mut self, name: &str) -> Result<Option<ObjectId>, CliError> {
        if let Some(remote_name) = name
            .strip_prefix("remote:")
            .or_else(|| name.strip_prefix("refs/remotes/"))
        {
            return self.lookup_remote_branch(remote_name.as_bytes());
        }
        if let Some(rev) = self.resolve_local_exact_base(name) {
            return Ok(Some(rev));
        }
        self.lookup_remote_branch(name.as_bytes())
    }

    /// Whether `word` is an exact local branch or remote-tracking ref name (or
    /// followed by `-` / `~N` / `^` / `^N` parent offsets). Checks remote ref
    /// names in the latest `GitSyncRecord` without decoding `.ord/git/mapping-cache`.
    pub(super) fn is_exact_ref_or_offset(&mut self, word: &str) -> Result<bool, CliError> {
        self.ensure_view()?;
        let mut remaining = word;
        loop {
            let is_branch = self
                .view
                .as_ref()
                .is_some_and(|v| v.branch(remaining.as_bytes()).is_some());
            if is_branch {
                return Ok(true);
            }
            let is_remote = if let Some(remote_name) = remaining
                .strip_prefix("remote:")
                .or_else(|| remaining.strip_prefix("refs/remotes/"))
            {
                self.has_remote_ref_name(remote_name.as_bytes())?
            } else {
                self.has_remote_ref_name(remaining.as_bytes())?
            };
            if is_remote {
                return Ok(true);
            }
            if let Some(prefix) = remaining.strip_suffix('-') {
                if prefix.is_empty() {
                    return Ok(false);
                }
                remaining = prefix;
                continue;
            }
            if let Some((prefix, _)) = strip_tilde_offset(remaining) {
                if prefix.is_empty() {
                    return Ok(false);
                }
                remaining = prefix;
                continue;
            }
            if let Some((prefix, _)) = strip_caret_offset(remaining) {
                if prefix.is_empty() {
                    return Ok(false);
                }
                remaining = prefix;
                continue;
            }
            return Ok(false);
        }
    }

    /// Whether `word` unambiguously resolves as a Revision or Change_ID prefix
    /// without consulting preferences.
    pub(super) fn matches_unambiguous_prefix(&mut self, word: &str) -> Result<bool, CliError> {
        self.ensure_view()?;
        let hash = self.repo.config().hash;
        if let Some(nibbles) = ChangeId::parse_prefix(word) {
            if nibbles.len() >= MIN_CHANGE_PREFIX {
                return Ok(by_change_prefix(
                    self.store,
                    self.idx,
                    self.view.as_ref(),
                    word,
                    word,
                    &nibbles,
                    &mut self.changes,
                )
                .is_ok());
            }
        } else if let Some(digits) = revision_digits(hash, word) {
            return Ok(
                by_revision_prefix(self.idx, self.view.as_ref(), word, word, digits).is_ok(),
            );
        }
        Ok(false)
    }

    fn resolve_single_inner(
        &mut self,
        expr: &str,
        seen: &mut BTreeSet<String>,
        depth: usize,
    ) -> Result<ObjectId, CliError> {
        let unknown = || CliError::UnknownRevision(expr.to_owned());
        if expr.is_empty() {
            return Err(unknown());
        }
        self.ensure_view()?;

        // Phase 1: resolve without loading LayeredPreferences. Collect
        // alias-eligible (candidate, step_count) pairs along the suffix walk so
        // Phase 2 can expand aliases in longest-first order if Phase 1 misses.
        let mut remaining = expr;
        let mut steps: Vec<ParentStep> = Vec::new();
        let mut alias_candidates: Vec<(&str, usize)> = Vec::new();
        loop {
            if let Some(base) = self.resolve_exact_base(remaining)? {
                return walk_parents(self.store, base, &steps, expr, &mut self.changes);
            }
            if can_be_revset_alias(remaining) {
                alias_candidates.push((remaining, steps.len()));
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

            match resolve_prefix_base(
                self.store,
                self.repo.config().hash,
                self.idx,
                self.view.as_ref(),
                remaining,
                expr,
                &mut self.changes,
            ) {
                Ok(base) => {
                    return walk_parents(self.store, base, &steps, expr, &mut self.changes);
                }
                Err(CliError::UnknownRevision(_)) => break,
                Err(other) => return Err(other),
            }
        }

        // Phase 2: try revset aliases (loads LayeredPreferences on demand).
        if !alias_candidates.is_empty() {
            for (candidate, step_count) in alias_candidates {
                if let Some(target) = self.alias_target(candidate)? {
                    if !seen.insert(candidate.to_owned()) {
                        return Err(CliError::InvalidRevset(format!(
                            "recursive revset alias '{}'",
                            escape(candidate.as_bytes())
                        )));
                    }
                    if depth >= MAX_REVSET_ALIAS_DEPTH {
                        seen.remove(candidate);
                        return Err(CliError::InvalidRevset(format!(
                            "revset alias expansion exceeded maximum depth ({MAX_REVSET_ALIAS_DEPTH})"
                        )));
                    }
                    let base =
                        self.resolve_single_inner(target.trim(), seen, depth.saturating_add(1));
                    seen.remove(candidate);
                    let base = base?;
                    let candidate_steps = steps.get(..step_count).unwrap_or(&steps);
                    return walk_parents(
                        self.store,
                        base,
                        candidate_steps,
                        expr,
                        &mut self.changes,
                    );
                }
            }
        }

        // Phase 3: unknown revision — load remote branches and aliases on the
        // error path only to format closest-match typo suggestions.
        if remaining.starts_with("run:") {
            return Err(unknown());
        }
        Err(self.unknown_revision_with_suggestion(remaining, expr))
    }

    fn unknown_revision_with_suggestion(&mut self, base: &str, full_expr: &str) -> CliError {
        if base.is_empty() || base.contains(['~', '^']) {
            return CliError::UnknownRevision(full_expr.to_owned());
        }
        let empty_remotes = BTreeMap::new();
        let empty_aliases = BTreeMap::new();
        if base.starts_with("tag:") {
            return unknown_revision_with_suggestion(
                base,
                full_expr,
                self.view.as_ref(),
                &empty_remotes,
                &empty_aliases,
            );
        }
        let _ = self.ensure_remote_branches();
        if base.starts_with("remote:") || base.starts_with("refs/remotes/") {
            let remotes = self.remote_branches.as_ref().unwrap_or(&empty_remotes);
            return unknown_revision_with_suggestion(
                base,
                full_expr,
                self.view.as_ref(),
                remotes,
                &empty_aliases,
            );
        }
        let _ = self.ensure_aliases();
        let remotes = self.remote_branches.as_ref().unwrap_or(&empty_remotes);
        let aliases = self.aliases.as_ref().unwrap_or(&empty_aliases);
        unknown_revision_with_suggestion(base, full_expr, self.view.as_ref(), remotes, aliases)
    }

    pub(super) fn children_map(&mut self) -> Result<HashMap<ObjectId, Vec<ObjectId>>, CliError> {
        if let Some(cached) = &self.children_cache {
            return Ok(cached.clone());
        }
        let universe = self.all_reachable()?;
        let mut map: HashMap<ObjectId, Vec<ObjectId>> = HashMap::new();
        for rev in &universe {
            let parents = load_change_cached(self.store, rev, &mut self.changes)?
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
}
