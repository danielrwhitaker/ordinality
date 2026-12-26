//! `ord range-diff`: Change_ID-aware comparison of revision ranges and
//! predecessor evolution.
//!
//! Opens the repository under [`LockMode::Read`] and [`open_index_read_only`],
//! never takes a persisted working-copy `Snapshot`, and never records an
//! `Operation`. When any input revset references `@`, unsaved working-copy
//! edits are scanned into an ephemeral [`ScanOverlayStore`].

use std::cmp::Ordering;
use std::collections::{BinaryHeap, HashMap, HashSet, VecDeque};

use clap::Args;
use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::hash::ObjectId;
use pqvcs_kernel::history::{Change, ChangeId, View};
use pqvcs_kernel::store::ObjectStore;
use pqvcs_kernel::KernelError;

use super::diff::{diff_path_entries, FileDiff};
use super::file_diff::{diff_text_lines, DEFAULT_CONTEXT_LINES};
use super::integrate::load_change;
use super::log::{warn_unreadable_key, Listing};
use super::save::print_snapshot_warnings;
use super::{open_index_read_only, RunContext};
use crate::display::escape;
use crate::error::CliError;
use crate::json;
use crate::ops::OpIndex;
use crate::repo::{LockMode, Repo};
use crate::revset;
use crate::wc::overlay::ScanOverlayStore;
use crate::wc::scan::scan_revision_with_store;
use crate::wc::tree::{EmptyDirs, TreeCache};

mod render;

/// Maximum edit-distance percentage (out of 100) allowed for fallback patch
/// similarity pairing (matching Git's default 60% creation factor).
const SIMILARITY_MAX_EDIT_PERCENT: usize = 60;

/// Arguments of `ord range-diff`.
#[derive(Debug, Default, Args)]
pub struct RangeDiffArgs {
    /// Compare `<REV>` against its first predecessor in `Change.predecessors`.
    #[arg(
        short = 'r',
        long = "revision",
        value_name = "REV",
        conflicts_with = "specs"
    )]
    pub revision: Option<String>,
    /// Show per-revision file change stats.
    #[arg(long)]
    pub stat: bool,
    /// Omit unified inter-diff hunks for modified revisions.
    #[arg(long = "no-patch")]
    pub no_patch: bool,
    /// Number of unchanged context lines around each unified diff hunk.
    #[arg(
        short = 'U',
        long = "context",
        value_name = "N",
        default_value_t = DEFAULT_CONTEXT_LINES
    )]
    pub context: usize,
    /// Either `<RANGE1> <RANGE2>` or `<BASE> <REV1> <REV2>`.
    #[arg(value_name = "SPEC")]
    pub specs: Vec<String>,
}

/// How two revisions in a range-diff were paired.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[doc(hidden)]
pub enum MatchMethod {
    ChangeId,
    PatchSimilarity,
}

impl MatchMethod {
    fn as_str(self) -> &'static str {
        match self {
            Self::ChangeId => "change_id",
            Self::PatchSimilarity => "patch_similarity",
        }
    }
}

/// High-level classification of one range-diff entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum PairStatus {
    Equal,
    Modified,
    Removed,
    Added,
}

impl PairStatus {
    fn as_str(self) -> &'static str {
        match self {
            Self::Equal => "equal",
            Self::Modified => "modified",
            Self::Removed => "removed",
            Self::Added => "added",
        }
    }

    fn symbol(self) -> char {
        match self {
            Self::Equal => '=',
            Self::Modified => '!',
            Self::Removed => '<',
            Self::Added => '>',
        }
    }
}

struct RevisionData {
    id: ObjectId,
    change: Change,
    signer: String,
    has_conflict: bool,
    diffs: Vec<FileDiff>,
    normalized_patch: String,
    description_escaped: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
#[doc(hidden)]
pub struct RawPair {
    #[doc(hidden)]
    pub old_idx: Option<usize>,
    #[doc(hidden)]
    pub new_idx: Option<usize>,
    #[doc(hidden)]
    pub matched_by: Option<MatchMethod>,
}

struct MetadataDelta {
    change_id_changed: bool,
    description_changed: bool,
    parents_changed: bool,
    signer_changed: bool,
}

struct RangeDiffEntry {
    status: PairStatus,
    matched_by: Option<MatchMethod>,
    old_idx: Option<usize>,
    new_idx: Option<usize>,
    metadata_delta: Option<MetadataDelta>,
    interdiff: Option<String>,
}

/// Compares two revision ranges or a revision against its first predecessor
/// under a shared read lock.
pub fn range_diff(args: &RangeDiffArgs, ctx: &RunContext) -> Result<(), CliError> {
    if args.revision.is_none() && !matches!(args.specs.len(), 2 | 3) {
        return Err(CliError::Kernel(KernelError::InvalidParams(
            "range-diff requires `-r <REV>`, `<RANGE1> <RANGE2>`, or `<BASE> <REV1> <REV2>`",
        )));
    }

    let repo = ctx.open_repo(LockMode::Read)?;
    let idx = open_index_read_only(&repo)?;

    let stored_view_id = idx.current_view().ok_or(KernelError::InvalidParams(
        "range-diff needs the init operation first",
    ))?;
    let stored_view =
        View::decode(&repo.store().get(stored_view_id)?).map_err(KernelError::from)?;

    let overlay = ScanOverlayStore::new(repo.store(), repo.config().hash);
    let simulated_view = if should_scan_wc(args) {
        let scan = scan_revision_with_store(&repo, &idx, &[], &overlay)?;
        if !ctx.is_json() {
            print_snapshot_warnings(ctx, &scan.report);
        }
        scan.changed.map(|(view, _)| view)
    } else {
        None
    };

    let used_simulated = simulated_view.is_some();
    let effective_view = simulated_view.unwrap_or_else(|| stored_view.clone());

    let mut listing = Listing::open_with_store_and_presentation(
        &repo,
        &overlay,
        &idx,
        |r| warn_unreadable_key(r, ctx),
        ctx.presentation(),
    )?;

    let (left_ids, right_ids) =
        resolve_ranges(&repo, &overlay, &idx, &effective_view, &mut listing, args)?;

    let effective_wc = repo.workspace_working_copy(&effective_view)?;
    let stored_wc = repo.workspace_working_copy(&stored_view)?;
    let mut tree_cache = TreeCache::new(&overlay);
    let mut left_revs = Vec::with_capacity(left_ids.len());
    for id in &left_ids {
        left_revs.push(load_revision_data(
            &overlay,
            &idx,
            &mut listing,
            &mut tree_cache,
            effective_wc,
            stored_wc,
            used_simulated,
            id,
            args.context,
        )?);
    }

    let mut right_revs = Vec::with_capacity(right_ids.len());
    for id in &right_ids {
        right_revs.push(load_revision_data(
            &overlay,
            &idx,
            &mut listing,
            &mut tree_cache,
            effective_wc,
            stored_wc,
            used_simulated,
            id,
            args.context,
        )?);
    }

    let left_keys: Vec<(ChangeId, &str, &[u8])> = left_revs
        .iter()
        .map(|r| {
            (
                r.change.id,
                r.normalized_patch.as_str(),
                r.change.description.as_slice(),
            )
        })
        .collect();
    let right_keys: Vec<(ChangeId, &str, &[u8])> = right_revs
        .iter()
        .map(|r| {
            (
                r.change.id,
                r.normalized_patch.as_str(),
                r.change.description.as_slice(),
            )
        })
        .collect();

    let raw_pairs = pair_revisions(&left_keys, &right_keys);
    let include_patch = !args.no_patch;
    let entries = build_entries(
        &left_revs,
        &right_revs,
        &raw_pairs,
        args.context,
        include_patch,
    );

    if ctx.is_json() {
        return json::print_success_stream(ctx, "range-diff", |w| {
            w.object(|obj| {
                render::write_range_diff_json(obj, &left_revs, &right_revs, &entries, args.stat);
            });
        });
    }

    let style = ctx.presentation().style();
    let out = render::render_range_diff_text(
        &left_revs,
        &right_revs,
        &entries,
        args.stat,
        include_patch,
        style,
    );
    ctx.print_paged(&out)
}

fn should_scan_wc(args: &RangeDiffArgs) -> bool {
    if let Some(rev) = &args.revision {
        return rev.contains('@');
    }
    args.specs.iter().any(|spec| spec.contains('@'))
}

fn resolve_ranges<S: ObjectStore>(
    repo: &Repo,
    store: &S,
    idx: &OpIndex,
    view: &View,
    listing: &mut Listing<'_, S>,
    args: &RangeDiffArgs,
) -> Result<(Vec<ObjectId>, Vec<ObjectId>), CliError> {
    if let Some(rev_expr) = &args.revision {
        let new_id = revset::resolve_with(repo, store, idx, Some(view), rev_expr)?;
        let new_change = load_change(store, &new_id)?;
        let old_id = new_change
            .predecessors
            .first()
            .cloned()
            .ok_or(KernelError::InvalidParams(
                "revision has no predecessor to compare against",
            ))?;
        return Ok((vec![old_id], vec![new_id]));
    }

    let wc = repo.workspace_working_copy(view)?;
    match args.specs.as_slice() {
        [range1, range2] => {
            let left_set = revset::resolve_set_with(repo, store, idx, Some(view), range1, listing)?;
            let right_set =
                revset::resolve_set_with(repo, store, idx, Some(view), range2, listing)?;
            let left_ordered = order_oldest_first(store, idx, Some(wc), &left_set)?;
            let right_ordered = order_oldest_first(store, idx, Some(wc), &right_set)?;
            Ok((left_ordered, right_ordered))
        }
        [base_expr, rev1_expr, rev2_expr] => {
            let base_id = revset::resolve_with(repo, store, idx, Some(view), base_expr)?;
            let rev1_id = revset::resolve_with(repo, store, idx, Some(view), rev1_expr)?;
            let rev2_id = revset::resolve_with(repo, store, idx, Some(view), rev2_expr)?;

            let mut cache = HashMap::new();
            let base_anc = revset::ancestors_of_cached(store, [base_id], &mut cache)?;
            let mut left_set = revset::ancestors_of_cached(store, [rev1_id], &mut cache)?;
            left_set.retain(|id| !base_anc.contains(id));
            let mut right_set = revset::ancestors_of_cached(store, [rev2_id], &mut cache)?;
            right_set.retain(|id| !base_anc.contains(id));

            let left_ordered = order_oldest_first(store, idx, Some(wc), &left_set)?;
            let right_ordered = order_oldest_first(store, idx, Some(wc), &right_set)?;
            Ok((left_ordered, right_ordered))
        }
        _ => Err(CliError::Kernel(KernelError::InvalidParams(
            "range-diff requires `-r <REV>`, `<RANGE1> <RANGE2>`, or `<BASE> <REV1> <REV2>`",
        ))),
    }
}

#[derive(Clone, Eq, PartialEq)]
struct RangeTopoKey {
    time: u64,
    is_working_copy: bool,
    op_position: Option<usize>,
    id: ObjectId,
}

impl Ord for RangeTopoKey {
    fn cmp(&self, other: &Self) -> Ordering {
        self.time
            .cmp(&other.time)
            .then_with(|| self.is_working_copy.cmp(&other.is_working_copy))
            .then_with(|| self.op_position.cmp(&other.op_position))
            .then_with(|| self.id.digest().cmp(other.id.digest()))
    }
}

impl PartialOrd for RangeTopoKey {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

/// Orders `selected` deterministically in oldest-first (parent-before-child)
/// topological order.
fn order_oldest_first(
    store: &dyn ObjectStore,
    idx: &OpIndex,
    working_copy: Option<&ObjectId>,
    selected: &HashSet<ObjectId>,
) -> Result<Vec<ObjectId>, CliError> {
    if selected.is_empty() {
        return Ok(Vec::new());
    }
    let mut changes: HashMap<ObjectId, Change> = HashMap::with_capacity(selected.len());
    for id in selected {
        changes.insert(id.clone(), load_change(store, id)?);
    }

    let mut effective_parents: HashMap<ObjectId, Vec<ObjectId>> =
        HashMap::with_capacity(selected.len());
    for id in selected {
        let mut visited: HashSet<ObjectId> = HashSet::new();
        let mut queue: VecDeque<ObjectId> = changes
            .get(id)
            .map_or_else(VecDeque::new, |c| c.parents.iter().cloned().collect());
        let mut found = Vec::new();
        while let Some(cand) = queue.pop_front() {
            if !visited.insert(cand.clone()) {
                continue;
            }
            if selected.contains(&cand) {
                found.push(cand);
                continue;
            }
            if !changes.contains_key(&cand) {
                changes.insert(cand.clone(), load_change(store, &cand)?);
            }
            if let Some(ch) = changes.get(&cand) {
                for p in &ch.parents {
                    if !visited.contains(p) {
                        queue.push_back(p.clone());
                    }
                }
            }
        }
        effective_parents.insert(id.clone(), found);
    }

    // Kahn's topological sort (children before parents), then reverse for oldest-first.
    let mut in_degree: HashMap<ObjectId, usize> = HashMap::with_capacity(selected.len());
    for id in selected {
        in_degree.insert(id.clone(), 0);
    }
    for parents in effective_parents.values() {
        for parent in parents {
            if let Some(deg) = in_degree.get_mut(parent) {
                *deg = deg.saturating_add(1);
            }
        }
    }

    let make_key = |id: &ObjectId| RangeTopoKey {
        time: changes.get(id).map_or(0, |c| c.time),
        is_working_copy: working_copy == Some(id),
        op_position: idx.creator(id).map(|op| op.position),
        id: id.clone(),
    };

    let mut heap: BinaryHeap<RangeTopoKey> = BinaryHeap::new();
    for (id, &deg) in &in_degree {
        if deg == 0 {
            heap.push(make_key(id));
        }
    }

    let mut ordered = Vec::with_capacity(selected.len());
    while let Some(key) = heap.pop() {
        let id = key.id;
        ordered.push(id.clone());
        if let Some(parents) = effective_parents.get(&id) {
            for parent in parents {
                if let Some(deg) = in_degree.get_mut(parent) {
                    *deg = deg.saturating_sub(1);
                    if *deg == 0 {
                        heap.push(make_key(parent));
                    }
                }
            }
        }
    }

    if ordered.len() < selected.len() {
        let emitted: HashSet<&ObjectId> = ordered.iter().collect();
        let mut remaining: Vec<RangeTopoKey> = selected
            .iter()
            .filter(|id| !emitted.contains(id))
            .map(make_key)
            .collect();
        remaining.sort_by(|a, b| b.cmp(a));
        ordered.extend(remaining.into_iter().map(|k| k.id));
    }

    ordered.reverse();
    Ok(ordered)
}

#[allow(clippy::too_many_arguments)]
fn load_revision_data<S: ObjectStore>(
    store: &S,
    idx: &OpIndex,
    listing: &mut Listing<'_, S>,
    tree_cache: &mut TreeCache<'_>,
    effective_wc: &ObjectId,
    stored_wc: &ObjectId,
    used_simulated: bool,
    id: &ObjectId,
    context: usize,
) -> Result<RevisionData, CliError> {
    let change = load_change(store, id)?;
    let has_conflict = tree_cache.has_conflict(&change.tree)?;
    let creator = idx.creator(id).or_else(|| {
        if used_simulated && id == effective_wc {
            idx.creator(stored_wc)
        } else {
            None
        }
    });
    let signer = match creator {
        Some(op) => listing.signer(op),
        None => "unknown signer".to_owned(),
    };

    let parent_tree = match change.parents.first() {
        Some(parent_id) => Some(load_change(store, parent_id)?.tree),
        None => None,
    };
    let tree_diff = match &parent_tree {
        Some(old_tree) => tree_cache.diff_trees(old_tree, &change.tree)?,
        None => tree_cache.diff_from_empty_with(&change.tree, EmptyDirs::Keep)?,
    };

    let mut diffs = Vec::with_capacity(tree_diff.len());
    for (path, entry) in &tree_diff {
        if entry.old == entry.new {
            continue;
        }
        diffs.push(diff_path_entries(
            store,
            path,
            entry.old.as_ref(),
            entry.new.as_ref(),
            context,
            true,
        )?);
    }

    let normalized_patch = normalize_revision_patch(&diffs);
    let description_escaped = escape(&change.description);

    Ok(RevisionData {
        id: id.clone(),
        change,
        signer,
        has_conflict,
        diffs,
        normalized_patch,
        description_escaped,
    })
}

/// Concatenates per-file patches into one normalized patch string where hunk
/// line-number headers (`@@ -a,b +c,d @@`) are normalized to `@@` so pure
/// line-number shifts from rebasing compare equal.
#[doc(hidden)]
pub fn normalize_revision_patch(diffs: &[FileDiff]) -> String {
    let mut out = String::new();
    for entry in diffs {
        let Some(patch) = &entry.patch else {
            continue;
        };
        let trimmed = patch.strip_suffix('\n').unwrap_or(patch);
        if patch.is_empty() {
            continue;
        }
        for line in trimmed.split('\n') {
            if line.starts_with("@@ ") && line.ends_with(" @@") {
                out.push_str("@@\n");
            } else {
                out.push_str(line);
                out.push('\n');
            }
        }
    }
    out
}

/// Filters out boilerplate diff lines (`@@`, `new/deleted file mode`,
/// `--- /dev/null`, `+++ /dev/null`) when scoring patch similarity so two
/// unrelated one-line file additions are not falsely paired on shared headers.
fn similarity_lines(normalized_patch: &str) -> String {
    let mut out = String::with_capacity(normalized_patch.len());
    for line in normalized_patch.lines() {
        if line == "@@"
            || line == "--- /dev/null"
            || line == "+++ /dev/null"
            || line.starts_with("new file mode ")
            || line.starts_with("deleted file mode ")
            || line.starts_with("old mode ")
            || line.starts_with("new mode ")
        {
            continue;
        }
        out.push_str(line);
        out.push('\n');
    }
    out
}

/// Computes the line edit cost `(edit_distance, total_lines)` between two
/// normalized patches using Myers line diffing after stripping boilerplate
/// header lines.
fn patch_edit_cost(old_patch: &str, new_patch: &str) -> (usize, usize) {
    let old_sig = similarity_lines(old_patch);
    let new_sig = similarity_lines(new_patch);
    let old_lines = old_sig.lines().count();
    let new_lines = new_sig.lines().count();
    let total = old_lines.saturating_add(new_lines);
    if old_sig == new_sig {
        return (0, total);
    }
    let td = diff_text_lines(old_sig.as_bytes(), new_sig.as_bytes(), 0);
    let cost = td.insertions.saturating_add(td.deletions);
    (cost, total)
}

/// Pairs revisions across `left` and `right` by `Change_ID` first, then falls
/// back to patch similarity via [`diff_text_lines`] for unpaired or duplicated
/// revisions, returning entries ordered naturally along `right` with removed
/// entries interleaved at their relative `left` positions.
#[doc(hidden)]
pub fn pair_revisions(
    left: &[(ChangeId, &str, &[u8])],
    right: &[(ChangeId, &str, &[u8])],
) -> Vec<RawPair> {
    let mut left_used = vec![false; left.len()];
    let mut right_used = vec![false; right.len()];
    let mut pairs_by_right: HashMap<usize, (usize, MatchMethod)> = HashMap::new();

    // Pass 1: Match by Change_ID.
    let mut left_by_cid: HashMap<ChangeId, Vec<usize>> = HashMap::new();
    for (li, (cid, _, _)) in left.iter().enumerate() {
        left_by_cid.entry(*cid).or_default().push(li);
    }
    let mut right_by_cid: HashMap<ChangeId, Vec<usize>> = HashMap::new();
    for (ri, (cid, _, _)) in right.iter().enumerate() {
        right_by_cid.entry(*cid).or_default().push(ri);
    }

    let mut shared_cids: Vec<ChangeId> = left_by_cid
        .keys()
        .filter(|cid| right_by_cid.contains_key(*cid))
        .copied()
        .collect();
    shared_cids.sort_by_key(|a| a.0);

    for cid in shared_cids {
        let Some(ls) = left_by_cid.get(&cid) else {
            continue;
        };
        let Some(rs) = right_by_cid.get(&cid) else {
            continue;
        };
        if ls.len() == 1 && rs.len() == 1 {
            if let (Some(&li), Some(&ri)) = (ls.first(), rs.first())
                && let (Some(lu), Some(ru)) = (left_used.get_mut(li), right_used.get_mut(ri))
            {
                *lu = true;
                *ru = true;
                pairs_by_right.insert(ri, (li, MatchMethod::ChangeId));
            }
        } else {
            // Multiple revisions share this Change_ID (e.g. divergent copies):
            // greedily pair by lowest patch edit distance.
            let mut candidates: Vec<(usize, usize, usize)> = Vec::new();
            for &li in ls {
                for &ri in rs {
                    if let (Some((_, lp, _)), Some((_, rp, _))) = (left.get(li), right.get(ri)) {
                        let (cost, _) = patch_edit_cost(lp, rp);
                        candidates.push((cost, li, ri));
                    }
                }
            }
            candidates.sort_unstable();
            for (_, li, ri) in candidates {
                let already = left_used.get(li).copied().unwrap_or(true)
                    || right_used.get(ri).copied().unwrap_or(true);
                if !already
                    && let (Some(lu), Some(ru)) = (left_used.get_mut(li), right_used.get_mut(ri))
                {
                    *lu = true;
                    *ru = true;
                    pairs_by_right.insert(ri, (li, MatchMethod::ChangeId));
                }
            }
        }
    }

    // Pass 2: Fallback patch similarity for remaining unpaired revisions.
    let mut sim_candidates: Vec<(usize, usize, usize)> = Vec::new();
    for (li, (_, lp, ldesc)) in left.iter().enumerate() {
        if left_used.get(li).copied().unwrap_or(true) {
            continue;
        }
        for (ri, (_, rp, rdesc)) in right.iter().enumerate() {
            if right_used.get(ri).copied().unwrap_or(true) {
                continue;
            }
            let (cost, total) = patch_edit_cost(lp, rp);
            if total == 0 {
                if ldesc == rdesc {
                    sim_candidates.push((0, li, ri));
                }
                continue;
            }
            if cost.saturating_mul(100) <= total.saturating_mul(SIMILARITY_MAX_EDIT_PERCENT) {
                // Normalized integer ratio in per-mille (0..=600) for ranking.
                let score = cost
                    .saturating_mul(1000)
                    .checked_div(total)
                    .unwrap_or(usize::MAX);
                sim_candidates.push((score, li, ri));
            }
        }
    }
    sim_candidates.sort_unstable();
    for (_, li, ri) in sim_candidates {
        let already = left_used.get(li).copied().unwrap_or(true)
            || right_used.get(ri).copied().unwrap_or(true);
        if !already && let (Some(lu), Some(ru)) = (left_used.get_mut(li), right_used.get_mut(ri)) {
            *lu = true;
            *ru = true;
            pairs_by_right.insert(ri, (li, MatchMethod::PatchSimilarity));
        }
    }

    // Pass 3: Emit in deterministic right-range order, interleaving removed
    // left revisions at their relative positions.
    let mut emitted_left = vec![false; left.len()];
    let mut out = Vec::with_capacity(left.len().max(right.len()));

    for ri in 0..right.len() {
        if let Some(&(li, method)) = pairs_by_right.get(&ri) {
            for prev_li in 0..li {
                if !left_used.get(prev_li).copied().unwrap_or(true)
                    && !emitted_left.get(prev_li).copied().unwrap_or(true)
                {
                    if let Some(flag) = emitted_left.get_mut(prev_li) {
                        *flag = true;
                    }
                    out.push(RawPair {
                        old_idx: Some(prev_li),
                        new_idx: None,
                        matched_by: None,
                    });
                }
            }
            if let Some(flag) = emitted_left.get_mut(li) {
                *flag = true;
            }
            out.push(RawPair {
                old_idx: Some(li),
                new_idx: Some(ri),
                matched_by: Some(method),
            });
        } else {
            out.push(RawPair {
                old_idx: None,
                new_idx: Some(ri),
                matched_by: None,
            });
        }
    }

    for li in 0..left.len() {
        if !left_used.get(li).copied().unwrap_or(true)
            && !emitted_left.get(li).copied().unwrap_or(true)
        {
            out.push(RawPair {
                old_idx: Some(li),
                new_idx: None,
                matched_by: None,
            });
        }
    }

    out
}

fn build_entries(
    left: &[RevisionData],
    right: &[RevisionData],
    raw_pairs: &[RawPair],
    context: usize,
    include_patch: bool,
) -> Vec<RangeDiffEntry> {
    let mut entries = Vec::with_capacity(raw_pairs.len());
    for pair in raw_pairs {
        match (pair.old_idx, pair.new_idx) {
            (Some(li), Some(ri)) => {
                let (Some(old), Some(new)) = (left.get(li), right.get(ri)) else {
                    continue;
                };
                let patch_equal = old.normalized_patch == new.normalized_patch;
                let desc_equal = old.change.description == new.change.description;
                let status = if patch_equal && desc_equal {
                    PairStatus::Equal
                } else {
                    PairStatus::Modified
                };
                let interdiff = if status == PairStatus::Modified && include_patch && !patch_equal {
                    let td = diff_text_lines(
                        old.normalized_patch.as_bytes(),
                        new.normalized_patch.as_bytes(),
                        context,
                    );
                    Some(td.hunks)
                } else {
                    None
                };
                let metadata_delta = Some(MetadataDelta {
                    change_id_changed: old.change.id != new.change.id,
                    description_changed: !desc_equal,
                    parents_changed: old.change.parents != new.change.parents,
                    signer_changed: old.signer != new.signer,
                });
                entries.push(RangeDiffEntry {
                    status,
                    matched_by: pair.matched_by,
                    old_idx: Some(li),
                    new_idx: Some(ri),
                    metadata_delta,
                    interdiff,
                });
            }
            (Some(li), None) => {
                entries.push(RangeDiffEntry {
                    status: PairStatus::Removed,
                    matched_by: None,
                    old_idx: Some(li),
                    new_idx: None,
                    metadata_delta: None,
                    interdiff: None,
                });
            }
            (None, Some(ri)) => {
                entries.push(RangeDiffEntry {
                    status: PairStatus::Added,
                    matched_by: None,
                    old_idx: None,
                    new_idx: Some(ri),
                    metadata_delta: None,
                    interdiff: None,
                });
            }
            (None, None) => {}
        }
    }
    entries
}
