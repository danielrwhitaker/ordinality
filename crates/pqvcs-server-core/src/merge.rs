//! Deterministic bounded exact three-way tree merge.
//!
//! This module implements merge engine version [`MERGE_ENGINE_VERSION`]. The
//! engine is deliberately small, pure and fail-closed: path bytes, line-ending
//! bytes and Unicode bytes are never normalized; gitlinks and symlinks are
//! opaque; binary objects are never line-merged; and text is merged only when
//! the signed policy selects `TextUtf8` for the exact path. A divergent base
//! set is never replaced by an invented virtual base. If two maximal bases
//! disagree at a path and the two heads also disagree there, the path is a
//! structured conflict carrying every base term.
//!
//! [`Policy`] values supplied here must be the exact decoded bodies of signed
//! `policy/v1` objects accepted by the caller. The merge implementation reads
//! only their closed k=2 merge rows. It does not infer modes from object bytes,
//! file names, filesystem mode bits, Git attributes or any unsigned input.
//!
//! The output is either a complete exact merged snapshot or a complete bounded
//! set of per-path conflicts. Conflict records are evidence only: this module
//! has no journal or main-reference effect, and callers must not append them
//! to main. Encoding them as `merge-conflict/v1`, binding repository context
//! and enforcing resolution authority are the responsibility of the conflict
//! and resolution codecs in later tasks.

use std::collections::{BTreeMap, BTreeSet};
use std::error::Error;
use std::fmt;

use crate::dag_bases::compare_entry_ids;
use crate::error::{DomainError, RefusalReason};
use crate::merge_conflict::{ConflictMode, ConflictSide, ConflictTerm};
use crate::policy::{Policy, Rule};

pub use pqvcs_wire::merge::{MERGE_ENGINE_ID, MERGE_ENGINE_VERSION};
/// Largest raw repository-relative path accepted by the merge input model.
pub const MAX_MERGE_PATH_BYTES: usize = crate::path::MAX_PATH_BYTES;
/// Largest raw path segment accepted by the merge input model.
pub const MAX_MERGE_PATH_SEGMENT_BYTES: usize = crate::path::MAX_PATH_SEGMENT_BYTES;
/// Largest raw object digest carried as merge evidence.
pub const MAX_OBJECT_DIGEST_BYTES: usize = 64;

const MERGE_MODE_TEXT_UTF8: u64 = 1;
const MERGE_MODE_BINARY_OPAQUE: u64 = 2;
const MERGE_MODE_CONFLICT_ALWAYS: u64 = 3;

/// Bounded deterministic work limits for one merge invocation.
///
/// All dimensions are work units or counts, never wall-clock observations.
/// The default is conservative interface sizing rather than a deployment
/// sizing decision; production callers select explicit operation limits.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MergeLimits {
    /// Maximum number of maximal-base snapshots supplied to one merge.
    pub max_bases: usize,
    /// Maximum entries in any one input snapshot.
    pub max_paths_per_snapshot: usize,
    /// Maximum bytes in one blob, symlink target or gitlink payload.
    pub max_file_bytes: usize,
    /// Maximum total logical payload bytes across all input snapshots.
    pub max_total_input_bytes: usize,
    /// Maximum lines in one text object participating in a line merge.
    pub max_lines_per_file: usize,
    /// Maximum dynamic-programming cells for one pairwise line LCS.
    pub max_diff_cells: usize,
    /// Maximum conflicted paths returned by one merge.
    pub max_conflicts: usize,
    /// Maximum total deterministic merge work units.
    pub max_work_units: u64,
}

impl MergeLimits {
    /// Conservative interface defaults for the exact merge engine.
    pub const fn interface_default() -> Self {
        Self {
            max_bases: 64,
            max_paths_per_snapshot: 65_536,
            max_file_bytes: 16_777_216,
            max_total_input_bytes: 67_108_864,
            max_lines_per_file: 262_144,
            max_diff_cells: 4_194_304,
            max_conflicts: 4_096,
            max_work_units: 268_435_456,
        }
    }

    fn validate(self) -> Result<(), MergeError> {
        if self.max_bases == 0
            || self.max_paths_per_snapshot == 0
            || self.max_file_bytes == 0
            || self.max_total_input_bytes == 0
            || self.max_lines_per_file == 0
            || self.max_diff_cells == 0
            || self.max_conflicts == 0
            || self.max_work_units == 0
        {
            Err(MergeError::new(MergeErrorKind::InvalidLimits))
        } else {
            Ok(())
        }
    }
}

/// A signed tree-entry mode participating in merge decisions.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum TreeObjectMode {
    /// A regular non-executable blob.
    Blob,
    /// An executable blob.
    Executable,
    /// A symbolic link whose target bytes are opaque.
    Symlink,
    /// A submodule/gitlink whose payload is always opaque.
    GitLink,
    /// A directory.
    Directory,
}

impl TreeObjectMode {
    fn conflict_mode(self) -> ConflictMode {
        match self {
            Self::Blob => ConflictMode::Blob,
            Self::Executable => ConflictMode::Executable,
            Self::Symlink => ConflictMode::Symlink,
            Self::GitLink => ConflictMode::GitLink,
            Self::Directory => ConflictMode::Directory,
        }
    }
}

/// One exact input tree entry.
///
/// `object_digest` is the raw digest part of the signed object identifier and
/// is carried into conflict evidence. Merge equality is exact logical mode and
/// payload bytes, never a digest-only shortcut. Directory presence is
/// structural, so a changed descendant does not by itself make the directory
/// entry a direct edit; the recursive directory digest is still used as
/// fail-closed evidence when deciding whether deleting a directory races with
/// a subtree modification. `bytes` is the exact logical object
/// payload for blobs and executable files, the exact symlink target bytes for
/// symlinks, and the exact opaque gitlink payload for gitlinks. Directories
/// carry no payload bytes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TreeEntry {
    /// Signed tree-entry mode.
    pub mode: TreeObjectMode,
    /// Raw object digest evidence, nonempty and at most 64 bytes.
    pub object_digest: Vec<u8>,
    /// Exact logical payload bytes; empty for directories.
    pub bytes: Vec<u8>,
}

impl TreeEntry {
    /// Constructs one entry after validating evidence shape.
    pub fn new(
        mode: TreeObjectMode,
        object_digest: Vec<u8>,
        bytes: Vec<u8>,
    ) -> Result<Self, MergeError> {
        let entry = Self {
            mode,
            object_digest,
            bytes,
        };
        validate_entry(&entry, None)?;
        Ok(entry)
    }
}

/// A complete flat exact tree snapshot.
///
/// Paths are raw `/`-separated byte strings. They are compared only as bytes.
/// Empty segments, `.` and `..` segments, embedded NUL bytes, empty paths and
/// oversized paths are refused rather than normalized. Non-UTF-8 and visually
/// similar Unicode path bytes otherwise remain distinct exact bytes.
///
/// Every proper parent of a nested path must be present explicitly as a
/// directory. This mirrors hierarchical tree structure while keeping merge
/// traversal deterministic and flat.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TreeSnapshot {
    entries: BTreeMap<Vec<u8>, TreeEntry>,
}

impl TreeSnapshot {
    /// Constructs an empty snapshot.
    pub fn empty() -> Self {
        Self {
            entries: BTreeMap::new(),
        }
    }

    /// Constructs a validated snapshot from exact entries.
    ///
    /// Duplicate exact paths and inconsistent parent/file structure are
    /// refused. No duplicate collapse, path case folding, Unicode
    /// normalization or separator rewriting is performed.
    pub fn new(entries: Vec<(Vec<u8>, TreeEntry)>) -> Result<Self, MergeError> {
        let mut map = BTreeMap::new();
        for (path, entry) in entries {
            validate_path(&path)?;
            validate_entry(&entry, Some(&path))?;
            if map.insert(path.clone(), entry).is_some() {
                return Err(MergeError::with_path(
                    MergeErrorKind::InvalidTreeShape,
                    &path,
                ));
            }
        }
        validate_hierarchy(&map, |entry| entry.mode)?;
        Ok(Self { entries: map })
    }

    /// Returns entries in deterministic raw-byte lexicographic path order.
    pub const fn entries(&self) -> &BTreeMap<Vec<u8>, TreeEntry> {
        &self.entries
    }

    /// Returns the exact entry at `path`, if present.
    pub fn get(&self, path: &[u8]) -> Option<&TreeEntry> {
        self.entries.get(path)
    }

    /// Number of entries in the snapshot.
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// Whether the snapshot has no entries.
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }
}

/// One maximal base snapshot and the sorted base entry identity it represents.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BaseSnapshot {
    /// Raw maximal-base entry identifier bytes from the DAG-base calculation.
    pub entry_id: Vec<u8>,
    /// Exact tree snapshot at that maximal base.
    pub tree: TreeSnapshot,
}

/// Complete input to one deterministic merge.
#[derive(Debug, Clone, Copy)]
pub struct MergeInput<'a> {
    /// Sorted unique maximal bases ordered by the canonical entry-ID order.
    /// An empty base set represents an absent base for every path.
    pub bases: &'a [BaseSnapshot],
    /// Exact tree at actual main before the merge.
    pub main: &'a TreeSnapshot,
    /// Exact source tree being merged.
    pub source: &'a TreeSnapshot,
    /// Exact decoded body of the signed policy under which the merge is run.
    pub policy: &'a Policy,
    /// Requested merge engine version. Only version 1 is accepted.
    pub engine_version: u32,
    /// Deterministic work-unit limits.
    pub limits: MergeLimits,
}

/// The policy-selected merge behavior for one exact path.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum PolicyMergeMode {
    /// Valid UTF-8 blobs may be line-merged byte-exactly.
    TextUtf8,
    /// Object bytes are opaque and are never line-merged.
    BinaryOpaque,
    /// Any incoming source change requiring a merge decision conflicts.
    ConflictAlways,
}

impl PolicyMergeMode {
    fn from_policy_value(value: u64) -> Option<Self> {
        match value {
            MERGE_MODE_TEXT_UTF8 => Some(Self::TextUtf8),
            MERGE_MODE_BINARY_OPAQUE => Some(Self::BinaryOpaque),
            MERGE_MODE_CONFLICT_ALWAYS => Some(Self::ConflictAlways),
            _ => None,
        }
    }
}

/// One merged output entry. The digest is deliberately absent because newly
/// merged text objects have no pre-existing object identifier. Callers store
/// or canonicalize these exact bytes through the repository object layer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MergedEntry {
    /// Output entry mode.
    pub mode: TreeObjectMode,
    /// Exact output logical payload bytes; empty for directories.
    pub bytes: Vec<u8>,
}

/// A complete merged tree snapshot in deterministic path order.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MergedTree {
    entries: BTreeMap<Vec<u8>, MergedEntry>,
}

impl MergedTree {
    pub(crate) fn new(entries: BTreeMap<Vec<u8>, MergedEntry>) -> Result<Self, MergeError> {
        validate_hierarchy(&entries, |entry| entry.mode)?;
        Ok(Self { entries })
    }

    /// Returns entries in deterministic raw-byte lexicographic path order.
    pub const fn entries(&self) -> &BTreeMap<Vec<u8>, MergedEntry> {
        &self.entries
    }

    /// Returns the exact output entry at `path`, if present.
    pub fn get(&self, path: &[u8]) -> Option<&MergedEntry> {
        self.entries.get(path)
    }

    /// Number of entries in the output snapshot.
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// Whether the output snapshot has no entries.
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }
}

/// Why automatic exact merging refused one path.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum MergeConflictReason {
    /// The signed policy selects conflict-always and the source changed.
    ForcedByPolicy,
    /// Both heads changed a binary-opaque object differently.
    BinaryOpaque,
    /// Both heads changed a gitlink differently.
    GitLinkOpaque,
    /// Both heads changed a symlink target differently.
    SymlinkOpaque,
    /// Text line merging found overlapping divergent edits.
    TextConflict,
    /// TextUtf8 content was invalid UTF-8 or contained NUL, so it was not line-merged.
    TextIneligible,
    /// Both heads added the same previously absent path differently.
    AddAdd,
    /// One head deleted or replaced the path while the other modified it.
    DeleteModify,
    /// Both heads changed the entry to incompatible object modes.
    ModeConflict,
    /// The heads disagree over file-versus-directory structure.
    PathConflict,
    /// Divergent maximal bases provide no single exact base for the path.
    DivergentBases,
}

/// One structured per-path conflict in raw exact path bytes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PathMergeConflict {
    /// Exact raw conflicted path bytes.
    pub path: Vec<u8>,
    /// Exact reason automatic merging refused the path.
    pub reason: MergeConflictReason,
    /// Canonical terms in side order: every sorted base ordinal, then main,
    /// then source. This is also the byte order of canonical term encodings.
    pub terms: Vec<ConflictTerm>,
}

/// A bounded deterministic set of path conflicts.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MergeConflictSet {
    conflicts: Vec<PathMergeConflict>,
    clean_entries: BTreeMap<Vec<u8>, MergedEntry>,
}

impl MergeConflictSet {
    /// Conflicts in deterministic raw-byte lexicographic path order.
    pub fn conflicts(&self) -> &[PathMergeConflict] {
        &self.conflicts
    }

    /// Entries the automatic merge decided cleanly before conflicted paths were
    /// withheld.
    ///
    /// This is not a valid tree by itself: conflicted directories may be
    /// missing. Tier 2 replay uses it as the exact automatic-merge prefix when
    /// applying authorized resolutions, then validates the complete result.
    pub const fn clean_entries(&self) -> &BTreeMap<Vec<u8>, MergedEntry> {
        &self.clean_entries
    }

    /// Number of conflicted paths.
    pub fn len(&self) -> usize {
        self.conflicts.len()
    }

    /// Whether there are no conflicts. A conflict outcome never has zero
    /// conflicts; this predicate is provided for exhaustive callers.
    pub fn is_empty(&self) -> bool {
        self.conflicts.is_empty()
    }
}

/// The deterministic result of one merge invocation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MergeOutcome {
    /// A complete exact merged tree.
    Merged(MergedTree),
    /// Merge evidence for every conflicted path; main is not moved.
    Conflict(MergeConflictSet),
}

/// Stable machine-readable merge error kinds.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum MergeErrorKind {
    /// A configured dimension was zero or internally inconsistent.
    InvalidLimits,
    /// The caller requested a merge engine version other than version 1.
    UnsupportedEngineVersion,
    /// A raw path is malformed and was refused rather than normalized.
    InvalidPath,
    /// An entry has invalid evidence or payload shape.
    InvalidEntry,
    /// Parent/file structure is inconsistent or paths are duplicated.
    InvalidTreeShape,
    /// Base identifiers are empty, oversized, unsorted or duplicated.
    InvalidBaseOrdering,
    /// No signed k=2 merge row selects the path.
    MissingMergeMode,
    /// Equal-specificity signed k=2 merge rows disagree for the path.
    AmbiguousMergeMode,
    /// A k=2 merge row carries a value outside the closed mode dictionary.
    InvalidMergeMode,
    /// A path-count or base-count budget was exceeded.
    PathBudgetExceeded,
    /// A byte-count or output-size budget was exceeded.
    ByteBudgetExceeded,
    /// A line or dynamic-programming-cell budget was exceeded.
    DiffBudgetExceeded,
    /// The total deterministic work-unit budget was exceeded.
    WorkBudgetExceeded,
    /// The conflict-count budget was exceeded.
    ConflictBudgetExceeded,
    /// The implementation observed a state that its own invariants exclude.
    Internal,
}

/// A deterministic merge refusal. Conflict outcomes are not errors.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MergeError {
    kind: MergeErrorKind,
    path: Option<Vec<u8>>,
}

impl MergeError {
    fn new(kind: MergeErrorKind) -> Self {
        Self { kind, path: None }
    }

    fn with_path(kind: MergeErrorKind, path: &[u8]) -> Self {
        Self {
            kind,
            path: Some(path.to_vec()),
        }
    }

    /// Stable machine-readable kind.
    pub const fn kind(&self) -> MergeErrorKind {
        self.kind
    }

    /// Exact path associated with the refusal, when one exists.
    pub fn path(&self) -> Option<&[u8]> {
        self.path.as_deref()
    }
}

impl fmt::Display for MergeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let code = match self.kind {
            MergeErrorKind::InvalidLimits => "ERR_MERGE_INVALID_LIMITS",
            MergeErrorKind::UnsupportedEngineVersion => "ERR_MERGE_UNSUPPORTED_ENGINE",
            MergeErrorKind::InvalidPath => "ERR_MERGE_INVALID_PATH",
            MergeErrorKind::InvalidEntry => "ERR_MERGE_INVALID_ENTRY",
            MergeErrorKind::InvalidTreeShape => "ERR_MERGE_INVALID_TREE",
            MergeErrorKind::InvalidBaseOrdering => "ERR_MERGE_INVALID_BASE_ORDER",
            MergeErrorKind::MissingMergeMode => "ERR_MERGE_MISSING_MODE",
            MergeErrorKind::AmbiguousMergeMode => "ERR_MERGE_AMBIGUOUS_MODE",
            MergeErrorKind::InvalidMergeMode => "ERR_MERGE_INVALID_MODE",
            MergeErrorKind::PathBudgetExceeded => "ERR_MERGE_PATH_BUDGET",
            MergeErrorKind::ByteBudgetExceeded => "ERR_MERGE_BYTE_BUDGET",
            MergeErrorKind::DiffBudgetExceeded => "ERR_MERGE_DIFF_BUDGET",
            MergeErrorKind::WorkBudgetExceeded => "ERR_MERGE_WORK_BUDGET",
            MergeErrorKind::ConflictBudgetExceeded => "ERR_MERGE_CONFLICT_BUDGET",
            MergeErrorKind::Internal => "ERR_MERGE_INTERNAL",
        };
        f.write_str(code)
    }
}

impl Error for MergeError {}

impl From<MergeError> for DomainError {
    fn from(value: MergeError) -> Self {
        let reason = match value.kind {
            MergeErrorKind::PathBudgetExceeded
            | MergeErrorKind::ByteBudgetExceeded
            | MergeErrorKind::DiffBudgetExceeded
            | MergeErrorKind::WorkBudgetExceeded
            | MergeErrorKind::ConflictBudgetExceeded => RefusalReason::BoundExceeded,
            MergeErrorKind::InvalidLimits
            | MergeErrorKind::UnsupportedEngineVersion
            | MergeErrorKind::InvalidPath
            | MergeErrorKind::InvalidEntry
            | MergeErrorKind::InvalidTreeShape
            | MergeErrorKind::InvalidBaseOrdering
            | MergeErrorKind::MissingMergeMode
            | MergeErrorKind::AmbiguousMergeMode
            | MergeErrorKind::InvalidMergeMode => RefusalReason::MalformedInput,
            MergeErrorKind::Internal => RefusalReason::MalformedInput,
        };
        DomainError::refused(reason)
    }
}

/// Resolves the signed k=2 merge mode for one exact path.
///
/// Specificity is exact literal path, then longest matching subtree prefix,
/// then catchall. Matching is byte equality only. Equal-specificity rows with
/// different modes are ambiguous and fail closed.
pub fn merge_mode_for_path(policy: &Policy, path: &[u8]) -> Result<PolicyMergeMode, MergeError> {
    let mut best: Option<(u8, usize, PolicyMergeMode)> = None;
    for rule in &policy.rules {
        let Rule::Merge { pattern, mode } = rule else {
            continue;
        };
        if !merge_pattern_matches(pattern, path) {
            continue;
        }
        let Some(decoded_mode) = PolicyMergeMode::from_policy_value(*mode) else {
            return Err(MergeError::with_path(
                MergeErrorKind::InvalidMergeMode,
                path,
            ));
        };
        let specificity = merge_pattern_specificity(pattern);
        match best {
            None => best = Some((specificity.0, specificity.1, decoded_mode)),
            Some((best_class, best_len, best_mode)) => {
                if specificity.0 > best_class
                    || (specificity.0 == best_class && specificity.1 > best_len)
                {
                    best = Some((specificity.0, specificity.1, decoded_mode));
                } else if specificity.0 == best_class
                    && specificity.1 == best_len
                    && decoded_mode != best_mode
                {
                    return Err(MergeError::with_path(
                        MergeErrorKind::AmbiguousMergeMode,
                        path,
                    ));
                }
            }
        }
    }
    best.map(|(_, _, mode)| mode)
        .ok_or_else(|| MergeError::with_path(MergeErrorKind::MissingMergeMode, path))
}

/// Merges a single-base snapshot using engine version 1.
pub fn merge3(
    base: &TreeSnapshot,
    main: &TreeSnapshot,
    source: &TreeSnapshot,
    policy: &Policy,
    limits: MergeLimits,
) -> Result<MergeOutcome, MergeError> {
    let base_snapshot = BaseSnapshot {
        entry_id: vec![0],
        tree: base.clone(),
    };
    merge_base_set(MergeInput {
        bases: std::slice::from_ref(&base_snapshot),
        main,
        source,
        policy,
        engine_version: MERGE_ENGINE_VERSION,
        limits,
    })
}

/// Executes one deterministic bounded base-set merge.
pub fn merge_base_set(input: MergeInput<'_>) -> Result<MergeOutcome, MergeError> {
    input.limits.validate()?;
    if input.engine_version != MERGE_ENGINE_VERSION {
        return Err(MergeError::new(MergeErrorKind::UnsupportedEngineVersion));
    }
    validate_bases(input.bases, input.limits)?;
    validate_snapshot_budgets(&input, input.limits)?;

    let mut meter = WorkMeter::new(input.limits.max_work_units);
    let mut union_paths = BTreeSet::new();
    for base in input.bases {
        for path in base.tree.entries().keys() {
            meter.charge_len(path.len(), None)?;
            union_paths.insert(path.clone());
        }
    }
    for path in input.main.entries().keys() {
        meter.charge_len(path.len(), None)?;
        union_paths.insert(path.clone());
    }
    for path in input.source.entries().keys() {
        meter.charge_len(path.len(), None)?;
        union_paths.insert(path.clone());
    }

    let mut merged_entries = BTreeMap::new();
    let mut conflicts = Vec::new();
    for path in union_paths {
        meter.charge_len(path.len(), Some(&path))?;
        let mode = merge_mode_for_path(input.policy, &path)?;
        let base_states: Vec<Option<&TreeEntry>> = input
            .bases
            .iter()
            .map(|base| base.tree.get(&path))
            .collect();
        let main_state = input.main.get(&path);
        let source_state = input.source.get(&path);
        let decision = decide_path(
            &path,
            mode,
            &base_states,
            main_state,
            source_state,
            input.limits,
            &mut meter,
        )?;
        match decision {
            PathDecision::Absent => {}
            PathDecision::Present(entry) => {
                merged_entries.insert(path.clone(), entry);
            }
            PathDecision::Conflict(reason) => {
                if conflicts.len() >= input.limits.max_conflicts {
                    return Err(MergeError::with_path(
                        MergeErrorKind::ConflictBudgetExceeded,
                        &path,
                    ));
                }
                conflicts.push(PathMergeConflict {
                    path: path.clone(),
                    reason,
                    terms: conflict_terms(&base_states, main_state, source_state),
                });
            }
        }
    }

    if conflicts.is_empty() {
        Ok(MergeOutcome::Merged(MergedTree::new(merged_entries)?))
    } else {
        Ok(MergeOutcome::Conflict(MergeConflictSet {
            conflicts,
            clean_entries: merged_entries,
        }))
    }
}

fn validate_path(path: &[u8]) -> Result<(), MergeError> {
    if crate::path::valid_exact_path(path) {
        Ok(())
    } else {
        Err(MergeError::with_path(MergeErrorKind::InvalidPath, path))
    }
}

fn validate_entry(entry: &TreeEntry, path: Option<&[u8]>) -> Result<(), MergeError> {
    let invalid = entry.object_digest.is_empty()
        || entry.object_digest.len() > MAX_OBJECT_DIGEST_BYTES
        || (entry.mode == TreeObjectMode::Directory && !entry.bytes.is_empty());
    if invalid {
        Err(match path {
            Some(path) => MergeError::with_path(MergeErrorKind::InvalidEntry, path),
            None => MergeError::new(MergeErrorKind::InvalidEntry),
        })
    } else {
        Ok(())
    }
}

fn validate_hierarchy<E>(
    entries: &BTreeMap<Vec<u8>, E>,
    mode_of: impl Fn(&E) -> TreeObjectMode,
) -> Result<(), MergeError> {
    for path in entries.keys() {
        validate_path(path)?;
        for (index, byte) in path.iter().enumerate() {
            if *byte != b'/' {
                continue;
            }
            let Some(parent) = path.get(..index) else {
                return Err(MergeError::with_path(
                    MergeErrorKind::InvalidTreeShape,
                    path,
                ));
            };
            match entries.get(parent) {
                Some(parent_entry) if mode_of(parent_entry) == TreeObjectMode::Directory => {}
                Some(_) | None => {
                    return Err(MergeError::with_path(
                        MergeErrorKind::InvalidTreeShape,
                        path,
                    ));
                }
            }
        }
    }
    Ok(())
}

fn validate_bases(bases: &[BaseSnapshot], limits: MergeLimits) -> Result<(), MergeError> {
    if bases.len() > limits.max_bases {
        return Err(MergeError::new(MergeErrorKind::PathBudgetExceeded));
    }
    for base in bases {
        if base.entry_id.is_empty() || base.entry_id.len() > MAX_OBJECT_DIGEST_BYTES {
            return Err(MergeError::new(MergeErrorKind::InvalidBaseOrdering));
        }
    }
    for pair in bases.windows(2) {
        let Some(left) = pair.first() else {
            return Err(MergeError::new(MergeErrorKind::Internal));
        };
        let Some(right) = pair.get(1) else {
            return Err(MergeError::new(MergeErrorKind::Internal));
        };
        if compare_entry_ids(&left.entry_id, &right.entry_id) != std::cmp::Ordering::Less {
            return Err(MergeError::new(MergeErrorKind::InvalidBaseOrdering));
        }
    }
    Ok(())
}

fn validate_snapshot_budgets(
    input: &MergeInput<'_>,
    limits: MergeLimits,
) -> Result<(), MergeError> {
    let mut total_bytes = 0usize;
    let mut validate_one = |snapshot: &TreeSnapshot| -> Result<(), MergeError> {
        if snapshot.len() > limits.max_paths_per_snapshot {
            return Err(MergeError::new(MergeErrorKind::PathBudgetExceeded));
        }
        for entry in snapshot.entries().values() {
            if entry.bytes.len() > limits.max_file_bytes {
                return Err(MergeError::new(MergeErrorKind::ByteBudgetExceeded));
            }
            total_bytes = total_bytes.saturating_add(entry.bytes.len());
        }
        Ok(())
    };
    for base in input.bases {
        validate_one(&base.tree)?;
    }
    validate_one(input.main)?;
    validate_one(input.source)?;
    if total_bytes > limits.max_total_input_bytes {
        Err(MergeError::new(MergeErrorKind::ByteBudgetExceeded))
    } else {
        Ok(())
    }
}

fn merge_pattern_matches(pattern: &[u8], path: &[u8]) -> bool {
    if pattern == b"**" {
        return true;
    }
    if let Some(prefix) = pattern.strip_suffix(b"/**") {
        return path.len() > prefix.len()
            && path.starts_with(prefix)
            && path.get(prefix.len()) == Some(&b'/');
    }
    pattern == path
}

fn merge_pattern_specificity(pattern: &[u8]) -> (u8, usize) {
    if pattern == b"**" {
        (0, 0)
    } else if let Some(prefix) = pattern.strip_suffix(b"/**") {
        (1, prefix.len())
    } else {
        (2, pattern.len())
    }
}

fn same_state(left: Option<&TreeEntry>, right: Option<&TreeEntry>) -> bool {
    match (left, right) {
        (None, None) => true,
        (Some(left), Some(right)) => left.mode == right.mode && left.bytes == right.bytes,
        _ => false,
    }
}

fn uniform_base_state<'a>(base_states: &[Option<&'a TreeEntry>]) -> Option<Option<&'a TreeEntry>> {
    if base_states.is_empty() {
        return Some(None);
    }
    let first = base_states.first().copied().unwrap_or(None);
    if base_states.iter().all(|state| same_state(*state, first)) {
        Some(first)
    } else {
        None
    }
}

enum PathDecision {
    Absent,
    Present(MergedEntry),
    Conflict(MergeConflictReason),
}

impl fmt::Debug for PathDecision {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Absent => f.write_str("Absent"),
            Self::Present(_) => f.write_str("Present(..)"),
            Self::Conflict(reason) => write!(f, "Conflict({reason:?})"),
        }
    }
}

fn selected_decision(state: Option<&TreeEntry>) -> PathDecision {
    match state {
        None => PathDecision::Absent,
        Some(entry) => PathDecision::Present(MergedEntry {
            mode: entry.mode,
            bytes: entry.bytes.clone(),
        }),
    }
}

fn decide_path(
    path: &[u8],
    mode: PolicyMergeMode,
    base_states: &[Option<&TreeEntry>],
    main_state: Option<&TreeEntry>,
    source_state: Option<&TreeEntry>,
    limits: MergeLimits,
    meter: &mut WorkMeter,
) -> Result<PathDecision, MergeError> {
    let mut comparison_bytes = 0usize;
    for entry in base_states
        .iter()
        .copied()
        .chain([main_state, source_state])
        .flatten()
    {
        comparison_bytes = comparison_bytes
            .saturating_add(entry.bytes.len())
            .saturating_add(entry.object_digest.len());
    }
    meter.charge_len(comparison_bytes, Some(path))?;
    let unchanged_everywhere = same_state(main_state, source_state)
        && base_states
            .iter()
            .all(|base_state| same_state(*base_state, main_state));
    if unchanged_everywhere {
        return Ok(selected_decision(main_state));
    }
    if same_state(main_state, source_state) {
        return Ok(selected_decision(main_state));
    }
    let Some(uniform_base) = uniform_base_state(base_states) else {
        return Ok(PathDecision::Conflict(MergeConflictReason::DivergentBases));
    };
    if let Some(base) = uniform_base {
        if base.mode == TreeObjectMode::Directory {
            let delete_versus_subtree_edit = match (main_state, source_state) {
                (None, Some(retained)) | (Some(retained), None) => {
                    retained.mode == TreeObjectMode::Directory
                        && retained.object_digest != base.object_digest
                }
                _ => false,
            };
            if delete_versus_subtree_edit {
                return Ok(PathDecision::Conflict(MergeConflictReason::DeleteModify));
            }
        }
    }
    if same_state(source_state, uniform_base) {
        return Ok(selected_decision(main_state));
    }
    if mode == PolicyMergeMode::ConflictAlways {
        return Ok(PathDecision::Conflict(MergeConflictReason::ForcedByPolicy));
    }
    if same_state(main_state, uniform_base) {
        return Ok(selected_decision(source_state));
    }
    merge_divergent_states(
        path,
        mode,
        uniform_base,
        main_state,
        source_state,
        limits,
        meter,
    )
}

fn merge_divergent_states(
    path: &[u8],
    policy_mode: PolicyMergeMode,
    base_state: Option<&TreeEntry>,
    main_state: Option<&TreeEntry>,
    source_state: Option<&TreeEntry>,
    limits: MergeLimits,
    meter: &mut WorkMeter,
) -> Result<PathDecision, MergeError> {
    if base_state.is_none() {
        return Ok(PathDecision::Conflict(MergeConflictReason::AddAdd));
    }
    if main_state.is_none() || source_state.is_none() {
        return Ok(PathDecision::Conflict(MergeConflictReason::DeleteModify));
    }
    let Some(base) = base_state else {
        return Err(MergeError::new(MergeErrorKind::Internal));
    };
    let Some(main) = main_state else {
        return Err(MergeError::new(MergeErrorKind::Internal));
    };
    let Some(source) = source_state else {
        return Err(MergeError::new(MergeErrorKind::Internal));
    };
    if main.mode != source.mode {
        let reason =
            if main.mode == TreeObjectMode::Directory || source.mode == TreeObjectMode::Directory {
                MergeConflictReason::PathConflict
            } else {
                MergeConflictReason::ModeConflict
            };
        return Ok(PathDecision::Conflict(reason));
    }
    match main.mode {
        TreeObjectMode::Directory => Err(MergeError::new(MergeErrorKind::Internal)),
        TreeObjectMode::Symlink => Ok(PathDecision::Conflict(MergeConflictReason::SymlinkOpaque)),
        TreeObjectMode::GitLink => Ok(PathDecision::Conflict(MergeConflictReason::GitLinkOpaque)),
        TreeObjectMode::Blob | TreeObjectMode::Executable => match policy_mode {
            PolicyMergeMode::BinaryOpaque => {
                Ok(PathDecision::Conflict(MergeConflictReason::BinaryOpaque))
            }
            PolicyMergeMode::ConflictAlways => {
                Ok(PathDecision::Conflict(MergeConflictReason::ForcedByPolicy))
            }
            PolicyMergeMode::TextUtf8 => {
                merge_text_entries(path, base, main, source, limits, meter)
            }
        },
    }
}

fn merge_text_entries(
    path: &[u8],
    base: &TreeEntry,
    main: &TreeEntry,
    source: &TreeEntry,
    limits: MergeLimits,
    meter: &mut WorkMeter,
) -> Result<PathDecision, MergeError> {
    let base_text = exact_text_mergeable(path, &base.bytes, meter)?;
    let main_text = exact_text_mergeable(path, &main.bytes, meter)?;
    let source_text = exact_text_mergeable(path, &source.bytes, meter)?;
    if !(base_text && main_text && source_text) {
        return Ok(PathDecision::Conflict(MergeConflictReason::TextIneligible));
    }
    let base_lines = split_lines(&base.bytes);
    let main_lines = split_lines(&main.bytes);
    let source_lines = split_lines(&source.bytes);
    if base_lines.len() > limits.max_lines_per_file
        || main_lines.len() > limits.max_lines_per_file
        || source_lines.len() > limits.max_lines_per_file
    {
        return Err(MergeError::with_path(
            MergeErrorKind::DiffBudgetExceeded,
            path,
        ));
    }
    match merge_line_sequences(path, &base_lines, &main_lines, &source_lines, limits, meter)? {
        TextMergeResult::Clean(bytes) => Ok(PathDecision::Present(MergedEntry {
            mode: main.mode,
            bytes,
        })),
        TextMergeResult::Conflicted => {
            Ok(PathDecision::Conflict(MergeConflictReason::TextConflict))
        }
    }
}

fn exact_text_mergeable(
    path: &[u8],
    bytes: &[u8],
    meter: &mut WorkMeter,
) -> Result<bool, MergeError> {
    meter.charge_len(bytes.len(), Some(path))?;
    Ok(std::str::from_utf8(bytes).is_ok() && !bytes.contains(&0))
}

fn split_lines(bytes: &[u8]) -> Vec<&[u8]> {
    let mut lines = Vec::new();
    let mut rest = bytes;
    while let Some(position) = rest
        .iter()
        .position(|byte| *byte == b'\n' || *byte == b'\r')
    {
        let mut consume = position.saturating_add(1);
        if rest.get(position) == Some(&b'\r') && rest.get(consume) == Some(&b'\n') {
            consume = consume.saturating_add(1);
        }
        let (line, tail) = rest.split_at(consume);
        lines.push(line);
        rest = tail;
    }
    if !rest.is_empty() {
        lines.push(rest);
    }
    lines
}

enum TextMergeResult {
    Clean(Vec<u8>),
    Conflicted,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct LineChange {
    start: usize,
    end: usize,
    lines: Vec<Vec<u8>>,
}

#[derive(Debug, Clone, Copy)]
struct LineSpan {
    base_start: usize,
    base_end: usize,
    side_start: usize,
    side_end: usize,
}

fn merge_line_sequences(
    path: &[u8],
    base: &[&[u8]],
    main: &[&[u8]],
    source: &[&[u8]],
    limits: MergeLimits,
    meter: &mut WorkMeter,
) -> Result<TextMergeResult, MergeError> {
    let main_matches = lcs_matches(path, base, main, limits, meter)?;
    let source_matches = lcs_matches(path, base, source, limits, meter)?;
    let main_changes = extract_line_changes(path, base, main, &main_matches, meter)?;
    let source_changes = extract_line_changes(path, base, source, &source_matches, meter)?;
    let Some(changes) = merge_line_changes(main_changes, source_changes) else {
        return Ok(TextMergeResult::Conflicted);
    };
    let output = apply_line_changes(path, base, &changes, limits, meter)?;
    Ok(TextMergeResult::Clean(output))
}

fn extract_line_changes(
    path: &[u8],
    base: &[&[u8]],
    side: &[&[u8]],
    matches: &BTreeMap<usize, usize>,
    meter: &mut WorkMeter,
) -> Result<Vec<LineChange>, MergeError> {
    let mut changes = Vec::new();
    let mut base_position = 0usize;
    let mut side_position = 0usize;
    for (base_index, side_index) in matches {
        push_line_change(
            path,
            &mut changes,
            base,
            side,
            LineSpan {
                base_start: base_position,
                base_end: *base_index,
                side_start: side_position,
                side_end: *side_index,
            },
            meter,
        )?;
        base_position = increment(*base_index)?;
        side_position = increment(*side_index)?;
    }
    push_line_change(
        path,
        &mut changes,
        base,
        side,
        LineSpan {
            base_start: base_position,
            base_end: base.len(),
            side_start: side_position,
            side_end: side.len(),
        },
        meter,
    )?;
    Ok(changes)
}

fn push_line_change(
    path: &[u8],
    changes: &mut Vec<LineChange>,
    base: &[&[u8]],
    side: &[&[u8]],
    span: LineSpan,
    meter: &mut WorkMeter,
) -> Result<(), MergeError> {
    let base_region = line_slice(base, span.base_start, span.base_end)?;
    let side_region = line_slice(side, span.side_start, span.side_end)?;
    if base_region == side_region {
        return Ok(());
    }
    let mut lines = Vec::new();
    for line in side_region {
        meter.charge_len(line.len(), Some(path))?;
        lines.push((*line).to_vec());
    }
    changes.push(LineChange {
        start: span.base_start,
        end: span.base_end,
        lines,
    });
    Ok(())
}

fn merge_line_changes(
    main_changes: Vec<LineChange>,
    source_changes: Vec<LineChange>,
) -> Option<Vec<LineChange>> {
    let mut combined = Vec::new();
    for change in main_changes {
        combined.push(change);
    }
    for change in source_changes {
        let mut identical = false;
        for existing in &combined {
            if line_changes_overlap(existing, &change) {
                if existing == &change {
                    identical = true;
                } else {
                    return None;
                }
            }
        }
        if !identical {
            combined.push(change);
        }
    }
    combined.sort_by(|left, right| {
        left.start
            .cmp(&right.start)
            .then_with(|| left.end.cmp(&right.end))
    });
    Some(combined)
}

fn line_changes_overlap(left: &LineChange, right: &LineChange) -> bool {
    let left_insert = left.start == left.end;
    let right_insert = right.start == right.end;
    match (left_insert, right_insert) {
        (true, true) => left.start == right.start,
        (true, false) => insertion_overlaps_change(left.start, right),
        (false, true) => insertion_overlaps_change(right.start, left),
        (false, false) => left.start < right.end && right.start < left.end,
    }
}

fn insertion_overlaps_change(position: usize, change: &LineChange) -> bool {
    if change.start == change.end {
        position == change.start
    } else {
        change.start <= position && position <= change.end
    }
}

fn apply_line_changes(
    path: &[u8],
    base: &[&[u8]],
    changes: &[LineChange],
    limits: MergeLimits,
    meter: &mut WorkMeter,
) -> Result<Vec<u8>, MergeError> {
    let mut output = Vec::new();
    let mut base_position = 0usize;
    for change in changes {
        if change.start < base_position {
            return Err(MergeError::new(MergeErrorKind::Internal));
        }
        for line in line_slice(base, base_position, change.start)? {
            append_exact_line(path, &mut output, line, limits, meter)?;
        }
        for line in &change.lines {
            append_exact_line(path, &mut output, line, limits, meter)?;
        }
        base_position = change.end;
    }
    for line in line_slice(base, base_position, base.len())? {
        append_exact_line(path, &mut output, line, limits, meter)?;
    }
    Ok(output)
}

fn append_exact_line(
    path: &[u8],
    output: &mut Vec<u8>,
    line: &[u8],
    limits: MergeLimits,
    meter: &mut WorkMeter,
) -> Result<(), MergeError> {
    meter.charge_len(line.len(), Some(path))?;
    let new_len = output.len().saturating_add(line.len());
    if new_len > limits.max_file_bytes {
        return Err(MergeError::with_path(
            MergeErrorKind::ByteBudgetExceeded,
            path,
        ));
    }
    output.extend_from_slice(line);
    Ok(())
}

fn line_slice<'a, 'b>(
    lines: &'b [&'a [u8]],
    start: usize,
    end: usize,
) -> Result<&'b [&'a [u8]], MergeError> {
    lines
        .get(start..end)
        .ok_or_else(|| MergeError::new(MergeErrorKind::Internal))
}

fn lcs_matches(
    path: &[u8],
    left: &[&[u8]],
    right: &[&[u8]],
    limits: MergeLimits,
    meter: &mut WorkMeter,
) -> Result<BTreeMap<usize, usize>, MergeError> {
    let width = right
        .len()
        .checked_add(1)
        .ok_or_else(|| MergeError::new(MergeErrorKind::Internal))?;
    let height = left
        .len()
        .checked_add(1)
        .ok_or_else(|| MergeError::new(MergeErrorKind::Internal))?;
    let cells = width
        .checked_mul(height)
        .ok_or_else(|| MergeError::new(MergeErrorKind::Internal))?;
    if cells > limits.max_diff_cells {
        return Err(MergeError::with_path(
            MergeErrorKind::DiffBudgetExceeded,
            path,
        ));
    }
    meter.charge_len(cells, Some(path))?;
    let mut table = vec![0usize; cells];
    for row in (0..left.len()).rev() {
        for column in (0..right.len()).rev() {
            let index = flat_index(row, column, width)?;
            let next_row = increment(row)?;
            let next_column = increment(column)?;
            let diagonal = table_get(&table, flat_index(next_row, next_column, width)?)?;
            let value = if left.get(row).copied() == right.get(column).copied() {
                diagonal.saturating_add(1)
            } else {
                let down = table_get(&table, flat_index(next_row, column, width)?)?;
                let sideways = table_get(&table, flat_index(row, next_column, width)?)?;
                down.max(sideways)
            };
            table_set(&mut table, index, value)?;
        }
    }

    let mut matches = BTreeMap::new();
    let mut row = 0usize;
    let mut column = 0usize;
    while row < left.len() && column < right.len() {
        meter.charge(1, Some(path))?;
        if left.get(row).copied() == right.get(column).copied() {
            matches.insert(row, column);
            row = increment(row)?;
            column = increment(column)?;
            continue;
        }
        let next_row = increment(row)?;
        let next_column = increment(column)?;
        let down = table_get(&table, flat_index(next_row, column, width)?)?;
        let sideways = table_get(&table, flat_index(row, next_column, width)?)?;
        if down >= sideways {
            row = next_row;
        } else {
            column = next_column;
        }
    }
    Ok(matches)
}

fn flat_index(row: usize, column: usize, width: usize) -> Result<usize, MergeError> {
    row.checked_mul(width)
        .and_then(|value| value.checked_add(column))
        .ok_or_else(|| MergeError::new(MergeErrorKind::Internal))
}

fn table_get(table: &[usize], index: usize) -> Result<usize, MergeError> {
    table
        .get(index)
        .copied()
        .ok_or_else(|| MergeError::new(MergeErrorKind::Internal))
}

fn table_set(table: &mut [usize], index: usize, value: usize) -> Result<(), MergeError> {
    let Some(cell) = table.get_mut(index) else {
        return Err(MergeError::new(MergeErrorKind::Internal));
    };
    *cell = value;
    Ok(())
}

fn increment(value: usize) -> Result<usize, MergeError> {
    value
        .checked_add(1)
        .ok_or_else(|| MergeError::new(MergeErrorKind::Internal))
}

fn conflict_terms(
    base_states: &[Option<&TreeEntry>],
    main_state: Option<&TreeEntry>,
    source_state: Option<&TreeEntry>,
) -> Vec<ConflictTerm> {
    let mut terms = Vec::new();
    for (index, state) in base_states.iter().enumerate() {
        let ordinal = u64::try_from(index.saturating_add(1)).unwrap_or(u64::MAX);
        terms.push(conflict_term(ConflictSide::Base, ordinal, *state));
    }
    terms.push(conflict_term(ConflictSide::Main, 0, main_state));
    terms.push(conflict_term(ConflictSide::Source, 0, source_state));
    terms
}

fn conflict_term(side: ConflictSide, base_ordinal: u64, state: Option<&TreeEntry>) -> ConflictTerm {
    match state {
        None => ConflictTerm {
            side,
            base_ordinal,
            mode: ConflictMode::AbsentOrEmpty,
            object_digest: Vec::new(),
        },
        Some(entry) => ConflictTerm {
            side,
            base_ordinal,
            mode: entry.mode.conflict_mode(),
            object_digest: entry.object_digest.clone(),
        },
    }
}

struct WorkMeter {
    used: u64,
    maximum: u64,
}

impl WorkMeter {
    const fn new(maximum: u64) -> Self {
        Self { used: 0, maximum }
    }

    fn charge(&mut self, units: u64, path: Option<&[u8]>) -> Result<(), MergeError> {
        self.used = self.used.saturating_add(units.max(1));
        if self.used > self.maximum {
            Err(match path {
                Some(path) => MergeError::with_path(MergeErrorKind::WorkBudgetExceeded, path),
                None => MergeError::new(MergeErrorKind::WorkBudgetExceeded),
            })
        } else {
            Ok(())
        }
    }

    fn charge_len(&mut self, len: usize, path: Option<&[u8]>) -> Result<(), MergeError> {
        let units = u64::try_from(len).unwrap_or(u64::MAX);
        self.charge(units, path)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::policy::Voter;
    use crate::rec_codec::{Ctx, HashAlg, TypedId};

    fn object(mode: TreeObjectMode, seed: u8, bytes: &[u8]) -> TreeEntry {
        TreeEntry::new(mode, vec![seed; 48], bytes.to_vec()).unwrap()
    }

    fn blob(seed: u8, bytes: &[u8]) -> TreeEntry {
        object(TreeObjectMode::Blob, seed, bytes)
    }

    fn dir(seed: u8) -> TreeEntry {
        object(TreeObjectMode::Directory, seed, b"")
    }

    fn snapshot(entries: Vec<(&[u8], TreeEntry)>) -> TreeSnapshot {
        TreeSnapshot::new(
            entries
                .into_iter()
                .map(|(path, entry)| (path.to_vec(), entry))
                .collect(),
        )
        .unwrap()
    }

    fn policy_with_rules(rules: Vec<Rule>) -> Policy {
        Policy {
            domain: [9; 16],
            repo: Some([8; 16]),
            epoch: 1,
            previous: vec![0; 48],
            proposer_account: [1; 16],
            proposer_key: [2; 48],
            update_threshold: 1,
            voters: vec![Voter {
                account: [3; 16],
                typed_pk: b"typed-test-key".to_vec(),
                role: 1,
            }],
            e5_human: 4,
            e5_agent: 4,
            wait_enabled: false,
            max_requests: 1,
            request_lifetime_ms: 1,
            rules,
        }
    }

    fn text_policy() -> Policy {
        policy_with_rules(vec![Rule::Merge {
            pattern: b"**".to_vec(),
            mode: 1,
        }])
    }

    fn policy_with_mode(path: &[u8], mode: u64) -> Policy {
        policy_with_rules(vec![
            Rule::Merge {
                pattern: b"**".to_vec(),
                mode: 1,
            },
            Rule::Merge {
                pattern: path.to_vec(),
                mode,
            },
        ])
    }

    fn merge_default(
        base: &TreeSnapshot,
        main: &TreeSnapshot,
        source: &TreeSnapshot,
        policy: &Policy,
    ) -> MergeOutcome {
        merge3(base, main, source, policy, MergeLimits::interface_default()).unwrap()
    }

    fn merged_bytes(outcome: &MergeOutcome, path: &[u8]) -> Vec<u8> {
        let MergeOutcome::Merged(tree) = outcome else {
            panic!("expected merged outcome: {outcome:?}");
        };
        tree.get(path).unwrap().bytes.clone()
    }

    fn conflict(outcome: MergeOutcome) -> MergeConflictSet {
        let MergeOutcome::Conflict(conflicts) = outcome else {
            panic!("expected conflict outcome: {outcome:?}");
        };
        conflicts
    }

    fn base_snapshot(id: u8, tree: TreeSnapshot) -> BaseSnapshot {
        BaseSnapshot {
            entry_id: vec![id],
            tree,
        }
    }

    #[test]
    fn one_sided_source_text_change_is_byte_exact() {
        let policy = text_policy();
        let base = snapshot(vec![(b"a.txt", blob(1, b"one\r\ntwo\n"))]);
        let main = base.clone();
        let source = snapshot(vec![(b"a.txt", blob(2, b"one\r\ntwo\nthree\r\n"))]);

        let outcome = merge_default(&base, &main, &source, &policy);

        assert_eq!(
            merged_bytes(&outcome, b"a.txt"),
            b"one\r\ntwo\nthree\r\n".to_vec()
        );
    }

    #[test]
    fn separated_text_edits_merge_without_line_or_unicode_normalization() {
        let policy = text_policy();
        let base = snapshot(vec![(
            b"a.txt",
            blob(1, "one\r\ntwo\nhéllo\r\nfour\n".as_bytes()),
        )]);
        let main = snapshot(vec![(
            b"a.txt",
            blob(2, "ONE\r\ntwo\nhéllo\r\nfour\n".as_bytes()),
        )]);
        let source = snapshot(vec![(
            b"a.txt",
            blob(3, "one\r\ntwo\nhéllo\r\nFOUR\n".as_bytes()),
        )]);

        let first = merge_default(&base, &main, &source, &policy);
        let second = merge_default(&base, &main, &source, &policy);

        assert_eq!(first, second);
        assert_eq!(
            merged_bytes(&first, b"a.txt"),
            "ONE\r\ntwo\nhéllo\r\nFOUR\n".as_bytes().to_vec()
        );
    }

    #[test]
    fn adjacent_nonoverlapping_replacements_and_bare_cr_lines_merge() {
        let policy = text_policy();
        let base = snapshot(vec![(b"a.txt", blob(1, b"a\rb\r"))]);
        let main = snapshot(vec![(b"a.txt", blob(2, b"A\rb\r"))]);
        let source = snapshot(vec![(b"a.txt", blob(3, b"a\rB\r"))]);

        let outcome = merge_default(&base, &main, &source, &policy);

        assert_eq!(merged_bytes(&outcome, b"a.txt"), b"A\rB\r".to_vec());
    }

    #[test]
    fn separated_insertions_and_deletions_merge_byte_exactly() {
        let policy = text_policy();
        let base = snapshot(vec![(b"a.txt", blob(1, b"a\nx\nb\ny\nc"))]);
        let inserted_main = snapshot(vec![(b"a.txt", blob(2, b"a\nmain\nx\nb\ny\nc"))]);
        let inserted_source = snapshot(vec![(b"a.txt", blob(3, b"a\nx\nb\nsource\ny\nc"))]);
        let outcome = merge_default(&base, &inserted_main, &inserted_source, &policy);
        assert_eq!(
            merged_bytes(&outcome, b"a.txt"),
            b"a\nmain\nx\nb\nsource\ny\nc".to_vec()
        );

        let deleted_main = snapshot(vec![(b"a.txt", blob(4, b"a\nb\ny\nc"))]);
        let deleted_source = snapshot(vec![(b"a.txt", blob(5, b"a\nx\nb\nc"))]);
        let outcome = merge_default(&base, &deleted_main, &deleted_source, &policy);
        assert_eq!(merged_bytes(&outcome, b"a.txt"), b"a\nb\nc".to_vec());
    }

    #[test]
    fn identical_text_change_is_not_a_conflict() {
        let policy = text_policy();
        let base = snapshot(vec![(b"a.txt", blob(1, b"one\ntwo\n"))]);
        let main = snapshot(vec![(b"a.txt", blob(2, b"one\nTWO\n"))]);
        let source = main.clone();

        let outcome = merge_default(&base, &main, &source, &policy);

        assert_eq!(merged_bytes(&outcome, b"a.txt"), b"one\nTWO\n".to_vec());
    }

    #[test]
    fn overlapping_text_edits_conflict_and_carry_base_main_source_terms() {
        let policy = text_policy();
        let base = snapshot(vec![(b"a.txt", blob(1, b"one\ntwo\n"))]);
        let main = snapshot(vec![(b"a.txt", blob(2, b"one\nMAIN\n"))]);
        let source = snapshot(vec![(b"a.txt", blob(3, b"one\nSOURCE\n"))]);

        let conflicts = conflict(merge_default(&base, &main, &source, &policy));

        assert_eq!(conflicts.len(), 1);
        let item = conflicts.conflicts().first().unwrap();
        assert_eq!(item.path, b"a.txt".to_vec());
        assert_eq!(item.reason, MergeConflictReason::TextConflict);
        assert_eq!(item.terms.len(), 3);
        assert_eq!(item.terms[0].side, ConflictSide::Base);
        assert_eq!(item.terms[0].base_ordinal, 1);
        assert_eq!(item.terms[0].object_digest, vec![1; 48]);
        assert_eq!(item.terms[1].side, ConflictSide::Main);
        assert_eq!(item.terms[1].object_digest, vec![2; 48]);
        assert_eq!(item.terms[2].side, ConflictSide::Source);
        assert_eq!(item.terms[2].object_digest, vec![3; 48]);
    }

    #[test]
    fn conflict_terms_encode_as_merge_conflict_v1_without_modification() {
        let policy = text_policy();
        let base = snapshot(vec![(b"a.txt", blob(1, b"one\ntwo\n"))]);
        let main = snapshot(vec![(b"a.txt", blob(2, b"one\nMAIN\n"))]);
        let source = snapshot(vec![(b"a.txt", blob(3, b"one\nSOURCE\n"))]);
        let conflicts = conflict(merge_default(&base, &main, &source, &policy));
        let item = conflicts.conflicts().first().unwrap();
        let typed = |seed: u8| TypedId {
            alg: HashAlg::Sha384,
            digest: vec![seed; 48],
        };
        let wire = crate::merge_conflict::MergeConflict {
            ctx: Ctx {
                domain: [1; 16],
                journal: [2; 16],
                repo: Some([3; 16]),
                target_log: [4; 16],
                policy_epoch: 1,
            },
            main: typed(0x21),
            source: typed(0x22),
            bases: vec![typed(0x20)],
            path: item.path.clone(),
            terms: item.terms.clone(),
            policy: typed(0x23),
        };

        let encoded = wire.encode().unwrap();
        let decoded = crate::merge_conflict::MergeConflict::decode(&encoded).unwrap();

        assert_eq!(decoded.terms, item.terms);
    }

    #[test]
    fn binary_opaque_one_sided_change_is_exact_and_divergent_change_conflicts() {
        let policy = policy_with_mode(b"data.bin", 2);
        let base = snapshot(vec![(b"data.bin", blob(1, &[0, 159, 255, 13]))]);
        let main = base.clone();
        let source = snapshot(vec![(b"data.bin", blob(2, &[0, 159, 255, 14]))]);

        let outcome = merge_default(&base, &main, &source, &policy);
        assert_eq!(merged_bytes(&outcome, b"data.bin"), vec![0, 159, 255, 14]);

        let main_changed = snapshot(vec![(b"data.bin", blob(3, &[1, 159, 255, 13]))]);
        let conflicts = conflict(merge_default(&base, &main_changed, &source, &policy));
        assert_eq!(
            conflicts.conflicts().first().unwrap().reason,
            MergeConflictReason::BinaryOpaque
        );
    }

    #[test]
    fn gitlink_is_opaque_even_when_policy_selects_text() {
        let policy = text_policy();
        let base = snapshot(vec![(
            b"sub",
            object(TreeObjectMode::GitLink, 1, b"commit-base"),
        )]);
        let main = snapshot(vec![(
            b"sub",
            object(TreeObjectMode::GitLink, 2, b"commit-main"),
        )]);
        let source = snapshot(vec![(
            b"sub",
            object(TreeObjectMode::GitLink, 3, b"commit-source"),
        )]);

        let conflicts = conflict(merge_default(&base, &main, &source, &policy));

        assert_eq!(
            conflicts.conflicts().first().unwrap().reason,
            MergeConflictReason::GitLinkOpaque
        );
    }

    #[test]
    fn symlink_targets_are_exact_and_never_text_merged() {
        let policy = text_policy();
        let base = snapshot(vec![(
            b"link",
            object(TreeObjectMode::Symlink, 1, b"target\r\nbase"),
        )]);
        let main = snapshot(vec![(
            b"link",
            object(TreeObjectMode::Symlink, 2, b"target\r\nmain"),
        )]);
        let source = snapshot(vec![(
            b"link",
            object(TreeObjectMode::Symlink, 3, b"target\r\nsource"),
        )]);

        let conflicts = conflict(merge_default(&base, &main, &source, &policy));

        assert_eq!(
            conflicts.conflicts().first().unwrap().reason,
            MergeConflictReason::SymlinkOpaque
        );
    }

    #[test]
    fn mode_conflict_and_file_directory_path_conflict_are_distinct() {
        let policy = text_policy();
        let base = snapshot(vec![(b"x", blob(1, b"base\n"))]);
        let mode_main = snapshot(vec![(
            b"x",
            object(TreeObjectMode::Executable, 2, b"base\n"),
        )]);
        let mode_source = snapshot(vec![(b"x", blob(3, b"source\n"))]);
        let conflicts = conflict(merge_default(&base, &mode_main, &mode_source, &policy));
        assert_eq!(
            conflicts.conflicts().first().unwrap().reason,
            MergeConflictReason::ModeConflict
        );

        let dir_main = snapshot(vec![(b"x", dir(4))]);
        let conflicts = conflict(merge_default(&base, &dir_main, &mode_source, &policy));
        assert_eq!(
            conflicts.conflicts().first().unwrap().reason,
            MergeConflictReason::PathConflict
        );
    }

    #[test]
    fn nested_text_merge_is_not_blocked_by_changed_directory_digests() {
        let policy = text_policy();
        let base = snapshot(vec![
            (b"a", dir(1)),
            (b"a/x.txt", blob(1, b"one\ntwo\nthree\n")),
        ]);
        let main = snapshot(vec![
            (b"a", dir(2)),
            (b"a/x.txt", blob(2, b"ONE\ntwo\nthree\n")),
        ]);
        let source = snapshot(vec![
            (b"a", dir(3)),
            (b"a/x.txt", blob(3, b"one\ntwo\nTHREE\n")),
        ]);

        let outcome = merge_default(&base, &main, &source, &policy);

        assert_eq!(
            merged_bytes(&outcome, b"a/x.txt"),
            b"ONE\ntwo\nTHREE\n".to_vec()
        );
    }

    #[test]
    fn deleting_an_unchanged_directory_is_clean() {
        let policy = text_policy();
        let base = snapshot(vec![(b"a", dir(1)), (b"a/x.txt", blob(1, b"base\n"))]);
        let main = TreeSnapshot::empty();
        let source = base.clone();

        let outcome = merge_default(&base, &main, &source, &policy);
        let MergeOutcome::Merged(tree) = outcome else {
            panic!("expected clean directory deletion");
        };
        assert!(tree.is_empty());
    }

    #[test]
    fn directory_delete_versus_nested_add_is_a_structured_conflict() {
        let policy = text_policy();
        let base = snapshot(vec![(b"a", dir(1))]);
        let main = TreeSnapshot::empty();
        let source = snapshot(vec![(b"a", dir(2)), (b"a/x.txt", blob(3, b"nested\n"))]);

        let conflicts = conflict(merge_default(&base, &main, &source, &policy));
        let item = conflicts.conflicts().first().unwrap();

        assert_eq!(item.path, b"a".to_vec());
        assert_eq!(item.reason, MergeConflictReason::DeleteModify);
    }

    #[test]
    fn delete_modify_and_add_add_are_conflicts() {
        let policy = text_policy();
        let base = snapshot(vec![(b"x", blob(1, b"base\n"))]);
        let deleted = TreeSnapshot::empty();
        let modified = snapshot(vec![(b"x", blob(2, b"modified\n"))]);
        let conflicts = conflict(merge_default(&base, &deleted, &modified, &policy));
        assert_eq!(
            conflicts.conflicts().first().unwrap().reason,
            MergeConflictReason::DeleteModify
        );

        let empty = TreeSnapshot::empty();
        let main_add = snapshot(vec![(b"x", blob(3, b"main\n"))]);
        let source_add = snapshot(vec![(b"x", blob(4, b"source\n"))]);
        let conflicts = conflict(merge_default(&empty, &main_add, &source_add, &policy));
        assert_eq!(
            conflicts.conflicts().first().unwrap().reason,
            MergeConflictReason::AddAdd
        );
    }

    #[test]
    fn conflict_always_rejects_even_a_one_sided_incoming_change() {
        let policy = policy_with_mode(b"locked.txt", 3);
        let base = snapshot(vec![(b"locked.txt", blob(1, b"base\n"))]);
        let main = base.clone();
        let source = snapshot(vec![(b"locked.txt", blob(2, b"source\n"))]);

        let conflicts = conflict(merge_default(&base, &main, &source, &policy));

        assert_eq!(
            conflicts.conflicts().first().unwrap().reason,
            MergeConflictReason::ForcedByPolicy
        );
    }

    #[test]
    fn non_text_bytes_conflict_without_normalization_and_copy_exactly_when_one_sided() {
        let policy = text_policy();
        let base = snapshot(vec![(b"a.txt", blob(1, b"base\n"))]);
        let main = snapshot(vec![(b"a.txt", blob(2, b"main\n"))]);
        let source = snapshot(vec![(b"a.txt", blob(3, &[0xff, b'\n']))]);

        let conflicts = conflict(merge_default(&base, &main, &source, &policy));
        assert_eq!(
            conflicts.conflicts().first().unwrap().reason,
            MergeConflictReason::TextIneligible
        );

        let one_sided = merge_default(&base, &base, &source, &policy);
        assert_eq!(merged_bytes(&one_sided, b"a.txt"), vec![0xff, b'\n']);

        let nul_base = snapshot(vec![(b"n.txt", blob(4, b"base\n"))]);
        let nul_main = snapshot(vec![(b"n.txt", blob(5, b"main\n"))]);
        let nul_source = snapshot(vec![(b"n.txt", blob(6, b"source\0\n"))]);
        let conflicts = conflict(merge_default(&nul_base, &nul_main, &nul_source, &policy));
        assert_eq!(
            conflicts.conflicts().first().unwrap().reason,
            MergeConflictReason::TextIneligible
        );
    }

    #[test]
    fn unicode_and_non_utf8_paths_are_exact_and_never_folded() {
        let policy = text_policy();
        let base = TreeSnapshot::empty();
        let main = TreeSnapshot::empty();
        let nfc = "caf\u{e9}".as_bytes().to_vec();
        let nfd = "cafe\u{301}".as_bytes().to_vec();
        let non_utf8 = vec![0xff, b'a'];
        let source = TreeSnapshot::new(vec![
            (nfc.clone(), blob(1, b"nfc")),
            (nfd.clone(), blob(2, b"nfd")),
            (non_utf8.clone(), blob(3, b"raw")),
        ])
        .unwrap();

        let outcome = merge_default(&base, &main, &source, &policy);
        let MergeOutcome::Merged(tree) = outcome else {
            panic!("expected merge");
        };

        assert_eq!(tree.get(&nfc).unwrap().bytes, b"nfc".to_vec());
        assert_eq!(tree.get(&nfd).unwrap().bytes, b"nfd".to_vec());
        assert_eq!(tree.get(&non_utf8).unwrap().bytes, b"raw".to_vec());
        assert_eq!(tree.len(), 3);
    }

    #[test]
    fn malformed_path_segments_are_refused_not_normalized() {
        for path in [b"a/./b".as_slice(), b"a//b".as_slice(), b"..".as_slice()] {
            let error = TreeSnapshot::new(vec![(path.to_vec(), blob(1, b"x"))]).unwrap_err();
            assert_eq!(error.kind(), MergeErrorKind::InvalidPath);
        }
    }

    #[test]
    fn missing_and_ambiguous_signed_modes_fail_closed() {
        let missing_policy = policy_with_rules(vec![Rule::Merge {
            pattern: b"other.txt".to_vec(),
            mode: 1,
        }]);
        let error = merge_mode_for_path(&missing_policy, b"a.txt").unwrap_err();
        assert_eq!(error.kind(), MergeErrorKind::MissingMergeMode);

        let ambiguous_policy = policy_with_rules(vec![
            Rule::Merge {
                pattern: b"a.txt".to_vec(),
                mode: 1,
            },
            Rule::Merge {
                pattern: b"a.txt".to_vec(),
                mode: 2,
            },
        ]);
        let error = merge_mode_for_path(&ambiguous_policy, b"a.txt").unwrap_err();
        assert_eq!(error.kind(), MergeErrorKind::AmbiguousMergeMode);
    }

    #[test]
    fn mode_specificity_is_exact_then_longest_subtree_then_catchall() {
        let policy = policy_with_rules(vec![
            Rule::Merge {
                pattern: b"**".to_vec(),
                mode: 2,
            },
            Rule::Merge {
                pattern: b"docs/**".to_vec(),
                mode: 3,
            },
            Rule::Merge {
                pattern: b"docs/a.txt".to_vec(),
                mode: 1,
            },
        ]);

        assert_eq!(
            merge_mode_for_path(&policy, b"docs/a.txt").unwrap(),
            PolicyMergeMode::TextUtf8
        );
        assert_eq!(
            merge_mode_for_path(&policy, b"docs/other.txt").unwrap(),
            PolicyMergeMode::ConflictAlways
        );
        assert_eq!(
            merge_mode_for_path(&policy, b"src/main.rs").unwrap(),
            PolicyMergeMode::BinaryOpaque
        );
        assert_eq!(
            merge_mode_for_path(&policy, b"docs").unwrap(),
            PolicyMergeMode::BinaryOpaque
        );
    }

    #[test]
    fn divergent_bases_conflict_and_terms_cover_every_base() {
        let policy = text_policy();
        let base_one = base_snapshot(1, snapshot(vec![(b"x", blob(1, b"one\n"))]));
        let base_two = base_snapshot(2, snapshot(vec![(b"x", blob(2, b"two\n"))]));
        let bases = vec![base_one, base_two];
        let main = snapshot(vec![(b"x", blob(3, b"main\n"))]);
        let source = snapshot(vec![(b"x", blob(4, b"source\n"))]);

        let outcome = merge_base_set(MergeInput {
            bases: &bases,
            main: &main,
            source: &source,
            policy: &policy,
            engine_version: MERGE_ENGINE_VERSION,
            limits: MergeLimits::interface_default(),
        })
        .unwrap();
        let conflicts = conflict(outcome);
        let item = conflicts.conflicts().first().unwrap();

        assert_eq!(item.reason, MergeConflictReason::DivergentBases);
        assert_eq!(item.terms.len(), 4);
        assert_eq!(item.terms[0].base_ordinal, 1);
        assert_eq!(item.terms[1].base_ordinal, 2);
        assert_eq!(item.terms[0].object_digest, vec![1; 48]);
        assert_eq!(item.terms[1].object_digest, vec![2; 48]);
    }

    #[test]
    fn unsorted_or_duplicate_bases_are_refused() {
        let policy = text_policy();
        let tree = TreeSnapshot::empty();
        let bases = vec![
            base_snapshot(2, tree.clone()),
            base_snapshot(1, tree.clone()),
        ];
        let error = merge_base_set(MergeInput {
            bases: &bases,
            main: &tree,
            source: &tree,
            policy: &policy,
            engine_version: MERGE_ENGINE_VERSION,
            limits: MergeLimits::interface_default(),
        })
        .unwrap_err();
        assert_eq!(error.kind(), MergeErrorKind::InvalidBaseOrdering);
    }

    #[test]
    fn unsupported_engine_version_is_refused() {
        let policy = text_policy();
        let tree = TreeSnapshot::empty();
        let error = merge_base_set(MergeInput {
            bases: &[],
            main: &tree,
            source: &tree,
            policy: &policy,
            engine_version: 2,
            limits: MergeLimits::interface_default(),
        })
        .unwrap_err();
        assert_eq!(error.kind(), MergeErrorKind::UnsupportedEngineVersion);
    }

    #[test]
    fn path_byte_diff_work_and_conflict_budgets_fail_closed() {
        let policy = text_policy();
        let base = snapshot(vec![(b"a", blob(1, b"1\n")), (b"b", blob(2, b"x\n"))]);
        let main = snapshot(vec![(b"a", blob(3, b"A\n")), (b"b", blob(4, b"y\n"))]);
        let source = snapshot(vec![(b"a", blob(5, b"C\n")), (b"b", blob(6, b"z\n"))]);

        let mut limits = MergeLimits::interface_default();
        limits.max_work_units = 1;
        let error = merge3(&base, &main, &source, &policy, limits).unwrap_err();
        assert_eq!(error.kind(), MergeErrorKind::WorkBudgetExceeded);

        let mut limits = MergeLimits::interface_default();
        limits.max_diff_cells = 2;
        let error = merge3(&base, &main, &source, &policy, limits).unwrap_err();
        assert_eq!(error.kind(), MergeErrorKind::DiffBudgetExceeded);

        let mut limits = MergeLimits::interface_default();
        limits.max_conflicts = 1;
        let error = merge3(&base, &main, &source, &policy, limits).unwrap_err();
        assert_eq!(error.kind(), MergeErrorKind::ConflictBudgetExceeded);

        let mut limits = MergeLimits::interface_default();
        limits.max_paths_per_snapshot = 1;
        let error = merge3(&base, &main, &source, &policy, limits).unwrap_err();
        assert_eq!(error.kind(), MergeErrorKind::PathBudgetExceeded);

        let mut limits = MergeLimits::interface_default();
        limits.max_file_bytes = 1;
        let error = merge3(&base, &main, &source, &policy, limits).unwrap_err();
        assert_eq!(error.kind(), MergeErrorKind::ByteBudgetExceeded);
    }

    #[test]
    fn clean_output_path_order_and_bytes_are_deterministic() {
        let policy = text_policy();
        let base = TreeSnapshot::empty();
        let main = TreeSnapshot::empty();
        let source = TreeSnapshot::new(vec![
            (b"z".to_vec(), blob(1, b"z\r\n")),
            (b"A".to_vec(), blob(2, b"A\n")),
            (b"a".to_vec(), blob(3, b"a\n")),
        ])
        .unwrap();

        let first = merge_default(&base, &main, &source, &policy);
        let second = merge_default(&base, &main, &source, &policy);
        assert_eq!(first, second);
        let MergeOutcome::Merged(tree) = first else {
            panic!("expected merge");
        };
        let paths: Vec<Vec<u8>> = tree.entries().keys().cloned().collect();
        assert_eq!(paths, vec![b"A".to_vec(), b"a".to_vec(), b"z".to_vec()]);
        assert_eq!(tree.get(b"z").unwrap().bytes, b"z\r\n".to_vec());
    }
}
