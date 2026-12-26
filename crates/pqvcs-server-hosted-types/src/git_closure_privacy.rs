//! Git closure privacy admission (task 4.20, requirements 8.4/13.1).
//!
//! This gate runs after the server has replayed the candidate and prepared it
//! on the actual head, and before any fenced install or promotion lane may use
//! that prepared object. It is deliberately sans-I/O: the adapter supplies the
//! task-3.6 prepared-candidate evidence, the source position carried by the
//! Git closure, the server-recomputed metadata candidate, and the already
//! verified object kinds in both the server-replayed object closure and the
//! closure being admitted. Client-supplied source claims are never authoritative,
//! but comparing them with the prepared position is required so a closure
//! written for one source cannot be promoted onto another. The two object
//! sequences must match exactly: an omitted body-bearing record cannot evade
//! the privacy decision, and an extra or substituted record cannot be smuggled
//! into promotion.
//!
//! M3 `pqvcs/gitcommit/v1` objects are body-bearing privacy material: their
//! canonical bytes contain the exact Git commit body, including author,
//! committer and message text. The default admission mode therefore refuses a
//! closure containing one. An authorized regional deployment may admit it only
//! when the `regional-git-body` companion is enabled and the redaction
//! execution and restore replay lanes are both enabled. The gate itself
//! does not decide that authorization; it consumes the signed capability facts
//! exposed by their owners.
//!
//! The metadata candidate and pre-state are passed through task 1.58 unchanged.
//! That gate checks region, legacy authority, workload/device binding, signed
//! labels, every changed path and both endpoints of every rename. This module
//! adds no path grammar of its own and never hides a metadata refusal behind a
//! privacy decision.
//!
//! Successful verification returns a [`GitClosureAdmission`]. Its fields are
//! private, so a caller outside this module cannot manufacture the token after
//! a refusal. Promotion lanes should require the token by reference. No token,
//! no promotion.

use std::collections::BTreeSet;
use std::fmt;

use crate::prepare::{HeadPosition, PreparedCandidate};
use pqvcs_server_foundation::rec_codec::TypedId;
use pqvcs_server_identity::metadata_admission::{
    admit as admit_metadata, Candidate as MetadataCandidate, MetadataError,
    PreState as MetadataPreState, Use as MetadataUse,
};
use pqvcs_server_ops::cas::CasReference;

/// How the deployment handles body-bearing Git material.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum GitBodyMode {
    /// Default privacy mode: `gitcommit/v1` objects refuse admission.
    Default,
    /// Regionally authorized mode, valid only with redaction and restore.
    AuthorizedRegional,
}

/// The already decoded kind of one object in the Git closure.
///
/// Only the M3 commit record is body-bearing for this gate. Sync and link
/// records carry identifiers and refs, not the exact commit body. Other objects
/// are ordinary repository objects and are not reclassified here.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum GitClosureObjectKind {
    /// A `pqvcs/gitcommit/v1` object, whose canonical bytes carry the commit body.
    GitCommitRecord,
    /// A `pqvcs/gitsync/v1` object.
    GitSyncRecord,
    /// A `pqvcs/gitlink/v1` object.
    GitLinkRecord,
    /// Any other already verified object in the same closure.
    OtherObject,
}

impl GitClosureObjectKind {
    /// Whether this object kind carries the exact Git commit body.
    pub const fn carries_git_body(self) -> bool {
        matches!(self, Self::GitCommitRecord)
    }
}

/// One object in the exact closure being admitted.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GitClosureObject {
    /// Typed object identifier.
    pub id: TypedId,
    /// Already decoded object kind.
    pub kind: GitClosureObjectKind,
}

/// Capability facts owned by the regional privacy, redaction and restore lanes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RegionalPrivacyFacts<'a> {
    /// Region for which regional Git bodies are authorized.
    pub authorized_region: &'a [u8],
    /// Whether signed capability evidence enabled `regional-git-body`.
    pub regional_git_body_enabled: bool,
    /// Whether signed capability evidence enabled redaction execution.
    pub redaction_execution_enabled: bool,
    /// Whether restore replay is enabled and current before reads or uploads.
    pub restore_replay_enabled: bool,
}

/// Complete input to Git closure privacy admission.
pub struct GitClosurePrivacyInput<'a> {
    /// Immutable candidate and conditional inputs produced by task 3.6.
    pub prepared: &'a PreparedCandidate,
    /// Exact source position carried by the Git closure.
    pub closure_source: &'a HeadPosition,
    /// Server-recomputed metadata candidate checked by task 1.58.
    pub metadata: &'a MetadataCandidate,
    /// Server-replayed metadata pre-state checked by task 1.58.
    pub metadata_prestate: &'a MetadataPreState,
    /// Exact object sequence computed by server replay. Duplicate IDs are invalid.
    pub replayed_objects: &'a [GitClosureObject],
    /// Exact object sequence carried by the closure being admitted.
    pub closure_objects: &'a [GitClosureObject],
    /// Body-admission mode selected by the deployment.
    pub body_mode: GitBodyMode,
    /// Regional capability facts.
    pub regional: RegionalPrivacyFacts<'a>,
}

impl fmt::Debug for GitClosurePrivacyInput<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("GitClosurePrivacyInput")
            .field("prepared_source", self.prepared.expected_head())
            .field("closure_source", &self.closure_source)
            .field("replayed_object_count", &self.replayed_objects.len())
            .field("closure_object_count", &self.closure_objects.len())
            .field("body_mode", &self.body_mode)
            .field("regional", &self.regional)
            .finish_non_exhaustive()
    }
}

/// Why Git closure privacy admission was refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum GitClosurePrivacyErrorKind {
    /// The closure source is not the exact prepared source.
    ExactSourceMismatch,
    /// The candidate is not new-authority admission input. Historical
    /// read-only verification is outside this gate and can never promote.
    NonAuthorityUse,
    /// The task-1.58 metadata admission gate refused the candidate.
    Metadata,
    /// One object sequence is malformed or contains a duplicate.
    MalformedClosure,
    /// The admitted closure omits an object present in server replay.
    ClosureObjectMissing,
    /// The admitted closure carries an object outside server replay.
    ClosureObjectExtra,
    /// An object ID or kind differs at the same closure position.
    ClosureObjectMismatch,
    /// Default mode was asked to admit body-bearing Git material.
    BodyBearingClosureRefused,
    /// Regional mode was selected without the regional Git-body capability.
    RegionalGitBodyNotEnabled,
    /// Regional mode was selected without redaction execution.
    RedactionExecutionNotReady,
    /// Regional mode was selected without current restore replay.
    RestoreReplayNotReady,
    /// The candidate region is not the authorized regional-body region.
    RegionalModeMismatch,
}

impl GitClosurePrivacyErrorKind {
    /// Stable machine-readable refusal code.
    pub const fn code(self) -> &'static str {
        match self {
            Self::ExactSourceMismatch => "ERR_GIT_CLOSURE_SOURCE_MISMATCH",
            Self::NonAuthorityUse => "ERR_GIT_CLOSURE_NOT_NEW_AUTHORITY",
            Self::Metadata => "ERR_GIT_CLOSURE_METADATA",
            Self::MalformedClosure => "ERR_GIT_CLOSURE_MALFORMED",
            Self::ClosureObjectMissing => "ERR_GIT_CLOSURE_OBJECT_MISSING",
            Self::ClosureObjectExtra => "ERR_GIT_CLOSURE_OBJECT_EXTRA",
            Self::ClosureObjectMismatch => "ERR_GIT_CLOSURE_OBJECT_MISMATCH",
            Self::BodyBearingClosureRefused => "ERR_GIT_CLOSURE_BODY_REFUSED",
            Self::RegionalGitBodyNotEnabled => "ERR_GIT_CLOSURE_REGIONAL_DISABLED",
            Self::RedactionExecutionNotReady => "ERR_GIT_CLOSURE_REDACTION_NOT_READY",
            Self::RestoreReplayNotReady => "ERR_GIT_CLOSURE_RESTORE_NOT_READY",
            Self::RegionalModeMismatch => "ERR_GIT_CLOSURE_REGION_MISMATCH",
        }
    }
}

/// Exact admission refusal. Metadata refusals retain the task-1.58 error in
/// `metadata`; other errors carry only a stable field and item index.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GitClosurePrivacyError {
    /// Refusal kind.
    pub kind: GitClosurePrivacyErrorKind,
    /// Stable field name, never payload bytes.
    pub field: &'static str,
    /// Zero-based object or metadata item index, zero for scalar failures.
    pub index: usize,
    /// Exact underlying metadata refusal when `kind` is `Metadata`.
    pub metadata: Option<MetadataError>,
}

impl GitClosurePrivacyError {
    const fn new(kind: GitClosurePrivacyErrorKind, field: &'static str, index: usize) -> Self {
        Self {
            kind,
            field,
            index,
            metadata: None,
        }
    }

    fn metadata(error: MetadataError) -> Self {
        Self {
            kind: GitClosurePrivacyErrorKind::Metadata,
            field: error.field,
            index: error.index,
            metadata: Some(error),
        }
    }

    /// Stable machine-readable refusal code.
    pub const fn code(&self) -> &'static str {
        self.kind.code()
    }
}

impl fmt::Display for GitClosurePrivacyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{} in {} at item {}",
            self.kind.code(),
            self.field,
            self.index
        )
    }
}

impl std::error::Error for GitClosurePrivacyError {}

/// Admission token for the exact closure. Its existence means the prepared
/// candidate may enter a later promotion lane; it is not itself a durable
/// success receipt and does not perform or prove installation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GitClosureAdmission {
    candidate: CasReference,
    source: HeadPosition,
    object_ids: Vec<TypedId>,
    object_count: usize,
    git_record_count: usize,
    body_record_count: usize,
    regional_bodies: bool,
}

impl GitClosureAdmission {
    /// Immutable prepared candidate this admission is bound to.
    pub const fn candidate(&self) -> &CasReference {
        &self.candidate
    }

    /// Exact prepared source position this admission is bound to.
    pub const fn source(&self) -> &HeadPosition {
        &self.source
    }

    /// Exact object identifiers in closure order.
    pub fn object_ids(&self) -> &[TypedId] {
        &self.object_ids
    }

    /// Whether this token is bound to `prepared` exactly.
    pub fn matches_prepared(&self, prepared: &PreparedCandidate) -> bool {
        self.candidate == *prepared.candidate() && self.source == *prepared.expected_head()
    }

    /// Number of objects in the exact closure.
    pub const fn object_count(&self) -> usize {
        self.object_count
    }

    /// Number of M3 Git bridge records in the closure.
    pub const fn git_record_count(&self) -> usize {
        self.git_record_count
    }

    /// Number of body-bearing Git commit records admitted.
    pub const fn body_record_count(&self) -> usize {
        self.body_record_count
    }

    /// Whether body-bearing records were admitted under authorized regional mode.
    pub const fn regional_bodies(&self) -> bool {
        self.regional_bodies
    }

    /// Admission tokens exist only after successful verification, so this is
    /// always true. Promotion lanes still require the token by reference.
    pub const fn may_promote(&self) -> bool {
        true
    }
}

struct ObjectSummary {
    object_count: usize,
    git_records: usize,
    body_records: usize,
    first_body: Option<usize>,
}

fn validate_objects(
    objects: &[GitClosureObject],
    id_field: &'static str,
    duplicate_field: &'static str,
) -> Result<ObjectSummary, GitClosurePrivacyError> {
    let mut seen = BTreeSet::new();
    let mut git_records = 0usize;
    let mut body_records = 0usize;
    let mut first_body = None;
    for (index, object) in objects.iter().enumerate() {
        if object.id.digest.len() != object.id.alg.width() {
            return Err(GitClosurePrivacyError::new(
                GitClosurePrivacyErrorKind::MalformedClosure,
                id_field,
                index,
            ));
        }
        if !seen.insert((object.id.alg, object.id.digest.as_slice())) {
            return Err(GitClosurePrivacyError::new(
                GitClosurePrivacyErrorKind::MalformedClosure,
                duplicate_field,
                index,
            ));
        }
        if object.kind != GitClosureObjectKind::OtherObject {
            git_records = git_records.saturating_add(1);
        }
        if object.kind.carries_git_body() {
            if first_body.is_none() {
                first_body = Some(index);
            }
            body_records = body_records.saturating_add(1);
        }
    }
    Ok(ObjectSummary {
        object_count: objects.len(),
        git_records,
        body_records,
        first_body,
    })
}

fn compare_object_closure(
    replayed: &[GitClosureObject],
    closure: &[GitClosureObject],
) -> Result<(), GitClosurePrivacyError> {
    for (index, (expected, actual)) in replayed.iter().zip(closure.iter()).enumerate() {
        if expected.id != actual.id || expected.kind != actual.kind {
            return Err(GitClosurePrivacyError::new(
                GitClosurePrivacyErrorKind::ClosureObjectMismatch,
                "closureObject",
                index,
            ));
        }
    }
    if closure.len() < replayed.len() {
        return Err(GitClosurePrivacyError::new(
            GitClosurePrivacyErrorKind::ClosureObjectMissing,
            "closureObject.count",
            closure.len(),
        ));
    }
    if closure.len() > replayed.len() {
        return Err(GitClosurePrivacyError::new(
            GitClosurePrivacyErrorKind::ClosureObjectExtra,
            "closureObject.count",
            replayed.len(),
        ));
    }
    Ok(())
}

fn check_regional_mode(input: &GitClosurePrivacyInput<'_>) -> Result<(), GitClosurePrivacyError> {
    if !input.regional.regional_git_body_enabled {
        return Err(GitClosurePrivacyError::new(
            GitClosurePrivacyErrorKind::RegionalGitBodyNotEnabled,
            "regionalGitBody",
            0,
        ));
    }
    if !input.regional.redaction_execution_enabled {
        return Err(GitClosurePrivacyError::new(
            GitClosurePrivacyErrorKind::RedactionExecutionNotReady,
            "redactionExecution",
            0,
        ));
    }
    if !input.regional.restore_replay_enabled {
        return Err(GitClosurePrivacyError::new(
            GitClosurePrivacyErrorKind::RestoreReplayNotReady,
            "restoreReplay",
            0,
        ));
    }
    if input.metadata.region != input.regional.authorized_region {
        return Err(GitClosurePrivacyError::new(
            GitClosurePrivacyErrorKind::RegionalModeMismatch,
            "region",
            0,
        ));
    }
    Ok(())
}

/// Verifies exact source, metadata privacy and object-body admission for one
/// Git closure. Refusal is total: no admission token exists for the caller to
/// promote or install.
pub fn admit_git_closure_privacy(
    input: &GitClosurePrivacyInput<'_>,
) -> Result<GitClosureAdmission, GitClosurePrivacyError> {
    if input.closure_source != input.prepared.expected_head() {
        return Err(GitClosurePrivacyError::new(
            GitClosurePrivacyErrorKind::ExactSourceMismatch,
            "source",
            0,
        ));
    }
    if input.metadata.usage != MetadataUse::NewAuthority {
        return Err(GitClosurePrivacyError::new(
            GitClosurePrivacyErrorKind::NonAuthorityUse,
            "usage",
            0,
        ));
    }
    admit_metadata(input.metadata, input.metadata_prestate)
        .map_err(GitClosurePrivacyError::metadata)?;
    let replayed = validate_objects(
        input.replayed_objects,
        "replayedObject.id",
        "replayedObject.duplicate",
    )?;
    validate_objects(
        input.closure_objects,
        "closureObject.id",
        "closureObject.duplicate",
    )?;
    compare_object_closure(input.replayed_objects, input.closure_objects)?;

    if input.body_mode == GitBodyMode::AuthorizedRegional {
        check_regional_mode(input)?;
    }
    if input.body_mode != GitBodyMode::AuthorizedRegional
        && let Some(index) = replayed.first_body
    {
        return Err(GitClosurePrivacyError::new(
            GitClosurePrivacyErrorKind::BodyBearingClosureRefused,
            "object.gitCommitBody",
            index,
        ));
    }

    Ok(GitClosureAdmission {
        candidate: input.prepared.candidate().clone(),
        source: input.prepared.expected_head().clone(),
        object_ids: input
            .replayed_objects
            .iter()
            .map(|object| object.id.clone())
            .collect(),
        object_count: replayed.object_count,
        git_record_count: replayed.git_records,
        body_record_count: replayed.body_records,
        regional_bodies: replayed.body_records > 0,
    })
}
