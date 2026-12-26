//! Multi-forge adapter trait and shared types for pull/merge request workflows.
//!
//! Authentication and network transport are delegated exclusively to external
//! forge CLIs (`gh` via `ORD_GH`, `glab` via `ORD_GLAB`) with interactive
//! prompts disabled. No HTTP client crate or credential store is linked.

pub(crate) mod github;
pub(crate) mod gitlab;
pub(crate) mod json_parse;
pub mod remote;

use clap::ValueEnum;

use crate::display::escape;
use crate::error::CliError;

/// Supported Git hosting forges.
///
/// Additional forges (such as Bitbucket or Gitea/Forgejo) can be added here
/// and wired in [`adapter_for`] without changing `ord pr` command syntax.
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum ForgeKind {
    /// GitHub or GitHub Enterprise (`gh`).
    #[value(name = "github")]
    GitHub,
    /// GitLab or self-hosted GitLab (`glab`).
    #[value(name = "gitlab")]
    GitLab,
}

impl ForgeKind {
    /// Stable lowercase identifier for JSON output and CLI flags.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::GitHub => "github",
            Self::GitLab => "gitlab",
        }
    }

    /// Short uppercase label for human output (`PR` vs `MR`).
    pub const fn short_label(self) -> &'static str {
        match self {
            Self::GitHub => "PR",
            Self::GitLab => "MR",
        }
    }
}

/// Resolved target forge, optional host (for self-hosted instances), and
/// repository path (`owner/repo` on GitHub or `group/[sub/]project` on GitLab).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ForgeTarget {
    /// Detected or explicitly selected forge.
    pub kind: ForgeKind,
    /// Optional non-default host (e.g. `ghe.corp.example` or `gitlab.corp.example`).
    pub host: Option<String>,
    /// Repository path (`owner/repo` or `group/subgroup/project`).
    pub repo: String,
}

impl ForgeTarget {
    /// Returns the `[HOST/]REPO` argument suitable for `--repo` on `gh` and `glab`.
    pub fn repo_arg(&self) -> String {
        match &self.host {
            Some(host) => format!("{host}/{}", self.repo),
            None => self.repo.clone(),
        }
    }

    /// Validates host and repository path before invoking an external forge CLI.
    pub(crate) fn validate(&self) -> Result<(), CliError> {
        if let Some(host) = &self.host {
            validate_host(host)?;
        }
        validate_repo_path(self.kind, &self.repo)
    }
}

/// Summary row for one pull/merge request returned by [`ForgeAdapter::list`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChangeRequestSummary {
    /// Request number (GitHub PR number or GitLab MR IID).
    pub number: u64,
    /// Request title (may be empty if legacy TSV output omitted it).
    pub title: String,
    /// Request state (`OPEN`, `CLOSED`, `MERGED`, ...).
    pub state: String,
    /// Author login handle.
    pub author: String,
    /// Target / base branch name.
    pub base_ref: String,
    /// Source / head branch name.
    pub head_ref: String,
    /// Head commit object id (lowercase hex, empty if unavailable).
    pub head_oid: String,
    /// Canonical web URL of the request.
    pub url: String,
}

/// Detailed metadata for one pull/merge request returned by [`ForgeAdapter::view`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChangeRequestView {
    /// Request number (GitHub PR number or GitLab MR IID).
    pub number: u64,
    /// Request title.
    pub title: String,
    /// Request state (`OPEN`, `CLOSED`, `MERGED`, ...).
    pub state: String,
    /// Author login handle (empty if unavailable).
    pub author: String,
    /// Target / base branch name.
    pub base_ref: String,
    /// Source / head branch name.
    pub head_ref: String,
    /// Head commit object id (lowercase hex).
    pub head_oid: String,
    /// Canonical web URL of the request.
    pub url: String,
    /// Request description / body text.
    pub body: String,
    /// Whether the request is marked as a draft / WIP.
    pub is_draft: bool,
}

/// Parameters for opening a new pull/merge request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct CreateChangeRequest {
    /// Request title.
    pub title: String,
    /// Request description / body.
    pub body: String,
    /// Target / base branch name.
    pub base_ref: String,
    /// Source / head branch name.
    pub head_ref: String,
    /// Create as draft.
    pub draft: bool,
}

/// Review decision for [`ForgeAdapter::review`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ReviewAction {
    /// Approve the change request.
    Approve,
    /// Post a review comment without approving or requesting changes.
    Comment,
    /// Request changes on the change request.
    RequestChanges,
}

impl ReviewAction {
    /// Stable lowercase name for JSON output and display.
    pub(crate) const fn as_str(self) -> &'static str {
        match self {
            Self::Approve => "approve",
            Self::Comment => "comment",
            Self::RequestChanges => "request-changes",
        }
    }
}

/// Parameters for reviewing a pull/merge request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ReviewRequest {
    /// Request number.
    pub number: u64,
    /// Review action.
    pub action: ReviewAction,
    /// Optional review body / comment.
    pub body: Option<String>,
}

/// Merge strategy for [`ForgeAdapter::merge`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub(crate) enum MergeMethod {
    /// Standard merge commit.
    #[default]
    Merge,
    /// Squash and merge.
    Squash,
    /// Rebase and merge.
    Rebase,
}

impl MergeMethod {
    /// Stable lowercase name for JSON output and display.
    pub(crate) const fn as_str(self) -> &'static str {
        match self {
            Self::Merge => "merge",
            Self::Squash => "squash",
            Self::Rebase => "rebase",
        }
    }
}

/// Parameters for merging a pull/merge request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct MergeRequestOptions {
    /// Request number.
    pub number: u64,
    /// Merge strategy.
    pub method: MergeMethod,
    /// Delete the source/head branch after merging.
    pub delete_branch: bool,
    /// Enable auto-merge when checks pass.
    pub auto: bool,
}

/// Abstract forge operation for `--dry-run` command planning.
#[derive(Debug, Clone)]
pub(crate) enum PlannedForgeOp<'a> {
    /// Create a pull/merge request.
    Create(&'a CreateChangeRequest),
    /// Retarget an existing pull/merge request's base branch.
    #[allow(dead_code)]
    UpdateBase {
        /// Request number.
        number: u64,
        /// New target/base branch name.
        base_ref: &'a str,
    },
    /// Submit a review on a pull/merge request.
    Review(&'a ReviewRequest),
    /// Merge a pull/merge request.
    Merge(&'a MergeRequestOptions),
}

/// Multi-forge adapter trait abstracting pull/merge request operations across
/// GitHub (`gh`), GitLab (`glab`), and future forges.
pub(crate) trait ForgeAdapter: std::fmt::Debug {
    /// The forge kind handled by this adapter.
    #[allow(dead_code)]
    fn kind(&self) -> ForgeKind;

    /// Lists up to `limit` change requests in `state` (`open`, `closed`, `merged`, `all`).
    fn list(
        &self,
        target: &ForgeTarget,
        state: &str,
        limit: usize,
    ) -> Result<Vec<ChangeRequestSummary>, CliError>;

    /// Fetches metadata for a single change request.
    fn view(&self, target: &ForgeTarget, number: u64) -> Result<ChangeRequestView, CliError>;

    /// Fetches the unified diff for a single change request.
    fn diff(&self, target: &ForgeTarget, number: u64) -> Result<String, CliError>;

    /// Creates a new change request and returns its metadata.
    fn create(
        &self,
        target: &ForgeTarget,
        request: &CreateChangeRequest,
    ) -> Result<ChangeRequestView, CliError>;

    /// Updates the target/base branch of an existing change request.
    fn update_base(
        &self,
        target: &ForgeTarget,
        number: u64,
        base_ref: &str,
    ) -> Result<ChangeRequestView, CliError>;

    /// Submits a review (approve, comment, or request changes) on a change request.
    fn review(&self, target: &ForgeTarget, request: &ReviewRequest) -> Result<(), CliError>;

    /// Merges a change request.
    fn merge(&self, target: &ForgeTarget, options: &MergeRequestOptions) -> Result<(), CliError>;

    /// Returns the argv that would be executed for a mutating operation (used by `--dry-run`).
    fn plan_command(&self, target: &ForgeTarget, op: PlannedForgeOp<'_>) -> Vec<String>;
}

/// Constructs the [`ForgeAdapter`] implementation for `kind`.
pub(crate) fn adapter_for(kind: ForgeKind) -> Box<dyn ForgeAdapter> {
    match kind {
        ForgeKind::GitHub => Box::new(github::GitHubAdapter),
        ForgeKind::GitLab => Box::new(gitlab::GitLabAdapter),
    }
}

/// Lists up to `limit` change requests in `state` (`open`, `closed`, `merged`, `all`).
pub fn list_change_requests(
    target: &ForgeTarget,
    state: &str,
    limit: usize,
) -> Result<Vec<ChangeRequestSummary>, CliError> {
    adapter_for(target.kind).list(target, state, limit)
}

/// Fetches metadata for a single change request.
pub fn view_change_request(
    target: &ForgeTarget,
    number: u64,
) -> Result<ChangeRequestView, CliError> {
    adapter_for(target.kind).view(target, number)
}

/// Fetches the unified diff for a single change request.
pub fn diff_change_request(target: &ForgeTarget, number: u64) -> Result<String, CliError> {
    adapter_for(target.kind).diff(target, number)
}

/// Validates that a pull/merge request number is strictly positive.
pub fn validate_pr_number(number: u64) -> Result<(), CliError> {
    if number == 0 {
        return Err(CliError::Forge(
            "request number must be a positive integer".to_owned(),
        ));
    }
    Ok(())
}

/// Validates a forge hostname (no leading `-`, no whitespace or slashes).
pub(crate) fn validate_host(host: &str) -> Result<(), CliError> {
    let ok = !host.is_empty()
        && !host.starts_with('-')
        && !host.starts_with('.')
        && !host.ends_with('.')
        && host
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b':'));
    if ok {
        Ok(())
    } else {
        Err(CliError::Forge(format!(
            "invalid forge host '{}'",
            escape(host.as_bytes())
        )))
    }
}

/// Validates a repository path for `kind` so the value cannot inject CLI flags.
///
/// - GitHub requires exactly two segments (`owner/repo`).
/// - GitLab accepts two or more segments (`group/project` or `group/subgroup/project`).
pub(crate) fn validate_repo_path(kind: ForgeKind, spec: &str) -> Result<(), CliError> {
    let segments: Vec<&str> = spec.split('/').collect();
    let valid_count = match kind {
        ForgeKind::GitHub => segments.len() == 2,
        ForgeKind::GitLab => segments.len() >= 2,
    };
    let valid_segments = segments.iter().all(|part| {
        !part.is_empty()
            && !part.starts_with('-')
            && *part != "."
            && *part != ".."
            && part
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
    });
    if valid_count && valid_segments {
        Ok(())
    } else {
        let expected = match kind {
            ForgeKind::GitHub => "OWNER/REPO",
            ForgeKind::GitLab => "GROUP/[SUBGROUP/]PROJECT",
        };
        Err(CliError::Forge(format!(
            "invalid {} repository '{}': expected {expected}",
            kind.as_str(),
            escape(spec.as_bytes())
        )))
    }
}

/// Validates a Git branch name before passing it to an external forge CLI.
pub(crate) fn validate_branch_name(branch: &str) -> Result<(), CliError> {
    let bad = branch.is_empty()
        || branch.starts_with('-')
        || branch.starts_with('/')
        || branch.ends_with('/')
        || branch.ends_with('.')
        || branch.ends_with(".lock")
        || branch.contains("..")
        || branch.contains("//")
        || branch.contains("@{")
        || branch.bytes().any(|b| {
            b <= 0x20 || b == 0x7f || matches!(b, b'~' | b'^' | b':' | b'?' | b'*' | b'[' | b'\\')
        });
    if bad {
        return Err(CliError::Forge(format!(
            "invalid branch name '{}'",
            escape(branch.as_bytes())
        )));
    }
    Ok(())
}

/// Validates a Git remote name before passing it to `git`.
pub(crate) fn validate_remote_name(remote: &str) -> Result<(), CliError> {
    let ok = !remote.is_empty()
        && !remote.starts_with('-')
        && !remote.contains("..")
        && remote.bytes().all(|b| {
            b > 0x20 && b != 0x7f && !matches!(b, b'\\' | b'?' | b'*' | b'[' | b'~' | b'^')
        });
    if ok {
        Ok(())
    } else {
        Err(CliError::Forge(format!(
            "invalid remote name '{}'",
            escape(remote.as_bytes())
        )))
    }
}

/// Validates the request state filter for `list`.
pub(crate) fn validate_list_state(state: &str) -> Result<(), CliError> {
    if matches!(state, "open" | "closed" | "merged" | "all") {
        Ok(())
    } else {
        Err(CliError::Forge(format!(
            "invalid state '{}': expected open, closed, merged, or all",
            escape(state.as_bytes())
        )))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validates_repo_paths_and_rejects_flag_injection() {
        assert!(validate_repo_path(ForgeKind::GitHub, "Ordinality-Labs/ordinality").is_ok());
        assert!(validate_repo_path(ForgeKind::GitHub, "a/b/c").is_err());
        assert!(validate_repo_path(ForgeKind::GitHub, "--flag/repo").is_err());
        assert!(validate_repo_path(ForgeKind::GitHub, "owner/-repo").is_err());
        assert!(validate_repo_path(ForgeKind::GitHub, "owner/..").is_err());

        assert!(validate_repo_path(ForgeKind::GitLab, "group/project").is_ok());
        assert!(validate_repo_path(ForgeKind::GitLab, "group/sub/project").is_ok());
        assert!(validate_repo_path(ForgeKind::GitLab, "--flag/project").is_err());
        assert!(validate_repo_path(ForgeKind::GitLab, "group").is_err());
    }

    #[test]
    fn validates_branch_host_remote_and_number() {
        assert!(validate_branch_name("feat/stack-1").is_ok());
        assert!(validate_branch_name("main").is_ok());
        assert!(validate_branch_name("--base").is_err());
        assert!(validate_branch_name("feat..bad").is_err());
        assert!(validate_branch_name("feat bad").is_err());
        assert!(validate_branch_name("feat.lock").is_err());

        assert!(validate_host("github.com").is_ok());
        assert!(validate_host("gitlab.corp.example:8443").is_ok());
        assert!(validate_host("--evil").is_err());
        assert!(validate_host("host/path").is_err());

        assert!(validate_remote_name("origin").is_ok());
        assert!(validate_remote_name("--upload-pack=evil").is_err());

        assert!(validate_pr_number(0).is_err());
        assert!(validate_pr_number(42).is_ok());
    }
}
