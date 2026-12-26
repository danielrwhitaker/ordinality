//! Git remote URL parsing and automatic forge/repository detection.

use std::ffi::OsStr;

use crate::display::escape;
use crate::error::CliError;
use crate::forge::{
    validate_host, validate_remote_name, validate_repo_path, ForgeKind, ForgeTarget,
};
use crate::git::binary::Git;
use pqvcs_cli_git::git::remotes::{current_attached_branch, resolve_push_remote};

/// Explicit CLI overrides for forge detection (supporting self-hosted GitHub
/// Enterprise and GitLab instances).
#[derive(Debug, Clone, Default)]
pub struct ForgeOverrides {
    /// Explicit forge override (`github` or `gitlab`).
    pub forge: Option<ForgeKind>,
    /// Explicit Git remote name override (defaults to branch remote or `origin`).
    pub remote: Option<String>,
    /// Explicit repository override (`OWNER/REPO`, `GROUP/SUB/PROJECT`, or `HOST/OWNER/REPO`).
    pub repo: Option<String>,
}

/// Parses a Git remote URL (SSH SCP-style, `ssh://`, `https://`, or `http://`)
/// into a [`ForgeTarget`].
///
/// If `forge_override` is `None`, the forge kind is inferred from the hostname
/// (`github.com` / `*github*` -> GitHub, `gitlab.com` / `*gitlab*` -> GitLab).
pub(crate) fn parse_remote_url(
    url: &str,
    forge_override: Option<ForgeKind>,
) -> Result<ForgeTarget, CliError> {
    let trimmed = url.trim();
    if trimmed.is_empty() {
        return Err(CliError::Forge("Git remote URL is empty".to_owned()));
    }

    let (raw_host, raw_path) = if let Some(rest) = trimmed
        .strip_prefix("https://")
        .or_else(|| trimmed.strip_prefix("http://"))
        .or_else(|| trimmed.strip_prefix("ssh://"))
    {
        let (authority, path) = rest.split_once('/').ok_or_else(|| {
            CliError::Forge(format!(
                "cannot parse repository path from remote URL '{}'",
                escape(trimmed.as_bytes())
            ))
        })?;
        // Strip optional `user@` or `user:pass@` prefix.
        let host_port = authority
            .rsplit_once('@')
            .map_or(authority, |(_, host)| host);
        (host_port, path)
    } else if let Some((left, path)) = trimmed.split_once(':') {
        // SCP-style SSH URL: `[user@]host:owner/repo[.git]`
        if left.contains('/') {
            return Err(CliError::Forge(format!(
                "unsupported Git remote URL '{}'",
                escape(trimmed.as_bytes())
            )));
        }
        let host = left.rsplit_once('@').map_or(left, |(_, host)| host);
        (host, path)
    } else {
        return Err(CliError::Forge(format!(
            "unsupported Git remote URL '{}'; pass --forge and --repo explicitly",
            escape(trimmed.as_bytes())
        )));
    };

    // Strip optional port for hostname matching, while keeping host clean.
    let host_only = strip_port(raw_host);
    validate_host(host_only)?;

    let cleaned_path = raw_path
        .trim_matches('/')
        .strip_suffix(".git")
        .unwrap_or_else(|| raw_path.trim_matches('/'))
        .trim_end_matches('/');

    let kind = match forge_override {
        Some(kind) => kind,
        None => infer_forge_kind(host_only).ok_or_else(|| {
            CliError::Forge(format!(
                "could not infer forge type from host '{}'; pass --forge github or --forge gitlab",
                escape(host_only.as_bytes())
            ))
        })?,
    };

    validate_repo_path(kind, cleaned_path)?;

    let host = if is_default_host(kind, host_only) {
        None
    } else {
        Some(host_only.to_ascii_lowercase())
    };

    Ok(ForgeTarget {
        kind,
        host,
        repo: cleaned_path.to_owned(),
    })
}

/// Resolves a [`ForgeTarget`] from explicit overrides without touching Git
/// when both `--forge` and `--repo` are provided.
pub(crate) fn resolve_explicit_target(
    overrides: &ForgeOverrides,
) -> Result<Option<ForgeTarget>, CliError> {
    let (Some(kind), Some(repo_spec)) = (overrides.forge, overrides.repo.as_deref()) else {
        return Ok(None);
    };
    let target = parse_repo_spec(kind, repo_spec)?;
    Ok(Some(target))
}

/// Resolves a [`ForgeTarget`] from a colocated Git repository and optional
/// overrides (`--forge`, `--remote`, `--repo`).
pub(crate) fn resolve_from_git(
    git: &Git,
    overrides: &ForgeOverrides,
) -> Result<(ForgeTarget, Option<String>), CliError> {
    if let Some(remote) = overrides.remote.as_deref() {
        validate_remote_name(remote)?;
    }

    if let Some(target) = resolve_explicit_target(overrides)? {
        let remote_name = resolve_push_remote(
            git,
            overrides.remote.as_deref(),
            current_attached_branch(git).as_deref(),
        )
        .ok();
        return Ok((target, remote_name));
    }

    let current_branch = current_attached_branch(git);
    let remote = resolve_push_remote(git, overrides.remote.as_deref(), current_branch.as_deref())?;
    validate_remote_name(&remote)?;

    let url_bytes = git.run(
        &[
            OsStr::new("remote"),
            OsStr::new("get-url"),
            OsStr::new(remote.as_str()),
        ],
        b"",
    )?;
    let url = std::str::from_utf8(&url_bytes)
        .map_err(|_| CliError::Forge(format!("remote '{remote}' URL is not valid UTF-8")))?
        .trim();

    let mut target = parse_remote_url(url, overrides.forge)?;
    if let Some(repo_override) = overrides.repo.as_deref() {
        let parsed = parse_repo_spec(target.kind, repo_override)?;
        if parsed.host.is_some() {
            target.host = parsed.host;
        }
        target.repo = parsed.repo;
    }
    target.validate()?;
    Ok((target, Some(remote)))
}

/// Parses an explicit `--repo` specification (`OWNER/REPO`, `GROUP/SUB/PROJECT`,
/// or `HOST/OWNER/REPO`).
pub(crate) fn parse_repo_spec(kind: ForgeKind, spec: &str) -> Result<ForgeTarget, CliError> {
    let trimmed = spec.trim().trim_end_matches(".git").trim_matches('/');
    // Check if the first segment looks like a hostname (contains a dot) and
    // there are at least 3 segments (HOST/OWNER/REPO).
    let segments: Vec<&str> = trimmed.split('/').collect();
    if segments.len() >= 3
        && let Some(first) = segments.first().copied()
        && first.contains('.')
        && !first.starts_with('-')
    {
        let rest = segments
            .get(1..)
            .map(|slice| slice.join("/"))
            .unwrap_or_default();
        if validate_host(first).is_ok() && validate_repo_path(kind, &rest).is_ok() {
            let host = if is_default_host(kind, first) {
                None
            } else {
                Some(first.to_ascii_lowercase())
            };
            return Ok(ForgeTarget {
                kind,
                host,
                repo: rest,
            });
        }
    }
    validate_repo_path(kind, trimmed)?;
    Ok(ForgeTarget {
        kind,
        host: None,
        repo: trimmed.to_owned(),
    })
}

fn strip_port(host_port: &str) -> &str {
    match host_port.rsplit_once(':') {
        Some((host, port)) if !port.is_empty() && port.bytes().all(|b| b.is_ascii_digit()) => host,
        _ => host_port,
    }
}

fn infer_forge_kind(host: &str) -> Option<ForgeKind> {
    let lower = host.to_ascii_lowercase();
    if lower == "github.com" || lower.contains("github") {
        Some(ForgeKind::GitHub)
    } else if lower == "gitlab.com" || lower.contains("gitlab") {
        Some(ForgeKind::GitLab)
    } else {
        None
    }
}

fn is_default_host(kind: ForgeKind, host: &str) -> bool {
    let lower = host.to_ascii_lowercase();
    match kind {
        ForgeKind::GitHub => lower == "github.com",
        ForgeKind::GitLab => lower == "gitlab.com",
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_github_ssh_and_https_urls() {
        assert_eq!(
            parse_remote_url("git@github.com:Ordinality-Labs/ordinality.git", None).unwrap(),
            ForgeTarget {
                kind: ForgeKind::GitHub,
                host: None,
                repo: "Ordinality-Labs/ordinality".to_owned(),
            }
        );
        assert_eq!(
            parse_remote_url("https://github.com/Ordinality-Labs/ordinality.git", None).unwrap(),
            ForgeTarget {
                kind: ForgeKind::GitHub,
                host: None,
                repo: "Ordinality-Labs/ordinality".to_owned(),
            }
        );
        assert_eq!(
            parse_remote_url("ssh://git@github.com/Ordinality-Labs/ordinality", None).unwrap(),
            ForgeTarget {
                kind: ForgeKind::GitHub,
                host: None,
                repo: "Ordinality-Labs/ordinality".to_owned(),
            }
        );
    }

    #[test]
    fn parses_gitlab_nested_groups_and_self_hosted_urls() {
        assert_eq!(
            parse_remote_url("git@gitlab.com:acme/platform/core.git", None).unwrap(),
            ForgeTarget {
                kind: ForgeKind::GitLab,
                host: None,
                repo: "acme/platform/core".to_owned(),
            }
        );
        assert_eq!(
            parse_remote_url("https://gitlab.corp.example/team/sub/repo.git", None).unwrap(),
            ForgeTarget {
                kind: ForgeKind::GitLab,
                host: Some("gitlab.corp.example".to_owned()),
                repo: "team/sub/repo".to_owned(),
            }
        );
        assert_eq!(
            parse_remote_url(
                "ssh://git@git.internal.example:2222/org/service.git",
                Some(ForgeKind::GitHub)
            )
            .unwrap(),
            ForgeTarget {
                kind: ForgeKind::GitHub,
                host: Some("git.internal.example".to_owned()),
                repo: "org/service".to_owned(),
            }
        );
    }

    #[test]
    fn rejects_unknown_host_without_override() {
        let err =
            parse_remote_url("https://git.internal.example/org/service.git", None).unwrap_err();
        assert!(err.to_string().contains("--forge"), "{err}");
    }

    #[test]
    fn parses_explicit_repo_spec_with_and_without_host() {
        assert_eq!(
            parse_repo_spec(ForgeKind::GitHub, "ghe.corp.example/acme/app").unwrap(),
            ForgeTarget {
                kind: ForgeKind::GitHub,
                host: Some("ghe.corp.example".to_owned()),
                repo: "acme/app".to_owned(),
            }
        );
        assert_eq!(
            parse_repo_spec(ForgeKind::GitLab, "acme/sub/app").unwrap(),
            ForgeTarget {
                kind: ForgeKind::GitLab,
                host: None,
                repo: "acme/sub/app".to_owned(),
            }
        );
    }
}
