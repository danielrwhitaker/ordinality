//! Agent guardrail preference validation, parsing, and additive deny-path
//! merging helpers for [`crate::prefs`].

use crate::error::CliError;
use crate::repo::bad;

use super::{is_valid_alias_ident, AgentProfileField, PrefKey};

/// Built-in default agent workload name when neither `--name` nor preferences
/// configure one.
pub const DEFAULT_AGENT_NAME: &str = "agent";

/// Built-in default agent delegation duration in hours when neither `--hours`
/// nor preferences configure one.
pub const DEFAULT_AGENT_HOURS: u64 = 8;

/// String form of [`DEFAULT_AGENT_HOURS`].
pub const DEFAULT_AGENT_HOURS_STR: &str = "8";

/// Built-in default agent allowed path glob when neither `--scope` nor
/// preferences configure one.
pub const DEFAULT_AGENT_SCOPE: &str = "**";

/// Validates an agent profile name: 1..=64 ASCII letters, digits, `-`, or `_`
/// starting with a letter or digit.
pub fn validate_agent_profile_name(name: &str) -> Result<(), CliError> {
    if !is_valid_alias_ident(name) {
        return Err(bad(
            &format!("agent.profile.{name}"),
            "profile name must be 1..=64 ASCII letters, digits, '-' or '_' starting with a letter or digit",
        ));
    }
    Ok(())
}

/// Validates an agent workload name: 1..=64 printable ASCII bytes and not
/// whitespace-only.
pub fn validate_agent_name(key: &str, name: &str) -> Result<(), CliError> {
    if name.is_empty()
        || name.len() > 64
        || name.trim().is_empty()
        || !name.bytes().all(|b| (0x20..=0x7e).contains(&b))
    {
        return Err(bad(key, "agent name must be 1 to 64 printable ASCII bytes"));
    }
    Ok(())
}

/// Parses and validates an agent delegation duration in hours (`1..=168`).
pub fn parse_agent_hours(key: &str, raw: &str) -> Result<u64, CliError> {
    if raw.is_empty() || !raw.bytes().all(|b| b.is_ascii_digit()) {
        return Err(bad(key, "hours must be an integer from 1 to 168"));
    }
    let hours = raw
        .parse::<u64>()
        .map_err(|_| bad(key, "hours must be an integer from 1 to 168"))?;
    if !(1..=168).contains(&hours) {
        return Err(bad(key, "hours must be an integer from 1 to 168"));
    }
    Ok(hours)
}

/// Validates and normalizes a repository-relative path glob passed to `--scope`
/// or `--deny-path`. Rejects empty patterns, NUL bytes, leading `!`, absolute
/// paths, backslashes, empty segments, and `..` segments.
pub fn normalize_scope_pattern(raw: &str) -> Result<Vec<u8>, CliError> {
    if raw.is_empty() {
        return Err(CliError::BadAgentArgs(
            "path scope pattern must not be empty",
        ));
    }
    if raw.as_bytes().contains(&0) {
        return Err(CliError::BadAgentArgs(
            "path scope pattern must not contain NUL bytes",
        ));
    }
    if raw.starts_with('!') {
        return Err(CliError::BadAgentArgs(
            "path scope pattern must not start with '!' (use --deny-path instead)",
        ));
    }
    if raw.starts_with('/') || raw.starts_with('\\') || has_windows_drive_prefix(raw) {
        return Err(CliError::BadAgentArgs(
            "path scope pattern must be repository-relative, not absolute",
        ));
    }
    if raw.contains('\\') {
        return Err(CliError::BadAgentArgs(
            "path scope pattern must use '/' separators",
        ));
    }
    let mut normalized = Vec::new();
    for segment in raw.split('/') {
        if segment.is_empty() {
            return Err(CliError::BadAgentArgs(
                "path scope pattern must not contain empty segments or trailing '/'",
            ));
        }
        if segment == ".." {
            return Err(CliError::BadAgentArgs(
                "path scope pattern must not contain '..'",
            ));
        }
        if segment == "." {
            continue;
        }
        normalized.push(segment);
    }
    if normalized.is_empty() {
        return Err(CliError::BadAgentArgs(
            "path scope pattern must not be empty",
        ));
    }
    Ok(normalized.join("/").into_bytes())
}

fn has_windows_drive_prefix(raw: &str) -> bool {
    matches!(raw.as_bytes(), [first, b':', ..] if first.is_ascii_alphabetic())
}

/// Parses and validates a comma-separated list of repository-relative glob
/// patterns using `normalize_scope_pattern`, preserving order without
/// duplicates.
pub fn parse_agent_pattern_list(key: &str, raw: &str) -> Result<Vec<String>, CliError> {
    let mut patterns = Vec::new();
    for part in raw.split(',') {
        let trimmed = part.trim();
        let normalized_bytes = normalize_scope_pattern(trimmed).map_err(|err| match err {
            CliError::BadAgentArgs(msg) => bad(key, msg),
            other => other,
        })?;
        let normalized = String::from_utf8(normalized_bytes)
            .map_err(|_| bad(key, "path scope pattern must be valid UTF-8"))?;
        if !patterns.contains(&normalized) {
            patterns.push(normalized);
        }
    }
    if patterns.is_empty() {
        return Err(bad(key, "path scope pattern must not be empty"));
    }
    Ok(patterns)
}

/// Validates the value for any `agent.*` preference key. Non-agent keys are
/// accepted as a no-op here so callers can compose this with other key
/// validators.
pub fn validate_agent_pref_value(key: &PrefKey, value: &str) -> Result<(), CliError> {
    let key_str = key.as_key_string();
    match key {
        PrefKey::AgentDefaultName
        | PrefKey::AgentProfile {
            field: AgentProfileField::Name,
            ..
        } => validate_agent_name(&key_str, value),
        PrefKey::AgentDefaultHours
        | PrefKey::AgentProfile {
            field: AgentProfileField::Hours,
            ..
        } => {
            let _ = parse_agent_hours(&key_str, value)?;
            Ok(())
        }
        PrefKey::AgentDefaultScope
        | PrefKey::AgentDenyPaths
        | PrefKey::AgentProfile {
            field: AgentProfileField::Scope | AgentProfileField::DenyPaths,
            ..
        } => {
            let _ = parse_agent_pattern_list(&key_str, value)?;
            Ok(())
        }
        PrefKey::CoreEditor
        | PrefKey::UserName
        | PrefKey::UserEmail
        | PrefKey::MergeTool
        | PrefKey::MergeToolCmd
        | PrefKey::LogDefaultRevset
        | PrefKey::LogTemplate
        | PrefKey::Alias(_)
        | PrefKey::RevsetAlias(_) => Ok(()),
    }
}

/// Combines global and local additive deny-path values, normalizing and
/// deduplicating patterns while preserving precedence order.
#[doc(hidden)]
pub fn merge_additive_deny(key: &PrefKey, global: &str, local: &str) -> String {
    let key_str = key.as_key_string();
    let Ok(mut merged) = parse_agent_pattern_list(&key_str, global) else {
        return format!("{global},{local}");
    };
    if let Ok(local_patterns) = parse_agent_pattern_list(&key_str, local) {
        for pat in local_patterns {
            if !merged.contains(&pat) {
                merged.push(pat);
            }
        }
    }
    merged.join(",")
}
