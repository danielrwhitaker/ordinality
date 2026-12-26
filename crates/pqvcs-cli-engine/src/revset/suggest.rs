//! Closest-match suggestion helpers for unknown revision symbols.

use std::collections::BTreeMap;

use pqvcs_cli_core::diag::closest_match;
use pqvcs_kernel::hash::ObjectId;
use pqvcs_kernel::history::View;

use crate::display::{escape, utf8_or_escape};
use crate::error::CliError;

/// Formats [`CliError::UnknownRevision`] with a closest-match suggestion from
/// local branches, remote branches, tags, and revset aliases when one is within
/// edit distance 2.
pub(super) fn unknown_revision_with_suggestion(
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
