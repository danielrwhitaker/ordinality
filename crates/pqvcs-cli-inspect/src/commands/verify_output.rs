//! Human-readable and JSON output rendering for `ord verify`.

use std::collections::HashSet;

use pqvcs_kernel::crypto::KeyId;
use pqvcs_kernel::log::ReadReport;
use pqvcs_kernel::object::ObjectKind;

use super::verify::{SignerKind, Summary, VerifiedSigner};
use crate::display::escape;
use crate::json::Json;
use crate::term::Style;

/// Distinct verified objects grouped by decoded [`ObjectKind`].
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ObjectKindCounts {
    /// Decoded `View` objects.
    pub views: u64,
    /// Decoded `Change` objects.
    pub changes: u64,
    /// Decoded `Tree` objects.
    pub trees: u64,
    /// Decoded `Blob` objects.
    pub blobs: u64,
    /// Decoded `Chunk` objects.
    pub chunks: u64,
    /// Decoded `FileManifest` objects.
    pub file_manifests: u64,
    /// Decoded `Conflict` objects.
    pub conflicts: u64,
    /// Decoded `GitCommit` objects.
    pub git_commits: u64,
    /// Decoded `GitSync` objects.
    pub git_syncs: u64,
    /// Decoded `GitLink` objects.
    pub git_links: u64,
    /// Decoded `AgentChangeWarrant` objects.
    pub agent_change_warrants: u64,
    /// Decoded `OpLogCheckpoint` objects.
    pub oplog_checkpoints: u64,
}

impl ObjectKindCounts {
    pub(crate) fn from_kinds(kinds: impl IntoIterator<Item = Option<ObjectKind>>) -> Self {
        let mut counts = Self::default();
        for kind in kinds {
            match kind {
                Some(ObjectKind::View) => counts.views = counts.views.saturating_add(1),
                Some(ObjectKind::Change) => counts.changes = counts.changes.saturating_add(1),
                Some(ObjectKind::Tree) => counts.trees = counts.trees.saturating_add(1),
                Some(ObjectKind::Blob) => counts.blobs = counts.blobs.saturating_add(1),
                Some(ObjectKind::Chunk) => counts.chunks = counts.chunks.saturating_add(1),
                Some(ObjectKind::FileManifest) => {
                    counts.file_manifests = counts.file_manifests.saturating_add(1);
                }
                Some(ObjectKind::Conflict) => {
                    counts.conflicts = counts.conflicts.saturating_add(1);
                }
                Some(ObjectKind::GitCommit) => {
                    counts.git_commits = counts.git_commits.saturating_add(1);
                }
                Some(ObjectKind::GitSync) => counts.git_syncs = counts.git_syncs.saturating_add(1),
                Some(ObjectKind::GitLink) => counts.git_links = counts.git_links.saturating_add(1),
                Some(ObjectKind::AgentChangeWarrant) => {
                    counts.agent_change_warrants = counts.agent_change_warrants.saturating_add(1);
                }
                Some(ObjectKind::OpLogCheckpoint) => {
                    counts.oplog_checkpoints = counts.oplog_checkpoints.saturating_add(1);
                }
                None => {}
            }
        }
        counts
    }

    fn format_parts(&self) -> Vec<String> {
        let entries = [
            (self.views, "view", "views"),
            (self.changes, "change", "changes"),
            (self.trees, "tree", "trees"),
            (self.blobs, "blob", "blobs"),
            (self.chunks, "chunk", "chunks"),
            (self.file_manifests, "manifest", "manifests"),
            (self.conflicts, "conflict", "conflicts"),
            (self.git_commits, "git commit", "git commits"),
            (self.git_syncs, "git sync", "git syncs"),
            (self.git_links, "git link", "git links"),
            (self.agent_change_warrants, "warrant", "warrants"),
            (self.oplog_checkpoints, "checkpoint", "checkpoints"),
        ];
        entries
            .into_iter()
            .filter(|(count, _, _)| *count > 0)
            .map(|(count, singular, plural)| {
                let label = if count == 1 { singular } else { plural };
                format!("{count} {label}")
            })
            .collect()
    }
}

/// Streams the stable JSON representation of a successful verification.
pub(crate) fn write_summary_json<S: crate::json::JsonSink>(
    w: &mut crate::json::JsonWriter<S>,
    summary: &Summary,
) {
    w.object(|obj| {
        obj.field_u64("operations", summary.operations);
        obj.field_array("signers", |arr| {
            for signer in &summary.signers {
                let key_id = hex::encode(signer.key_id.as_bytes());
                arr.object(|s| {
                    s.field_str("key_id", &key_id);
                    match &signer.kind {
                        SignerKind::Device => {
                            s.field_str("kind", "device");
                            s.field_opt_str("label", signer.label.as_deref());
                            s.field_bool("trusted", signer.trusted);
                        }
                        SignerKind::Agent { run } => {
                            let run_hex = hex::encode(run);
                            s.field_str("kind", "agent");
                            s.field_str("run", &run_hex);
                            if let Some(delegator) = &signer.delegator {
                                let del_hex = hex::encode(delegator.as_bytes());
                                s.field_str("delegator", &del_hex);
                            }
                            s.field_opt_str("label", signer.label.as_deref());
                            s.field_bool("trusted", signer.trusted);
                        }
                    }
                });
            }
        });
        obj.field_u64("objects", summary.objects);
        obj.field_u64("unknown_kind_objects", summary.not_decoded);
        obj.field_array("warnings", |arr| {
            if let Some(warning) = tail_warning(&summary.report) {
                arr.str(&warning);
            }
        });
        obj.field_object("operation_log", |op_log| {
            op_log.field_u64(
                "unrecovered_tail_bytes",
                summary.report.unrecovered_tail_bytes,
            );
            op_log.field_u64(
                "unrecovered_tail_offset",
                summary.report.unrecovered_tail_offset,
            );
        });
    });
}

/// The stable JSON representation of a successful verification.
pub fn summary_json(summary: &Summary) -> Json {
    let signers = summary
        .signers
        .iter()
        .map(|signer| {
            let key_id = hex::encode(signer.key_id.as_bytes());
            match &signer.kind {
                SignerKind::Device => Json::Object(vec![
                    ("key_id", Json::text(key_id)),
                    ("kind", Json::text("device")),
                    ("label", Json::opt_text(signer.label.as_deref())),
                    ("trusted", Json::Bool(signer.trusted)),
                ]),
                SignerKind::Agent { run } => {
                    let mut fields = vec![
                        ("key_id", Json::text(key_id)),
                        ("kind", Json::text("agent")),
                        ("run", Json::text(hex::encode(run))),
                    ];
                    if let Some(delegator) = &signer.delegator {
                        fields.push(("delegator", Json::text(hex::encode(delegator.as_bytes()))));
                    }
                    fields.push(("label", Json::opt_text(signer.label.as_deref())));
                    fields.push(("trusted", Json::Bool(signer.trusted)));
                    Json::Object(fields)
                }
            }
        })
        .collect();
    let warnings: Vec<Json> = tail_warning(&summary.report)
        .into_iter()
        .map(Json::text)
        .collect();
    Json::Object(vec![
        ("operations", Json::Number(summary.operations)),
        ("signers", Json::Array(signers)),
        ("objects", Json::Number(summary.objects)),
        ("unknown_kind_objects", Json::Number(summary.not_decoded)),
        ("warnings", Json::Array(warnings)),
        (
            "operation_log",
            Json::Object(vec![
                (
                    "unrecovered_tail_bytes",
                    Json::Number(summary.report.unrecovered_tail_bytes),
                ),
                (
                    "unrecovered_tail_offset",
                    Json::Number(summary.report.unrecovered_tail_offset),
                ),
            ]),
        ),
    ])
}

/// The warning for an unrecovered Operation_Log tail, if there was one.
pub fn tail_warning(report: &ReadReport) -> Option<String> {
    (report.unrecovered_tail_bytes > 0).then(|| {
        format!(
            "the operation log ends in an unfinished operation of {} bytes at offset {}; it was not verified and is left for the next writing command to recover",
            report.unrecovered_tail_bytes, report.unrecovered_tail_offset
        )
    })
}

/// The success output: counts, object-kind breakdown, and signers grouped by
/// authorizing device key.
pub fn render(summary: &Summary) -> String {
    render_styled(summary, Style::plain())
}

/// The success output with optional semantic ANSI styling.
pub fn render_styled(summary: &Summary, style: Style) -> String {
    let mut out = format!(
        "{} {} operations by {} signers; {} objects\n",
        style.ok("verified"),
        summary.operations,
        summary.signers.len(),
        summary.objects
    );
    let kind_parts = summary.object_counts.format_parts();
    if !kind_parts.is_empty() {
        out.push_str(&format!(
            "  {} {}\n",
            style.header("objects:"),
            kind_parts.join(", ")
        ));
    }
    if summary.not_decoded > 0 {
        out.push_str(&format!(
            "{}\n",
            style.warning(&format!(
                "{} objects of unknown kinds checked for their hash only",
                summary.not_decoded
            ))
        ));
    }
    let device_ids: HashSet<KeyId> = summary
        .signers
        .iter()
        .filter(|s| matches!(s.kind, SignerKind::Device))
        .map(|s| s.key_id)
        .collect();
    for s in &summary.signers {
        if !matches!(s.kind, SignerKind::Device) {
            continue;
        }
        let id = hex::encode(s.key_id.as_bytes());
        let suffix = format_signer_trust_suffix(s);
        out.push_str(&format!(
            "  {} {}{}\n",
            style.revision_id_unique(&id),
            style.signer_you("device"),
            style.dim(&suffix)
        ));
        for agent in &summary.signers {
            if let SignerKind::Agent { run } = &agent.kind
                && agent.delegator == Some(s.key_id)
            {
                let agent_id = hex::encode(agent.key_id.as_bytes());
                let agent_suffix = format_signer_trust_suffix(agent);
                out.push_str(&format!(
                    "    {} {}{}\n",
                    style.revision_id_unique(&agent_id),
                    style.signer_agent(&format!("agent run {}", hex::encode(run))),
                    style.dim(&agent_suffix)
                ));
            }
        }
    }
    for agent in &summary.signers {
        if let SignerKind::Agent { run } = &agent.kind {
            if agent.delegator.is_some_and(|d| device_ids.contains(&d)) {
                continue;
            }
            let agent_id = hex::encode(agent.key_id.as_bytes());
            let agent_suffix = format_signer_trust_suffix(agent);
            let delegator_prefix = match agent.delegator {
                Some(delegator) => hex::encode(delegator.as_bytes())
                    .chars()
                    .take(12)
                    .collect::<String>(),
                None => "unknown".to_owned(),
            };
            out.push_str(&format!(
                "  {} {} {}{}\n",
                style.revision_id_unique(&agent_id),
                style.signer_agent(&format!("agent run {}", hex::encode(run))),
                style.dim(&format!("(delegated by {delegator_prefix})")),
                style.dim(&agent_suffix)
            ));
        }
    }
    out
}

fn format_signer_trust_suffix(signer: &VerifiedSigner) -> String {
    match (&signer.label, signer.trusted) {
        (None, false) => String::new(),
        (None, true) => " (trusted)".to_owned(),
        (Some(label), true) => format!(" ({}, trusted)", escape(label.as_bytes())),
        (Some(label), false) => format!(" ({}, untrusted)", escape(label.as_bytes())),
    }
}
