//! Text and JSON output rendering for `ord bisect`.

use std::fmt::Write as _;

use super::super::log::{prefix, print, HEX_PREFIX};
use super::super::RunContext;
use super::{state, BisectOutput};
use crate::error::CliError;
use crate::json::{self, Json};

/// JSON payload schema string for all `ord bisect --json` responses.
const BISECT_JSON_SCHEMA: &str = "pqvcs/bisect/v1";

pub(super) fn emit_output(output: &BisectOutput, ctx: &RunContext) -> Result<(), CliError> {
    let rendered = if ctx.is_json() {
        render_json(output)
    } else {
        render_text(output)
    };
    print(&rendered, ctx)
}

fn render_text(out: &BisectOutput) -> String {
    let mut s = String::new();
    match out.state_label {
        "inactive" => {
            s.push_str("no bisect session is active\n");
        }
        "reset" => {
            if let Some(orig) = &out.original_revision {
                let _ = writeln!(
                    s,
                    "bisect reset: restored working copy to {} and removed {}",
                    short_rev_id(orig),
                    state::STATE_FILE
                );
            } else {
                let _ = writeln!(s, "bisect reset: removed {}", state::STATE_FILE);
            }
        }
        "isolated" => {
            if let Some(culprit) = &out.culprit {
                let _ = writeln!(
                    s,
                    "first bad revision: {} (change {})",
                    culprit.revision_prefix, culprit.change_id_prefix
                );
                let _ = writeln!(s, "  revision: {}", culprit.revision);
                let _ = writeln!(s, "  change: {}", culprit.change_id);
                if !culprit.description.is_empty() {
                    let _ = writeln!(s, "  description: {}", culprit.description);
                }
                if let Some(key) = &culprit.signer_key_id {
                    let _ = writeln!(
                        s,
                        "  signer: {} (verified: {})",
                        key,
                        if culprit.verified { "yes" } else { "no" }
                    );
                }
                if let Some(run_id) = &culprit.run_id {
                    if let Some(wl) = &culprit.workload {
                        let _ = writeln!(s, "  agent run: {run_id} (workload: {wl})");
                    } else {
                        let _ = writeln!(s, "  agent run: {run_id}");
                    }
                }
                if let Some(hint) = &culprit.undo_hint {
                    let _ = writeln!(s, "  hint: run '{hint}' after 'ord bisect reset'");
                }
                s.push_str("run 'ord bisect reset' to return to your original working copy\n");
            }
        }
        "ambiguous" => {
            let _ = writeln!(
                s,
                "bisect cannot narrow further: all remaining testable candidates were skipped ({} possible culprit revisions):",
                out.ambiguous_candidates.len()
            );
            for rev in &out.ambiguous_candidates {
                let _ = writeln!(s, "  {}", short_rev_id(rev));
            }
            s.push_str("run 'ord bisect reset' to return to your original working copy\n");
        }
        _ => {
            if out.action == "status" {
                s.push_str("bisect session in progress\n");
                if let Some(orig) = &out.original_revision {
                    let _ = writeln!(s, "  original: {}", short_rev_id(orig));
                }
                if let Some(bad) = &out.bad {
                    let _ = writeln!(s, "  bad: {}", short_rev_id(bad));
                }
                if !out.good.is_empty() {
                    let joined: Vec<String> = out.good.iter().map(|g| short_rev_id(g)).collect();
                    let _ = writeln!(s, "  good: {}", joined.join(", "));
                }
                if !out.skipped.is_empty() {
                    let joined: Vec<String> = out.skipped.iter().map(|k| short_rev_id(k)).collect();
                    let _ = writeln!(s, "  skipped: {}", joined.join(", "));
                }
            }
            if let Some(curr) = &out.current {
                let desc = if curr.description.is_empty() {
                    "(no description)"
                } else {
                    curr.description.as_str()
                };
                let _ = writeln!(
                    s,
                    "bisecting: {} testable {} left (~{} {} remaining)",
                    out.remaining_candidates,
                    if out.remaining_candidates == 1 {
                        "revision"
                    } else {
                        "revisions"
                    },
                    out.estimated_steps,
                    if out.estimated_steps == 1 {
                        "step"
                    } else {
                        "steps"
                    },
                );
                let _ = writeln!(
                    s,
                    "testing {} (change {}): {desc}",
                    curr.revision_prefix, curr.change_id_prefix
                );
            }
        }
    }
    s
}

fn short_rev_id(rendered: &str) -> String {
    let hex_part = rendered
        .split_once(':')
        .map_or(rendered, |(_, digest)| digest);
    prefix(hex_part, HEX_PREFIX).to_owned()
}

fn render_json(out: &BisectOutput) -> String {
    let current_json = match &out.current {
        Some(c) => Json::Object(vec![
            ("revision", Json::text(&c.revision)),
            ("revision_prefix", Json::text(&c.revision_prefix)),
            ("change_id", Json::text(&c.change_id)),
            ("change_id_prefix", Json::text(&c.change_id_prefix)),
            ("description", Json::text(&c.description)),
        ]),
        None => Json::Null,
    };

    let culprit_json = match &out.culprit {
        Some(c) => Json::Object(vec![
            ("revision", Json::text(&c.revision)),
            ("revision_prefix", Json::text(&c.revision_prefix)),
            ("change_id", Json::text(&c.change_id)),
            ("change_id_prefix", Json::text(&c.change_id_prefix)),
            ("description", Json::text(&c.description)),
            ("signer_key_id", Json::opt_text(c.signer_key_id.as_deref())),
            (
                "signer_key_prefix",
                Json::opt_text(c.signer_key_prefix.as_deref()),
            ),
            ("run_id", Json::opt_text(c.run_id.as_deref())),
            ("run_id_prefix", Json::opt_text(c.run_id_prefix.as_deref())),
            ("workload", Json::opt_text(c.workload.as_deref())),
            ("verified", Json::Bool(c.verified)),
            ("undo_hint", Json::opt_text(c.undo_hint.as_deref())),
        ]),
        None => Json::Null,
    };

    let steps_json: Vec<Json> = out
        .steps
        .iter()
        .map(|step| {
            Json::Object(vec![
                ("revision", Json::text(step.revision.render())),
                ("verdict", Json::text(step.verdict.as_str())),
                (
                    "exit_code",
                    match step.exit_code {
                        Some(code) => Json::Signed(code),
                        None => Json::Null,
                    },
                ),
            ])
        })
        .collect();

    let payload = Json::Object(vec![
        ("schema", Json::text(BISECT_JSON_SCHEMA)),
        ("action", Json::text(out.action)),
        ("active", Json::Bool(out.active)),
        ("state", Json::text(out.state_label)),
        (
            "original_revision",
            Json::opt_text(out.original_revision.as_deref()),
        ),
        ("bad", Json::opt_text(out.bad.as_deref())),
        (
            "good",
            Json::Array(out.good.iter().map(Json::text).collect()),
        ),
        (
            "skipped",
            Json::Array(out.skipped.iter().map(Json::text).collect()),
        ),
        ("current", current_json),
        (
            "remaining_candidates",
            Json::Number(u64::try_from(out.remaining_candidates).unwrap_or(u64::MAX)),
        ),
        ("estimated_steps", Json::Number(out.estimated_steps)),
        ("steps", Json::Array(steps_json)),
        ("culprit", culprit_json),
        (
            "ambiguous_candidates",
            Json::Array(out.ambiguous_candidates.iter().map(Json::text).collect()),
        ),
    ]);

    json::success(out.command_name, payload)
}
