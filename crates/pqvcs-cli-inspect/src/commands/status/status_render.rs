//! Human-readable rendering for `ord status`.

use std::io::Write;
use std::path::PathBuf;

use super::{line, render_git_section, status_json, StatusReport};
use crate::commands::log::prefix;
use crate::commands::RunContext;
use crate::display::{escape, shell_quote};
use crate::error::CliError;
use crate::term::{shortest_unique_prefixes, Style, CHANGE_PREFIX, HEX_PREFIX, MIN_UNIQUE_PREFIX};

#[doc(hidden)]
pub fn render_status_text(status: &StatusReport, style: Style) -> String {
    let mut visible_changes: Vec<&str> = vec![status.working_copy.as_str()];
    for rescue in &status.rescues {
        visible_changes.push(rescue.change_id.as_str());
    }
    let change_unique = shortest_unique_prefixes(visible_changes, MIN_UNIQUE_PREFIX);

    let parent_parts = status.parent.as_deref().and_then(|p| p.split_once(':'));
    let parked_hexes: Vec<String> = status
        .git
        .as_ref()
        .map(|(_, view)| {
            view.branches()
                .iter()
                .filter(|(name, _)| name.starts_with(b"parked:"))
                .map(|(_, rev)| hex::encode(rev.digest()))
                .collect()
        })
        .unwrap_or_default();
    let mut visible_revs: Vec<&str> = Vec::new();
    if let Some((_, hex_id)) = parent_parts {
        visible_revs.push(hex_id);
    }
    for hex_id in &parked_hexes {
        visible_revs.push(hex_id.as_str());
    }
    let rev_unique = shortest_unique_prefixes(visible_revs, MIN_UNIQUE_PREFIX);

    let mut out = String::new();
    let wc_u = change_unique
        .get(&status.working_copy)
        .copied()
        .unwrap_or(MIN_UNIQUE_PREFIX);
    line(
        &mut out,
        &format!(
            "{} {}",
            style.header("working copy:"),
            style.format_unique_prefix(
                prefix(&status.working_copy, CHANGE_PREFIX),
                wc_u,
                Style::change_id_unique,
            )
        ),
    );
    line(
        &mut out,
        &match parent_parts {
            Some((alg, hex_id)) => {
                let rev_u = rev_unique.get(hex_id).copied().unwrap_or(MIN_UNIQUE_PREFIX);
                format!(
                    "{} {alg}:{}",
                    style.header("parent:"),
                    style.format_unique_prefix(
                        prefix(hex_id, HEX_PREFIX),
                        rev_u,
                        Style::revision_id_unique,
                    )
                )
            }
            None => format!("{} {}", style.header("parent:"), style.dim("none")),
        },
    );
    if let Some((observation, view)) = &status.git {
        render_git_section(&mut out, observation, view, &rev_unique, style);
    }
    if status.changes.is_empty() {
        line(
            &mut out,
            &format!("{} {}", style.header("changes:"), style.dim("none")),
        );
    } else {
        line(&mut out, &style.header("changes:"));
        for change in &status.changes {
            line(&mut out, &change.render(style));
        }
    }
    if !status.conflicts.is_empty() {
        line(&mut out, &style.conflict("conflicts:"));
        for item in &status.conflicts {
            let kind_desc = match item.origin {
                Some(origin) => format!("{}, {origin}", item.kind),
                None => item.kind.to_owned(),
            };
            if item.is_multi_sided {
                line(
                    &mut out,
                    &format!(
                        "  {} ({kind_desc}; {} sides, {} bases)",
                        style.conflict(&escape(&item.path)),
                        item.sides_count,
                        item.bases_count,
                    ),
                );
            } else {
                line(
                    &mut out,
                    &format!(
                        "  {} ({kind_desc}; {}: {}, {}: {}, {}: {})",
                        style.conflict(&escape(&item.path)),
                        item.current_label,
                        item.current_kind,
                        item.base_label,
                        item.base_kind,
                        item.other_label,
                        item.other_kind,
                    ),
                );
            }
        }
        line(
            &mut out,
            &format!(
                "  {}",
                style.dim(
                    "hint: run 'ord resolve --list' to inspect or 'ord resolve --take <side> <path>' to resolve"
                )
            ),
        );
    }
    if !status.unmaterialized.is_empty() {
        line(&mut out, &style.warning("unmaterialized paths:"));
        for item in &status.unmaterialized {
            line(
                &mut out,
                &format!("  {}: {}", escape(&item.path), escape(&item.reason)),
            );
        }
    }
    if !status.pending.is_empty() {
        line(&mut out, &style.warning("pending paths:"));
        for item in &status.pending {
            line(
                &mut out,
                &format!("  {}: {}", escape(&item.path), escape(&item.reason)),
            );
        }
    }
    if !status.too_large.is_empty() {
        line(&mut out, &style.warning("too large to add automatically:"));
        for item in &status.too_large {
            line(
                &mut out,
                &format!(
                    "  {} ({} bytes); add with: ord save --include {}",
                    escape(&item.path),
                    item.bytes,
                    shell_quote(&escape(&item.path))
                ),
            );
        }
    }
    if !status.submodules.is_empty() {
        line(&mut out, "submodules (use 'ord git submodule' to update):");
        for item in &status.submodules {
            line(
                &mut out,
                &format!("  {}: {}", escape(&item.path), item.description),
            );
        }
    }
    if !status.lfs_missing.is_empty() {
        line(&mut out, "lfs objects missing (pointer kept as is):");
        for item in &status.lfs_missing {
            line(
                &mut out,
                &format!(
                    "  {} (oid {}, {} bytes); run: ord git lfs pull",
                    escape(&item.path),
                    item.oid_prefix,
                    item.size
                ),
            );
        }
    }
    if !status.rescues.is_empty() {
        line(&mut out, &style.warning("rescues:"));
        for rescue in &status.rescues {
            let u = change_unique
                .get(&rescue.change_id)
                .copied()
                .unwrap_or(MIN_UNIQUE_PREFIX);
            let styled_id = style.format_unique_prefix(
                prefix(&rescue.change_id, CHANGE_PREFIX),
                u,
                Style::change_id_unique,
            );
            line(
                &mut out,
                &format!("  rescued {} files into {styled_id}", rescue.files_count),
            );
        }
    }
    if !status.portability.is_empty() {
        line(&mut out, &style.warning("portability warnings:"));
        for item in &status.portability {
            line(
                &mut out,
                &format!("  {}: {}", escape(&item.path), item.reason),
            );
        }
    }
    out
}

pub(super) fn print_status(
    report: &StatusReport,
    json: bool,
    ctx: &RunContext,
) -> Result<(), CliError> {
    if json {
        status_json::print_status_json(ctx, report)
    } else {
        let text = render_status_text(report, ctx.presentation().style());
        ctx.print_human(&text)
    }
}

pub(super) fn write_status(
    report: &StatusReport,
    json: bool,
    ctx: &RunContext,
    out: &mut impl Write,
) -> Result<(), CliError> {
    if json {
        status_json::write_status_json(out, report)
    } else {
        let text = render_status_text(report, ctx.presentation().style());
        out.write_all(text.as_bytes())
            .map_err(|source| CliError::Io {
                path: PathBuf::from("<status output>"),
                source,
            })
    }
}
