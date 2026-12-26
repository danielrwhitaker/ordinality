//! Text and JSON rendering for `ord range-diff`.

use std::fmt::Write as _;

use super::{PairStatus, RangeDiffEntry, RevisionData};
use crate::commands::diff::{render_stat_entries_styled, write_diff_files, write_diff_summary};
use crate::commands::log::{format_time, hex_prefix, prefix, CHANGE_PREFIX, HEX_PREFIX};
use crate::display::escape;
use crate::json::{JsonObject, JsonSink};
use crate::term::Style;

fn write_revision_json<S: JsonSink>(
    obj: &mut JsonObject<'_, S>,
    rev: &RevisionData,
    include_stat: bool,
) {
    let change_id = rev.change.id.render();
    let rev_id = rev.id.render();
    let timestamp = format_time(rev.change.time);
    obj.field_str("change_id", &change_id);
    obj.field_str("revision", &rev_id);
    obj.field_array("parents", |arr| {
        for p in &rev.change.parents {
            let p_str = p.render();
            arr.str(&p_str);
        }
    });
    obj.field_u64("time", rev.change.time);
    obj.field_str("timestamp", &timestamp);
    obj.field_str("signer", &rev.signer);
    obj.field_bool("has_conflict", rev.has_conflict);
    obj.field_str("description", &rev.description_escaped);
    if include_stat {
        obj.field_array("files", |arr| write_diff_files(arr, &rev.diffs, false));
        obj.field_object("summary", |s| write_diff_summary(s, &rev.diffs));
    }
}

pub(super) fn write_range_diff_json<S: JsonSink>(
    root: &mut JsonObject<'_, S>,
    left: &[RevisionData],
    right: &[RevisionData],
    entries: &[RangeDiffEntry],
    include_stat: bool,
) {
    let mut equal_count = 0u64;
    let mut modified_count = 0u64;
    let mut removed_count = 0u64;
    let mut added_count = 0u64;

    root.field_array("entries", |arr| {
        for entry in entries {
            match entry.status {
                PairStatus::Equal => equal_count = equal_count.saturating_add(1),
                PairStatus::Modified => modified_count = modified_count.saturating_add(1),
                PairStatus::Removed => removed_count = removed_count.saturating_add(1),
                PairStatus::Added => added_count = added_count.saturating_add(1),
            }
            let symbol = entry.status.symbol().to_string();
            arr.object(|item| {
                item.field_str("status", entry.status.as_str());
                item.field_str("symbol", &symbol);
                item.field_opt_str("matched_by", entry.matched_by.map(|m| m.as_str()));
                item.field_opt_u64(
                    "old_index",
                    entry
                        .old_idx
                        .map(|i| u64::try_from(i.saturating_add(1)).unwrap_or(u64::MAX)),
                );
                item.field_opt_u64(
                    "new_index",
                    entry
                        .new_idx
                        .map(|i| u64::try_from(i.saturating_add(1)).unwrap_or(u64::MAX)),
                );
                match entry.old_idx.and_then(|i| left.get(i)) {
                    Some(r) => {
                        item.field_object("old", |o| write_revision_json(o, r, include_stat))
                    }
                    None => item.field_null("old"),
                }
                match entry.new_idx.and_then(|i| right.get(i)) {
                    Some(r) => {
                        item.field_object("new", |o| write_revision_json(o, r, include_stat))
                    }
                    None => item.field_null("new"),
                }
                match entry.metadata_delta.as_ref() {
                    Some(delta) => item.field_object("metadata_delta", |d| {
                        d.field_bool("change_id_changed", delta.change_id_changed);
                        d.field_bool("description_changed", delta.description_changed);
                        d.field_bool("parents_changed", delta.parents_changed);
                        d.field_bool("signer_changed", delta.signer_changed);
                    }),
                    None => item.field_null("metadata_delta"),
                }
                item.field_opt_str("interdiff", entry.interdiff.as_deref());
            });
        }
    });

    root.field_object("summary", |s| {
        s.field_u64("equal", equal_count);
        s.field_u64("modified", modified_count);
        s.field_u64("removed", removed_count);
        s.field_u64("added", added_count);
    });
}

pub(super) fn render_range_diff_text(
    left: &[RevisionData],
    right: &[RevisionData],
    entries: &[RangeDiffEntry],
    show_stat: bool,
    include_patch: bool,
    style: Style,
) -> String {
    let mut out = String::new();
    let left_width = left.len().max(1).to_string().len();
    let right_width = right.len().max(1).to_string().len();
    let dashes = "-".repeat(HEX_PREFIX);

    for entry in entries {
        let old_rev = entry.old_idx.and_then(|i| left.get(i));
        let new_rev = entry.new_idx.and_then(|i| right.get(i));

        let left_slot = match (entry.old_idx, old_rev) {
            (Some(i), Some(rev)) => format!(
                "{:>left_width$}:  {}",
                i.saturating_add(1),
                style.revision_id_unique(&hex_prefix(rev.id.digest(), HEX_PREFIX)),
            ),
            _ => format!("{:>left_width$}:  {}", "-", style.dim(&dashes)),
        };

        let right_slot = match (entry.new_idx, new_rev) {
            (Some(i), Some(rev)) => format!(
                "{:>right_width$}:  {}",
                i.saturating_add(1),
                style.revision_id_unique(&hex_prefix(rev.id.digest(), HEX_PREFIX)),
            ),
            _ => format!("{:>right_width$}:  {}", "-", style.dim(&dashes)),
        };

        let sym_str = entry.status.symbol().to_string();
        let styled_sym = match entry.status {
            PairStatus::Equal => style.ok(&sym_str),
            PairStatus::Modified => style.modified(&sym_str),
            PairStatus::Removed => style.deleted(&sym_str),
            PairStatus::Added => style.added(&sym_str),
        };

        let primary = new_rev.or(old_rev);
        let (cid_badge, desc) = match primary {
            Some(rev) => {
                let cid_rendered = rev.change.id.render();
                let cid_short = prefix(&cid_rendered, CHANGE_PREFIX);
                let badge = format!("[{}]", style.change_id_unique(cid_short));
                let desc = if rev.description_escaped.is_empty() {
                    style.dim("(no description)")
                } else {
                    rev.description_escaped.clone()
                };
                (badge, desc)
            }
            None => (String::new(), String::new()),
        };

        let _ = writeln!(
            out,
            "{left_slot} {styled_sym} {right_slot} {cid_badge} {desc}"
        );

        if show_stat && let Some(rev) = primary {
            render_stat_entries_styled(&mut out, &rev.diffs, "    ", style);
        }

        if include_patch && entry.status == PairStatus::Modified {
            if let (Some(old), Some(new)) = (old_rev, new_rev)
                && old.change.description != new.change.description
            {
                let _ = writeln!(out, "    {}", style.branch_badge("@@ description @@"));
                let _ = writeln!(
                    out,
                    "    {}",
                    style.deleted(&format!("-{}", old.description_escaped))
                );
                let _ = writeln!(
                    out,
                    "    {}",
                    style.added(&format!("+{}", new.description_escaped))
                );
            }
            if let Some(hunks) = &entry.interdiff {
                render_interdiff_styled(&mut out, hunks, style);
            }
        }
    }

    out
}

fn render_interdiff_styled(out: &mut String, hunks: &str, style: Style) {
    if hunks.is_empty() {
        return;
    }
    let trimmed = hunks.strip_suffix('\n').unwrap_or(hunks);
    for line in trimmed.split('\n') {
        if line.starts_with("@@ ") {
            let _ = writeln!(out, "    {}", style.branch_badge(line));
        } else if line.starts_with("\\ ") {
            let _ = writeln!(out, "    {}", style.dim(line));
        } else if let Some(rest) = line.strip_prefix('+') {
            let escaped = escape(rest.as_bytes());
            let _ = writeln!(out, "    {}", style.added(&format!("+{escaped}")));
        } else if let Some(rest) = line.strip_prefix('-') {
            let escaped = escape(rest.as_bytes());
            let _ = writeln!(out, "    {}", style.deleted(&format!("-{escaped}")));
        } else if let Some(rest) = line.strip_prefix(' ') {
            let escaped = escape(rest.as_bytes());
            let _ = writeln!(out, "     {escaped}");
        } else {
            let _ = writeln!(out, "    {}", escape(line.as_bytes()));
        }
    }
}
