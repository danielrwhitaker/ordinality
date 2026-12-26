//! Human and JSON rendering for [`GcSummary`].

use std::fmt::Write as _;

use super::GcSummary;
use crate::commands::orphan::OrphanItem;
use crate::json::{self, Json};

/// Human-readable output for `ord gc`.
pub fn render(summary: &GcSummary) -> String {
    if summary.dry_run {
        let total_removable_files = summary
            .loose_removed
            .saturating_add(summary.unreachable_removed)
            .saturating_add(summary.temp_files_removed)
            .saturating_add(summary.discarded_sidecars_removed);
        let total_removable_bytes = summary
            .loose_bytes_removed
            .saturating_add(summary.unreachable_bytes_removed)
            .saturating_add(summary.temp_bytes_removed)
            .saturating_add(summary.discarded_sidecar_bytes_removed)
            .saturating_add(summary.pack_bytes_reclaimed);
        let mut out = format!(
            "dry-run: {} reachable objects; would pack {} objects ({} bytes), consolidate {} packs ({} bytes), remove {} unreachable loose objects, {} temp files, {} temp dirs, and {} discarded sidecars ({} files / {} bytes before compression)\n",
            summary.reachable_objects,
            summary.packed_objects,
            summary.packed_uncompressed_bytes,
            summary.packs_consolidated,
            summary.pack_bytes_reclaimed,
            summary.unreachable_removed,
            summary.temp_files_removed,
            summary.temp_dirs_removed,
            summary.discarded_sidecars_removed,
            total_removable_files,
            total_removable_bytes,
        );
        if summary.oplog_ops_compacted > 0 {
            let _ = writeln!(
                out,
                "oplog: would compact {} operations into a checkpoint ({} bytes currently)",
                summary.oplog_ops_compacted, summary.oplog_bytes_before,
            );
        }
        if summary.archives_pruned > 0 {
            let _ = writeln!(
                out,
                "oplog-archive: would prune {} archived prefix(es) ({} bytes)",
                summary.archives_pruned, summary.archive_bytes_pruned,
            );
        }
        if summary.guard_blocked {
            let _ = writeln!(
                out,
                "safety guard: would block a real 'ord gc' ({} blocking orphan item(s)); run 'ord doctor' to inspect recovery commands",
                summary.blocking_orphans.len(),
            );
        }
        out
    } else {
        let bytes_reclaimed = summary
            .metadata_bytes_before
            .saturating_sub(summary.metadata_bytes_after);
        let files_reclaimed = summary
            .metadata_files_before
            .saturating_sub(summary.metadata_files_after);
        let mut out = format!(
            "gc: packed {} objects ({} bytes -> {} bytes), consolidated {} packs ({} bytes reclaimed), removed {} loose, {} unreachable, {} temp, {} temp dirs, {} discarded sidecars; reclaimed {} bytes and {} files ({} -> {} bytes, {} -> {} files)\n",
            summary.packed_objects,
            summary.packed_uncompressed_bytes,
            summary.pack_bytes_written,
            summary.packs_consolidated,
            summary.pack_bytes_reclaimed,
            summary.loose_removed,
            summary.unreachable_removed,
            summary.temp_files_removed,
            summary.temp_dirs_removed,
            summary.discarded_sidecars_removed,
            bytes_reclaimed,
            files_reclaimed,
            summary.metadata_bytes_before,
            summary.metadata_bytes_after,
            summary.metadata_files_before,
            summary.metadata_files_after,
        );
        if summary.oplog_ops_compacted > 0 {
            let _ = writeln!(
                out,
                "oplog: compacted {} operations ({} -> {} bytes, reclaimed {} bytes)",
                summary.oplog_ops_compacted,
                summary.oplog_bytes_before,
                summary.oplog_bytes_after,
                summary.oplog_bytes_reclaimed,
            );
        }
        if summary.archives_pruned > 0 {
            let _ = writeln!(
                out,
                "oplog-archive: pruned {} archived prefix(es) ({} bytes)",
                summary.archives_pruned, summary.archive_bytes_pruned,
            );
        }
        if let Some(rev) = &summary.rescued_revision {
            let _ = writeln!(
                out,
                "rescued unsaved working-copy files into revision {rev} (RESCUE)"
            );
        }
        out
    }
}

/// Streams the stable JSON representation of a `GcSummary`.
pub(crate) fn write_summary_json<S: json::JsonSink>(
    w: &mut json::JsonWriter<S>,
    summary: &GcSummary,
) {
    w.object(|obj| {
        obj.field_bool("dry_run", summary.dry_run);
        obj.field_u64("reachable_objects", summary.reachable_objects);
        obj.field_u64("packed_objects", summary.packed_objects);
        obj.field_u64(
            "packed_uncompressed_bytes",
            summary.packed_uncompressed_bytes,
        );
        obj.field_u64("pack_bytes_written", summary.pack_bytes_written);
        obj.field_u64("packs_consolidated", summary.packs_consolidated);
        obj.field_u64("pack_bytes_reclaimed", summary.pack_bytes_reclaimed);
        obj.field_u64("loose_removed", summary.loose_removed);
        obj.field_u64("loose_bytes_removed", summary.loose_bytes_removed);
        obj.field_u64("unreachable_removed", summary.unreachable_removed);
        obj.field_u64(
            "unreachable_bytes_removed",
            summary.unreachable_bytes_removed,
        );
        obj.field_u64("temp_files_removed", summary.temp_files_removed);
        obj.field_u64("temp_dirs_removed", summary.temp_dirs_removed);
        obj.field_u64("temp_bytes_removed", summary.temp_bytes_removed);
        obj.field_u64(
            "discarded_sidecars_removed",
            summary.discarded_sidecars_removed,
        );
        obj.field_u64(
            "discarded_sidecar_bytes_removed",
            summary.discarded_sidecar_bytes_removed,
        );
        obj.field_u64("metadata_bytes_before", summary.metadata_bytes_before);
        obj.field_u64("metadata_bytes_after", summary.metadata_bytes_after);
        obj.field_u64("metadata_files_before", summary.metadata_files_before);
        obj.field_u64("metadata_files_after", summary.metadata_files_after);
        obj.field_bool("guard_blocked", summary.guard_blocked);
        obj.field_array("blocking_orphans", |arr| {
            for item in &summary.blocking_orphans {
                arr.object(|o| {
                    o.field_str("class", item.class.as_str());
                    o.field_str("id", &item.id);
                    o.field_str("summary", &item.summary);
                    o.field_bool("reachable_elsewhere", item.reachable_elsewhere);
                    o.field_array("reachability_locations", |locs| {
                        for loc in &item.reachability_locations {
                            locs.str(loc);
                        }
                    });
                    o.field_opt_str("recovery_command", item.recovery.command.as_deref());
                    o.field_str("recovery_guidance", &item.recovery.guidance);
                    o.field_bool("blocks_gc", item.blocks_gc);
                });
            }
        });
        obj.field_opt_str("rescued_revision", summary.rescued_revision.as_deref());
        obj.field_u64("oplog_ops_compacted", summary.oplog_ops_compacted);
        obj.field_u64("oplog_bytes_before", summary.oplog_bytes_before);
        obj.field_u64("oplog_bytes_after", summary.oplog_bytes_after);
        obj.field_u64("oplog_bytes_reclaimed", summary.oplog_bytes_reclaimed);
        obj.field_u64("archives_pruned", summary.archives_pruned);
        obj.field_u64("archive_bytes_pruned", summary.archive_bytes_pruned);
    });
}

/// Stable JSON representation of a `GcSummary`.
pub fn summary_json(summary: &GcSummary) -> Json {
    Json::Object(vec![
        ("dry_run", Json::Bool(summary.dry_run)),
        ("reachable_objects", Json::Number(summary.reachable_objects)),
        ("packed_objects", Json::Number(summary.packed_objects)),
        (
            "packed_uncompressed_bytes",
            Json::Number(summary.packed_uncompressed_bytes),
        ),
        (
            "pack_bytes_written",
            Json::Number(summary.pack_bytes_written),
        ),
        (
            "packs_consolidated",
            Json::Number(summary.packs_consolidated),
        ),
        (
            "pack_bytes_reclaimed",
            Json::Number(summary.pack_bytes_reclaimed),
        ),
        ("loose_removed", Json::Number(summary.loose_removed)),
        (
            "loose_bytes_removed",
            Json::Number(summary.loose_bytes_removed),
        ),
        (
            "unreachable_removed",
            Json::Number(summary.unreachable_removed),
        ),
        (
            "unreachable_bytes_removed",
            Json::Number(summary.unreachable_bytes_removed),
        ),
        (
            "temp_files_removed",
            Json::Number(summary.temp_files_removed),
        ),
        ("temp_dirs_removed", Json::Number(summary.temp_dirs_removed)),
        (
            "temp_bytes_removed",
            Json::Number(summary.temp_bytes_removed),
        ),
        (
            "discarded_sidecars_removed",
            Json::Number(summary.discarded_sidecars_removed),
        ),
        (
            "discarded_sidecar_bytes_removed",
            Json::Number(summary.discarded_sidecar_bytes_removed),
        ),
        (
            "metadata_bytes_before",
            Json::Number(summary.metadata_bytes_before),
        ),
        (
            "metadata_bytes_after",
            Json::Number(summary.metadata_bytes_after),
        ),
        (
            "metadata_files_before",
            Json::Number(summary.metadata_files_before),
        ),
        (
            "metadata_files_after",
            Json::Number(summary.metadata_files_after),
        ),
        ("guard_blocked", Json::Bool(summary.guard_blocked)),
        (
            "blocking_orphans",
            Json::Array(
                summary
                    .blocking_orphans
                    .iter()
                    .map(OrphanItem::to_json)
                    .collect(),
            ),
        ),
        (
            "rescued_revision",
            match &summary.rescued_revision {
                Some(rev) => Json::text(rev),
                None => Json::Null,
            },
        ),
        (
            "oplog_ops_compacted",
            Json::Number(summary.oplog_ops_compacted),
        ),
        (
            "oplog_bytes_before",
            Json::Number(summary.oplog_bytes_before),
        ),
        ("oplog_bytes_after", Json::Number(summary.oplog_bytes_after)),
        (
            "oplog_bytes_reclaimed",
            Json::Number(summary.oplog_bytes_reclaimed),
        ),
        ("archives_pruned", Json::Number(summary.archives_pruned)),
        (
            "archive_bytes_pruned",
            Json::Number(summary.archive_bytes_pruned),
        ),
    ])
}
