//! Automatic threshold-based loose-object packing at the end of `ord save`.
//!
//! Unlike explicit `ord gc`, post-save auto-packing only packs loose objects
//! into a compressed `.pack`/`.idx` pair and removes their superseded loose
//! copies. It never prunes unreachable objects, removes `.tmp-*` files, or
//! cleans up `.discarded-*` sidecars.

use pqvcs_kernel::hash::ObjectId;
use pqvcs_kernel::store::PackSummary;

use crate::error::CliError;
use crate::repo::{parse_size, Config, Repo};

/// Environment variable that disables automatic post-save packing when set to
/// `"0"` or `"false"` (case-insensitive).
pub(crate) const AUTO_PACK_ENV: &str = "ORD_AUTO_PACK";
/// Environment variable overriding `auto_pack_loose_objects` (`0` disables the
/// count threshold).
pub(crate) const AUTO_PACK_LOOSE_OBJECTS_ENV: &str = "ORD_AUTO_PACK_LOOSE_OBJECTS";
/// Environment variable overriding `auto_pack_loose_bytes` (`0` disables the
/// byte threshold).
pub(crate) const AUTO_PACK_LOOSE_BYTES_ENV: &str = "ORD_AUTO_PACK_LOOSE_BYTES";

/// Summary of an automatic post-save compaction run.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct AutoPackSummary {
    /// Summary of the newly published packfile, if any unpacked loose objects were packed.
    pub pack: Option<PackSummary>,
    /// Number of superseded loose object files removed.
    pub loose_removed: u64,
}

/// Effective `(loose_objects_threshold, loose_bytes_threshold)` resolved from
/// repository config and environment overrides. A `0` threshold disables that
/// trigger; `(0, 0)` disables auto-packing completely.
pub(crate) fn effective_thresholds(config: &Config) -> (u64, u64) {
    if let Ok(raw) = crate::env::var(AUTO_PACK_ENV) {
        let trimmed = raw.trim();
        if trimmed == "0" || trimmed.eq_ignore_ascii_case("false") {
            return (0, 0);
        }
    }
    let count = crate::env::var(AUTO_PACK_LOOSE_OBJECTS_ENV)
        .ok()
        .and_then(|v| parse_size(v.trim()))
        .unwrap_or(config.auto_pack_loose_objects);
    let bytes = crate::env::var(AUTO_PACK_LOOSE_BYTES_ENV)
        .ok()
        .and_then(|v| parse_size(v.trim()))
        .unwrap_or(config.auto_pack_loose_bytes);
    (count, bytes)
}

/// Packs loose objects when loose count or total loose bytes reach the
/// configured thresholds, removing only superseded loose copies after the new
/// `.pack` and `.idx` pair is durably published.
///
/// Must be called while `repo` holds `LockMode::Write`. If `preserve_loose` is
/// `Some(id)`, its loose file is left on disk even if packed (for example, an
/// agent warrant path printed by `ord save`).
pub(crate) fn maybe_auto_pack(
    repo: &Repo,
    preserve_loose: Option<&ObjectId>,
) -> Result<Option<AutoPackSummary>, CliError> {
    let (count_threshold, bytes_threshold) = effective_thresholds(repo.config());
    if count_threshold == 0 && bytes_threshold == 0 {
        return Ok(None);
    }

    let store = repo.store();
    let alg = store.alg();
    let loose = store.list_loose_objects()?;

    let mut matching: Vec<(ObjectId, u64)> = Vec::with_capacity(loose.len());
    let mut total_bytes: u64 = 0;
    for (id, len) in loose {
        if id.alg() == alg {
            total_bytes = total_bytes.saturating_add(len);
            matching.push((id, len));
        }
    }

    let total_count = u64::try_from(matching.len()).unwrap_or(u64::MAX);
    let count_hit = count_threshold > 0 && total_count >= count_threshold;
    let bytes_hit = bytes_threshold > 0 && total_bytes >= bytes_threshold;
    if !count_hit && !bytes_hit {
        return Ok(None);
    }

    let pack_snapshot = store.pack_index_snapshot()?;
    let mut to_pack: Vec<ObjectId> = Vec::new();
    let mut redundant: Vec<ObjectId> = Vec::new();
    for (id, _) in matching {
        if pack_snapshot.contains(&id)? {
            if preserve_loose != Some(&id) {
                redundant.push(id);
            }
        } else {
            to_pack.push(id);
        }
    }

    let mut loose_removed: u64 = 0;
    let pack = if to_pack.is_empty() {
        None
    } else {
        // Publish .pack + .idx durably BEFORE removing any loose copy.
        let summary = store.pack_objects(&to_pack)?;
        let removable: Vec<ObjectId> = match preserve_loose {
            Some(keep) => to_pack.into_iter().filter(|id| id != keep).collect(),
            None => to_pack,
        };
        if !removable.is_empty() {
            let stats = store.remove_loose_objects(&removable)?;
            loose_removed = loose_removed.saturating_add(stats.files_removed);
        }
        Some(summary)
    };

    if !redundant.is_empty() {
        let stats = store.remove_loose_objects(&redundant)?;
        loose_removed = loose_removed.saturating_add(stats.files_removed);
    }

    if pack.is_none() && loose_removed == 0 {
        return Ok(None);
    }

    Ok(Some(AutoPackSummary {
        pack,
        loose_removed,
    }))
}
