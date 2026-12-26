pub use pqvcs_cli_bridge_api::{ExportRefChange, ExportSummary, RefChangeKind};

use crate::git::refs::RefUpdate;

pub(super) fn summarize_ref_updates(updates: &[RefUpdate]) -> Vec<ExportRefChange> {
    updates
        .iter()
        .map(|update| {
            let kind = match (&update.old, &update.new) {
                (None, Some(_)) => RefChangeKind::Created,
                (Some(_), Some(_)) => RefChangeKind::Updated,
                (_, None) => RefChangeKind::Deleted,
            };
            ExportRefChange {
                name: update.name.clone(),
                kind,
            }
        })
        .collect()
}
