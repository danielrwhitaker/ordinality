//! JSON rendering for `ord status --json`.

use pqvcs_kernel::git::HeadState;
use pqvcs_kernel::history::View;

use super::{
    git_prefix, kind_name, parked_git_ref, revision_full, revision_prefix, GitObservation,
    LineEndings, PathChange, PathChangeKind, StatusReport,
};
use crate::display::escape_cow;
use crate::error::CliError;
use crate::json::{self, JsonObject, JsonSink, JsonWriter};

pub(super) fn print_status_json(
    ctx: &super::RunContext,
    status: &StatusReport,
) -> Result<(), CliError> {
    json::print_success_stream(ctx, "status", |w| write_status_data(w, status))
}

pub(super) fn write_status_json(
    out: &mut impl std::io::Write,
    status: &StatusReport,
) -> Result<(), CliError> {
    pqvcs_kernel::json::write_success_envelope_stream(out, json::SCHEMA, "status", |w| {
        write_status_data(w, status)
    })
    .map_err(|source| CliError::Io {
        path: std::path::PathBuf::from("<status output>"),
        source,
    })
}

#[cfg_attr(not(test), allow(dead_code))]
#[doc(hidden)]
pub fn render_status_json(status: &StatusReport) -> String {
    let estimated = 512usize
        .saturating_add(status.changes.len().saturating_mul(64))
        .saturating_add(status.conflicts.len().saturating_mul(96))
        .saturating_add(status.unmaterialized.len().saturating_mul(64))
        .saturating_add(status.pending.len().saturating_mul(64))
        .saturating_add(status.too_large.len().saturating_mul(64))
        .saturating_add(status.rescues.len().saturating_mul(96))
        .saturating_add(status.portability.len().saturating_mul(64))
        .saturating_add(status.warnings.len().saturating_mul(64));
    json::success_stream("status", estimated, |w| write_status_data(w, status))
}

pub(super) fn write_status_data<S: JsonSink>(w: &mut JsonWriter<S>, status: &StatusReport) {
    w.object(|obj| {
        obj.field_str("working_copy", &status.working_copy);
        obj.field_str("working_copy_prefix", &status.working_copy_prefix);
        obj.field_opt_str("parent", status.parent.as_deref());
        obj.field_opt_str("parent_prefix", status.parent_prefix.as_deref());
        obj.field_array("changes", |arr| {
            for change in &status.changes {
                arr.object(|item| write_path_change(item, change));
            }
        });
        obj.field_array("conflicts", |arr| {
            for item in &status.conflicts {
                let path = escape_cow(&item.path);
                arr.object(|c| {
                    c.field_str("path", &path);
                    c.field_str("kind", item.kind);
                    c.field_opt_str("origin", item.origin);
                    c.field_str("current", item.current_kind);
                    c.field_str("base", item.base_kind);
                    c.field_str("other", item.other_kind);
                });
            }
        });
        obj.field_array("unmaterialized_paths", |arr| {
            for item in &status.unmaterialized {
                let path = escape_cow(&item.path);
                let reason = escape_cow(&item.reason);
                arr.object(|u| {
                    u.field_str("path", &path);
                    u.field_str("reason", &reason);
                });
            }
        });
        obj.field_array("pending_paths", |arr| {
            for item in &status.pending {
                let path = escape_cow(&item.path);
                let reason = escape_cow(&item.reason);
                arr.object(|p| {
                    p.field_str("path", &path);
                    p.field_str("reason", &reason);
                });
            }
        });
        obj.field_array("too_large", |arr| {
            for item in &status.too_large {
                let path = escape_cow(&item.path);
                arr.object(|t| {
                    t.field_str("path", &path);
                    t.field_u64("bytes", item.bytes);
                });
            }
        });
        obj.field_array("rescues", |arr| {
            for item in &status.rescues {
                arr.object(|r| {
                    r.field_str("change_id", &item.change_id);
                    r.field_str("change_id_prefix", &item.change_id_prefix);
                    r.field_u64("files_count", item.files_count);
                    r.field_str("summary", &item.summary);
                });
            }
        });
        obj.field_array("portability_warnings", |arr| {
            for item in &status.portability {
                let path = escape_cow(&item.path);
                arr.object(|p| {
                    p.field_str("path", &path);
                    p.field_str("reason", item.reason);
                });
            }
        });
        match &status.git {
            Some((observation, view)) => {
                obj.field_object("git", |g| write_git_observation(g, observation, view));
            }
            None => obj.field_null("git"),
        }
        obj.field_array("warnings", |arr| {
            for warning in &status.warnings {
                arr.str(warning);
            }
        });
    });
}

fn write_git_observation<S: JsonSink>(
    obj: &mut JsonObject<'_, S>,
    observation: &GitObservation,
    view: &View,
) {
    match observation {
        GitObservation::Unavailable(reason) => {
            obj.field_str("status", "unavailable");
            obj.field_str("reason", reason);
        }
        GitObservation::OwnershipRefused(message) => {
            let escaped = escape_cow(message.trim().as_bytes());
            obj.field_str("status", "ownership_refused");
            obj.field_str("message", &escaped);
        }
        GitObservation::Active {
            state,
            operation,
            sparse,
            pending_index,
            ..
        } => {
            obj.field_str("status", "active");
            obj.field_object("head", |head| match &state.head {
                HeadState::Attached(name) => {
                    let branch = name
                        .strip_prefix(b"refs/heads/")
                        .map_or(name.as_slice(), |branch| branch);
                    let branch_esc = escape_cow(branch);
                    let oid = state.refs.get(name);
                    let oid_hex = oid.map(|id| hex::encode(id.bytes()));
                    let oid_pref = oid.map(git_prefix);
                    head.field_str("state", "attached");
                    head.field_str("branch", &branch_esc);
                    head.field_opt_str("oid", oid_hex.as_deref());
                    head.field_opt_str("oid_prefix", oid_pref.as_deref());
                }
                HeadState::Detached(id) => {
                    let oid_hex = hex::encode(id.bytes());
                    let oid_pref = git_prefix(id);
                    head.field_str("state", "detached");
                    head.field_null("branch");
                    head.field_str("oid", &oid_hex);
                    head.field_str("oid_prefix", &oid_pref);
                }
                HeadState::Unborn(name) => {
                    let branch = name
                        .strip_prefix(b"refs/heads/")
                        .map_or(name.as_slice(), |branch| branch);
                    let branch_esc = escape_cow(branch);
                    head.field_str("state", "unborn");
                    head.field_str("branch", &branch_esc);
                    head.field_null("oid");
                    head.field_null("oid_prefix");
                }
            });
            obj.field_array("parked_branches", |arr| {
                for (name, revision) in view
                    .branches()
                    .iter()
                    .filter(|(name, _)| name.starts_with(b"parked:"))
                {
                    let name_esc = escape_cow(name);
                    let git_ref = parked_git_ref(name);
                    let git_ref_esc = git_ref.as_deref().map(escape_cow);
                    let git_oid = git_ref.as_ref().and_then(|refname| state.refs.get(refname));
                    let git_oid_hex = git_oid.map(|id| hex::encode(id.bytes()));
                    let git_oid_pref = git_oid.map(git_prefix);
                    let rev_full = revision_full(revision);
                    let rev_pref = revision_prefix(revision);
                    arr.object(|pb| {
                        pb.field_str("name", &name_esc);
                        pb.field_opt_str("git_ref", git_ref_esc.as_deref());
                        pb.field_opt_str("git_oid", git_oid_hex.as_deref());
                        pb.field_opt_str("git_oid_prefix", git_oid_pref.as_deref());
                        pb.field_str("revision", &rev_full);
                        pb.field_str("revision_prefix", &rev_pref);
                    });
                }
            });
            obj.field_bool("pending_index", *pending_index);
            obj.field_opt_str("operation", *operation);
            obj.field_array("sparse_paths", |arr| {
                for path in sparse {
                    let path_esc = escape_cow(path);
                    arr.str(&path_esc);
                }
            });
        }
    }
}

fn write_path_change<S: JsonSink>(obj: &mut JsonObject<'_, S>, change: &PathChange) {
    let path = escape_cow(&change.path);
    obj.field_str("path", &path);
    match change.kind {
        PathChangeKind::Added => {
            obj.field_str("kind", "added");
        }
        PathChangeKind::Modified { line_endings } => {
            let le = match line_endings {
                LineEndings::No => "none",
                LineEndings::Only => "only",
                LineEndings::GitIgnoresOnly => "git_ignores_only",
            };
            obj.field_str("kind", "modified");
            obj.field_str("line_endings", le);
        }
        PathChangeKind::Deleted => {
            obj.field_str("kind", "deleted");
        }
        PathChangeKind::KindChanged { from, to } => {
            obj.field_str("kind", "kind_changed");
            obj.field_str("from", kind_name(from));
            obj.field_str("to", kind_name(to));
        }
    }
}
