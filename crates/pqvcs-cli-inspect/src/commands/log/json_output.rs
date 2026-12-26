//! JSON rendering helpers for `ord log --json` (`pqvcs/log/v1`).

use std::collections::{HashMap, HashSet};

use pqvcs_kernel::chunk::read_file;
use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::hash::ObjectId;
use pqvcs_kernel::history::{Change, EntryKind, View};
use pqvcs_kernel::store::{FsStore, ObjectStore};
use pqvcs_kernel::KernelError;

use crate::commands::file_diff;
use crate::display::escape;
use crate::error::CliError;
use crate::json;
use crate::repo::Repo;
use crate::wc::merge::split_lines;
use crate::wc::state::Entry;
use crate::wc::tree::{EmptyDirs, TreeCache};

use super::{
    collect_conflicts, format_time, normalize_op_type, type_name, ChangeStatus, Listing, OpsQuery,
    RevisionQuery, LOG_JSON_SCHEMA, MAX_STAT_BLOB_BYTES,
};

impl<'a> Listing<'a, FsStore> {
    /// Emits filtered operations as an `ordinality.cli.v1` JSON envelope
    /// with payload schema `pqvcs/log/v1` (`mode: "operations"`).
    pub(super) fn operations_json(&mut self, query: &OpsQuery<'_>) -> Result<String, CliError> {
        let want_op_type = query.op_type.map(normalize_op_type);
        let author_needle = query.author.map(str::to_lowercase);
        let mut matched: Vec<usize> = Vec::new();
        for op in self.idx.ops().iter().rev() {
            if matched.len() >= query.limit {
                break;
            }
            let op_type_label = type_name(op.op_type);
            if let Some(ref want) = want_op_type
                && normalize_op_type(&op_type_label) != *want
            {
                continue;
            }
            let time = self.time(op);
            if let Some(since) = query.since_ms
                && time < since
            {
                continue;
            }
            if let Some(until) = query.until_ms
                && time > until
            {
                continue;
            }
            let signer = self.signer(op);
            if let Some(ref needle) = author_needle {
                let signer_matches = signer.to_lowercase().contains(needle);
                let run_matches = op
                    .run
                    .as_ref()
                    .is_some_and(|run| hex::encode(run).contains(needle));
                if !signer_matches && !run_matches {
                    continue;
                }
            }
            matched.push(op.position);
        }
        if query.reverse {
            matched.reverse();
        }
        let capacity = 160usize.saturating_add(matched.len().saturating_mul(512));
        json::try_success_stream("log", capacity, |w| {
            w.object(|data| -> Result<(), CliError> {
                data.field_str("schema", LOG_JSON_SCHEMA);
                data.field_str("mode", "operations");
                data.field_array("operations", |arr| -> Result<(), CliError> {
                    for pos in matched {
                        let Some(op) = self.idx.ops().get(pos) else {
                            continue;
                        };
                        arr.object(|item| {
                            crate::commands::op::write_op_metadata_fields(item, self, op)
                        })?;
                    }
                    Ok(())
                })
            })
        })
    }
}

impl<'a, S: ObjectStore> Listing<'a, S> {
    pub(super) fn render_revisions_json(
        &mut self,
        ordered: &[ObjectId],
        effective_parents: &HashMap<ObjectId, Vec<ObjectId>>,
        changes: &mut HashMap<ObjectId, Change>,
        view: Option<&View>,
        query: &RevisionQuery<'_>,
    ) -> Result<String, CliError> {
        let mut tree_cache = TreeCache::new(self.store);
        let conflict_by_rev = collect_conflicts(&mut tree_cache, ordered, changes);
        let working_copy = view.map(|v| &v.working_copy);
        let mut branch_map: HashMap<ObjectId, Vec<String>> = HashMap::new();
        let mut remote_map: HashMap<ObjectId, Vec<String>> = HashMap::new();
        let mut tag_map: HashMap<ObjectId, Vec<String>> = HashMap::new();
        if let Some(view) = view {
            for (name, rev) in view.branches() {
                branch_map
                    .entry(rev.clone())
                    .or_default()
                    .push(escape(name));
            }
            for (name, rev) in view.tags() {
                tag_map.entry(rev.clone()).or_default().push(escape(name));
            }
        }
        for (name, rev) in self.ensure_git_mapping()?.remote_branches() {
            remote_map.entry(rev).or_default().push(escape(&name));
        }

        let want_files = query.stat || query.name_status;
        let mut file_summaries: HashMap<ObjectId, RevisionFileSummary> = HashMap::new();
        if want_files {
            for id in ordered {
                let Some(change) = changes.get(id).cloned() else {
                    continue;
                };
                let summary = revision_file_summary(
                    self.repo,
                    &change,
                    changes,
                    &mut tree_cache,
                    query.stat,
                )?;
                file_summaries.insert(id.clone(), summary);
            }
        }

        let displayed_set: HashSet<&ObjectId> = ordered.iter().collect();
        let capacity = 160usize.saturating_add(ordered.len().saturating_mul(512));
        json::try_success_stream("log", capacity, |w| {
            w.object(|data| -> Result<(), CliError> {
                data.field_str("schema", LOG_JSON_SCHEMA);
                data.field_str("mode", "revisions");
                data.field_array("revisions", |arr| -> Result<(), CliError> {
                    for id in ordered {
                        let Some(change) = changes.get(id) else {
                            continue;
                        };
                        let (time, signer, raw_tag) = self.revision_origin(id, change)?;
                        let tag_clean = raw_tag.trim().trim_matches(['[', ']']);
                        let creator = self.idx.creator(id)?;
                        let signer_key_id = creator.map(|op| hex::encode(op.signer.as_bytes()));
                        let agent_run = creator.and_then(|op| op.run.as_deref()).map(hex::encode);
                        let is_wc = working_copy == Some(id);
                        let has_conflict = conflict_by_rev.get(id).copied().unwrap_or(false);
                        let branches = branch_map.get(id).map_or(&[][..], Vec::as_slice);
                        let remotes = remote_map.get(id).map_or(&[][..], Vec::as_slice);
                        let tags = tag_map.get(id).map_or(&[][..], Vec::as_slice);
                        let eff_parents = effective_parents.get(id).map_or(&[][..], Vec::as_slice);
                        let file_summary = file_summaries.get(id);

                        arr.object(|item| {
                            item.field_str("change_id", &change.id.render());
                            item.field_str("revision", &id.render());
                            item.field_array("parents", |ps| {
                                for parent in &change.parents {
                                    ps.str(&parent.render());
                                }
                            });
                            item.field_array("effective_parents", |ps| {
                                for parent in eff_parents {
                                    if displayed_set.contains(parent) {
                                        ps.str(&parent.render());
                                    }
                                }
                            });
                            item.field_u64("time", time);
                            item.field_str("timestamp", &format_time(time));
                            item.field_str("signer", &signer);
                            item.field_opt_str("signer_key_id", signer_key_id.as_deref());
                            item.field_opt_str("agent_run", agent_run.as_deref());
                            item.field_opt_str("tag", (!tag_clean.is_empty()).then_some(tag_clean));
                            item.field_str("description", &escape(&change.description));
                            item.field_bool("working_copy", is_wc);
                            item.field_bool("has_conflict", has_conflict);
                            item.field_array("branches", |bs| {
                                for b in branches {
                                    bs.str(b);
                                }
                            });
                            item.field_array("remotes", |rs| {
                                for r in remotes {
                                    rs.str(r);
                                }
                            });
                            item.field_array("tags", |ts| {
                                for t in tags {
                                    ts.str(t);
                                }
                            });
                            if let Some(summary) = file_summary {
                                item.field_array("files", |fs| {
                                    for f in &summary.files {
                                        fs.object(|fo| {
                                            fo.field_str("path", &f.path);
                                            fo.field_str("status", f.status.as_str());
                                            fo.field_str("code", &f.status.code().to_string());
                                            match f.counts {
                                                None => {
                                                    fo.field_null("binary");
                                                    fo.field_null("insertions");
                                                    fo.field_null("deletions");
                                                }
                                                Some(StatCounts::Binary) => {
                                                    fo.field_bool("binary", true);
                                                    fo.field_null("insertions");
                                                    fo.field_null("deletions");
                                                }
                                                Some(StatCounts::Text {
                                                    insertions,
                                                    deletions,
                                                }) => {
                                                    fo.field_bool("binary", false);
                                                    fo.field_u64(
                                                        "insertions",
                                                        u64::try_from(insertions)
                                                            .unwrap_or(u64::MAX),
                                                    );
                                                    fo.field_u64(
                                                        "deletions",
                                                        u64::try_from(deletions)
                                                            .unwrap_or(u64::MAX),
                                                    );
                                                }
                                            }
                                        });
                                    }
                                });
                                if let Some((ins, del)) = summary.stat_totals {
                                    item.field_object("stat", |st| {
                                        st.field_u64(
                                            "files_changed",
                                            u64::try_from(summary.files.len()).unwrap_or(u64::MAX),
                                        );
                                        st.field_u64(
                                            "insertions",
                                            u64::try_from(ins).unwrap_or(u64::MAX),
                                        );
                                        st.field_u64(
                                            "deletions",
                                            u64::try_from(del).unwrap_or(u64::MAX),
                                        );
                                    });
                                } else {
                                    item.field_null("stat");
                                }
                            } else {
                                item.field_null("files");
                                item.field_null("stat");
                            }
                        });
                    }
                    Ok(())
                })
            })
        })
    }
}

pub(super) fn empty_revisions_json() -> String {
    json::success_stream("log", 128, |w| {
        w.object(|data| {
            data.field_str("schema", LOG_JSON_SCHEMA);
            data.field_str("mode", "revisions");
            data.field_array("revisions", |_| {});
        });
    })
}

struct RevisionFileEntry {
    path: String,
    status: ChangeStatus,
    counts: Option<StatCounts>,
}

struct RevisionFileSummary {
    files: Vec<RevisionFileEntry>,
    stat_totals: Option<(usize, usize)>,
}

pub(super) enum StatCounts {
    Text { insertions: usize, deletions: usize },
    Binary,
}

fn revision_file_summary(
    repo: &Repo,
    change: &Change,
    changes: &mut HashMap<ObjectId, Change>,
    tree_cache: &mut TreeCache<'_>,
    include_stat: bool,
) -> Result<RevisionFileSummary, CliError> {
    let diff = if let Some(parent_id) = change.parents.first() {
        let parent_tree = if let Some(parent) = changes.get(parent_id) {
            parent.tree.clone()
        } else {
            let bytes = repo.store().get(parent_id)?;
            let parent = Change::decode(&bytes).map_err(KernelError::from)?;
            let tree = parent.tree.clone();
            changes.insert(parent_id.clone(), parent);
            tree
        };
        if parent_tree == change.tree {
            return Ok(RevisionFileSummary {
                files: Vec::new(),
                stat_totals: include_stat.then_some((0, 0)),
            });
        }
        tree_cache.diff_trees_with(&parent_tree, &change.tree, EmptyDirs::Omit)?
    } else {
        tree_cache.diff_from_empty_with(&change.tree, EmptyDirs::Omit)?
    };

    let mut files = Vec::new();
    let mut total_ins = 0usize;
    let mut total_del = 0usize;
    for (path, entry) in &diff {
        let b = entry.old.as_ref();
        let a = entry.new.as_ref();
        if b == a {
            continue;
        }
        let status = match (b, a) {
            (None, Some(entry)) if entry.kind == EntryKind::Conflict => ChangeStatus::Conflicted,
            (None, Some(_)) => ChangeStatus::Added,
            (Some(_), None) => ChangeStatus::Deleted,
            (Some(_), Some(entry)) if entry.kind == EntryKind::Conflict => ChangeStatus::Conflicted,
            (Some(_), Some(_)) => ChangeStatus::Modified,
            (None, None) => continue,
        };
        let counts = if include_stat {
            let c = compute_stat_counts(repo, b, a)?;
            if let StatCounts::Text {
                insertions,
                deletions,
            } = c
            {
                total_ins = total_ins.saturating_add(insertions);
                total_del = total_del.saturating_add(deletions);
            }
            Some(c)
        } else {
            None
        };
        files.push(RevisionFileEntry {
            path: escape(path),
            status,
            counts,
        });
    }
    Ok(RevisionFileSummary {
        files,
        stat_totals: include_stat.then_some((total_ins, total_del)),
    })
}

fn read_text_blob(repo: &Repo, entry: Option<&Entry>) -> Result<Option<Vec<u8>>, CliError> {
    let Some(entry) = entry else {
        return Ok(Some(Vec::new()));
    };
    if !matches!(entry.kind, EntryKind::File | EntryKind::Executable) {
        return Ok(None);
    }
    let bytes = read_file(repo.store(), &entry.target)?;
    if bytes.len() > MAX_STAT_BLOB_BYTES
        || bytes.contains(&0)
        || std::str::from_utf8(&bytes).is_err()
    {
        return Ok(None);
    }
    Ok(Some(bytes))
}

pub(super) fn compute_stat_counts(
    repo: &Repo,
    before: Option<&Entry>,
    after: Option<&Entry>,
) -> Result<StatCounts, CliError> {
    let Some(old_bytes) = read_text_blob(repo, before)? else {
        return Ok(StatCounts::Binary);
    };
    let Some(new_bytes) = read_text_blob(repo, after)? else {
        return Ok(StatCounts::Binary);
    };
    let old_refs = split_lines(&old_bytes);
    let new_refs = split_lines(&new_bytes);
    let matched = file_diff::match_lines(&old_refs, &new_refs).len();
    let deletions = old_refs.len().saturating_sub(matched);
    let insertions = new_refs.len().saturating_sub(matched);
    Ok(StatCounts::Text {
        insertions,
        deletions,
    })
}
