//! M3 Git bridge verification checks (`Verify::check_bridge`).

use std::collections::{HashMap, HashSet};

use pqvcs_kernel::git::GitId;
use pqvcs_kernel::hash::ObjectId;
use pqvcs_kernel::record::op_type;

use super::walk::Walk;
use super::{Op, Verify};
use crate::error::CliError;
use crate::git::colocate;
use crate::git::mapping::Mapping;
use crate::git::validate;

impl Verify<'_> {
    /// The M3 bridge checks (Requirement 15). The mapping is replayed in
    /// Operation_Log order, with each sync record's commits parents first, so
    /// a commit is checked against exactly the mappings held when it was added.
    pub(super) fn check_bridge(&mut self, ops: &[Op], walk: &Walk) -> Result<(), CliError> {
        let mut expected_format = match colocate::read_config(self.repo) {
            Ok(Some(bridge)) => Some(bridge.object_format),
            Ok(None) => None,
            Err(CliError::GitData(msg)) => {
                self.fail(0, format!("bridge config is invalid: {msg}"));
                return Ok(());
            }
            Err(err) => return Err(err),
        };
        let mut mapping = Mapping::empty();
        let mut claims: HashMap<GitId, ObjectId> = HashMap::new();
        let mut reachable_commits: HashMap<usize, Vec<&ObjectId>> = HashMap::new();
        for (position, commit_id) in &walk.git_commits {
            reachable_commits
                .entry(*position)
                .or_default()
                .push(commit_id);
        }
        let mut reachable_links: HashMap<usize, Vec<&ObjectId>> = HashMap::new();
        for (position, link_id) in &walk.git_links {
            reachable_links.entry(*position).or_default().push(link_id);
        }
        for (k, op) in ops.iter().enumerate().take(self.limit(ops.len())) {
            let mut in_sync: HashSet<&ObjectId> = HashSet::new();
            let sync_entries: Vec<(u64, &ObjectId)> = if op.rec.operation_type
                == op_type::CHECKPOINT
                && let Some(cp_id) = op.rec.outputs.get(1)
                && let Some(cp) = walk.checkpoints.get(cp_id)
            {
                cp.git_sync_entries.iter().map(|(t, id)| (*t, id)).collect()
            } else if matches!(
                op.rec.operation_type,
                op_type::GIT_IMPORT | op_type::GIT_EXPORT
            ) && let Some(sync_id) = op.rec.outputs.get(1)
            {
                vec![(op.rec.operation_type, sync_id)]
            } else {
                Vec::new()
            };
            for (sync_op_type, sync_id) in sync_entries {
                let Some(sync) = walk.git_syncs.get(sync_id) else {
                    self.fail(k, format!("missing object {}", sync_id.render()));
                    return Ok(());
                };
                if let Err(violation) = validate::check_object_format(
                    &mut expected_format,
                    sync.format,
                    format!("git sync record {}", sync_id.render()),
                ) {
                    self.fail(k, violation.to_string());
                    return Ok(());
                }
                let mut sync_git_ids = HashSet::with_capacity(sync.commits.len());
                let mut decoded_commits = Vec::with_capacity(sync.commits.len());
                for commit_id in &sync.commits {
                    let Some(commit) = walk.git_commit_records.get(commit_id) else {
                        self.fail(k, format!("missing object {}", commit_id.render()));
                        return Ok(());
                    };
                    sync_git_ids.insert(commit.id.clone());
                    in_sync.insert(commit_id);
                    decoded_commits.push(commit.clone());
                }
                if let Err(violation) =
                    validate::validate_sync_revisions(sync_op_type, sync, &decoded_commits)
                {
                    self.fail(k, violation.to_string());
                    return Ok(());
                }
                let expected_origin = validate::expected_origin(sync_op_type);
                for (commit_id, commit) in sync.commits.iter().zip(&decoded_commits) {
                    let Some(change) = walk.changes.get(&commit.revision) else {
                        self.fail(k, format!("missing object {}", commit.revision.render()));
                        return Ok(());
                    };
                    if let Err(violation) = validate::validate_commit_record(
                        commit_id,
                        commit,
                        &mut expected_format,
                        expected_origin,
                        change,
                        &mapping,
                        Some(&claims),
                        Some(&sync_git_ids),
                    ) {
                        self.fail(k, violation.to_string());
                        return Ok(());
                    }
                    claims.insert(commit.id.clone(), commit.revision.clone());
                    mapping.add_commit(commit_id, commit);
                }
            }
            if let Some(extra) = reachable_commits.get(&k) {
                for commit_id in extra {
                    if in_sync.contains(commit_id) {
                        continue;
                    }
                    let Some(commit) = walk.git_commit_records.get(*commit_id) else {
                        self.fail(k, format!("missing object {}", commit_id.render()));
                        return Ok(());
                    };
                    let Some(change) = walk.changes.get(&commit.revision) else {
                        self.fail(k, format!("missing object {}", commit.revision.render()));
                        return Ok(());
                    };
                    if let Err(violation) = validate::validate_commit_record(
                        commit_id,
                        commit,
                        &mut expected_format,
                        None,
                        change,
                        &mapping,
                        Some(&claims),
                        None,
                    ) {
                        self.fail(k, violation.to_string());
                        return Ok(());
                    }
                    claims.insert(commit.id.clone(), commit.revision.clone());
                }
            }
            if let Some(links) = reachable_links.get(&k) {
                for link_id in links {
                    let Some(link) = walk.git_link_records.get(*link_id) else {
                        self.fail(k, format!("missing object {}", link_id.render()));
                        return Ok(());
                    };
                    if let Err(violation) =
                        validate::validate_git_link(link_id, link, &mut expected_format)
                    {
                        self.fail(k, violation.to_string());
                        return Ok(());
                    }
                }
            }
        }
        Ok(())
    }
}
