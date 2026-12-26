//! Shared formatting, output, delegation-reading, and revset-context helpers
//! used across command-domain crates without depending on `pqvcs-cli-inspect`.

use std::collections::HashMap;
use std::fs::File;
use std::io::{self, Read};
use std::path::PathBuf;

use pqvcs_kernel::crypto::keys::{default_composite_algorithm, KeyId, Profile, SigAlgorithm};
use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::git::{parse_commit_body, GitCommitRecord, GitSyncRecord, Origin};
use pqvcs_kernel::hash::ObjectId;
use pqvcs_kernel::record::{op_type, DelegationRecord, LocalOperationRecord, StoredRecord};
use pqvcs_kernel::store::ObjectStore;
use pqvcs_kernel::KernelError;
use pqvcs_keystore::{device_entry_name, KeyStore, KeyStoreError};

use crate::commands::RunContext;
use crate::display::utf8_or_escape;
use crate::error::CliError;
use crate::keys::delegation_path;
use crate::ops::{IndexedOp, OpIndex};
use crate::repo::Repo;
use crate::revset::RevsetContext;
use crate::term::{
    format_utc_time, CHANGE_PREFIX as TERM_CHANGE, HEX_PREFIX as TERM_HEX, RUN_PREFIX as TERM_RUN,
};
use crate::trust::TrustStore;

/// Hex digits of a Revision, Op_ID, Git commit, or Key_ID prefix.
pub const HEX_PREFIX: usize = TERM_HEX;
/// Letters of a Change_ID prefix.
pub const CHANGE_PREFIX: usize = TERM_CHANGE;
/// Hex digits of a Run_ID prefix.
pub const RUN_PREFIX: usize = TERM_RUN;

const MAX_DELEGATION_FILE_LEN: u64 = 64 * 1024;

/// What an Operation type is called in listings.
pub fn type_name(t: u64) -> String {
    match t {
        op_type::INIT => "init",
        op_type::SNAPSHOT => "snapshot",
        op_type::SAVE => "save",
        op_type::UNDO => "undo",
        op_type::RESTORE => "restore",
        op_type::RUN_START => "run start",
        op_type::RUN_END => "run end",
        op_type::UNDO_RUN => "undo run",
        op_type::RESCUE => "rescue",
        op_type::RUN_CLOSED => "run closed",
        op_type::GIT_IMPORT => "git import",
        op_type::GIT_EXPORT => "git export",
        op_type::REBASE => "rebase",
        op_type::MERGE => "merge",
        op_type::DUPLICATE => "duplicate",
        op_type::TAG => "tag",
        op_type::OP_RESTORE => "op restore",
        op_type::UNDO_SELECTIVE => "undo selective",
        op_type::WORKSPACE => "workspace",
        op_type::BRANCH => "branch",
        op_type::SWITCH => "switch",
        op_type::STASH_PUSH => "stash push",
        op_type::STASH_POP => "stash pop",
        op_type::STASH_DROP => "stash drop",
        op_type::CHECKPOINT => "checkpoint",
        other => return format!("type {other}"),
    }
    .to_owned()
}

/// The first `n` characters of `s`, all of it when it is shorter. `s` is
/// ASCII (hex or Change_ID letters).
pub fn prefix(s: &str, n: usize) -> &str {
    s.get(..n).unwrap_or(s)
}

/// `bytes` as lowercase hex, cut to `n` digits.
pub fn hex_prefix(bytes: &[u8], n: usize) -> String {
    prefix(&hex::encode(bytes), n).to_owned()
}

/// The Device_Key entry's algorithm for `profile` in this build (as
/// `current_signer` picks it).
pub fn device_algorithm(profile: Profile) -> SigAlgorithm {
    match profile {
        Profile::Default => default_composite_algorithm(),
        Profile::Strict => SigAlgorithm::MlDsa87,
    }
}

/// This computer's Device_Key for `repo`, if it has one: its Key_ID and
/// algorithm, with the key store it came from. Never creates a key.
pub fn device_key(
    repo: &Repo,
    store: &KeyStore,
) -> Result<Option<(KeyId, SigAlgorithm)>, KeyStoreError> {
    let entry = device_entry_name(device_algorithm(repo.config().profile));
    Ok(store
        .load(entry)?
        .map(|secret| (secret.key_id(), secret.alg())))
}

/// The Device_Key's Key_ID for labels, or `None` with a warning when the key
/// can't be read: a log is still worth showing without "you".
pub fn warn_unreadable_key(repo: &Repo, ctx: &RunContext) -> Option<KeyId> {
    let found = crate::keys::device_key_store().and_then(|store| device_key(repo, &store));
    match found {
        Ok(key) => key.map(|(id, _)| id),
        Err(e) => {
            ctx.write_stderr_line(&format!(
                "ord: warning: can't read the device key, so no signer is shown as you: {e}"
            ));
            None
        }
    }
}

/// Writes `text` directly to standard output. A closed pipe (`ord log | head`)
/// ends the output quietly.
pub fn print(text: &str, ctx: &RunContext) -> Result<(), CliError> {
    ctx.print_stdout(text)
}

/// Writes `text` through a pager when enabled by `ctx.presentation()`, falling
/// back cleanly to direct standard output.
pub fn print_paged(text: &str, ctx: &RunContext) -> Result<(), CliError> {
    ctx.print_paged(text)
}

/// Wraps an `io::Error` with its associated path in [`CliError::Io`].
pub fn io_err(path: PathBuf, source: io::Error) -> CliError {
    CliError::Io { path, source }
}

/// The decoded [`DelegationRecord`] in `.ord/runs/<run>/delegation`, only if
/// its Entry_ID is `named`, the Delegation the Operation says it ran under.
pub fn read_delegation_record(repo: &Repo, run: &[u8], named: &[u8]) -> Option<DelegationRecord> {
    let run: [u8; 16] = run.try_into().ok()?;
    let mut bytes = Vec::new();
    File::open(delegation_path(repo, &run))
        .ok()?
        .take(MAX_DELEGATION_FILE_LEN.saturating_add(1))
        .read_to_end(&mut bytes)
        .ok()?;
    if u64::try_from(bytes.len()).ok()? > MAX_DELEGATION_FILE_LEN {
        return None;
    }
    let signed = StoredRecord::decode(&bytes)
        .ok()?
        .to_signed::<DelegationRecord>()
        .ok()?;
    if signed.entry_id(repo.config().hash) != named {
        return None;
    }
    signed.decode_record().ok()
}

/// The workload ID in `.ord/runs/<run>/delegation`, only if its Entry_ID is
/// `named`, the Delegation the Operation says it ran under.
pub fn read_workload(repo: &Repo, run: &[u8], named: &[u8]) -> Option<Vec<u8>> {
    Some(read_delegation_record(repo, run, named)?.workload)
}

/// A time in milliseconds since the Unix epoch as `YYYY-MM-DDTHH:MM:SSZ`
/// (UTC), or `ms:<n>` when it is past the year 9999.
pub fn format_time(ms: u64) -> String {
    format_utc_time(ms)
}

/// Maximum width of the `+/-` bar in `--stat` output.
const MAX_STAT_BAR_WIDTH: usize = 20;

/// Formats a proportional `+/-` bar for diff `--stat` output.
pub fn format_stat_bar(insertions: usize, deletions: usize, style: crate::term::Style) -> String {
    let total = insertions.saturating_add(deletions);
    if total == 0 {
        return String::new();
    }
    let (plus_count, minus_count) = if total <= MAX_STAT_BAR_WIDTH {
        (insertions, deletions)
    } else {
        let mut plus = insertions
            .saturating_mul(MAX_STAT_BAR_WIDTH)
            .checked_div(total)
            .unwrap_or(0);
        let mut minus = deletions
            .saturating_mul(MAX_STAT_BAR_WIDTH)
            .checked_div(total)
            .unwrap_or(0);
        if insertions > 0 && plus == 0 {
            plus = 1;
            minus = minus.saturating_sub(1);
        }
        if deletions > 0 && minus == 0 {
            minus = 1;
            plus = plus.saturating_sub(1);
        }
        (plus, minus)
    };
    let mut bar = String::new();
    if plus_count > 0 {
        bar.push_str(&style.added(&"+".repeat(plus_count)));
    }
    if minus_count > 0 {
        bar.push_str(&style.deleted(&"-".repeat(minus_count)));
    }
    bar
}

/// Escapes a string for inclusion inside a Graphviz DOT double-quoted label.
pub fn escape_dot_label(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for ch in text.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            _ => out.push(ch),
        }
    }
    out
}

/// Escapes a string for inclusion inside a Mermaid double-quoted node label.
pub fn escape_mermaid_label(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for ch in text.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '"' => out.push_str("&quot;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '#' => out.push_str("&#35;"),
            '`' => out.push_str("&#96;"),
            '\n' => out.push_str("<br/>"),
            '\r' => {}
            _ => out.push(ch),
        }
    }
    out
}

#[derive(Debug)]
struct OpRecordDetails {
    delegation: Option<Vec<u8>>,
    outputs: Vec<ObjectId>,
}

/// Lightweight [`RevsetContext`] implementation for non-listing commands
/// (such as `integrate`) that need `author()`, `mine()`, or `agent()` revsets
/// without depending on `pqvcs-cli-inspect`'s full `Listing`.
#[derive(Debug)]
pub struct RepoRevsetContext<'a> {
    repo: &'a Repo,
    idx: &'a OpIndex,
    you: Option<KeyId>,
    trust: TrustStore,
    details: HashMap<usize, OpRecordDetails>,
    workloads: HashMap<Vec<u8>, Option<Vec<u8>>>,
    git_sync_records: HashMap<ObjectId, GitSyncRecord>,
    observed_authors: HashMap<ObjectId, Option<Vec<u8>>>,
}

impl<'a> RepoRevsetContext<'a> {
    /// Opens a lightweight revset evaluation context for `repo` and `idx`.
    pub fn open(
        repo: &'a Repo,
        idx: &'a OpIndex,
        find_you: impl FnOnce(&Repo) -> Option<KeyId>,
    ) -> Result<Self, CliError> {
        Ok(Self {
            repo,
            idx,
            you: find_you(repo),
            trust: TrustStore::load_merged_or_warn(repo),
            details: HashMap::new(),
            workloads: HashMap::new(),
            git_sync_records: HashMap::new(),
            observed_authors: HashMap::new(),
        })
    }

    fn record_details(&mut self, position: usize) -> Result<&OpRecordDetails, CliError> {
        if !self.details.contains_key(&position) {
            let corrupt = || KernelError::Corrupt {
                index: u64::try_from(position).unwrap_or(u64::MAX),
            };
            let stored = self.idx.record(position)?;
            let record = stored
                .to_signed::<LocalOperationRecord>()
                .and_then(|signed| signed.decode_record())
                .map_err(|_| corrupt())?;
            self.details.insert(
                position,
                OpRecordDetails {
                    delegation: record.delegation,
                    outputs: record.outputs,
                },
            );
        }
        self.details.get(&position).ok_or_else(|| {
            KernelError::Corrupt {
                index: u64::try_from(position).unwrap_or(u64::MAX),
            }
            .into()
        })
    }

    fn workload(&mut self, op: &IndexedOp, run: &[u8]) -> Option<Vec<u8>> {
        if let Some(cached) = self.workloads.get(run) {
            return cached.clone();
        }
        let delegation = self
            .record_details(op.position)
            .ok()
            .and_then(|d| d.delegation.clone())?;
        let found = read_workload(self.repo, run, &delegation);
        self.workloads.insert(run.to_vec(), found.clone());
        found
    }

    fn signer(&mut self, op: &IndexedOp) -> String {
        if let Some(run) = op.run.clone() {
            let run_prefix = hex_prefix(&run, RUN_PREFIX);
            return match self.workload(op, &run) {
                Some(workload) => {
                    format!("agent {run_prefix} {}", crate::display::escape(&workload))
                }
                None => format!("agent {run_prefix} (workload unknown)"),
            };
        }
        let key = hex_prefix(op.signer.as_bytes(), HEX_PREFIX);
        let is_you = self.you.as_ref() == Some(&op.signer);
        if let Some(label) = self.trust.label(&op.signer) {
            let escaped = crate::display::escape(label.as_bytes());
            if is_you {
                format!("you ({escaped}) {key}")
            } else {
                format!("{escaped} {key}")
            }
        } else if is_you {
            format!("you {key}")
        } else {
            format!("other device {key}")
        }
    }

    fn revision_signer(&mut self, id: &ObjectId) -> String {
        match self.idx.creator(id) {
            Some(op) => self.signer(op),
            None => "unknown".to_owned(),
        }
    }

    fn observed_author(&mut self, id: &ObjectId) -> Result<Option<Vec<u8>>, CliError> {
        if let Some(cached) = self.observed_authors.get(id) {
            return Ok(cached.clone());
        }
        let Some(op) = self.idx.creator(id) else {
            self.observed_authors.insert(id.clone(), None);
            return Ok(None);
        };
        if op.op_type != op_type::GIT_IMPORT {
            self.observed_authors.insert(id.clone(), None);
            return Ok(None);
        }
        let sync_id = self
            .record_details(op.position)?
            .outputs
            .get(1)
            .cloned()
            .ok_or(CliError::GitData(
                "git sync operation has no Git_Sync_Record output",
            ))?;
        if !self.git_sync_records.contains_key(&sync_id) {
            let bytes = self.repo.store().get(&sync_id)?;
            let sync = GitSyncRecord::decode(&bytes).map_err(KernelError::from)?;
            self.git_sync_records.insert(sync_id.clone(), sync);
        }
        let (sync_format, commit_id) = {
            let sync = self
                .git_sync_records
                .get(&sync_id)
                .ok_or(CliError::GitData("git sync record not loaded"))?;
            if sync.revisions.len() != sync.commits.len() {
                return Err(CliError::GitData(
                    "git import sync record revisions do not match its commits in order",
                ));
            }
            let Some(pos) = sync.revisions.iter().position(|rev| rev == id) else {
                self.observed_authors.insert(id.clone(), None);
                return Ok(None);
            };
            let commit_id = sync.commits.get(pos).cloned().ok_or(CliError::GitData(
                "git import sync record revisions do not match its commits in order",
            ))?;
            (sync.format, commit_id)
        };
        let commit_bytes = self.repo.store().get(&commit_id)?;
        let commit = GitCommitRecord::decode(&commit_bytes).map_err(KernelError::from)?;
        if &commit.revision != id {
            return Err(CliError::GitData(
                "git import sync record revisions do not match its commits in order",
            ));
        }
        let author = if commit.origin == Origin::Observed {
            let parsed = parse_commit_body(sync_format, &commit.body).map_err(KernelError::from)?;
            Some(parsed.author.to_vec())
        } else {
            None
        };
        self.observed_authors.insert(id.clone(), author.clone());
        Ok(author)
    }
}

impl RevsetContext for RepoRevsetContext<'_> {
    fn author_fields(&mut self, id: &ObjectId) -> Result<Vec<String>, CliError> {
        let signer = self.revision_signer(id);
        let mut fields = vec![signer];
        if let Some(author) = self.observed_author(id)? {
            fields.push(utf8_or_escape(&author).into_owned());
        }
        Ok(fields)
    }

    fn is_mine(&mut self, id: &ObjectId) -> Result<bool, CliError> {
        let Some(op) = self.idx.creator(id) else {
            return Ok(false);
        };
        Ok(op.run.is_none() && self.you.as_ref() == Some(&op.signer))
    }

    fn agent_fields(&mut self, id: &ObjectId) -> Result<Option<Vec<String>>, CliError> {
        let Some(op) = self.idx.creator(id) else {
            return Ok(None);
        };
        let Some(run) = op.run.clone() else {
            return Ok(None);
        };
        let mut fields = vec![hex::encode(&run), self.signer(op)];
        if let Some(workload) = self.workload(op, &run) {
            fields.push(utf8_or_escape(&workload).into_owned());
        }
        Ok(Some(fields))
    }
}
