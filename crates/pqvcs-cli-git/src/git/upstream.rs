//! In-process upstream tracking ref resolution and bounded ahead/behind counting.

use std::cmp::Ordering;
use std::collections::{BinaryHeap, HashMap};
use std::ffi::OsStr;
use std::path::{Path, PathBuf};

use pqvcs_kernel::git::{parse_commit_body, GitId, GitObjectType, HeadState, ObjectFormat};
use pqvcs_kernel::regular_file::{read_bounded, BoundedFile};

use super::binary::Git;
use super::config::{GitConfig, RefStorage};
use super::index::replacement_refs_may_apply;
use super::objects::zlib::read_loose_zlib;
use super::refs::{self, GitState, MAX_PACKED_REFS_BYTES, MAX_REF_FILE_BYTES};
use super::MAX_GIT_CONFIG_BYTES;

/// Default maximum number of distinct loose commits visited by the in-process
/// ahead/behind walk before falling back to `git rev-list --left-right --count`.
#[doc(hidden)]
pub const DEFAULT_WALK_BUDGET: usize = 256;

/// Maximum symref indirections followed when resolving a loose upstream ref.
const MAX_SYMREF_DEPTH: usize = 8;

const FLAG_LEFT: u8 = 0b01;
const FLAG_RIGHT: u8 = 0b10;
const FLAG_BOTH: u8 = FLAG_LEFT | FLAG_RIGHT;

/// Upstream tracking status for the attached Git branch.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UpstreamStatus {
    /// Upstream ref name (with `refs/remotes/` or `refs/heads/` stripped when applicable).
    pub name: Vec<u8>,
    /// Commits reachable from the local branch but not upstream.
    pub ahead: u64,
    /// Commits reachable from upstream but not the local branch.
    pub behind: u64,
}

/// Outcome of resolving a branch's configured upstream ref from `.git/config`.
#[derive(Debug, Clone, PartialEq, Eq)]
#[doc(hidden)]
pub enum ConfigUpstream {
    /// No upstream tracking rule is configured for the attached branch.
    None,
    /// Canonical upstream ref name (e.g. `refs/remotes/origin/main`).
    Resolved(Vec<u8>),
    /// Unsupported or ambiguous config; caller must fall back to `git for-each-ref`.
    Fallback,
}

enum RefLookup {
    Found(GitId),
    NotFound,
    Fallback,
}

/// Computes ahead/behind commit counts for the attached local branch against
/// its configured Git upstream ref, returning `None` when no upstream is set
/// or the upstream ref does not exist locally yet.
pub fn observe_upstream(git: &Git, cfg: &GitConfig, state: &GitState) -> Option<UpstreamStatus> {
    let HeadState::Attached(local_ref) = &state.head else {
        return None;
    };
    let local_oid = state.refs.get(local_ref)?;
    let branch_name = local_ref.strip_prefix(b"refs/heads/")?;

    let upstream_ref = match resolve_upstream_from_repo_config(git, branch_name) {
        ConfigUpstream::None => return None,
        ConfigUpstream::Resolved(name) => name,
        ConfigUpstream::Fallback => resolve_upstream_via_git(git, local_ref)?,
    };

    let upstream_oid = match lookup_upstream_oid(git, cfg, state, &upstream_ref) {
        RefLookup::Found(oid) => oid,
        RefLookup::NotFound => return None,
        RefLookup::Fallback => {
            let resolved_ref = resolve_upstream_via_git(git, local_ref)?;
            state.refs.get(&resolved_ref)?.clone()
        }
    };

    let display_name = upstream_display_name(&upstream_ref);
    if local_oid == &upstream_oid {
        return Some(UpstreamStatus {
            name: display_name,
            ahead: 0,
            behind: 0,
        });
    }

    let (ahead, behind) =
        count_ahead_behind_loose(git, cfg, local_oid, &upstream_oid, DEFAULT_WALK_BUDGET)
            .or_else(|| count_ahead_behind_via_git(git, local_oid, &upstream_oid))?;

    Some(UpstreamStatus {
        name: display_name,
        ahead,
        behind,
    })
}

fn upstream_display_name(upstream_ref: &[u8]) -> Vec<u8> {
    upstream_ref
        .strip_prefix(b"refs/remotes/")
        .or_else(|| upstream_ref.strip_prefix(b"refs/heads/"))
        .unwrap_or(upstream_ref)
        .to_vec()
}

fn resolve_upstream_from_repo_config(git: &Git, branch_name: &[u8]) -> ConfigUpstream {
    let config_path = git.common_dir().join("config");
    match read_bounded(&config_path, MAX_GIT_CONFIG_BYTES) {
        Ok(BoundedFile::Bytes(bytes)) => resolve_upstream_from_config(&bytes, branch_name),
        _ => ConfigUpstream::Fallback,
    }
}

/// Parses Git config bytes in-process to resolve the canonical upstream ref
/// name for `branch_name` (the suffix after `refs/heads/`).
#[doc(hidden)]
pub fn resolve_upstream_from_config(config_bytes: &[u8], branch_name: &[u8]) -> ConfigUpstream {
    let mut current_section: Option<(Vec<u8>, Option<Vec<u8>>)> = None;
    let mut branch_remotes: Vec<Vec<u8>> = Vec::new();
    let mut branch_merges: Vec<Vec<u8>> = Vec::new();
    let mut remote_fetches: HashMap<Vec<u8>, Vec<Vec<u8>>> = HashMap::new();

    for raw_line in config_bytes.split(|&b| b == b'\n') {
        let line = raw_line.strip_suffix(b"\r").unwrap_or(raw_line);
        if has_unescaped_trailing_backslash(line) {
            return ConfigUpstream::Fallback;
        }
        let trimmed = trim_ascii_whitespace_start(line);
        if trimmed.is_empty() || matches!(trimmed.first(), Some(b'#' | b';')) {
            continue;
        }
        if trimmed.first() == Some(&b'[') {
            let Some((section, subsection)) = parse_section_header(trimmed) else {
                return ConfigUpstream::Fallback;
            };
            if section == b"include" || section == b"includeif" {
                return ConfigUpstream::Fallback;
            }
            current_section = Some((section, subsection));
            continue;
        }
        let Some((section, subsection)) = &current_section else {
            return ConfigUpstream::Fallback;
        };
        let Some((key, value)) = parse_config_entry(trimmed) else {
            return ConfigUpstream::Fallback;
        };
        if section == b"extensions" && subsection.is_none() && key == b"worktreeconfig" {
            return ConfigUpstream::Fallback;
        }
        if section == b"branch" && subsection.as_deref() == Some(branch_name) {
            if key == b"remote" {
                branch_remotes.push(value);
            } else if key == b"merge" {
                branch_merges.push(value);
            }
        } else if section == b"remote"
            && key == b"fetch"
            && let Some(remote_name) = subsection
        {
            remote_fetches
                .entry(remote_name.clone())
                .or_default()
                .push(value);
        }
    }

    if branch_remotes.is_empty() && branch_merges.is_empty() {
        return ConfigUpstream::None;
    }
    let (Some(remote), Some(merge)) = (branch_remotes.first(), branch_merges.first()) else {
        return ConfigUpstream::Fallback;
    };
    if branch_remotes.len() != 1 || branch_merges.len() != 1 {
        return ConfigUpstream::Fallback;
    }
    if remote.is_empty() || merge.is_empty() {
        return ConfigUpstream::Fallback;
    }

    let merge_full = normalize_merge_ref(merge);
    if remote == b"." {
        return if refs::valid_ref_name(&merge_full) {
            ConfigUpstream::Resolved(merge_full)
        } else {
            ConfigUpstream::Fallback
        };
    }

    let Some(fetches) = remote_fetches.get(remote) else {
        return ConfigUpstream::Fallback;
    };
    if fetches.is_empty() {
        return ConfigUpstream::Fallback;
    }

    let mut matched: Option<Vec<u8>> = None;
    for spec in fetches {
        match apply_fetch_refspec(spec, &merge_full) {
            RefspecMatch::NoMatch => {}
            RefspecMatch::Matched(mapped) => {
                if matched.is_some() {
                    return ConfigUpstream::Fallback;
                }
                matched = Some(mapped);
            }
            RefspecMatch::Unsupported => return ConfigUpstream::Fallback,
        }
    }

    match matched {
        Some(mapped) if refs::valid_ref_name(&mapped) => ConfigUpstream::Resolved(mapped),
        _ => ConfigUpstream::Fallback,
    }
}

fn normalize_merge_ref(merge: &[u8]) -> Vec<u8> {
    if merge.starts_with(b"refs/") {
        merge.to_vec()
    } else {
        let mut full = Vec::with_capacity(b"refs/heads/".len().saturating_add(merge.len()));
        full.extend_from_slice(b"refs/heads/");
        full.extend_from_slice(merge);
        full
    }
}

enum RefspecMatch {
    NoMatch,
    Matched(Vec<u8>),
    Unsupported,
}

fn apply_fetch_refspec(spec: &[u8], merge_full: &[u8]) -> RefspecMatch {
    if spec.starts_with(b"^") {
        return RefspecMatch::Unsupported;
    }
    let spec = spec.strip_prefix(b"+").unwrap_or(spec);
    let mut parts = spec.split(|&b| b == b':');
    let Some(src) = parts.next() else {
        return RefspecMatch::Unsupported;
    };
    let Some(dst) = parts.next() else {
        return RefspecMatch::Unsupported;
    };
    if parts.next().is_some() || src.is_empty() || dst.is_empty() {
        return RefspecMatch::Unsupported;
    }

    let src_stars = src.iter().filter(|&&b| b == b'*').count();
    let dst_stars = dst.iter().filter(|&&b| b == b'*').count();
    match (src_stars, dst_stars) {
        (0, 0) => {
            if src == merge_full {
                RefspecMatch::Matched(dst.to_vec())
            } else {
                RefspecMatch::NoMatch
            }
        }
        (1, 1) => {
            let Some(src_star) = src.iter().position(|&b| b == b'*') else {
                return RefspecMatch::Unsupported;
            };
            let Some(dst_star) = dst.iter().position(|&b| b == b'*') else {
                return RefspecMatch::Unsupported;
            };
            let Some((src_prefix, src_tail)) = src.split_at_checked(src_star) else {
                return RefspecMatch::Unsupported;
            };
            let Some(src_suffix) = src_tail.get(1..) else {
                return RefspecMatch::Unsupported;
            };
            let Some((dst_prefix, dst_tail)) = dst.split_at_checked(dst_star) else {
                return RefspecMatch::Unsupported;
            };
            let Some(dst_suffix) = dst_tail.get(1..) else {
                return RefspecMatch::Unsupported;
            };
            if let Some(mid) = merge_full
                .strip_prefix(src_prefix)
                .and_then(|rest| rest.strip_suffix(src_suffix))
            {
                let mut out = Vec::with_capacity(
                    dst_prefix
                        .len()
                        .saturating_add(mid.len())
                        .saturating_add(dst_suffix.len()),
                );
                out.extend_from_slice(dst_prefix);
                out.extend_from_slice(mid);
                out.extend_from_slice(dst_suffix);
                RefspecMatch::Matched(out)
            } else {
                RefspecMatch::NoMatch
            }
        }
        _ => RefspecMatch::Unsupported,
    }
}

fn has_unescaped_trailing_backslash(line: &[u8]) -> bool {
    let mut backslashes: usize = 0;
    for &b in line.iter().rev() {
        if b == b'\\' {
            backslashes = backslashes.saturating_add(1);
        } else {
            break;
        }
    }
    backslashes % 2 == 1
}

fn trim_ascii_whitespace_start(bytes: &[u8]) -> &[u8] {
    let start = bytes
        .iter()
        .position(|&b| !matches!(b, b' ' | b'\t'))
        .unwrap_or(bytes.len());
    bytes.get(start..).unwrap_or_default()
}

fn parse_section_header(line: &[u8]) -> Option<(Vec<u8>, Option<Vec<u8>>)> {
    let rest = line.strip_prefix(b"[")?;
    let mut idx: usize = 0;
    let mut section = Vec::new();
    while let Some(&b) = rest.get(idx) {
        if b.is_ascii_alphanumeric() || b == b'-' {
            section.push(b.to_ascii_lowercase());
            idx = idx.checked_add(1)?;
        } else {
            break;
        }
    }
    if section.is_empty() {
        return None;
    }
    let after_name = rest.get(idx..)?;
    let (subsection, after_close) = match after_name.first() {
        Some(b']') => (None, after_name.get(1..)?),
        Some(b' ' | b'\t') => {
            let after_ws = trim_ascii_whitespace_start(after_name);
            let mut sub_bytes = after_ws.strip_prefix(b"\"")?;
            let mut subsection = Vec::new();
            let mut closed = false;
            while let Some(&b) = sub_bytes.first() {
                sub_bytes = sub_bytes.get(1..)?;
                match b {
                    b'"' => {
                        closed = true;
                        break;
                    }
                    b'\\' => {
                        let &escaped = sub_bytes.first()?;
                        sub_bytes = sub_bytes.get(1..)?;
                        subsection.push(escaped);
                    }
                    0 => return None,
                    other => subsection.push(other),
                }
            }
            if !closed {
                return None;
            }
            let after_quote = trim_ascii_whitespace_start(sub_bytes);
            let after_bracket = after_quote.strip_prefix(b"]")?;
            (Some(subsection), after_bracket)
        }
        // Legacy `[section.subsection]` or malformed header -> fall back to Git.
        _ => return None,
    };

    let trailing = trim_ascii_whitespace_start(after_close);
    if !trailing.is_empty() && !matches!(trailing.first(), Some(b'#' | b';')) {
        return None;
    }
    Some((section, subsection))
}

fn parse_config_entry(line: &[u8]) -> Option<(Vec<u8>, Vec<u8>)> {
    let mut idx: usize = 0;
    let mut key = Vec::new();
    while let Some(&b) = line.get(idx) {
        if b.is_ascii_alphanumeric() || b == b'-' {
            key.push(b.to_ascii_lowercase());
            idx = idx.checked_add(1)?;
        } else {
            break;
        }
    }
    if key.is_empty() {
        return None;
    }
    let rest = trim_ascii_whitespace_start(line.get(idx..)?);
    if rest.is_empty() || matches!(rest.first(), Some(b'#' | b';')) {
        return Some((key, b"true".to_vec()));
    }
    let raw_value = trim_ascii_whitespace_start(rest.strip_prefix(b"=")?);
    let value = parse_config_value(raw_value)?;
    Some((key, value))
}

fn parse_config_value(mut rest: &[u8]) -> Option<Vec<u8>> {
    let mut out = Vec::new();
    let mut pending_ws = Vec::new();
    let mut in_quotes = false;

    while let Some(&b) = rest.first() {
        rest = rest.get(1..)?;
        if in_quotes {
            match b {
                b'"' => in_quotes = false,
                b'\\' => {
                    let &escaped = rest.first()?;
                    rest = rest.get(1..)?;
                    match escaped {
                        b'"' => out.push(b'"'),
                        b'\\' => out.push(b'\\'),
                        b'n' => out.push(b'\n'),
                        b't' => out.push(b'\t'),
                        b'b' => out.push(0x08),
                        _ => return None,
                    }
                }
                other => out.push(other),
            }
        } else {
            match b {
                b'#' | b';' => break,
                b'"' => {
                    out.extend_from_slice(&pending_ws);
                    pending_ws.clear();
                    in_quotes = true;
                }
                b' ' | b'\t' => {
                    if !out.is_empty() || !pending_ws.is_empty() {
                        pending_ws.push(b);
                    }
                }
                b'\\' => return None,
                other => {
                    out.extend_from_slice(&pending_ws);
                    pending_ws.clear();
                    out.push(other);
                }
            }
        }
    }

    if in_quotes {
        return None;
    }
    Some(out)
}

fn lookup_upstream_oid(
    git: &Git,
    cfg: &GitConfig,
    state: &GitState,
    upstream_ref: &[u8],
) -> RefLookup {
    if let Some(oid) = state.refs.get(upstream_ref) {
        return RefLookup::Found(oid.clone());
    }
    if !matches!(cfg.ref_storage, RefStorage::Files) {
        return if refs::is_managed_ref_name(upstream_ref) {
            RefLookup::NotFound
        } else {
            RefLookup::Fallback
        };
    }
    resolve_files_ref(git, cfg.object_format, state, upstream_ref)
}

fn resolve_files_ref(
    git: &Git,
    format: ObjectFormat,
    state: &GitState,
    start_ref: &[u8],
) -> RefLookup {
    let mut current = start_ref.to_vec();
    for _ in 0..MAX_SYMREF_DEPTH {
        if let Some(oid) = state.refs.get(&current) {
            return RefLookup::Found(oid.clone());
        }
        let Some(loose_path) = loose_ref_path(git, &current) else {
            return RefLookup::Fallback;
        };
        match read_bounded(&loose_path, MAX_REF_FILE_BYTES) {
            Ok(BoundedFile::Bytes(data)) => {
                let line = trim_trailing_newline(&data);
                if let Some(target) = line.strip_prefix(b"ref:") {
                    let target = trim_ascii_whitespace(target);
                    if !refs::valid_ref_name(target) {
                        return RefLookup::Fallback;
                    }
                    current = target.to_vec();
                    continue;
                }
                return match refs::parse_git_id(format, line) {
                    Some(oid) => RefLookup::Found(oid),
                    None => RefLookup::Fallback,
                };
            }
            Ok(BoundedFile::NotFound) => {
                return lookup_packed_ref(&git.common_dir().join("packed-refs"), format, &current);
            }
            _ => return RefLookup::Fallback,
        }
    }
    RefLookup::Fallback
}

fn loose_ref_path(git: &Git, ref_name: &[u8]) -> Option<PathBuf> {
    if !refs::valid_ref_name(ref_name) {
        return None;
    }
    let is_per_worktree = ref_name.starts_with(b"refs/worktree/")
        || ref_name.starts_with(b"refs/bisect/")
        || ref_name.starts_with(b"refs/rewritten/");
    let mut path = if is_per_worktree {
        git.git_dir().to_path_buf()
    } else {
        git.common_dir().to_path_buf()
    };
    for component in ref_name.split(|&b| b == b'/') {
        path.push(os_ref_name(component)?);
    }
    Some(path)
}

fn lookup_packed_ref(packed_path: &Path, format: ObjectFormat, target_ref: &[u8]) -> RefLookup {
    let data = match read_bounded(packed_path, MAX_PACKED_REFS_BYTES) {
        Ok(BoundedFile::Bytes(data)) => data,
        Ok(BoundedFile::NotFound) => return RefLookup::NotFound,
        _ => return RefLookup::Fallback,
    };
    let mut matched_oid: Option<GitId> = None;
    for raw_line in data.split(|&b| b == b'\n') {
        let line = raw_line.strip_suffix(b"\r").unwrap_or(raw_line);
        if line.is_empty() || line.starts_with(b"#") {
            continue;
        }
        if let Some(peeled_hex) = line.strip_prefix(b"^") {
            if matched_oid.is_some() {
                return match refs::parse_git_id(format, peeled_hex) {
                    Some(oid) => RefLookup::Found(oid),
                    None => RefLookup::Fallback,
                };
            }
            continue;
        }
        if let Some(oid) = matched_oid {
            return RefLookup::Found(oid);
        }
        let mut fields = line.splitn(2, |&b| b == b' ');
        let Some(hex) = fields.next() else {
            continue;
        };
        let Some(name) = fields.next() else {
            continue;
        };
        if name == target_ref {
            let Some(oid) = refs::parse_git_id(format, hex) else {
                return RefLookup::Fallback;
            };
            matched_oid = Some(oid);
        }
    }
    match matched_oid {
        Some(oid) => RefLookup::Found(oid),
        None => RefLookup::NotFound,
    }
}

fn trim_trailing_newline(mut bytes: &[u8]) -> &[u8] {
    while let Some(stripped) = bytes
        .strip_suffix(b"\n")
        .or_else(|| bytes.strip_suffix(b"\r"))
    {
        bytes = stripped;
    }
    bytes
}

fn trim_ascii_whitespace(bytes: &[u8]) -> &[u8] {
    let start = bytes
        .iter()
        .position(|&b| !b.is_ascii_whitespace())
        .unwrap_or(bytes.len());
    let end = bytes
        .iter()
        .rposition(|&b| !b.is_ascii_whitespace())
        .and_then(|pos| pos.checked_add(1))
        .unwrap_or(start);
    bytes.get(start..end).unwrap_or_default()
}

struct CommitNode {
    committer_time: u64,
    parents: Vec<GitId>,
    flags: u8,
    in_queue: bool,
}

#[derive(Eq, PartialEq)]
struct HeapEntry {
    committer_time: u64,
    id: GitId,
}

impl Ord for HeapEntry {
    fn cmp(&self, other: &Self) -> Ordering {
        self.committer_time
            .cmp(&other.committer_time)
            .then_with(|| self.id.bytes().cmp(other.id.bytes()))
    }
}

impl PartialOrd for HeapEntry {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

fn shallow_file_may_exist(git: &Git) -> bool {
    match git.common_dir().join("shallow").try_exists() {
        Ok(false) => {}
        _ => return true,
    }
    if git.git_dir() != git.common_dir() {
        match git.git_dir().join("shallow").try_exists() {
            Ok(false) => {}
            _ => return true,
        }
    }
    false
}

fn load_loose_commit(
    common_dir: &Path,
    id: &GitId,
    nodes: &mut HashMap<GitId, CommitNode>,
    budget: usize,
) -> Option<u64> {
    if let Some(existing) = nodes.get(id) {
        return Some(existing.committer_time);
    }
    if nodes.len() >= budget {
        return None;
    }
    let hex_id = hex::encode(id.bytes());
    let (shard, rest) = hex_id.split_at_checked(2)?;
    let path = common_dir.join("objects").join(shard).join(rest);
    let (kind, body) = read_loose_zlib(&path).ok()?;
    if kind != GitObjectType::Commit {
        return None;
    }
    let commit = parse_commit_body(id.format(), &body).ok()?;
    let committer_time = commit.committer_time?;
    nodes.insert(
        id.clone(),
        CommitNode {
            committer_time,
            parents: commit.parents,
            flags: 0,
            in_queue: false,
        },
    );
    Some(committer_time)
}

/// Runs a bounded bidirectional commit-graph walk over loose Git objects to
/// compute exact `(ahead, behind)` counts matching
/// `git rev-list --left-right --count <local>...<upstream>`.
///
/// Returns `None` when any safety or budget condition requires falling back to
/// Git (replacement refs, `.git/shallow`, packed/missing commits, clock skew,
/// or exceeding `budget` distinct commits).
#[doc(hidden)]
pub fn count_ahead_behind_loose(
    git: &Git,
    cfg: &GitConfig,
    local_oid: &GitId,
    upstream_oid: &GitId,
    budget: usize,
) -> Option<(u64, u64)> {
    if local_oid == upstream_oid {
        return Some((0, 0));
    }
    if replacement_refs_may_apply(git, cfg) || shallow_file_may_exist(git) {
        return None;
    }

    let common_dir = git.common_dir();
    let mut nodes: HashMap<GitId, CommitNode> = HashMap::new();
    let mut heap: BinaryHeap<HeapEntry> = BinaryHeap::new();
    let mut non_common_in_queue: usize = 0;

    let local_time = load_loose_commit(common_dir, local_oid, &mut nodes, budget)?;
    if let Some(node) = nodes.get_mut(local_oid) {
        node.flags = FLAG_LEFT;
        node.in_queue = true;
    }
    heap.push(HeapEntry {
        committer_time: local_time,
        id: local_oid.clone(),
    });
    non_common_in_queue = non_common_in_queue.saturating_add(1);

    let upstream_time = load_loose_commit(common_dir, upstream_oid, &mut nodes, budget)?;
    if let Some(node) = nodes.get_mut(upstream_oid) {
        node.flags = FLAG_RIGHT;
        node.in_queue = true;
    }
    heap.push(HeapEntry {
        committer_time: upstream_time,
        id: upstream_oid.clone(),
    });
    non_common_in_queue = non_common_in_queue.saturating_add(1);

    loop {
        if non_common_in_queue == 0 {
            let Some(min_non_common_time) = nodes
                .values()
                .filter(|node| node.flags != FLAG_BOTH)
                .map(|node| node.committer_time)
                .min()
            else {
                break;
            };
            if heap
                .peek()
                .is_none_or(|top| top.committer_time < min_non_common_time)
            {
                break;
            }
        }
        let Some(entry) = heap.pop() else {
            break;
        };
        let (node_flags, node_time, parents) = {
            let node = nodes.get_mut(&entry.id)?;
            node.in_queue = false;
            if node.flags != FLAG_BOTH {
                non_common_in_queue = non_common_in_queue.saturating_sub(1);
            }
            (node.flags, node.committer_time, node.parents.clone())
        };
        for parent_id in parents {
            let parent_time = load_loose_commit(common_dir, &parent_id, &mut nodes, budget)?;
            if parent_time > node_time {
                return None;
            }
            let parent_node = nodes.get_mut(&parent_id)?;
            let old_flags = parent_node.flags;
            let new_flags = old_flags | node_flags;
            if new_flags != old_flags {
                parent_node.flags = new_flags;
                if parent_node.in_queue {
                    if old_flags != FLAG_BOTH && new_flags == FLAG_BOTH {
                        non_common_in_queue = non_common_in_queue.saturating_sub(1);
                    }
                } else {
                    parent_node.in_queue = true;
                    if new_flags != FLAG_BOTH {
                        non_common_in_queue = non_common_in_queue.saturating_add(1);
                    }
                    heap.push(HeapEntry {
                        committer_time: parent_time,
                        id: parent_id,
                    });
                }
            }
        }
    }

    let mut ahead: u64 = 0;
    let mut behind: u64 = 0;
    for node in nodes.values() {
        if node.flags == FLAG_LEFT {
            ahead = ahead.saturating_add(1);
        } else if node.flags == FLAG_RIGHT {
            behind = behind.saturating_add(1);
        }
    }
    Some((ahead, behind))
}

#[cfg(unix)]
fn os_ref_name(name: &[u8]) -> Option<&OsStr> {
    use std::os::unix::ffi::OsStrExt;
    Some(OsStr::from_bytes(name))
}

#[cfg(not(unix))]
fn os_ref_name(name: &[u8]) -> Option<&OsStr> {
    std::str::from_utf8(name).ok().map(OsStr::new)
}

fn resolve_upstream_via_git(git: &Git, local_ref: &[u8]) -> Option<Vec<u8>> {
    let local_ref_os = os_ref_name(local_ref)?;
    let upstream_out = git
        .run(
            &[
                OsStr::new("for-each-ref"),
                OsStr::new("--format=%(upstream)"),
                OsStr::new("--"),
                local_ref_os,
            ],
            b"",
        )
        .ok()?;
    let upstream_ref = upstream_out
        .split(|&b| b == b'\n')
        .next()
        .unwrap_or_default();
    let upstream_ref = upstream_ref.strip_suffix(b"\r").unwrap_or(upstream_ref);
    if upstream_ref.is_empty() {
        None
    } else {
        Some(upstream_ref.to_vec())
    }
}

fn count_ahead_behind_via_git(
    git: &Git,
    local_oid: &GitId,
    upstream_oid: &GitId,
) -> Option<(u64, u64)> {
    let range = format!(
        "{}...{}",
        hex::encode(local_oid.bytes()),
        hex::encode(upstream_oid.bytes())
    );
    let counts_out = git
        .run(
            &[
                OsStr::new("rev-list"),
                OsStr::new("--left-right"),
                OsStr::new("--count"),
                OsStr::new(&range),
            ],
            b"",
        )
        .ok()?;
    let line = std::str::from_utf8(&counts_out).ok()?.trim();
    let mut parts = line.split_ascii_whitespace();
    let ahead: u64 = parts.next()?.parse().ok()?;
    let behind: u64 = parts.next()?.parse().ok()?;
    Some((ahead, behind))
}
