//! `ord file {annotate, show, list, search}` and top-level alias `ord blame`.
//!
//! Every subcommand opens the repository with [`LockMode::Read`], takes no
//! working-copy Snapshot, and never records an Operation.
//!
//! - `ord file annotate` / `ord blame`: walks the revision DAG read-only to
//!   attribute each line of a file to the revision and cryptographic signer or
//!   agent run that introduced it.
//! - `ord file show`: writes verified raw bytes of a file at any revision to
//!   standard output without escaping so binary files and pipes stay intact.
//! - `ord file list`: traverses the revision tree under `TreeBudget` limits
//!   and emits sorted repository-relative paths.
//! - `ord file search`: searches tracked text files at a revision, skipping
//!   binary blobs cleanly.

use std::borrow::Cow;
use std::collections::{BTreeMap, HashMap};
use std::fmt::Write as _;
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::rc::Rc;

#[doc(hidden)]
pub mod blame;
#[doc(hidden)]
pub mod blob_cache;

use blame::blame_dag;
use blob_cache::{BlobCache, BLAME_BLOB_CACHE_BUDGET_BYTES};

use clap::{Args, Subcommand};
use pqvcs_kernel::chunk::{open_file, read_file};
use pqvcs_kernel::clock::{Clock, SystemClock};
use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::hash::ObjectId;
use pqvcs_kernel::history::{Change, EntryKind, Tree};
use pqvcs_kernel::store::ObjectStore;
use pqvcs_kernel::KernelError;

use super::file_search::{is_binary_content, PatternMatcher, BINARY_SNIFF_LEN};
use super::integrate::load_change;
use super::log::{
    format_time, hex_prefix, prefix, print, print_paged, warn_unreadable_key, Listing,
    CHANGE_PREFIX, HEX_PREFIX,
};
use super::RunContext;
use crate::display::{display_width, escape, pad_right_display_width, shell_quote};
use crate::error::CliError;
use crate::json;
use crate::repo::{LockMode, Repo};
use crate::revset;
use crate::term::{format_timestamp, shortest_unique_prefixes, Style, MIN_UNIQUE_PREFIX};
use crate::wc::state::Entry;
use crate::wc::tree::{flatten, EmptyDirs, TreeCache};
use pqvcs_cli_core::tree_path;

/// Subcommands of `ord file`.
#[derive(Debug, Subcommand)]
pub enum FileCommand {
    /// Attribute each line of a file to its originating revision and signer.
    Annotate(FileAnnotateArgs),
    /// Print the raw contents of a file at a revision without modifying the working copy.
    Show(FileShowArgs),
    /// List tracked files in a revision tree in sorted order.
    List(FileListArgs),
    /// Search tracked text files in a revision tree for a pattern.
    Search(FileSearchArgs),
}

/// Arguments of `ord file annotate` (and its alias `ord blame`).
#[derive(Debug, Args)]
pub struct FileAnnotateArgs {
    /// Revision to inspect (default `@`).
    #[arg(short = 'r', long = "revision", value_name = "REV")]
    pub revision: Option<String>,
    /// Restrict output to an inclusive 1-based line range `START,END`.
    #[arg(short = 'L', value_name = "START,END")]
    pub lines: Option<String>,
    /// Path to the file to annotate.
    pub path: PathBuf,
}

/// Arguments of `ord file show`.
#[derive(Debug, Args)]
pub struct FileShowArgs {
    /// Revision to read from (default `@`).
    #[arg(short = 'r', long = "revision", value_name = "REV")]
    pub revision: Option<String>,
    /// Path to the file to print.
    pub path: PathBuf,
}

/// Arguments of `ord file list`.
#[derive(Debug, Args)]
pub struct FileListArgs {
    /// Revision to list (default `@`).
    #[arg(short = 'r', long = "revision", value_name = "REV")]
    pub revision: Option<String>,
    /// Optional path prefixes to filter listed files.
    #[arg(value_name = "PATH")]
    pub paths: Vec<PathBuf>,
}

/// Arguments of `ord file search`.
#[derive(Debug, Args)]
pub struct FileSearchArgs {
    /// Revision to search (default `@`).
    #[arg(short = 'r', long = "revision", value_name = "REV")]
    pub revision: Option<String>,
    /// Interpret `<PATTERN>` as a literal string rather than a regular expression.
    #[arg(short = 'F', long = "fixed-strings")]
    pub fixed_strings: bool,
    /// Perform case-insensitive matching.
    #[arg(short = 'i', long = "ignore-case")]
    pub ignore_case: bool,
    /// Regular expression (or literal string with `-F`) to search for.
    pub pattern: String,
    /// Optional path prefixes to restrict the search.
    #[arg(value_name = "PATH")]
    pub paths: Vec<PathBuf>,
}

/// Dispatches an `ord file` subcommand.
pub fn file(command: &FileCommand, ctx: &RunContext) -> Result<(), CliError> {
    match command {
        FileCommand::Annotate(args) => annotate(args, ctx),
        FileCommand::Show(args) => show(args, ctx),
        FileCommand::List(args) => list(args, ctx),
        FileCommand::Search(args) => search(args, ctx),
    }
}

/// Attributes each line of a file to its originating revision and signer.
pub fn annotate(args: &FileAnnotateArgs, ctx: &RunContext) -> Result<(), CliError> {
    let range = match &args.lines {
        Some(spec) => Some(parse_line_range(spec)?),
        None => None,
    };
    let repo = ctx.open_repo(LockMode::Read)?;
    let names = tree_path::repo_names(
        repo.root(),
        ctx.work_dir(),
        &args.path,
        repo.config().case_insensitive,
    )?;
    let idx = super::open_index_read_only(&repo)?;
    crate::git::import::warn_if_git_stale(&repo, &idx);
    let mut listing = Listing::open_with_presentation(
        &repo,
        &idx,
        |r| warn_unreadable_key(r, ctx),
        ctx.presentation(),
    )?;
    let out = annotate_with_listing(
        &repo,
        &idx,
        &mut listing,
        &names,
        args.revision.as_deref(),
        range,
        ctx.is_json(),
    )?;
    if ctx.is_json() {
        print(&out, ctx)
    } else {
        print_paged(&out, ctx)
    }
}

#[doc(hidden)]
pub fn annotate_with_listing<S: ObjectStore>(
    repo: &Repo,
    idx: &crate::ops::OpIndex,
    listing: &mut Listing<'_, S>,
    names: &[Vec<u8>],
    revision: Option<&str>,
    range: Option<(usize, usize)>,
    as_json: bool,
) -> Result<String, CliError> {
    let rev_id = resolve_revision(repo, idx, revision)?;
    let mut change_cache: HashMap<ObjectId, Rc<Change>> = HashMap::new();
    let mut tree_cache = TreeCache::new(repo.store());

    let target_change = Rc::new(listing.change(&rev_id)?);
    change_cache.insert(rev_id.clone(), Rc::clone(&target_change));

    let case_insensitive = repo.config().case_insensitive;
    let Some((kind, target_blob_id)) = tree_path::lookup_cached(
        &mut tree_cache,
        &target_change.tree,
        names,
        case_insensitive,
    )?
    else {
        return Err(CliError::PathNotFound(join_names(names)));
    };
    if kind == EntryKind::Conflict {
        return Err(CliError::PathConflicted(join_names(names)));
    }
    if !matches!(kind, EntryKind::File | EntryKind::Executable) {
        return Err(KernelError::InvalidParams("path is not a regular file").into());
    }

    let target_bytes = Rc::new(read_file(repo.store(), &target_blob_id)?);
    if is_binary_content(&target_bytes) {
        return Err(CliError::BinaryFile(join_names(names)));
    }
    let target_lines = split_lines(&target_bytes);
    let total_lines = target_lines.len();

    // Determine inclusive 0-based index slice from optional 1-based `-L START,END`.
    let (start_idx, end_exclusive) = match range {
        None => (0usize, total_lines),
        Some((start_1, end_1)) => {
            let start_0 = start_1.saturating_sub(1);
            if start_0 >= total_lines {
                (total_lines, total_lines)
            } else {
                (start_0, end_1.min(total_lines))
            }
        }
    };

    let attributed = if start_idx >= end_exclusive {
        Vec::new()
    } else {
        let mut blob_cache = BlobCache::new(BLAME_BLOB_CACHE_BUDGET_BYTES);
        blob_cache.insert(target_blob_id, Rc::clone(&target_bytes));
        blame_dag(
            repo.store(),
            &mut change_cache,
            &mut tree_cache,
            &mut blob_cache,
            &rev_id,
            blame::BlamePath {
                names,
                case_insensitive,
            },
            start_idx..end_exclusive,
        )?
    };

    // Cache revision metadata (Change_ID, time, signer) per originating revision.
    let mut rev_meta: HashMap<ObjectId, RevisionMeta> = HashMap::new();
    let mut rows = Vec::with_capacity(end_exclusive.saturating_sub(start_idx));
    for idx_0 in start_idx..end_exclusive {
        let attr_idx = idx_0.saturating_sub(start_idx);
        let origin_id = attributed
            .get(attr_idx)
            .and_then(|opt| opt.as_ref())
            .unwrap_or(&rev_id);
        if !rev_meta.contains_key(origin_id) {
            let change = match change_cache.get(origin_id) {
                Some(cached) => Rc::clone(cached),
                None => {
                    let loaded = Rc::new(listing.change(origin_id)?);
                    change_cache.insert(origin_id.clone(), Rc::clone(&loaded));
                    loaded
                }
            };
            let (time, signer, _tag) = listing.revision_origin(origin_id, &change);
            rev_meta.insert(
                origin_id.clone(),
                RevisionMeta {
                    change_id: change.id.render(),
                    revision_hex: hex::encode(origin_id.digest()),
                    revision_prefix: hex_prefix(origin_id.digest(), HEX_PREFIX),
                    time,
                    timestamp: format_time(time),
                    signer,
                },
            );
        }
        let line_bytes = target_lines.get(idx_0).copied().unwrap_or(&[]);
        rows.push((idx_0.saturating_add(1), origin_id, line_bytes));
    }

    let path_bytes = join_names(names);
    if as_json {
        let rev_hex = hex::encode(rev_id.digest());
        let path_str = bytes_to_json_str(&path_bytes);
        let content_bytes: usize = rows
            .iter()
            .fold(0usize, |acc, (_, _, line)| acc.saturating_add(line.len()));
        let capacity = 256usize
            .saturating_add(path_str.len())
            .saturating_add(rows.len().saturating_mul(280))
            .saturating_add(content_bytes);
        let out = json::success_stream("file annotate", capacity, |w| {
            w.object(|data| {
                data.field_str("revision", &rev_hex);
                data.field_str("path", &path_str);
                data.field_array("lines", |arr| {
                    for &(line_no, origin_id, line_bytes) in &rows {
                        let Some(meta) = rev_meta.get(origin_id) else {
                            continue;
                        };
                        let content = bytes_to_json_str(line_bytes);
                        arr.object(|line| {
                            line.field_u64("line_number", u64::try_from(line_no).unwrap_or(0));
                            line.field_str("change_id", &meta.change_id);
                            line.field_str("revision", &meta.revision_hex);
                            line.field_u64("time", meta.time);
                            line.field_str("timestamp", &meta.timestamp);
                            line.field_str("signer", &meta.signer);
                            line.field_str("content", &content);
                        });
                    }
                });
            });
        });
        return Ok(out);
    }

    let presentation = listing.presentation();
    let style = presentation.style();
    let now_ms = SystemClock.now();
    let change_unique = shortest_unique_prefixes(
        rev_meta.values().map(|m| m.change_id.as_str()),
        MIN_UNIQUE_PREFIX,
    );
    let rev_unique = shortest_unique_prefixes(
        rev_meta.values().map(|m| m.revision_hex.as_str()),
        MIN_UNIQUE_PREFIX,
    );
    let formatted_times: HashMap<&ObjectId, String> = rev_meta
        .iter()
        .map(|(id, meta)| (id, format_timestamp(meta.time, presentation.time, now_ms)))
        .collect();
    let max_time_width = rows
        .iter()
        .filter_map(|(_, origin_id, _)| formatted_times.get(origin_id).map(String::len))
        .max()
        .unwrap_or(0);
    let max_signer_width = rows
        .iter()
        .filter_map(|(_, origin_id, _)| rev_meta.get(origin_id).map(|m| display_width(&m.signer)))
        .max()
        .unwrap_or(0);
    let line_no_width = rows.last().map_or(1, |(n, _, _)| n.to_string().len());

    let mut out = String::new();
    for (line_no, origin_id, line_bytes) in &rows {
        let Some(meta) = rev_meta.get(origin_id) else {
            continue;
        };
        let change_u = change_unique
            .get(&meta.change_id)
            .copied()
            .unwrap_or(MIN_UNIQUE_PREFIX);
        let rev_u = rev_unique
            .get(&meta.revision_hex)
            .copied()
            .unwrap_or(MIN_UNIQUE_PREFIX);
        let change_styled = style.format_unique_prefix(
            prefix(&meta.change_id, CHANGE_PREFIX),
            change_u,
            Style::change_id_unique,
        );
        let rev_styled =
            style.format_unique_prefix(&meta.revision_prefix, rev_u, Style::revision_id_unique);
        let time_plain = formatted_times
            .get(origin_id)
            .map_or(meta.timestamp.as_str(), String::as_str);
        let time_padded = format!("{time_plain:<max_time_width$}");
        let time_styled = style.timestamp(&time_padded);
        let signer_padded = pad_right_display_width(&meta.signer, max_signer_width);
        let signer_styled = style.signer(&signer_padded);
        let line_no_padded = format!("{line_no:>line_no_width$}");
        let line_no_styled = style.line_number(&line_no_padded);
        let _ = writeln!(
            out,
            "{change_styled} {rev_styled} {time_styled} {signer_styled} {line_no_styled}: {}",
            escape(line_bytes),
        );
    }
    Ok(out)
}

/// Prints the verified raw bytes of a file at a revision to stdout.
pub fn show(args: &FileShowArgs, ctx: &RunContext) -> Result<(), CliError> {
    let repo = ctx.open_repo(LockMode::Read)?;
    let names = tree_path::repo_names(
        repo.root(),
        ctx.work_dir(),
        &args.path,
        repo.config().case_insensitive,
    )?;
    let idx = super::open_index_read_only(&repo)?;
    crate::git::import::warn_if_git_stale(&repo, &idx);
    let rev_id = resolve_revision(&repo, &idx, args.revision.as_deref())?;
    let change = load_change(repo.store(), &rev_id)?;

    let Some((kind, target_id)) = tree_path::lookup(&repo, &change.tree, &names)? else {
        return Err(CliError::PathNotFound(join_names(&names)));
    };
    if kind == EntryKind::Conflict {
        return Err(CliError::PathConflicted(join_names(&names)));
    }
    if !matches!(
        kind,
        EntryKind::File | EntryKind::Executable | EntryKind::Symlink
    ) {
        return Err(KernelError::InvalidParams("path is not a file").into());
    }

    let mut reader = open_file(repo.store(), &target_id)?;
    let mut out = ctx.stdout_writer();
    while let Some(chunk) = reader.next_chunk()? {
        match out.write_all(chunk) {
            Ok(()) => {}
            Err(e) if e.kind() == io::ErrorKind::BrokenPipe => return Ok(()),
            Err(e) => return Err(CliError::io(PathBuf::from("stdout"), e)),
        }
    }
    let _ = out.flush();
    Ok(())
}

/// Lists tracked files in a revision tree in deterministic sorted order.
pub fn list(args: &FileListArgs, ctx: &RunContext) -> Result<(), CliError> {
    let repo = ctx.open_repo(LockMode::Read)?;
    let filters = normalize_path_filters(
        repo.root(),
        ctx.work_dir(),
        &args.paths,
        repo.config().case_insensitive,
    )?;
    let idx = super::open_index_read_only(&repo)?;
    crate::git::import::warn_if_git_stale(&repo, &idx);
    let rev_id = resolve_revision(&repo, &idx, args.revision.as_deref())?;
    let change = load_change(repo.store(), &rev_id)?;
    let entries = flatten_revision_tree(&repo, &change.tree)?;
    let resolved_filters =
        resolve_path_filters(&entries, &filters, repo.config().case_insensitive)?;

    let matched_entries: Vec<(&[u8], &Entry)> = entries
        .iter()
        .filter(|(path, _)| matches_any_filter(path, &resolved_filters))
        .map(|(path, entry)| (path.as_slice(), entry))
        .collect();

    if ctx.is_json() {
        let rev_hex = hex::encode(rev_id.digest());
        let paths_bytes: usize = matched_entries.iter().fold(0usize, |acc, (p, _)| {
            acc.saturating_add(p.len()).saturating_add(3)
        });
        let capacity = 256usize.saturating_add(paths_bytes);
        let out = json::success_stream("file list", capacity, |w| {
            w.object(|data| {
                data.field_str("revision", &rev_hex);
                data.field_array("files", |arr| {
                    for (path, _) in &matched_entries {
                        let path_str = bytes_to_json_str(path);
                        arr.str(&path_str);
                    }
                });
                data.field_array("conflicted", |arr| {
                    for (path, entry) in &matched_entries {
                        if entry.kind == EntryKind::Conflict {
                            let path_str = bytes_to_json_str(path);
                            arr.str(&path_str);
                        }
                    }
                });
            });
        });
        return print(&out, ctx);
    }

    let mut out = String::new();
    for (path, entry) in matched_entries {
        if entry.kind == EntryKind::Conflict {
            let _ = writeln!(out, "{} (conflicted)", escape(path));
        } else {
            let _ = writeln!(out, "{}", escape(path));
        }
    }
    print(&out, ctx)
}

/// Searches tracked text files in a revision tree for a pattern.
pub fn search(args: &FileSearchArgs, ctx: &RunContext) -> Result<(), CliError> {
    let matcher = PatternMatcher::compile(&args.pattern, args.fixed_strings, args.ignore_case)?;
    let repo = ctx.open_repo(LockMode::Read)?;
    let filters = normalize_path_filters(
        repo.root(),
        ctx.work_dir(),
        &args.paths,
        repo.config().case_insensitive,
    )?;
    let idx = super::open_index_read_only(&repo)?;
    crate::git::import::warn_if_git_stale(&repo, &idx);
    let rev_id = resolve_revision(&repo, &idx, args.revision.as_deref())?;
    let change = load_change(repo.store(), &rev_id)?;
    let entries = flatten_revision_tree(&repo, &change.tree)?;
    let resolved_filters =
        resolve_path_filters(&entries, &filters, repo.config().case_insensitive)?;

    if ctx.is_json() {
        let rev_hex = hex::encode(rev_id.digest());
        let capacity = 4096usize.saturating_add(args.pattern.len());
        let mut skipped_conflicted: Vec<&[u8]> = Vec::new();
        let out = json::try_success_stream("file search", capacity, |w| {
            w.object(|data| -> Result<(), CliError> {
                data.field_str("revision", &rev_hex);
                data.field_str("pattern", &args.pattern);
                data.field_array("matches", |arr| -> Result<(), CliError> {
                    for (path, entry) in &entries {
                        if !matches_any_filter(path, &resolved_filters) {
                            continue;
                        }
                        if entry.kind == EntryKind::Conflict {
                            skipped_conflicted.push(path.as_slice());
                            continue;
                        }
                        if !matches!(entry.kind, EntryKind::File | EntryKind::Executable) {
                            continue;
                        }
                        let path_str = bytes_to_json_str(path);
                        search_file_streaming(
                            repo.store(),
                            &entry.target,
                            &matcher,
                            |line_no, line| {
                                let line_no = u64::try_from(line_no).unwrap_or(0);
                                let line_str = bytes_to_json_str(line);
                                arr.object(|m| {
                                    m.field_str("path", &path_str);
                                    m.field_u64("line_number", line_no);
                                    m.field_str("line", &line_str);
                                });
                            },
                        )?;
                    }
                    Ok(())
                })?;
                data.field_array("skipped_conflicted", |arr| {
                    for path in &skipped_conflicted {
                        let path_str = bytes_to_json_str(path);
                        arr.str(&path_str);
                    }
                });
                Ok(())
            })
        })?;
        for path in &skipped_conflicted {
            let escaped = escape(path);
            let quoted = shell_quote(&escaped);
            ctx.write_warning(&format!(
                "skipping conflicted path {escaped}; run `ord resolve --list` or `ord resolve --extract <dest> --side <side> {quoted}` to inspect conflict sides"
            ));
        }
        return ctx.print_stdout(&out);
    }

    let style = ctx.presentation().style();
    let mut out = String::new();
    let mut skipped_conflicted: Vec<&[u8]> = Vec::new();
    for (path, entry) in &entries {
        if !matches_any_filter(path, &resolved_filters) {
            continue;
        }
        if entry.kind == EntryKind::Conflict {
            skipped_conflicted.push(path.as_slice());
            continue;
        }
        if !matches!(entry.kind, EntryKind::File | EntryKind::Executable) {
            continue;
        }
        let styled_path = style.path(&escape(path));
        search_file_streaming(repo.store(), &entry.target, &matcher, |line_no, line| {
            let _ = writeln!(
                out,
                "{}:{}:{}",
                styled_path,
                style.line_number(&line_no.to_string()),
                escape(line)
            );
        })?;
    }

    for path in &skipped_conflicted {
        let escaped = escape(path);
        let quoted = shell_quote(&escaped);
        ctx.write_warning(&format!(
            "skipping conflicted path {escaped}; run `ord resolve --list` or `ord resolve --extract <dest> --side <side> {quoted}` to inspect conflict sides"
        ));
    }
    print_paged(&out, ctx)
}

struct RevisionMeta {
    change_id: String,
    revision_hex: String,
    revision_prefix: String,
    time: u64,
    timestamp: String,
    signer: String,
}

fn resolve_revision(
    repo: &Repo,
    idx: &crate::ops::OpIndex,
    revision: Option<&str>,
) -> Result<ObjectId, CliError> {
    revset::resolve(repo, idx, revision.unwrap_or("@"))
}

fn flatten_revision_tree(
    repo: &Repo,
    tree_id: &ObjectId,
) -> Result<BTreeMap<Vec<u8>, Entry>, CliError> {
    let tree_bytes = repo.store().get(tree_id)?;
    let tree = Tree::decode(&tree_bytes).map_err(KernelError::from)?;
    let mut entries = BTreeMap::new();
    flatten(repo.store(), &tree, &mut entries, None, EmptyDirs::Omit)?;
    Ok(entries)
}

fn normalize_path_filters(
    root: &Path,
    cwd: &Path,
    paths: &[PathBuf],
    case_insensitive: bool,
) -> Result<Vec<Vec<u8>>, CliError> {
    paths
        .iter()
        .map(|p| {
            Ok(join_names(&tree_path::repo_names(
                root,
                cwd,
                p,
                case_insensitive,
            )?))
        })
        .collect()
}

#[doc(hidden)]
pub fn matches_any_filter(path: &[u8], filters: &[Vec<u8>]) -> bool {
    if filters.is_empty() {
        return true;
    }
    filters
        .iter()
        .any(|prefix| tree_path::path_matches_prefix(path, prefix, false))
}

fn resolve_path_filters(
    entries: &BTreeMap<Vec<u8>, Entry>,
    filters: &[Vec<u8>],
    case_insensitive: bool,
) -> Result<Vec<Vec<u8>>, CliError> {
    let mut resolved = Vec::with_capacity(filters.len());
    for filter in filters {
        if filter.is_empty() {
            resolved.push(Vec::new());
            continue;
        }
        let Some(matched) = tree_path::resolve_path_filter(
            entries.keys().map(Vec::as_slice),
            filter,
            case_insensitive,
        )?
        else {
            return Err(CliError::PathNotFound(filter.clone()));
        };
        resolved.push(matched);
    }
    Ok(resolved)
}

fn join_names(names: &[Vec<u8>]) -> Vec<u8> {
    let mut out = Vec::new();
    for (i, name) in names.iter().enumerate() {
        if i > 0 {
            out.push(b'/');
        }
        out.extend_from_slice(name);
    }
    out
}

#[doc(hidden)]
pub fn split_lines(bytes: &[u8]) -> Vec<&[u8]> {
    if bytes.is_empty() {
        return Vec::new();
    }
    let trimmed = bytes.strip_suffix(b"\n").unwrap_or(bytes);
    trimmed
        .split(|&b| b == b'\n')
        .map(|line| line.strip_suffix(b"\r").unwrap_or(line))
        .collect()
}

#[doc(hidden)]
pub fn parse_line_range(spec: &str) -> Result<(usize, usize), CliError> {
    let (start_str, end_str) = spec.split_once(',').ok_or_else(|| {
        CliError::InvalidPattern(format!("invalid line range '{spec}': expected START,END"))
    })?;
    let start: usize = start_str.parse().map_err(|_| {
        CliError::InvalidPattern(format!(
            "invalid line range '{spec}': start must be a positive integer"
        ))
    })?;
    let end: usize = end_str.parse().map_err(|_| {
        CliError::InvalidPattern(format!(
            "invalid line range '{spec}': end must be a positive integer"
        ))
    })?;
    if start == 0 || end < start {
        return Err(CliError::InvalidPattern(format!(
            "invalid line range '{spec}': require 1 <= START <= END"
        )));
    }
    Ok((start, end))
}

/// Streams a tracked file chunk-by-chunk, skipping binary files after
/// inspecting at most [`BINARY_SNIFF_LEN`] leading bytes, and matching text
/// lines across chunk boundaries with identical line-splitting semantics to
/// [`split_lines`].
#[doc(hidden)]
pub fn search_file_streaming(
    store: &dyn ObjectStore,
    target: &ObjectId,
    matcher: &PatternMatcher,
    mut on_match: impl FnMut(usize, &[u8]),
) -> Result<(), CliError> {
    let mut reader = open_file(store, target)?;
    let Some(first) = reader.next_chunk()? else {
        return Ok(());
    };

    let mut line_buf: Vec<u8> = Vec::new();
    let mut line_no: usize = 0;

    if first.len() >= BINARY_SNIFF_LEN {
        if is_binary_content(first) {
            return Ok(());
        }
        feed_search_chunk(first, matcher, &mut line_buf, &mut line_no, &mut on_match);
    } else {
        let mut prefix = first.to_vec();
        while prefix.len() < BINARY_SNIFF_LEN {
            let Some(chunk) = reader.next_chunk()? else {
                break;
            };
            prefix.extend_from_slice(chunk);
        }
        if is_binary_content(&prefix) {
            return Ok(());
        }
        feed_search_chunk(&prefix, matcher, &mut line_buf, &mut line_no, &mut on_match);
    }

    while let Some(chunk) = reader.next_chunk()? {
        feed_search_chunk(chunk, matcher, &mut line_buf, &mut line_no, &mut on_match);
    }

    if !line_buf.is_empty() {
        let line = line_buf.strip_suffix(b"\r").unwrap_or(&line_buf);
        line_no = line_no.saturating_add(1);
        if matcher.is_match(line) {
            on_match(line_no, line);
        }
    }
    Ok(())
}

fn feed_search_chunk(
    chunk: &[u8],
    matcher: &PatternMatcher,
    line_buf: &mut Vec<u8>,
    line_no: &mut usize,
    on_match: &mut impl FnMut(usize, &[u8]),
) {
    let mut rest = chunk;
    while let Some(pos) = rest.iter().position(|&b| b == b'\n') {
        let (head, after_nl) = match rest.split_at_checked(pos) {
            Some((h, tail)) => (h, tail.get(1..).unwrap_or_default()),
            None => break,
        };
        *line_no = line_no.saturating_add(1);
        if line_buf.is_empty() {
            let line = head.strip_suffix(b"\r").unwrap_or(head);
            if matcher.is_match(line) {
                on_match(*line_no, line);
            }
        } else {
            line_buf.extend_from_slice(head);
            let line = line_buf.strip_suffix(b"\r").unwrap_or(line_buf);
            if matcher.is_match(line) {
                on_match(*line_no, line);
            }
            line_buf.clear();
        }
        rest = after_nl;
    }
    if !rest.is_empty() {
        line_buf.extend_from_slice(rest);
    }
}

fn bytes_to_json_str(bytes: &[u8]) -> Cow<'_, str> {
    match std::str::from_utf8(bytes) {
        Ok(text) => Cow::Borrowed(text),
        Err(_) => Cow::Owned(escape(bytes)),
    }
}
