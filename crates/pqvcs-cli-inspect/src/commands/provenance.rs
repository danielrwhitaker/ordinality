//! `ord provenance <REVSET> [--format text|markdown|json]`: summarize signed
//! human and agent provenance across a revision range.
//!
//! Runs read-only under `LockMode::Read` with no working-copy snapshot, and
//! performs full offline verification via [`super::verify::verify_repo`] before
//! reporting provenance.
//!
//! Git author fields and Git trailers are advisory claims until verified
//! offline by `ord verify` or `ord proof verify`.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::fmt::Write as _;

use clap::{Args, ValueEnum};
use pqvcs_kernel::crypto::KeyId;
use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::hash::ObjectId;
use pqvcs_kernel::history::Change;
use pqvcs_kernel::store::ObjectStore;
use pqvcs_kernel::KernelError;

use super::log::{
    device_key, hex_prefix, prefix, print_paged, read_workload, warn_unreadable_key, Listing,
    CHANGE_PREFIX, HEX_PREFIX, RUN_PREFIX,
};
use super::verify::{self, Summary as VerifySummary};
use super::RunContext;
use crate::display::{escape, escape_cow};
use crate::error::CliError;
use crate::json::{self, JsonArray, JsonObject, JsonSink};
use crate::ops::OpIndex;
use crate::repo::{LockMode, Repo};
use crate::revset;
use crate::term::Style;
use crate::wc::tree::TreeCache;

/// Advisory notice reminding reviewers that Git metadata is unverified.
pub const ADVISORY_NOTE: &str =
    "Git author fields and Git trailers are advisory claims until verified offline by 'ord verify' or 'ord proof verify'.";

/// Output format for `ord provenance`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, ValueEnum)]
pub enum ProvenanceFormat {
    /// Human-readable plain text summary.
    #[default]
    Text,
    /// Markdown summary suitable for pull request descriptions.
    Markdown,
    /// Stable `ordinality.cli.v1` JSON envelope.
    Json,
}

/// Arguments of `ord provenance`.
///
/// Summarizes signed human signers and agent runs across a revision set,
/// verified offline against the repository's operation log and signer keys.
/// Note: Git author fields and Git trailers are advisory claims until verified
/// offline by `ord verify` or `ord proof verify`.
#[derive(Debug, Args)]
pub struct ProvenanceArgs {
    /// Revision or revset expression to summarize (for example `main..@`).
    #[arg(value_name = "REVSET")]
    pub revset: String,
    /// Output format (`text`, `markdown`, or `json`).
    #[arg(
        long,
        value_enum,
        default_value_t = ProvenanceFormat::Text,
        conflicts_with = "json"
    )]
    pub format: ProvenanceFormat,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct RevisionInfo {
    op_position: usize,
    change_id_prefix: String,
    revision_prefix: String,
    revision_id: String,
    description: Vec<u8>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct HumanGroup {
    key_id: KeyId,
    is_you: bool,
    revisions: Vec<RevisionInfo>,
    changed_files: BTreeSet<Vec<u8>>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct AgentGroup {
    run_id: Vec<u8>,
    key_id: KeyId,
    workload: Option<Vec<u8>>,
    revisions: Vec<RevisionInfo>,
    changed_files: BTreeSet<Vec<u8>>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct ProvenanceReport {
    revset: String,
    verification: VerifySummary,
    warnings: Vec<String>,
    human_signers: Vec<HumanGroup>,
    agent_runs: Vec<AgentGroup>,
}

impl ProvenanceReport {
    fn human_revision_count(&self) -> usize {
        self.human_signers
            .iter()
            .fold(0usize, |acc, g| acc.saturating_add(g.revisions.len()))
    }

    fn agent_revision_count(&self) -> usize {
        self.agent_runs
            .iter()
            .fold(0usize, |acc, g| acc.saturating_add(g.revisions.len()))
    }

    fn total_revisions(&self) -> usize {
        self.human_revision_count()
            .saturating_add(self.agent_revision_count())
    }
}

/// Runs `ord provenance <REVSET>` under a shared read lock without taking a
/// working-copy snapshot.
pub fn provenance(args: &ProvenanceArgs, ctx: &RunContext) -> Result<(), CliError> {
    let is_json = ctx.is_json() || args.format == ProvenanceFormat::Json;
    let repo = ctx.open_repo(LockMode::Read)?;
    let verification = verify::verify_repo(&repo)?;
    let mut warnings = Vec::new();
    if let Some(warning) = verify::tail_warning(&verification.report) {
        if is_json {
            warnings.push(warning);
        } else {
            ctx.write_warning(&warning);
        }
    }
    let idx = if is_json {
        OpIndex::open_read_only(&repo)?.0
    } else {
        super::open_index_read_only(&repo)?
    };
    let you = if is_json {
        match crate::keys::device_key_store().and_then(|store| device_key(&repo, &store)) {
            Ok(key) => key.map(|(id, _)| id),
            Err(e) => {
                warnings.push(format!(
                    "can't read the device key, so no signer is shown as you: {e}"
                ));
                None
            }
        }
    } else {
        warn_unreadable_key(&repo, ctx)
    };
    let mut listing = Listing::open(&repo, &idx, |_| you)?;
    let selected = revset::resolve_set(&repo, &idx, &args.revset, &mut listing)?;

    let mut report = collect_report(&repo, &idx, you, &args.revset, &selected, verification)?;
    report.warnings = warnings;

    if is_json {
        json::print_success_stream(ctx, "provenance", |w| {
            w.object(|obj| write_report_json(obj, &report));
        })
    } else {
        match args.format {
            ProvenanceFormat::Markdown => ctx.print_human(&render_markdown(&report)),
            ProvenanceFormat::Text | ProvenanceFormat::Json => {
                let output = render_text_styled(&report, ctx.presentation().style());
                print_paged(&output, ctx)
            }
        }
    }
}

fn collect_report(
    repo: &Repo,
    idx: &OpIndex,
    you: Option<KeyId>,
    revset_expr: &str,
    selected: &std::collections::HashSet<ObjectId>,
    verification: VerifySummary,
) -> Result<ProvenanceReport, CliError> {
    let mut tree_cache = TreeCache::new(repo.store());
    let mut change_cache: HashMap<ObjectId, Change> = HashMap::with_capacity(selected.len());
    let mut human_map: BTreeMap<[u8; 48], HumanGroup> = BTreeMap::new();
    let mut agent_map: BTreeMap<Vec<u8>, AgentGroup> = BTreeMap::new();
    let mut workloads: HashMap<Vec<u8>, Option<Vec<u8>>> = HashMap::new();

    for rev_id in selected {
        let change = load_change_cached(repo, rev_id, &mut change_cache)?;
        let Some(op) = idx.creator(rev_id)? else {
            return Err(KernelError::Corrupt { index: 0 }.into());
        };

        let mut rev_paths = BTreeSet::new();
        if let Some(parent_id) = change.parents.first() {
            let parent_tree = load_change_cached(repo, parent_id, &mut change_cache)?.tree;
            tree_cache.diff_paths_into(&parent_tree, &change.tree, &mut rev_paths)?;
        } else {
            tree_cache.collect_paths_into(&change.tree, &mut rev_paths)?;
        }

        let rev_info = RevisionInfo {
            op_position: op.position,
            change_id_prefix: prefix(&change.id.render(), CHANGE_PREFIX).to_owned(),
            revision_prefix: hex_prefix(rev_id.digest(), HEX_PREFIX),
            revision_id: rev_id.render(),
            description: change.description,
        };

        if let Some(run_id) = &op.run {
            let workload = match workloads.get(run_id) {
                Some(cached) => cached.clone(),
                None => {
                    let found = lookup_workload(repo, idx, op.position, run_id)?;
                    workloads.insert(run_id.clone(), found.clone());
                    found
                }
            };
            let entry = agent_map
                .entry(run_id.clone())
                .or_insert_with(|| AgentGroup {
                    run_id: run_id.clone(),
                    key_id: op.signer,
                    workload,
                    revisions: Vec::new(),
                    changed_files: BTreeSet::new(),
                });
            entry.revisions.push(rev_info);
            entry.changed_files.extend(rev_paths);
        } else {
            let key_bytes = *op.signer.as_bytes();
            let entry = human_map.entry(key_bytes).or_insert_with(|| HumanGroup {
                key_id: op.signer,
                is_you: you.as_ref() == Some(&op.signer),
                revisions: Vec::new(),
                changed_files: BTreeSet::new(),
            });
            entry.revisions.push(rev_info);
            entry.changed_files.extend(rev_paths);
        }
    }

    let mut human_signers: Vec<HumanGroup> = human_map.into_values().collect();
    for group in &mut human_signers {
        group.revisions.sort_by(|a, b| {
            b.op_position
                .cmp(&a.op_position)
                .then_with(|| a.revision_id.cmp(&b.revision_id))
        });
    }
    human_signers.sort_by(|a, b| {
        b.is_you
            .cmp(&a.is_you)
            .then_with(|| a.key_id.as_bytes().cmp(b.key_id.as_bytes()))
    });

    let mut agent_runs: Vec<AgentGroup> = agent_map.into_values().collect();
    for group in &mut agent_runs {
        group.revisions.sort_by(|a, b| {
            b.op_position
                .cmp(&a.op_position)
                .then_with(|| a.revision_id.cmp(&b.revision_id))
        });
    }
    agent_runs.sort_by(|a, b| a.run_id.cmp(&b.run_id));

    let mut warnings = Vec::new();
    if let Some(warning) = verify::tail_warning(&verification.report) {
        warnings.push(warning);
    }
    Ok(ProvenanceReport {
        revset: revset_expr.to_owned(),
        verification,
        warnings,
        human_signers,
        agent_runs,
    })
}

fn load_change_cached(
    repo: &Repo,
    id: &ObjectId,
    cache: &mut HashMap<ObjectId, Change>,
) -> Result<Change, CliError> {
    if let Some(change) = cache.get(id) {
        return Ok(change.clone());
    }
    let bytes = repo.store().get(id)?;
    let change = Change::decode(&bytes).map_err(KernelError::from)?;
    cache.insert(id.clone(), change.clone());
    Ok(change)
}

fn lookup_workload(
    repo: &Repo,
    idx: &OpIndex,
    position: usize,
    run: &[u8],
) -> Result<Option<Vec<u8>>, CliError> {
    let corrupt = || KernelError::Corrupt {
        index: u64::try_from(position).unwrap_or(u64::MAX),
    };
    let record = idx.operation(position).map_err(|err| match err {
        KernelError::Io(source) => CliError::Kernel(KernelError::Io(source)),
        _ => corrupt().into(),
    })?;
    Ok(record
        .delegation
        .as_deref()
        .and_then(|named| read_workload(repo, run, named)))
}

/// Escapes untrusted bytes for safe Markdown text: first applies
/// [`escape`] to strip control characters and non-ASCII bytes, then escapes
/// Markdown formatting metacharacters.
pub(crate) fn escape_markdown(bytes: &[u8]) -> String {
    let ascii = escape(bytes);
    let mut out = String::with_capacity(ascii.len());
    for ch in ascii.chars() {
        if matches!(ch, '`' | '*' | '_' | '[' | ']' | '<' | '>' | '|') {
            out.push('\\');
        }
        out.push(ch);
    }
    out
}

fn rev_word(count: usize) -> &'static str {
    if count == 1 {
        "revision"
    } else {
        "revisions"
    }
}

fn file_word(count: usize) -> &'static str {
    if count == 1 {
        "file"
    } else {
        "files"
    }
}

#[cfg_attr(not(test), allow(dead_code))]
fn render_text(report: &ProvenanceReport) -> String {
    render_text_styled(report, Style::plain())
}

fn render_text_styled(report: &ProvenanceReport, style: Style) -> String {
    let mut out = String::new();
    let _ = writeln!(
        out,
        "{} {} ({} {}: {} human, {} agent)",
        style.header("Provenance for"),
        style.branch_badge(&escape(report.revset.as_bytes())),
        report.total_revisions(),
        rev_word(report.total_revisions()),
        report.human_revision_count(),
        report.agent_revision_count(),
    );
    let _ = writeln!(
        out,
        "{} {} ({} operations, {} signers, {} objects)",
        style.header("Verification:"),
        style.ok("verified offline"),
        report.verification.operations,
        report.verification.signers.len(),
        report.verification.objects,
    );
    let _ = writeln!(
        out,
        "{} {}",
        style.header("Note:"),
        style.dim(ADVISORY_NOTE)
    );

    let _ = writeln!(
        out,
        "\n{}",
        style.header(&format!("Human signers ({}):", report.human_signers.len()))
    );
    if report.human_signers.is_empty() {
        let _ = writeln!(out, "  {}", style.dim("(none)"));
    } else {
        for group in &report.human_signers {
            let role = if group.is_you {
                style.signer_you("you")
            } else {
                style.signer_other("device")
            };
            let key_prefix =
                style.revision_id_unique(&hex_prefix(group.key_id.as_bytes(), HEX_PREFIX));
            let _ = writeln!(
                out,
                "  - {role} {key_prefix} ({} {}, {} {})",
                group.revisions.len(),
                rev_word(group.revisions.len()),
                group.changed_files.len(),
                file_word(group.changed_files.len()),
            );
            if !group.changed_files.is_empty() {
                let _ = writeln!(out, "    {}", style.header("changed files:"));
                for path in &group.changed_files {
                    let _ = writeln!(out, "      {}", style.path(&escape(path)));
                }
            }
            for rev in &group.revisions {
                let desc = if rev.description.is_empty() {
                    style.dim("(no description)")
                } else {
                    escape(&rev.description)
                };
                let _ = writeln!(
                    out,
                    "    rev {} {}  {}",
                    style.change_id_unique(&rev.change_id_prefix),
                    style.revision_id_unique(&rev.revision_prefix),
                    desc,
                );
            }
        }
    }

    let _ = writeln!(
        out,
        "\n{}",
        style.header(&format!("Agent runs ({}):", report.agent_runs.len()))
    );
    if report.agent_runs.is_empty() {
        let _ = writeln!(out, "  {}", style.dim("(none)"));
    } else {
        for group in &report.agent_runs {
            let run_hex = style.signer_agent(&hex::encode(&group.run_id));
            let key_prefix =
                style.revision_id_unique(&hex_prefix(group.key_id.as_bytes(), HEX_PREFIX));
            let workload = group
                .workload
                .as_deref()
                .map_or_else(|| style.dim("(workload unknown)"), escape);
            let _ = writeln!(
                out,
                "  - run {run_hex} (key {key_prefix}, workload {workload}, {} {}, {} {})",
                group.revisions.len(),
                rev_word(group.revisions.len()),
                group.changed_files.len(),
                file_word(group.changed_files.len()),
            );
            if !group.changed_files.is_empty() {
                let _ = writeln!(out, "    {}", style.header("changed files:"));
                for path in &group.changed_files {
                    let _ = writeln!(out, "      {}", style.path(&escape(path)));
                }
            }
            for rev in &group.revisions {
                let desc = if rev.description.is_empty() {
                    style.dim("(no description)")
                } else {
                    escape(&rev.description)
                };
                let _ = writeln!(
                    out,
                    "    rev {} {}  {}",
                    style.change_id_unique(&rev.change_id_prefix),
                    style.revision_id_unique(&rev.revision_prefix),
                    desc,
                );
            }
        }
    }

    out
}

fn render_markdown(report: &ProvenanceReport) -> String {
    let mut out = String::new();
    let _ = writeln!(
        out,
        "## Provenance Summary ({})",
        escape_markdown(report.revset.as_bytes())
    );
    let _ = writeln!(
        out,
        "- **Verification**: verified offline ({} operations, {} signers, {} objects)",
        report.verification.operations,
        report.verification.signers.len(),
        report.verification.objects,
    );
    let _ = writeln!(
        out,
        "- **Revisions**: {} total ({} human, {} agent)",
        report.total_revisions(),
        report.human_revision_count(),
        report.agent_revision_count(),
    );
    let _ = writeln!(out, "\n> Note: {ADVISORY_NOTE}");

    let _ = writeln!(out, "\n### Human Signers");
    if report.human_signers.is_empty() {
        let _ = writeln!(out, "_None_");
    } else {
        for group in &report.human_signers {
            let role = if group.is_you { "you" } else { "device" };
            let key_prefix = hex_prefix(group.key_id.as_bytes(), HEX_PREFIX);
            let _ = writeln!(
                out,
                "- **{role} `{key_prefix}`** — {} {}, {} {}",
                group.revisions.len(),
                rev_word(group.revisions.len()),
                group.changed_files.len(),
                file_word(group.changed_files.len()),
            );
            if !group.changed_files.is_empty() {
                let files: Vec<String> = group
                    .changed_files
                    .iter()
                    .map(|path| escape_markdown(path))
                    .collect();
                let _ = writeln!(out, "  - Changed files: {}", files.join(", "));
            }
            for rev in &group.revisions {
                let desc = if rev.description.is_empty() {
                    "_(no description)_".to_owned()
                } else {
                    escape_markdown(&rev.description)
                };
                let _ = writeln!(
                    out,
                    "  - `{}` `{}`: {}",
                    rev.change_id_prefix, rev.revision_prefix, desc
                );
            }
        }
    }

    let _ = writeln!(out, "\n### Agent Runs");
    if report.agent_runs.is_empty() {
        let _ = writeln!(out, "_None_");
    } else {
        for group in &report.agent_runs {
            let run_hex = hex::encode(&group.run_id);
            let key_prefix = hex_prefix(group.key_id.as_bytes(), HEX_PREFIX);
            let workload = group
                .workload
                .as_deref()
                .map_or_else(|| "(workload unknown)".to_owned(), escape_markdown);
            let _ = writeln!(
                out,
                "- **run `{run_hex}`** (key `{key_prefix}`, workload {workload}) — {} {}, {} {}",
                group.revisions.len(),
                rev_word(group.revisions.len()),
                group.changed_files.len(),
                file_word(group.changed_files.len()),
            );
            if !group.changed_files.is_empty() {
                let files: Vec<String> = group
                    .changed_files
                    .iter()
                    .map(|path| escape_markdown(path))
                    .collect();
                let _ = writeln!(out, "  - Changed files: {}", files.join(", "));
            }
            for rev in &group.revisions {
                let desc = if rev.description.is_empty() {
                    "_(no description)_".to_owned()
                } else {
                    escape_markdown(&rev.description)
                };
                let _ = writeln!(
                    out,
                    "  - `{}` `{}`: {}",
                    rev.change_id_prefix, rev.revision_prefix, desc
                );
            }
        }
    }

    out
}

fn write_revisions_json<S: JsonSink>(arr: &mut JsonArray<'_, S>, revisions: &[RevisionInfo]) {
    for rev in revisions {
        arr.object(|obj| {
            obj.field_str("change_id_prefix", &rev.change_id_prefix);
            obj.field_str("revision_prefix", &rev.revision_prefix);
            obj.field_str("revision_id", &rev.revision_id);
            obj.field_str("description", &escape_cow(&rev.description));
        });
    }
}

fn write_paths_json<S: JsonSink>(arr: &mut JsonArray<'_, S>, paths: &BTreeSet<Vec<u8>>) {
    for path in paths {
        arr.str(&escape_cow(path));
    }
}

fn to_u64(n: usize) -> u64 {
    u64::try_from(n).unwrap_or(u64::MAX)
}

fn write_report_json<S: JsonSink>(w: &mut JsonObject<'_, S>, report: &ProvenanceReport) {
    w.field_str("revset", &escape_cow(report.revset.as_bytes()));
    w.field_object("verification", |obj| {
        obj.field_str("status", "verified");
        obj.field_u64("operations", report.verification.operations);
        obj.field_u64("signers", to_u64(report.verification.signers.len()));
        obj.field_u64("objects", report.verification.objects);
        obj.field_u64("unknown_kind_objects", report.verification.not_decoded);
        obj.field_u64(
            "unrecovered_tail_bytes",
            report.verification.report.unrecovered_tail_bytes,
        );
    });
    w.field_array("warnings", |arr| {
        for warning in &report.warnings {
            arr.str(warning);
        }
    });
    w.field_str("advisory_note", ADVISORY_NOTE);
    w.field_object("summary", |obj| {
        obj.field_u64("total_revisions", to_u64(report.total_revisions()));
        obj.field_u64("human_revisions", to_u64(report.human_revision_count()));
        obj.field_u64("agent_revisions", to_u64(report.agent_revision_count()));
        obj.field_u64("human_signers", to_u64(report.human_signers.len()));
        obj.field_u64("agent_runs", to_u64(report.agent_runs.len()));
    });
    w.field_array("human_signers", |arr| {
        for group in &report.human_signers {
            arr.object(|obj| {
                obj.field_str("key_id", &hex::encode(group.key_id.as_bytes()));
                obj.field_str(
                    "key_id_prefix",
                    &hex_prefix(group.key_id.as_bytes(), HEX_PREFIX),
                );
                obj.field_bool("is_local_device", group.is_you);
                obj.field_u64("revision_count", to_u64(group.revisions.len()));
                obj.field_array("changed_files", |files| {
                    write_paths_json(files, &group.changed_files);
                });
                obj.field_array("revisions", |revs| {
                    write_revisions_json(revs, &group.revisions);
                });
            });
        }
    });
    w.field_array("agent_runs", |arr| {
        for group in &report.agent_runs {
            arr.object(|obj| {
                obj.field_str("run_id", &hex::encode(&group.run_id));
                obj.field_str("run_id_prefix", &hex_prefix(&group.run_id, RUN_PREFIX));
                obj.field_str("key_id", &hex::encode(group.key_id.as_bytes()));
                obj.field_str(
                    "key_id_prefix",
                    &hex_prefix(group.key_id.as_bytes(), HEX_PREFIX),
                );
                match group.workload.as_deref() {
                    Some(workload) => obj.field_str("workload", &escape_cow(workload)),
                    None => obj.field_null("workload"),
                }
                obj.field_u64("revision_count", to_u64(group.revisions.len()));
                obj.field_array("changed_files", |files| {
                    write_paths_json(files, &group.changed_files);
                });
                obj.field_array("revisions", |revs| {
                    write_revisions_json(revs, &group.revisions);
                });
            });
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;
    use pqvcs_kernel::log::ReadReport;

    fn sample_report() -> ProvenanceReport {
        let human_key = KeyId::from_slice(&[0x11; 48]).unwrap();
        let agent_key = KeyId::from_slice(&[0x22; 48]).unwrap();
        let mut human_files = BTreeSet::new();
        human_files.insert(b"src/main.rs".to_vec());
        let mut agent_files = BTreeSet::new();
        agent_files.insert(b"docs/[evil](http://x)_*`a`.md".to_vec());
        ProvenanceReport {
            revset: "main..@".to_owned(),
            verification: VerifySummary {
                operations: 4,
                signers: Vec::new(),
                objects: 12,
                object_counts: super::verify::ObjectKindCounts::default(),
                not_decoded: 0,
                report: ReadReport {
                    unrecovered_tail_bytes: 0,
                    unrecovered_tail_offset: 0,
                },
            },
            warnings: Vec::new(),
            human_signers: vec![HumanGroup {
                key_id: human_key,
                is_you: true,
                revisions: vec![RevisionInfo {
                    op_position: 1,
                    change_id_prefix: "kmnopqrs".to_owned(),
                    revision_prefix: "abcdef012345".to_owned(),
                    revision_id: "sha384:abcdef012345".to_owned(),
                    description: b"human edit\n<script>".to_vec(),
                }],
                changed_files: human_files,
            }],
            agent_runs: vec![AgentGroup {
                run_id: vec![0xaa; 16],
                key_id: agent_key,
                workload: Some(b"local:bot_*[1]".to_vec()),
                revisions: vec![RevisionInfo {
                    op_position: 2,
                    change_id_prefix: "tuvwxyzl".to_owned(),
                    revision_prefix: "012345abcdef".to_owned(),
                    revision_id: "sha384:012345abcdef".to_owned(),
                    description: b"agent `edit`".to_vec(),
                }],
                changed_files: agent_files,
            }],
        }
    }

    #[test]
    fn escape_markdown_escapes_control_bytes_and_markdown_metacharacters() {
        assert_eq!(
            escape_markdown(b"a_b*c`d[e](f)<g>|h\n\x1b"),
            "a\\_b\\*c\\`d\\[e\\](f)\\<g\\>\\|h\\x0a\\x1b"
        );
    }

    #[test]
    fn render_text_markdown_and_json_include_all_sections_and_escaping() {
        let report = sample_report();

        let text = render_text(&report);
        assert!(text.contains("Provenance for main..@ (2 revisions: 1 human, 1 agent)"));
        assert!(
            text.contains("Verification: verified offline (4 operations, 0 signers, 12 objects)")
        );
        assert!(text.contains(ADVISORY_NOTE));
        assert!(text.contains("you 111111111111"));
        assert!(text.contains("run aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"));
        assert!(text.contains("human edit\\x0a<script>"));
        assert!(text.contains("local:bot_*[1]"));

        let md = render_markdown(&report);
        assert!(md.contains("## Provenance Summary (main..@)"));
        assert!(md.contains("### Human Signers"));
        assert!(md.contains("### Agent Runs"));
        assert!(md.contains(ADVISORY_NOTE));
        assert!(md.contains("human edit\\x0a\\<script\\>"));
        assert!(md.contains("docs/\\[evil\\](http://x)\\_\\*\\`a\\`.md"));
        assert!(md.contains("local:bot\\_\\*\\[1\\]"));

        let envelope = json::success_stream("provenance", 1024, |w| {
            w.object(|obj| write_report_json(obj, &report));
        });
        assert!(envelope.starts_with(
            "{\"schema\":\"ordinality.cli.v1\",\"command\":\"provenance\",\"ok\":true,\"data\":{"
        ));
        assert!(envelope.contains("\"status\":\"verified\""));
        assert!(envelope.contains("\"human_revisions\":1"));
        assert!(envelope.contains("\"agent_revisions\":1"));
        assert!(envelope.contains("\"run_id\":\"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\""));
    }

    #[test]
    fn render_text_styled_emits_ansi_when_colored_and_matches_plain_when_plain() {
        let report = sample_report();
        let plain = render_text_styled(&report, Style::plain());
        assert_eq!(plain, render_text(&report));
        assert!(!plain.contains('\x1b'));

        let colored = render_text_styled(&report, Style::colored());
        assert!(colored.contains("\x1b[1mProvenance for\x1b[0m"));
        assert!(colored.contains("\x1b[1;36mmain..@\x1b[0m"));
        assert!(colored.contains("\x1b[1;32mverified offline\x1b[0m"));
        assert!(colored.contains("\x1b[32myou\x1b[0m"));
        assert!(colored.contains("\x1b[1;35mkmnopqrs\x1b[0m"));
        assert!(colored.contains("\x1b[35msrc/main.rs\x1b[0m"));
        assert!(colored.contains("\x1b[36maaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\x1b[0m"));

        let md = render_markdown(&report);
        assert!(!md.contains('\x1b'));
    }
}
