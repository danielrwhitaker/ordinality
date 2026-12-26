//! `ord bugreport [--output <PATH>] [--json]`: sanitized diagnostic bundle generator.
//!
//! Collects read-only environment, binary version, non-secret `.ord/config`,
//! recent operation metadata, and `ord verify` status while automatically
//! redacting home directories, repository absolute paths, environment tokens,
//! and all key material. Never reads private key files, `Secret_Key_Text`, or
//! working-copy file contents, and never mutates `.ord/`.

use std::fmt::Write as _;
use std::fs;
use std::path::{Path, PathBuf};

use clap::Args;
use pqvcs_kernel::crypto::keys::Profile;
use pqvcs_kernel::log::OpLogFile;
use pqvcs_kernel::record::{op_id, LocalOperationRecord};

use super::log::{format_time, print as print_stdout, type_name};
use super::save::id_prefix;
use super::verify::verify_repo;
use super::RunContext;
use crate::error::CliError;
use crate::git::colocate;
use crate::json::{self, Json};
use crate::repo::{Config, LockMode, Repo};

/// Maximum number of recent operations included in a bug report.
const RECENT_OPS_LIMIT: usize = 10;

/// Arguments of `ord bugreport`.
#[derive(Debug, Args)]
pub struct BugreportArgs {
    /// Write the diagnostic bundle to `<PATH>` instead of standard output.
    #[arg(short = 'o', long, value_name = "PATH")]
    pub output: Option<PathBuf>,
}

#[derive(Debug, Clone)]
struct RecentOpSummary {
    position: u64,
    op_id: String,
    op_type: String,
    time_ms: u64,
    is_agent: bool,
}

#[derive(Debug, Clone)]
enum VerifyDiagnostic {
    Passed {
        operations: u64,
        signers: u64,
        objects: u64,
        unrecovered_tail_bytes: u64,
    },
    Failed {
        position: Option<u64>,
        reason: String,
    },
}

#[derive(Debug, Clone)]
struct RepoDiagnostic {
    config: ConfigDiagnostic,
    git_colocated: bool,
    recent_ops: Vec<RecentOpSummary>,
    oplog_corruption_index: Option<u64>,
    verify: VerifyDiagnostic,
}

#[derive(Debug, Clone)]
struct ConfigDiagnostic {
    format: u64,
    hash: String,
    profile: &'static str,
    case_insensitive: bool,
    normalization: String,
    max_new_file_size: u64,
    git_provenance_trailers: bool,
    mergetool: Option<String>,
    pre_save_hook_configured: bool,
    allow_tracked_pre_save_hook: bool,
    git_pre_commit_hook: bool,
}

impl ConfigDiagnostic {
    fn from_config(cfg: &Config, extra_paths: &[PathBuf]) -> Self {
        let profile = match cfg.profile {
            Profile::Default => "default",
            Profile::Strict => "strict",
        };
        let mergetool = cfg
            .mergetool
            .as_deref()
            .map(|value| redact_text(value, extra_paths));
        Self {
            format: cfg.format,
            hash: cfg.hash.name().to_owned(),
            profile,
            case_insensitive: cfg.case_insensitive,
            normalization: cfg.normalization.as_str().to_owned(),
            max_new_file_size: cfg.max_new_file_size,
            git_provenance_trailers: cfg.git_provenance_trailers,
            mergetool,
            pre_save_hook_configured: cfg.pre_save_hook.is_some(),
            allow_tracked_pre_save_hook: cfg.allow_tracked_pre_save_hook,
            git_pre_commit_hook: cfg.git_pre_commit_hook,
        }
    }
}

/// Generates a sanitized diagnostic bundle in Markdown or JSON.
pub fn bugreport(args: &BugreportArgs, ctx: &RunContext) -> Result<(), CliError> {
    let mut extra_paths: Vec<PathBuf> = Vec::new();
    let repo_diag = match ctx.open_repo(LockMode::Read) {
        Ok(repo) => {
            extra_paths.push(repo.root().to_path_buf());
            extra_paths.push(repo.dir().to_path_buf());
            Some(collect_repo_diagnostic(&repo, &extra_paths))
        }
        Err(CliError::NoRepository) => None,
        Err(err) => {
            // Still produce a useful diagnostic bundle even if opening `.ord` fails.
            let reason = redact_text(&err.to_string(), &extra_paths);
            return emit_open_error_report(args, ctx, &reason);
        }
    };

    let key_dir_env_set = std::env::var_os("PQVCS_KEY_DIR").is_some();
    let output_text = if ctx.is_json() {
        render_json(repo_diag.as_ref(), key_dir_env_set)
    } else {
        render_markdown(repo_diag.as_ref(), key_dir_env_set)
    };
    let sanitized = redact_text(&output_text, &extra_paths);
    write_output(args.output.as_deref(), ctx, &sanitized)
}

fn emit_open_error_report(
    args: &BugreportArgs,
    ctx: &RunContext,
    error_reason: &str,
) -> Result<(), CliError> {
    let key_dir_env_set = std::env::var_os("PQVCS_KEY_DIR").is_some();
    let text = if ctx.is_json() {
        json::success(
            "bugreport",
            Json::Object(vec![
                ("product", Json::text("Ordinality")),
                ("binary", Json::text("ord")),
                ("version", Json::text(env!("CARGO_PKG_VERSION"))),
                ("os", Json::text(std::env::consts::OS)),
                ("arch", Json::text(std::env::consts::ARCH)),
                ("family", Json::text(std::env::consts::FAMILY)),
                ("pqvcs_key_dir_set", Json::Bool(key_dir_env_set)),
                ("repository_found", Json::Bool(false)),
                ("repository_open_error", Json::text(error_reason)),
            ]),
        )
    } else {
        format!(
            "# Ordinality Bug Report\n\n\
             ## Environment\n\
             - Product: Ordinality (`ord` {})\n\
             - Platform: {} / {} ({})\n\
             - `PQVCS_KEY_DIR` set: {}\n\n\
             ## Repository\n\
             - Status: failed to open repository ({error_reason})\n",
            env!("CARGO_PKG_VERSION"),
            std::env::consts::OS,
            std::env::consts::ARCH,
            std::env::consts::FAMILY,
            if key_dir_env_set { "yes" } else { "no" },
        )
    };
    let sanitized = redact_text(&text, &[]);
    write_output(args.output.as_deref(), ctx, &sanitized)
}

fn collect_repo_diagnostic(repo: &Repo, extra_paths: &[PathBuf]) -> RepoDiagnostic {
    let config = ConfigDiagnostic::from_config(repo.config(), extra_paths);
    let git_colocated = colocate::is_colocated(repo);
    let (recent_ops, oplog_corruption_index) = collect_recent_ops(repo);
    let verify = match verify_repo(repo) {
        Ok(summary) => VerifyDiagnostic::Passed {
            operations: summary.operations,
            signers: u64::try_from(summary.signers.len()).unwrap_or(u64::MAX),
            objects: summary.objects,
            unrecovered_tail_bytes: summary.report.unrecovered_tail_bytes,
        },
        Err(CliError::Verify { position, reason }) => VerifyDiagnostic::Failed {
            position: Some(position),
            reason: redact_text(&reason, extra_paths),
        },
        Err(err) => VerifyDiagnostic::Failed {
            position: None,
            reason: redact_text(&err.to_string(), extra_paths),
        },
    };
    RepoDiagnostic {
        config,
        git_colocated,
        recent_ops,
        oplog_corruption_index,
        verify,
    }
}

fn collect_recent_ops(repo: &Repo) -> (Vec<RecentOpSummary>, Option<u64>) {
    if repo.verify_oplog_owner().is_err() {
        return (Vec::new(), None);
    }
    let oplog_path = repo.dir().join("oplog");
    let Ok(scan) = OpLogFile::scan_read_only_prefix(&oplog_path) else {
        return (Vec::new(), None);
    };
    let alg = repo.config().hash;
    let total = scan.records().len();
    let start = total.saturating_sub(RECENT_OPS_LIMIT);
    let mut recent = Vec::new();
    for (offset, stored) in scan.records().iter().skip(start).enumerate() {
        let position = u64::try_from(start.saturating_add(offset)).unwrap_or(u64::MAX);
        if let Ok(signed) = stored.to_signed::<LocalOperationRecord>()
            && let Ok(rec) = signed.decode_record()
        {
            let id = op_id(&signed, alg);
            recent.push(RecentOpSummary {
                position,
                op_id: id_prefix(&id),
                op_type: type_name(rec.operation_type),
                time_ms: rec.client_time,
                is_agent: rec.delegation.is_some() || rec.agent_run.is_some(),
            });
        }
    }
    recent.reverse();
    (recent, scan.corruption())
}

fn render_markdown(repo: Option<&RepoDiagnostic>, key_dir_env_set: bool) -> String {
    let mut out = String::new();
    let _ = writeln!(out, "# Ordinality Bug Report");
    let _ = writeln!(out);
    let _ = writeln!(out, "## Environment");
    let _ = writeln!(
        out,
        "- Product: Ordinality (`ord` {})",
        env!("CARGO_PKG_VERSION")
    );
    let _ = writeln!(
        out,
        "- Platform: {} / {} ({})",
        std::env::consts::OS,
        std::env::consts::ARCH,
        std::env::consts::FAMILY
    );
    let _ = writeln!(
        out,
        "- `PQVCS_KEY_DIR` set: {}",
        if key_dir_env_set { "yes" } else { "no" }
    );
    let _ = writeln!(out);

    let Some(diag) = repo else {
        let _ = writeln!(out, "## Repository");
        let _ = writeln!(
            out,
            "- Status: not inside an `ord` repository (no `.ord` directory found)"
        );
        return out;
    };

    let _ = writeln!(out, "## Repository Configuration (Redacted)");
    let _ = writeln!(out, "- format: {}", diag.config.format);
    let _ = writeln!(out, "- hash: {}", diag.config.hash);
    let _ = writeln!(out, "- profile: {}", diag.config.profile);
    let _ = writeln!(out, "- case_insensitive: {}", diag.config.case_insensitive);
    let _ = writeln!(out, "- normalization: {}", diag.config.normalization);
    let _ = writeln!(
        out,
        "- max_new_file_size: {}",
        diag.config.max_new_file_size
    );
    let _ = writeln!(
        out,
        "- git_provenance_trailers: {}",
        diag.config.git_provenance_trailers
    );
    let _ = writeln!(
        out,
        "- mergetool: {}",
        diag.config.mergetool.as_deref().unwrap_or("(default)")
    );
    let _ = writeln!(
        out,
        "- pre_save_hook: {}",
        if diag.config.pre_save_hook_configured {
            "<configured>"
        } else {
            "(none)"
        }
    );
    let _ = writeln!(
        out,
        "- allow_tracked_pre_save_hook: {}",
        diag.config.allow_tracked_pre_save_hook
    );
    let _ = writeln!(
        out,
        "- git_pre_commit_hook: {}",
        diag.config.git_pre_commit_hook
    );
    let _ = writeln!(out, "- git_colocated: {}", diag.git_colocated);
    let _ = writeln!(out);

    let _ = writeln!(out, "## Verification Status (`ord verify`, read-only)");
    match &diag.verify {
        VerifyDiagnostic::Passed {
            operations,
            signers,
            objects,
            unrecovered_tail_bytes,
        } => {
            let _ = writeln!(out, "- Status: passed");
            let _ = writeln!(out, "- Operations verified: {operations}");
            let _ = writeln!(out, "- Signers: {signers}");
            let _ = writeln!(out, "- Objects verified: {objects}");
            let _ = writeln!(out, "- Unrecovered tail bytes: {unrecovered_tail_bytes}");
        }
        VerifyDiagnostic::Failed { position, reason } => {
            let _ = writeln!(out, "- Status: failed");
            if let Some(pos) = position {
                let _ = writeln!(out, "- Failing operation position: {pos}");
            }
            let _ = writeln!(out, "- Reason: {reason}");
        }
    }
    if let Some(idx) = diag.oplog_corruption_index {
        let _ = writeln!(out, "- Oplog frame corruption boundary: operation {idx}");
    }
    let _ = writeln!(out);

    let _ = writeln!(
        out,
        "## Recent Operations (up to {RECENT_OPS_LIMIT}, newest first)"
    );
    if diag.recent_ops.is_empty() {
        let _ = writeln!(out, "- (none)");
    } else {
        for op in &diag.recent_ops {
            let role = if op.is_agent { "agent" } else { "device" };
            let _ = writeln!(
                out,
                "- #{} {} | {} | {} | {}",
                op.position,
                op.op_id,
                op.op_type,
                role,
                format_time(op.time_ms),
            );
        }
    }

    out
}

fn render_json(repo: Option<&RepoDiagnostic>, key_dir_env_set: bool) -> String {
    let repo_json = match repo {
        None => Json::Null,
        Some(diag) => {
            let verify_json = match &diag.verify {
                VerifyDiagnostic::Passed {
                    operations,
                    signers,
                    objects,
                    unrecovered_tail_bytes,
                } => Json::Object(vec![
                    ("status", Json::text("passed")),
                    ("operations", Json::Number(*operations)),
                    ("signers", Json::Number(*signers)),
                    ("objects", Json::Number(*objects)),
                    (
                        "unrecovered_tail_bytes",
                        Json::Number(*unrecovered_tail_bytes),
                    ),
                ]),
                VerifyDiagnostic::Failed { position, reason } => Json::Object(vec![
                    ("status", Json::text("failed")),
                    ("position", position.map_or(Json::Null, Json::Number)),
                    ("reason", Json::text(reason)),
                ]),
            };
            let recent_json = Json::Array(
                diag.recent_ops
                    .iter()
                    .map(|op| {
                        Json::Object(vec![
                            ("position", Json::Number(op.position)),
                            ("op_id", Json::text(&op.op_id)),
                            ("op_type", Json::text(&op.op_type)),
                            ("time_ms", Json::Number(op.time_ms)),
                            ("is_agent", Json::Bool(op.is_agent)),
                        ])
                    })
                    .collect(),
            );
            Json::Object(vec![
                (
                    "config",
                    Json::Object(vec![
                        ("format", Json::Number(diag.config.format)),
                        ("hash", Json::text(&diag.config.hash)),
                        ("profile", Json::text(diag.config.profile)),
                        ("case_insensitive", Json::Bool(diag.config.case_insensitive)),
                        ("normalization", Json::text(&diag.config.normalization)),
                        (
                            "max_new_file_size",
                            Json::Number(diag.config.max_new_file_size),
                        ),
                        (
                            "git_provenance_trailers",
                            Json::Bool(diag.config.git_provenance_trailers),
                        ),
                        (
                            "mergetool",
                            Json::opt_text(diag.config.mergetool.as_deref()),
                        ),
                        (
                            "pre_save_hook_configured",
                            Json::Bool(diag.config.pre_save_hook_configured),
                        ),
                        (
                            "allow_tracked_pre_save_hook",
                            Json::Bool(diag.config.allow_tracked_pre_save_hook),
                        ),
                        (
                            "git_pre_commit_hook",
                            Json::Bool(diag.config.git_pre_commit_hook),
                        ),
                    ]),
                ),
                ("git_colocated", Json::Bool(diag.git_colocated)),
                (
                    "oplog_corruption_index",
                    diag.oplog_corruption_index.map_or(Json::Null, Json::Number),
                ),
                ("verify", verify_json),
                ("recent_operations", recent_json),
            ])
        }
    };

    json::success(
        "bugreport",
        Json::Object(vec![
            ("product", Json::text("Ordinality")),
            ("binary", Json::text("ord")),
            ("version", Json::text(env!("CARGO_PKG_VERSION"))),
            ("package", Json::text("pqvcs-cli")),
            ("os", Json::text(std::env::consts::OS)),
            ("arch", Json::text(std::env::consts::ARCH)),
            ("family", Json::text(std::env::consts::FAMILY)),
            ("pqvcs_key_dir_set", Json::Bool(key_dir_env_set)),
            ("repository_found", Json::Bool(repo.is_some())),
            ("repository", repo_json),
        ]),
    )
}

fn write_output(path: Option<&Path>, ctx: &RunContext, content: &str) -> Result<(), CliError> {
    match path {
        Some(target) => {
            let resolved = ctx.resolve_external(target);
            fs::write(&resolved, content.as_bytes()).map_err(|source| CliError::Io {
                path: resolved,
                source,
            })?;
            Ok(())
        }
        None => print_stdout(content, ctx),
    }
}

/// Redacts home directories, repository absolute paths, environment tokens,
/// credentials, and key material from diagnostic text.
pub(crate) fn redact_text(input: &str, extra_paths: &[PathBuf]) -> String {
    let mut out = input.to_owned();

    // 1. Redact explicit repository / extra paths (longest first so nested paths match cleanly).
    let mut paths: Vec<String> = extra_paths
        .iter()
        .filter_map(|p| p.to_str().map(str::to_owned))
        .filter(|s| !s.is_empty())
        .collect();
    paths.sort_by_key(|a| std::cmp::Reverse(a.len()));
    for path in &paths {
        out = out.replace(path, "<REPO>");
        let forward = path.replace('\\', "/");
        if forward != *path {
            out = out.replace(&forward, "<REPO>");
        }
    }

    // 2. Redact current environment home directories.
    for var in ["HOME", "USERPROFILE"] {
        if let Ok(home) = std::env::var(var)
            && !home.is_empty()
            && home != "/"
        {
            let trimmed = home.trim_end_matches(['/', '\\']);
            if !trimmed.is_empty() {
                out = out.replace(trimmed, "<HOME>");
                let forward = trimmed.replace('\\', "/");
                if forward != trimmed {
                    out = out.replace(&forward, "<HOME>");
                }
            }
        }
    }

    // 3. Redact generic OS home directory prefixes (`/home/<user>`, `/Users/<user>`, `C:\Users\<user>`).
    out = redact_home_patterns(&out);

    // 4. Redact PEM / armored key blocks and Secret_Key_Text markers.
    out = redact_pem_blocks(&out);
    out = redact_secret_key_lines(&out);

    // 5. Redact common tokens, Bearer headers, AWS keys, URL credentials, and secret assignments.
    out = redact_tokens_and_secrets(&out);

    out
}

fn redact_home_patterns(input: &str) -> String {
    let mut result = String::with_capacity(input.len());
    let bytes = input.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        let rest = &input[i..];
        if let Some(after) = rest
            .strip_prefix("/home/")
            .or_else(|| rest.strip_prefix("/Users/"))
        {
            let user_len = after
                .bytes()
                .take_while(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
                .count();
            if user_len > 0 {
                let prefix_len = if rest.starts_with("/home/") { 6 } else { 7 };
                result.push_str("<HOME>");
                i = i.saturating_add(prefix_len).saturating_add(user_len);
                continue;
            }
        }
        // Windows drive home path: `X:\Users\<user>` or `X:/Users/<user>`
        if bytes.get(i).is_some_and(u8::is_ascii_alphabetic)
            && bytes.get(i.saturating_add(1)) == Some(&b':')
        {
            let after_drive = &input[i.saturating_add(2)..];
            if let Some(after) = after_drive
                .strip_prefix("\\Users\\")
                .or_else(|| after_drive.strip_prefix("/Users/"))
            {
                let user_len = after
                    .bytes()
                    .take_while(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
                    .count();
                if user_len > 0 {
                    result.push_str("<HOME>");
                    i = i.saturating_add(2 + 7).saturating_add(user_len);
                    continue;
                }
            }
        }
        if let Some(ch) = rest.chars().next() {
            result.push(ch);
            i = i.saturating_add(ch.len_utf8());
        } else {
            break;
        }
    }
    result
}

fn redact_pem_blocks(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let mut rest = input;
    while let Some(begin_idx) = rest.find("-----BEGIN ") {
        out.push_str(&rest[..begin_idx]);
        let after_begin = &rest[begin_idx..];
        if let Some(end_idx) = after_begin.find("-----END ") {
            let after_end = &after_begin[end_idx..];
            if let Some(close_idx) = after_end.find("-----") {
                let tail = &after_end[close_idx.saturating_add(5)..];
                if let Some(final_dashes) = tail.find("-----") {
                    out.push_str("<REDACTED_KEY>");
                    rest = &tail[final_dashes.saturating_add(5)..];
                    continue;
                }
            }
        }
        out.push_str("<REDACTED_KEY>");
        return out;
    }
    out.push_str(rest);
    out
}

fn redact_secret_key_lines(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for chunk in input.split_inclusive('\n') {
        let lower = chunk.to_ascii_lowercase();
        if lower.contains("secret_key_text")
            || lower.contains("pqvcs/secretkey/")
            || lower.contains("private_key")
            || lower.contains("private key")
        {
            out.push_str("<REDACTED_KEY>");
            if chunk.ends_with('\n') {
                out.push('\n');
            }
        } else {
            out.push_str(chunk);
        }
    }
    out
}

fn redact_tokens_and_secrets(input: &str) -> String {
    let mut out = redact_prefixed_tokens(
        input,
        &[
            "ghp_",
            "gho_",
            "ghu_",
            "ghs_",
            "ghr_",
            "github_pat_",
            "AKIA",
            "sk-",
            "xoxb-",
            "xoxp-",
        ],
    );
    out = redact_bearer_tokens(&out);
    out = redact_url_credentials(&out);
    out = redact_secret_assignments(&out);
    out
}

fn is_token_char(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.' | b'+' | b'/' | b'=')
}

fn redact_prefixed_tokens(input: &str, prefixes: &[&str]) -> String {
    let mut out = String::with_capacity(input.len());
    let mut i = 0;
    while i < input.len() {
        let rest = &input[i..];
        let matched = prefixes.iter().find_map(|prefix| {
            let after = rest.strip_prefix(prefix)?;
            let tail_len = after.bytes().take_while(|b| is_token_char(*b)).count();
            (tail_len >= 8).then_some(prefix.len().saturating_add(tail_len))
        });
        if let Some(len) = matched {
            out.push_str("<REDACTED_TOKEN>");
            i = i.saturating_add(len);
        } else if let Some(ch) = rest.chars().next() {
            out.push(ch);
            i = i.saturating_add(ch.len_utf8());
        } else {
            break;
        }
    }
    out
}

fn redact_bearer_tokens(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let mut i = 0;
    while i < input.len() {
        let rest = &input[i..];
        if rest.len() >= 7 && rest[..7].eq_ignore_ascii_case("bearer ") {
            let after = &rest[7..];
            let tok_len = after.bytes().take_while(|b| is_token_char(*b)).count();
            if tok_len > 0 {
                out.push_str("Bearer <REDACTED_TOKEN>");
                i = i.saturating_add(7).saturating_add(tok_len);
                continue;
            }
        }
        if let Some(ch) = rest.chars().next() {
            out.push(ch);
            i = i.saturating_add(ch.len_utf8());
        } else {
            break;
        }
    }
    out
}

fn redact_url_credentials(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let mut rest = input;
    while let Some(scheme_pos) = rest.find("://") {
        let after_scheme_idx = scheme_pos.saturating_add(3);
        let after_scheme = &rest[after_scheme_idx..];
        let authority_end = after_scheme
            .find(['/', ' ', '\t', '\n', '\r', '"', '\''])
            .unwrap_or(after_scheme.len());
        let authority = &after_scheme[..authority_end];
        if let Some(at_pos) = authority.rfind('@') {
            out.push_str(&rest[..after_scheme_idx]);
            out.push_str("<REDACTED>@");
            rest = &after_scheme[at_pos.saturating_add(1)..];
        } else {
            out.push_str(&rest[..after_scheme_idx.saturating_add(authority_end)]);
            rest = &after_scheme[authority_end..];
        }
    }
    out.push_str(rest);
    out
}

fn redact_secret_assignments(input: &str) -> String {
    let secret_keys = [
        "TOKEN", "SECRET", "PASSWORD", "PASSWD", "API_KEY", "AUTH_KEY",
    ];
    let mut out = String::with_capacity(input.len());
    for chunk in input.split_inclusive('\n') {
        let line = chunk.strip_suffix('\n').unwrap_or(chunk);
        let has_nl = chunk.ends_with('\n');
        let mut replaced = None;
        if let Some(eq_idx) = line.find('=') {
            let lhs = line[..eq_idx].trim();
            let lhs_upper = lhs.to_ascii_uppercase();
            if secret_keys.iter().any(|k| lhs_upper.contains(k))
                && !line[eq_idx.saturating_add(1)..].trim().is_empty()
            {
                replaced = Some(format!("{}=<REDACTED>", &line[..eq_idx]));
            }
        }
        if let Some(r) = replaced {
            out.push_str(&r);
        } else {
            out.push_str(line);
        }
        if has_nl {
            out.push('\n');
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn redact_text_scrubs_home_and_repo_paths() {
        let repo = PathBuf::from("/tmp/ord-secret-project");
        let raw = "repo=/tmp/ord-secret-project/src/main.rs home=/home/alice/.config/ord win=C:\\Users\\bob\\repo mac=/Users/alice/work";
        let clean = redact_text(raw, &[repo]);
        assert!(!clean.contains("ord-secret-project"), "{clean}");
        assert!(!clean.contains("/home/alice"), "{clean}");
        assert!(!clean.contains("C:\\Users\\bob"), "{clean}");
        assert!(!clean.contains("/Users/alice"), "{clean}");
        assert!(clean.contains("<REPO>/src/main.rs"), "{clean}");
        assert!(clean.contains("<HOME>/.config/ord"), "{clean}");
        assert!(clean.contains("<HOME>\\repo"), "{clean}");
        assert!(clean.contains("<HOME>/work"), "{clean}");
    }

    #[test]
    fn redact_text_scrubs_keys_and_tokens() {
        let pem_begin = format!("-----{} {}-----", "BEGIN", "PRIVATE KEY");
        let pem_end = format!("-----{} {}-----", "END", "PRIVATE KEY");
        let pem_body = ["SYNTHETIC", "TEST", "PEM", "BODY", "0123456789"].join("");
        let secret_key_line = format!("Secret_Key_Text: pqvcs/{}/v1/test000", "secretkey");
        let bearer_tok = format!("{}.payload.sig", "eyJhbGciOiJIUzI1NiJ9");
        let gh_tok = format!("{}_{}", "ghp", "1234567890abcdefghijklmnopqrstuvwxyz");
        let raw = format!(
            "{pem_begin}\n{pem_body}\n{pem_end}\n{secret_key_line}\nAuthorization: Bearer {bearer_tok}\ntoken={gh_tok}\nGH_TOKEN=super_secret_value\nurl=https://alice:hunter2@github.com/Ordinality-Labs/ordinality.git\n"
        );
        let clean = redact_text(&raw, &[]);
        assert!(!clean.contains(&pem_body), "{clean}");
        assert!(!clean.contains("pqvcs/secretkey/v1/test000"), "{clean}");
        assert!(!clean.contains("eyJhbGciOiJIUzI1NiJ9"), "{clean}");
        assert!(!clean.contains("ghp_1234567890"), "{clean}");
        assert!(!clean.contains("super_secret_value"), "{clean}");
        assert!(!clean.contains("hunter2"), "{clean}");
        assert!(clean.contains("<REDACTED_KEY>"), "{clean}");
        assert!(clean.contains("Bearer <REDACTED_TOKEN>"), "{clean}");
        assert!(clean.contains("https://<REDACTED>@github.com"), "{clean}");
    }
}
