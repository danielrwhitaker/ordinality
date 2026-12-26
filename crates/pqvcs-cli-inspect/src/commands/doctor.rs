//! `ord doctor [--json]`: strictly read-only, non-blocking diagnostics for
//! local environment, device key store, preferences, Git binary/colocation,
//! repository health, and stranded local work across all seven M9b R13 orphan
//! classes (SCRUM-333).
//!
//! Strictly read-only: when inside a repository, opens it via
//! [`Repo::open_read_only_nonblocking`], opens the operation index read-only,
//! scans unsaved working-copy edits through an ephemeral `ScanOverlayStore`,
//! and never mutates `.ord` or blocks behind an active writer.

use std::fmt::Write as _;
use std::fs;
use std::path::PathBuf;

use clap::Args;
use pqvcs_kernel::crypto::keys::Profile;

use super::orphan::{self, OrphanClass, OrphanReport, WorkingCopyMetadataStatus};
use super::RunContext;
use crate::display::escape;
use crate::error::CliError;
use crate::git::binary::Git;
use crate::git::colocate;
use crate::json::{self, Json};
use crate::keys::ensure_key_store_outside_repo;
use crate::prefs::{global_preferences_path, LayeredPreferences, PrefKey};
use crate::repo::Repo;

/// Payload schema identifier inside the `ordinality.cli.v1` envelope.
pub(crate) const DOCTOR_PAYLOAD_SCHEMA: &str = "ordinality.doctor.v1";

/// Arguments of `ord doctor`.
#[derive(Debug, Default, Args)]
pub struct DoctorArgs {
    /// Exit with status 1 if any check error or orphan item is found.
    #[arg(long)]
    strict: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum CheckStatus {
    Ok,
    Warn,
    Error,
    Info,
}

impl CheckStatus {
    const fn as_str(self) -> &'static str {
        match self {
            Self::Ok => "ok",
            Self::Warn => "warn",
            Self::Error => "error",
            Self::Info => "info",
        }
    }

    const fn label(self) -> &'static str {
        match self {
            Self::Ok => "ok",
            Self::Warn => "warn",
            Self::Error => "error",
            Self::Info => "info",
        }
    }
}

#[derive(Debug)]
struct DoctorCheck {
    name: &'static str,
    status: CheckStatus,
    message: String,
}

/// Runs `ord doctor` in strictly read-only, non-blocking mode, checking the
/// local environment (device key store, preferences, Git) and, when inside an
/// `.ord` repository, repository health and stranded local work.
pub fn doctor(args: &DoctorArgs, ctx: &RunContext) -> Result<(), CliError> {
    let presentation = ctx.presentation();
    let work_dir = ctx.repo_dir();
    presentation.verbose(&format!(
        "running doctor in {}",
        escape(work_dir.as_os_str().as_encoded_bytes())
    ));

    let mut checks = Vec::with_capacity(4);

    // 1. Device key store check.
    let key_store = match ctx.key_store() {
        Ok(store) => {
            let dir_display = escape(store.dir().as_os_str().as_encoded_bytes());
            let message = match fs::metadata(store.dir()) {
                Ok(meta) if meta.is_dir() => {
                    format!("device key store directory ready at {dir_display}")
                }
                Ok(_) => {
                    checks.push(DoctorCheck {
                        name: "keystore",
                        status: CheckStatus::Error,
                        message: format!("device key store path is not a directory: {dir_display}"),
                    });
                    return emit_report(ctx, false, &checks, None, args.strict);
                }
                Err(_) => {
                    format!("device key store path {dir_display} (will be created on first init)")
                }
            };
            checks.push(DoctorCheck {
                name: "keystore",
                status: CheckStatus::Ok,
                message,
            });
            Some(store)
        }
        Err(err) => {
            checks.push(DoctorCheck {
                name: "keystore",
                status: CheckStatus::Error,
                message: err.to_string(),
            });
            None
        }
    };

    // 2. Repository discovery, read-only health check, and M9b R13 orphan scan.
    let mut in_repository = false;
    let mut discovered_repo_dir: Option<PathBuf> = None;
    let mut opened_repo: Option<Repo> = None;
    let mut orphan_report: Option<OrphanReport> = None;

    match Repo::discover_dir(work_dir) {
        Ok(None) => {
            checks.push(DoctorCheck {
                name: "repository",
                status: CheckStatus::Info,
                message: "not inside an ord repository".to_owned(),
            });
        }
        Ok(Some(repo_dir)) => {
            in_repository = true;
            discovered_repo_dir = Some(repo_dir);
            match Repo::open_read_only_nonblocking(work_dir) {
                Ok((repo, lock_status)) => {
                    let root_display = escape(repo.root().as_os_str().as_encoded_bytes());
                    let key_outside = match &key_store {
                        Some(store) => {
                            ensure_key_store_outside_repo(repo.root(), store).map(|_| ())
                        }
                        None => Ok(()),
                    };
                    match (key_outside, super::open_index_read_only(&repo)) {
                        (Err(err), _) => {
                            checks.push(DoctorCheck {
                                name: "repository",
                                status: CheckStatus::Error,
                                message: format!("repository at {root_display}: {err}"),
                            });
                        }
                        (Ok(()), Err(err)) => {
                            checks.push(DoctorCheck {
                                name: "repository",
                                status: CheckStatus::Error,
                                message: format!("repository at {root_display}: {err}"),
                            });
                        }
                        (Ok(()), Ok(idx)) => {
                            let profile = match repo.config().profile {
                                Profile::Default => "default",
                                Profile::Strict => "strict",
                            };
                            let hash = repo.config().hash.name();
                            let ops = idx.ops().len();
                            checks.push(DoctorCheck {
                                name: "repository",
                                status: CheckStatus::Ok,
                                message: format!(
                                    "healthy at {root_display} (profile={profile}, hash={hash}, ops={ops})"
                                ),
                            });
                            match orphan::scan_repo(&repo, &idx, lock_status) {
                                Ok(report) => {
                                    match &report.metadata_status {
                                        WorkingCopyMetadataStatus::Ok => {}
                                        WorkingCopyMetadataStatus::Warn(msg) => {
                                            checks.push(DoctorCheck {
                                                name: "working_copy_cache",
                                                status: CheckStatus::Warn,
                                                message: format!(
                                                    "{msg}; will compact automatically on next save, or run 'ord verify --repair'"
                                                ),
                                            });
                                        }
                                        WorkingCopyMetadataStatus::Error(msg) => {
                                            checks.push(DoctorCheck {
                                                name: "working_copy_cache",
                                                status: CheckStatus::Error,
                                                message: format!(
                                                    "{msg}; run 'ord verify --repair --dry-run' or 'ord verify --repair'"
                                                ),
                                            });
                                        }
                                    }
                                    orphan_report = Some(report);
                                }
                                Err(err) => {
                                    checks.push(DoctorCheck {
                                        name: "working_copy_cache",
                                        status: CheckStatus::Error,
                                        message: format!(
                                            "{err}; run 'ord verify --repair --dry-run' or 'ord verify --repair'"
                                        ),
                                    });
                                }
                            }
                        }
                    }
                    opened_repo = Some(repo);
                }
                Err(err) => {
                    checks.push(DoctorCheck {
                        name: "repository",
                        status: CheckStatus::Error,
                        message: err.to_string(),
                    });
                }
            }
        }
        Err(err) => {
            checks.push(DoctorCheck {
                name: "repository",
                status: CheckStatus::Error,
                message: err.to_string(),
            });
        }
    }

    // 3. Preferences check.
    if presentation.is_verbose()
        && let Ok(path) = global_preferences_path()
    {
        presentation.verbose(&format!(
            "global preferences path: {}",
            escape(path.as_os_str().as_encoded_bytes())
        ));
    }
    match LayeredPreferences::load(discovered_repo_dir.as_deref()) {
        Ok(layered) => {
            let count = layered.effective_entries().len();
            let has_name = layered.configured_get(&PrefKey::UserName).is_some();
            let has_email = layered.configured_get(&PrefKey::UserEmail).is_some();
            let identity = match (has_name, has_email) {
                (true, true) => "user.name and user.email configured",
                (true, false) => "user.name configured, user.email unset",
                (false, true) => "user.name unset, user.email configured",
                (false, false) => "user.name and user.email unset",
            };
            checks.push(DoctorCheck {
                name: "preferences",
                status: CheckStatus::Ok,
                message: format!("valid ({count} configured entries; {identity})"),
            });
        }
        Err(err) => {
            checks.push(DoctorCheck {
                name: "preferences",
                status: CheckStatus::Error,
                message: err.to_string(),
            });
        }
    }

    // 4. Git binary and colocation check.
    let git_search_dir = opened_repo.as_ref().map_or(work_dir, |repo| repo.root());
    match Git::find(git_search_dir) {
        Ok(_) => {
            let message = match &opened_repo {
                Some(repo) if colocate::is_colocated(repo) => {
                    "Git binary available; colocation active".to_owned()
                }
                Some(_) => "Git binary available; colocation inactive".to_owned(),
                None => "Git binary available".to_owned(),
            };
            checks.push(DoctorCheck {
                name: "git",
                status: CheckStatus::Ok,
                message,
            });
        }
        Err(unavailable) => {
            let message = match &opened_repo {
                Some(repo) if colocate::is_colocated(repo) => {
                    format!("Git unavailable ({}); colocation is enabled", unavailable.0)
                }
                _ => format!("Git unavailable ({})", unavailable.0),
            };
            checks.push(DoctorCheck {
                name: "git",
                status: CheckStatus::Warn,
                message,
            });
        }
    }

    emit_report(
        ctx,
        in_repository,
        &checks,
        orphan_report.as_ref(),
        args.strict,
    )
}

fn emit_report(
    ctx: &RunContext,
    in_repository: bool,
    checks: &[DoctorCheck],
    orphan_report: Option<&OrphanReport>,
    strict: bool,
) -> Result<(), CliError> {
    let env_healthy = !checks.iter().any(|c| c.status == CheckStatus::Error);
    let healthy = env_healthy && orphan_report.is_none_or(OrphanReport::is_clean);
    let should_fail = !env_healthy || (strict && !healthy);
    if ctx.is_json() {
        let items: Vec<Json> = checks
            .iter()
            .map(|c| {
                Json::Object(vec![
                    ("name", Json::text(c.name)),
                    ("status", Json::text(c.status.as_str())),
                    ("message", Json::text(c.message.clone())),
                ])
            })
            .collect();
        let data = match orphan_report {
            Some(report) => {
                let root_display = escape(report.root.as_os_str().as_encoded_bytes());
                Json::Object(vec![
                    ("schema", Json::text(DOCTOR_PAYLOAD_SCHEMA)),
                    ("healthy", Json::Bool(healthy)),
                    ("in_repository", Json::Bool(true)),
                    ("blocking_gc", Json::Bool(report.has_blocking_items())),
                    ("root", Json::text(&root_display)),
                    ("colocated", Json::Bool(report.colocated)),
                    ("counts", orphan_counts_json(report)),
                    (
                        "orphans",
                        Json::Array(report.items.iter().map(|i| i.to_json()).collect()),
                    ),
                    ("checks", Json::Array(items)),
                ])
            }
            None => Json::Object(vec![
                ("schema", Json::text(DOCTOR_PAYLOAD_SCHEMA)),
                ("healthy", Json::Bool(healthy)),
                ("in_repository", Json::Bool(in_repository)),
                ("blocking_gc", Json::Bool(false)),
                ("orphans", Json::Array(Vec::new())),
                ("checks", Json::Array(items)),
            ]),
        };
        ctx.print_stdout(&json::success("doctor", data))?;
        return if should_fail {
            Err(CliError::DoctorExit { exit_code: 1 })
        } else {
            Ok(())
        };
    }

    let presentation = ctx.presentation();
    let style = presentation.style();
    let mut out = String::new();
    if let Some(report) = orphan_report {
        out.push_str(&render(report, env_healthy));
    } else if !env_healthy {
        let _ = writeln!(out, "doctor: unhealthy (check error(s) detected)");
    }
    for check in checks {
        if presentation.is_quiet() && matches!(check.status, CheckStatus::Info | CheckStatus::Warn)
        {
            continue;
        }
        let tag = format!("[{}]", check.status.label());
        let styled_tag = match check.status {
            CheckStatus::Ok => style.ok(&tag),
            CheckStatus::Warn => style.warning(&tag),
            CheckStatus::Error => style.conflict(&tag),
            CheckStatus::Info => style.dim(&tag),
        };
        let _ = writeln!(
            out,
            "{styled_tag} {}: {}",
            style.header(check.name),
            check.message
        );
    }
    ctx.print_human(&out)?;
    if should_fail {
        Err(CliError::DoctorExit { exit_code: 1 })
    } else {
        Ok(())
    }
}

/// Renders the human-readable `ord doctor` orphan report following R11 guidance
/// (what happened, what was kept, what to do next).
pub(crate) fn render(report: &OrphanReport, env_healthy: bool) -> String {
    let mut out = String::new();
    let root_display = escape(report.root.as_os_str().as_encoded_bytes());
    if report.is_clean() {
        if env_healthy {
            let _ = writeln!(out, "doctor: healthy (0 orphan items) in {root_display}");
        } else {
            let _ = writeln!(
                out,
                "doctor: unhealthy (check error(s) detected; 0 orphan items) in {root_display}"
            );
        }
        let _ = writeln!(
            out,
            "kept: repository inspected read-only; no files or metadata were modified"
        );
        return out;
    }

    let total = report.items.len();
    let blocking = report.blocking_items().len();
    if env_healthy {
        let _ = writeln!(
            out,
            "doctor: found {total} orphan item(s) ({blocking} blocking gc) in {root_display}"
        );
    } else {
        let _ = writeln!(
            out,
            "doctor: unhealthy (check error(s) detected; found {total} orphan item(s), {blocking} blocking gc) in {root_display}"
        );
    }
    let _ = writeln!(
        out,
        "kept: repository inspected read-only; no files or metadata were modified"
    );

    for item in &report.items {
        let reachability = if item.reachable_elsewhere {
            format!(
                "reachable elsewhere ({})",
                item.reachability_locations.join(", ")
            )
        } else {
            "local-only (not reachable elsewhere)".to_owned()
        };
        let gc_note = if item.blocks_gc { " [blocks gc]" } else { "" };
        let _ = writeln!(
            out,
            "  - [{}] {}: {} ({reachability}){gc_note}",
            item.class.label(),
            item.id,
            item.summary,
        );
        let _ = writeln!(out, "    next: {}", item.recovery.next_line());
    }
    out
}

fn orphan_counts_json(report: &OrphanReport) -> Json {
    Json::Object(vec![
        (
            "dead_agent_run",
            Json::Number(report.count_by_class(OrphanClass::DeadAgentRun)),
        ),
        (
            "unsaved_files",
            Json::Number(report.count_by_class(OrphanClass::UnsavedFiles)),
        ),
        (
            "unpublished_revision",
            Json::Number(report.count_by_class(OrphanClass::UnpublishedRevision)),
        ),
        (
            "interrupted_checkout",
            Json::Number(report.count_by_class(OrphanClass::InterruptedCheckout)),
        ),
        (
            "interrupted_git_export",
            Json::Number(report.count_by_class(OrphanClass::InterruptedGitExport)),
        ),
        (
            "parked_git_commit",
            Json::Number(report.count_by_class(OrphanClass::ParkedGitCommit)),
        ),
        (
            "stale_lock_or_root",
            Json::Number(report.count_by_class(OrphanClass::StaleLockOrRoot)),
        ),
    ])
}
