//! Fast-path matcher and executor for common read-only `ord` invocations that
//! bypass full `clap::Command` construction.

use std::ffi::{OsStr, OsString};
use std::path::{Path, PathBuf};

use crate::commands::config::{self, ConfigCommand, ConfigListArgs, ConfigPathArgs};
use crate::commands::status::{self, StatusArgs};
use crate::commands::version::{self, VersionArgs};
use crate::commands::{OutputBuffer, RunContext};
use crate::term::Presentation;
use crate::CliError;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum FastPathCommand {
    Version,
    Status { no_snapshot: bool },
    ConfigList,
    ConfigPath,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct FastPath {
    pub(super) command: FastPathCommand,
    pub(super) json: bool,
    pub(super) change_dir: Vec<PathBuf>,
    pub(super) repository: Option<PathBuf>,
}

impl FastPath {
    pub(super) fn is_json(&self) -> bool {
        self.json
    }

    pub(super) fn json_command(&self) -> Option<&'static str> {
        self.json.then_some(match self.command {
            FastPathCommand::Version => "version",
            FastPathCommand::Status { .. } => "status",
            FastPathCommand::ConfigList => "config list",
            FastPathCommand::ConfigPath => "config path",
        })
    }
}

pub(super) fn match_fast_path(args: &[OsString]) -> Option<FastPath> {
    if let [single] = args {
        let s = single.as_os_str();
        if s == OsStr::new("--version") || s == OsStr::new("-V") {
            return Some(FastPath {
                command: FastPathCommand::Version,
                json: false,
                change_dir: Vec::new(),
                repository: None,
            });
        }
    }

    let mut json = false;
    let mut change_dir: Vec<PathBuf> = Vec::new();
    let mut repository: Option<PathBuf> = None;
    let mut idx: usize = 0;

    while let Some(arg) = args.get(idx) {
        let text = arg.to_str()?;
        if text == "--json" {
            if json {
                return None;
            }
            json = true;
            idx = idx.saturating_add(1);
            continue;
        }
        if text == "-C" {
            if repository.is_some() {
                return None;
            }
            let val = args.get(idx.saturating_add(1))?.to_str()?;
            if val.is_empty() || val.starts_with('-') {
                return None;
            }
            change_dir.push(PathBuf::from(val));
            idx = idx.saturating_add(2);
            continue;
        }
        if let Some(rest) = text.strip_prefix("-C") {
            if rest.is_empty() || rest.starts_with('-') || repository.is_some() {
                return None;
            }
            change_dir.push(PathBuf::from(rest));
            idx = idx.saturating_add(1);
            continue;
        }
        if text == "-R" || text == "--repository" {
            if !change_dir.is_empty() || repository.is_some() {
                return None;
            }
            let val = args.get(idx.saturating_add(1))?.to_str()?;
            if val.is_empty() || val.starts_with('-') {
                return None;
            }
            repository = Some(PathBuf::from(val));
            idx = idx.saturating_add(2);
            continue;
        }
        if let Some(rest) = text.strip_prefix("--repository=") {
            if rest.is_empty()
                || rest.starts_with('-')
                || !change_dir.is_empty()
                || repository.is_some()
            {
                return None;
            }
            repository = Some(PathBuf::from(rest));
            idx = idx.saturating_add(1);
            continue;
        }
        if let Some(rest) = text.strip_prefix("-R") {
            if rest.is_empty()
                || rest.starts_with('-')
                || !change_dir.is_empty()
                || repository.is_some()
            {
                return None;
            }
            repository = Some(PathBuf::from(rest));
            idx = idx.saturating_add(1);
            continue;
        }
        if text.starts_with('-') {
            return None;
        }
        break;
    }

    let (cmd_os, tail) = args.get(idx..)?.split_first()?;
    let cmd = cmd_os.to_str()?;
    let command = match cmd {
        "version" => {
            for arg in tail {
                if arg.to_str()? == "--json" && !json {
                    json = true;
                } else {
                    return None;
                }
            }
            FastPathCommand::Version
        }
        "status" => {
            let mut no_snapshot = false;
            for arg in tail {
                match arg.to_str()? {
                    "--json" if !json => json = true,
                    "--no-snapshot" if !no_snapshot => no_snapshot = true,
                    _ => return None,
                }
            }
            FastPathCommand::Status { no_snapshot }
        }
        "config" => {
            let mut sub: Option<FastPathCommand> = None;
            for arg in tail {
                match arg.to_str()? {
                    "--json" if !json => json = true,
                    "list" if sub.is_none() => sub = Some(FastPathCommand::ConfigList),
                    "path" if sub.is_none() => sub = Some(FastPathCommand::ConfigPath),
                    _ => return None,
                }
            }
            sub?
        }
        _ => return None,
    };

    Some(FastPath {
        command,
        json,
        change_dir,
        repository,
    })
}

pub(super) fn run_fast_path(
    fast: &FastPath,
    caller_cwd: Option<&Path>,
    sinks: Option<(OutputBuffer, OutputBuffer)>,
    presentation: Presentation,
) -> Result<(), CliError> {
    let resolved = match caller_cwd {
        Some(cwd) => RunContext::resolve_from(cwd, &fast.change_dir, fast.repository.as_deref())?,
        None => RunContext::resolve(&fast.change_dir, fast.repository.as_deref())?,
    };
    let base = match sinks {
        Some((stdout, stderr)) => resolved.with_output_buffers(stdout, stderr),
        None => resolved,
    };
    match fast.command {
        FastPathCommand::Version => {
            let version_presentation = if fast.json {
                Presentation::json()
            } else {
                Presentation::plain()
            };
            version::version(
                &VersionArgs {},
                &base.with_presentation(version_presentation),
            )
        }
        FastPathCommand::Status { no_snapshot } => status::status(
            &StatusArgs { no_snapshot },
            &base
                .with_presentation(presentation)
                .with_command_label("status"),
        ),
        FastPathCommand::ConfigList => config::config(
            &ConfigCommand::List(ConfigListArgs {
                global: false,
                local: false,
            }),
            &base
                .with_presentation(presentation)
                .with_command_label("config"),
        ),
        FastPathCommand::ConfigPath => config::config(
            &ConfigCommand::Path(ConfigPathArgs {
                global: false,
                local: false,
            }),
            &base
                .with_presentation(presentation)
                .with_command_label("config"),
        ),
    }
}
