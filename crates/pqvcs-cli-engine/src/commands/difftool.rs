//! External 2-way diff tool launcher for `ord diff --tool <TOOL>` and
//! `$ORD_DIFFTOOL`.
//!
//! Writes left and right file snapshots into a private temporary directory
//! (`0o700` dir, `0o600` files on Unix), launches a built-in preset (`vimdiff`,
//! `meld`, `kdiff3`, `code`, `smerge`, `opendiff`) or a custom command template
//! from `$ORD_DIFFTOOL`, and removes the temporary directory on exit.

use std::ffi::{OsStr, OsString};
use std::path::PathBuf;
use std::process::Command;

use crate::display::escape;
use crate::error::CliError;

use super::ext_tool::{
    safe_extension, safe_stem, substitute_placeholders, temp_file_name, tokenize_template,
    write_private_file, LaunchSpec, TempToolDir, PRESET_NAMES,
};

/// Environment variable holding a custom 2-way diff tool preset or command template.
pub const DIFFTOOL_ENV: &str = "ORD_DIFFTOOL";

/// Temporary file paths passed to an external 2-way diff tool.
#[derive(Debug, Clone)]
pub struct DiffPaths {
    /// Left / old snapshot file.
    pub left: PathBuf,
    /// Right / new snapshot file.
    pub right: PathBuf,
}

/// Resolves `--tool <tool>` and optional `$ORD_DIFFTOOL` into a concrete
/// 2-way command and argument vector for `paths`.
pub fn build_launch_spec(
    tool: &str,
    env_template: Option<&str>,
    paths: &DiffPaths,
) -> Result<LaunchSpec, CliError> {
    let trimmed = tool.trim();
    if trimmed.is_empty() {
        return Err(CliError::Resolve(format!(
            "diff tool name cannot be empty; supported presets: {}, or use 'custom'/'env' with ${DIFFTOOL_ENV}",
            PRESET_NAMES.join(", ")
        )));
    }

    if let Some(spec) = build_preset_spec(trimmed, paths) {
        return Ok(spec);
    }

    if matches!(trimmed, "custom" | "env") {
        if let Some(template) = env_template.map(str::trim).filter(|s| !s.is_empty()) {
            if let Some(preset) = build_preset_spec(template, paths) {
                return Ok(preset);
            }
            return parse_template_spec(template, paths);
        }
        return Err(CliError::Resolve(format!(
            "--tool {trimmed} requires ${DIFFTOOL_ENV} to be set (for example: ORD_DIFFTOOL='mytool $LOCAL $REMOTE')"
        )));
    }

    if trimmed.contains(char::is_whitespace) || trimmed.contains('$') || trimmed.contains('{') {
        return parse_template_spec(trimmed, paths);
    }

    Err(CliError::Resolve(format!(
        "unknown diff tool '{}'; supported presets: {}, or use 'custom'/'env' with ${DIFFTOOL_ENV}",
        escape(trimmed.as_bytes()),
        PRESET_NAMES.join(", ")
    )))
}

fn build_preset_spec(tool: &str, paths: &DiffPaths) -> Option<LaunchSpec> {
    let left = paths.left.as_os_str().to_os_string();
    let right = paths.right.as_os_str().to_os_string();

    let (program, args): (&str, Vec<OsString>) = match tool {
        "vimdiff" => (
            "vimdiff",
            vec![OsString::from("-f"), OsString::from("-d"), left, right],
        ),
        "meld" => ("meld", vec![left, right]),
        "kdiff3" => ("kdiff3", vec![left, right]),
        "code" => (
            "code",
            vec![
                OsString::from("--wait"),
                OsString::from("--diff"),
                left,
                right,
            ],
        ),
        "smerge" => ("smerge", vec![left, right]),
        "opendiff" => ("opendiff", vec![left, right]),
        _ => return None,
    };

    Some(LaunchSpec {
        program: OsString::from(program),
        args,
    })
}

fn parse_template_spec(template: &str, paths: &DiffPaths) -> Result<LaunchSpec, CliError> {
    let tokens = tokenize_template(template, DIFFTOOL_ENV)?;
    let (program_tok, arg_toks) = tokens
        .split_first()
        .ok_or_else(|| CliError::Resolve(format!("${DIFFTOOL_ENV} command template is empty")))?;

    let replacements: &[(&str, &OsStr)] = &[
        ("${LOCAL}", paths.left.as_os_str()),
        ("$LOCAL", paths.left.as_os_str()),
        ("${LEFT}", paths.left.as_os_str()),
        ("$LEFT", paths.left.as_os_str()),
        ("${OLD}", paths.left.as_os_str()),
        ("$OLD", paths.left.as_os_str()),
        ("{local}", paths.left.as_os_str()),
        ("{left}", paths.left.as_os_str()),
        ("{old}", paths.left.as_os_str()),
        ("${REMOTE}", paths.right.as_os_str()),
        ("$REMOTE", paths.right.as_os_str()),
        ("${RIGHT}", paths.right.as_os_str()),
        ("$RIGHT", paths.right.as_os_str()),
        ("${NEW}", paths.right.as_os_str()),
        ("$NEW", paths.right.as_os_str()),
        ("{remote}", paths.right.as_os_str()),
        ("{right}", paths.right.as_os_str()),
        ("{new}", paths.right.as_os_str()),
    ];

    let (program, prog_substituted) = substitute_placeholders(program_tok, replacements);
    let mut any_substituted = prog_substituted;
    let mut args = Vec::with_capacity(arg_toks.len());
    for tok in arg_toks {
        let (arg, used) = substitute_placeholders(tok, replacements);
        any_substituted |= used;
        args.push(arg);
    }

    if !any_substituted {
        args.push(paths.left.as_os_str().to_os_string());
        args.push(paths.right.as_os_str().to_os_string());
    }

    Ok(LaunchSpec { program, args })
}

/// Resolves the effective diff tool selector from explicit `--tool` or
/// `$ORD_DIFFTOOL`. Returns `Ok(None)` when neither is set.
pub fn resolve_effective_tool(explicit: Option<&str>) -> Option<(String, Option<String>)> {
    let env_template = crate::env::var(DIFFTOOL_ENV)
        .ok()
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty());
    if let Some(tool) = explicit {
        return Some((tool.to_owned(), env_template));
    }
    env_template.map(|tmpl| ("env".to_owned(), Some(tmpl)))
}

/// Validates the diff tool specification up front before spawning anything.
pub fn validate_tool(tool: &str, env_template: Option<&str>) -> Result<(), CliError> {
    let dummy = DiffPaths {
        left: PathBuf::from("left"),
        right: PathBuf::from("right"),
    };
    let _ = build_launch_spec(tool, env_template, &dummy)?;
    Ok(())
}

/// Writes `left_bytes` and `right_bytes` into a private temporary directory,
/// launches the selected 2-way diff tool, and removes the temporary directory
/// before returning.
pub fn run_diff_tool(
    tool: &str,
    env_template: Option<&str>,
    repo_path: &[u8],
    left_bytes: &[u8],
    right_bytes: &[u8],
) -> Result<(), CliError> {
    let tmp = TempToolDir::create("ord-diff")?;
    let ext = safe_extension(repo_path);
    let stem = safe_stem(repo_path);
    let stem = stem.as_deref();
    let paths = DiffPaths {
        left: tmp.path().join(temp_file_name(stem, "left", ext)),
        right: tmp.path().join(temp_file_name(stem, "right", ext)),
    };

    let spec = build_launch_spec(tool, env_template, &paths)?;

    write_private_file(&paths.left, left_bytes)?;
    write_private_file(&paths.right, right_bytes)?;

    let resolved_program = crate::executable::resolve_executable(&spec.program, None)
        .unwrap_or_else(|| PathBuf::from(&spec.program));
    let mut cmd = Command::new(&resolved_program);
    crate::env::apply_to_command(&mut cmd);
    cmd.args(&spec.args)
        .env("LOCAL", &paths.left)
        .env("REMOTE", &paths.right)
        .env("LEFT", &paths.left)
        .env("RIGHT", &paths.right)
        .env("ORD_DIFF_LEFT", &paths.left)
        .env("ORD_DIFF_RIGHT", &paths.right);

    let status = cmd.status().map_err(|source| {
        CliError::Resolve(format!(
            "failed to launch diff tool '{}': {source}",
            escape(spec.program.as_encoded_bytes())
        ))
    })?;

    if !status.success() {
        let detail = match status.code() {
            Some(code) => format!("exit status {code}"),
            None => "terminated by signal".to_owned(),
        };
        return Err(CliError::Resolve(format!(
            "diff tool '{}' failed for {} ({detail})",
            escape(tool.as_bytes()),
            escape(repo_path)
        )));
    }

    Ok(())
}
