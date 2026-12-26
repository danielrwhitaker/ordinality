//! External 3-way merge tool launcher for `ord resolve --tool <TOOL>`.
//!
//! Extracts `current`, `after` (base), `before` (other), and a pre-populated
//! `output` file into a private temporary directory, launches a built-in preset
//! (`vimdiff`, `meld`, `kdiff3`, `code`, `smerge`, `opendiff`) or a custom
//! command template from `$ORD_MERGETOOL`, validates exit status and absence of
//! unresolved conflict markers, and cleans up the temporary directory on drop.

use std::ffi::{OsStr, OsString};
use std::fs;
use std::path::PathBuf;
use std::process::Command;

use crate::display::escape;
use crate::error::CliError;
use crate::wc::merge;

use super::ext_tool::{
    detect_installed_preset, safe_extension, safe_stem, substitute_placeholders as substitute_with,
    temp_file_name, tokenize_template, write_private_file, LaunchSpec, TempToolDir,
};

/// Environment variable holding a custom merge tool command template.
pub const MERGETOOL_ENV: &str = "ORD_MERGETOOL";

pub use crate::repo::is_valid_tool_selector;
/// Supported built-in merge tool preset names.
pub use crate::repo::MERGETOOL_PRESET_NAMES as PRESET_NAMES;

/// Temporary file paths passed to an external 3-way merge tool.
#[derive(Debug, Clone)]
pub struct MergePaths {
    /// The merge base (`after` agent run).
    pub base: PathBuf,
    /// The local / working-copy side (`current`).
    pub current: PathBuf,
    /// The other side (`before` agent run).
    pub other: PathBuf,
    /// The output file pre-populated with conflict markers.
    pub output: PathBuf,
}

#[cfg(debug_assertions)]
#[derive(Debug)]
#[doc(hidden)]
pub struct TempMergeDir(TempToolDir);

#[cfg(debug_assertions)]
impl TempMergeDir {
    #[doc(hidden)]
    pub fn create() -> Result<Self, CliError> {
        Ok(Self(TempToolDir::create("ord-merge")?))
    }

    #[doc(hidden)]
    pub fn path(&self) -> &std::path::Path {
        self.0.path()
    }
}

/// Resolves the effective merge tool selector in priority order:
/// 1. Explicit `--tool <TOOL>` argument
/// 2. Repository `mergetool` configuration key
/// 3. `$ORD_MERGETOOL` environment variable (resolved as `"env"`)
/// 4. First installed preset found in `PATH` from [`PRESET_NAMES`]
pub fn resolve_tool_name(
    explicit: Option<&str>,
    config_mergetool: Option<&str>,
    env_template: Option<&str>,
) -> Result<String, CliError> {
    if let Some(name) = explicit.map(str::trim).filter(|s| !s.is_empty()) {
        return Ok(name.to_owned());
    }
    if let Some(name) = config_mergetool.map(str::trim).filter(|s| !s.is_empty()) {
        return Ok(name.to_owned());
    }
    if env_template.map(str::trim).is_some_and(|s| !s.is_empty()) {
        return Ok("env".to_owned());
    }
    if let Some(preset) = detect_installed_preset() {
        return Ok(preset.to_owned());
    }
    Err(CliError::Resolve(format!(
        "no merge tool configured or found in PATH; pass --tool <TOOL>, run 'ord config set mergetool <preset>', or set ${MERGETOOL_ENV} (supported presets: {})",
        PRESET_NAMES.join(", ")
    )))
}

/// Validates `--tool <tool>` and `$ORD_MERGETOOL` (or optional configured
/// `merge.tool_cmd`) up front without creating temporary files or mutating
/// repository state.
pub fn validate_tool(tool: &str, configured_cmd: Option<&str>) -> Result<(), CliError> {
    let env_template = crate::env::var(MERGETOOL_ENV)
        .ok()
        .filter(|s| !s.trim().is_empty());
    let effective_template = env_template.as_deref().or(configured_cmd);
    let dummy = MergePaths {
        base: PathBuf::from("base"),
        current: PathBuf::from("current"),
        other: PathBuf::from("other"),
        output: PathBuf::from("output"),
    };
    let _ = build_launch_spec(tool, effective_template, &dummy)?;
    Ok(())
}

/// Validates a custom merge tool command template (`merge.tool_cmd`) without
/// requiring `$ORD_MERGETOOL` to be set.
pub fn validate_tool_cmd(cmd: &str) -> Result<(), CliError> {
    let dummy = MergePaths {
        base: PathBuf::from("base"),
        current: PathBuf::from("current"),
        other: PathBuf::from("other"),
        output: PathBuf::from("output"),
    };
    let _ = build_launch_spec("custom", Some(cmd), &dummy)?;
    Ok(())
}

/// Resolves `--tool <tool>` and optional `$ORD_MERGETOOL` into a concrete
/// command and argument vector for `paths`.
pub fn build_launch_spec(
    tool: &str,
    env_template: Option<&str>,
    paths: &MergePaths,
) -> Result<LaunchSpec, CliError> {
    let trimmed = tool.trim();
    if trimmed.is_empty() {
        return Err(CliError::Resolve(format!(
            "merge tool name cannot be empty; supported presets: {}, or use 'custom'/'env' with ${MERGETOOL_ENV}",
            PRESET_NAMES.join(", ")
        )));
    }

    if let Some(spec) = build_preset_spec(trimmed, paths) {
        return Ok(spec);
    }

    if matches!(trimmed, "custom" | "env") {
        if let Some(template) = env_template.map(str::trim).filter(|s| !s.is_empty()) {
            return parse_template_spec(template, paths);
        }
        return Err(CliError::Resolve(format!(
            "--tool {trimmed} requires ${MERGETOOL_ENV} to be set (for example: ORD_MERGETOOL='mytool $BASE $LOCAL $REMOTE $MERGED')"
        )));
    }

    Err(CliError::Resolve(format!(
        "unknown merge tool '{}'; supported presets: {}, or use 'custom'/'env' with ${MERGETOOL_ENV}",
        escape(trimmed.as_bytes()),
        PRESET_NAMES.join(", ")
    )))
}

fn build_preset_spec(tool: &str, paths: &MergePaths) -> Option<LaunchSpec> {
    let base = paths.base.as_os_str().to_os_string();
    let current = paths.current.as_os_str().to_os_string();
    let other = paths.other.as_os_str().to_os_string();
    let output = paths.output.as_os_str().to_os_string();

    let (program, args): (&str, Vec<OsString>) = match tool {
        "vimdiff" => (
            "vimdiff",
            vec![
                OsString::from("-f"),
                OsString::from("-d"),
                current,
                base,
                other,
                output,
            ],
        ),
        "meld" => (
            "meld",
            vec![
                OsString::from("--auto-merge"),
                current,
                base,
                other,
                OsString::from("--output"),
                output,
            ],
        ),
        "kdiff3" => (
            "kdiff3",
            vec![base, current, other, OsString::from("-o"), output],
        ),
        "code" => (
            "code",
            vec![
                OsString::from("--wait"),
                OsString::from("--merge"),
                other,
                current,
                base,
                output,
            ],
        ),
        "smerge" => (
            "smerge",
            vec![
                OsString::from("mergetool"),
                base,
                current,
                other,
                OsString::from("-o"),
                output,
            ],
        ),
        "opendiff" => (
            "opendiff",
            vec![
                current,
                other,
                OsString::from("-ancestor"),
                base,
                OsString::from("-merge"),
                output,
            ],
        ),
        _ => return None,
    };

    Some(LaunchSpec {
        program: OsString::from(program),
        args,
    })
}

fn parse_template_spec(template: &str, paths: &MergePaths) -> Result<LaunchSpec, CliError> {
    let tokens = tokenize_template(template, MERGETOOL_ENV)?;
    let (program_tok, arg_toks) = tokens
        .split_first()
        .ok_or_else(|| CliError::Resolve(format!("${MERGETOOL_ENV} command template is empty")))?;

    let (program, prog_substituted) = substitute_placeholders(program_tok, paths);
    let mut any_substituted = prog_substituted;
    let mut args = Vec::with_capacity(arg_toks.len());
    for tok in arg_toks {
        let (arg, used) = substitute_placeholders(tok, paths);
        any_substituted |= used;
        args.push(arg);
    }

    if !any_substituted {
        args.push(paths.base.as_os_str().to_os_string());
        args.push(paths.current.as_os_str().to_os_string());
        args.push(paths.other.as_os_str().to_os_string());
        args.push(paths.output.as_os_str().to_os_string());
    }

    Ok(LaunchSpec { program, args })
}

fn substitute_placeholders(token: &str, paths: &MergePaths) -> (OsString, bool) {
    let replacements: &[(&str, &OsStr)] = &[
        ("${BASE}", paths.base.as_os_str()),
        ("$BASE", paths.base.as_os_str()),
        ("{base}", paths.base.as_os_str()),
        ("${LOCAL}", paths.current.as_os_str()),
        ("$LOCAL", paths.current.as_os_str()),
        ("${CURRENT}", paths.current.as_os_str()),
        ("$CURRENT", paths.current.as_os_str()),
        ("{local}", paths.current.as_os_str()),
        ("{current}", paths.current.as_os_str()),
        ("${REMOTE}", paths.other.as_os_str()),
        ("$REMOTE", paths.other.as_os_str()),
        ("${OTHER}", paths.other.as_os_str()),
        ("$OTHER", paths.other.as_os_str()),
        ("{remote}", paths.other.as_os_str()),
        ("{other}", paths.other.as_os_str()),
        ("${MERGED}", paths.output.as_os_str()),
        ("$MERGED", paths.output.as_os_str()),
        ("${OUTPUT}", paths.output.as_os_str()),
        ("$OUTPUT", paths.output.as_os_str()),
        ("{merged}", paths.output.as_os_str()),
        ("{output}", paths.output.as_os_str()),
    ];
    substitute_with(token, replacements)
}

/// Extracts the three text sides and an initial conflict-marked output file
/// into a private temporary directory, runs the selected merge tool, validates
/// its exit status and output, and returns the resolved bytes.
///
/// The temporary directory is always removed before this function returns.
pub fn run_merge_tool(
    tool: &str,
    configured_cmd: Option<&str>,
    repo_path: &[u8],
    base_bytes: &[u8],
    current_bytes: &[u8],
    other_bytes: &[u8],
    initial_output: &[u8],
) -> Result<Vec<u8>, CliError> {
    let env_template = crate::env::var(MERGETOOL_ENV)
        .ok()
        .filter(|s| !s.trim().is_empty());
    let effective_template = env_template.as_deref().or(configured_cmd);
    let tmp = TempToolDir::create("ord-merge")?;
    let ext = safe_extension(repo_path);
    let stem = safe_stem(repo_path);
    let stem = stem.as_deref();
    let paths = MergePaths {
        base: tmp.path().join(temp_file_name(stem, "base", ext)),
        current: tmp.path().join(temp_file_name(stem, "current", ext)),
        other: tmp.path().join(temp_file_name(stem, "other", ext)),
        output: tmp.path().join(temp_file_name(stem, "output", ext)),
    };

    // Validate the tool specification before writing temp files or spawning.
    let spec = build_launch_spec(tool, effective_template, &paths)?;

    write_private_file(&paths.base, base_bytes)?;
    write_private_file(&paths.current, current_bytes)?;
    write_private_file(&paths.other, other_bytes)?;
    write_private_file(&paths.output, initial_output)?;

    let resolved_program = crate::executable::resolve_executable(&spec.program, None)
        .unwrap_or_else(|| PathBuf::from(&spec.program));
    let mut cmd = Command::new(&resolved_program);
    crate::env::apply_to_command(&mut cmd);
    cmd.args(&spec.args)
        .env("BASE", &paths.base)
        .env("LOCAL", &paths.current)
        .env("REMOTE", &paths.other)
        .env("MERGED", &paths.output)
        .env("ORD_MERGE_BASE", &paths.base)
        .env("ORD_MERGE_CURRENT", &paths.current)
        .env("ORD_MERGE_OTHER", &paths.other)
        .env("ORD_MERGE_OUTPUT", &paths.output);

    let status = cmd.status().map_err(|source| {
        CliError::Resolve(format!(
            "failed to launch merge tool '{}': {source}",
            escape(spec.program.as_encoded_bytes())
        ))
    })?;

    if !status.success() {
        let detail = match status.code() {
            Some(code) => format!("exit status {code}"),
            None => "terminated by signal".to_owned(),
        };
        return Err(CliError::Resolve(format!(
            "merge tool '{}' failed for {} ({detail}); conflict left unresolved",
            escape(tool.as_bytes()),
            escape(repo_path)
        )));
    }

    let resolved = fs::read(&paths.output).map_err(|source| CliError::Io {
        path: paths.output.clone(),
        source,
    })?;

    if merge::contains_conflict_markers(&resolved) {
        return Err(CliError::Resolve(format!(
            "merge tool '{}' left unresolved conflict markers in {}; conflict left unresolved",
            escape(tool.as_bytes()),
            escape(repo_path)
        )));
    }

    Ok(resolved)
}
