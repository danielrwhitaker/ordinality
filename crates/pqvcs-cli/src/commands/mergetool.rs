//! External 3-way merge tool launcher for `ord resolve --tool <TOOL>`.
//!
//! Extracts `current`, `after` (base), `before` (other), and a pre-populated
//! `output` file into a private temporary directory, launches a built-in preset
//! (`vimdiff`, `meld`, `kdiff3`, `code`, `smerge`, `opendiff`) or a custom
//! command template from `$ORD_MERGETOOL`, validates exit status and absence of
//! unresolved conflict markers, and cleans up the temporary directory on drop.

use std::ffi::{OsStr, OsString};
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::Command;

use pqvcs_kernel::history::ChangeId;

use crate::display::escape;
use crate::error::CliError;
use crate::wc::merge;

/// Environment variable holding a custom merge tool command template.
pub const MERGETOOL_ENV: &str = "ORD_MERGETOOL";

/// Supported built-in merge tool preset names.
pub const PRESET_NAMES: &[&str] = &["vimdiff", "meld", "kdiff3", "code", "smerge", "opendiff"];

/// Temporary file paths passed to an external 3-way merge tool.
#[derive(Debug, Clone)]
pub(crate) struct MergePaths {
    /// The merge base (`after` agent run).
    pub base: PathBuf,
    /// The local / working-copy side (`current`).
    pub current: PathBuf,
    /// The other side (`before` agent run).
    pub other: PathBuf,
    /// The output file pre-populated with conflict markers.
    pub output: PathBuf,
}

/// Resolved command and arguments to spawn for a merge tool.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct LaunchSpec {
    pub program: OsString,
    pub args: Vec<OsString>,
}

/// Private temporary directory that cleans itself up on drop.
#[derive(Debug)]
struct TempMergeDir {
    path: PathBuf,
}

impl TempMergeDir {
    fn create() -> Result<Self, CliError> {
        let base_tmp = std::env::temp_dir();
        for _ in 0..16u8 {
            let nonce = ChangeId::random()?.render();
            let dir_name = format!("ord-merge-{}-{nonce}", std::process::id());
            let candidate = base_tmp.join(dir_name);
            match create_private_dir(&candidate) {
                Ok(()) => return Ok(Self { path: candidate }),
                Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => continue,
                Err(source) => {
                    return Err(CliError::Io {
                        path: candidate,
                        source,
                    });
                }
            }
        }
        Err(CliError::Resolve(
            "could not create a unique temporary directory for merge tool".to_owned(),
        ))
    }

    fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for TempMergeDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

#[cfg(unix)]
fn create_private_dir(path: &Path) -> std::io::Result<()> {
    use std::os::unix::fs::DirBuilderExt;
    fs::DirBuilder::new().mode(0o700).create(path)
}

#[cfg(not(unix))]
fn create_private_dir(path: &Path) -> std::io::Result<()> {
    fs::create_dir(path)
}

#[cfg(unix)]
fn write_private_file(path: &Path, bytes: &[u8]) -> Result<(), CliError> {
    use std::os::unix::fs::OpenOptionsExt;
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)
        .map_err(|source| CliError::Io {
            path: path.to_path_buf(),
            source,
        })?;
    file.write_all(bytes).map_err(|source| CliError::Io {
        path: path.to_path_buf(),
        source,
    })
}

#[cfg(not(unix))]
fn write_private_file(path: &Path, bytes: &[u8]) -> Result<(), CliError> {
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(path)
        .map_err(|source| CliError::Io {
            path: path.to_path_buf(),
            source,
        })?;
    file.write_all(bytes).map_err(|source| CliError::Io {
        path: path.to_path_buf(),
        source,
    })
}

/// Extracts a safe ASCII alphanumeric file extension (up to 16 bytes) from a
/// repository-relative path so editors can apply syntax highlighting.
fn safe_extension(repo_path: &[u8]) -> Option<&str> {
    let leaf = repo_path.rsplit(|&b| b == b'/').next()?;
    let dot = leaf.iter().rposition(|&b| b == b'.')?;
    let ext = leaf.get(dot.checked_add(1)?..)?;
    if ext.is_empty()
        || ext.len() > 16
        || !ext.iter().all(|b| b.is_ascii_alphanumeric() || *b == b'_')
    {
        return None;
    }
    std::str::from_utf8(ext).ok()
}

fn temp_file_name(stem: &str, ext: Option<&str>) -> String {
    match ext {
        Some(ext) => format!("{stem}.{ext}"),
        None => stem.to_owned(),
    }
}

/// Resolves `--tool <tool>` and optional `$ORD_MERGETOOL` into a concrete
/// command and argument vector for `paths`.
pub(crate) fn build_launch_spec(
    tool: &str,
    env_template: Option<&str>,
    paths: &MergePaths,
) -> Result<LaunchSpec, CliError> {
    let trimmed = tool.trim();
    if trimmed.is_empty() {
        return Err(CliError::Resolve(format!(
            "merge tool name cannot be empty; supported presets: {} (or set ${MERGETOOL_ENV})",
            PRESET_NAMES.join(", ")
        )));
    }

    if let Some(spec) = build_preset_spec(trimmed, paths) {
        return Ok(spec);
    }

    if let Some(template) = env_template.map(str::trim).filter(|s| !s.is_empty()) {
        return parse_template_spec(template, paths);
    }

    if matches!(trimmed, "custom" | "env") {
        return Err(CliError::Resolve(format!(
            "--tool {trimmed} requires ${MERGETOOL_ENV} to be set (for example: ORD_MERGETOOL='mytool $BASE $LOCAL $REMOTE $MERGED')"
        )));
    }

    Err(CliError::Resolve(format!(
        "unknown merge tool '{}'; supported presets: {} (or set ${MERGETOOL_ENV})",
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
    let tokens = tokenize_template(template)?;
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

/// Splits a command template into tokens without invoking a shell.
/// Supports single quotes, double quotes, and backslash escapes before quotes,
/// spaces, or backslashes (preserving Windows path separators like `C:\foo`).
fn tokenize_template(input: &str) -> Result<Vec<String>, CliError> {
    let mut tokens = Vec::new();
    let mut current = String::new();
    let mut in_token = false;
    let mut in_single = false;
    let mut in_double = false;
    let mut chars = input.chars().peekable();

    while let Some(ch) = chars.next() {
        if in_single {
            if ch == '\'' {
                in_single = false;
            } else {
                current.push(ch);
            }
            continue;
        }
        if in_double {
            match ch {
                '"' => in_double = false,
                '\\' => match chars.peek().copied() {
                    Some('"' | '\\') => {
                        if let Some(escaped) = chars.next() {
                            current.push(escaped);
                        }
                    }
                    _ => current.push('\\'),
                },
                _ => current.push(ch),
            }
            continue;
        }
        match ch {
            '\'' => {
                in_single = true;
                in_token = true;
            }
            '"' => {
                in_double = true;
                in_token = true;
            }
            '\\' => {
                in_token = true;
                match chars.peek().copied() {
                    Some(next) if next.is_whitespace() || matches!(next, '"' | '\'' | '\\') => {
                        if let Some(escaped) = chars.next() {
                            current.push(escaped);
                        }
                    }
                    _ => current.push('\\'),
                }
            }
            c if c.is_whitespace() => {
                if in_token {
                    tokens.push(std::mem::take(&mut current));
                    in_token = false;
                }
            }
            _ => {
                in_token = true;
                current.push(ch);
            }
        }
    }

    if in_single || in_double {
        return Err(CliError::Resolve(format!(
            "unterminated quote in ${MERGETOOL_ENV}"
        )));
    }
    if in_token {
        tokens.push(current);
    }
    Ok(tokens)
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

    let mut out = OsString::new();
    let mut rest = token;
    let mut substituted = false;

    while !rest.is_empty() {
        let mut matched = false;
        for &(placeholder, value) in replacements {
            if let Some(after) = rest.strip_prefix(placeholder) {
                out.push(value);
                rest = after;
                substituted = true;
                matched = true;
                break;
            }
        }
        if !matched {
            if let Some(ch) = rest.chars().next() {
                let mut buf = [0u8; 4];
                out.push(ch.encode_utf8(&mut buf));
                rest = rest.get(ch.len_utf8()..).unwrap_or("");
            } else {
                break;
            }
        }
    }

    (out, substituted)
}

/// Extracts the three text sides and an initial conflict-marked output file
/// into a private temporary directory, runs the selected merge tool, validates
/// its exit status and output, and returns the resolved bytes.
///
/// The temporary directory is always removed before this function returns.
pub(crate) fn run_merge_tool(
    tool: &str,
    repo_path: &[u8],
    base_bytes: &[u8],
    current_bytes: &[u8],
    other_bytes: &[u8],
    initial_output: &[u8],
) -> Result<Vec<u8>, CliError> {
    let env_template = crate::env::var(MERGETOOL_ENV).ok();
    let tmp = TempMergeDir::create()?;
    let ext = safe_extension(repo_path);
    let paths = MergePaths {
        base: tmp.path().join(temp_file_name("base", ext)),
        current: tmp.path().join(temp_file_name("current", ext)),
        other: tmp.path().join(temp_file_name("other", ext)),
        output: tmp.path().join(temp_file_name("output", ext)),
    };

    // Validate the tool specification before writing temp files or spawning.
    let spec = build_launch_spec(tool, env_template.as_deref(), &paths)?;

    write_private_file(&paths.base, base_bytes)?;
    write_private_file(&paths.current, current_bytes)?;
    write_private_file(&paths.other, other_bytes)?;
    write_private_file(&paths.output, initial_output)?;

    let mut cmd = Command::new(&spec.program);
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

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_paths() -> MergePaths {
        MergePaths {
            base: PathBuf::from("/tmp/t/base.rs"),
            current: PathBuf::from("/tmp/t/current.rs"),
            other: PathBuf::from("/tmp/t/other.rs"),
            output: PathBuf::from("/tmp/t/output.rs"),
        }
    }

    #[test]
    fn all_builtin_presets_build_expected_arguments() {
        let p = sample_paths();
        for name in PRESET_NAMES {
            let spec = build_launch_spec(name, None, &p).unwrap();
            assert_eq!(spec.program, OsString::from(name));
            assert!(spec.args.contains(&p.base.as_os_str().to_os_string()));
            assert!(spec.args.contains(&p.current.as_os_str().to_os_string()));
            assert!(spec.args.contains(&p.other.as_os_str().to_os_string()));
            assert!(spec.args.contains(&p.output.as_os_str().to_os_string()));
        }
    }

    #[test]
    fn env_template_substitutes_placeholders_and_preserves_quotes() {
        let p = sample_paths();
        let spec = build_launch_spec(
            "custom",
            Some(r#""/my tools/merge" --out=$MERGED $BASE $LOCAL $REMOTE"#),
            &p,
        )
        .unwrap();
        assert_eq!(spec.program, OsString::from("/my tools/merge"));
        assert_eq!(
            spec.args,
            vec![
                OsString::from("--out=/tmp/t/output.rs"),
                OsString::from("/tmp/t/base.rs"),
                OsString::from("/tmp/t/current.rs"),
                OsString::from("/tmp/t/other.rs"),
            ]
        );
    }

    #[test]
    fn env_template_without_placeholders_appends_positional_paths() {
        let p = sample_paths();
        let spec = build_launch_spec("mytool", Some("/usr/local/bin/mymerge"), &p).unwrap();
        assert_eq!(spec.program, OsString::from("/usr/local/bin/mymerge"));
        assert_eq!(
            spec.args,
            vec![
                OsString::from("/tmp/t/base.rs"),
                OsString::from("/tmp/t/current.rs"),
                OsString::from("/tmp/t/other.rs"),
                OsString::from("/tmp/t/output.rs"),
            ]
        );
    }

    #[test]
    fn unknown_tool_without_env_returns_actionable_error() {
        let p = sample_paths();
        let err = build_launch_spec("no-such-tool", None, &p).unwrap_err();
        let msg = err.to_string();
        assert!(msg.contains("vimdiff"), "{msg}");
        assert!(msg.contains("ORD_MERGETOOL"), "{msg}");
    }

    #[test]
    fn safe_extension_filters_unsafe_names() {
        assert_eq!(safe_extension(b"src/main.rs"), Some("rs"));
        assert_eq!(safe_extension(b"Makefile"), None);
        assert_eq!(safe_extension(b"foo.tar.gz"), Some("gz"));
        assert_eq!(safe_extension(b"weird.a/b"), None);
        assert_eq!(safe_extension(b"bad.ex!"), None);
    }
}
