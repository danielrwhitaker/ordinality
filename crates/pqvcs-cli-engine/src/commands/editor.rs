//! Interactive editor prompt helper for `ord save` and `ord merge`.
//!
//! Creates a private temporary directory (`0o700` on Unix) and message file
//! (`0o600` on Unix), resolves the editor from `$VISUAL`, `$EDITOR`, layered
//! `core.editor` preferences, colocated Git `core.editor`, and OS `PATH`
//! fallbacks (`notepad.exe`/`notepad` on Windows; `nano`/`vi` on Unix),
//! spawns the editor without a shell, strips `#` comment lines and trims
//! whitespace, and removes the temporary directory on drop.

use std::ffi::{OsStr, OsString};
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};

use pqvcs_kernel::atomic_rename::rename_with_retry;
use pqvcs_kernel::history::ChangeId;

use crate::display::escape;
use crate::error::CliError;
use crate::prefs::{LayeredPreferences, PrefKey};
use crate::repo::{bad, Repo};

const NO_EDITOR_ERROR: &str = "no editor configured and no default editor found on PATH: \
    run `ord config set --global core.editor <EDITOR>`, set $VISUAL or $EDITOR, or pass -m <MESSAGE>";

/// Scissor line separating the user-editable message from ignored diff context.
pub const SCISSOR_LINE: &str = "# ------------------------ >8 ------------------------";

/// File name inside `.ord/` used to persist an interactive save draft on failure.
pub const LAST_EDITMSG_FILE: &str = "LAST_EDITMSG";

#[cfg(windows)]
const FALLBACK_EDITORS: &[&str] = &["notepad.exe", "notepad"];
#[cfg(not(windows))]
const FALLBACK_EDITORS: &[&str] = &["nano", "vi"];

/// Private temporary directory that cleans itself up on drop.
#[derive(Debug)]
struct TempEditorDir {
    path: PathBuf,
}

impl TempEditorDir {
    fn create() -> Result<Self, CliError> {
        let base_tmp = std::env::temp_dir();
        for _ in 0..16u8 {
            let nonce = ChangeId::random()?.render();
            let dir_name = format!("ord-edit-{}-{nonce}", std::process::id());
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
        Err(CliError::Editor(
            "could not create a unique temporary directory for editor".to_owned(),
        ))
    }

    fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for TempEditorDir {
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

/// Writes `message` to `<repo_dir>/LAST_EDITMSG` with private `0o600` permissions
/// on Unix, atomically replacing any existing draft file.
pub fn write_draft_message(repo_dir: &Path, message: &str) -> Result<PathBuf, CliError> {
    let dest = repo_dir.join(LAST_EDITMSG_FILE);
    for _ in 0..16u8 {
        let nonce = ChangeId::random()?.render();
        let tmp = repo_dir.join(format!(
            ".{LAST_EDITMSG_FILE}.tmp-{}-{nonce}",
            std::process::id()
        ));
        match write_private_file(&tmp, message.as_bytes()) {
            Ok(()) => {
                if let Err(source) = rename_with_retry(&tmp, &dest) {
                    let _ = fs::remove_file(&tmp);
                    return Err(CliError::Io { path: dest, source });
                }
                return Ok(dest);
            }
            Err(CliError::Io { source, .. })
                if source.kind() == std::io::ErrorKind::AlreadyExists =>
            {
                continue;
            }
            Err(err) => return Err(err),
        }
    }
    Err(CliError::Editor(
        "could not create a unique temporary file for LAST_EDITMSG".to_owned(),
    ))
}

/// Removes a persisted draft message file, ignoring `NotFound`.
pub fn remove_draft_message(path: &Path) -> Result<(), CliError> {
    match fs::remove_file(path) {
        Ok(()) => Ok(()),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(source) => Err(CliError::Io {
            path: path.to_path_buf(),
            source,
        }),
    }
}

/// Resolved command and arguments to spawn for the user's editor.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EditorCommand {
    /// Executable program name or path.
    pub program: OsString,
    /// Arguments passed before the target file path.
    pub args: Vec<OsString>,
}

/// Resolves the interactive editor for `repo` using the precedence chain:
/// 1. `$VISUAL`
/// 2. `$EDITOR`
/// 3. Repository-local `core.editor` in `<repo_dir>/preferences`
/// 4. User-global `core.editor` in user preferences
/// 5. Colocated Git `core.editor` (read-only, without writing `config-cache`)
/// 6. OS `PATH` fallbacks (`notepad.exe`/`notepad` on Windows; `nano`/`vi` on Unix)
pub fn resolve_editor_for_repo(repo: &Repo) -> Result<EditorCommand, CliError> {
    let visual = crate::env::var("VISUAL").ok();
    if let Some(raw) = non_empty_trimmed(visual.as_deref()) {
        return parse_editor_command(raw, "$VISUAL");
    }
    let editor = crate::env::var("EDITOR").ok();
    if let Some(raw) = non_empty_trimmed(editor.as_deref()) {
        return parse_editor_command(raw, "$EDITOR");
    }

    let prefs = LayeredPreferences::load(Some(repo.dir()))?;
    let local_pref = prefs.local().get(&PrefKey::CoreEditor);
    let global_pref = prefs.global().get(&PrefKey::CoreEditor);
    if let Some(raw) = non_empty_trimmed(local_pref).or_else(|| non_empty_trimmed(global_pref)) {
        return parse_editor_command(raw, "core.editor");
    }

    let git_editor = read_colocated_git_editor(repo);
    resolve_editor_from_layers(
        None,
        None,
        None,
        None,
        git_editor.as_deref(),
        find_fallback_editor,
    )
}

/// Resolves the interactive editor without a repository context (`$VISUAL`,
/// `$EDITOR`, global `core.editor`, then OS `PATH` fallbacks).
#[cfg(test)]
pub fn resolve_editor_command() -> Result<EditorCommand, CliError> {
    let visual = crate::env::var("VISUAL").ok();
    let editor = crate::env::var("EDITOR").ok();
    let prefs = LayeredPreferences::load(None)?;
    let global_pref = prefs.global().get(&PrefKey::CoreEditor);
    resolve_editor_from_layers(
        visual.as_deref(),
        editor.as_deref(),
        None,
        global_pref,
        None,
        find_fallback_editor,
    )
}

/// Validates a `core.editor` preference value using the non-shell tokenizer.
pub fn validate_editor_value(value: &str) -> Result<(), CliError> {
    let trimmed = value.trim();
    if trimmed.is_empty() {
        return Err(bad("core.editor", "editor command cannot be empty"));
    }
    let tokens = tokenize_command(trimmed, "core.editor")
        .map_err(|err| bad("core.editor", &err.to_string()))?;
    let Some((program, _)) = tokens.split_first() else {
        return Err(bad("core.editor", "editor command cannot be empty"));
    };
    if program.is_empty() {
        return Err(bad("core.editor", "editor program cannot be empty"));
    }
    Ok(())
}

fn non_empty_trimmed(value: Option<&str>) -> Option<&str> {
    value.map(str::trim).filter(|s| !s.is_empty())
}

fn read_colocated_git_editor(repo: &Repo) -> Option<String> {
    pqvcs_cli_bridge_api::read_colocated_git_editor(repo)
}

fn find_fallback_editor() -> Option<PathBuf> {
    FALLBACK_EDITORS
        .iter()
        .find_map(|name| crate::executable::find_on_path(OsStr::new(name)))
}

fn resolve_editor_from_layers(
    visual: Option<&str>,
    editor: Option<&str>,
    local_pref: Option<&str>,
    global_pref: Option<&str>,
    git_editor: Option<&str>,
    probe_fallback: impl FnOnce() -> Option<PathBuf>,
) -> Result<EditorCommand, CliError> {
    let chosen = non_empty_trimmed(visual)
        .map(|value| ("$VISUAL", value))
        .or_else(|| non_empty_trimmed(editor).map(|value| ("$EDITOR", value)))
        .or_else(|| non_empty_trimmed(local_pref).map(|value| ("core.editor", value)))
        .or_else(|| non_empty_trimmed(global_pref).map(|value| ("core.editor", value)))
        .or_else(|| non_empty_trimmed(git_editor).map(|value| ("git core.editor", value)));

    if let Some((source_label, raw)) = chosen {
        return parse_editor_command(raw, source_label);
    }

    if let Some(path) = probe_fallback() {
        return Ok(EditorCommand {
            program: path.into_os_string(),
            args: Vec::new(),
        });
    }

    Err(CliError::Editor(NO_EDITOR_ERROR.to_owned()))
}

fn parse_editor_command(raw: &str, source_label: &str) -> Result<EditorCommand, CliError> {
    let tokens = tokenize_command(raw, source_label)?;
    let (program, rest) = tokens
        .split_first()
        .filter(|(program, _)| !program.is_empty())
        .ok_or_else(|| CliError::Editor(NO_EDITOR_ERROR.to_owned()))?;

    Ok(EditorCommand {
        program: OsString::from(program),
        args: rest.iter().map(OsString::from).collect(),
    })
}

/// Splits an editor command string into tokens without invoking a shell.
/// Supports single quotes, double quotes, and backslash escapes before quotes,
/// spaces, or backslashes (preserving Windows path separators like `C:\foo`).
fn tokenize_command(input: &str, var_name: &str) -> Result<Vec<String>, CliError> {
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
        return Err(CliError::Editor(format!(
            "unterminated quote in {var_name}"
        )));
    }
    if in_token {
        tokens.push(current);
    }
    Ok(tokens)
}

/// Truncates at [`SCISSOR_LINE`], strips `#` comment lines, and trims
/// leading/trailing whitespace. Returns an error if the resulting description
/// is empty.
pub fn parse_edited_message(raw: &str) -> Result<String, CliError> {
    let mut kept = Vec::new();
    for line in raw.lines() {
        if line == SCISSOR_LINE {
            break;
        }
        if line.starts_with('#') {
            continue;
        }
        kept.push(line);
    }
    let cleaned = kept.join("\n");
    let trimmed = cleaned.trim();
    if trimmed.is_empty() {
        return Err(CliError::Editor(
            "aborting due to empty description".to_owned(),
        ));
    }
    Ok(trimmed.to_owned())
}

/// Writes `initial_template` to a private temporary file, launches `spec`,
/// and returns the cleaned description.
///
/// The caller must release any repository lock before calling this function.
pub fn prompt_message_with(
    spec: &EditorCommand,
    initial_template: &str,
) -> Result<String, CliError> {
    let tmp = TempEditorDir::create()?;
    let msg_path = tmp.path().join("ORD_EDITMSG");
    write_private_file(&msg_path, initial_template.as_bytes())?;

    let mut cmd = crate::executable::command_for(&spec.program, None);
    cmd.args(&spec.args).arg(&msg_path);

    let status = cmd.status().map_err(|source| {
        CliError::Editor(format!(
            "failed to launch editor '{}': {source}",
            escape(spec.program.as_encoded_bytes())
        ))
    })?;

    if !status.success() {
        let detail = match status.code() {
            Some(code) => format!("exit status {code}"),
            None => "terminated by signal".to_owned(),
        };
        return Err(CliError::Editor(format!(
            "editor '{}' failed ({detail}); aborting",
            escape(spec.program.as_encoded_bytes())
        )));
    }

    let raw = fs::read_to_string(&msg_path).map_err(|source| CliError::Io {
        path: msg_path,
        source,
    })?;
    parse_edited_message(&raw)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::env::EnvGuard;

    #[test]
    fn parse_edited_message_strips_comments_and_trims_whitespace() {
        let raw =
            "\n  Add interactive prompts  \n\n# Comment line\nDetails here.\n# Another comment\n\n";
        assert_eq!(
            parse_edited_message(raw).unwrap(),
            "Add interactive prompts  \n\nDetails here."
        );
    }

    #[test]
    fn parse_edited_message_rejects_empty_or_comment_only_input() {
        assert!(matches!(
            parse_edited_message(""),
            Err(CliError::Editor(msg)) if msg.contains("empty description")
        ));
        assert!(matches!(
            parse_edited_message("   \n# comment\n\t\n# another\n"),
            Err(CliError::Editor(msg)) if msg.contains("empty description")
        ));
    }

    #[test]
    fn resolve_editor_prefers_layered_precedence_and_errors_when_unset() {
        let resolve = |visual, editor, local, global, git, fallback: Option<&str>| {
            resolve_editor_from_layers(visual, editor, local, global, git, || {
                fallback.map(PathBuf::from)
            })
        };

        // $VISUAL beats everything.
        let spec = resolve(
            Some("code --wait"),
            Some("vi"),
            Some("local-ed"),
            Some("global-ed"),
            Some("git-ed"),
            Some("/usr/bin/nano"),
        )
        .unwrap();
        assert_eq!(spec.program, OsString::from("code"));
        assert_eq!(spec.args, vec![OsString::from("--wait")]);

        // Blank $VISUAL falls through to $EDITOR.
        let spec = resolve(
            Some("   "),
            Some("nano -w"),
            Some("local-ed"),
            Some("global-ed"),
            Some("git-ed"),
            Some("/usr/bin/vi"),
        )
        .unwrap();
        assert_eq!(spec.program, OsString::from("nano"));
        assert_eq!(spec.args, vec![OsString::from("-w")]);

        // Local core.editor beats global core.editor, git core.editor, and OS fallback.
        let spec = resolve(
            None,
            None,
            Some("\"local editor\" --flag 'a b'"),
            Some("global-ed"),
            Some("git-ed"),
            Some("/usr/bin/nano"),
        )
        .unwrap();
        assert_eq!(spec.program, OsString::from("local editor"));
        assert_eq!(
            spec.args,
            vec![OsString::from("--flag"), OsString::from("a b")]
        );

        // Global core.editor beats git core.editor and OS fallback.
        let spec = resolve(
            None,
            None,
            None,
            Some("hx --grammar"),
            Some("git-ed"),
            Some("/usr/bin/nano"),
        )
        .unwrap();
        assert_eq!(spec.program, OsString::from("hx"));
        assert_eq!(spec.args, vec![OsString::from("--grammar")]);

        // Colocated git core.editor beats OS fallback.
        let spec = resolve(
            None,
            None,
            None,
            None,
            Some("vim -f"),
            Some("/usr/bin/nano"),
        )
        .unwrap();
        assert_eq!(spec.program, OsString::from("vim"));
        assert_eq!(spec.args, vec![OsString::from("-f")]);

        // OS fallback is used when no explicit editor is configured.
        let spec = resolve(None, None, None, None, None, Some("/usr/bin/nano")).unwrap();
        assert_eq!(spec.program, OsString::from("/usr/bin/nano"));
        assert!(spec.args.is_empty());

        // Actionable error when nothing is configured and no OS fallback exists.
        let err = resolve(None, None, None, None, None, None).unwrap_err();
        let msg = err.to_string();
        assert!(msg.contains("ord config set --global core.editor"), "{msg}");
        assert!(msg.contains("$VISUAL"), "{msg}");
        assert!(msg.contains("$EDITOR"), "{msg}");
        assert!(msg.contains("-m <MESSAGE>"), "{msg}");

        let err = resolve(Some("   "), Some(""), None, None, None, None).unwrap_err();
        assert!(err.to_string().contains("$VISUAL"), "{err}");

        let err = resolve(Some("vim 'unterminated"), None, None, None, None, None).unwrap_err();
        assert!(
            err.to_string().contains("unterminated quote in $VISUAL"),
            "{err}"
        );

        let err = resolve(None, None, Some("vim 'unterminated"), None, None, None).unwrap_err();
        assert!(
            err.to_string()
                .contains("unterminated quote in core.editor"),
            "{err}"
        );
    }

    #[test]
    fn resolve_editor_command_reads_thread_local_env_overrides() {
        let tmp = TempEditorDir::create().unwrap();
        let mut guard = EnvGuard::new();
        guard.set("ORD_CONFIG_HOME", tmp.path().as_os_str());
        guard.set("PATH", "");
        guard.remove("VISUAL");
        guard.set("EDITOR", "ed -s");
        let spec = resolve_editor_command().unwrap();
        assert_eq!(spec.program, OsString::from("ed"));
        assert_eq!(spec.args, vec![OsString::from("-s")]);

        guard.set("VISUAL", "hx");
        let spec = resolve_editor_command().unwrap();
        assert_eq!(spec.program, OsString::from("hx"));
        assert!(spec.args.is_empty());

        guard.remove("VISUAL");
        guard.remove("EDITOR");
        assert!(resolve_editor_command().is_err());
    }

    #[cfg(unix)]
    #[test]
    fn find_fallback_editor_prefers_nano_then_vi_on_unix_path() {
        use std::os::unix::fs::PermissionsExt;

        let tmp = TempEditorDir::create().unwrap();
        let bin_vi = tmp.path().join("bin-vi");
        let bin_nano = tmp.path().join("bin-nano");
        fs::create_dir_all(&bin_vi).unwrap();
        fs::create_dir_all(&bin_nano).unwrap();

        let vi = bin_vi.join("vi");
        fs::write(&vi, "#!/bin/sh\nexit 0\n").unwrap();
        fs::set_permissions(&vi, fs::Permissions::from_mode(0o755)).unwrap();

        let mut guard = EnvGuard::new();
        guard.set("PATH", bin_vi.as_os_str());
        assert_eq!(find_fallback_editor(), Some(vi.clone()));

        let nano = bin_nano.join("nano");
        fs::write(&nano, "#!/bin/sh\nexit 0\n").unwrap();
        fs::set_permissions(&nano, fs::Permissions::from_mode(0o755)).unwrap();

        let joined = std::env::join_paths([&bin_vi, &bin_nano]).unwrap();
        guard.set("PATH", &joined);
        assert_eq!(find_fallback_editor(), Some(nano));

        guard.set("PATH", "");
        assert_eq!(find_fallback_editor(), None);
    }

    #[test]
    fn parse_edited_message_truncates_at_scissor_line() {
        let raw = format!(
            "Add verbose diff support\n\n# Comment above scissor\nBody details.\n\
             {SCISSOR_LINE}\n\
             # Everything below is ignored.\n\
             diff --git a/foo.txt b/foo.txt\n\
             --- a/foo.txt\n\
             +++ b/foo.txt\n\
             +new line\n"
        );
        assert_eq!(
            parse_edited_message(&raw).unwrap(),
            "Add verbose diff support\n\nBody details."
        );

        let empty_above_scissor =
            format!("  \n# only comments above\n{SCISSOR_LINE}\n+diff line that must be ignored\n");
        assert!(matches!(
            parse_edited_message(&empty_above_scissor),
            Err(CliError::Editor(msg)) if msg.contains("empty description")
        ));
    }

    #[test]
    fn write_and_remove_draft_message_overwrites_privately_and_ignores_missing() {
        let tmp = TempEditorDir::create().unwrap();
        let path = write_draft_message(tmp.path(), "first draft").unwrap();
        assert_eq!(path, tmp.path().join(LAST_EDITMSG_FILE));
        assert_eq!(fs::read_to_string(&path).unwrap(), "first draft");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(&path).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600);
        }

        // Overwriting an existing draft succeeds and preserves private permissions.
        let path2 = write_draft_message(tmp.path(), "second draft").unwrap();
        assert_eq!(path2, path);
        assert_eq!(fs::read_to_string(&path).unwrap(), "second draft");

        remove_draft_message(&path).unwrap();
        assert!(!path.exists());
        // Removing an already-absent draft is a no-op.
        remove_draft_message(&path).unwrap();
    }

    #[test]
    fn temp_editor_dir_removes_itself_on_drop() {
        let dir_path;
        let file_path;
        {
            let tmp = TempEditorDir::create().unwrap();
            dir_path = tmp.path().to_path_buf();
            file_path = dir_path.join("ORD_EDITMSG");
            write_private_file(&file_path, b"# hello\n").unwrap();
            assert!(dir_path.is_dir());
            assert!(file_path.is_file());
        }
        assert!(!dir_path.exists());
        assert!(!file_path.exists());
    }
}
