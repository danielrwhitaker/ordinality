//! Parsing of Git's `core.excludesFile` configuration across system, XDG,
//! user, and repository-local config files.

use std::path::{Path, PathBuf};

use pqvcs_kernel::regular_file::{read_bounded, read_bounded_following_symlinks, BoundedFile};

use crate::wc::MAX_GIT_CONFIG_BYTES;

/// What Git's configuration says about `core.excludesFile`.
#[derive(Debug, Clone, PartialEq, Eq)]
#[doc(hidden)]
pub enum ExcludesSetting {
    /// An empty value: Git reads no exclude file.
    Off,
    /// The file the value names.
    File(PathBuf),
}

/// The file `core.excludesFile` names: the value Git's configuration files
/// set, or Git's default when none does.
#[doc(hidden)]
pub fn user_excludes_file(root: &Path) -> Option<PathBuf> {
    match configured_excludes_file(root) {
        Some(ExcludesSetting::File(path)) => Some(path),
        Some(ExcludesSetting::Off) => None,
        None => default_excludes_file(),
    }
}

/// `shortcut: core.excludesFile is parsed from the Git configuration files
/// here rather than through git/config.rs, which needs a Git and so may start
/// a process, and a Snapshot that changes nothing must start none. The cost is
/// that only this key is read and that include.path and includeIf are not
/// followed, so a value set in an included file is missed; and a value that
/// `git -c` or GIT_CONFIG_* options would override is not seen.`
///
/// The last `core.excludesFile` set, later files winning as Git orders them.
#[doc(hidden)]
pub fn configured_excludes_file(root: &Path) -> Option<ExcludesSetting> {
    let mut value = None;
    let files = config_files(root);
    for (file, follow_symlinks) in &files {
        let read = if *follow_symlinks {
            read_bounded_following_symlinks(file, MAX_GIT_CONFIG_BYTES)
        } else {
            read_bounded(file, MAX_GIT_CONFIG_BYTES)
        };
        let Ok(BoundedFile::Bytes(contents)) = read else {
            continue;
        };
        if let Some(setting) = excludes_value(&contents) {
            value = Some(setting);
        }
    }
    value
}

/// Git's configuration files in the order it reads them, so that a value in a
/// later file overrides an earlier one. A file that is missing, as most of
/// them are, contributes nothing.
///
/// The boolean indicates whether symlinks are followed: system and user-level
/// global config files may be symlinks (for example, managed dotfiles), while
/// the repository-local `.git/config` is untrusted and must not follow symlinks.
fn config_files(root: &Path) -> Vec<(PathBuf, bool)> {
    let mut files = Vec::new();
    // Ignore `GIT_CONFIG_SYSTEM` and `GIT_CONFIG_GLOBAL` to match
    // `REMOVED_ENVIRONMENT` in `git/binary.rs`.
    if crate::env::var_os("GIT_CONFIG_NOSYSTEM").is_none() {
        files.extend(system_config_file().map(|path| (path, true)));
    }
    if let Some(dir) = xdg_config_dir() {
        files.push((dir.join("git").join("config"), true));
    }
    if let Some(home) = home_dir() {
        files.push((home.join(".gitconfig"), true));
    }
    let dot_git = root.join(".git");
    if crate::helpers::is_real_dir(&dot_git) {
        files.push((dot_git.join("config"), false));
    }
    files
}

/// Git's system-wide configuration file.
#[cfg(windows)]
#[doc(hidden)]
pub fn system_config_file() -> Option<PathBuf> {
    crate::env::var_os("PROGRAMDATA")
        .filter(|v| !v.is_empty())
        .map(|dir| PathBuf::from(dir).join("Git").join("config"))
}

/// Git's system-wide configuration file.
#[cfg(not(windows))]
pub(super) fn system_config_file() -> Option<PathBuf> {
    Some(PathBuf::from("/etc/gitconfig"))
}

/// `$XDG_CONFIG_HOME`, when set to a non-empty value.
fn xdg_config_home() -> Option<PathBuf> {
    crate::env::var_os("XDG_CONFIG_HOME")
        .filter(|v| !v.is_empty())
        .map(PathBuf::from)
}

/// `$XDG_CONFIG_HOME`, or `~/.config` when it is not set, as Git falls back.
fn xdg_config_dir() -> Option<PathBuf> {
    xdg_config_home().or_else(|| home_dir().map(|home| home.join(".config")))
}

/// The user's home directory as Git finds it: `HOME`, else `USERPROFILE`.
fn home_dir() -> Option<PathBuf> {
    crate::env::var_os("HOME")
        .filter(|v| !v.is_empty())
        .or_else(|| crate::env::var_os("USERPROFILE").filter(|v| !v.is_empty()))
        .map(PathBuf::from)
}

/// Git's default exclude file: `$XDG_CONFIG_HOME/git/ignore`, else
/// `~/.config/git/ignore`.
#[doc(hidden)]
pub fn default_excludes_file() -> Option<PathBuf> {
    xdg_config_dir().map(|dir| dir.join("git").join("ignore"))
}

/// The `core.excludesFile` value in one Git configuration file, if it sets it.
fn excludes_value(contents: &[u8]) -> Option<ExcludesSetting> {
    let text = String::from_utf8_lossy(contents);
    let mut section = String::new();
    let mut found = None;
    for line in logical_lines(&text) {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') || line.starts_with(';') {
            continue;
        }
        if let Some(rest) = line.strip_prefix('[') {
            // Only a plain `[core]` holds this key: `[core "sub"]` holds
            // `core.sub.*` ones instead.
            let name = rest.split(']').next().unwrap_or_default().trim();
            section = if name.is_empty() || name.contains(char::is_whitespace) {
                String::new()
            } else {
                name.to_ascii_lowercase()
            };
            continue;
        }
        if section != "core" {
            continue;
        }
        let (key, value) = split_key_value(line);
        if !key.eq_ignore_ascii_case("excludesFile") {
            continue;
        }
        let value = unquote(strip_comment(value.unwrap_or_default()).trim());
        found = Some(if value.is_empty() {
            ExcludesSetting::Off
        } else {
            ExcludesSetting::File(expand_tilde(&value))
        });
    }
    found
}

/// The file's lines, a line ending in `\` joined to the next one.
fn logical_lines(text: &str) -> Vec<String> {
    let mut lines = Vec::new();
    let mut joined = String::new();
    for raw in text.lines() {
        let line = raw.trim_end();
        match line.strip_suffix('\\') {
            Some(head) => joined.push_str(head),
            None => {
                joined.push_str(line);
                lines.push(std::mem::take(&mut joined));
            }
        }
    }
    if !joined.is_empty() {
        lines.push(joined);
    }
    lines
}

/// Splits one configuration line at its `=`, or else at its first run of
/// whitespace, into the key and the value after it.
fn split_key_value(line: &str) -> (&str, Option<&str>) {
    if let Some(i) = line.find('=') {
        let key = line.get(..i).unwrap_or_default().trim_end();
        let value = line.get(i.saturating_add(1)..).unwrap_or_default();
        return (key, Some(value));
    }
    match line.split_once(char::is_whitespace) {
        Some((key, value)) => (key, Some(value)),
        None => (line, None),
    }
}

/// Drops a trailing comment: a `#` or `;` that starts the value or follows
/// whitespace, outside double quotes.
#[doc(hidden)]
pub fn strip_comment(value: &str) -> &str {
    let mut quoted = false;
    let mut escaped = false;
    let mut after_space = true;
    for (i, c) in value.char_indices() {
        if escaped {
            escaped = false;
        } else if quoted && c == '\\' {
            escaped = true;
        } else if c == '"' {
            quoted = !quoted;
        } else if !quoted && after_space && (c == '#' || c == ';') {
            return value.get(..i).unwrap_or(value);
        }
        after_space = c.is_whitespace();
    }
    value
}

/// Removes Git's double quotes around a value and the escapes inside them.
#[doc(hidden)]
pub fn unquote(value: &str) -> String {
    let Some(inner) = value.strip_prefix('"').and_then(|v| v.strip_suffix('"')) else {
        return value.to_string();
    };
    let mut out = String::with_capacity(inner.len());
    let mut escaped = false;
    for c in inner.chars() {
        if escaped {
            out.push(match c {
                'n' => '\n',
                't' => '\t',
                'b' => '\u{8}',
                other => other,
            });
            escaped = false;
        } else if c == '\\' {
            escaped = true;
        } else {
            out.push(c);
        }
    }
    out
}

/// An absolute path for a configured one, with a leading `~` made the user's
/// home directory.
fn expand_tilde(value: &str) -> PathBuf {
    if value == "~" {
        return home_dir().unwrap_or_else(|| PathBuf::from(value));
    }
    let rest = value
        .strip_prefix("~/")
        .or_else(|| value.strip_prefix("~\\"));
    match rest {
        Some(rest) => home_dir().map_or_else(|| PathBuf::from(value), |home| home.join(rest)),
        None => PathBuf::from(value),
    }
}
