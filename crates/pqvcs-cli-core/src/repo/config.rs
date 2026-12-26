//! Repository configuration parsing, rendering, and validation (`.ord/config`).

use std::time::Duration;

use pqvcs_kernel::crypto::keys::Profile;
use pqvcs_kernel::hash::HashAlgorithm;

use crate::error::CliError;
use crate::wc::portable::{NameFolding, Normalization};

/// The only `format` value this build knows.
pub(crate) const FORMAT: u64 = 1;
/// `max_new_file_size` when `ord init` writes the config (Requirement 6.2).
pub const DEFAULT_MAX_NEW_FILE_SIZE: u64 = 1_048_576;
/// `git_provenance_trailers` when `ord init` writes the config (opt-in, off by default).
pub const DEFAULT_GIT_PROVENANCE_TRAILERS: bool = false;
/// Default execution timeout in seconds for local lifecycle hooks (`0` disables timeout).
pub const DEFAULT_HOOK_TIMEOUT_SECONDS: u64 = 60;
/// Test-only: the hook execution timeout in milliseconds, in place of `hook_timeout_seconds`.
pub const HOOK_TIMEOUT_ENV: &str = "ORD_TEST_HOOK_TIMEOUT_MS";
/// Default loose-object count threshold for automatic post-save packing (`0` disables).
pub const DEFAULT_AUTO_PACK_LOOSE_OBJECTS: u64 = 256;
/// Default total loose-object byte threshold for automatic post-save packing (32 MiB; `0` disables).
pub const DEFAULT_AUTO_PACK_LOOSE_BYTES: u64 = 32 * 1024 * 1024;

/// Supported built-in merge tool preset names.
pub const MERGETOOL_PRESET_NAMES: &[&str] =
    &["vimdiff", "meld", "kdiff3", "code", "smerge", "opendiff"];

/// Returns `true` when `name` is a supported preset name or `custom`/`env`.
pub fn is_valid_tool_selector(name: &str) -> bool {
    MERGETOOL_PRESET_NAMES.contains(&name) || matches!(name, "custom" | "env")
}

/// The parsed `.ord/config` (Requirement 6.2).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Config {
    /// The repository format; only 1 exists.
    pub format: u64,
    /// The repository ID: 16 random bytes.
    pub repository: [u8; 16],
    /// The hash algorithm of every Object_ID.
    pub hash: HashAlgorithm,
    /// The signature profile.
    pub profile: Profile,
    /// Whether the disk treats names case-insensitively (the case probe).
    pub case_insensitive: bool,
    /// How the disk treats canonically equivalent Unicode names. Configs
    /// written before the key existed lack it; that reads as `none`.
    pub normalization: Normalization,
    /// The size above which new untracked files are skipped; 0 means no limit.
    pub max_new_file_size: u64,
    /// Whether newly exported Git commits append advisory `Ord-Signer` and
    /// `Ord-Agent-Run` trailers. Configs written before the key existed lack
    /// it; that reads as `false`.
    pub git_provenance_trailers: bool,
    /// Optional default merge tool preset (`vimdiff`, `meld`, `kdiff3`, `code`,
    /// `smerge`, `opendiff`, `custom`, or `env`).
    pub mergetool: Option<String>,
    /// Optional shell command executed before `ord save` snapshots and records.
    pub pre_save_hook: Option<String>,
    /// Optional shell command executed to validate or rewrite the message before `ord save`.
    pub commit_msg_hook: Option<String>,
    /// Optional shell command executed after `ord save` completes and releases the write lock.
    pub post_save_hook: Option<String>,
    /// Optional shell command executed before `ord git push` invokes remote transport.
    pub pre_push_hook: Option<String>,
    /// Whether native `.ord/hooks/pre-save` executables are allowed to run
    /// before `ord save` (opt-in, default `false`).
    pub allow_tracked_pre_save_hook: bool,
    /// Whether all native `.ord/hooks/*` executables (`pre-save`, `commit-msg`,
    /// `post-save`, `pre-push`) are allowed to run (opt-in, default `false`).
    pub allow_tracked_hooks: bool,
    /// Whether colocated repositories also execute their Git `pre-commit` hook
    /// before `ord save` (opt-in, default `false`).
    pub git_pre_commit_hook: bool,
    /// Opt-in bridge for colocated Git `pre-commit`, `prepare-commit-msg`,
    /// `commit-msg`, and `pre-push` hooks (default `false`).
    pub git_hooks: bool,
    /// Opt-in Git `pre-push` hook during `ord git push` (default `false`).
    pub git_pre_push_hook: bool,
    /// Maximum runtime in seconds for each local lifecycle hook (`0` disables timeout).
    pub hook_timeout_seconds: u64,
    /// Optional lock wait timeout in milliseconds; when unset, defaults to 30 seconds.
    pub lock_timeout_ms: Option<u64>,
    /// Loose-object count threshold for automatic post-save packing (`0` disables).
    pub auto_pack_loose_objects: u64,
    /// Total loose-object byte threshold for automatic post-save packing (`0` disables).
    pub auto_pack_loose_bytes: u64,
}

impl Config {
    /// Whether native `.ord/hooks/pre-save` execution is allowed.
    pub fn tracked_pre_save_allowed(&self) -> bool {
        self.allow_tracked_hooks || self.allow_tracked_pre_save_hook
    }
    /// Whether colocated Git `pre-commit` hook bridging is enabled.
    pub fn git_pre_commit_enabled(&self) -> bool {
        self.git_hooks || self.git_pre_commit_hook
    }
    /// Whether colocated Git `prepare-commit-msg` hook bridging is enabled.
    pub fn git_prepare_commit_msg_enabled(&self) -> bool {
        self.git_hooks
    }
    /// Whether colocated Git `commit-msg` hook bridging is enabled.
    pub fn git_commit_msg_enabled(&self) -> bool {
        self.git_hooks
    }
    /// Whether colocated Git `pre-push` hook bridging is enabled.
    pub fn git_pre_push_enabled(&self) -> bool {
        self.git_hooks || self.git_pre_push_hook
    }
    /// Whether any colocated Git save-time hook is enabled.
    pub fn has_any_git_save_hook_enabled(&self) -> bool {
        self.git_hooks || self.git_pre_commit_hook
    }
    /// Configured hook execution timeout, or `None` when disabled (`0`).
    pub fn hook_timeout(&self) -> Option<Duration> {
        resolve_hook_timeout(
            self.hook_timeout_seconds,
            std::env::var(HOOK_TIMEOUT_ENV).ok().as_deref(),
        )
    }

    /// The config text: the keys of Requirement 6.2 in order, LF endings,
    /// followed by any non-default optional settings.
    pub fn render(&self) -> String {
        let profile = match self.profile {
            Profile::Default => "default",
            Profile::Strict => "strict",
        };
        let mut rendered = format!(
            "format = {}\nrepository = {}\nhash = {}\nprofile = {}\ncase_insensitive = {}\nnormalization = {}\nmax_new_file_size = {}\ngit_provenance_trailers = {}\n",
            self.format,
            hex::encode(self.repository),
            self.hash.name(),
            profile,
            self.case_insensitive,
            self.normalization.as_str(),
            self.max_new_file_size,
            self.git_provenance_trailers,
        );
        let mut push_opt = |key: &str, value: Option<&str>| {
            if let Some(val) = value {
                rendered.push_str(key);
                rendered.push_str(" = ");
                rendered.push_str(val);
                rendered.push('\n');
            }
        };
        push_opt("mergetool", self.mergetool.as_deref());
        push_opt("pre_save_hook", self.pre_save_hook.as_deref());
        push_opt("commit_msg_hook", self.commit_msg_hook.as_deref());
        push_opt("post_save_hook", self.post_save_hook.as_deref());
        push_opt("pre_push_hook", self.pre_push_hook.as_deref());
        let mut push_flag = |on, text| {
            if on {
                rendered.push_str(text);
            }
        };
        push_flag(
            self.allow_tracked_pre_save_hook,
            "allow_tracked_pre_save_hook = true\n",
        );
        push_flag(self.allow_tracked_hooks, "allow_tracked_hooks = true\n");
        push_flag(self.git_pre_commit_hook, "git_pre_commit_hook = true\n");
        push_flag(self.git_hooks, "git_hooks = true\n");
        push_flag(self.git_pre_push_hook, "git_pre_push_hook = true\n");
        if self.hook_timeout_seconds != DEFAULT_HOOK_TIMEOUT_SECONDS {
            rendered.push_str(&format!(
                "hook_timeout_seconds = {}\n",
                self.hook_timeout_seconds
            ));
        }
        if let Some(lock_timeout_ms) = self.lock_timeout_ms {
            rendered.push_str("lock_timeout_ms = ");
            rendered.push_str(&lock_timeout_ms.to_string());
            rendered.push('\n');
        }
        if self.auto_pack_loose_objects != DEFAULT_AUTO_PACK_LOOSE_OBJECTS {
            rendered.push_str(&format!(
                "auto_pack_loose_objects = {}\n",
                self.auto_pack_loose_objects
            ));
        }
        if self.auto_pack_loose_bytes != DEFAULT_AUTO_PACK_LOOSE_BYTES {
            rendered.push_str(&format!(
                "auto_pack_loose_bytes = {}\n",
                self.auto_pack_loose_bytes
            ));
        }
        rendered
    }

    /// How names compare on the Working_Copy's disk.
    pub fn name_folding(&self) -> NameFolding {
        NameFolding {
            case: self.case_insensitive,
            normalization: self.normalization,
        }
    }

    /// Parses config text. Every key must appear exactly once as
    /// `key = value`, except optional keys which default cleanly; unknown keys,
    /// repeated keys, unknown values and a missing final LF are errors that
    /// name the key and value (Requirements 6.2, 6.7). Never panics on any input.
    pub fn parse(bytes: &[u8]) -> Result<Self, CliError> {
        let Ok(text) = std::str::from_utf8(bytes) else {
            return Err(bad("config", "not UTF-8"));
        };
        let Some(body) = text.strip_suffix('\n') else {
            return Err(bad("config", "no final newline"));
        };
        let mut format = None;
        let mut repository = None;
        let mut hash = None;
        let mut profile = None;
        let mut case_insensitive = None;
        let mut normalization = None;
        let mut max_new_file_size = None;
        let mut git_provenance_trailers = None;
        let mut mergetool = None;
        let mut pre_save_hook = None;
        let mut commit_msg_hook = None;
        let mut post_save_hook = None;
        let mut pre_push_hook = None;
        let mut allow_tracked_pre_save_hook = None;
        let mut allow_tracked_hooks = None;
        let mut git_pre_commit_hook = None;
        let mut git_hooks = None;
        let mut git_pre_push_hook = None;
        let mut hook_timeout_seconds = None;
        let mut lock_timeout_ms = None;
        let mut auto_pack_loose_objects = None;
        let mut auto_pack_loose_bytes = None;
        for line in body.split('\n') {
            let Some((key, value)) = line.split_once(" = ") else {
                return Err(bad(line, ""));
            };
            let invalid = || bad(key, value);
            let set_bool = |slot: &mut Option<bool>| -> Result<bool, CliError> {
                Ok(slot
                    .replace(parse_bool_setting(value).ok_or_else(invalid)?)
                    .is_some())
            };
            let set_hook = |slot: &mut Option<String>| -> Result<bool, CliError> {
                Ok(slot
                    .replace(parse_hook_command(value).ok_or_else(invalid)?)
                    .is_some())
            };
            let repeated = match key {
                "format" => format
                    .replace((value == "1").then_some(FORMAT).ok_or_else(invalid)?)
                    .is_some(),
                "repository" => repository
                    .replace(parse_id(value).ok_or_else(invalid)?)
                    .is_some(),
                "hash" => hash
                    .replace(HashAlgorithm::from_name(value.as_bytes()).ok_or_else(invalid)?)
                    .is_some(),
                "profile" => profile
                    .replace(match value {
                        "default" => Profile::Default,
                        "strict" => Profile::Strict,
                        _ => return Err(invalid()),
                    })
                    .is_some(),
                "case_insensitive" => set_bool(&mut case_insensitive)?,
                "normalization" => normalization
                    .replace(match value {
                        "none" => Normalization::None,
                        "canonical" => Normalization::Canonical,
                        "hfs" => Normalization::Hfs,
                        _ => return Err(invalid()),
                    })
                    .is_some(),
                "max_new_file_size" => max_new_file_size
                    .replace(parse_size(value).ok_or_else(invalid)?)
                    .is_some(),
                "git_provenance_trailers" => set_bool(&mut git_provenance_trailers)?,
                "mergetool" => mergetool
                    .replace(
                        is_valid_tool_selector(value)
                            .then(|| value.to_owned())
                            .ok_or_else(invalid)?,
                    )
                    .is_some(),
                "pre_save_hook" => set_hook(&mut pre_save_hook)?,
                "commit_msg_hook" => set_hook(&mut commit_msg_hook)?,
                "post_save_hook" => set_hook(&mut post_save_hook)?,
                "pre_push_hook" => set_hook(&mut pre_push_hook)?,
                "allow_tracked_pre_save_hook" => set_bool(&mut allow_tracked_pre_save_hook)?,
                "allow_tracked_hooks" => set_bool(&mut allow_tracked_hooks)?,
                "git_pre_commit_hook" => set_bool(&mut git_pre_commit_hook)?,
                "git_hooks" => set_bool(&mut git_hooks)?,
                "git_pre_push_hook" => set_bool(&mut git_pre_push_hook)?,
                "hook_timeout_seconds" => hook_timeout_seconds
                    .replace(parse_size(value).ok_or_else(invalid)?)
                    .is_some(),
                "lock_timeout_ms" => lock_timeout_ms
                    .replace(parse_size(value).ok_or_else(invalid)?)
                    .is_some(),
                "auto_pack_loose_objects" => auto_pack_loose_objects
                    .replace(parse_size(value).ok_or_else(invalid)?)
                    .is_some(),
                "auto_pack_loose_bytes" => auto_pack_loose_bytes
                    .replace(parse_size(value).ok_or_else(invalid)?)
                    .is_some(),
                _ => return Err(invalid()),
            };
            if repeated {
                return Err(bad(key, value));
            }
        }
        let missing = |key: &str| bad(key, "missing");
        Ok(Self {
            format: format.ok_or_else(|| missing("format"))?,
            repository: repository.ok_or_else(|| missing("repository"))?,
            hash: hash.ok_or_else(|| missing("hash"))?,
            profile: profile.ok_or_else(|| missing("profile"))?,
            case_insensitive: case_insensitive.ok_or_else(|| missing("case_insensitive"))?,
            normalization: normalization.unwrap_or_default(),
            max_new_file_size: max_new_file_size.ok_or_else(|| missing("max_new_file_size"))?,
            git_provenance_trailers: git_provenance_trailers
                .unwrap_or(DEFAULT_GIT_PROVENANCE_TRAILERS),
            mergetool,
            pre_save_hook,
            commit_msg_hook,
            post_save_hook,
            pre_push_hook,
            allow_tracked_pre_save_hook: allow_tracked_pre_save_hook.unwrap_or(false),
            allow_tracked_hooks: allow_tracked_hooks.unwrap_or(false),
            git_pre_commit_hook: git_pre_commit_hook.unwrap_or(false),
            git_hooks: git_hooks.unwrap_or(false),
            git_pre_push_hook: git_pre_push_hook.unwrap_or(false),
            hook_timeout_seconds: hook_timeout_seconds.unwrap_or(DEFAULT_HOOK_TIMEOUT_SECONDS),
            lock_timeout_ms,
            auto_pack_loose_objects: auto_pack_loose_objects
                .unwrap_or(DEFAULT_AUTO_PACK_LOOSE_OBJECTS),
            auto_pack_loose_bytes: auto_pack_loose_bytes.unwrap_or(DEFAULT_AUTO_PACK_LOOSE_BYTES),
        })
    }
}

/// A [`CliError::Config`] with `key` and `value` cut to a printable length and
/// escaped, since both come from a file that may be hostile.
pub fn bad(key: &str, value: &str) -> CliError {
    let tidy = |s: &str| s.chars().take(64).flat_map(char::escape_debug).collect();
    CliError::Config {
        key: tidy(key),
        value: tidy(value),
    }
}

/// 32 lowercase hex digits as 16 bytes.
fn parse_id(s: &str) -> Option<[u8; 16]> {
    let lower = s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'));
    let mut id = [0u8; 16];
    (lower && hex::decode_to_slice(s, &mut id).is_ok()).then_some(id)
}

/// A decimal count of digits only that fits a `u64`.
pub fn parse_size(s: &str) -> Option<u64> {
    (!s.is_empty() && s.bytes().all(|b| b.is_ascii_digit()))
        .then(|| s.parse().ok())
        .flatten()
}

/// Strict lowercase boolean (`"true"` or `"false"`).
pub fn parse_bool_setting(s: &str) -> Option<bool> {
    match s {
        "true" => Some(true),
        "false" => Some(false),
        _ => None,
    }
}

/// A single-line non-empty hook command without line breaks or NUL bytes.
pub fn parse_hook_command(s: &str) -> Option<String> {
    if s.trim().is_empty() || s.bytes().any(|b| matches!(b, b'\n' | b'\r' | 0)) {
        return None;
    }
    Some(s.to_owned())
}

#[doc(hidden)]
pub fn resolve_hook_timeout(hook_timeout_seconds: u64, env_var: Option<&str>) -> Option<Duration> {
    if hook_timeout_seconds == 0 {
        return None;
    }
    if let Some(ms) = env_var
        .and_then(|v| v.parse::<u64>().ok())
        .filter(|&ms| ms > 0)
    {
        return Some(Duration::from_millis(ms));
    }
    Some(Duration::from_secs(hook_timeout_seconds))
}

/// Reads and parses an already-opened config file, refusing one over
/// [`super::MAX_CONFIG_LEN`].
pub(crate) fn read_config_from_file(
    path: &std::path::Path,
    file: std::fs::File,
) -> Result<Config, CliError> {
    use std::io::Read as _;
    let mut bytes = Vec::with_capacity(super::CONFIG_READ_CAP);
    file.take(super::MAX_CONFIG_LEN.saturating_add(1))
        .read_to_end(&mut bytes)
        .map_err(|e| CliError::io(path, e))?;
    if u64::try_from(bytes.len()).map_or(true, |n| n > super::MAX_CONFIG_LEN) {
        return Err(bad("config", "too long"));
    }
    Config::parse(&bytes)
}

#[cfg(debug_assertions)]
#[doc(hidden)]
pub fn read_config(path: &std::path::Path) -> Result<Config, CliError> {
    let (file, _) = super::open_file_nofollow(path, super::FileAccess::Read)
        .map_err(|e| CliError::io(path, e))?;
    read_config_from_file(path, file)
}
