//! Key-store boundary validation and [`VerifiedKeyStore`] proof token.
//!
//! Ensures the device [`KeyStore`] resolves outside the repository working copy
//! and lazily queries `std::env::current_dir()` only when a relative path needs
//! resolution.

use std::ffi::OsString;
use std::path::{Component, Path, PathBuf};
use std::{fs, io};

use pqvcs_keystore::file::{DEVICE_KEY_DIR_NAME, DEVICE_KEY_DIR_VAR};
use pqvcs_keystore::KeyStore;

use crate::display::escape;
#[cfg(not(windows))]
use crate::display::shell_quote;
use crate::error::CliError;

/// Proof that a [`KeyStore`] resolves outside a specific repository root.
///
/// Can only be constructed inside `keys` after [`ensure_key_store_outside_repo`]
/// confirms the boundary invariant, and binds its proof to the validated
/// repository root so a token from one repository cannot bypass checks for
/// another.
#[derive(Debug, Clone)]
pub struct VerifiedKeyStore<'a> {
    store: &'a KeyStore,
    repo_root: PathBuf,
}

impl<'a> VerifiedKeyStore<'a> {
    /// Verifies that `store` resolves outside `repo_root` and returns a
    /// proof token bound to `repo_root`.
    pub fn verify(repo_root: &Path, store: &'a KeyStore) -> Result<Self, CliError> {
        ensure_key_store_outside_repo(repo_root, store)
    }

    /// The underlying verified [`KeyStore`].
    pub fn store(&self) -> &'a KeyStore {
        self.store
    }

    /// The repository root path this proof token was validated against.
    pub fn repo_root(&self) -> &Path {
        &self.repo_root
    }

    /// Returns `true` when this proof covers the exact `(repo_root, store)` pair.
    pub fn matches(&self, repo_root: &Path, store: &KeyStore) -> bool {
        self.repo_root == repo_root && self.store.dir() == store.dir()
    }

    /// Confirms this proof covers `repo_root`, performing zero filesystem
    /// syscalls when `repo_root` matches the validated root and re-verifying
    /// otherwise.
    pub fn ensure_for_repo(&self, repo_root: &Path) -> Result<(), CliError> {
        if self.repo_root == repo_root {
            return Ok(());
        }
        ensure_key_store_outside_repo(repo_root, self.store)?;
        Ok(())
    }

    /// Returns a [`VerifiedKeyStore`] bound to `repo_root`, reusing `self`
    /// without filesystem syscalls when `repo_root` already matches.
    pub(super) fn for_repo(self, repo_root: &Path) -> Result<Self, CliError> {
        if self.repo_root == repo_root {
            return Ok(self);
        }
        ensure_key_store_outside_repo(repo_root, self.store)
    }
}

#[cfg(debug_assertions)]
std::thread_local! {
    static KEY_STORE_CHECK_COUNT: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

#[cfg(debug_assertions)]
fn note_key_store_check() {
    KEY_STORE_CHECK_COUNT.with(|c| c.set(c.get().saturating_add(1)));
}

/// Resets the test-only `ensure_key_store_outside_repo` invocation counter on
/// the current thread.
#[cfg(debug_assertions)]
pub fn reset_key_store_check_count() {
    KEY_STORE_CHECK_COUNT.with(|c| c.set(0));
}

/// Returns the number of `ensure_key_store_outside_repo` invocations recorded
/// on the current thread since the last reset.
#[cfg(debug_assertions)]
pub fn key_store_check_count() -> usize {
    KEY_STORE_CHECK_COUNT.with(std::cell::Cell::get)
}

/// Lazily fetches and caches the current working directory only when a
/// relative path needs to be resolved.
struct LazyCwd<F> {
    cached: Option<PathBuf>,
    fetch: F,
}

impl<F> LazyCwd<F>
where
    F: FnMut() -> Result<PathBuf, CliError>,
{
    fn new(fetch: F) -> Self {
        Self {
            cached: None,
            fetch,
        }
    }

    fn get(&mut self) -> Result<&Path, CliError> {
        if self.cached.is_none() {
            self.cached = Some((self.fetch)()?);
        }
        self.cached.as_deref().ok_or_else(|| CliError::Io {
            path: PathBuf::from("<current directory>"),
            source: io::Error::other("current directory unavailable"),
        })
    }
}

/// Refuses to use `store` if it resolves inside `repo_root`, returning a
/// [`VerifiedKeyStore`] proof bound to `repo_root` on success.
///
/// The error carries display-escaped paths and a full copyable
/// `ORD_KEY_DIR` setting pointing to a safe platform default outside the
/// repository (or a placeholder when no platform default lies outside it).
pub fn ensure_key_store_outside_repo<'a>(
    repo_root: &Path,
    store: &'a KeyStore,
) -> Result<VerifiedKeyStore<'a>, CliError> {
    #[cfg(debug_assertions)]
    note_key_store_check();
    ensure_key_store_outside_repo_with(
        repo_root,
        store,
        || {
            std::env::current_dir().map_err(|source| CliError::Io {
                path: PathBuf::from("<current directory>"),
                source,
            })
        },
        crate::env::var_os,
    )
}

#[cfg(debug_assertions)]
#[doc(hidden)]
pub fn ensure_key_store_outside_repo_in<'a>(
    repo_root: &Path,
    cwd: &Path,
    store: &'a KeyStore,
    env: impl Fn(&str) -> Option<OsString>,
) -> Result<VerifiedKeyStore<'a>, CliError> {
    ensure_key_store_outside_repo_with(repo_root, store, || Ok(cwd.to_path_buf()), env)
}

#[doc(hidden)]
pub fn ensure_key_store_outside_repo_with<'a>(
    repo_root: &Path,
    store: &'a KeyStore,
    fetch_cwd: impl FnMut() -> Result<PathBuf, CliError>,
    env: impl Fn(&str) -> Option<OsString>,
) -> Result<VerifiedKeyStore<'a>, CliError> {
    let mut cwd = LazyCwd::new(fetch_cwd);
    let resolved_root = resolve_path(repo_root, &mut cwd)?;
    let resolved_store = resolve_path(store.dir(), &mut cwd)?;
    if !path_starts_with(&resolved_store, &resolved_root) {
        return Ok(VerifiedKeyStore {
            store,
            repo_root: repo_root.to_path_buf(),
        });
    }
    let safe_default = safe_default_outside(&resolved_root, &mut cwd, &env)?;
    Err(key_store_in_wc_error(
        store.dir(),
        repo_root,
        safe_default.as_deref(),
    ))
}

/// Platform default key-store candidates (ignoring `ORD_KEY_DIR` and legacy
/// `PQVCS_KEY_DIR`), returning the first one that resolves outside
/// `resolved_root`.
fn safe_default_outside<F>(
    resolved_root: &Path,
    cwd: &mut LazyCwd<F>,
    env: &impl Fn(&str) -> Option<OsString>,
) -> Result<Option<PathBuf>, CliError>
where
    F: FnMut() -> Result<PathBuf, CliError>,
{
    let non_empty = |name: &str| env(name).filter(|v| !v.is_empty());
    let mut candidates = Vec::new();
    #[cfg(windows)]
    if let Some(base) = non_empty("LOCALAPPDATA") {
        candidates.push(PathBuf::from(base).join(DEVICE_KEY_DIR_NAME));
    }
    #[cfg(not(windows))]
    {
        if let Some(base) = non_empty("XDG_DATA_HOME") {
            candidates.push(PathBuf::from(base).join(DEVICE_KEY_DIR_NAME));
        }
        if let Some(home) = non_empty("HOME") {
            candidates.push(
                PathBuf::from(home)
                    .join(".local")
                    .join("share")
                    .join(DEVICE_KEY_DIR_NAME),
            );
        }
    }

    for candidate in candidates {
        let resolved = resolve_path(&candidate, cwd)?;
        if !path_starts_with(&resolved, resolved_root) {
            return Ok(Some(candidate));
        }
    }
    Ok(None)
}

#[doc(hidden)]
pub fn escape_path(path: &Path) -> String {
    escape(path.as_os_str().as_encoded_bytes())
}

#[doc(hidden)]
pub fn key_store_in_wc_error(
    key_dir: &Path,
    repo_root: &Path,
    safe_default: Option<&Path>,
) -> CliError {
    let guidance = match safe_default.and_then(env_setting_hint) {
        Some(hint) => format!("move any existing key files outside the repository and set {hint}"),
        None => format!(
            "set {DEVICE_KEY_DIR_VAR} to a private directory outside the repository (for example: {})",
            env_setting_placeholder()
        ),
    };
    CliError::KeyStoreInWorkingCopy {
        key_dir: escape_path(key_dir),
        repo_root: escape_path(repo_root),
        guidance,
    }
}

#[doc(hidden)]
pub fn env_setting_hint(dir: &Path) -> Option<String> {
    let text = dir.to_str()?;
    if text.chars().any(char::is_control) {
        return None;
    }
    #[cfg(windows)]
    {
        Some(format!(
            "$env:{DEVICE_KEY_DIR_VAR} = '{}'",
            ps_single_quote(text)
        ))
    }
    #[cfg(not(windows))]
    {
        Some(format!("export {DEVICE_KEY_DIR_VAR}={}", shell_quote(text)))
    }
}

#[cfg(windows)]
fn ps_single_quote(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for ch in text.chars() {
        if matches!(ch, '\'' | '\u{2018}' | '\u{2019}' | '\u{201A}' | '\u{201B}') {
            out.push(ch);
            out.push(ch);
        } else {
            out.push(ch);
        }
    }
    out
}

#[doc(hidden)]
pub fn env_setting_placeholder() -> &'static str {
    #[cfg(windows)]
    {
        "$env:ORD_KEY_DIR = 'C:\\path\\outside\\repo'"
    }
    #[cfg(not(windows))]
    {
        "export ORD_KEY_DIR=/path/outside/repo"
    }
}

/// Resolves `path` (relative to `cwd` if not absolute) by canonicalizing its
/// deepest existing ancestor and replaying any non-existent trailing components.
fn resolve_path<F>(path: &Path, cwd: &mut LazyCwd<F>) -> Result<PathBuf, CliError>
where
    F: FnMut() -> Result<PathBuf, CliError>,
{
    let abs = if path.is_absolute() {
        path.to_path_buf()
    } else {
        cwd.get()?.join(path)
    };
    let mut comps = abs.components();
    let mut tail = Vec::new();
    let mut resolved = loop {
        let cur = comps.as_path();
        match fs::canonicalize(cur) {
            Ok(canon) => break canon,
            Err(e)
                if matches!(
                    e.kind(),
                    io::ErrorKind::NotFound | io::ErrorKind::NotADirectory
                ) =>
            {
                let Some(comp) = comps.next_back() else {
                    return Ok(normalize_lexical(&abs));
                };
                tail.push(comp);
            }
            Err(source) => return Err(CliError::io(cur, source)),
        }
    };
    for comp in tail.into_iter().rev() {
        match comp {
            Component::CurDir => {}
            Component::ParentDir => {
                resolved.pop();
            }
            Component::Normal(part) => resolved.push(part),
            Component::RootDir | Component::Prefix(_) => {}
        }
    }
    Ok(resolved)
}

fn normalize_lexical(path: &Path) -> PathBuf {
    let mut out = PathBuf::new();
    for comp in path.components() {
        match comp {
            Component::CurDir => {}
            Component::ParentDir => {
                out.pop();
            }
            other => out.push(other.as_os_str()),
        }
    }
    out
}

fn path_starts_with(candidate: &Path, root: &Path) -> bool {
    #[cfg(windows)]
    {
        let mut c_iter = candidate.components();
        for r_comp in root.components() {
            let Some(c_comp) = c_iter.next() else {
                return false;
            };
            if c_comp.as_os_str().to_string_lossy().to_lowercase()
                != r_comp.as_os_str().to_string_lossy().to_lowercase()
            {
                return false;
            }
        }
        true
    }
    #[cfg(not(windows))]
    {
        candidate.starts_with(root)
    }
}
