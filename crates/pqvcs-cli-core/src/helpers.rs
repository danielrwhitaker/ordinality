//! Shared helpers for `pqvcs-cli` workspace crates.

use std::borrow::Cow;
use std::cell::Cell;
use std::ffi::OsStr;
use std::fs;
use std::io;
use std::path::{Component, Path, PathBuf, Prefix};

use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::hash::ObjectId;
use pqvcs_kernel::history::{Change, View};
use pqvcs_kernel::regular_file::{self, BoundedFile};
use pqvcs_kernel::store::ObjectStore;
use pqvcs_kernel::KernelError;

use crate::error::CliError;
use crate::wc::portable::fold_key;

/// Returns whether `meta` (from `fs::symlink_metadata`) represents a Windows
/// reparse point (such as a symlink or directory junction).
#[cfg(windows)]
pub fn is_reparse_point(meta: &fs::Metadata) -> bool {
    use std::os::windows::fs::MetadataExt;
    const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0000_0400;
    meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0
}

/// Non-Windows platforms do not have Windows reparse points; symlinks are
/// already identified by `fs::symlink_metadata`.
#[cfg(not(windows))]
pub fn is_reparse_point(_meta: &fs::Metadata) -> bool {
    false
}

/// Returns whether `meta` (from `fs::symlink_metadata`) describes a real
/// directory and not a symlink or Windows reparse point.
pub fn is_real_dir_metadata(meta: &fs::Metadata) -> bool {
    meta.is_dir() && !is_reparse_point(meta)
}

/// Returns whether `path` is a real directory without following symlinks or
/// Windows reparse points.
pub fn is_real_dir(path: &Path) -> bool {
    fs::symlink_metadata(path).is_ok_and(|meta| is_real_dir_metadata(&meta))
}

/// Returns whether `path` is a real regular file without following symlinks or
/// Windows reparse points.
pub fn is_real_file(path: &Path) -> bool {
    fs::symlink_metadata(path).is_ok_and(|meta| meta.is_file() && !is_reparse_point(&meta))
}

/// Loads one [`View`] object from `store`.
pub fn load_view(store: &dyn ObjectStore, id: &ObjectId) -> Result<View, CliError> {
    Ok(View::decode(&store.get(id)?).map_err(KernelError::from)?)
}

/// Loads one [`Change`] object from `store`.
pub fn load_change_from_store(store: &dyn ObjectStore, id: &ObjectId) -> Result<Change, CliError> {
    Ok(Change::decode(&store.get(id)?).map_err(KernelError::from)?)
}

/// Reads at most `max` bytes of `path`; a longer file is `InvalidData`.
pub fn read_bounded(path: &Path, max: u64) -> io::Result<Vec<u8>> {
    match regular_file::read_bounded_following_symlinks(path, max)? {
        BoundedFile::Bytes(bytes) => Ok(bytes),
        BoundedFile::NotFound => Err(io::Error::from(io::ErrorKind::NotFound)),
        BoundedFile::NotRegular => Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "expected a regular file",
        )),
        BoundedFile::TooLarge => Err(io::Error::new(io::ErrorKind::InvalidData, "file too long")),
    }
}

/// Constructs a [`KernelError::Corrupt`] error at log `position`.
pub fn corrupt(position: usize) -> CliError {
    KernelError::Corrupt {
        index: u64::try_from(position).unwrap_or(u64::MAX),
    }
    .into()
}

thread_local! {
    static STDERR_COLOR: Cell<bool> = const { Cell::new(false) };
}

/// RAII guard restoring the previous thread-local standard error color setting.
#[derive(Debug)]
struct StderrColorGuard {
    previous: bool,
}

impl Drop for StderrColorGuard {
    fn drop(&mut self) {
        STDERR_COLOR.with(|flag| flag.set(self.previous));
    }
}

/// Enables or disables styled standard error output on the current thread until
/// the returned guard is dropped.
pub fn set_stderr_color_guard(enabled: bool) -> impl Drop {
    let previous = STDERR_COLOR.with(|flag| flag.replace(enabled));
    StderrColorGuard { previous }
}

/// Returns whether styled standard error output is currently enabled on this thread.
fn stderr_color_enabled() -> bool {
    STDERR_COLOR.with(Cell::get)
}

/// Formats an `ord: <text>` error line, highlighting the `ord:` prefix in bold
/// red (`\x1b[1;31m`, matching `Style::conflict`) when `color` is true.
fn format_error_line(text: &str, color: bool) -> String {
    if color {
        format!("\x1b[1;31mord:\x1b[0m {text}")
    } else {
        format!("ord: {text}")
    }
}

/// Formats an `ord: warning: <text>` line, highlighting the `ord: warning:`
/// prefix in bold yellow (`\x1b[1;33m`, matching `Style::warning`) when `color`
/// is true.
fn format_warning_line(text: &str, color: bool) -> String {
    if color {
        format!("\x1b[1;33mord: warning:\x1b[0m {text}")
    } else {
        format!("ord: warning: {text}")
    }
}

/// Writes an error line to standard error (best-effort), styling the `ord:`
/// prefix when interactive stderr color is active.
pub fn write_error(text: &str) {
    let line = format_error_line(text, stderr_color_enabled());
    crate::stderr::write_line(&line);
}

/// Writes a warning line to standard error (best-effort), styling the
/// `ord: warning:` prefix when interactive stderr color is active.
pub fn write_warning(text: &str) {
    let line = format_warning_line(text, stderr_color_enabled());
    crate::stderr::write_line(&line);
}

/// Strips the Windows verbatim path prefix (`\\?\` for drive paths and
/// `\\?\UNC\` for UNC paths) so paths returned by [`std::fs::canonicalize`]
/// can be passed to external tools such as Git on Windows.
///
/// Non-drive, non-UNC verbatim paths (such as `\\?\Volume{...}\`) and
/// already-normal paths are returned unchanged. On non-Windows targets this
/// returns `Cow::Borrowed(path)`.
pub fn strip_windows_verbatim_prefix(path: &Path) -> Cow<'_, Path> {
    #[cfg(windows)]
    {
        use std::ffi::OsString;
        use std::os::windows::ffi::{OsStrExt, OsStringExt};

        let wide: Vec<u16> = path.as_os_str().encode_wide().collect();
        match strip_windows_verbatim_wide(&wide) {
            Some(stripped) => Cow::Owned(PathBuf::from(OsString::from_wide(&stripped))),
            None => Cow::Borrowed(path),
        }
    }
    #[cfg(not(windows))]
    {
        Cow::Borrowed(path)
    }
}

/// Pure UTF-16 implementation of Windows verbatim prefix stripping, compiled on
/// Windows and in tests so cross-platform test suites cover all prefix forms.
#[cfg(any(windows, debug_assertions))]
#[doc(hidden)]
pub fn strip_windows_verbatim_wide(wide: &[u16]) -> Option<Vec<u16>> {
    const BACKSLASH: u16 = b'\\' as u16;
    const SLASH: u16 = b'/' as u16;
    const COLON: u16 = b':' as u16;
    const VERBATIM_PREFIX: [u16; 4] = [BACKSLASH, BACKSLASH, b'?' as u16, BACKSLASH];

    let rest = wide.strip_prefix(&VERBATIM_PREFIX)?;

    // `\\?\C:\...`, `\\?\C:/...`, or `\\?\C:` -> `C:\...`, `C:/...`, or `C:`.
    if let [drive, colon, tail @ ..] = rest {
        let is_ascii_alpha = (u16::from(b'A')..=u16::from(b'Z')).contains(drive)
            || (u16::from(b'a')..=u16::from(b'z')).contains(drive);
        let valid_after_colon = tail.first().is_none_or(|&c| c == BACKSLASH || c == SLASH);
        if is_ascii_alpha && *colon == COLON && valid_after_colon {
            return Some(rest.to_vec());
        }
    }

    // `\\?\UNC\server\share...` (case-insensitive `UNC`) -> `\\server\share...`.
    if let [u, n, c, sep, tail @ ..] = rest {
        let is_unc = (*u == u16::from(b'U') || *u == u16::from(b'u'))
            && (*n == u16::from(b'N') || *n == u16::from(b'n'))
            && (*c == u16::from(b'C') || *c == u16::from(b'c'))
            && (*sep == BACKSLASH || *sep == SLASH);
        if is_unc && !tail.is_empty() {
            let mut out = Vec::with_capacity(tail.len().saturating_add(2));
            out.push(BACKSLASH);
            out.push(BACKSLASH);
            out.extend_from_slice(tail);
            return Some(out);
        }
    }

    None
}

/// Strips `root` from `path`, returning the repository-relative remainder.
///
/// Uses [`Path::strip_prefix`] as a zero-syscall fast path. When that does not
/// match and either `case_insensitive` is true or a Windows [`Component::Prefix`]
/// is present, compares root components with Windows verbatim-prefix
/// normalization (and [`fold_key`] case folding when `case_insensitive` is
/// true), then verifies canonical root identity via [`std::fs::canonicalize`].
pub fn strip_repo_prefix<'a>(
    path: &'a Path,
    root: &Path,
    case_insensitive: bool,
) -> Option<&'a Path> {
    if let Ok(rel) = path.strip_prefix(root) {
        return Some(rel);
    }
    if !case_insensitive && !has_prefix_component(path) && !has_prefix_component(root) {
        return None;
    }
    let mut root_comps = root.components();
    let mut path_comps = path.components();
    let mut candidate_root = PathBuf::new();
    for rc in &mut root_comps {
        let pc = path_comps.next()?;
        if !component_eq(rc, pc, case_insensitive) {
            return None;
        }
        candidate_root.push(pc.as_os_str());
    }
    let canon_root = std::fs::canonicalize(root).ok()?;
    let canon_candidate = std::fs::canonicalize(&candidate_root).ok()?;
    if canon_candidate != canon_root {
        return None;
    }
    Some(path_comps.as_path())
}

fn has_prefix_component(path: &Path) -> bool {
    matches!(path.components().next(), Some(Component::Prefix(_)))
}

fn component_eq(a: Component<'_>, b: Component<'_>, case_insensitive: bool) -> bool {
    match (a, b) {
        (Component::RootDir, Component::RootDir)
        | (Component::CurDir, Component::CurDir)
        | (Component::ParentDir, Component::ParentDir) => true,
        (Component::Normal(a), Component::Normal(b)) => {
            if case_insensitive {
                os_eq_ci(a, b)
            } else {
                a == b
            }
        }
        (Component::Prefix(a), Component::Prefix(b)) => {
            prefix_eq(a.kind(), b.kind(), case_insensitive)
        }
        _ => false,
    }
}

#[doc(hidden)]
pub fn prefix_eq(a: Prefix<'_>, b: Prefix<'_>, case_insensitive: bool) -> bool {
    match (a, b) {
        (Prefix::Disk(a) | Prefix::VerbatimDisk(a), Prefix::Disk(b) | Prefix::VerbatimDisk(b)) => {
            a.eq_ignore_ascii_case(&b)
        }
        (
            Prefix::UNC(a_server, a_share) | Prefix::VerbatimUNC(a_server, a_share),
            Prefix::UNC(b_server, b_share) | Prefix::VerbatimUNC(b_server, b_share),
        ) => os_eq_ci(a_server, b_server) && os_eq_ci(a_share, b_share),
        (Prefix::Verbatim(a), Prefix::Verbatim(b)) | (Prefix::DeviceNS(a), Prefix::DeviceNS(b)) => {
            if case_insensitive {
                os_eq_ci(a, b)
            } else {
                a == b
            }
        }
        _ => false,
    }
}

fn os_eq_ci(a: &OsStr, b: &OsStr) -> bool {
    match (os_bytes(a), os_bytes(b)) {
        (Some(a), Some(b)) => fold_key(&a) == fold_key(&b),
        _ => a == b,
    }
}

#[cfg(unix)]
fn os_bytes(s: &OsStr) -> Option<Vec<u8>> {
    use std::os::unix::ffi::OsStrExt;
    Some(s.as_bytes().to_vec())
}

#[cfg(not(unix))]
fn os_bytes(s: &OsStr) -> Option<Vec<u8>> {
    s.to_str().map(|s| s.as_bytes().to_vec())
}
