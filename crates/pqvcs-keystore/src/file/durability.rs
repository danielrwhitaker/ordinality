//! Per-entry durability confirmation marker helpers for [`KeyStore`].

#[cfg(unix)]
use std::ffi::OsStr;
#[cfg(unix)]
use std::fs::{self, File};
#[cfg(unix)]
use std::io::{self, Read, Write};
#[cfg(unix)]
use std::path::Path;

#[cfg(unix)]
use pqvcs_kernel_primitives::atomic_rename::rename_with_retry;
use pqvcs_kernel_primitives::crypto::KeyId;

use super::KeyStore;
#[cfg(unix)]
use super::{
    check_private, create_private, create_temp, io_error, open_private_dir, rename_no_replace,
    require_regular_file, sync_dir_and_parents,
};
use crate::error::KeyStoreError;

/// Magic header for a per-entry durability confirmation marker.
#[cfg(unix)]
const DURABILITY_MARKER_HEADER: &str = "pqvcs-keystore-durable-v1\n";
/// Largest durability confirmation marker read. The format is the header plus
/// the hex-encoded `Key_ID` and a newline (under 160 bytes).
#[cfg(unix)]
const MAX_DURABILITY_MARKER_LEN: usize = 256;

/// The per-entry durability confirmation file name for `entry`.
pub fn durability_marker_name(entry: &str) -> String {
    format!("{entry}.durable")
}

impl KeyStore {
    /// Establishes the directory barriers for `entry` with an already-known
    /// `key_id` without re-reading or re-deriving the key file. On Unix, skips
    /// `sync_dir_and_parents` when a valid private confirmation marker
    /// matching `key_id` is already present; otherwise flushes the key
    /// directory after its ancestry and records confirmation only after the
    /// flush succeeds, returning [`KeyStoreError::PublicationUncertain`] if
    /// the flush fails. On non-Unix targets (where directory `fsync` is not
    /// performed), this is a no-op.
    pub fn confirm_durability_for(&self, entry: &str, key_id: KeyId) -> Result<(), KeyStoreError> {
        #[cfg(not(unix))]
        {
            let _ = (entry, key_id);
            Ok(())
        }
        #[cfg(unix)]
        {
            if self.is_durability_confirmed(entry, key_id) {
                return Ok(());
            }
            self.flush_and_record_durability(None, entry, key_id)
        }
    }

    /// Like [`Self::confirm_durability_for`], reusing an already-open,
    /// already-verified key directory handle on Unix to avoid opening the
    /// directory a second time on warm loads.
    #[cfg(unix)]
    pub(super) fn confirm_durability_for_in_dir(
        &self,
        dir_file: &File,
        entry: &str,
        key_id: KeyId,
    ) -> Result<(), KeyStoreError> {
        if self.is_durability_confirmed_in_dir(dir_file, entry, key_id) {
            return Ok(());
        }
        self.flush_and_record_durability(Some(dir_file), entry, key_id)
    }

    #[cfg(unix)]
    fn flush_and_record_durability(
        &self,
        dir_file: Option<&File>,
        entry: &str,
        key_id: KeyId,
    ) -> Result<(), KeyStoreError> {
        sync_dir_and_parents(&self.dir).map_err(|(_path, source)| {
            KeyStoreError::PublicationUncertain {
                entry: entry.to_owned(),
                dir: self.dir.clone(),
                source,
            }
        })?;
        self.record_durability_confirmation_in_dir(dir_file, entry, key_id);
        Ok(())
    }

    /// Whether `entry` has a valid, private durability confirmation marker
    /// matching `key_id`. Any missing, unreadable, non-private, symlinked, or
    /// mismatched marker conservatively returns `false` on Unix. On non-Unix
    /// targets, returns `true` without touching the filesystem.
    #[cfg_attr(not(unix), allow(dead_code))]
    pub(super) fn is_durability_confirmed(&self, entry: &str, key_id: KeyId) -> bool {
        #[cfg(not(unix))]
        {
            let _ = (entry, key_id);
            true
        }
        #[cfg(unix)]
        {
            let marker_name = durability_marker_name(entry);
            let marker_path = self.dir.join(&marker_name);
            let Ok(Some(bytes)) = read_private_marker(&self.dir, &marker_name, &marker_path) else {
                return false;
            };
            bytes == format_durability_marker(key_id).as_bytes()
        }
    }

    #[cfg(unix)]
    pub(super) fn is_durability_confirmed_in_dir(
        &self,
        dir_file: &File,
        entry: &str,
        key_id: KeyId,
    ) -> bool {
        let marker_name = durability_marker_name(entry);
        let marker_path = self.dir.join(&marker_name);
        let Ok(Some(bytes)) = read_private_marker_in_dir(dir_file, &marker_name, &marker_path)
        else {
            return false;
        };
        bytes == format_durability_marker(key_id).as_bytes()
    }

    /// Persists the durability confirmation marker for `entry` after the key
    /// directory and ancestry barriers have succeeded on Unix. Never overwrites
    /// or deletes a rival file that does not carry our marker header. On
    /// non-Unix targets, this is a no-op.
    pub(super) fn record_durability_confirmation(&self, entry: &str, key_id: KeyId) {
        #[cfg(not(unix))]
        {
            let _ = (entry, key_id);
        }
        #[cfg(unix)]
        {
            self.record_durability_confirmation_in_dir(None, entry, key_id);
        }
    }

    #[cfg(unix)]
    fn record_durability_confirmation_in_dir(
        &self,
        dir_file: Option<&File>,
        entry: &str,
        key_id: KeyId,
    ) {
        let marker_name = durability_marker_name(entry);
        let marker_path = self.dir.join(&marker_name);
        let expected = format_durability_marker(key_id);

        let replace_stale = match fs::symlink_metadata(&marker_path) {
            Ok(_) => {
                let existing = match dir_file {
                    Some(dir_file) => {
                        read_private_marker_in_dir(dir_file, &marker_name, &marker_path)
                    }
                    None => read_private_marker(&self.dir, &marker_name, &marker_path),
                };
                match existing {
                    Ok(Some(existing)) if existing == expected.as_bytes() => return,
                    Ok(Some(existing))
                        if existing.starts_with(DURABILITY_MARKER_HEADER.as_bytes()) =>
                    {
                        true
                    }
                    // Rival file, symlink, wrong permissions, or unreadable: never touch it.
                    _ => return,
                }
            }
            Err(e) if e.kind() == io::ErrorKind::NotFound => false,
            Err(_) => return,
        };

        let (tmp, file) = create_temp(&self.dir, OsStr::new(&marker_name), create_private);
        let Ok(mut file) = file else {
            return;
        };
        let written = file
            .write_all(expected.as_bytes())
            .and_then(|()| file.sync_all());
        drop(file);
        if written.is_ok() {
            if replace_stale {
                let _ = rename_with_retry(&tmp, &marker_path);
            } else {
                match self.hard_link(&tmp, &marker_path) {
                    Ok(()) => {}
                    Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {}
                    Err(_) => {
                        let _ = rename_no_replace(&tmp, &marker_path);
                    }
                }
            }
        }
        let _ = fs::remove_file(&tmp);
    }
}

#[cfg(unix)]
fn format_durability_marker(key_id: KeyId) -> String {
    use std::fmt::Write as _;

    let bytes = key_id.as_bytes();
    let mut out = String::with_capacity(
        DURABILITY_MARKER_HEADER
            .len()
            .saturating_add(bytes.len().saturating_mul(2))
            .saturating_add(1),
    );
    out.push_str(DURABILITY_MARKER_HEADER);
    for byte in bytes {
        let _ = write!(out, "{byte:02x}");
    }
    out.push('\n');
    out
}

#[cfg(unix)]
fn read_private_marker(
    dir: &Path,
    marker_name: &str,
    path: &Path,
) -> Result<Option<Vec<u8>>, KeyStoreError> {
    let dir_file = open_private_dir(dir)?;
    read_private_marker_in_dir(&dir_file, marker_name, path)
}

#[cfg(unix)]
fn read_private_marker_in_dir(
    dir_file: &File,
    marker_name: &str,
    path: &Path,
) -> Result<Option<Vec<u8>>, KeyStoreError> {
    use rustix::fs::{openat, Mode, OFlags};

    let file = File::from(
        openat(
            dir_file,
            marker_name,
            OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .map_err(|source| io_error(path, source.into()))?,
    );
    let metadata = file.metadata().map_err(|source| io_error(path, source))?;
    let (mut file, meta) =
        require_regular_file(file, metadata).map_err(|source| io_error(path, source))?;
    check_private(path, &meta)?;
    read_bounded_from_file(&mut file, MAX_DURABILITY_MARKER_LEN)
        .map_err(|source| io_error(path, source))
}

#[cfg(unix)]
fn read_bounded_from_file(file: &mut File, max_len: usize) -> io::Result<Option<Vec<u8>>> {
    let cap = max_len.saturating_add(1);
    let mut buf = vec![0u8; cap];
    let mut filled = 0usize;
    while let Some(rest) = buf.get_mut(filled..).filter(|r| !r.is_empty()) {
        match file.read(rest) {
            Ok(0) => break,
            Ok(n) => filled = filled.saturating_add(n),
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
            Err(e) => return Err(e),
        }
    }
    if filled > max_len {
        return Ok(None);
    }
    buf.truncate(filled);
    Ok(Some(buf))
}
