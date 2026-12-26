//! Non-blocking regular-file opens for `pqvcs-sign` inputs.
//!
//! Opens target paths read-only with `O_NONBLOCK` on Unix (following symlinks,
//! since signing symlinks to regular files is supported) and validates
//! `is_file()` on the opened descriptor so FIFOs and other non-regular files
//! are rejected without blocking or TOCTOU races.

use std::fs::{self, File, Metadata};
use std::io;
use std::path::Path;

use pqvcs_kernel_primitives::artifact::MAX_SIGNATURE_FILE_LEN;
use pqvcs_kernel_primitives::ArtifactError;

use crate::error::ToolError;

/// Opens `path` read-only without blocking on Unix FIFOs and verifies that the
/// opened descriptor refers to a regular file, returning both the descriptor
/// and its metadata.
pub(crate) fn open_regular_file_with_metadata(path: &Path) -> Result<(File, Metadata), ToolError> {
    let file = match pqvcs_kernel_primitives::regular_file::open_read_only_nonblock(path) {
        Ok(file) => file,
        Err(source) => {
            if source.kind() == io::ErrorKind::PermissionDenied
                && fs::metadata(path).is_ok_and(|meta| !meta.is_file())
            {
                return Err(ToolError::NotRegularFile(path.to_path_buf()));
            }
            return Err(ToolError::Io {
                path: path.to_path_buf(),
                source,
            });
        }
    };
    let meta = file.metadata().map_err(|source| ToolError::Io {
        path: path.to_path_buf(),
        source,
    })?;
    if !meta.is_file() {
        return Err(ToolError::NotRegularFile(path.to_path_buf()));
    }
    Ok((file, meta))
}

/// Opens `path` read-only without blocking on Unix FIFOs and verifies that the
/// opened descriptor refers to a regular file.
pub(crate) fn open_regular_file(path: &Path) -> Result<File, ToolError> {
    open_regular_file_with_metadata(path).map(|(file, _)| file)
}

/// Reads a regular file up to `max_bytes`, preallocating from the already-queried
/// metadata length. Returns `Ok(None)` if the file exceeds `max_bytes`.
pub(crate) fn read_regular_file_bounded(
    path: &Path,
    max_bytes: u64,
) -> Result<Option<Vec<u8>>, ToolError> {
    let (file, meta) = open_regular_file_with_metadata(path)?;
    pqvcs_kernel_primitives::regular_file::read_bounded_from_file(file, Some(meta.len()), max_bytes)
        .map_err(|source| ToolError::Io {
            path: path.to_path_buf(),
            source,
        })
}

/// Reads a regular Signature_File up to [`MAX_SIGNATURE_FILE_LEN`] bytes,
/// preallocating from the already-queried metadata length.
pub(crate) fn read_signature_regular_file(path: &Path) -> Result<Vec<u8>, ToolError> {
    match read_regular_file_bounded(path, MAX_SIGNATURE_FILE_LEN as u64)? {
        Some(bytes) => Ok(bytes),
        None => Err(ToolError::Verify(ArtifactError::TooLarge)),
    }
}
