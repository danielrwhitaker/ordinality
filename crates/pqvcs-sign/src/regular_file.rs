//! Non-blocking regular-file opens for `pqvcs-sign` inputs.
//!
//! Opens target paths read-only with `O_NONBLOCK` on Unix (following symlinks,
//! since signing symlinks to regular files is supported) and validates
//! `is_file()` on the opened descriptor so FIFOs and other non-regular files
//! are rejected without blocking or TOCTOU races.

use std::fs::{self, File};
use std::io;
use std::path::Path;

use crate::error::ToolError;

/// Opens `path` read-only without blocking on Unix FIFOs and verifies that the
/// opened descriptor refers to a regular file.
pub(crate) fn open_regular_file(path: &Path) -> Result<File, ToolError> {
    let file = match pqvcs_kernel::regular_file::open_read_only_nonblock(path) {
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
    Ok(file)
}
