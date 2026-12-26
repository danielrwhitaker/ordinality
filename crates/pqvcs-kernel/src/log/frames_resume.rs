//! Offset-resumable frame scanning and refresh helpers for [`super::frames`].

use std::fs::File;
use std::path::Path;

use crate::error::KernelError;

use super::frames::{
    read_report, save_tail, scan_checked, scan_checked_from, Frame, OpenReport, Opened, ReadOnly,
    Scan, TailRule,
};

/// Same as [`super::frames::open`], using an already-opened writable regular
/// [`File`] handle (for example after the caller has verified ownership on
/// that handle).
pub(crate) fn open_with_file<T>(
    path: &Path,
    file: File,
    rule: TailRule,
    mut decode: impl FnMut(&[u8]) -> Option<T>,
) -> Result<Opened<T>, KernelError> {
    let (
        Scan {
            frames,
            end,
            bodies,
            corruption,
        },
        file_len,
    ) = scan_checked(&file, rule, &mut decode)?;
    if let Some(index) = corruption {
        return Err(KernelError::Corrupt { index });
    }
    let discarded_tail_bytes = file_len.saturating_sub(end);
    let sidecar = if discarded_tail_bytes > 0 {
        let sidecar = save_tail(&file, path, end, discarded_tail_bytes)?;
        file.set_len(end)?;
        file.sync_data()?;
        Some(sidecar)
    } else {
        None
    };
    Ok(Opened {
        file,
        frames,
        end,
        bodies,
        report: OpenReport {
            discarded_tail_bytes,
            discarded_tail_offset: end,
            sidecar,
        },
    })
}

/// Same as [`super::frames::read`], using an already-opened read-only regular
/// [`File`] handle (for example after the caller has verified ownership on
/// that handle).
pub(crate) fn read_with_file<T>(
    file: File,
    rule: TailRule,
    mut decode: impl FnMut(&[u8]) -> Option<T>,
) -> Result<ReadOnly<T>, KernelError> {
    let (scan, file_len) = scan_checked(&file, rule, &mut decode)?;
    if let Some(index) = scan.corruption {
        return Err(KernelError::Corrupt { index });
    }
    Ok(ReadOnly {
        file,
        frames: scan.frames,
        bodies: scan.bodies,
        report: read_report(scan.end, file_len, None),
    })
}

/// Scans only frames at or after `start_offset` on an already-opened writable
/// `file` once `file_len >= start_offset` and `verify_boundary` returns
/// `Ok(true)`. Returns `Ok(Err(file))` if the file is shorter than
/// `start_offset` or `verify_boundary` rejects the prefix, returning the same
/// handle so the caller can fall back to [`open_with_file`] without reopening.
pub(crate) fn open_from_file<T>(
    path: &Path,
    file: File,
    rule: TailRule,
    start_offset: u64,
    prefix_frames: Vec<Frame>,
    verify_boundary: impl FnOnce(&File, u64) -> Result<bool, KernelError>,
    mut decode: impl FnMut(&[u8]) -> Option<T>,
) -> Result<Result<Opened<T>, File>, KernelError> {
    let file_len = file.metadata()?.len();
    if file_len < start_offset || !verify_boundary(&file, file_len)? {
        return Ok(Err(file));
    }
    let Scan {
        frames,
        end,
        bodies,
        corruption,
    } = scan_checked_from(
        &file,
        file_len,
        rule,
        start_offset,
        prefix_frames,
        &mut decode,
    )?;
    if let Some(index) = corruption {
        return Err(KernelError::Corrupt { index });
    }
    let discarded_tail_bytes = file_len.saturating_sub(end);
    let sidecar = if discarded_tail_bytes > 0 {
        let sidecar = save_tail(&file, path, end, discarded_tail_bytes)?;
        file.set_len(end)?;
        file.sync_data()?;
        Some(sidecar)
    } else {
        None
    };
    Ok(Ok(Opened {
        file,
        frames,
        end,
        bodies,
        report: OpenReport {
            discarded_tail_bytes,
            discarded_tail_offset: end,
            sidecar,
        },
    }))
}

/// Scans newly appended frames on an already-open writable `file` starting at
/// `start_offset`, applying `rule`'s torn-tail recovery identically to
/// [`super::frames::open`].
pub(crate) fn refresh_from<T>(
    file: &File,
    path: &Path,
    rule: TailRule,
    start_offset: u64,
    prefix_frames: Vec<Frame>,
    mut decode: impl FnMut(&[u8]) -> Option<T>,
) -> Result<(Vec<Frame>, u64, OpenReport), KernelError> {
    let file_len = file.metadata()?.len();
    let Scan {
        frames,
        end,
        bodies: _,
        corruption,
    } = scan_checked_from(
        file,
        file_len,
        rule,
        start_offset,
        prefix_frames,
        &mut decode,
    )?;
    if let Some(index) = corruption {
        return Err(KernelError::Corrupt { index });
    }
    let discarded_tail_bytes = file_len.saturating_sub(end);
    let sidecar = if discarded_tail_bytes > 0 {
        let sidecar = save_tail(file, path, end, discarded_tail_bytes)?;
        file.set_len(end)?;
        file.sync_data()?;
        Some(sidecar)
    } else {
        None
    };
    Ok((
        frames,
        end,
        OpenReport {
            discarded_tail_bytes,
            discarded_tail_offset: end,
            sidecar,
        },
    ))
}

/// Scans only frames at or after `start_offset` on an already-opened read-only
/// `file` once `file_len >= start_offset` and `verify_boundary` returns
/// `Ok(true)`. Never creates, writes, copies, or truncates the file. Returns
/// `Ok(Err(file))` if the prefix check fails, returning the same handle so the
/// caller can fall back to [`read_with_file`] without reopening.
pub(crate) fn read_from_file<T>(
    file: File,
    rule: TailRule,
    start_offset: u64,
    prefix_frames: Vec<Frame>,
    verify_boundary: impl FnOnce(&File, u64) -> Result<bool, KernelError>,
    mut decode: impl FnMut(&[u8]) -> Option<T>,
) -> Result<Result<ReadOnly<T>, File>, KernelError> {
    let file_len = file.metadata()?.len();
    if file_len < start_offset || !verify_boundary(&file, file_len)? {
        return Ok(Err(file));
    }
    let scan = scan_checked_from(
        &file,
        file_len,
        rule,
        start_offset,
        prefix_frames,
        &mut decode,
    )?;
    if let Some(index) = scan.corruption {
        return Err(KernelError::Corrupt { index });
    }
    Ok(Ok(ReadOnly {
        file,
        frames: scan.frames,
        bodies: scan.bodies,
        report: read_report(scan.end, file_len, None),
    }))
}
