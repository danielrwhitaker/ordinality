use crate::legacy_fence::crc32c;

use super::{
    next_position, ExactError, ExactErrorKind, PinnedFrameBoundary, MAX_NATIVE_FRAME_BODY_BYTES,
};

#[derive(Debug, Clone, Copy)]
pub(super) struct Frame<'a> {
    pub(super) position: u64,
    pub(super) start: usize,
    pub(super) end: usize,
    pub(super) len: usize,
    pub(super) body: &'a [u8],
    pub(super) crc: u32,
}

impl Frame<'_> {
    pub(super) fn start_u64(&self) -> u64 {
        usize_to_u64(self.start)
    }

    pub(super) fn end_u64(&self) -> u64 {
        usize_to_u64(self.end)
    }

    pub(super) fn len_u64(&self) -> u64 {
        usize_to_u64(self.len)
    }
}

pub(super) fn usize_to_u64(value: usize) -> u64 {
    u64::try_from(value).unwrap_or(u64::MAX)
}

pub(super) fn exact_at(kind: ExactErrorKind, offset: usize, field: &'static str) -> ExactError {
    ExactError::new(kind, offset, field)
}

fn read_u32(bytes: &[u8], offset: usize) -> Option<u32> {
    let end = offset.checked_add(4)?;
    let slice = bytes.get(offset..end)?;
    let array: [u8; 4] = slice.try_into().ok()?;
    Some(u32::from_be_bytes(array))
}

pub(super) fn parse_frame_shape<'a>(
    bytes: &'a [u8],
    start: usize,
    position: u64,
) -> Result<Frame<'a>, ExactError> {
    let remaining = bytes.len().saturating_sub(start);
    if remaining < 4 {
        return Err(exact_at(
            ExactErrorKind::FrameTruncated,
            start,
            "frame.length",
        ));
    }
    let Some(raw_len) = read_u32(bytes, start) else {
        return Err(exact_at(
            ExactErrorKind::FrameTruncated,
            start,
            "frame.length",
        ));
    };
    let body_len = usize::try_from(raw_len)
        .map_err(|_| exact_at(ExactErrorKind::FrameLengthInvalid, start, "frame.length"))?;
    if body_len == 0 || body_len > MAX_NATIVE_FRAME_BODY_BYTES {
        return Err(exact_at(
            ExactErrorKind::FrameLengthInvalid,
            start,
            "frame.length",
        ));
    }
    let frame_len = body_len
        .checked_add(8)
        .ok_or_else(|| exact_at(ExactErrorKind::FrameLengthInvalid, start, "frame.length"))?;
    if frame_len > remaining {
        return Err(exact_at(
            ExactErrorKind::FrameTruncated,
            start,
            "frame.bodyOrCrc",
        ));
    }
    let body_start = start
        .checked_add(4)
        .ok_or_else(|| exact_at(ExactErrorKind::FrameLengthInvalid, start, "frame.length"))?;
    let body_end = body_start
        .checked_add(body_len)
        .ok_or_else(|| exact_at(ExactErrorKind::FrameLengthInvalid, start, "frame.length"))?;
    let end = body_end
        .checked_add(4)
        .ok_or_else(|| exact_at(ExactErrorKind::FrameLengthInvalid, start, "frame.length"))?;
    let Some(body) = bytes.get(body_start..body_end) else {
        return Err(exact_at(
            ExactErrorKind::FrameTruncated,
            start,
            "frame.body",
        ));
    };
    let Some(crc_bytes) = bytes.get(body_end..end) else {
        return Err(exact_at(
            ExactErrorKind::FrameTruncated,
            body_end,
            "frame.crc",
        ));
    };
    let crc_array: [u8; 4] = crc_bytes
        .try_into()
        .map_err(|_| exact_at(ExactErrorKind::FrameTruncated, body_end, "frame.crc"))?;
    Ok(Frame {
        position,
        start,
        end,
        len: frame_len,
        body,
        crc: u32::from_be_bytes(crc_array),
    })
}

/// Validates the frame CRC. This is deliberately separate from shape parsing so
/// diagnostic budgets are checked before the body is read or hashed.
pub(super) fn validate_frame_crc(frame: &Frame<'_>) -> Result<(), ExactError> {
    let crc_offset = frame
        .end
        .checked_sub(4)
        .ok_or_else(|| exact_at(ExactErrorKind::FrameTruncated, frame.end, "frame.crc"))?;
    if crc32c(frame.body) == frame.crc {
        Ok(())
    } else {
        Err(exact_at(
            ExactErrorKind::FrameCrcMismatch,
            crc_offset,
            "frame.crc",
        ))
    }
}

/// Validates that the pinned count/end pair names exactly the complete frame
/// prefix it claims to name. Only frame shape is checked here; semantic
/// certification and per-frame independent inclusion proofs happen later.
pub(super) fn validate_pinned_shape(
    bytes: &[u8],
    first_frame_offset: u64,
    pin: PinnedFrameBoundary,
) -> Result<(), u64> {
    let mut offset = usize::try_from(first_frame_offset).map_err(|_| 0u64)?;
    let stream_end = usize_to_u64(bytes.len());
    if pin.end_offset < first_frame_offset {
        return Err(pin.end_offset);
    }
    if pin.end_offset > stream_end || offset > bytes.len() {
        return Err(stream_end);
    }

    let mut position = 0u64;
    while position < pin.frame_count {
        if offset >= bytes.len() {
            return Err(usize_to_u64(offset));
        }
        let frame = parse_frame_shape(bytes, offset, position).map_err(|_| usize_to_u64(offset))?;
        if frame.end_u64() > pin.end_offset {
            return Err(frame.start_u64());
        }
        offset = frame.end;
        let Some(next) = next_position(position) else {
            return Err(frame.end_u64());
        };
        position = next;
    }

    if usize_to_u64(offset) == pin.end_offset {
        Ok(())
    } else {
        Err(usize_to_u64(offset))
    }
}
