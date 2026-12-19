//! Shared exact repository-relative path validation for merge and proof evidence.
//!
//! Merge paths are exact bytes: they are not UTF-8-normalized, case-folded or
//! otherwise rewritten. The structural boundary rejects empty paths and
//! segments, `.` and `..` segments, embedded NUL bytes and oversized paths.

/// Largest raw repository-relative path in bytes.
pub const MAX_PATH_BYTES: usize = 4_096;
/// Largest raw path segment in bytes.
pub const MAX_PATH_SEGMENT_BYTES: usize = 255;

fn valid_segment(segment: &[u8]) -> bool {
    !segment.is_empty()
        && segment.len() <= MAX_PATH_SEGMENT_BYTES
        && segment != b"."
        && segment != b".."
        && !segment.contains(&0)
}

fn valid_wire_segment(segment: &[u8]) -> bool {
    !segment.is_empty()
        && segment.len() <= MAX_PATH_SEGMENT_BYTES
        && segment != b"."
        && segment != b".."
        && segment
            .iter()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'-'))
}

/// Whether `path` is one exact repository-relative merge path.
pub fn valid_exact_path(path: &[u8]) -> bool {
    !path.is_empty()
        && path.len() <= MAX_PATH_BYTES
        && path.split(|byte| *byte == b'/').all(valid_segment)
}

/// Whether `path` conforms to the approved W3 wire path grammar.
pub fn valid_wire_path(path: &[u8]) -> bool {
    !path.is_empty()
        && path.len() <= MAX_PATH_BYTES
        && path.split(|byte| *byte == b'/').all(valid_wire_segment)
}
