//! Shared crate-internal validation helpers for `pqvcs-server-qualification`.

use crate::evidence_gate::FreezeTree;

#[doc(hidden)]
pub fn lowercase_hex(text: &str, len: usize) -> bool {
    text.len() == len
        && text
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}

#[doc(hidden)]
pub fn valid_object_id(text: &str) -> bool {
    lowercase_hex(text, 40)
}

#[doc(hidden)]
pub fn valid_sha256(text: &str) -> bool {
    lowercase_hex(text, 64)
}

#[doc(hidden)]
pub fn valid_identity(text: &str, max_len: usize) -> bool {
    (1..=max_len).contains(&text.len())
        && text.bytes().all(|byte| {
            byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'-' | b':' | b'@' | b'/')
        })
}

#[doc(hidden)]
pub fn freeze_ids_valid(freeze: FreezeTree<'_>) -> bool {
    valid_object_id(freeze.commit) && valid_object_id(freeze.tree)
}

#[doc(hidden)]
pub fn same_freeze(actual: FreezeTree<'_>, expected: FreezeTree<'_>) -> bool {
    actual.commit == expected.commit && actual.tree == expected.tree
}

#[doc(hidden)]
pub fn ascii_text(text: &str) -> bool {
    !text.is_empty()
        && text
            .bytes()
            .all(|byte| byte.is_ascii() && !byte.is_ascii_control())
}

#[doc(hidden)]
pub fn valid_ident_segment(segment: &str) -> bool {
    let mut bytes = segment.bytes();
    let Some(first) = bytes.next() else {
        return false;
    };
    (first.is_ascii_alphabetic() || first == b'_')
        && bytes.all(|byte| byte.is_ascii_alphanumeric() || byte == b'_')
}

#[doc(hidden)]
pub fn nonzero_digest(digest: &[u8]) -> bool {
    digest.iter().any(|byte| *byte != 0)
}

#[doc(hidden)]
pub trait IncompleteReport {
    const MAX_IDENTITY_LEN: usize;

    fn invalid_freeze_ids(&mut self) -> &mut Vec<String>;
    fn freeze_mismatches(&mut self) -> &mut Vec<String>;
    fn invalid_digests(&mut self) -> &mut Vec<String>;
    fn invalid_identities(&mut self) -> &mut Vec<String>;
}

#[doc(hidden)]
pub fn check_freeze<R: IncompleteReport>(
    out: &mut R,
    label: &str,
    actual: FreezeTree<'_>,
    expected: FreezeTree<'_>,
) {
    if !freeze_ids_valid(actual) {
        out.invalid_freeze_ids().push(label.to_owned());
    }
    if !same_freeze(actual, expected) {
        out.freeze_mismatches().push(label.to_owned());
    }
}

#[doc(hidden)]
pub fn check_digest<R: IncompleteReport>(out: &mut R, label: &str, value: &str) {
    if !valid_sha256(value) {
        out.invalid_digests().push(label.to_owned());
    }
}

#[doc(hidden)]
pub fn check_identity<R: IncompleteReport>(out: &mut R, label: &str, value: &str) {
    if !valid_identity(value, R::MAX_IDENTITY_LEN) {
        out.invalid_identities().push(label.to_owned());
    }
}
