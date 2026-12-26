//! Output formatting helpers for `ord save`.

use std::path::Path;

use crate::display::escape;
use crate::term::Style;

#[cfg(debug_assertions)]
#[doc(hidden)]
pub fn format_save_confirmation(
    short_id: &str,
    added: usize,
    modified: usize,
    deleted: usize,
    description: &[u8],
    proof_path: Option<&Path>,
    style: Style,
) -> String {
    format_save_confirmation_with_verb(
        "saved",
        short_id,
        added,
        modified,
        deleted,
        description,
        proof_path,
        style,
    )
}

#[allow(clippy::too_many_arguments)]
#[doc(hidden)]
pub fn format_save_confirmation_with_verb(
    verb: &str,
    short_id: &str,
    added: usize,
    modified: usize,
    deleted: usize,
    description: &[u8],
    proof_path: Option<&Path>,
    style: Style,
) -> String {
    let mut text = format!(
        "{} {} ({}, {}, {})",
        style.ok(verb),
        style.change_id_unique(short_id),
        style.added(&format!("{added} added")),
        style.modified(&format!("{modified} modified")),
        style.deleted(&format!("{deleted} deleted")),
    );
    if !description.is_empty() {
        text.push_str(": ");
        text.push_str(&escape(description));
    }
    if let Some(path) = proof_path {
        text.push('\n');
        text.push_str(&style.header("proof"));
        text.push(' ');
        text.push_str(&style.path(&escape(path.as_os_str().as_encoded_bytes())));
    }
    text.push('\n');
    text
}
