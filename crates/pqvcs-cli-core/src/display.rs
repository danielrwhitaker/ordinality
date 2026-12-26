//! Display escaping for untrusted names and descriptions (Requirement 18.3).

use std::borrow::Cow;
use std::fmt::Write as _;

use unicode_width::UnicodeWidthStr;

/// Returns `true` when `ch` must be byte-escaped in terminal output:
/// ASCII C0 controls (`U+0000..=U+001F`), DEL (`U+007F`), C1 controls
/// (`U+0080..=U+009F`), Unicode bidirectional controls (`U+061C`, `U+200E`,
/// `U+200F`, `U+202A..=U+202E`, `U+2066..=U+2069`), and line/paragraph
/// separators (`U+2028`, `U+2029`).
fn is_unsafe_display_char(ch: char) -> bool {
    matches!(
        ch,
        '\u{0000}'..='\u{001f}'
            | '\u{007f}'..='\u{009f}'
            | '\u{061c}'
            | '\u{200e}'
            | '\u{200f}'
            | '\u{2028}'..='\u{202e}'
            | '\u{2066}'..='\u{2069}'
    )
}

/// Appends each byte in `bytes` as lowercase `\xHH`.
fn push_hex_bytes(out: &mut String, bytes: &[u8]) {
    for &b in bytes {
        // Writing to a String never fails.
        let _ = write!(out, "\\x{b:02x}");
    }
}

fn escape_with(bytes: &[u8], preserve_tabs: bool) -> String {
    let mut out = String::with_capacity(bytes.len());
    let mut utf8_buf = [0u8; 4];
    for chunk in bytes.utf8_chunks() {
        for ch in chunk.valid().chars() {
            if ch == '\\' {
                out.push_str("\\\\");
            } else if preserve_tabs && ch == '\t' {
                out.push('\t');
            } else if is_unsafe_display_char(ch) {
                push_hex_bytes(&mut out, ch.encode_utf8(&mut utf8_buf).as_bytes());
            } else {
                out.push(ch);
            }
        }
        push_hex_bytes(&mut out, chunk.invalid());
    }
    out
}

/// The displayed form of untrusted bytes: valid printable UTF-8 characters stay
/// as they are, except `\`, which becomes `\\`; invalid UTF-8 bytes, ASCII C0
/// controls (`0x00..=0x1f`), `0x7f`, C1 controls (`U+0080..=U+009F`), Unicode
/// bidirectional controls (`U+061C`, `U+200E`, `U+200F`, `U+202A..=U+202E`,
/// `U+2066..=U+2069`), and line/paragraph separators (`U+2028`, `U+2029`)
/// become lowercase `\xHH` bytes. The result is safe for terminal display and
/// maps back to exactly one byte string.
pub fn escape(bytes: &[u8]) -> String {
    escape_with(bytes, false)
}

/// Like [`escape`], but keeps ASCII horizontal tab (`\t`, `0x09`) literal so
/// indented diff hunks preserve tab indentation while still neutralizing
/// terminal escape sequences, other control bytes, Unicode bidirectional
/// overrides, and invalid UTF-8 bytes.
pub fn escape_preserving_tabs(bytes: &[u8]) -> String {
    escape_with(bytes, true)
}

/// Returns the terminal column display width of `text` according to Unicode
/// Standard Annex #11.
pub fn display_width(text: &str) -> usize {
    UnicodeWidthStr::width(text)
}

/// Right-pads `text` with ASCII spaces so its terminal display width is at
/// least `target_width` columns. Uses saturating subtraction when `text` is
/// already at least `target_width` columns wide.
pub fn pad_right_display_width(text: &str, target_width: usize) -> String {
    let pad = target_width.saturating_sub(display_width(text));
    if pad == 0 {
        return text.to_owned();
    }
    let mut out = String::with_capacity(text.len().saturating_add(pad));
    out.push_str(text);
    for _ in 0..pad {
        out.push(' ');
    }
    out
}

/// Borrowing fast path for [`escape`]: returns [`Cow::Borrowed`] when `bytes`
/// is valid UTF-8 containing no backslashes or unsafe display characters,
/// avoiding per-path `String` allocations during JSON streaming.
pub fn escape_cow(bytes: &[u8]) -> Cow<'_, str> {
    if let Ok(text) = std::str::from_utf8(bytes) {
        let clean = if text.is_ascii() {
            text.bytes().all(|b| matches!(b, 0x20..=0x7e) && b != b'\\')
        } else {
            !text
                .chars()
                .any(|ch| ch == '\\' || is_unsafe_display_char(ch))
        };
        if clean {
            return Cow::Borrowed(text);
        }
    }
    Cow::Owned(escape(bytes))
}

/// Escapes unsafe terminal control characters in `text` (ASCII C0/DEL, C1,
/// Unicode bidirectional controls, and line/paragraph separators) as lowercase
/// `\xHH` bytes while preserving printable characters and existing backslashes.
pub(crate) fn escape_controls(text: &str) -> String {
    if !text.chars().any(is_unsafe_display_char) {
        return text.to_owned();
    }
    let mut out = String::with_capacity(text.len());
    let mut utf8_buf = [0u8; 4];
    for ch in text.chars() {
        if is_unsafe_display_char(ch) {
            push_hex_bytes(&mut out, ch.encode_utf8(&mut utf8_buf).as_bytes());
        } else {
            out.push(ch);
        }
    }
    out
}

/// Printable-ASCII byte-escaping codec for internal wire/cache serialization:
/// bytes `0x20..=0x7E` stay as they are, except `\`, which becomes `\\`; every
/// other byte becomes `\xHH` (lowercase hex). The result is printable ASCII
/// only, and maps back to exactly one byte string.
pub fn escape_ascii(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len());
    for &b in bytes {
        match b {
            b'\\' => out.push_str("\\\\"),
            0x20..=0x7e => out.push(char::from(b)),
            _ => {
                // Writing to a String never fails.
                let _ = write!(out, "\\x{b:02x}");
            }
        }
    }
    out
}

/// Decodes `bytes` as UTF-8 when valid, falling back to [`escape`] for invalid
/// UTF-8 byte strings. Used for text search/filter matching so non-ASCII UTF-8
/// queries match raw metadata while non-UTF-8 inputs remain matchable.
pub fn utf8_or_escape(bytes: &[u8]) -> Cow<'_, str> {
    match std::str::from_utf8(bytes) {
        Ok(text) => Cow::Borrowed(text),
        Err(_) => Cow::Owned(escape(bytes)),
    }
}

/// `text` as one POSIX shell word, for commands the CLI suggests the user
/// paste. Text made only of characters with no shell meaning stays as it is;
/// anything else is wrapped in single quotes, with each `'` written as `'\''`.
pub fn shell_quote(text: &str) -> String {
    let plain = !text.is_empty()
        && text
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"%+,-./:=@_".contains(&b));
    if plain {
        return text.to_owned();
    }
    format!("'{}'", text.replace('\'', "'\\''"))
}
