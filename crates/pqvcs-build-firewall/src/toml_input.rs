//! Small, strict TOML input helpers used by the supply-chain policy parsers.
//!
//! This is not a general TOML implementation. It accepts the single-line
//! strings, integers and string arrays used in the checked-in policy files, and
//! rejects every other form instead of guessing.

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[doc(hidden)]
pub struct TomlInputError {
    pub(crate) line: usize,
    pub(crate) kind: &'static str,
}

fn error(line: usize, kind: &'static str) -> TomlInputError {
    TomlInputError { line, kind }
}

/// Removes a TOML comment while respecting simple and literal strings.
#[doc(hidden)]
pub fn strip_comment(line: &str) -> &str {
    let mut quote = None;
    let mut escaped = false;
    for (index, ch) in line.char_indices() {
        match (quote, ch) {
            (Some('"'), '\\') if !escaped => escaped = true,
            (Some('"'), '"') if !escaped => quote = None,
            (Some('\''), '\'') => quote = None,
            (None, '"' | '\'') => quote = Some(ch),
            (None, '#') => return line.get(..index).unwrap_or(line),
            _ => escaped = false,
        }
    }
    line
}

/// Removes quotes from a simple TOML key.
#[doc(hidden)]
pub(crate) fn unquote_key(key: &str) -> String {
    let key = key.trim();
    if key.len() >= 2
        && ((key.starts_with('"') && key.ends_with('"'))
            || (key.starts_with('\'') && key.ends_with('\'')))
    {
        key.get(1..key.len().saturating_sub(1))
            .unwrap_or(key)
            .to_owned()
    } else {
        key.to_owned()
    }
}

fn hex_digit(ch: char) -> Option<u32> {
    match ch {
        '0'..='9' => Some((ch as u32).saturating_sub('0' as u32)),
        'a'..='f' => Some((ch as u32).saturating_sub('a' as u32).saturating_add(10)),
        'A'..='F' => Some((ch as u32).saturating_sub('A' as u32).saturating_add(10)),
        _ => None,
    }
}

fn parse_unicode_escape(
    chars: &mut std::str::Chars<'_>,
    digits: usize,
    line: usize,
) -> Result<char, TomlInputError> {
    let mut value = 0_u32;
    for _ in 0..digits {
        let ch = chars
            .next()
            .ok_or_else(|| error(line, "truncated unicode escape"))?;
        let digit = hex_digit(ch).ok_or_else(|| error(line, "invalid unicode escape"))?;
        value = value.saturating_mul(16).saturating_add(digit);
    }
    char::from_u32(value).ok_or_else(|| error(line, "invalid unicode scalar"))
}

fn parse_basic_string(inner: &str, line: usize) -> Result<String, TomlInputError> {
    let mut out = String::new();
    let mut chars = inner.chars();
    while let Some(ch) = chars.next() {
        match ch {
            '\\' => {
                let escaped = chars
                    .next()
                    .ok_or_else(|| error(line, "truncated string escape"))?;
                match escaped {
                    '"' => out.push('"'),
                    '\\' => out.push('\\'),
                    '/' => out.push('/'),
                    'b' => out.push('\u{0008}'),
                    'f' => out.push('\u{000c}'),
                    'n' => out.push('\n'),
                    'r' => out.push('\r'),
                    't' => out.push('\t'),
                    'u' => out.push(parse_unicode_escape(&mut chars, 4, line)?),
                    'U' => out.push(parse_unicode_escape(&mut chars, 8, line)?),
                    _ => return Err(error(line, "unsupported string escape")),
                }
            }
            '\u{0000}'..='\u{001f}' | '\u{007f}' => {
                return Err(error(line, "control character in string"));
            }
            '"' => return Err(error(line, "unescaped quote in string")),
            _ => out.push(ch),
        }
    }
    Ok(out)
}

/// Parses a one-line TOML basic or literal string.
#[doc(hidden)]
pub fn parse_string(value: &str, line: usize) -> Result<String, TomlInputError> {
    let value = value.trim();
    if value.len() >= 2 && value.starts_with('"') && value.ends_with('"') {
        let inner = value
            .get(1..value.len().saturating_sub(1))
            .ok_or_else(|| error(line, "malformed string"))?;
        parse_basic_string(inner, line)
    } else if value.len() >= 2 && value.starts_with('\'') && value.ends_with('\'') {
        let inner = value
            .get(1..value.len().saturating_sub(1))
            .ok_or_else(|| error(line, "malformed literal string"))?;
        if inner.contains('\'') {
            return Err(error(line, "unescaped quote in literal string"));
        }
        Ok(inner.to_owned())
    } else {
        Err(error(line, "expected a string"))
    }
}

/// Parses a one-line unsigned integer.
#[doc(hidden)]
pub(crate) fn parse_integer(value: &str, line: usize) -> Result<u64, TomlInputError> {
    let value = value.trim();
    if value.is_empty() || !value.bytes().all(|byte| byte.is_ascii_digit()) {
        return Err(error(line, "expected an unsigned integer"));
    }
    value
        .parse::<u64>()
        .map_err(|_| error(line, "unsigned integer overflow"))
}

/// Splits the inside of an inline array or table at top-level commas.
pub(crate) fn split_inline_entries(inner: &str) -> Vec<&str> {
    let mut parts = Vec::new();
    let mut start = 0;
    let mut quote = None;
    let mut depth = 0_usize;
    let mut escaped = false;
    for (index, ch) in inner.char_indices() {
        match (quote, ch) {
            (Some('"'), '\\') if !escaped => escaped = true,
            (Some('"'), '"') if !escaped => quote = None,
            (Some('\''), '\'') => quote = None,
            (None, '"' | '\'') => quote = Some(ch),
            (None, '{' | '[') => depth = depth.saturating_add(1),
            (None, '}' | ']') => depth = depth.saturating_sub(1),
            (None, ',') if depth == 0 => {
                if let Some(part) = inner.get(start..index) {
                    parts.push(part);
                }
                start = index.saturating_add(1);
            }
            _ => escaped = false,
        }
    }
    if let Some(part) = inner.get(start..) {
        parts.push(part);
    }
    parts
}

/// Parses a one-line TOML array whose entries must all be strings.
#[doc(hidden)]
pub fn parse_string_array(value: &str, line: usize) -> Result<Vec<String>, TomlInputError> {
    let value = value.trim();
    let Some(inner) = value.strip_prefix('[').and_then(|v| v.strip_suffix(']')) else {
        return Err(error(line, "expected a string array"));
    };
    let mut out = Vec::new();
    if inner.trim().is_empty() {
        return Ok(out);
    }
    let mut entries = split_inline_entries(inner);
    if entries.last().is_some_and(|entry| entry.trim().is_empty()) {
        entries.pop();
    }
    for entry in entries {
        let entry = entry.trim();
        if entry.is_empty() {
            return Err(error(line, "empty array entry"));
        }
        out.push(parse_string(entry, line)?);
    }
    Ok(out)
}

/// Returns the net `[`/`]` depth outside strings in a TOML fragment.
#[doc(hidden)]
pub(crate) fn bracket_delta(text: &str) -> i32 {
    let mut quote = None;
    let mut escaped = false;
    let mut depth = 0_i32;
    for ch in text.chars() {
        match (quote, ch) {
            (Some('"'), '\\') if !escaped => escaped = true,
            (Some('"'), '"') if !escaped => quote = None,
            (Some('\''), '\'') => quote = None,
            (None, '"' | '\'') => quote = Some(ch),
            (None, '[') => depth = depth.saturating_add(1),
            (None, ']') => depth = depth.saturating_sub(1),
            _ => escaped = false,
        }
    }
    depth
}

/// Removes quotes from a simple string without interpreting escapes.
///
/// The workspace-pin checker only needs the historical conservative form for
/// version requirements; supply-chain policy parsing uses [`parse_string`].
#[doc(hidden)]
pub(crate) fn unquote_string(value: &str) -> Option<String> {
    let value = value.trim();
    if value.len() >= 2
        && ((value.starts_with('"') && value.ends_with('"'))
            || (value.starts_with('\'') && value.ends_with('\'')))
    {
        value
            .get(1..value.len().saturating_sub(1))
            .map(str::to_owned)
    } else {
        None
    }
}

/// Extracts a field from a simple inline TOML table.
#[doc(hidden)]
pub(crate) fn inline_value<'a>(table: &'a str, wanted: &str) -> Option<&'a str> {
    let inner = table.trim().strip_prefix('{')?.strip_suffix('}')?;
    for entry in split_inline_entries(inner) {
        let (key, value) = entry.split_once('=')?;
        if unquote_key(key) == wanted {
            return Some(value.trim());
        }
    }
    None
}
