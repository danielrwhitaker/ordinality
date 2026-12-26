//! Minimal zero-dependency, zero-panic JSON parser for offline manifests,
//! OIDC attestations, JWT payloads, and JWKS snapshots.

use std::collections::BTreeMap;

/// Maximum nesting depth to prevent stack overflow on untrusted inputs.
const MAX_DEPTH: usize = 32;

/// A parsed JSON value.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum JsonValue {
    /// JSON `null`.
    Null,
    /// JSON boolean.
    Bool(bool),
    /// Non-negative integer.
    U64(u64),
    /// Signed integer (negative values).
    I64(i64),
    /// Decoded UTF-8 string.
    String(String),
    /// JSON array.
    Array(Vec<JsonValue>),
    /// JSON object.
    Object(BTreeMap<String, JsonValue>),
}

impl JsonValue {
    /// Returns this value as an object map.
    pub fn as_object(&self) -> Option<&BTreeMap<String, JsonValue>> {
        match self {
            Self::Object(map) => Some(map),
            _ => None,
        }
    }

    /// Returns this value as a string slice.
    pub fn as_str(&self) -> Option<&str> {
        match self {
            Self::String(s) => Some(s.as_str()),
            _ => None,
        }
    }

    /// Returns this value as an array slice.
    pub fn as_array(&self) -> Option<&[JsonValue]> {
        match self {
            Self::Array(items) => Some(items.as_slice()),
            _ => None,
        }
    }

    /// Returns this value as a non-negative `u64`.
    pub fn as_u64(&self) -> Option<u64> {
        match self {
            Self::U64(n) => Some(*n),
            Self::I64(n) => u64::try_from(*n).ok(),
            _ => None,
        }
    }
}

/// Parses a single JSON value from `input`, rejecting trailing non-whitespace
/// bytes.
pub fn parse_json(input: &str) -> Result<JsonValue, String> {
    let mut parser = Parser {
        bytes: input.as_bytes(),
        pos: 0,
    };
    let val = parser.parse_value(0)?;
    parser.skip_ws();
    if parser.pos != parser.bytes.len() {
        return Err("trailing bytes after JSON value".to_owned());
    }
    Ok(val)
}

struct Parser<'a> {
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> Parser<'a> {
    fn peek(&self) -> Option<u8> {
        self.bytes.get(self.pos).copied()
    }

    fn next_byte(&mut self) -> Option<u8> {
        let b = self.peek()?;
        self.pos = self.pos.saturating_add(1);
        Some(b)
    }

    fn skip_ws(&mut self) {
        while let Some(b) = self.peek() {
            if matches!(b, b' ' | b'\t' | b'\r' | b'\n') {
                self.pos = self.pos.saturating_add(1);
            } else {
                break;
            }
        }
    }

    fn parse_value(&mut self, depth: usize) -> Result<JsonValue, String> {
        if depth > MAX_DEPTH {
            return Err("JSON nesting depth exceeded".to_owned());
        }
        self.skip_ws();
        match self.peek() {
            Some(b'{') => self.parse_object(depth.saturating_add(1)),
            Some(b'[') => self.parse_array(depth.saturating_add(1)),
            Some(b'"') => self.parse_string().map(JsonValue::String),
            Some(b't') => self.expect_literal(b"true", JsonValue::Bool(true)),
            Some(b'f') => self.expect_literal(b"false", JsonValue::Bool(false)),
            Some(b'n') => self.expect_literal(b"null", JsonValue::Null),
            Some(b'-' | b'0'..=b'9') => self.parse_number(),
            Some(_) => Err("unexpected token in JSON".to_owned()),
            None => Err("unexpected end of JSON input".to_owned()),
        }
    }

    fn expect_literal(&mut self, lit: &[u8], val: JsonValue) -> Result<JsonValue, String> {
        let end = self.pos.saturating_add(lit.len());
        if self.bytes.get(self.pos..end) == Some(lit) {
            self.pos = end;
            Ok(val)
        } else {
            Err("invalid JSON literal".to_owned())
        }
    }

    fn parse_object(&mut self, depth: usize) -> Result<JsonValue, String> {
        let _ = self.next_byte(); // '{'
        let mut map = BTreeMap::new();
        self.skip_ws();
        if self.peek() == Some(b'}') {
            let _ = self.next_byte();
            return Ok(JsonValue::Object(map));
        }
        loop {
            self.skip_ws();
            if self.peek() != Some(b'"') {
                return Err("expected JSON object key".to_owned());
            }
            let key = self.parse_string()?;
            self.skip_ws();
            if self.next_byte() != Some(b':') {
                return Err("expected ':' after JSON object key".to_owned());
            }
            let value = self.parse_value(depth)?;
            map.insert(key, value);
            self.skip_ws();
            match self.next_byte() {
                Some(b',') => continue,
                Some(b'}') => return Ok(JsonValue::Object(map)),
                _ => return Err("expected ',' or '}' in JSON object".to_owned()),
            }
        }
    }

    fn parse_array(&mut self, depth: usize) -> Result<JsonValue, String> {
        let _ = self.next_byte(); // '['
        let mut items = Vec::new();
        self.skip_ws();
        if self.peek() == Some(b']') {
            let _ = self.next_byte();
            return Ok(JsonValue::Array(items));
        }
        loop {
            items.push(self.parse_value(depth)?);
            self.skip_ws();
            match self.next_byte() {
                Some(b',') => continue,
                Some(b']') => return Ok(JsonValue::Array(items)),
                _ => return Err("expected ',' or ']' in JSON array".to_owned()),
            }
        }
    }

    fn parse_string(&mut self) -> Result<String, String> {
        if self.next_byte() != Some(b'"') {
            return Err("expected '\"'".to_owned());
        }
        let mut out = String::new();
        let mut start = self.pos;
        while let Some(b) = self.peek() {
            match b {
                b'"' => {
                    if let Some(chunk) = self.bytes.get(start..self.pos) {
                        let s = std::str::from_utf8(chunk)
                            .map_err(|_| "invalid UTF-8 in JSON string".to_owned())?;
                        out.push_str(s);
                    }
                    self.pos = self.pos.saturating_add(1);
                    return Ok(out);
                }
                b'\\' => {
                    if let Some(chunk) = self.bytes.get(start..self.pos) {
                        let s = std::str::from_utf8(chunk)
                            .map_err(|_| "invalid UTF-8 in JSON string".to_owned())?;
                        out.push_str(s);
                    }
                    self.pos = self.pos.saturating_add(1);
                    let esc = self
                        .next_byte()
                        .ok_or_else(|| "unterminated JSON escape".to_owned())?;
                    match esc {
                        b'"' => out.push('"'),
                        b'\\' => out.push('\\'),
                        b'/' => out.push('/'),
                        b'b' => out.push('\u{0008}'),
                        b'f' => out.push('\u{000c}'),
                        b'n' => out.push('\n'),
                        b'r' => out.push('\r'),
                        b't' => out.push('\t'),
                        b'u' => {
                            let code = self.parse_hex4()?;
                            let ch = char::from_u32(u32::from(code))
                                .ok_or_else(|| "unsupported unicode escape in JSON".to_owned())?;
                            out.push(ch);
                        }
                        _ => return Err("invalid JSON escape sequence".to_owned()),
                    }
                    start = self.pos;
                }
                0x00..=0x1f => return Err("unescaped control character in JSON string".to_owned()),
                _ => {
                    self.pos = self.pos.saturating_add(1);
                }
            }
        }
        Err("unterminated JSON string".to_owned())
    }

    fn parse_hex4(&mut self) -> Result<u16, String> {
        let mut acc: u16 = 0;
        for _ in 0..4 {
            let b = self
                .next_byte()
                .ok_or_else(|| "short \\u escape in JSON".to_owned())?;
            let digit = match b {
                b'0'..=b'9' => u16::from(b.saturating_sub(b'0')),
                b'a'..=b'f' => u16::from(b.saturating_sub(b'a').saturating_add(10)),
                b'A'..=b'F' => u16::from(b.saturating_sub(b'A').saturating_add(10)),
                _ => return Err("invalid hex digit in \\u escape".to_owned()),
            };
            acc = (acc << 4) | digit;
        }
        Ok(acc)
    }

    fn parse_number(&mut self) -> Result<JsonValue, String> {
        let start = self.pos;
        let negative = if self.peek() == Some(b'-') {
            self.pos = self.pos.saturating_add(1);
            true
        } else {
            false
        };
        let digits_start = self.pos;
        while let Some(b) = self.peek() {
            if b.is_ascii_digit() {
                self.pos = self.pos.saturating_add(1);
            } else {
                break;
            }
        }
        if self.pos == digits_start {
            return Err("invalid JSON number".to_owned());
        }
        // Reject floats/exponents cleanly if not needed, or consume them?
        // JWT iat/exp and our schemas only use integer timestamps.
        if matches!(self.peek(), Some(b'.' | b'e' | b'E')) {
            return Err("floating-point numbers are not supported in this JSON parser".to_owned());
        }
        let slice = self
            .bytes
            .get(start..self.pos)
            .ok_or_else(|| "invalid JSON number".to_owned())?;
        let text = std::str::from_utf8(slice).map_err(|_| "invalid JSON number".to_owned())?;
        if negative {
            text.parse::<i64>()
                .map(JsonValue::I64)
                .map_err(|_| "JSON integer out of range".to_owned())
        } else {
            text.parse::<u64>()
                .map(JsonValue::U64)
                .map_err(|_| "JSON integer out of range".to_owned())
        }
    }
}
