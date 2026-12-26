//! Minimal, zero-dependency, panic-free JSON parser for forge CLI (`gh`/`glab`)
//! JSON output.

use std::collections::BTreeMap;

use crate::error::CliError;

const MAX_DEPTH: usize = 64;

/// A parsed JSON value.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Value {
    Null,
    Bool(bool),
    Uint(u64),
    /// Any negative integer or floating-point JSON number, stored as raw text.
    Number(String),
    Str(String),
    Array(Vec<Value>),
    Object(BTreeMap<String, Value>),
}

impl Value {
    pub(crate) fn as_object(&self) -> Option<&BTreeMap<String, Value>> {
        match self {
            Self::Object(map) => Some(map),
            _ => None,
        }
    }

    pub(crate) fn as_array(&self) -> Option<&[Value]> {
        match self {
            Self::Array(items) => Some(items),
            _ => None,
        }
    }

    pub(crate) fn as_str(&self) -> Option<&str> {
        match self {
            Self::Str(s) => Some(s),
            _ => None,
        }
    }

    pub(crate) fn as_u64(&self) -> Option<u64> {
        match self {
            Self::Uint(n) => Some(*n),
            _ => None,
        }
    }

    pub(crate) fn as_bool(&self) -> Option<bool> {
        match self {
            Self::Bool(b) => Some(*b),
            _ => None,
        }
    }
}

/// Parses one UTF-8 JSON document from forge CLI output.
pub(crate) fn parse(input: &str) -> Result<Value, CliError> {
    let mut parser = Parser {
        bytes: input.as_bytes(),
        pos: 0,
    };
    parser.skip_ws();
    let value = parser.parse_value(0)?;
    parser.skip_ws();
    if parser.pos != parser.bytes.len() {
        return Err(CliError::Forge(
            "invalid forge JSON: trailing content after root value".to_owned(),
        ));
    }
    Ok(value)
}

struct Parser<'a> {
    bytes: &'a [u8],
    pos: usize,
}

impl Parser<'_> {
    fn peek(&self) -> Option<u8> {
        self.bytes.get(self.pos).copied()
    }

    fn bump(&mut self) -> Option<u8> {
        let b = self.peek()?;
        self.pos = self.pos.saturating_add(1);
        Some(b)
    }

    fn skip_ws(&mut self) {
        while matches!(self.peek(), Some(b' ' | b'\t' | b'\r' | b'\n')) {
            self.pos = self.pos.saturating_add(1);
        }
    }

    fn err(&self, msg: &str) -> CliError {
        CliError::Forge(format!("invalid forge JSON at byte {}: {msg}", self.pos))
    }

    fn parse_value(&mut self, depth: usize) -> Result<Value, CliError> {
        if depth > MAX_DEPTH {
            return Err(self.err("maximum JSON nesting depth exceeded"));
        }
        self.skip_ws();
        match self.peek() {
            Some(b'{') => self.parse_object(depth.saturating_add(1)),
            Some(b'[') => self.parse_array(depth.saturating_add(1)),
            Some(b'"') => self.parse_string().map(Value::Str),
            Some(b't') => self.expect_literal(b"true", Value::Bool(true)),
            Some(b'f') => self.expect_literal(b"false", Value::Bool(false)),
            Some(b'n') => self.expect_literal(b"null", Value::Null),
            Some(b'-' | b'0'..=b'9') => self.parse_number(),
            Some(_) => Err(self.err("unexpected token")),
            None => Err(self.err("unexpected end of input")),
        }
    }

    fn expect_literal(&mut self, lit: &[u8], val: Value) -> Result<Value, CliError> {
        for &expected in lit {
            if self.bump() != Some(expected) {
                return Err(self.err("unexpected literal"));
            }
        }
        Ok(val)
    }

    fn parse_number(&mut self) -> Result<Value, CliError> {
        let start = self.pos;
        let negative = if self.peek() == Some(b'-') {
            self.pos = self.pos.saturating_add(1);
            true
        } else {
            false
        };
        match self.bump() {
            Some(b'0') => {}
            Some(b'1'..=b'9') => {
                while matches!(self.peek(), Some(b'0'..=b'9')) {
                    self.pos = self.pos.saturating_add(1);
                }
            }
            _ => return Err(self.err("expected digit in number")),
        }
        let mut is_float = false;
        if self.peek() == Some(b'.') {
            is_float = true;
            self.pos = self.pos.saturating_add(1);
            if !matches!(self.peek(), Some(b'0'..=b'9')) {
                return Err(self.err("expected fractional digit"));
            }
            while matches!(self.peek(), Some(b'0'..=b'9')) {
                self.pos = self.pos.saturating_add(1);
            }
        }
        if matches!(self.peek(), Some(b'e' | b'E')) {
            is_float = true;
            self.pos = self.pos.saturating_add(1);
            if matches!(self.peek(), Some(b'+' | b'-')) {
                self.pos = self.pos.saturating_add(1);
            }
            if !matches!(self.peek(), Some(b'0'..=b'9')) {
                return Err(self.err("expected exponent digit"));
            }
            while matches!(self.peek(), Some(b'0'..=b'9')) {
                self.pos = self.pos.saturating_add(1);
            }
        }
        let slice = self
            .bytes
            .get(start..self.pos)
            .ok_or_else(|| self.err("invalid number range"))?;
        let text = std::str::from_utf8(slice).map_err(|_| self.err("invalid UTF-8 in number"))?;
        if !negative
            && !is_float
            && let Ok(n) = text.parse::<u64>()
        {
            return Ok(Value::Uint(n));
        }
        Ok(Value::Number(text.to_owned()))
    }

    fn parse_string(&mut self) -> Result<String, CliError> {
        if self.bump() != Some(b'"') {
            return Err(self.err("expected '\"'"));
        }
        let mut out = String::new();
        loop {
            let b = self.bump().ok_or_else(|| self.err("unterminated string"))?;
            match b {
                b'"' => return Ok(out),
                b'\\' => {
                    let esc = self.bump().ok_or_else(|| self.err("unterminated escape"))?;
                    match esc {
                        b'"' => out.push('"'),
                        b'\\' => out.push('\\'),
                        b'/' => out.push('/'),
                        b'b' => out.push('\u{0008}'),
                        b'f' => out.push('\u{000C}'),
                        b'n' => out.push('\n'),
                        b'r' => out.push('\r'),
                        b't' => out.push('\t'),
                        b'u' => {
                            let code = self.parse_hex4()?;
                            let ch = if (0xD800..=0xDBFF).contains(&code) {
                                if self.bump() != Some(b'\\') || self.bump() != Some(b'u') {
                                    return Err(
                                        self.err("expected low surrogate after high surrogate")
                                    );
                                }
                                let low = self.parse_hex4()?;
                                if !(0xDC00..=0xDFFF).contains(&low) {
                                    return Err(self.err("invalid low surrogate"));
                                }
                                let combined = 0x10000u32
                                    .saturating_add(u32::from(code.saturating_sub(0xD800)) << 10)
                                    .saturating_add(u32::from(low.saturating_sub(0xDC00)));
                                char::from_u32(combined)
                                    .ok_or_else(|| self.err("invalid unicode scalar"))?
                            } else {
                                char::from_u32(u32::from(code))
                                    .ok_or_else(|| self.err("invalid unicode scalar"))?
                            };
                            out.push(ch);
                        }
                        _ => return Err(self.err("unknown escape sequence")),
                    }
                }
                0x00..=0x1F => return Err(self.err("unescaped control character in string")),
                _ => {
                    let start = self.pos.saturating_sub(1);
                    while let Some(next) = self.peek() {
                        if next == b'"' || next == b'\\' || next < 0x20 {
                            break;
                        }
                        self.pos = self.pos.saturating_add(1);
                    }
                    let slice = self
                        .bytes
                        .get(start..self.pos)
                        .ok_or_else(|| self.err("invalid string slice"))?;
                    let text = std::str::from_utf8(slice)
                        .map_err(|_| self.err("invalid UTF-8 in string"))?;
                    out.push_str(text);
                }
            }
        }
    }

    fn parse_hex4(&mut self) -> Result<u16, CliError> {
        let mut acc: u16 = 0;
        for _ in 0..4 {
            let b = self
                .bump()
                .ok_or_else(|| self.err("truncated \\u escape"))?;
            let digit = match b {
                b'0'..=b'9' => u16::from(b.saturating_sub(b'0')),
                b'a'..=b'f' => u16::from(b.saturating_sub(b'a')).saturating_add(10),
                b'A'..=b'F' => u16::from(b.saturating_sub(b'A')).saturating_add(10),
                _ => return Err(self.err("non-hex digit in \\u escape")),
            };
            acc = (acc << 4) | digit;
        }
        Ok(acc)
    }

    fn parse_array(&mut self, depth: usize) -> Result<Value, CliError> {
        let _ = self.bump(); // '['
        let mut items = Vec::new();
        self.skip_ws();
        if self.peek() == Some(b']') {
            self.pos = self.pos.saturating_add(1);
            return Ok(Value::Array(items));
        }
        loop {
            items.push(self.parse_value(depth)?);
            self.skip_ws();
            match self.bump() {
                Some(b',') => continue,
                Some(b']') => return Ok(Value::Array(items)),
                _ => return Err(self.err("expected ',' or ']' in array")),
            }
        }
    }

    fn parse_object(&mut self, depth: usize) -> Result<Value, CliError> {
        let _ = self.bump(); // '{'
        let mut map = BTreeMap::new();
        self.skip_ws();
        if self.peek() == Some(b'}') {
            self.pos = self.pos.saturating_add(1);
            return Ok(Value::Object(map));
        }
        loop {
            self.skip_ws();
            let key = self.parse_string()?;
            self.skip_ws();
            if self.bump() != Some(b':') {
                return Err(self.err("expected ':' after object key"));
            }
            let val = self.parse_value(depth)?;
            map.insert(key, val);
            self.skip_ws();
            match self.bump() {
                Some(b',') => continue,
                Some(b'}') => return Ok(Value::Object(map)),
                _ => return Err(self.err("expected ',' or '}' in object")),
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_objects_arrays_strings_and_numbers() {
        let v = parse(r#"{"iid":42,"draft":false,"score":-1.5,"title":"Hello\n\"World\"","author":{"username":"alice"},"labels":[]}"#).unwrap();
        let obj = v.as_object().unwrap();
        assert_eq!(obj.get("iid").and_then(Value::as_u64), Some(42));
        assert_eq!(obj.get("draft").and_then(Value::as_bool), Some(false));
        assert_eq!(
            obj.get("title").and_then(Value::as_str),
            Some("Hello\n\"World\"")
        );
        assert_eq!(
            obj.get("author")
                .and_then(Value::as_object)
                .and_then(|a| a.get("username"))
                .and_then(Value::as_str),
            Some("alice")
        );
    }
}
