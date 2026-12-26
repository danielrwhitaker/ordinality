//! A bounded JSON parser for `cargo metadata`.
//!
//! The workspace deliberately does not add a general serialization dependency
//! to the build firewall. This parser accepts the complete JSON grammar, caps
//! input size and nesting, and exposes only the untyped shape the checker needs.

use std::borrow::Cow;

use crate::FirewallError;

const MAX_INPUT_BYTES: usize = 64 * 1024 * 1024;
const MAX_DEPTH: usize = 64;

#[derive(Debug, Clone, PartialEq)]
#[doc(hidden)]
pub enum JsonValue {
    Null,
    Bool(bool),
    Number,
    String(String),
    Array(Vec<JsonValue>),
    Object(Vec<(String, JsonValue)>),
}

impl JsonValue {
    #[doc(hidden)]
    pub fn get(&self, key: &str) -> Option<&JsonValue> {
        match self {
            Self::Object(entries) => entries.iter().find(|(k, _)| k == key).map(|(_, v)| v),
            _ => None,
        }
    }

    #[doc(hidden)]
    pub fn as_str(&self) -> Option<&str> {
        match self {
            Self::String(s) => Some(s),
            _ => None,
        }
    }

    #[doc(hidden)]
    pub fn as_array(&self) -> Option<&[JsonValue]> {
        match self {
            Self::Array(values) => Some(values),
            _ => None,
        }
    }

    #[doc(hidden)]
    pub fn as_object(&self) -> Option<&[(String, JsonValue)]> {
        match self {
            Self::Object(entries) => Some(entries),
            _ => None,
        }
    }
}

#[doc(hidden)]
pub fn parse(input: &str) -> Result<JsonValue, FirewallError> {
    let mut parser = Parser::new(input)?;
    let value = parser.value(0)?;
    parser.finish()?;
    Ok(value)
}

pub(crate) struct Parser<'a> {
    input: &'a str,
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> Parser<'a> {
    pub(crate) fn new(input: &'a str) -> Result<Self, FirewallError> {
        if input.len() > MAX_INPUT_BYTES {
            return Err(FirewallError::Json {
                offset: MAX_INPUT_BYTES,
                kind: "input too large",
            });
        }
        Ok(Self {
            input,
            bytes: input.as_bytes(),
            pos: 0,
        })
    }

    pub(crate) fn finish(mut self) -> Result<(), FirewallError> {
        self.whitespace();
        if self.pos != self.bytes.len() {
            return Err(self.error("trailing bytes"));
        }
        Ok(())
    }

    fn error(&self, kind: &'static str) -> FirewallError {
        FirewallError::Json {
            offset: self.pos,
            kind,
        }
    }

    fn byte(&self) -> Option<u8> {
        self.bytes.get(self.pos).copied()
    }

    fn bump(&mut self) {
        self.pos = self.pos.saturating_add(1);
    }

    fn whitespace(&mut self) {
        if !matches!(self.bytes.get(self.pos), Some(b' ' | b'\n' | b'\r' | b'\t')) {
            return;
        }
        let rest = self.bytes.get(self.pos..).unwrap_or(&[]);
        let mut i = 1_usize;
        while let Some(&byte) = rest.get(i) {
            if matches!(byte, b' ' | b'\n' | b'\r' | b'\t') {
                i = i.saturating_add(1);
            } else {
                break;
            }
        }
        self.pos = self.pos.saturating_add(i);
    }

    fn expect(&mut self, expected: u8) -> Result<(), FirewallError> {
        if self.byte() == Some(expected) {
            self.bump();
            Ok(())
        } else {
            Err(self.error("unexpected byte"))
        }
    }

    fn expect_literal(&mut self, text: &str) -> Result<(), FirewallError> {
        if self
            .bytes
            .get(self.pos..self.pos.saturating_add(text.len()))
            == Some(text.as_bytes())
        {
            self.pos = self.pos.saturating_add(text.len());
            Ok(())
        } else {
            Err(self.error("invalid literal"))
        }
    }

    pub(crate) fn peek_byte(&mut self, depth: usize) -> Result<u8, FirewallError> {
        if depth >= MAX_DEPTH {
            return Err(self.error("nesting too deep"));
        }
        self.whitespace();
        self.byte()
            .ok_or_else(|| self.error("unexpected end of input"))
    }

    pub(crate) fn parse_string_value(
        &mut self,
        depth: usize,
    ) -> Result<Cow<'a, str>, FirewallError> {
        if depth >= MAX_DEPTH {
            return Err(self.error("nesting too deep"));
        }
        self.whitespace();
        self.string_cow()
    }

    pub(crate) fn parse_bool_value(&mut self, depth: usize) -> Result<bool, FirewallError> {
        match self.peek_byte(depth)? {
            b't' => {
                self.expect_literal("true")?;
                Ok(true)
            }
            b'f' => {
                self.expect_literal("false")?;
                Ok(false)
            }
            _ => Err(self.error("unexpected byte")),
        }
    }

    pub(crate) fn parse_null_value(&mut self, depth: usize) -> Result<(), FirewallError> {
        if depth >= MAX_DEPTH {
            return Err(self.error("nesting too deep"));
        }
        self.whitespace();
        self.expect_literal("null")
    }

    pub(crate) fn visit_array<F>(
        &mut self,
        depth: usize,
        mut on_item: F,
    ) -> Result<(), FirewallError>
    where
        F: FnMut(&mut Self, usize, usize) -> Result<(), FirewallError>,
    {
        if depth >= MAX_DEPTH {
            return Err(self.error("nesting too deep"));
        }
        self.whitespace();
        self.expect(b'[')?;
        self.whitespace();
        if self.byte() == Some(b']') {
            self.bump();
            return Ok(());
        }
        let child_depth = depth.saturating_add(1);
        let mut index = 0_usize;
        loop {
            on_item(self, index, child_depth)?;
            index = index.saturating_add(1);
            self.whitespace();
            match self.byte() {
                Some(b',') => self.bump(),
                Some(b']') => {
                    self.bump();
                    return Ok(());
                }
                _ => return Err(self.error("expected comma or closing bracket")),
            }
        }
    }

    pub(crate) fn visit_object<F>(
        &mut self,
        depth: usize,
        mut on_entry: F,
    ) -> Result<(), FirewallError>
    where
        F: FnMut(&mut Self, Cow<'a, str>, usize) -> Result<(), FirewallError>,
    {
        if depth >= MAX_DEPTH {
            return Err(self.error("nesting too deep"));
        }
        self.whitespace();
        self.expect(b'{')?;
        self.whitespace();
        if self.byte() == Some(b'}') {
            self.bump();
            return Ok(());
        }
        let child_depth = depth.saturating_add(1);
        loop {
            self.whitespace();
            let key = self.string_cow()?;
            self.whitespace();
            self.expect(b':')?;
            on_entry(self, key, child_depth)?;
            self.whitespace();
            match self.byte() {
                Some(b',') => self.bump(),
                Some(b'}') => {
                    self.bump();
                    return Ok(());
                }
                _ => return Err(self.error("expected comma or closing brace")),
            }
        }
    }

    pub(crate) fn skip_value(&mut self, depth: usize) -> Result<(), FirewallError> {
        if depth >= MAX_DEPTH {
            return Err(self.error("nesting too deep"));
        }
        self.whitespace();
        match self.byte() {
            Some(b'n') => self.expect_literal("null"),
            Some(b't') => self.expect_literal("true"),
            Some(b'f') => self.expect_literal("false"),
            Some(b'\"') => self.skip_string(),
            Some(b'-' | b'0'..=b'9') => self.skip_number(),
            Some(b'[') => self.skip_array(depth),
            Some(b'{') => self.skip_object(depth),
            Some(_) => Err(self.error("unexpected byte")),
            None => Err(self.error("unexpected end of input")),
        }
    }

    fn skip_array(&mut self, depth: usize) -> Result<(), FirewallError> {
        self.expect(b'[')?;
        self.whitespace();
        if self.byte() == Some(b']') {
            self.bump();
            return Ok(());
        }
        let child_depth = depth.saturating_add(1);
        loop {
            self.skip_value(child_depth)?;
            self.whitespace();
            match self.byte() {
                Some(b',') => self.bump(),
                Some(b']') => {
                    self.bump();
                    return Ok(());
                }
                _ => return Err(self.error("expected comma or closing bracket")),
            }
        }
    }

    fn skip_object(&mut self, depth: usize) -> Result<(), FirewallError> {
        self.expect(b'{')?;
        self.whitespace();
        if self.byte() == Some(b'}') {
            self.bump();
            return Ok(());
        }
        let child_depth = depth.saturating_add(1);
        loop {
            self.whitespace();
            self.skip_string()?;
            self.whitespace();
            self.expect(b':')?;
            self.skip_value(child_depth)?;
            self.whitespace();
            match self.byte() {
                Some(b',') => self.bump(),
                Some(b'}') => {
                    self.bump();
                    return Ok(());
                }
                _ => return Err(self.error("expected comma or closing brace")),
            }
        }
    }

    fn value(&mut self, depth: usize) -> Result<JsonValue, FirewallError> {
        if depth >= MAX_DEPTH {
            return Err(self.error("nesting too deep"));
        }
        self.whitespace();
        match self.byte() {
            Some(b'n') => {
                self.expect_literal("null")?;
                Ok(JsonValue::Null)
            }
            Some(b't') => {
                self.expect_literal("true")?;
                Ok(JsonValue::Bool(true))
            }
            Some(b'f') => {
                self.expect_literal("false")?;
                Ok(JsonValue::Bool(false))
            }
            Some(b'\"') => self.string().map(JsonValue::String),
            Some(b'-' | b'0'..=b'9') => {
                self.skip_number()?;
                Ok(JsonValue::Number)
            }
            Some(b'[') => self.array(depth),
            Some(b'{') => self.object(depth),
            Some(_) => Err(self.error("unexpected byte")),
            None => Err(self.error("unexpected end of input")),
        }
    }

    fn array(&mut self, depth: usize) -> Result<JsonValue, FirewallError> {
        self.expect(b'[')?;
        let mut values = Vec::new();
        self.whitespace();
        if self.byte() == Some(b']') {
            self.bump();
            return Ok(JsonValue::Array(values));
        }
        loop {
            values.push(self.value(depth.saturating_add(1))?);
            self.whitespace();
            match self.byte() {
                Some(b',') => self.bump(),
                Some(b']') => {
                    self.bump();
                    return Ok(JsonValue::Array(values));
                }
                _ => return Err(self.error("expected comma or closing bracket")),
            }
        }
    }

    fn object(&mut self, depth: usize) -> Result<JsonValue, FirewallError> {
        self.expect(b'{')?;
        let mut entries = Vec::new();
        self.whitespace();
        if self.byte() == Some(b'}') {
            self.bump();
            return Ok(JsonValue::Object(entries));
        }
        loop {
            self.whitespace();
            let key = self.string()?;
            self.whitespace();
            self.expect(b':')?;
            let value = self.value(depth.saturating_add(1))?;
            entries.push((key, value));
            self.whitespace();
            match self.byte() {
                Some(b',') => self.bump(),
                Some(b'}') => {
                    self.bump();
                    return Ok(JsonValue::Object(entries));
                }
                _ => return Err(self.error("expected comma or closing brace")),
            }
        }
    }

    fn hex4(&mut self) -> Result<u16, FirewallError> {
        let mut value = 0_u16;
        for _ in 0..4 {
            let digit = match self.byte() {
                Some(byte @ b'0'..=b'9') => u16::from(byte.saturating_sub(b'0')),
                Some(byte @ b'a'..=b'f') => u16::from(byte.saturating_sub(b'a')).saturating_add(10),
                Some(byte @ b'A'..=b'F') => u16::from(byte.saturating_sub(b'A')).saturating_add(10),
                _ => return Err(self.error("invalid unicode escape")),
            };
            value = value.saturating_mul(16).saturating_add(digit);
            self.bump();
        }
        Ok(value)
    }

    fn decode_unicode_escape(&mut self) -> Result<char, FirewallError> {
        let first = self.hex4()?;
        let scalar = if (0xd800..=0xdbff).contains(&first) {
            if self.byte() != Some(b'\\') {
                return Err(self.error("unpaired unicode surrogate"));
            }
            self.bump();
            if self.byte() != Some(b'u') {
                return Err(self.error("unpaired unicode surrogate"));
            }
            self.bump();
            let second = self.hex4()?;
            if !(0xdc00..=0xdfff).contains(&second) {
                return Err(self.error("unpaired unicode surrogate"));
            }
            let high = u32::from(first).saturating_sub(0xd800);
            let low = u32::from(second).saturating_sub(0xdc00);
            0x1_0000_u32.saturating_add(high.saturating_mul(0x400).saturating_add(low))
        } else if (0xdc00..=0xdfff).contains(&first) {
            return Err(self.error("unpaired unicode surrogate"));
        } else {
            u32::from(first)
        };
        char::from_u32(scalar).ok_or_else(|| self.error("invalid unicode scalar"))
    }

    fn string(&mut self) -> Result<String, FirewallError> {
        self.string_cow().map(Cow::into_owned)
    }

    fn string_cow(&mut self) -> Result<Cow<'a, str>, FirewallError> {
        self.expect(b'\"')?;
        let start = self.pos;
        let rest = self.bytes.get(start..).unwrap_or(&[]);
        let mut idx = 0_usize;
        while let Some(&byte) = rest.get(idx) {
            match byte {
                b'\"' => {
                    let end = start.saturating_add(idx);
                    let slice = self
                        .input
                        .get(start..end)
                        .ok_or_else(|| self.error("invalid UTF-8 string"))?;
                    self.pos = end.saturating_add(1);
                    return Ok(Cow::Borrowed(slice));
                }
                b'\\' => {
                    let mut out = Vec::with_capacity(idx.saturating_add(16));
                    if let Some(prefix) = rest.get(..idx) {
                        out.extend_from_slice(prefix);
                    }
                    self.pos = start.saturating_add(idx);
                    return self.string_escaped(out).map(Cow::Owned);
                }
                0x00..=0x1f => {
                    self.pos = start.saturating_add(idx).saturating_add(1);
                    return Err(self.error("control byte in string"));
                }
                _ => {
                    idx = idx.saturating_add(1);
                }
            }
        }
        self.pos = self.bytes.len();
        Err(self.error("unterminated string"))
    }

    fn string_escaped(&mut self, mut out: Vec<u8>) -> Result<String, FirewallError> {
        loop {
            let byte = self
                .byte()
                .ok_or_else(|| self.error("unterminated string"))?;
            self.bump();
            match byte {
                b'\"' => break,
                b'\\' => {
                    let escaped = self
                        .byte()
                        .ok_or_else(|| self.error("unterminated escape"))?;
                    self.bump();
                    match escaped {
                        b'\"' => out.push(b'\"'),
                        b'\\' => out.push(b'\\'),
                        b'/' => out.push(b'/'),
                        b'b' => out.push(0x08),
                        b'f' => out.push(0x0c),
                        b'n' => out.push(b'\n'),
                        b'r' => out.push(b'\r'),
                        b't' => out.push(b'\t'),
                        b'u' => {
                            let ch = self.decode_unicode_escape()?;
                            let mut encoded = [0_u8; 4];
                            out.extend_from_slice(ch.encode_utf8(&mut encoded).as_bytes());
                        }
                        _ => return Err(self.error("invalid string escape")),
                    }
                }
                0x00..=0x1f => return Err(self.error("control byte in string")),
                _ => out.push(byte),
            }
        }
        String::from_utf8(out).map_err(|_| self.error("invalid UTF-8 string"))
    }

    fn skip_string(&mut self) -> Result<(), FirewallError> {
        self.expect(b'\"')?;
        let start = self.pos;
        let rest = self.bytes.get(start..).unwrap_or(&[]);
        let mut idx = 0_usize;
        while let Some(&byte) = rest.get(idx) {
            match byte {
                b'\"' => {
                    self.pos = start.saturating_add(idx).saturating_add(1);
                    return Ok(());
                }
                b'\\' => {
                    self.pos = start.saturating_add(idx);
                    return self.skip_string_escaped();
                }
                0x00..=0x1f => {
                    self.pos = start.saturating_add(idx).saturating_add(1);
                    return Err(self.error("control byte in string"));
                }
                _ => {
                    idx = idx.saturating_add(1);
                }
            }
        }
        self.pos = self.bytes.len();
        Err(self.error("unterminated string"))
    }

    fn skip_string_escaped(&mut self) -> Result<(), FirewallError> {
        loop {
            let byte = self
                .byte()
                .ok_or_else(|| self.error("unterminated string"))?;
            self.bump();
            match byte {
                b'\"' => return Ok(()),
                b'\\' => {
                    let escaped = self
                        .byte()
                        .ok_or_else(|| self.error("unterminated escape"))?;
                    self.bump();
                    match escaped {
                        b'\"' | b'\\' | b'/' | b'b' | b'f' | b'n' | b'r' | b't' => {}
                        b'u' => {
                            let _ = self.decode_unicode_escape()?;
                        }
                        _ => return Err(self.error("invalid string escape")),
                    }
                }
                0x00..=0x1f => return Err(self.error("control byte in string")),
                _ => {}
            }
        }
    }

    fn skip_number(&mut self) -> Result<(), FirewallError> {
        if self.byte() == Some(b'-') {
            self.bump();
        }
        match self.byte() {
            Some(b'0') => self.bump(),
            Some(b'1'..=b'9') => {
                while matches!(self.byte(), Some(b'0'..=b'9')) {
                    self.bump();
                }
            }
            _ => return Err(self.error("invalid number")),
        }
        if self.byte() == Some(b'.') {
            self.bump();
            if !matches!(self.byte(), Some(b'0'..=b'9')) {
                return Err(self.error("invalid number"));
            }
            while matches!(self.byte(), Some(b'0'..=b'9')) {
                self.bump();
            }
        }
        if matches!(self.byte(), Some(b'e' | b'E')) {
            self.bump();
            if matches!(self.byte(), Some(b'+' | b'-')) {
                self.bump();
            }
            if !matches!(self.byte(), Some(b'0'..=b'9')) {
                return Err(self.error("invalid number"));
            }
            while matches!(self.byte(), Some(b'0'..=b'9')) {
                self.bump();
            }
        }
        Ok(())
    }
}
