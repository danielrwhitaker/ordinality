//! Minimal zero-dependency JSON serializer and envelope helpers.
//!
//! Shared by machine-readable CLI surfaces (`ord` and `pqvcs-sign`) so both
//! binaries emit byte-for-byte consistent minified JSON without introducing a
//! third-party serialization dependency into the trust crates.

use std::io::{self, Write as _};

/// A small JSON value. Object members keep their insertion order so output is
/// byte-for-byte reproducible.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Json {
    /// JSON `null`.
    Null,
    /// A boolean.
    Bool(bool),
    /// A nonnegative integer.
    Number(u64),
    /// A signed integer (for example, platform process exit codes).
    Signed(i64),
    /// A string.
    String(String),
    /// An array.
    Array(Vec<Json>),
    /// An object in emission order.
    Object(Vec<(&'static str, Json)>),
}

impl Json {
    /// Convenience constructor for a string value.
    pub fn text(value: impl Into<String>) -> Self {
        Self::String(value.into())
    }

    /// Convenience constructor for a nullable string value.
    pub fn opt_text(value: Option<impl Into<String>>) -> Self {
        match value {
            Some(v) => Self::String(v.into()),
            None => Self::Null,
        }
    }

    /// Fast lower-bound byte estimate for pre-sizing output buffers without
    /// allocating intermediate strings.
    pub(crate) fn estimated_len(&self) -> usize {
        match self {
            Self::Null | Self::Bool(true) => 4,
            Self::Bool(false) => 5,
            Self::Number(_) => 10,
            Self::Signed(_) => 11,
            Self::String(s) => s.len().saturating_add(2),
            Self::Array(values) => values.iter().fold(2usize, |acc, value| {
                acc.saturating_add(value.estimated_len()).saturating_add(1)
            }),
            Self::Object(members) => members.iter().fold(2usize, |acc, (key, value)| {
                acc.saturating_add(key.len())
                    .saturating_add(4)
                    .saturating_add(value.estimated_len())
            }),
        }
    }

    /// Serialize exactly as one minified JSON value.
    pub fn render(&self) -> String {
        let mut out = String::with_capacity(self.estimated_len().max(256));
        self.write_to(&mut out);
        out
    }

    fn write_to(&self, out: &mut dyn JsonSink) {
        match self {
            Self::Null => out.push_str("null"),
            Self::Bool(true) => out.push_str("true"),
            Self::Bool(false) => out.push_str("false"),
            Self::Number(n) => write_json_u64_to(*n, out),
            Self::Signed(n) => write_json_i64_to(*n, out),
            Self::String(s) => write_json_string_to(s, out),
            Self::Array(values) => {
                out.push_char('[');
                for (index, value) in values.iter().enumerate() {
                    if index != 0 {
                        out.push_char(',');
                    }
                    value.write_to(out);
                }
                out.push_char(']');
            }
            Self::Object(members) => {
                out.push_char('{');
                for (index, (key, value)) in members.iter().enumerate() {
                    if index != 0 {
                        out.push_char(',');
                    }
                    write_json_string_to(key, out);
                    out.push_char(':');
                    value.write_to(out);
                }
                out.push_char('}');
            }
        }
    }
}

/// Output sink for [`JsonWriter`], implemented for [`String`] and buffered
/// [`std::io::Write`] writers via [`IoSink`].
pub trait JsonSink {
    /// Append a UTF-8 string slice to the sink.
    fn push_str(&mut self, text: &str);

    /// Append a single character to the sink.
    fn push_char(&mut self, ch: char);
}

impl JsonSink for String {
    #[inline]
    fn push_str(&mut self, text: &str) {
        String::push_str(self, text);
    }

    #[inline]
    fn push_char(&mut self, ch: char) {
        String::push(self, ch);
    }
}

/// Buffered [`std::io::Write`] sink that streams JSON bytes directly into an
/// underlying writer (such as a locked `StdoutLock` or `StderrLock`) without
/// materializing an intermediate [`String`].
///
/// Write errors are captured on the first failure so streaming closures stay
/// infallible; call [`IoSink::finish`] (or [`JsonWriter::finish`]) to flush
/// buffered bytes and inspect any I/O error.
#[derive(Debug)]
pub struct IoSink<W: io::Write> {
    writer: io::BufWriter<W>,
    error: Option<io::Error>,
}

impl<W: io::Write> IoSink<W> {
    /// Wrap `writer` in a buffered sink using the default buffer capacity.
    pub fn new(writer: W) -> Self {
        Self {
            writer: io::BufWriter::new(writer),
            error: None,
        }
    }

    /// Wrap `writer` in a buffered sink with an explicit buffer capacity.
    pub fn with_capacity(capacity: usize, writer: W) -> Self {
        Self {
            writer: io::BufWriter::with_capacity(capacity, writer),
            error: None,
        }
    }

    /// Flush buffered bytes and return the first I/O error encountered, if any.
    pub fn finish(mut self) -> io::Result<()> {
        if let Some(err) = self.error.take() {
            return Err(err);
        }
        self.writer.flush()
    }
}

impl<W: io::Write> JsonSink for IoSink<W> {
    #[inline]
    fn push_str(&mut self, text: &str) {
        if self.error.is_none()
            && let Err(err) = self.writer.write_all(text.as_bytes())
        {
            self.error = Some(err);
        }
    }

    #[inline]
    fn push_char(&mut self, ch: char) {
        if self.error.is_none() {
            let mut buf = [0u8; 4];
            let encoded = ch.encode_utf8(&mut buf);
            if let Err(err) = self.writer.write_all(encoded.as_bytes()) {
                self.error = Some(err);
            }
        }
    }
}

/// A zero-dependency streaming writer that emits minified JSON directly into a
/// caller-provided or pre-sized [`String`] buffer, or into a buffered
/// [`std::io::Write`] sink via [`JsonWriter::from_writer`], without building a
/// [`Json`] DOM tree.
#[derive(Debug, Default)]
pub struct JsonWriter<S = String> {
    out: S,
}

impl JsonWriter<String> {
    /// Create an empty streaming writer backed by a [`String`].
    pub fn new() -> Self {
        Self { out: String::new() }
    }

    /// Create a streaming writer with an initial [`String`] buffer capacity hint.
    pub fn with_capacity(capacity: usize) -> Self {
        Self {
            out: String::with_capacity(capacity),
        }
    }

    /// Create a streaming writer that appends into an existing [`String`].
    pub fn from_string(out: String) -> Self {
        Self { out }
    }

    /// Return the accumulated JSON text.
    pub fn as_str(&self) -> &str {
        &self.out
    }

    /// Consume the writer and return the underlying [`String`] buffer.
    pub fn into_string(self) -> String {
        self.out
    }
}

impl<W: io::Write> JsonWriter<IoSink<W>> {
    /// Create a streaming writer that writes directly into a buffered
    /// [`std::io::Write`] sink.
    pub fn from_writer(writer: W) -> Self {
        Self {
            out: IoSink::new(writer),
        }
    }

    /// Create a streaming writer backed by a [`std::io::Write`] sink with an
    /// explicit buffer capacity.
    pub fn from_writer_with_capacity(capacity: usize, writer: W) -> Self {
        Self {
            out: IoSink::with_capacity(capacity, writer),
        }
    }

    /// Flush buffered bytes and return the first I/O error encountered, if any.
    pub fn finish(self) -> io::Result<()> {
        self.out.finish()
    }
}

impl<S: JsonSink> JsonWriter<S> {
    /// Write JSON `null`.
    pub fn null(&mut self) {
        self.out.push_str("null");
    }

    /// Write a JSON boolean.
    pub fn bool(&mut self, value: bool) {
        self.out.push_str(if value { "true" } else { "false" });
    }

    /// Write a JSON nonnegative integer without heap allocation.
    pub fn u64(&mut self, value: u64) {
        write_json_u64_to(value, &mut self.out);
    }

    /// Write a JSON signed integer without heap allocation.
    pub fn i64(&mut self, value: i64) {
        write_json_i64_to(value, &mut self.out);
    }

    /// Write a JSON-escaped quoted string.
    pub fn str(&mut self, value: &str) {
        write_json_string_to(value, &mut self.out);
    }

    /// Write a nullable JSON string (`null` when `None`).
    pub fn opt_str(&mut self, value: Option<&str>) {
        match value {
            Some(text) => write_json_string_to(text, &mut self.out),
            None => self.out.push_str("null"),
        }
    }

    /// Write an existing [`Json`] value into the stream.
    pub fn value(&mut self, value: &Json) {
        value.write_to(&mut self.out);
    }

    /// Write a trailing newline character (`\n`).
    pub fn newline(&mut self) {
        self.out.push_char('\n');
    }

    /// Write a JSON object, managing `{`, commas, key escaping, and `}`.
    pub fn object<R>(&mut self, f: impl FnOnce(&mut JsonObject<'_, S>) -> R) -> R {
        self.out.push_char('{');
        let mut obj = JsonObject {
            out: &mut self.out,
            has_entries: false,
        };
        let result = f(&mut obj);
        self.out.push_char('}');
        result
    }

    /// Write a JSON array, managing `[`, commas, and `]`.
    pub fn array<R>(&mut self, f: impl FnOnce(&mut JsonArray<'_, S>) -> R) -> R {
        self.out.push_char('[');
        let mut arr = JsonArray {
            out: &mut self.out,
            has_items: false,
        };
        let result = f(&mut arr);
        self.out.push_char(']');
        result
    }
}

/// Scoped streaming writer for members of a JSON object in emission order.
#[derive(Debug)]
pub struct JsonObject<'a, S = String> {
    out: &'a mut S,
    has_entries: bool,
}

impl<S: JsonSink> JsonObject<'_, S> {
    #[inline]
    fn begin_field(&mut self, key: &str) {
        begin_field_dyn(self.out, &mut self.has_entries, key);
    }

    /// Write a `null` object member.
    #[inline]
    pub fn field_null(&mut self, key: &str) {
        field_null_dyn(self.out, &mut self.has_entries, key);
    }

    /// Write a boolean object member.
    #[inline]
    pub fn field_bool(&mut self, key: &str, value: bool) {
        field_bool_dyn(self.out, &mut self.has_entries, key, value);
    }

    /// Write a nonnegative integer object member.
    #[inline]
    pub fn field_u64(&mut self, key: &str, value: u64) {
        field_u64_dyn(self.out, &mut self.has_entries, key, value);
    }

    /// Write a nullable nonnegative integer object member (`null` when `None`).
    #[inline]
    pub fn field_opt_u64(&mut self, key: &str, value: Option<u64>) {
        field_opt_u64_dyn(self.out, &mut self.has_entries, key, value);
    }

    /// Write a signed integer object member.
    #[inline]
    pub fn field_i64(&mut self, key: &str, value: i64) {
        field_i64_dyn(self.out, &mut self.has_entries, key, value);
    }

    /// Write a nullable signed integer object member (`null` when `None`).
    #[inline]
    pub fn field_opt_i64(&mut self, key: &str, value: Option<i64>) {
        field_opt_i64_dyn(self.out, &mut self.has_entries, key, value);
    }

    /// Write a string object member.
    #[inline]
    pub fn field_str(&mut self, key: &str, value: &str) {
        field_str_dyn(self.out, &mut self.has_entries, key, value);
    }

    /// Write a nullable string object member (`null` when `None`).
    #[inline]
    pub fn field_opt_str(&mut self, key: &str, value: Option<&str>) {
        field_opt_str_dyn(self.out, &mut self.has_entries, key, value);
    }

    /// Write a [`Json`] value object member.
    #[inline]
    pub fn field_value(&mut self, key: &str, value: &Json) {
        field_value_dyn(self.out, &mut self.has_entries, key, value);
    }

    /// Write a nested object member.
    pub fn field_object<R>(&mut self, key: &str, f: impl FnOnce(&mut JsonObject<'_, S>) -> R) -> R {
        self.begin_field(key);
        self.out.push_char('{');
        let mut obj = JsonObject {
            out: self.out,
            has_entries: false,
        };
        let result = f(&mut obj);
        self.out.push_char('}');
        result
    }

    /// Write a nested array member.
    pub fn field_array<R>(&mut self, key: &str, f: impl FnOnce(&mut JsonArray<'_, S>) -> R) -> R {
        self.begin_field(key);
        self.out.push_char('[');
        let mut arr = JsonArray {
            out: self.out,
            has_items: false,
        };
        let result = f(&mut arr);
        self.out.push_char(']');
        result
    }
}

/// Scoped streaming writer for elements of a JSON array in emission order.
#[derive(Debug)]
pub struct JsonArray<'a, S = String> {
    out: &'a mut S,
    has_items: bool,
}

impl<S: JsonSink> JsonArray<'_, S> {
    #[inline]
    fn begin_item(&mut self) {
        begin_item_dyn(self.out, &mut self.has_items);
    }

    /// Write a `null` array element.
    #[inline]
    pub fn null(&mut self) {
        item_null_dyn(self.out, &mut self.has_items);
    }

    /// Write a boolean array element.
    #[inline]
    pub fn bool(&mut self, value: bool) {
        item_bool_dyn(self.out, &mut self.has_items, value);
    }

    /// Write a nonnegative integer array element.
    #[inline]
    pub fn u64(&mut self, value: u64) {
        item_u64_dyn(self.out, &mut self.has_items, value);
    }

    /// Write a signed integer array element.
    #[inline]
    pub fn i64(&mut self, value: i64) {
        item_i64_dyn(self.out, &mut self.has_items, value);
    }

    /// Write a string array element.
    #[inline]
    pub fn str(&mut self, value: &str) {
        item_str_dyn(self.out, &mut self.has_items, value);
    }

    /// Write a nullable string array element (`null` when `None`).
    #[inline]
    pub fn opt_str(&mut self, value: Option<&str>) {
        item_opt_str_dyn(self.out, &mut self.has_items, value);
    }

    /// Write a [`Json`] value array element.
    #[inline]
    pub fn value(&mut self, value: &Json) {
        item_value_dyn(self.out, &mut self.has_items, value);
    }

    /// Write a nested object array element.
    pub fn object<R>(&mut self, f: impl FnOnce(&mut JsonObject<'_, S>) -> R) -> R {
        self.begin_item();
        self.out.push_char('{');
        let mut obj = JsonObject {
            out: self.out,
            has_entries: false,
        };
        let result = f(&mut obj);
        self.out.push_char('}');
        result
    }

    /// Write a nested array element.
    pub fn array<R>(&mut self, f: impl FnOnce(&mut JsonArray<'_, S>) -> R) -> R {
        self.begin_item();
        self.out.push_char('[');
        let mut arr = JsonArray {
            out: self.out,
            has_items: false,
        };
        let result = f(&mut arr);
        self.out.push_char(']');
        result
    }
}

fn begin_field_dyn(out: &mut dyn JsonSink, has_entries: &mut bool, key: &str) {
    if *has_entries {
        out.push_char(',');
    } else {
        *has_entries = true;
    }
    write_json_string_to(key, out);
    out.push_char(':');
}

fn field_null_dyn(out: &mut dyn JsonSink, has_entries: &mut bool, key: &str) {
    begin_field_dyn(out, has_entries, key);
    out.push_str("null");
}

fn field_bool_dyn(out: &mut dyn JsonSink, has_entries: &mut bool, key: &str, value: bool) {
    begin_field_dyn(out, has_entries, key);
    out.push_str(if value { "true" } else { "false" });
}

fn field_u64_dyn(out: &mut dyn JsonSink, has_entries: &mut bool, key: &str, value: u64) {
    begin_field_dyn(out, has_entries, key);
    write_json_u64_to(value, out);
}

fn field_opt_u64_dyn(
    out: &mut dyn JsonSink,
    has_entries: &mut bool,
    key: &str,
    value: Option<u64>,
) {
    begin_field_dyn(out, has_entries, key);
    match value {
        Some(n) => write_json_u64_to(n, out),
        None => out.push_str("null"),
    }
}

fn field_i64_dyn(out: &mut dyn JsonSink, has_entries: &mut bool, key: &str, value: i64) {
    begin_field_dyn(out, has_entries, key);
    write_json_i64_to(value, out);
}

fn field_opt_i64_dyn(
    out: &mut dyn JsonSink,
    has_entries: &mut bool,
    key: &str,
    value: Option<i64>,
) {
    begin_field_dyn(out, has_entries, key);
    match value {
        Some(n) => write_json_i64_to(n, out),
        None => out.push_str("null"),
    }
}

fn field_str_dyn(out: &mut dyn JsonSink, has_entries: &mut bool, key: &str, value: &str) {
    begin_field_dyn(out, has_entries, key);
    write_json_string_to(value, out);
}

fn field_opt_str_dyn(
    out: &mut dyn JsonSink,
    has_entries: &mut bool,
    key: &str,
    value: Option<&str>,
) {
    begin_field_dyn(out, has_entries, key);
    match value {
        Some(text) => write_json_string_to(text, out),
        None => out.push_str("null"),
    }
}

fn field_value_dyn(out: &mut dyn JsonSink, has_entries: &mut bool, key: &str, value: &Json) {
    begin_field_dyn(out, has_entries, key);
    value.write_to(out);
}

fn begin_item_dyn(out: &mut dyn JsonSink, has_items: &mut bool) {
    if *has_items {
        out.push_char(',');
    } else {
        *has_items = true;
    }
}

fn item_null_dyn(out: &mut dyn JsonSink, has_items: &mut bool) {
    begin_item_dyn(out, has_items);
    out.push_str("null");
}

fn item_bool_dyn(out: &mut dyn JsonSink, has_items: &mut bool, value: bool) {
    begin_item_dyn(out, has_items);
    out.push_str(if value { "true" } else { "false" });
}

fn item_u64_dyn(out: &mut dyn JsonSink, has_items: &mut bool, value: u64) {
    begin_item_dyn(out, has_items);
    write_json_u64_to(value, out);
}

fn item_i64_dyn(out: &mut dyn JsonSink, has_items: &mut bool, value: i64) {
    begin_item_dyn(out, has_items);
    write_json_i64_to(value, out);
}

fn item_str_dyn(out: &mut dyn JsonSink, has_items: &mut bool, value: &str) {
    begin_item_dyn(out, has_items);
    write_json_string_to(value, out);
}

fn item_opt_str_dyn(out: &mut dyn JsonSink, has_items: &mut bool, value: Option<&str>) {
    begin_item_dyn(out, has_items);
    match value {
        Some(text) => write_json_string_to(text, out),
        None => out.push_str("null"),
    }
}

fn item_value_dyn(out: &mut dyn JsonSink, has_items: &mut bool, value: &Json) {
    begin_item_dyn(out, has_items);
    value.write_to(out);
}

/// Write a nonnegative integer into `out` in base 10 without heap allocation.
pub fn write_json_u64(value: u64, out: &mut String) {
    write_json_u64_to(value, out);
}

fn write_json_u64_to(mut value: u64, out: &mut dyn JsonSink) {
    if value == 0 {
        out.push_char('0');
        return;
    }
    let mut buf = [0u8; 20];
    let mut pos = buf.len();
    while value > 0 {
        pos = pos.saturating_sub(1);
        let digit = u8::try_from(value % 10).unwrap_or(0);
        if let Some(slot) = buf.get_mut(pos) {
            *slot = b'0'.saturating_add(digit);
        }
        value /= 10;
    }
    if let Some(slice) = buf.get(pos..)
        && let Ok(text) = std::str::from_utf8(slice)
    {
        out.push_str(text);
    }
}

/// Write a signed integer into `out` in base 10 without heap allocation.
pub fn write_json_i64(value: i64, out: &mut String) {
    write_json_i64_to(value, out);
}

fn write_json_i64_to(value: i64, out: &mut dyn JsonSink) {
    if value < 0 {
        out.push_char('-');
    }
    write_json_u64_to(value.unsigned_abs(), out);
}

fn write_control_escape_to(byte: u8, out: &mut dyn JsonSink) {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let hi = usize::from(byte >> 4);
    let lo = usize::from(byte & 0x0f);
    out.push_str("\\u00");
    if let (Some(&h), Some(&l)) = (HEX.get(hi), HEX.get(lo)) {
        out.push_char(char::from(h));
        out.push_char(char::from(l));
    }
}

/// Write `value` as a JSON-escaped quoted string into `out`.
pub fn write_json_string(value: &str, out: &mut String) {
    write_json_string_to(value, out);
}

fn write_json_string_to(value: &str, out: &mut dyn JsonSink) {
    out.push_char('"');
    let bytes = value.as_bytes();
    let mut start = 0usize;
    for (idx, &b) in bytes.iter().enumerate() {
        let escaped: Option<&str> = match b {
            b'"' => Some("\\\""),
            b'\\' => Some("\\\\"),
            b'\n' => Some("\\n"),
            b'\r' => Some("\\r"),
            b'\t' => Some("\\t"),
            0x00..=0x1f => None,
            _ => continue,
        };
        if let Some(clean) = value.get(start..idx)
            && !clean.is_empty()
        {
            out.push_str(clean);
        }
        if let Some(seq) = escaped {
            out.push_str(seq);
        } else {
            write_control_escape_to(b, out);
        }
        start = idx.saturating_add(1);
    }
    if let Some(tail) = value.get(start..)
        && !tail.is_empty()
    {
        out.push_str(tail);
    }
    out.push_char('"');
}

fn write_success_envelope_prefix(out: &mut dyn JsonSink, schema: &str, command: &str) {
    out.push_str("{\"schema\":");
    write_json_string_to(schema, out);
    out.push_str(",\"command\":");
    write_json_string_to(command, out);
    out.push_str(",\"ok\":true,\"data\":");
}

fn write_error_envelope_prefix(
    out: &mut dyn JsonSink,
    schema: &str,
    command: &str,
    kind: &str,
    message: &str,
) {
    out.push_str("{\"schema\":");
    write_json_string_to(schema, out);
    out.push_str(",\"command\":");
    write_json_string_to(command, out);
    out.push_str(",\"ok\":false,\"error\":{");
    let mut has_entries = false;
    field_str_dyn(out, &mut has_entries, "kind", kind);
    field_str_dyn(out, &mut has_entries, "message", message);
}

fn write_success_envelope_into<S: JsonSink>(
    writer: &mut JsonWriter<S>,
    schema: &str,
    command: &str,
    write_data: impl FnOnce(&mut JsonWriter<S>),
) {
    write_success_envelope_prefix(&mut writer.out, schema, command);
    write_data(writer);
    writer.out.push_str("}\n");
}

fn write_error_envelope_into<S: JsonSink>(
    writer: &mut JsonWriter<S>,
    schema: &str,
    command: &str,
    kind: &str,
    message: &str,
    write_extra: impl FnOnce(&mut JsonObject<'_, S>),
) {
    write_error_envelope_prefix(&mut writer.out, schema, command, kind, message);
    let mut err_obj = JsonObject {
        out: &mut writer.out,
        has_entries: true,
    };
    write_extra(&mut err_obj);
    writer.out.push_str("}}\n");
}

/// Format one minified, newline-terminated JSON success envelope.
pub fn success_envelope(schema: &str, command: &str, data: Json) -> String {
    let capacity = 64usize
        .saturating_add(schema.len())
        .saturating_add(command.len())
        .saturating_add(data.estimated_len())
        .max(256);
    success_envelope_stream(schema, command, capacity, |w| {
        w.value(&data);
    })
}

/// Format one minified, newline-terminated JSON success envelope by streaming
/// the `data` payload directly into a pre-sized buffer.
pub fn success_envelope_stream(
    schema: &str,
    command: &str,
    capacity: usize,
    write_data: impl FnOnce(&mut JsonWriter),
) -> String {
    let mut writer = JsonWriter::with_capacity(capacity);
    write_success_envelope_into(&mut writer, schema, command, write_data);
    writer.into_string()
}

/// Stream one minified, newline-terminated JSON success envelope directly into
/// a buffered [`std::io::Write`] sink without materializing an intermediate
/// [`String`].
pub fn write_success_envelope_stream<W: io::Write>(
    out: W,
    schema: &str,
    command: &str,
    write_data: impl FnOnce(&mut JsonWriter<IoSink<W>>),
) -> io::Result<()> {
    let mut writer = JsonWriter::from_writer(out);
    write_success_envelope_into(&mut writer, schema, command, write_data);
    writer.finish()
}

/// Fallible counterpart to [`success_envelope_stream`] for callers whose `data`
/// emission may fail mid-stream.
pub fn try_success_envelope_stream<E>(
    schema: &str,
    command: &str,
    capacity: usize,
    write_data: impl FnOnce(&mut JsonWriter) -> Result<(), E>,
) -> Result<String, E> {
    let mut writer = JsonWriter::with_capacity(capacity);
    write_success_envelope_prefix(&mut writer.out, schema, command);
    write_data(&mut writer)?;
    writer.out.push_str("}\n");
    Ok(writer.into_string())
}

/// Format one minified, newline-terminated JSON error envelope.
///
/// `kind` is the stable machine-readable error code, `message` is a human
/// diagnostic, and `extra_fields` appends any error-specific members to the
/// `error` object in emission order.
pub fn error_envelope(
    schema: &str,
    command: &str,
    kind: &str,
    message: impl Into<String>,
    extra_fields: Vec<(&'static str, Json)>,
) -> String {
    let message = message.into();
    let extra_len: usize = extra_fields.iter().fold(0usize, |acc, (k, v)| {
        acc.saturating_add(k.len())
            .saturating_add(4)
            .saturating_add(v.estimated_len())
    });
    let capacity = 80usize
        .saturating_add(schema.len())
        .saturating_add(command.len())
        .saturating_add(kind.len())
        .saturating_add(message.len())
        .saturating_add(extra_len)
        .max(256);
    error_envelope_stream(schema, command, kind, &message, capacity, |obj| {
        for (key, value) in &extra_fields {
            obj.field_value(key, value);
        }
    })
}

/// Format one minified, newline-terminated JSON error envelope by streaming
/// `kind`, `message`, and any error-specific members directly into a pre-sized
/// buffer without building [`Json::Object`] wrappers.
pub fn error_envelope_stream(
    schema: &str,
    command: &str,
    kind: &str,
    message: &str,
    capacity: usize,
    write_extra: impl FnOnce(&mut JsonObject<'_>),
) -> String {
    let mut writer = JsonWriter::with_capacity(capacity);
    write_error_envelope_into(&mut writer, schema, command, kind, message, write_extra);
    writer.into_string()
}

/// Stream one minified, newline-terminated JSON error envelope directly into a
/// buffered [`std::io::Write`] sink without building [`Json::Object`] wrappers
/// or an intermediate [`String`].
pub fn write_error_envelope_stream<W: io::Write>(
    out: W,
    schema: &str,
    command: &str,
    kind: &str,
    message: &str,
    write_extra: impl FnOnce(&mut JsonObject<'_, IoSink<W>>),
) -> io::Result<()> {
    let mut writer = JsonWriter::from_writer(out);
    write_error_envelope_into(&mut writer, schema, command, kind, message, write_extra);
    writer.finish()
}
