//! Minimal zero-dependency JSON serializer and envelope helpers.
//!
//! Shared by machine-readable CLI surfaces (`ord` and `pqvcs-sign`) so both
//! binaries emit byte-for-byte consistent minified JSON without introducing a
//! third-party serialization dependency into the trust crates.

use std::fmt::Write as _;

/// A small JSON value. Object members keep their insertion order so output is
/// byte-for-byte reproducible.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Json {
    /// JSON `null`.
    Null,
    /// A boolean.
    Bool(bool),
    /// A nonnegative integer. The initial schema has no fractional or negative
    /// numbers, and nonnegative integers are exactly representable in the
    /// range this type covers on supported platforms.
    Number(u64),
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

    /// Serialize exactly as one minified JSON value.
    pub fn render(&self) -> String {
        let mut out = String::new();
        self.write(&mut out);
        out
    }

    fn write(&self, out: &mut String) {
        match self {
            Self::Null => out.push_str("null"),
            Self::Bool(true) => out.push_str("true"),
            Self::Bool(false) => out.push_str("false"),
            Self::Number(n) => out.push_str(&n.to_string()),
            Self::String(s) => write_json_string(s, out),
            Self::Array(values) => {
                out.push('[');
                for (index, value) in values.iter().enumerate() {
                    if index != 0 {
                        out.push(',');
                    }
                    value.write(out);
                }
                out.push(']');
            }
            Self::Object(members) => {
                out.push('{');
                for (index, (key, value)) in members.iter().enumerate() {
                    if index != 0 {
                        out.push(',');
                    }
                    write_json_string(key, out);
                    out.push(':');
                    value.write(out);
                }
                out.push('}');
            }
        }
    }
}

/// Write `value` as a JSON-escaped quoted string into `out`.
pub fn write_json_string(value: &str, out: &mut String) {
    out.push('"');
    for c in value.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if c <= '\u{1f}' => {
                let n = c as u32;
                let _ = write!(out, "\\u{n:04x}");
            }
            c => out.push(c),
        }
    }
    out.push('"');
}

/// Format one minified, newline-terminated JSON success envelope.
pub fn success_envelope(schema: &str, command: &str, data: Json) -> String {
    let envelope = Json::Object(vec![
        ("schema", Json::text(schema)),
        ("command", Json::text(command)),
        ("ok", Json::Bool(true)),
        ("data", data),
    ]);
    let mut out = envelope.render();
    out.push('\n');
    out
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
    let mut members = vec![("kind", Json::text(kind)), ("message", Json::text(message))];
    members.extend(extra_fields);
    let envelope = Json::Object(vec![
        ("schema", Json::text(schema)),
        ("command", Json::text(command)),
        ("ok", Json::Bool(false)),
        ("error", Json::Object(members)),
    ]);
    let mut out = envelope.render();
    out.push('\n');
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn strings_are_json_escaped() {
        let value = Json::text("quote\" backslash\\ newline\n nul\0 tab\t snowman☃");
        assert_eq!(
            value.render(),
            "\"quote\\\" backslash\\\\ newline\\n nul\\u0000 tab\\t snowman☃\""
        );
    }

    #[test]
    fn object_order_and_numbers_are_stable() {
        let value = Json::Object(vec![
            ("b", Json::Number(2)),
            ("a", Json::Array(vec![Json::Bool(true), Json::Null])),
        ]);
        assert_eq!(value.render(), "{\"b\":2,\"a\":[true,null]}");
    }

    #[test]
    fn opt_text_encodes_some_and_none() {
        assert_eq!(Json::opt_text(Some("hello")).render(), "\"hello\"");
        assert_eq!(Json::opt_text(None::<&str>).render(), "null");
    }

    #[test]
    fn success_envelope_is_minified_and_newline_terminated() {
        assert_eq!(
            success_envelope(
                "ordinality.test.v1",
                "version",
                Json::Object(vec![("product", Json::text("Ordinality"))]),
            ),
            "{\"schema\":\"ordinality.test.v1\",\"command\":\"version\",\"ok\":true,\"data\":{\"product\":\"Ordinality\"}}\n"
        );
    }

    #[test]
    fn error_envelope_supports_extra_fields() {
        assert_eq!(
            error_envelope(
                "ordinality.test.v1",
                "verify",
                "digest_mismatch",
                "mismatch",
                vec![],
            ),
            "{\"schema\":\"ordinality.test.v1\",\"command\":\"verify\",\"ok\":false,\"error\":{\"kind\":\"digest_mismatch\",\"message\":\"mismatch\"}}\n"
        );

        assert_eq!(
            error_envelope(
                "ordinality.test.v1",
                "sign",
                "output_exists",
                "exists",
                vec![("signed", Json::Array(vec![Json::text("a")]))],
            ),
            "{\"schema\":\"ordinality.test.v1\",\"command\":\"sign\",\"ok\":false,\"error\":{\"kind\":\"output_exists\",\"message\":\"exists\",\"signed\":[\"a\"]}}\n"
        );
    }
}
