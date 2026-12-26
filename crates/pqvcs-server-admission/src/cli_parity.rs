//! JSON and human CLI parity projection (M4 task 4.16, requirements 14.4/14.7).
//!
//! This module is the sans-I/O contract between the M4 client/server result
//! model and a CLI adapter. It does not read a terminal, environment variable,
//! filesystem, clock or socket. Its inputs are already classified results from
//! tasks 4.13 and 4.15 plus an explicit verb/feature inventory. Its outputs are
//! deterministic byte strings.
//!
//! The contract is intentionally narrow:
//!
//! * every verb is declared as producing either one result or one stream;
//! * JSON output is one minified newline-terminated object, never a mixture of
//!   human text and machine data;
//! * success and failure use the same `ordinality.cli.v1` envelope shape as the
//!   existing CLI adapter;
//! * human output carries the same stable status, code, exit and next-action
//!   fields and is never colorized;
//! * opaque or binary values are hexadecimal, and no key, secret, promise or
//!   object-content field is part of the schema; and
//! * inactive features are omitted from capability advertisement rather than
//!   being listed as tempting but unavailable verbs.

use std::fmt;

use crate::landing_status_routing::OpaqueNext;
use crate::status_mapping::{
    CliNextAction, CliResult, CLI_EXIT_AUTH, CLI_EXIT_CONFLICT, CLI_EXIT_HELD_QUARANTINE,
    CLI_EXIT_SECRET, CLI_EXIT_SUCCESS, CLI_EXIT_TRANSIENT, CLI_EXIT_UNVERIFIED, CLI_EXIT_USAGE,
};
use pqvcs_server_foundation::id::hex_lower;

/// Stable JSON envelope schema shared with the existing CLI adapter.
pub const CLI_JSON_SCHEMA: &str = "ordinality.cli.v1";
/// Maximum bytes in one command or feature identifier.
pub const MAX_CLI_NAME_BYTES: usize = 64;
/// Maximum number of verbs in one advertised inventory.
pub const MAX_CLI_VERBS: usize = 64;
/// Maximum number of events in one bounded stream document.
pub const MAX_STREAM_EVENTS: usize = 4096;
/// Maximum bytes in one rendered output document.
pub const MAX_RENDERED_OUTPUT_BYTES: usize = 256 * 1024;

fn invalid_name(field: &'static str, position: usize) -> CliParityError {
    CliParityError::InvalidName { field, position }
}

fn validate_name(
    text: &str,
    field: &'static str,
    allow_spaces: bool,
) -> Result<(), CliParityError> {
    if text.is_empty() {
        return Err(invalid_name(field, 0));
    }
    if text.len() > MAX_CLI_NAME_BYTES {
        return Err(invalid_name(field, MAX_CLI_NAME_BYTES));
    }
    let mut previous_space = true;
    for (position, byte) in text.bytes().enumerate() {
        let valid = byte.is_ascii_lowercase()
            || byte.is_ascii_digit()
            || matches!(byte, b'-' | b'_' | b'.')
            || (allow_spaces && byte == b' ' && !previous_space);
        if !valid {
            return Err(invalid_name(field, position));
        }
        if allow_spaces && byte == b' ' && previous_space {
            return Err(invalid_name(field, position));
        }
        previous_space = allow_spaces && byte == b' ';
    }
    if allow_spaces && text.ends_with(' ') {
        return Err(invalid_name(field, text.len().saturating_sub(1)));
    }
    Ok(())
}

fn validate_command(command: &str) -> Result<(), CliParityError> {
    validate_name(command, "command", true)
}

fn validate_feature(feature: &str) -> Result<(), CliParityError> {
    validate_name(feature, "feature", false)
}

/// Whether an enabled verb produces one result or one bounded stream.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum CliPayloadShape {
    /// Exactly one terminal operation result.
    Result,
    /// Exactly one bounded stream document with a terminal complete event.
    Stream,
}

impl CliPayloadShape {
    /// Stable public shape string.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Result => "result",
            Self::Stream => "stream",
        }
    }
}

/// One verb and the feature flag that controls whether it is advertised.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CliVerbSpec {
    name: String,
    feature: String,
    feature_enabled: bool,
    shape: CliPayloadShape,
}

impl CliVerbSpec {
    /// Constructs a validated verb declaration.
    ///
    /// `feature_enabled` is an input fact from the signed capability/profile
    /// system. This type never infers enablement from a command-line flag,
    /// library presence, environment variable or compile-time feature.
    pub fn new(
        name: &str,
        feature: &str,
        feature_enabled: bool,
        shape: CliPayloadShape,
    ) -> Result<Self, CliParityError> {
        validate_command(name)?;
        validate_feature(feature)?;
        Ok(Self {
            name: name.to_owned(),
            feature: feature.to_owned(),
            feature_enabled,
            shape,
        })
    }

    /// Stable command name.
    pub fn name(&self) -> &str {
        &self.name
    }

    /// Stable feature identifier.
    pub fn feature(&self) -> &str {
        &self.feature
    }

    /// Whether the controlling feature is active.
    pub const fn feature_enabled(&self) -> bool {
        self.feature_enabled
    }

    /// Declared output shape.
    pub const fn shape(&self) -> CliPayloadShape {
        self.shape
    }
}

/// Closed verb inventory used for advertisement and output-shape enforcement.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CliVerbInventory {
    verbs: Vec<CliVerbSpec>,
}

impl CliVerbInventory {
    /// Constructs an inventory and rejects duplicate or unbounded declarations.
    pub fn new(verbs: Vec<CliVerbSpec>) -> Result<Self, CliParityError> {
        if verbs.len() > MAX_CLI_VERBS {
            return Err(CliParityError::TooManyVerbs {
                position: MAX_CLI_VERBS,
            });
        }
        for (position, verb) in verbs.iter().enumerate() {
            if verbs
                .iter()
                .take(position)
                .any(|earlier| earlier.name() == verb.name())
            {
                return Err(CliParityError::DuplicateVerb { position });
            }
        }
        Ok(Self { verbs })
    }

    /// All declared verbs, including inactive ones. This is not public output.
    pub fn verbs(&self) -> &[CliVerbSpec] {
        &self.verbs
    }

    /// Iterator over only the active verbs that may be advertised.
    pub fn advertised_verbs(&self) -> impl Iterator<Item = &CliVerbSpec> {
        self.verbs.iter().filter(|verb| verb.feature_enabled())
    }

    fn position(&self, command: &str) -> Result<usize, CliParityError> {
        validate_command(command)?;
        self.verbs
            .iter()
            .position(|verb| verb.name() == command)
            .ok_or(CliParityError::UnknownVerb { position: 0 })
    }

    fn active_shape(&self, command: &str) -> Result<CliPayloadShape, CliParityError> {
        let position = self.position(command)?;
        let Some(verb) = self.verbs.get(position) else {
            return Err(CliParityError::UnknownVerb { position });
        };
        if !verb.feature_enabled() {
            return Err(CliParityError::InactiveVerb { position });
        }
        Ok(verb.shape())
    }

    /// Renders machine-readable capability advertisement.
    ///
    /// Only active verbs appear. Inactive features leave no count, tombstone,
    /// disabled marker or other affirmative advertisement in the document.
    pub fn advertised_json(&self) -> Result<String, CliParityError> {
        let verbs = Json::Array(
            self.advertised_verbs()
                .map(|verb| {
                    Json::object([
                        ("name", Json::string(verb.name())),
                        ("feature", Json::string(verb.feature())),
                        ("shape", Json::string(verb.shape().as_str())),
                    ])
                })
                .collect(),
        );
        let data = Json::object([("verbs", verbs)]);
        render_envelope("capabilities", true, data, None)
    }

    /// Renders one output payload as the stable JSON envelope.
    ///
    /// The command must be active and the payload shape must match the verb's
    /// declaration. A result may be successful or failed; either way it is one
    /// terminal JSON object. A stream is already bounded and terminal before it
    /// reaches this function.
    pub fn render_json(
        &self,
        command: &str,
        payload: CliOutputPayload<'_>,
    ) -> Result<String, CliParityError> {
        let shape = self.active_shape(command)?;
        match (shape, payload) {
            (CliPayloadShape::Result, CliOutputPayload::Result(result)) => {
                let error = if result.ok() {
                    None
                } else {
                    Some(error_object(result))
                };
                let data = if result.ok() {
                    result_data(result)
                } else {
                    Json::object([("shape", Json::string("result"))])
                };
                render_envelope(command, result.ok(), data, error)
            }
            (CliPayloadShape::Stream, CliOutputPayload::Stream(stream)) => {
                render_envelope(command, true, stream_data(stream), None)
            }
            (CliPayloadShape::Result, CliOutputPayload::Stream(_))
            | (CliPayloadShape::Stream, CliOutputPayload::Result(_)) => {
                let position = self.position(command)?;
                Err(CliParityError::ShapeMismatch { position })
            }
        }
    }

    /// Renders the same terminal facts in stable human-readable text.
    ///
    /// The renderer has no color mode and there is therefore no environment or
    /// terminal-dependent behavior to parity-test. It never emits ANSI escape
    /// bytes; consumers can compare the bytes on every terminal and platform.
    pub fn render_text(
        &self,
        command: &str,
        payload: CliOutputPayload<'_>,
    ) -> Result<String, CliParityError> {
        let shape = self.active_shape(command)?;
        match (shape, payload) {
            (CliPayloadShape::Result, CliOutputPayload::Result(result)) => {
                let mut out = String::new();
                out.push_str("command: ");
                out.push_str(command);
                out.push('\n');
                out.push_str("shape: result\n");
                out.push_str(if result.ok() {
                    "ok: true\n"
                } else {
                    "ok: false\n"
                });
                if let Some(status) = result.status() {
                    out.push_str("status: ");
                    out.push_str(status.as_str());
                    out.push('\n');
                }
                if let Some(code) = result.code() {
                    out.push_str("code: ");
                    out.push_str(code);
                    out.push('\n');
                }
                out.push_str("exit_code: ");
                out.push_str(&result.exit_code().to_string());
                out.push('\n');
                push_next_action_text(&mut out, result.next_action());
                if let Some(prefix) = result.verified_prefix() {
                    push_verified_prefix_text(&mut out, prefix);
                }
                check_rendered(out)
            }
            (CliPayloadShape::Stream, CliOutputPayload::Stream(stream)) => {
                let mut out = String::new();
                out.push_str("command: ");
                out.push_str(command);
                out.push_str("\nshape: stream\n");
                for event in stream.events() {
                    match event {
                        CliStreamEvent::Item {
                            sequence,
                            bytes,
                            digest,
                        } => {
                            out.push_str("event: item sequence=");
                            out.push_str(&sequence.to_string());
                            out.push_str(" bytes=");
                            out.push_str(&bytes.to_string());
                            out.push_str(" digest=");
                            out.push_str(&hex_lower(digest));
                            out.push('\n');
                        }
                        CliStreamEvent::Complete {
                            sequence,
                            items,
                            bytes,
                            digest,
                        } => {
                            out.push_str("event: complete sequence=");
                            out.push_str(&sequence.to_string());
                            out.push_str(" items=");
                            out.push_str(&items.to_string());
                            out.push_str(" bytes=");
                            out.push_str(&bytes.to_string());
                            out.push_str(" digest=");
                            out.push_str(&hex_lower(digest));
                            out.push('\n');
                        }
                    }
                }
                check_rendered(out)
            }
            (CliPayloadShape::Result, CliOutputPayload::Stream(_))
            | (CliPayloadShape::Stream, CliOutputPayload::Result(_)) => {
                let position = self.position(command)?;
                Err(CliParityError::ShapeMismatch { position })
            }
        }
    }
}

/// One output payload supplied to the parity renderer.
#[derive(Debug, Clone, Copy)]
pub enum CliOutputPayload<'a> {
    /// One terminal result from the requirement-14.7 projection.
    Result(&'a CliResult),
    /// One bounded stream document.
    Stream(&'a CliStream),
}

/// One event in a bounded CLI stream.
///
/// Stream contents are deliberately represented by byte counts and digests.
/// The schema does not carry object contents, promises, keys, secret bytes or
/// arbitrary caller-controlled text.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CliStreamEvent {
    /// One stream item.
    Item {
        /// Zero-based contiguous sequence number.
        sequence: u64,
        /// Number of bytes represented by this item.
        bytes: u64,
        /// Content digest for the represented bytes.
        digest: [u8; 48],
    },
    /// Terminal stream summary; exactly one must be the final event.
    Complete {
        /// One past the final item sequence.
        sequence: u64,
        /// Number of item events.
        items: u64,
        /// Sum of item byte counts.
        bytes: u64,
        /// Digest of the canonical stream item digest list.
        digest: [u8; 48],
    },
}

/// Bounded single stream document with an exact terminal summary.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CliStream {
    events: Vec<CliStreamEvent>,
}

impl CliStream {
    /// Constructs and validates one terminal stream.
    pub fn new(events: Vec<CliStreamEvent>) -> Result<Self, CliParityError> {
        if events.is_empty() {
            return Err(CliParityError::InvalidStream {
                field: "events",
                position: 0,
            });
        }
        if events.len() > MAX_STREAM_EVENTS {
            return Err(CliParityError::InvalidStream {
                field: "events.len",
                position: MAX_STREAM_EVENTS,
            });
        }
        let mut expected_sequence = 0u64;
        let mut total_bytes = 0u64;
        let Some(last) = events.len().checked_sub(1) else {
            return Err(CliParityError::InvalidStream {
                field: "events",
                position: 0,
            });
        };
        for (position, event) in events.iter().enumerate() {
            match *event {
                CliStreamEvent::Item {
                    sequence, bytes, ..
                } => {
                    if position == last {
                        return Err(CliParityError::InvalidStream {
                            field: "complete",
                            position,
                        });
                    }
                    if sequence != expected_sequence {
                        return Err(CliParityError::InvalidStream {
                            field: "sequence",
                            position,
                        });
                    }
                    expected_sequence =
                        expected_sequence
                            .checked_add(1)
                            .ok_or(CliParityError::InvalidStream {
                                field: "sequence",
                                position,
                            })?;
                    total_bytes =
                        total_bytes
                            .checked_add(bytes)
                            .ok_or(CliParityError::InvalidStream {
                                field: "bytes",
                                position,
                            })?;
                }
                CliStreamEvent::Complete {
                    sequence,
                    items,
                    bytes,
                    ..
                } => {
                    if position != last {
                        return Err(CliParityError::InvalidStream {
                            field: "complete",
                            position,
                        });
                    }
                    if sequence != expected_sequence {
                        return Err(CliParityError::InvalidStream {
                            field: "complete.sequence",
                            position,
                        });
                    }
                    if items
                        != u64::try_from(last).map_err(|_| CliParityError::InvalidStream {
                            field: "complete.items",
                            position,
                        })?
                    {
                        return Err(CliParityError::InvalidStream {
                            field: "complete.items",
                            position,
                        });
                    }
                    if bytes != total_bytes {
                        return Err(CliParityError::InvalidStream {
                            field: "complete.bytes",
                            position,
                        });
                    }
                }
            }
        }
        if !matches!(
            events.get(last).copied(),
            Some(CliStreamEvent::Complete { .. })
        ) {
            return Err(CliParityError::InvalidStream {
                field: "complete",
                position: last,
            });
        }
        Ok(Self { events })
    }

    /// Immutable events in wire order.
    pub fn events(&self) -> &[CliStreamEvent] {
        &self.events
    }
}

/// Input validation failure for the CLI parity projection.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CliParityError {
    /// A command or feature identifier contains an invalid byte.
    InvalidName {
        /// Input field.
        field: &'static str,
        /// Exact byte position.
        position: usize,
    },
    /// The same verb was declared twice.
    DuplicateVerb {
        /// Index of the duplicate declaration.
        position: usize,
    },
    /// The inventory exceeds its deterministic bound.
    TooManyVerbs {
        /// First refused index.
        position: usize,
    },
    /// No such verb exists in the closed inventory.
    UnknownVerb {
        /// Inventory position when known; zero for an absent name.
        position: usize,
    },
    /// The verb exists only under an inactive feature.
    InactiveVerb {
        /// Inventory position of the inactive declaration.
        position: usize,
    },
    /// The supplied payload is not the verb's declared shape.
    ShapeMismatch {
        /// Inventory position of the verb.
        position: usize,
    },
    /// A stream invariant failed at an exact event index.
    InvalidStream {
        /// Stream field.
        field: &'static str,
        /// Exact event index or bound.
        position: usize,
    },
    /// Rendered output exceeded the deterministic byte bound.
    OutputTooLarge {
        /// Exact output bound.
        position: usize,
    },
}

impl CliParityError {
    /// Stable machine-readable validation code.
    pub const fn code(self) -> &'static str {
        match self {
            Self::InvalidName { .. } => "ERR_CLI_PARITY_NAME",
            Self::DuplicateVerb { .. } => "ERR_CLI_PARITY_DUPLICATE_VERB",
            Self::TooManyVerbs { .. } => "ERR_CLI_PARITY_TOO_MANY_VERBS",
            Self::UnknownVerb { .. } => "ERR_CLI_PARITY_UNKNOWN_VERB",
            Self::InactiveVerb { .. } => "ERR_CLI_PARITY_INACTIVE_VERB",
            Self::ShapeMismatch { .. } => "ERR_CLI_PARITY_SHAPE",
            Self::InvalidStream { .. } => "ERR_CLI_PARITY_STREAM",
            Self::OutputTooLarge { .. } => "ERR_CLI_PARITY_OUTPUT_SIZE",
        }
    }
}

impl fmt::Display for CliParityError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match *self {
            Self::InvalidName { field, position } => {
                write!(f, "{} in {field} at byte {position}", self.code())
            }
            Self::InvalidStream { field, position } => {
                write!(f, "{} in {field} at event {position}", self.code())
            }
            Self::DuplicateVerb { position }
            | Self::TooManyVerbs { position }
            | Self::UnknownVerb { position }
            | Self::InactiveVerb { position }
            | Self::ShapeMismatch { position }
            | Self::OutputTooLarge { position } => {
                write!(f, "{} at position {position}", self.code())
            }
        }
    }
}

impl std::error::Error for CliParityError {}

#[derive(Debug, Clone, PartialEq, Eq)]
enum Json {
    Null,
    Bool(bool),
    Number(u64),
    String(String),
    Array(Vec<Json>),
    Object(Vec<(&'static str, Json)>),
}

impl Json {
    fn string(value: &str) -> Self {
        Self::String(value.to_owned())
    }

    fn object<const N: usize>(fields: [(&'static str, Json); N]) -> Self {
        Self::Object(Vec::from(fields))
    }

    fn render(&self, out: &mut Vec<u8>) {
        match self {
            Self::Null => out.extend_from_slice(b"null"),
            Self::Bool(value) => out.extend_from_slice(if *value { b"true" } else { b"false" }),
            Self::Number(value) => out.extend_from_slice(value.to_string().as_bytes()),
            Self::String(value) => push_json_string(out, value),
            Self::Array(values) => {
                out.push(b'[');
                for (index, value) in values.iter().enumerate() {
                    if index != 0 {
                        out.push(b',');
                    }
                    value.render(out);
                }
                out.push(b']');
            }
            Self::Object(fields) => {
                out.push(b'{');
                for (index, (key, value)) in fields.iter().enumerate() {
                    if index != 0 {
                        out.push(b',');
                    }
                    push_json_string(out, key);
                    out.push(b':');
                    value.render(out);
                }
                out.push(b'}');
            }
        }
    }
}

const fn hash_algorithm_name(
    algorithm: pqvcs_server_foundation::rec_codec::HashAlg,
) -> &'static str {
    match algorithm {
        pqvcs_server_foundation::rec_codec::HashAlg::Sha384 => "sha384",
        pqvcs_server_foundation::rec_codec::HashAlg::Sha512 => "sha512",
    }
}

fn push_json_string(out: &mut Vec<u8>, value: &str) {
    out.push(b'"');
    for byte in value.as_bytes() {
        match *byte {
            b'"' => out.extend_from_slice(b"\\\""),
            b'\\' => out.extend_from_slice(b"\\\\"),
            0x00..=0x1f => {
                const HEX: &[u8; 16] = b"0123456789abcdef";
                out.extend_from_slice(b"\\u00");
                out.push(HEX.get(usize::from(byte >> 4)).copied().unwrap_or(b'0'));
                out.push(HEX.get(usize::from(byte & 0x0f)).copied().unwrap_or(b'0'));
            }
            other => out.push(other),
        }
    }
    out.push(b'"');
}

fn check_rendered(out: String) -> Result<String, CliParityError> {
    if out.len() > MAX_RENDERED_OUTPUT_BYTES {
        Err(CliParityError::OutputTooLarge {
            position: MAX_RENDERED_OUTPUT_BYTES,
        })
    } else {
        Ok(out)
    }
}

fn render_envelope(
    command: &str,
    ok: bool,
    data: Json,
    error: Option<Json>,
) -> Result<String, CliParityError> {
    let mut root = vec![
        ("schema", Json::string(CLI_JSON_SCHEMA)),
        ("command", Json::string(command)),
        ("ok", Json::Bool(ok)),
    ];
    if ok {
        root.push(("data", data));
    } else if let Some(error) = error {
        root.push(("error", error));
    }
    let mut bytes = Vec::new();
    Json::Object(root).render(&mut bytes);
    bytes.push(b'\n');
    let out = String::from_utf8_lossy(&bytes).into_owned();
    check_rendered(out)
}

fn error_kind(exit_code: u8) -> &'static str {
    match exit_code {
        CLI_EXIT_USAGE => "usage",
        CLI_EXIT_CONFLICT => "conflict",
        CLI_EXIT_HELD_QUARANTINE => "held",
        CLI_EXIT_AUTH => "auth",
        CLI_EXIT_TRANSIENT => "transient",
        CLI_EXIT_UNVERIFIED => "unverified",
        CLI_EXIT_SECRET => "secret-detected",
        CLI_EXIT_SUCCESS => "success",
        _ => "failure",
    }
}

fn error_object(result: &CliResult) -> Json {
    let code = result.code().unwrap_or("ERR_OPERATION_INCOMPLETE");
    Json::object([
        ("kind", Json::string(error_kind(result.exit_code()))),
        ("code", Json::string(code)),
        ("message", Json::string(code)),
        ("exit_code", Json::Number(u64::from(result.exit_code()))),
        ("status", status_json(result)),
        ("next_action", next_action_json(result.next_action())),
        ("verified_prefix", verified_prefix_json(result)),
    ])
}

fn result_data(result: &CliResult) -> Json {
    Json::object([
        ("shape", Json::string("result")),
        ("exit_code", Json::Number(u64::from(result.exit_code()))),
        ("status", status_json(result)),
        (
            "code",
            match result.code() {
                Some(code) => Json::string(code),
                None => Json::Null,
            },
        ),
        ("next_action", next_action_json(result.next_action())),
        ("verified_prefix", verified_prefix_json(result)),
    ])
}

fn status_json(result: &CliResult) -> Json {
    result
        .status()
        .map(|status| Json::string(status.as_str()))
        .unwrap_or(Json::Null)
}

fn opaque_json(next: OpaqueNext) -> Json {
    Json::String(next.hex())
}

fn next_action_json(action: &CliNextAction) -> Json {
    match action {
        CliNextAction::None => Json::object([("kind", Json::string("none"))]),
        CliNextAction::PollStatus { next, status_link } => Json::object([
            ("kind", Json::string("poll_status")),
            ("next", opaque_json(*next)),
            ("status_link", Json::String(hex_lower(status_link))),
        ]),
        CliNextAction::ReprepareOnActualHead {
            without_new_client_signature,
        } => Json::object([
            ("kind", Json::string("reprepare_on_actual_head")),
            (
                "without_new_client_signature",
                Json::Bool(*without_new_client_signature),
            ),
        ]),
        CliNextAction::RetryExactIntent { retry_after_ms } => Json::object([
            ("kind", Json::string("retry_exact_intent")),
            (
                "retry_after_ms",
                Json::Number(u64::from(retry_after_ms.milliseconds())),
            ),
        ]),
        CliNextAction::ShowPinnedPrefix => {
            Json::object([("kind", Json::string("show_pinned_prefix"))])
        }
        CliNextAction::Stop => Json::object([("kind", Json::string("stop"))]),
    }
}

fn verified_prefix_json(result: &CliResult) -> Json {
    let Some(prefix) = result.verified_prefix() else {
        return Json::Null;
    };
    Json::object([
        ("domain", Json::String(hex_lower(&prefix.domain))),
        ("repo_log", Json::String(hex_lower(&prefix.repo_log))),
        ("publication_size", Json::Number(prefix.publication_size)),
        (
            "publication_root",
            Json::String(hex_lower(&prefix.publication_root)),
        ),
        ("note_digest", Json::String(hex_lower(&prefix.note_digest))),
        ("cut_size", Json::Number(prefix.cut_size)),
        (
            "cut_root",
            Json::object([
                (
                    "algorithm",
                    Json::string(hash_algorithm_name(prefix.cut_root.alg)),
                ),
                ("digest", Json::String(hex_lower(&prefix.cut_root.digest))),
            ]),
        ),
    ])
}

fn stream_data(stream: &CliStream) -> Json {
    let events = stream
        .events()
        .iter()
        .map(|event| match *event {
            CliStreamEvent::Item {
                sequence,
                bytes,
                digest,
            } => Json::object([
                ("kind", Json::string("item")),
                ("sequence", Json::Number(sequence)),
                ("bytes", Json::Number(bytes)),
                ("digest", Json::String(hex_lower(&digest))),
            ]),
            CliStreamEvent::Complete {
                sequence,
                items,
                bytes,
                digest,
            } => Json::object([
                ("kind", Json::string("complete")),
                ("sequence", Json::Number(sequence)),
                ("items", Json::Number(items)),
                ("bytes", Json::Number(bytes)),
                ("digest", Json::String(hex_lower(&digest))),
            ]),
        })
        .collect();
    Json::object([
        ("shape", Json::string("stream")),
        ("events", Json::Array(events)),
    ])
}

fn push_next_action_text(out: &mut String, action: &CliNextAction) {
    match action {
        CliNextAction::None => out.push_str("next_action: none\n"),
        CliNextAction::PollStatus { next, status_link } => {
            out.push_str("next_action: poll_status\nnext: ");
            out.push_str(&next.hex());
            out.push_str("\nstatus_link: ");
            out.push_str(&hex_lower(status_link));
            out.push('\n');
        }
        CliNextAction::ReprepareOnActualHead {
            without_new_client_signature,
        } => {
            out.push_str("next_action: reprepare_on_actual_head\nwithout_new_client_signature: ");
            out.push_str(if *without_new_client_signature {
                "true"
            } else {
                "false"
            });
            out.push('\n');
        }
        CliNextAction::RetryExactIntent { retry_after_ms } => {
            out.push_str("next_action: retry_exact_intent\nretry_after_ms: ");
            out.push_str(&retry_after_ms.milliseconds().to_string());
            out.push('\n');
        }
        CliNextAction::ShowPinnedPrefix => out.push_str("next_action: show_pinned_prefix\n"),
        CliNextAction::Stop => out.push_str("next_action: stop\n"),
    }
}

fn push_verified_prefix_text(
    out: &mut String,
    prefix: &crate::delivery_predicate::VerifiedFinalityCursor,
) {
    out.push_str("verified_prefix.domain: ");
    out.push_str(&hex_lower(&prefix.domain));
    out.push_str("\nverified_prefix.repo_log: ");
    out.push_str(&hex_lower(&prefix.repo_log));
    out.push_str("\nverified_prefix.publication_size: ");
    out.push_str(&prefix.publication_size.to_string());
    out.push_str("\nverified_prefix.publication_root: ");
    out.push_str(&hex_lower(&prefix.publication_root));
    out.push_str("\nverified_prefix.note_digest: ");
    out.push_str(&hex_lower(&prefix.note_digest));
    out.push_str("\nverified_prefix.cut_size: ");
    out.push_str(&prefix.cut_size.to_string());
    out.push_str("\nverified_prefix.cut_root: ");
    out.push_str(hash_algorithm_name(prefix.cut_root.alg));
    out.push(':');
    out.push_str(&hex_lower(&prefix.cut_root.digest));
    out.push('\n');
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::status_mapping::{
        cli_result_for_land_next_action, BoundedRetryAfter, CLI_EXIT_CONFLICT, CLI_EXIT_SUCCESS,
        CLI_EXIT_TRANSIENT,
    };
    use pqvcs_server_hosted_types::LandNextAction;

    fn inventory() -> CliVerbInventory {
        CliVerbInventory::new(vec![
            CliVerbSpec::new("land", "client-land", true, CliPayloadShape::Result).unwrap(),
            CliVerbSpec::new("sync", "client-sync", true, CliPayloadShape::Stream).unwrap(),
            CliVerbSpec::new(
                "export proofs",
                "proof-export",
                false,
                CliPayloadShape::Stream,
            )
            .unwrap(),
        ])
        .unwrap()
    }

    #[test]
    fn inactive_feature_is_not_advertised_or_rendered() {
        let inventory = inventory();
        let json = inventory.advertised_json().unwrap();
        assert!(json.contains("\"name\":\"land\""));
        assert!(json.contains("\"name\":\"sync\""));
        assert!(!json.contains("export proofs"));
        assert!(!json.contains("proof-export"));
        assert!(!json.contains("disabled"));
        assert_eq!(
            inventory.render_json(
                "export proofs",
                CliOutputPayload::Stream(
                    &CliStream::new(vec![CliStreamEvent::Complete {
                        sequence: 0,
                        items: 0,
                        bytes: 0,
                        digest: [0; 48],
                    }])
                    .unwrap(),
                ),
            ),
            Err(CliParityError::InactiveVerb { position: 2 })
        );
    }

    #[test]
    fn land_retry_result_json_is_exact_single_result_envelope() {
        let retry = BoundedRetryAfter::new(250).unwrap();
        let result =
            cli_result_for_land_next_action(LandNextAction::RetryExactIntent, Some(retry)).unwrap();
        let rendered = inventory()
            .render_json("land", CliOutputPayload::Result(&result))
            .unwrap();
        assert_eq!(
            rendered,
            concat!(
                "{\"schema\":\"ordinality.cli.v1\",\"command\":\"land\",\"ok\":false,",
                "\"error\":{\"kind\":\"transient\",\"code\":\"ERR_CLIENT_RETRY_EXACT_INTENT\",",
                "\"message\":\"ERR_CLIENT_RETRY_EXACT_INTENT\",\"exit_code\":6,",
                "\"status\":null,\"next_action\":{\"kind\":\"retry_exact_intent\",",
                "\"retry_after_ms\":250},\"verified_prefix\":null}}\n"
            )
        );
        assert_eq!(
            rendered
                .as_bytes()
                .iter()
                .filter(|byte| **byte == b'\n')
                .count(),
            1
        );
        assert!(!rendered.as_bytes().contains(&0x1b));
    }

    #[test]
    fn land_success_text_and_json_have_same_stable_facts() {
        let result = cli_result_for_land_next_action(LandNextAction::Complete, None).unwrap();
        assert_eq!(result.exit_code(), CLI_EXIT_SUCCESS);
        let json = inventory()
            .render_json("land", CliOutputPayload::Result(&result))
            .unwrap();
        let text = inventory()
            .render_text("land", CliOutputPayload::Result(&result))
            .unwrap();
        assert!(json.contains("\"exit_code\":0"));
        assert!(json.contains("\"kind\":\"none\""));
        assert!(text.contains("exit_code: 0\n"));
        assert!(text.contains("next_action: none\n"));
        assert!(!json.as_bytes().contains(&0x1b));
        assert!(!text.as_bytes().contains(&0x1b));
    }

    #[test]
    fn reprepare_preserves_no_new_signature_fact() {
        let result = cli_result_for_land_next_action(
            LandNextAction::ReprepareOnActualHead {
                without_new_client_signature: true,
            },
            None,
        )
        .unwrap();
        assert_eq!(result.exit_code(), CLI_EXIT_CONFLICT);
        assert!(matches!(
            result.next_action(),
            CliNextAction::ReprepareOnActualHead {
                without_new_client_signature: true
            }
        ));
        assert_eq!(
            cli_result_for_land_next_action(
                LandNextAction::ReprepareOnActualHead {
                    without_new_client_signature: false,
                },
                None,
            ),
            Err(crate::status_mapping::StatusMappingError::InvalidInput(
                "withoutNewClientSignature"
            ))
        );
    }

    #[test]
    fn stream_requires_exact_terminal_accounting() {
        let digest = [7; 48];
        let stream = CliStream::new(vec![
            CliStreamEvent::Item {
                sequence: 0,
                bytes: 3,
                digest,
            },
            CliStreamEvent::Item {
                sequence: 1,
                bytes: 4,
                digest,
            },
            CliStreamEvent::Complete {
                sequence: 2,
                items: 2,
                bytes: 7,
                digest,
            },
        ])
        .unwrap();
        let rendered = inventory()
            .render_json("sync", CliOutputPayload::Stream(&stream))
            .unwrap();
        assert!(rendered.contains("\"shape\":\"stream\""));
        assert!(rendered.contains("\"kind\":\"complete\""));
        assert!(!rendered.contains("promise"));
        assert!(!rendered.contains("secret"));
        assert!(!rendered.contains("key"));
        assert_eq!(
            CliStream::new(vec![CliStreamEvent::Complete {
                sequence: 0,
                items: 1,
                bytes: 0,
                digest,
            }]),
            Err(CliParityError::InvalidStream {
                field: "complete.items",
                position: 0,
            })
        );
    }

    #[test]
    fn malformed_and_mismatched_verbs_fail_at_exact_positions() {
        assert_eq!(
            CliVerbSpec::new("Land", "client-land", true, CliPayloadShape::Result),
            Err(CliParityError::InvalidName {
                field: "command",
                position: 0,
            })
        );
        let result =
            cli_result_for_land_next_action(LandNextAction::StopRetryExhausted, None).unwrap();
        assert_eq!(result.exit_code(), CLI_EXIT_TRANSIENT);
        assert_eq!(
            inventory().render_json("sync", CliOutputPayload::Result(&result)),
            Err(CliParityError::ShapeMismatch { position: 1 })
        );
        assert_eq!(
            inventory().render_json("missing", CliOutputPayload::Result(&result)),
            Err(CliParityError::UnknownVerb { position: 0 })
        );
    }
}
