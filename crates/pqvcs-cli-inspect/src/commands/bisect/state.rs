//! Local-only versioned session state persistence (`.ord/bisect-state.json`).
//!
//! State is written atomically via sibling temporary file, `sync_all`, rename,
//! and directory flush so crashes never leave a half-written state file.
//! Nothing in this module touches `.ord/oplog`, `.ord/objects`, or `.git/`.

use std::collections::{BTreeMap, HashSet};
use std::fs::{self, File};
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};

use pqvcs_kernel::hash::ObjectId;

use crate::error::CliError;
use crate::json::JsonWriter;
use crate::repo::{flush_dir, Repo};

/// State file name inside `.ord/`.
pub(crate) const STATE_FILE: &str = "bisect-state.json";

/// Schema version tag embedded in `.ord/bisect-state.json`.
pub(crate) const STATE_SCHEMA: &str = "pqvcs/bisect-state/v1";

/// Maximum size accepted when reading `.ord/bisect-state.json` (4 MiB).
const MAX_STATE_BYTES: u64 = 4 * 1024 * 1024;

/// Maximum JSON nesting depth accepted by the state parser.
const MAX_JSON_DEPTH: usize = 16;

/// Verdict recorded for one bisection step.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[doc(hidden)]
pub enum StepVerdict {
    /// Revision did not exhibit the regression.
    Good,
    /// Revision exhibited the regression.
    Bad,
    /// Revision could not be tested and was skipped.
    Skip,
}

impl StepVerdict {
    pub(crate) const fn as_str(self) -> &'static str {
        match self {
            Self::Good => "good",
            Self::Bad => "bad",
            Self::Skip => "skip",
        }
    }

    fn parse(s: &str) -> Option<Self> {
        match s {
            "good" => Some(Self::Good),
            "bad" => Some(Self::Bad),
            "skip" => Some(Self::Skip),
            _ => None,
        }
    }
}

/// One recorded user or automated step in a bisect session.
#[derive(Debug, Clone, PartialEq, Eq)]
#[doc(hidden)]
pub struct BisectStep {
    /// The revision that was marked.
    #[doc(hidden)]
    pub revision: ObjectId,
    /// The verdict assigned to that revision.
    #[doc(hidden)]
    pub verdict: StepVerdict,
    /// Optional command exit code when recorded by `ord bisect run`.
    #[doc(hidden)]
    pub exit_code: Option<i64>,
}

/// Local-only bisect session state persisted in `.ord/bisect-state.json`.
#[derive(Debug, Clone, PartialEq, Eq)]
#[doc(hidden)]
pub struct BisectState {
    /// Working-copy revision when `ord bisect start` ran.
    #[doc(hidden)]
    pub original_revision: ObjectId,
    /// Working-copy tree digest when `ord bisect start` ran.
    #[doc(hidden)]
    pub original_tree: ObjectId,
    /// Tree digest currently materialized in the working copy.
    #[doc(hidden)]
    pub checked_out_tree: ObjectId,
    /// Known-bad revision bounding the upper end of the search.
    #[doc(hidden)]
    pub bad: ObjectId,
    /// Known-good revisions whose ancestors are excluded from the search.
    #[doc(hidden)]
    pub good: Vec<ObjectId>,
    /// Revisions skipped during bisection.
    #[doc(hidden)]
    pub skipped: Vec<ObjectId>,
    /// Current candidate revision under test, or `None` once isolated/ambiguous.
    #[doc(hidden)]
    pub current: Option<ObjectId>,
    /// Isolated first bad revision, if found.
    #[doc(hidden)]
    pub culprit: Option<ObjectId>,
    /// Chronological step log.
    #[doc(hidden)]
    pub steps: Vec<BisectStep>,
}

impl BisectState {
    /// Returns the path to `.ord/bisect-state.json`.
    pub(crate) fn path(repo: &Repo) -> PathBuf {
        repo.dir().join(STATE_FILE)
    }

    /// Returns `true` when an active bisect state file exists in `repo`.
    pub(crate) fn exists(repo: &Repo) -> bool {
        Self::path(repo).exists()
    }

    /// Loads `.ord/bisect-state.json`, returning `Ok(None)` if no session is active.
    pub(crate) fn load(repo: &Repo) -> Result<Option<Self>, CliError> {
        let path = Self::path(repo);
        let file = match File::open(&path) {
            Ok(f) => f,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
            Err(source) => return Err(CliError::Io { path, source }),
        };
        let mut limited = file.take(MAX_STATE_BYTES.saturating_add(1));
        let mut bytes = Vec::new();
        limited
            .read_to_end(&mut bytes)
            .map_err(|source| CliError::Io {
                path: path.clone(),
                source,
            })?;
        if u64::try_from(bytes.len()).unwrap_or(u64::MAX) > MAX_STATE_BYTES {
            return Err(CliError::Bisect(
                "bisect state file exceeds maximum supported size; your working copy was kept unchanged; run 'ord bisect reset' or inspect .ord/bisect-state.json".to_owned(),
            ));
        }
        let text = std::str::from_utf8(&bytes).map_err(|_| {
            CliError::Bisect(
                "bisect state file is not valid UTF-8; your working copy was kept unchanged; inspect or remove .ord/bisect-state.json".to_owned(),
            )
        })?;
        Self::from_json_str(text).map(Some)
    }

    /// Atomically writes `.ord/bisect-state.json`.
    pub(crate) fn save(&self, repo: &Repo) -> Result<(), CliError> {
        let dir = repo.dir();
        let target = Self::path(repo);
        let encoded = self.to_json_string();
        let suffix = random_hex()?;
        let temp = dir.join(format!("{STATE_FILE}.tmp-{}-{suffix}", std::process::id()));
        let written = File::create_new(&temp)
            .and_then(|mut f| {
                f.write_all(encoded.as_bytes())?;
                f.sync_all()
            })
            .and_then(|()| pqvcs_kernel::atomic_rename::rename_with_retry(&temp, &target));
        if let Err(source) = written {
            let _ = fs::remove_file(&temp);
            return Err(CliError::Io {
                path: target,
                source,
            });
        }
        flush_dir(dir)
    }

    /// Removes `.ord/bisect-state.json` if present and flushes `.ord/`.
    pub(crate) fn remove(repo: &Repo) -> Result<(), CliError> {
        let path = Self::path(repo);
        match fs::remove_file(&path) {
            Ok(()) => {}
            Err(e) if e.kind() == io::ErrorKind::NotFound => {}
            Err(source) => return Err(CliError::Io { path, source }),
        }
        flush_dir(repo.dir())
    }

    /// Returns the good set as a set of revisions.
    pub(crate) fn good_set(&self) -> HashSet<ObjectId> {
        self.good.iter().cloned().collect()
    }

    /// Returns the skipped set as a set of revisions.
    pub(crate) fn skipped_set(&self) -> HashSet<ObjectId> {
        self.skipped.iter().cloned().collect()
    }

    /// Adds a revision to `good` if not already present, removing it from `skipped`.
    pub(crate) fn add_good(&mut self, rev: ObjectId) {
        self.skipped.retain(|id| id != &rev);
        if !self.good.contains(&rev) {
            self.good.push(rev);
        }
    }

    /// Adds a revision to `skipped` if not already present.
    pub(crate) fn add_skipped(&mut self, rev: ObjectId) {
        if !self.skipped.contains(&rev) {
            self.skipped.push(rev);
        }
    }

    /// Serializes this state as minified versioned JSON terminated by a newline.
    #[doc(hidden)]
    pub fn to_json_string(&self) -> String {
        let mut w = JsonWriter::with_capacity(512);
        w.object(|obj| {
            obj.field_str("schema", STATE_SCHEMA);
            obj.field_str("original_revision", &self.original_revision.render());
            obj.field_str("original_tree", &self.original_tree.render());
            obj.field_str("checked_out_tree", &self.checked_out_tree.render());
            obj.field_str("bad", &self.bad.render());
            obj.field_array("good", |arr| {
                for id in &self.good {
                    arr.str(&id.render());
                }
            });
            obj.field_array("skipped", |arr| {
                for id in &self.skipped {
                    arr.str(&id.render());
                }
            });
            let current = self.current.as_ref().map(ObjectId::render);
            obj.field_opt_str("current", current.as_deref());
            let culprit = self.culprit.as_ref().map(ObjectId::render);
            obj.field_opt_str("culprit", culprit.as_deref());
            obj.field_array("steps", |arr| {
                for step in &self.steps {
                    arr.object(|s| {
                        s.field_str("revision", &step.revision.render());
                        s.field_str("verdict", step.verdict.as_str());
                        match step.exit_code {
                            Some(code) => s.field_i64("exit_code", code),
                            None => s.field_null("exit_code"),
                        }
                    });
                }
            });
        });
        let mut out = w.into_string();
        out.push('\n');
        out
    }

    /// Parses and validates `.ord/bisect-state.json`.
    #[doc(hidden)]
    pub fn from_json_str(input: &str) -> Result<Self, CliError> {
        let value = parse_json(input).map_err(|msg| {
            CliError::Bisect(format!(
                "corrupt bisect state file: {msg}; your working copy was kept unchanged; inspect or remove .ord/bisect-state.json"
            ))
        })?;
        let obj = value.as_object().ok_or_else(|| {
            CliError::Bisect("corrupt bisect state file: expected top-level JSON object".to_owned())
        })?;

        let schema = require_str(obj, "schema")?;
        if schema != STATE_SCHEMA {
            return Err(CliError::Bisect(format!(
                "unsupported bisect state schema '{schema}' (expected '{STATE_SCHEMA}')"
            )));
        }

        let original_revision = require_object_id(obj, "original_revision")?;
        let original_tree = require_object_id(obj, "original_tree")?;
        let checked_out_tree = require_object_id(obj, "checked_out_tree")?;
        let bad = require_object_id(obj, "bad")?;
        let good = require_object_id_list(obj, "good")?;
        let skipped = require_object_id_list(obj, "skipped")?;
        let current = optional_object_id(obj, "current")?;
        let culprit = optional_object_id(obj, "culprit")?;
        let steps = require_steps(obj, "steps")?;

        Ok(Self {
            original_revision,
            original_tree,
            checked_out_tree,
            bad,
            good,
            skipped,
            current,
            culprit,
            steps,
        })
    }
}

fn random_hex() -> Result<String, CliError> {
    let mut bytes = [0u8; 8];
    pqvcs_cli_engine::commands::bisect::fill_random_bytes(&mut bytes).map_err(|source| {
        CliError::Io {
            path: Path::new(STATE_FILE).to_path_buf(),
            source,
        }
    })?;
    Ok(hex::encode(bytes))
}

fn require_str<'a>(obj: &'a BTreeMap<String, JsonVal>, key: &str) -> Result<&'a str, CliError> {
    obj.get(key)
        .and_then(JsonVal::as_str)
        .ok_or_else(|| CliError::Bisect(format!("corrupt bisect state: missing string '{key}'")))
}

fn require_object_id(obj: &BTreeMap<String, JsonVal>, key: &str) -> Result<ObjectId, CliError> {
    let raw = require_str(obj, key)?;
    ObjectId::parse(raw).map_err(|_| {
        CliError::Bisect(format!(
            "corrupt bisect state: invalid Object_ID in '{key}'"
        ))
    })
}

fn optional_object_id(
    obj: &BTreeMap<String, JsonVal>,
    key: &str,
) -> Result<Option<ObjectId>, CliError> {
    match obj.get(key) {
        None | Some(JsonVal::Null) => Ok(None),
        Some(JsonVal::Str(raw)) => ObjectId::parse(raw).map(Some).map_err(|_| {
            CliError::Bisect(format!(
                "corrupt bisect state: invalid Object_ID in '{key}'"
            ))
        }),
        Some(_) => Err(CliError::Bisect(format!(
            "corrupt bisect state: expected string or null for '{key}'"
        ))),
    }
}

fn require_object_id_list(
    obj: &BTreeMap<String, JsonVal>,
    key: &str,
) -> Result<Vec<ObjectId>, CliError> {
    let items = obj
        .get(key)
        .and_then(JsonVal::as_array)
        .ok_or_else(|| CliError::Bisect(format!("corrupt bisect state: missing array '{key}'")))?;
    let mut out = Vec::with_capacity(items.len());
    for item in items {
        let raw = item.as_str().ok_or_else(|| {
            CliError::Bisect(format!(
                "corrupt bisect state: non-string entry in array '{key}'"
            ))
        })?;
        let id = ObjectId::parse(raw).map_err(|_| {
            CliError::Bisect(format!(
                "corrupt bisect state: invalid Object_ID in array '{key}'"
            ))
        })?;
        out.push(id);
    }
    Ok(out)
}

fn require_steps(obj: &BTreeMap<String, JsonVal>, key: &str) -> Result<Vec<BisectStep>, CliError> {
    let items = obj
        .get(key)
        .and_then(JsonVal::as_array)
        .ok_or_else(|| CliError::Bisect(format!("corrupt bisect state: missing array '{key}'")))?;
    let mut out = Vec::with_capacity(items.len());
    for item in items {
        let map = item.as_object().ok_or_else(|| {
            CliError::Bisect("corrupt bisect state: step entry must be a JSON object".to_owned())
        })?;
        let revision = require_object_id(map, "revision")?;
        let verdict_str = require_str(map, "verdict")?;
        let verdict = StepVerdict::parse(verdict_str).ok_or_else(|| {
            CliError::Bisect(format!(
                "corrupt bisect state: unknown step verdict '{verdict_str}'"
            ))
        })?;
        let exit_code = match map.get("exit_code") {
            None | Some(JsonVal::Null) => None,
            Some(JsonVal::Int(n)) => Some(*n),
            Some(_) => {
                return Err(CliError::Bisect(
                    "corrupt bisect state: step exit_code must be integer or null".to_owned(),
                ))
            }
        };
        out.push(BisectStep {
            revision,
            verdict,
            exit_code,
        });
    }
    Ok(out)
}

// ---------------------------------------------------------------------------
// Minimal zero-dependency JSON parser for local bisect-state.json
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq)]
enum JsonVal {
    Null,
    Bool(bool),
    Int(i64),
    Str(String),
    Array(Vec<JsonVal>),
    Object(BTreeMap<String, JsonVal>),
}

impl JsonVal {
    fn as_str(&self) -> Option<&str> {
        match self {
            Self::Str(s) => Some(s.as_str()),
            _ => None,
        }
    }

    fn as_array(&self) -> Option<&[JsonVal]> {
        match self {
            Self::Array(items) => Some(items.as_slice()),
            _ => None,
        }
    }

    fn as_object(&self) -> Option<&BTreeMap<String, JsonVal>> {
        match self {
            Self::Object(map) => Some(map),
            _ => None,
        }
    }
}

struct JsonParser<'a> {
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> JsonParser<'a> {
    fn new(input: &'a str) -> Self {
        Self {
            bytes: input.as_bytes(),
            pos: 0,
        }
    }

    fn peek(&self) -> Option<u8> {
        self.bytes.get(self.pos).copied()
    }

    fn advance(&mut self) -> Option<u8> {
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

    fn expect_bytes(&mut self, expected: &[u8]) -> Result<(), String> {
        for &b in expected {
            if self.advance() != Some(b) {
                return Err("unexpected token".to_owned());
            }
        }
        Ok(())
    }

    fn parse_value(&mut self, depth: usize) -> Result<JsonVal, String> {
        if depth > MAX_JSON_DEPTH {
            return Err("JSON nesting depth exceeded".to_owned());
        }
        self.skip_ws();
        match self.peek() {
            Some(b'n') => {
                self.expect_bytes(b"null")?;
                Ok(JsonVal::Null)
            }
            Some(b't') => {
                self.expect_bytes(b"true")?;
                Ok(JsonVal::Bool(true))
            }
            Some(b'f') => {
                self.expect_bytes(b"false")?;
                Ok(JsonVal::Bool(false))
            }
            Some(b'"') => self.parse_string().map(JsonVal::Str),
            Some(b'[') => self.parse_array(depth.saturating_add(1)),
            Some(b'{') => self.parse_object(depth.saturating_add(1)),
            Some(b'-' | b'0'..=b'9') => self.parse_int().map(JsonVal::Int),
            _ => Err("unexpected character in JSON".to_owned()),
        }
    }

    fn parse_int(&mut self) -> Result<i64, String> {
        let start = self.pos;
        if self.peek() == Some(b'-') {
            self.pos = self.pos.saturating_add(1);
        }
        let digits_start = self.pos;
        while let Some(b'0'..=b'9') = self.peek() {
            self.pos = self.pos.saturating_add(1);
        }
        if self.pos == digits_start {
            return Err("invalid integer".to_owned());
        }
        let slice = self
            .bytes
            .get(start..self.pos)
            .ok_or_else(|| "invalid integer slice".to_owned())?;
        let text = std::str::from_utf8(slice).map_err(|_| "invalid UTF-8 integer".to_owned())?;
        text.parse::<i64>()
            .map_err(|_| "integer out of i64 range".to_owned())
    }

    fn parse_string(&mut self) -> Result<String, String> {
        if self.advance() != Some(b'"') {
            return Err("expected '\"'".to_owned());
        }
        let mut out = Vec::new();
        while let Some(b) = self.advance() {
            match b {
                b'"' => {
                    return String::from_utf8(out)
                        .map_err(|_| "invalid UTF-8 in JSON string".to_owned());
                }
                b'\\' => {
                    let esc = self
                        .advance()
                        .ok_or_else(|| "unterminated escape in JSON string".to_owned())?;
                    match esc {
                        b'"' => out.push(b'"'),
                        b'\\' => out.push(b'\\'),
                        b'/' => out.push(b'/'),
                        b'b' => out.push(0x08),
                        b'f' => out.push(0x0c),
                        b'n' => out.push(b'\n'),
                        b'r' => out.push(b'\r'),
                        b't' => out.push(b'\t'),
                        b'u' => {
                            let code = self.parse_hex4()?;
                            let ch = char::from_u32(u32::from(code))
                                .ok_or_else(|| "invalid unicode escape".to_owned())?;
                            let mut buf = [0u8; 4];
                            out.extend_from_slice(ch.encode_utf8(&mut buf).as_bytes());
                        }
                        _ => return Err("unsupported escape sequence".to_owned()),
                    }
                }
                0x00..=0x1f => return Err("unescaped control character in JSON string".to_owned()),
                other => out.push(other),
            }
        }
        Err("unterminated JSON string".to_owned())
    }

    fn parse_hex4(&mut self) -> Result<u16, String> {
        let mut val: u16 = 0;
        for _ in 0..4 {
            let b = self
                .advance()
                .ok_or_else(|| "truncated \\u escape".to_owned())?;
            let digit = match b {
                b'0'..=b'9' => u16::from(b.saturating_sub(b'0')),
                b'a'..=b'f' => u16::from(b.saturating_sub(b'a')).saturating_add(10),
                b'A'..=b'F' => u16::from(b.saturating_sub(b'A')).saturating_add(10),
                _ => return Err("invalid hex digit in \\u escape".to_owned()),
            };
            val = val.wrapping_shl(4) | digit;
        }
        Ok(val)
    }

    fn parse_array(&mut self, depth: usize) -> Result<JsonVal, String> {
        if self.advance() != Some(b'[') {
            return Err("expected '['".to_owned());
        }
        let mut items = Vec::new();
        self.skip_ws();
        if self.peek() == Some(b']') {
            self.pos = self.pos.saturating_add(1);
            return Ok(JsonVal::Array(items));
        }
        loop {
            items.push(self.parse_value(depth)?);
            self.skip_ws();
            match self.advance() {
                Some(b',') => continue,
                Some(b']') => return Ok(JsonVal::Array(items)),
                _ => return Err("expected ',' or ']' in array".to_owned()),
            }
        }
    }

    fn parse_object(&mut self, depth: usize) -> Result<JsonVal, String> {
        if self.advance() != Some(b'{') {
            return Err("expected '{'".to_owned());
        }
        let mut map = BTreeMap::new();
        self.skip_ws();
        if self.peek() == Some(b'}') {
            self.pos = self.pos.saturating_add(1);
            return Ok(JsonVal::Object(map));
        }
        loop {
            self.skip_ws();
            let key = self.parse_string()?;
            self.skip_ws();
            if self.advance() != Some(b':') {
                return Err("expected ':' in object".to_owned());
            }
            let val = self.parse_value(depth)?;
            map.insert(key, val);
            self.skip_ws();
            match self.advance() {
                Some(b',') => continue,
                Some(b'}') => return Ok(JsonVal::Object(map)),
                _ => return Err("expected ',' or '}' in object".to_owned()),
            }
        }
    }
}

fn parse_json(input: &str) -> Result<JsonVal, String> {
    let mut parser = JsonParser::new(input);
    let val = parser.parse_value(0)?;
    parser.skip_ws();
    if parser.peek().is_some() {
        return Err("trailing characters after JSON value".to_owned());
    }
    Ok(val)
}
