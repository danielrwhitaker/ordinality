//! Local-only shelf manifest storage under `.ord/shelves/<name>.json`.
//!
//! Follows the M9 local-file rules (`docs/m9/design.md` §5):
//! - Schema identifier `pqvcs/shelf/v1`; unknown versions are refused, never guessed.
//! - Canonical JSON (minified, sorted keys, UTF-8, trailing LF), bounded at 64 KiB.
//! - Atomic writes via sibling temporary file + `sync_all` + `rename` + directory flush.
//! - Damaged or unknown-version files under `.ord/shelves/` return a clear error
//!   including the file path rather than silently dropping shelves.

mod json_parse;

use std::fs;
use std::io;
use std::path::{Path, PathBuf};

use pqvcs_kernel::atomic_rename::{atomic_publish_file, AtomicPublishOptions};
use pqvcs_kernel::hash::ObjectId;

use self::json_parse::{parse_json, JsonValue};
use crate::display::escape;
use crate::error::CliError;
use crate::helpers::read_bounded;
use crate::json::{JsonObject, JsonSink, JsonWriter};
use crate::repo::{flush_dir, Repo};

/// Schema identifier recorded in every shelf manifest.
pub const SHELF_SCHEMA: &str = "pqvcs/shelf/v1";

/// Subdirectory under `.ord/` holding local shelf manifests.
pub const SHELVES_DIR: &str = "shelves";

/// Maximum shelf manifest size read (64 KiB, per M9 local-file rules).
pub const MAX_SHELF_MANIFEST_LEN: u64 = 64 * 1024;

/// Maximum length of a shelf name in bytes.
const MAX_SHELF_NAME_LEN: usize = 128;

/// Prefix for atomic-write temporary files inside `.ord/shelves/`.
const TEMP_PREFIX: &str = ".tmp-";

/// Windows reserved device names (case-insensitive, with or without extension).
const WINDOWS_RESERVED_NAMES: &[&str] = &[
    "CON", "PRN", "AUX", "NUL", "COM1", "COM2", "COM3", "COM4", "COM5", "COM6", "COM7", "COM8",
    "COM9", "LPT1", "LPT2", "LPT3", "LPT4", "LPT5", "LPT6", "LPT7", "LPT8", "LPT9",
];

/// One local shelf manifest stored at `.ord/shelves/<name>.json`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ShelfManifest {
    /// Validated shelf name (matches `<name>.json`).
    pub name: String,
    /// Optional human-readable description.
    pub message: Option<String>,
    /// Creation timestamp in Unix milliseconds.
    pub created_at: u64,
    /// Tree of the base revision (`@-`, or empty tree) when the shelf was pushed.
    pub base_tree: ObjectId,
    /// Tree capturing the shelved changes relative to `base_tree`.
    pub shelf_tree: ObjectId,
    /// Optional repository-relative path filter used when creating the shelf.
    pub paths: Option<Vec<String>>,
}

impl ShelfManifest {
    /// Renders this manifest as a canonical JSON object (minified, strictly
    /// sorted keys, UTF-8, single trailing LF).
    pub fn encode(&self) -> String {
        let mut w = JsonWriter::with_capacity(256);
        w.object(|obj| self.write_json(obj));
        w.newline();
        w.into_string()
    }

    /// Streams this manifest as JSON object fields in strictly sorted
    /// lexicographical key order.
    pub fn write_json<S: JsonSink>(&self, obj: &mut JsonObject<'_, S>) {
        // Keys in exact lexicographical order:
        // base_tree < created_at < message < name < paths < schema < shelf_tree
        obj.field_str("base_tree", &self.base_tree.render());
        obj.field_u64("created_at", self.created_at);
        if let Some(message) = &self.message {
            obj.field_str("message", message);
        }
        obj.field_str("name", &self.name);
        if let Some(paths) = &self.paths {
            obj.field_array("paths", |arr| {
                for path in paths {
                    arr.str(path);
                }
            });
        }
        obj.field_str("schema", SHELF_SCHEMA);
        obj.field_str("shelf_tree", &self.shelf_tree.render());
    }

    /// Strictly parses and validates a shelf manifest from raw file bytes.
    ///
    /// Every error message includes the escaped `path` so damaged or
    /// unknown-version files are immediately actionable.
    pub fn decode(
        bytes: &[u8],
        path: &Path,
        expected_name: Option<&str>,
    ) -> Result<Self, CliError> {
        let shown = escape(path.as_os_str().as_encoded_bytes());
        let text = std::str::from_utf8(bytes)
            .map_err(|_| CliError::Shelve(format!("shelf manifest {shown} is not valid UTF-8")))?;
        let root = parse_json(text).map_err(|reason| {
            CliError::Shelve(format!("damaged shelf manifest {shown}: {reason}"))
        })?;
        let obj = root.as_object().ok_or_else(|| {
            CliError::Shelve(format!(
                "damaged shelf manifest {shown}: expected JSON object"
            ))
        })?;

        for key in obj.keys() {
            if !matches!(
                key.as_str(),
                "schema" | "name" | "message" | "created_at" | "base_tree" | "shelf_tree" | "paths"
            ) {
                return Err(CliError::Shelve(format!(
                    "damaged shelf manifest {shown}: unknown field '{}'",
                    escape(key.as_bytes())
                )));
            }
        }

        let schema = obj
            .get("schema")
            .and_then(JsonValue::as_str)
            .ok_or_else(|| {
                CliError::Shelve(format!(
                    "damaged shelf manifest {shown}: missing string field 'schema'"
                ))
            })?;
        if schema != SHELF_SCHEMA {
            return Err(CliError::Shelve(format!(
                "unsupported shelf manifest schema '{}' in {shown} (expected '{SHELF_SCHEMA}')",
                escape(schema.as_bytes())
            )));
        }

        let name = obj
            .get("name")
            .and_then(JsonValue::as_str)
            .ok_or_else(|| {
                CliError::Shelve(format!(
                    "damaged shelf manifest {shown}: missing string field 'name'"
                ))
            })?
            .to_owned();
        validate_shelf_name(&name).map_err(|_| {
            CliError::Shelve(format!(
                "damaged shelf manifest {shown}: invalid shelf name '{}'",
                escape(name.as_bytes())
            ))
        })?;
        if let Some(expected) = expected_name
            && name != expected
        {
            return Err(CliError::Shelve(format!(
                "damaged shelf manifest {shown}: manifest name '{}' does not match file name '{}'",
                escape(name.as_bytes()),
                escape(expected.as_bytes()),
            )));
        }

        let message = match obj.get("message") {
            None | Some(JsonValue::Null) => None,
            Some(JsonValue::String(s)) => Some(s.clone()),
            Some(_) => {
                return Err(CliError::Shelve(format!(
                    "damaged shelf manifest {shown}: field 'message' must be a string"
                )));
            }
        };

        let created_at = obj
            .get("created_at")
            .and_then(JsonValue::as_u64)
            .ok_or_else(|| {
                CliError::Shelve(format!(
                    "damaged shelf manifest {shown}: missing non-negative integer field 'created_at'"
                ))
            })?;

        let base_tree_str = obj
            .get("base_tree")
            .and_then(JsonValue::as_str)
            .ok_or_else(|| {
                CliError::Shelve(format!(
                    "damaged shelf manifest {shown}: missing string field 'base_tree'"
                ))
            })?;
        let base_tree = ObjectId::parse(base_tree_str).map_err(|_| {
            CliError::Shelve(format!(
                "damaged shelf manifest {shown}: invalid object id in 'base_tree'"
            ))
        })?;

        let shelf_tree_str = obj
            .get("shelf_tree")
            .and_then(JsonValue::as_str)
            .ok_or_else(|| {
                CliError::Shelve(format!(
                    "damaged shelf manifest {shown}: missing string field 'shelf_tree'"
                ))
            })?;
        let shelf_tree = ObjectId::parse(shelf_tree_str).map_err(|_| {
            CliError::Shelve(format!(
                "damaged shelf manifest {shown}: invalid object id in 'shelf_tree'"
            ))
        })?;

        let paths = match obj.get("paths") {
            None | Some(JsonValue::Null) => None,
            Some(val) => {
                let items = val.as_array().ok_or_else(|| {
                    CliError::Shelve(format!(
                        "damaged shelf manifest {shown}: field 'paths' must be an array of strings"
                    ))
                })?;
                let mut out = Vec::with_capacity(items.len());
                for item in items {
                    let s = item.as_str().ok_or_else(|| {
                        CliError::Shelve(format!(
                            "damaged shelf manifest {shown}: field 'paths' entries must be strings"
                        ))
                    })?;
                    out.push(s.to_owned());
                }
                Some(out)
            }
        };

        Ok(Self {
            name,
            message,
            created_at,
            base_tree,
            shelf_tree,
            paths,
        })
    }
}

/// Validates a shelf name so manifests always stay strictly inside
/// `.ord/shelves/` across POSIX and Windows filesystems.
pub fn validate_shelf_name(name: &str) -> Result<(), CliError> {
    let bytes = name.as_bytes();
    if bytes.is_empty() {
        return Err(CliError::Shelve("shelf name cannot be empty".to_owned()));
    }
    if bytes.len() > MAX_SHELF_NAME_LEN {
        return Err(CliError::Shelve(format!(
            "invalid shelf name '{}': exceeds {MAX_SHELF_NAME_LEN} bytes",
            escape(bytes)
        )));
    }
    if name.starts_with('-') || name.starts_with('.') || name.ends_with('.') || name.ends_with(' ')
    {
        return Err(CliError::Shelve(format!(
            "invalid shelf name '{}': must not start with '-' or '.', or end with '.' or space",
            escape(bytes)
        )));
    }
    if name.contains("..") || name.contains('/') || name.contains('\\') {
        return Err(CliError::Shelve(format!(
            "invalid shelf name '{}': must not contain path separators or '..'",
            escape(bytes)
        )));
    }
    if !bytes
        .iter()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
    {
        return Err(CliError::Shelve(format!(
            "invalid shelf name '{}': allowed characters are ASCII letters, digits, '-', '_', and '.'",
            escape(bytes)
        )));
    }
    let stem = name.split('.').next().unwrap_or(name);
    let upper = stem.to_ascii_uppercase();
    if WINDOWS_RESERVED_NAMES.contains(&upper.as_str()) {
        return Err(CliError::Shelve(format!(
            "invalid shelf name '{}': '{}' is a platform-reserved name",
            escape(bytes),
            stem
        )));
    }
    Ok(())
}

/// Returns the `.ord/shelves` directory path for `repo`.
pub fn shelves_dir(repo: &Repo) -> PathBuf {
    repo.dir().join(SHELVES_DIR)
}

/// Returns the `.ord/shelves/<name>.json` path for a validated shelf `name`.
pub fn shelf_path(repo: &Repo, name: &str) -> Result<PathBuf, CliError> {
    validate_shelf_name(name)?;
    Ok(shelves_dir(repo).join(format!("{name}.json")))
}

/// Loads one shelf manifest by `name`.
pub fn load_shelf(repo: &Repo, name: &str) -> Result<ShelfManifest, CliError> {
    let path = shelf_path(repo, name)?;
    let bytes = match read_bounded(&path, MAX_SHELF_MANIFEST_LEN) {
        Ok(bytes) => bytes,
        Err(e) if e.kind() == io::ErrorKind::NotFound => {
            return Err(CliError::Shelve(format!(
                "shelf '{}' does not exist",
                escape(name.as_bytes())
            )));
        }
        Err(e) if e.kind() == io::ErrorKind::InvalidData => {
            return Err(CliError::Shelve(format!(
                "shelf manifest {} exceeds maximum size ({MAX_SHELF_MANIFEST_LEN} bytes)",
                escape(path.as_os_str().as_encoded_bytes())
            )));
        }
        Err(source) => {
            return Err(CliError::Io { path, source });
        }
    };
    ShelfManifest::decode(&bytes, &path, Some(name))
}

/// Returns `true` if a shelf manifest already exists on disk for `name`.
pub fn shelf_exists(repo: &Repo, name: &str) -> Result<bool, CliError> {
    let path = shelf_path(repo, name)?;
    match fs::symlink_metadata(&path) {
        Ok(_) => Ok(true),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(false),
        Err(source) => Err(CliError::Io { path, source }),
    }
}

/// Atomically writes `manifest` to `.ord/shelves/<name>.json` using a sibling
/// temporary file, `sync_all`, `rename`, and parent directory flush.
pub fn write_shelf(repo: &Repo, manifest: &ShelfManifest) -> Result<PathBuf, CliError> {
    let target = shelf_path(repo, &manifest.name)?;
    let dir = shelves_dir(repo);
    fs::create_dir_all(&dir).map_err(|source| CliError::Io {
        path: dir.clone(),
        source,
    })?;

    let payload = manifest.encode();
    atomic_publish_file(
        &target,
        payload.as_bytes(),
        AtomicPublishOptions::default()
            .with_temp_prefix(".tmp")
            .with_sync_parent_dir(false),
    )
    .map_err(|err| CliError::io(err.path, err.source))?;
    flush_dir(&dir)?;
    Ok(target)
}

/// Deletes the shelf manifest for `name` and flushes `.ord/shelves/`.
pub fn delete_shelf(repo: &Repo, name: &str) -> Result<PathBuf, CliError> {
    let path = shelf_path(repo, name)?;
    match fs::remove_file(&path) {
        Ok(()) => {}
        Err(e) if e.kind() == io::ErrorKind::NotFound => {
            return Err(CliError::Shelve(format!(
                "shelf '{}' does not exist",
                escape(name.as_bytes())
            )));
        }
        Err(source) => return Err(CliError::Io { path, source }),
    }
    flush_dir(&shelves_dir(repo))?;
    Ok(path)
}

/// Loads all shelf manifests under `.ord/shelves/` in deterministic name order.
///
/// Temporary crash artifacts (`.tmp-*`) are skipped; any other damaged,
/// oversized, non-regular, non-`.json`, or unknown-version entry returns a
/// clear error naming the file path.
pub fn load_all_shelves(repo: &Repo) -> Result<Vec<ShelfManifest>, CliError> {
    let dir = shelves_dir(repo);
    let entries = match fs::read_dir(&dir) {
        Ok(entries) => entries,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(source) => return Err(CliError::Io { path: dir, source }),
    };

    let mut paths: Vec<PathBuf> = Vec::new();
    for entry in entries {
        let entry = entry.map_err(|source| CliError::Io {
            path: dir.clone(),
            source,
        })?;
        paths.push(entry.path());
    }
    paths.sort();

    let mut shelves = Vec::new();
    for path in paths {
        let file_name = path
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or_default();
        if file_name.starts_with(TEMP_PREFIX) {
            continue;
        }
        let shown = escape(path.as_os_str().as_encoded_bytes());
        let meta = fs::symlink_metadata(&path).map_err(|source| CliError::Io {
            path: path.clone(),
            source,
        })?;
        if !meta.file_type().is_file() {
            return Err(CliError::Shelve(format!(
                "unexpected non-file entry in shelves directory: {shown}"
            )));
        }
        let Some(stem) = file_name.strip_suffix(".json") else {
            return Err(CliError::Shelve(format!(
                "damaged shelf entry {shown}: expected a '<name>.json' manifest file"
            )));
        };
        let bytes = match read_bounded(&path, MAX_SHELF_MANIFEST_LEN) {
            Ok(bytes) => bytes,
            Err(e) if e.kind() == io::ErrorKind::InvalidData => {
                return Err(CliError::Shelve(format!(
                    "shelf manifest {shown} exceeds maximum size ({MAX_SHELF_MANIFEST_LEN} bytes)"
                )));
            }
            Err(source) => return Err(CliError::Io { path, source }),
        };
        shelves.push(ShelfManifest::decode(&bytes, &path, Some(stem))?);
    }

    shelves.sort_by(|a, b| a.name.cmp(&b.name));
    Ok(shelves)
}

/// Collects all `base_tree` and `shelf_tree` object IDs from every active shelf
/// manifest under `.ord/shelves/` so `ord gc` preserves their reachability.
pub fn collect_gc_roots(repo: &Repo) -> Result<Vec<ObjectId>, CliError> {
    let shelves = load_all_shelves(repo)?;
    let mut roots = Vec::with_capacity(shelves.len().saturating_mul(2));
    for shelf in shelves {
        roots.push(shelf.base_tree);
        roots.push(shelf.shelf_tree);
    }
    Ok(roots)
}
