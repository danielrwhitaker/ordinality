//! Conflict files written by checkout (Requirement 9.10; design.md,
//! "Conflict files").
//!
//! A Tree_Entry of kind conflict points at a Conflict object with three
//! sides. Checkout writes one file for it:
//!
//! - **Text,** when every present side is a file or symlink whose content is
//!   valid UTF-8 without a zero byte: conflict markers holding the whole
//!   current side, the base side and the other side.
//! - **Binary,** otherwise: the current side's content, or no file at all
//!   when the current side is absent.
//!
//! The written content's Object_ID goes into WC_State, which is how Snapshot
//! tells an untouched conflict file from a resolved one (Requirement 8.10).

use pqvcs_kernel::chunk::read_file;
use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::history::{Conflict, ConflictSide, EntryKind, Tree};
use pqvcs_kernel::store::ObjectStore;
use pqvcs_kernel::KernelError;

use crate::error::CliError;

/// The line that opens the current side.
pub const CURRENT_MARKER: &[u8] = b"<<<<<<< current\n";
/// The line that opens the base side.
pub const BASE_MARKER: &[u8] = b"||||||| after agent run\n";
/// The line that opens the other side.
pub const OTHER_MARKER: &[u8] = b"=======\n";
/// The line that ends the conflict.
pub const END_MARKER: &[u8] = b">>>>>>> before agent run\n";

/// Whether `bytes` is a text file (valid UTF-8 without NUL bytes) that
/// contains any Ordinality conflict marker line.
pub fn contains_markers(bytes: &[u8]) -> bool {
    if bytes.contains(&0) {
        return false;
    }
    let Ok(text) = std::str::from_utf8(bytes) else {
        return false;
    };
    const MARKERS: [&[u8]; 4] = [CURRENT_MARKER, BASE_MARKER, OTHER_MARKER, END_MARKER];
    text.lines().any(|line| {
        let line_bytes = line.as_bytes();
        MARKERS.iter().any(|marker| {
            let trimmed = marker.strip_suffix(b"\n").unwrap_or(marker);
            line_bytes == trimmed
        })
    })
}

/// One side's content as far as a conflict file cares.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Side {
    /// The path is absent on this side.
    Absent,
    /// A file, executable file or symlink with these bytes (a symlink's
    /// bytes are its target).
    Bytes(Vec<u8>),
    /// A directory: present, but with no file content to show.
    Opaque,
}

impl Side {
    /// Reads a Conflict side's content from the Object_Store.
    pub fn load(store: &dyn ObjectStore, side: &ConflictSide) -> Result<Self, CliError> {
        match (side.kind, &side.target) {
            (Some(EntryKind::File | EntryKind::Executable | EntryKind::Symlink), Some(target)) => {
                Ok(Self::Bytes(read_file(store, target)?))
            }
            (Some(_), Some(_)) => Ok(Self::Opaque),
            _ => Ok(Self::Absent),
        }
    }

    /// Whether this side can go between text markers: absent, or bytes that
    /// are valid UTF-8 without a zero byte.
    fn is_text(&self) -> bool {
        match self {
            Self::Absent => true,
            Self::Bytes(b) => !b.contains(&0) && std::str::from_utf8(b).is_ok(),
            Self::Opaque => false,
        }
    }
}

/// The content of the conflict file for these sides, or `None` when no file
/// is written (a binary conflict whose current side is absent or a
/// directory).
///
/// Each side's bytes are followed by a line feed when they don't already
/// end in one, so every marker starts a line.
pub fn render_sides(current: &Side, base: &Side, other: &Side) -> Option<Vec<u8>> {
    if !(current.is_text() && base.is_text() && other.is_text()) {
        return match current {
            Side::Bytes(b) => Some(b.clone()),
            Side::Absent | Side::Opaque => None,
        };
    }
    let mut out = Vec::new();
    for (marker, side) in [
        (CURRENT_MARKER, current),
        (BASE_MARKER, base),
        (OTHER_MARKER, other),
    ] {
        out.extend_from_slice(marker);
        if let Side::Bytes(b) = side {
            out.extend_from_slice(b);
            if !b.is_empty() && !b.ends_with(b"\n") {
                out.push(b'\n');
            }
        }
    }
    out.extend_from_slice(END_MARKER);
    Some(out)
}

/// The content of the conflict file for `conflict`, reading its sides from
/// `store` (Requirement 9.10). `None` when no file is written.
pub fn render(store: &dyn ObjectStore, conflict: &Conflict) -> Result<Option<Vec<u8>>, CliError> {
    let current = Side::load(store, &conflict.current)?;
    let base = Side::load(store, &conflict.base)?;
    let other = Side::load(store, &conflict.other)?;
    Ok(render_sides(&current, &base, &other))
}

/// High-level classification of a [`Conflict`] for inspection and user guidance.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ConflictKind {
    /// Every present side is a UTF-8 file or symlink without NUL bytes;
    /// checkout writes editable conflict markers.
    Text,
    /// At least one side is non-text binary content and `current` is present;
    /// checkout writes only the raw `current` bytes.
    Binary,
    /// At least one side is a directory.
    Directory,
    /// Non-text conflict with `current` absent (or all sides absent);
    /// checkout writes no file.
    Absent,
}

impl ConflictKind {
    /// Short human-readable label for CLI output.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Text => "text",
            Self::Binary => "binary",
            Self::Directory => "directory",
            Self::Absent => "absent",
        }
    }

    /// Whether checkout writes editable text conflict markers for this conflict.
    pub fn is_text(self) -> bool {
        matches!(self, Self::Text)
    }
}

/// Human-readable summary of one [`ConflictSide`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SideSummary {
    /// The entry kind label (`file`, `executable`, `symlink`, `directory`, `submodule`, `absent`).
    pub kind_name: &'static str,
    /// Size or entry-count detail when present.
    pub detail: Option<String>,
}

impl SideSummary {
    /// Renders this side with its size/entry-count detail for `ord resolve --list`.
    pub fn render_detailed(&self) -> String {
        match &self.detail {
            Some(detail) => format!("{} ({detail})", self.kind_name),
            None => self.kind_name.to_owned(),
        }
    }
}

/// Summary of a [`Conflict`], its kind, and all three sides.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConflictSummary {
    /// High-level conflict type.
    pub kind: ConflictKind,
    /// The `current` side (working copy before the conflicting undo).
    pub current: SideSummary,
    /// The `after` side (`conflict.base`, after the agent run).
    pub after: SideSummary,
    /// The `before` side (`conflict.other`, before the agent run).
    pub before: SideSummary,
}

fn entry_kind_name(kind: Option<EntryKind>) -> &'static str {
    match kind {
        None => "absent",
        Some(EntryKind::File) => "file",
        Some(EntryKind::Executable) => "executable",
        Some(EntryKind::Symlink) => "symlink",
        Some(EntryKind::Directory) => "directory",
        Some(EntryKind::Submodule) => "submodule",
        Some(EntryKind::Conflict) => "conflict",
    }
}

fn classify_loaded(conflict: &Conflict, current: &Side, base: &Side, other: &Side) -> ConflictKind {
    if [
        conflict.current.kind,
        conflict.base.kind,
        conflict.other.kind,
    ]
    .into_iter()
    .any(|kind| kind == Some(EntryKind::Directory))
    {
        return ConflictKind::Directory;
    }
    let all_absent = matches!(
        (current, base, other),
        (Side::Absent, Side::Absent, Side::Absent)
    );
    if all_absent {
        return ConflictKind::Absent;
    }
    if current.is_text() && base.is_text() && other.is_text() {
        return ConflictKind::Text;
    }
    if matches!(current, Side::Absent) {
        return ConflictKind::Absent;
    }
    ConflictKind::Binary
}

fn summarize_side(
    store: &dyn ObjectStore,
    side: &ConflictSide,
    loaded: &Side,
) -> Result<SideSummary, CliError> {
    let kind_name = entry_kind_name(side.kind);
    let detail = match (side.kind, &side.target, loaded) {
        (Some(EntryKind::File | EntryKind::Executable | EntryKind::Symlink), _, Side::Bytes(b)) => {
            let len = b.len();
            Some(format!("{len} {}", if len == 1 { "byte" } else { "bytes" }))
        }
        (Some(EntryKind::Directory), Some(target), _) => {
            let tree = Tree::decode(&store.get(target)?).map_err(KernelError::from)?;
            let count = tree.entries().len();
            Some(format!(
                "{count} {}",
                if count == 1 { "entry" } else { "entries" }
            ))
        }
        _ => None,
    };
    Ok(SideSummary { kind_name, detail })
}

/// Classifies `conflict` into text, binary, directory, or absent.
pub fn classify(store: &dyn ObjectStore, conflict: &Conflict) -> Result<ConflictKind, CliError> {
    let current = Side::load(store, &conflict.current)?;
    let base = Side::load(store, &conflict.base)?;
    let other = Side::load(store, &conflict.other)?;
    Ok(classify_loaded(conflict, &current, &base, &other))
}

/// Summarizes `conflict` for `ord resolve --list` and `ord status`.
pub fn summarize(
    store: &dyn ObjectStore,
    conflict: &Conflict,
) -> Result<ConflictSummary, CliError> {
    let current_loaded = Side::load(store, &conflict.current)?;
    let base_loaded = Side::load(store, &conflict.base)?;
    let other_loaded = Side::load(store, &conflict.other)?;
    let kind = classify_loaded(conflict, &current_loaded, &base_loaded, &other_loaded);
    Ok(ConflictSummary {
        kind,
        current: summarize_side(store, &conflict.current, &current_loaded)?,
        after: summarize_side(store, &conflict.base, &base_loaded)?,
        before: summarize_side(store, &conflict.other, &other_loaded)?,
    })
}

#[cfg(test)]
mod tests {
    use pqvcs_kernel::chunk::{store_file, ChunkerParams};
    use pqvcs_kernel::hash::HashAlgorithm;
    use pqvcs_kernel::history::ConflictOrigin;
    use pqvcs_kernel::store::MemoryStore;

    use super::*;

    fn bytes(s: &[u8]) -> Side {
        Side::Bytes(s.to_vec())
    }

    #[test]
    fn text_sides_get_markers_with_every_side() {
        let got = render_sides(&bytes(b"mine\n"), &bytes(b"agent"), &bytes(b"old\n")).unwrap();
        let want = b"<<<<<<< current\nmine\n||||||| after agent run\nagent\n=======\nold\n>>>>>>> before agent run\n";
        assert_eq!(got, want.to_vec());
    }

    #[test]
    fn absent_sides_are_empty_sections() {
        let got = render_sides(&Side::Absent, &bytes(b"b\n"), &Side::Absent).unwrap();
        let want =
            b"<<<<<<< current\n||||||| after agent run\nb\n=======\n>>>>>>> before agent run\n";
        assert_eq!(got, want.to_vec());
        // An empty side adds no line either.
        let got = render_sides(&bytes(b""), &Side::Absent, &bytes(b"x")).unwrap();
        assert!(got.starts_with(b"<<<<<<< current\n||||||| after agent run\n=======\nx\n"));
    }

    #[test]
    fn binary_writes_the_current_side_or_nothing() {
        let bin = bytes(b"a\0b");
        assert_eq!(
            render_sides(&bytes(b"cur"), &Side::Absent, &bin),
            Some(b"cur".to_vec())
        );
        assert_eq!(
            render_sides(&bin, &bytes(b"x"), &bytes(b"y")),
            Some(b"a\0b".to_vec())
        );
        assert_eq!(render_sides(&Side::Absent, &Side::Absent, &bin), None);
        // Invalid UTF-8 is binary too.
        assert_eq!(
            render_sides(&bytes(b"cur"), &bytes(b"\xff"), &Side::Absent),
            Some(b"cur".to_vec())
        );
        // A directory side has no text, and as the current side writes nothing.
        assert_eq!(
            render_sides(&Side::Opaque, &bytes(b"x"), &bytes(b"y")),
            None
        );
        assert_eq!(
            render_sides(&bytes(b"c"), &Side::Opaque, &bytes(b"y")),
            Some(b"c".to_vec())
        );
    }

    #[test]
    fn render_reads_sides_from_the_store() {
        let alg = HashAlgorithm::Sha384;
        let store = MemoryStore::new(alg);
        let put = |b: &[u8]| store_file(&store, alg, b, &ChunkerParams::default()).unwrap();
        let conflict = Conflict {
            origin: ConflictOrigin::UndoRun,
            base: ConflictSide::entry(EntryKind::File, put(b"base\n")),
            current: ConflictSide::entry(EntryKind::Executable, put(b"cur\n")),
            other: ConflictSide::absent(),
        };
        let got = render(&store, &conflict).unwrap().unwrap();
        assert!(got.starts_with(b"<<<<<<< current\ncur\n||||||| after agent run\nbase\n"));
    }

    #[test]
    fn summarize_classifies_text_binary_directory_and_absent_conflicts() {
        let alg = HashAlgorithm::Sha384;
        let store = MemoryStore::new(alg);
        let put = |b: &[u8]| store_file(&store, alg, b, &ChunkerParams::default()).unwrap();
        let dir_tree = Tree::new(vec![pqvcs_kernel::history::TreeEntry {
            name: b"a.txt".to_vec(),
            kind: EntryKind::File,
            target: put(b"hi"),
        }])
        .unwrap();
        let dir_id = store.put(&dir_tree.encode().unwrap()).unwrap();

        let text_conflict = Conflict {
            origin: ConflictOrigin::UndoRun,
            current: ConflictSide::entry(EntryKind::File, put(b"cur")),
            base: ConflictSide::entry(EntryKind::File, put(b"after")),
            other: ConflictSide::entry(EntryKind::Symlink, put(b"target")),
        };
        let text_sum = summarize(&store, &text_conflict).unwrap();
        assert_eq!(text_sum.kind, ConflictKind::Text);
        assert_eq!(text_sum.current.render_detailed(), "file (3 bytes)");
        assert_eq!(text_sum.after.render_detailed(), "file (5 bytes)");
        assert_eq!(text_sum.before.render_detailed(), "symlink (6 bytes)");

        let binary_conflict = Conflict {
            origin: ConflictOrigin::UndoRun,
            current: ConflictSide::entry(EntryKind::File, put(b"\x00\x01")),
            base: ConflictSide::entry(EntryKind::File, put(b"\x00\x02\x03")),
            other: ConflictSide::absent(),
        };
        let bin_sum = summarize(&store, &binary_conflict).unwrap();
        assert_eq!(bin_sum.kind, ConflictKind::Binary);
        assert_eq!(bin_sum.current.render_detailed(), "file (2 bytes)");
        assert_eq!(bin_sum.after.render_detailed(), "file (3 bytes)");
        assert_eq!(bin_sum.before.render_detailed(), "absent");

        let absent_conflict = Conflict {
            origin: ConflictOrigin::UndoRun,
            current: ConflictSide::absent(),
            base: ConflictSide::entry(EntryKind::File, put(b"\x00")),
            other: ConflictSide::entry(EntryKind::File, put(b"\xff")),
        };
        let absent_sum = summarize(&store, &absent_conflict).unwrap();
        assert_eq!(absent_sum.kind, ConflictKind::Absent);
        assert_eq!(absent_sum.current.render_detailed(), "absent");

        let dir_conflict = Conflict {
            origin: ConflictOrigin::UndoRun,
            current: ConflictSide::entry(EntryKind::Directory, dir_id),
            base: ConflictSide::absent(),
            other: ConflictSide::entry(EntryKind::File, put(b"x")),
        };
        let dir_sum = summarize(&store, &dir_conflict).unwrap();
        assert_eq!(dir_sum.kind, ConflictKind::Directory);
        assert_eq!(dir_sum.current.render_detailed(), "directory (1 entry)");
        assert_eq!(dir_sum.after.render_detailed(), "absent");
        assert_eq!(dir_sum.before.render_detailed(), "file (1 byte)");
    }

    #[test]
    fn contains_markers_detects_text_markers_and_skips_binary() {
        let rendered = render_sides(&bytes(b"mine\n"), &bytes(b"agent\n"), &bytes(b"old\n"))
            .expect("text conflict renders");
        assert!(contains_markers(&rendered));

        // Individual leftover markers (including CRLF and EOF without trailing newline).
        assert!(contains_markers(b"hello\n<<<<<<< current\nworld\n"));
        assert!(contains_markers(b"hello\r\n||||||| after agent run\r\n"));
        assert!(contains_markers(b"hello\n=======\nworld\n"));
        assert!(contains_markers(b"hello\n>>>>>>> before agent run"));

        // Clean text and near-miss lines do not trigger.
        assert!(!contains_markers(b"resolved content\n"));
        assert!(!contains_markers(b"========\nheading\n"));
        assert!(!contains_markers(b"<<<<<<< current extra\n"));

        // Binary files (NUL byte or invalid UTF-8) are never inspected as text.
        assert!(!contains_markers(b"\x00<<<<<<< current\n=======\n"));
        assert!(!contains_markers(b"\xff\n<<<<<<< current\n"));
    }
}
