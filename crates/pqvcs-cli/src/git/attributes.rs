//! Git attributes used at the import and export boundary.

use std::borrow::Cow;
use std::collections::{hash_map::Entry, HashMap};
use std::io::{self, ErrorKind};
use std::path::Path;

use pqvcs_kernel::chunk::read_file;
use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::hash::ObjectId;
use pqvcs_kernel::history::{EntryKind, Tree};
use pqvcs_kernel::regular_file::{read_bounded, read_bounded_following_symlinks, BoundedFile};
use pqvcs_kernel::store::ObjectStore;
use pqvcs_kernel::KernelError;

use super::config::{Eol, GitConfig};
use super::MAX_ATTRIBUTES_FILE_BYTES;
use crate::repo::Repo;
use crate::wc::ignore::IgnoreRules;
use crate::wc::tree::{join, validate_ord_tree_budget, TreeBudget};
use crate::CliError;

/// Parsed attribute rules for one tree.
#[derive(Debug)]
pub struct Attributes {
    files: HashMap<Vec<u8>, Vec<Rule>>,
    tree_files: Vec<(Vec<u8>, Vec<u8>)>,
    info: Vec<Rule>,
    macros: HashMap<Vec<u8>, Vec<Assignment>>,
    ignore_case: bool,
}

/// The effective Git text attribute.
#[derive(Debug, PartialEq, Eq)]
pub enum Text {
    /// Explicitly treat the file as text.
    Set,
    /// Do not treat the file as text.
    Unset,
    /// Detect whether the file is text by its contents.
    Auto,
    /// No explicit text attribute applies.
    Unspecified,
}

/// The legacy Git crlf attribute.
#[derive(Debug, PartialEq, Eq)]
pub enum CrlfAttr {
    /// Normalize line endings.
    Set,
    /// Do not normalize line endings.
    Unset,
    /// Normalize only on input.
    Input,
}

/// The attributes affecting conversion for one path.
#[derive(Debug, PartialEq, Eq)]
pub struct PathAttrs {
    /// The file's text treatment.
    pub text: Text,
    /// An explicit checkout line ending.
    pub eol: Option<Eol>,
    /// A legacy line-ending attribute.
    pub crlf: Option<CrlfAttr>,
    /// Whether a Git filter applies.
    pub filter: bool,
    /// Whether Git ident conversion applies.
    pub ident: bool,
    /// Whether Git working-tree encoding conversion applies.
    pub encoding: bool,
}

#[derive(Debug)]
struct Rule {
    matcher: IgnoreRules,
    assignments: Vec<Assignment>,
}

#[derive(Debug)]
struct Assignment {
    name: Vec<u8>,
    value: Value,
}

#[derive(Debug)]
enum Value {
    Set,
    Unset,
    Reset,
    String(Vec<u8>),
}

type Values<'a> = HashMap<&'a [u8], &'a Value>;

impl Attributes {
    /// Loads rules from the tree and Git's attribute files.
    pub fn from_tree(repo: &Repo, tree: &ObjectId, cfg: &GitConfig) -> Result<Self, CliError> {
        validate_ord_tree_budget(repo.store(), tree, b"")?;
        let mut attrs = Self::new(cfg.ignorecase);
        if let Some(file) = &cfg.attributes_file {
            attrs.add_file(b"", &read_optional(&repo.root().join(file), true)?);
        }
        let mut pending = vec![(Vec::new(), tree.clone())];
        let mut budget = TreeBudget::default();
        while let Some((dir, id)) = pending.pop() {
            let tree = Tree::decode(&repo.store().get(&id)?).map_err(KernelError::from)?;
            budget.enter(&tree, &dir)?;
            for entry in tree.entries() {
                match entry.kind {
                    EntryKind::Directory => {
                        pending.push((join(&dir, &entry.name), entry.target.clone()));
                    }
                    EntryKind::File | EntryKind::Executable if entry.name == b".gitattributes" => {
                        let contents = read_file(repo.store(), &entry.target)?;
                        attrs.add_file(&dir, &contents);
                        attrs.tree_files.push((dir.clone(), contents));
                    }
                    _ => {}
                }
            }
        }
        attrs.info = attrs.parse(
            &read_optional(&repo.root().join(".git/info/attributes"), false)?,
            true,
        );
        Ok(attrs)
    }

    /// The raw `.gitattributes` files of the tree, keyed by their directory
    /// (empty for the root, otherwise `/`-separated without a trailing `/`).
    pub fn tree_files(&self) -> &[(Vec<u8>, Vec<u8>)] {
        &self.tree_files
    }

    /// Resolves attributes independently, from highest to lowest precedence.
    pub fn for_path(&self, path: &[u8]) -> Result<PathAttrs, CliError> {
        let normalized = matcher_bytes(path, self.ignore_case);
        let mut values = Values::new();
        self.collect(&self.info, &normalized, &mut values);
        for (offset, &byte) in path.iter().enumerate().rev() {
            if byte != b'/' {
                continue;
            }
            if let (Some(dir), Some(relative)) = (
                path.get(..offset),
                normalized.get(offset.saturating_add(1)..),
            ) {
                if let Some(rules) = self.files.get(dir) {
                    self.collect(rules, relative, &mut values);
                }
            }
        }
        if let Some(root) = self.files.get(b"".as_slice()) {
            self.collect(root, &normalized, &mut values);
        }
        Ok(path_attrs(&values))
    }

    fn new(ignore_case: bool) -> Self {
        let mut attrs = Self {
            files: HashMap::new(),
            tree_files: Vec::new(),
            info: Vec::new(),
            macros: HashMap::new(),
            ignore_case,
        };
        attrs.add_file(b"", b"[attr]binary -diff -merge -text");
        attrs
    }

    fn add_file(&mut self, dir: &[u8], contents: &[u8]) {
        let rules = self.parse(contents, dir.is_empty());
        if !rules.is_empty() {
            self.files.entry(dir.to_vec()).or_default().extend(rules);
        }
    }

    fn parse(&mut self, contents: &[u8], allow_macros: bool) -> Vec<Rule> {
        let mut rules = Vec::new();
        let contents = contents.strip_prefix(b"\xef\xbb\xbf").unwrap_or(contents);
        for line in contents.split(|&byte| byte == b'\n') {
            let Some((pattern, fields)) = pattern_and_fields(line) else {
                continue;
            };
            let Some(assignments) = fields
                .split(|byte| blank(*byte))
                .filter(|word| !word.is_empty())
                .map(assignment)
                .collect::<Option<Vec<_>>>()
            else {
                continue;
            };
            if let Some(name) = pattern.strip_prefix(b"[attr]") {
                if allow_macros && valid_name(name) {
                    self.macros.insert(name.to_vec(), assignments);
                }
            } else if !pattern.starts_with(b"!") && !assignments.is_empty() {
                let matcher = pattern_matcher(&pattern, self.ignore_case);
                rules.push(Rule {
                    matcher,
                    assignments,
                });
            }
        }
        rules
    }

    fn collect<'a>(&'a self, rules: &'a [Rule], path: &[u8], values: &mut Values<'a>) {
        for rule in rules.iter().rev() {
            if !rule.matcher.is_ignored_entry(path, false) {
                continue;
            }
            let mut pending: Vec<_> = rule.assignments.iter().collect();
            while let Some(attr) = pending.pop() {
                if let Entry::Vacant(slot) = values.entry(&attr.name) {
                    slot.insert(&attr.value);
                    if matches!(attr.value, Value::Set) {
                        if let Some(body) = self.macros.get(&attr.name) {
                            pending.extend(body);
                        }
                    }
                }
            }
        }
    }
}

fn read_optional(path: &Path, follow_symlinks: bool) -> Result<Vec<u8>, CliError> {
    let read = if follow_symlinks {
        read_bounded_following_symlinks(path, MAX_ATTRIBUTES_FILE_BYTES)
    } else {
        read_bounded(path, MAX_ATTRIBUTES_FILE_BYTES)
    };
    match read {
        Ok(BoundedFile::Bytes(bytes)) => Ok(bytes),
        Ok(BoundedFile::NotFound) => Ok(Vec::new()),
        Ok(BoundedFile::NotRegular) => Err(CliError::Io {
            path: path.to_owned(),
            source: io::Error::new(ErrorKind::InvalidData, "expected a regular file"),
        }),
        Ok(BoundedFile::TooLarge) => Err(CliError::Io {
            path: path.to_owned(),
            source: io::Error::new(
                ErrorKind::InvalidData,
                "Git attributes file exceeds size limit",
            ),
        }),
        Err(source) => Err(CliError::Io {
            path: path.to_owned(),
            source,
        }),
    }
}

fn blank(byte: u8) -> bool {
    matches!(byte, b' ' | b'\t' | b'\r' | b'\n')
}

fn pattern_and_fields(line: &[u8]) -> Option<(Cow<'_, [u8]>, &[u8])> {
    let start = line.iter().position(|&byte| !blank(byte))?;
    let line = line.get(start..)?;
    if line.starts_with(b"#") {
        return None;
    }
    if let Some(rest) = line.strip_prefix(b"\"") {
        if let Some((pattern, fields)) = unquote(rest) {
            return Some((Cow::Owned(pattern), fields));
        }
    }
    let end = line
        .iter()
        .position(|&byte| blank(byte))
        .unwrap_or(line.len());
    let (pattern, fields) = line.split_at_checked(end)?;
    Some((Cow::Borrowed(pattern), fields))
}

fn unquote(mut rest: &[u8]) -> Option<(Vec<u8>, &[u8])> {
    let mut pattern = Vec::new();
    while let Some((&byte, tail)) = rest.split_first() {
        rest = tail;
        match byte {
            b'"' => return Some((pattern, rest)),
            b'\\' => {
                let (&escape, tail) = rest.split_first()?;
                rest = tail;
                pattern.push(match escape {
                    b'"' | b'\\' => escape,
                    b'a' => 7,
                    b'b' => 8,
                    b't' => b'\t',
                    b'n' => b'\n',
                    b'v' => 11,
                    b'f' => 12,
                    b'r' => b'\r',
                    b'0'..=b'3' => {
                        let [middle @ b'0'..=b'7', last @ b'0'..=b'7', tail @ ..] = rest else {
                            return None;
                        };
                        rest = tail;
                        ((escape & 3) << 6) | ((middle & 7) << 3) | (last & 7)
                    }
                    _ => return None,
                });
            }
            _ => pattern.push(byte),
        }
    }
    None
}

/// The M2 matcher reads pattern *lines*. NUL cannot occur in a path, so it
/// can stand for a quoted newline on both sides without splitting a rule.
fn matcher_bytes(bytes: &[u8], ignore_case: bool) -> Cow<'_, [u8]> {
    if !bytes.contains(&b'\n') && !(ignore_case && bytes.iter().any(u8::is_ascii_uppercase)) {
        return Cow::Borrowed(bytes);
    }
    Cow::Owned(
        bytes
            .iter()
            .map(|&byte| match byte {
                b'\n' => 0,
                _ if ignore_case => byte.to_ascii_lowercase(),
                _ => byte,
            })
            .collect(),
    )
}

fn pattern_matcher(pattern: &[u8], ignore_case: bool) -> IgnoreRules {
    let mut line = Vec::new();
    if pattern.starts_with(b"#") || pattern.starts_with(b"\xef\xbb\xbf") {
        line.push(b'\\');
    }
    line.extend_from_slice(&matcher_bytes(pattern, ignore_case));
    if let Some(prefix) = pattern.strip_suffix(b" ") {
        let escapes = prefix
            .iter()
            .rev()
            .take_while(|&&byte| byte == b'\\')
            .count();
        if escapes.is_multiple_of(2) {
            line.pop();
            line.extend_from_slice(b"\\ ");
        }
    } else if pattern.ends_with(b"\r") {
        line.push(b' ');
    }
    let mut matcher = IgnoreRules::new();
    matcher.add_file(b"", &line);
    matcher
}

fn valid_name(name: &[u8]) -> bool {
    !name.is_empty()
        && !name.starts_with(b"-")
        && name
            .iter()
            .all(|&byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.'))
}

fn assignment(word: &[u8]) -> Option<Assignment> {
    let mut parts = word.splitn(2, |&byte| byte == b'=');
    let key = parts.next()?;
    let (name, value) = if let Some(name) = key.strip_prefix(b"!") {
        (name, Value::Reset)
    } else if let Some(name) = key.strip_prefix(b"-") {
        (name, Value::Unset)
    } else {
        (
            key,
            parts
                .next()
                .map_or(Value::Set, |v| Value::String(v.to_vec())),
        )
    };
    valid_name(name).then(|| Assignment {
        name: name.to_vec(),
        value,
    })
}

fn path_attrs(values: &Values<'_>) -> PathAttrs {
    let get = |name: &[u8]| values.get(name).copied();
    let active = |name: &[u8]| matches!(get(name), Some(Value::Set | Value::String(_)));
    let mut crlf = match get(b"crlf") {
        Some(Value::Set) => Some(CrlfAttr::Set),
        Some(Value::Unset) => Some(CrlfAttr::Unset),
        Some(Value::String(value)) if value == b"input" => Some(CrlfAttr::Input),
        _ => None,
    };
    let text = match get(b"text") {
        Some(Value::Set) => Text::Set,
        Some(Value::Unset) => Text::Unset,
        Some(Value::String(value)) if value == b"auto" => Text::Auto,
        Some(Value::String(value)) if value == b"input" => {
            crlf = Some(CrlfAttr::Input);
            Text::Unspecified
        }
        _ if matches!(get(b"crlf"), Some(Value::String(value)) if value == b"auto") => Text::Auto,
        _ => Text::Unspecified,
    };
    PathAttrs {
        text,
        crlf,
        eol: match get(b"eol") {
            Some(Value::String(value)) if value == b"lf" => Some(Eol::Lf),
            Some(Value::String(value)) if value == b"crlf" => Some(Eol::Crlf),
            _ => None,
        },
        filter: active(b"filter"),
        ident: active(b"ident"),
        encoding: active(b"working-tree-encoding"),
    }
}

#[cfg(test)]
pub(super) mod tests {
    use std::fs;

    use pqvcs_kernel::chunk::{store_file, ChunkerParams};
    use pqvcs_kernel::crypto::Profile;
    use pqvcs_kernel::git::ObjectFormat;
    use pqvcs_kernel::hash::HashAlgorithm;
    use pqvcs_kernel::history::TreeEntry;

    use super::*;
    use crate::git::config::{AutoCrlf, RefStorage};
    use crate::ops::test_support::TestDir;

    pub(in crate::git) fn config(autocrlf: AutoCrlf, eol: Eol) -> GitConfig {
        GitConfig {
            autocrlf,
            eol,
            symlinks: true,
            ignorecase: false,
            name: None,
            email: None,
            excludes_file: None,
            attributes_file: None,
            object_format: ObjectFormat::Sha1,
            ref_storage: RefStorage::Files,
            sparse_checkout: false,
            worktree: None,
            bare: false,
        }
    }

    fn attr_entry(repo: &Repo, kind: EntryKind, bytes: &[u8]) -> TreeEntry {
        TreeEntry {
            name: b".gitattributes".to_vec(),
            kind,
            target: store_file(
                repo.store(),
                repo.config().hash,
                bytes,
                &ChunkerParams::default(),
            )
            .unwrap(),
        }
    }

    fn tree(repo: &Repo, entries: Vec<TreeEntry>) -> ObjectId {
        let tree = Tree::new(entries).unwrap();
        repo.store().put(&tree.encode().unwrap()).unwrap()
    }

    #[test]
    fn loads_tree_not_worktree_and_overrides_per_attribute() {
        let dir = TestDir::new();
        let repo = Repo::init(&dir.0, HashAlgorithm::Sha384, Profile::Default).unwrap();
        let nested = tree(
            &repo,
            vec![attr_entry(
                &repo,
                EntryKind::Executable,
                b"* binary !filter",
            )],
        );
        let root = tree(
            &repo,
            vec![
                attr_entry(&repo, EntryKind::File, b"* text=auto filter=lfs"),
                TreeEntry {
                    name: b"sub".to_vec(),
                    kind: EntryKind::Directory,
                    target: nested,
                },
            ],
        );
        fs::write(dir.0.join(".gitattributes"), b"* -text").unwrap();
        fs::write(dir.0.join("global"), b"* -text crlf=input eol=lf").unwrap();
        fs::create_dir_all(dir.0.join(".git/info")).unwrap();
        fs::write(
            dir.0.join(".git/info/attributes"),
            b"sub/keep !text eol=crlf",
        )
        .unwrap();
        let mut cfg = config(AutoCrlf::False, Eol::Native);
        cfg.attributes_file = Some("global".into());
        let attrs = Attributes::from_tree(&repo, &root, &cfg).unwrap();
        let other = attrs.for_path(b"other/sub/file").unwrap();
        assert!(matches!(other.text, Text::Auto) && other.filter);
        assert!(matches!(other.crlf, Some(CrlfAttr::Input)));
        let child = attrs.for_path(b"sub/file").unwrap();
        assert!(matches!(child.text, Text::Unset) && !child.filter);
        assert!(matches!(child.eol, Some(Eol::Lf)));
        let keep = attrs.for_path(b"sub/keep").unwrap();
        assert!(matches!(keep.text, Text::Unspecified) && !keep.filter);
        assert!(matches!(keep.eol, Some(Eol::Crlf)));
    }

    #[test]
    fn patterns_match_entries_not_ancestors() {
        let mut attrs = Attributes::new(true);
        attrs.add_file(
            b"",
            b"\xef\xbb\xbf*.TXT text\r\ndir/ filter=lfs\n/dir ident\n!other text",
        );
        attrs.add_file(
            b"dir",
            b"/a?/[ab] working-tree-encoding=UTF-16\n**/q crlf=input",
        );
        assert!(attrs.for_path(b"DIR").unwrap().ident);
        let child = attrs.for_path(b"dir/sub/file.txt").unwrap();
        assert!(matches!(child.text, Text::Set) && !child.ident && !child.filter);
        assert!(attrs.for_path(b"dir/a1/b").unwrap().encoding);
        assert!(!attrs.for_path(b"dir/x/a1/b").unwrap().encoding);
        assert!(matches!(
            attrs.for_path(b"dir/x/q").unwrap().crlf,
            Some(CrlfAttr::Input)
        ));
        assert!(matches!(
            attrs.for_path(b"other").unwrap().text,
            Text::Unspecified
        ));
    }

    #[test]
    fn quoted_byte_patterns_and_invalid_attribute_names() {
        let mut attrs = Attributes::new(false);
        attrs.add_file(
            b"",
            br##"
            # comment
            "#space \377\n " text
            \!literal ident
            bad text invalid/name
        "##,
        );
        assert!(matches!(
            attrs.for_path(b"#space \xff\n ").unwrap().text,
            Text::Set
        ));
        assert!(attrs.for_path(b"!literal").unwrap().ident);
        assert!(matches!(
            attrs.for_path(b"bad").unwrap().text,
            Text::Unspecified
        ));
    }

    #[test]
    fn macros_expand_only_winning_sets_in_attribute_order() {
        let mut attrs = Attributes::new(false);
        attrs.add_file(
            b"",
            b"* pack\n[attr]pack nested text\n[attr]nested pack ident\n\
            override pack -text\ndisabled -pack\nreset !pack\nvalued pack=1",
        );
        attrs.add_file(b"dir", b"[attr]pack -text\nfile pack");
        for path in [b"dir/file".as_slice(), b"file"] {
            let result = attrs.for_path(path).unwrap();
            assert!(matches!(result.text, Text::Set) && result.ident);
        }
        assert!(matches!(
            attrs.for_path(b"override").unwrap().text,
            Text::Unset
        ));
        for path in [b"disabled".as_slice(), b"reset", b"valued"] {
            let result = attrs.for_path(path).unwrap();
            assert!(matches!(result.text, Text::Unspecified) && !result.ident);
        }
    }

    #[test]
    fn read_optional_rejects_oversized_and_non_regular_files() {
        let dir = TestDir::new();
        let path = dir.0.join("attributes");

        // Missing file returns empty.
        assert!(read_optional(&path, false).unwrap().is_empty());
        assert!(read_optional(&path, true).unwrap().is_empty());

        // Oversized file returns CliError::Io.
        fs::File::create(&path)
            .unwrap()
            .set_len(MAX_ATTRIBUTES_FILE_BYTES + 1)
            .unwrap();
        assert!(matches!(
            read_optional(&path, false),
            Err(CliError::Io { .. })
        ));
        assert!(matches!(
            read_optional(&path, true),
            Err(CliError::Io { .. })
        ));
        fs::remove_file(&path).unwrap();

        #[cfg(unix)]
        {
            use rustix::fs::{mkfifoat, Mode, CWD};
            use std::os::unix::fs::symlink;

            // FIFO returns CliError::Io without blocking.
            mkfifoat(CWD, &path, Mode::RUSR | Mode::WUSR).unwrap();
            assert!(matches!(
                read_optional(&path, false),
                Err(CliError::Io { .. })
            ));
            assert!(matches!(
                read_optional(&path, true),
                Err(CliError::Io { .. })
            ));
            fs::remove_file(&path).unwrap();

            // Symlink to /dev/null returns CliError::Io without blocking.
            symlink("/dev/null", &path).unwrap();
            assert!(matches!(
                read_optional(&path, false),
                Err(CliError::Io { .. })
            ));
            assert!(matches!(
                read_optional(&path, true),
                Err(CliError::Io { .. })
            ));
            fs::remove_file(&path).unwrap();

            // Symlink to regular file: refused when follow_symlinks=false, allowed when true.
            let target = dir.0.join("target-attrs");
            fs::write(&target, b"*.txt text\n").unwrap();
            symlink(&target, &path).unwrap();
            assert!(matches!(
                read_optional(&path, false),
                Err(CliError::Io { .. })
            ));
            assert_eq!(read_optional(&path, true).unwrap(), b"*.txt text\n");
        }
    }
}
