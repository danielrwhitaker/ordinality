//! Git attributes used at the import and export boundary.

use std::borrow::Cow;
use std::collections::{hash_map::Entry, BTreeMap, HashMap, HashSet};
use std::io::{self, ErrorKind};
use std::path::{Component, Path, PathBuf};
use std::rc::Rc;

use pqvcs_kernel::chunk::read_file;
use pqvcs_kernel::git::{GitId, GitObjectType};
use pqvcs_kernel::hash::ObjectId;
use pqvcs_kernel::history::{check_entry_name, EntryKind};
use pqvcs_kernel::regular_file::{read_bounded, read_bounded_following_symlinks, BoundedFile};
use pqvcs_kernel::store::ObjectStore;

use super::binary::Git;
use super::config::{Eol, GitConfig};
use super::objects::{parse_tree, CatFile};
use super::MAX_ATTRIBUTES_FILE_BYTES;
use pqvcs_cli_core::repo::Repo;
use pqvcs_cli_core::wc::ignore::IgnoreRules;
use pqvcs_cli_core::wc::portable::is_hfs_repository_alias;
use pqvcs_cli_core::wc::state::Entry as WcEntry;
use pqvcs_cli_core::wc::tree::{join, TreeBudget, TreeCache};
use pqvcs_cli_core::CliError;

mod ord_tree;
mod scope;
#[cfg(debug_assertions)]
#[doc(hidden)]
pub use self::ord_tree::take_ord_attr_tree_decodes;
use self::ord_tree::{gitattributes_dir, scan_ord_tree, scan_ord_tree_with, OrdTreeAttrScan};
use self::scope::activates_delegated;

/// Parsed attribute rules for one tree.
#[derive(Debug)]
pub struct Attributes {
    files: HashMap<Vec<u8>, Vec<Rule>>,
    tree_files: Vec<(Vec<u8>, Vec<u8>)>,
    global_bytes: Vec<u8>,
    info_bytes: Vec<u8>,
    #[doc(hidden)]
    pub info: Vec<Rule>,
    macros: HashMap<Vec<u8>, Vec<Assignment>>,
    delegated_file_dirs: Vec<Vec<u8>>,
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
    /// The Git filter attribute value, if active (`Some(Vec::new())` when set without a value).
    pub filter: Option<Vec<u8>>,
    /// Whether Git ident conversion applies.
    pub ident: bool,
    /// The Git working-tree-encoding attribute value, if active.
    pub encoding: Option<Vec<u8>>,
}

#[derive(Debug)]
#[doc(hidden)]
pub struct Rule {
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

#[cfg(debug_assertions)]
std::thread_local! {
    static DISK_ATTRIBUTE_READS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

#[cfg(debug_assertions)]
fn record_disk_attribute_read() {
    DISK_ATTRIBUTE_READS.with(|count| count.set(count.get().saturating_add(1)));
}

#[cfg(debug_assertions)]
#[doc(hidden)]
pub fn take_disk_attribute_reads() -> usize {
    DISK_ATTRIBUTE_READS.with(|count| count.replace(0))
}

/// Session-scoped attribute loader that reads disk attribute files once,
/// unifies Ordinality tree budget validation with `.gitattributes` collection,
/// and caches resolved [`Attributes`] by root tree [`ObjectId`].
#[doc(hidden)]
#[allow(missing_debug_implementations)]
pub struct AttributesLoader {
    repo_root: PathBuf,
    attributes_file: Option<PathBuf>,
    ignore_case: bool,
    disk_attrs: Option<(Vec<u8>, Vec<u8>)>,
    subtree_cache: HashMap<ObjectId, OrdTreeAttrScan>,
    blob_cache: HashMap<ObjectId, Vec<u8>>,
    resolved: HashMap<ObjectId, Rc<Attributes>>,
}

impl AttributesLoader {
    /// Creates a new session-scoped loader for `repo` and `cfg`.
    #[doc(hidden)]
    pub fn new(repo: &Repo, cfg: &GitConfig) -> Self {
        Self {
            repo_root: repo.root().to_path_buf(),
            attributes_file: cfg.attributes_file.clone(),
            ignore_case: cfg.ignorecase,
            disk_attrs: None,
            subtree_cache: HashMap::new(),
            blob_cache: HashMap::new(),
            resolved: HashMap::new(),
        }
    }

    fn ensure_disk_attrs(&mut self) -> Result<(), CliError> {
        if self.disk_attrs.is_some() {
            return Ok(());
        }
        let global = match &self.attributes_file {
            Some(file) => read_optional(&self.repo_root.join(file), true)?,
            None => Vec::new(),
        };
        let info = read_optional(&info_attributes_path(&self.repo_root), false)?;
        self.disk_attrs = Some((global, info));
        Ok(())
    }

    /// Validates an Ordinality tree against [`TreeBudget`] using the shared
    /// post-order scan cache.
    #[doc(hidden)]
    pub fn validate_tree_budget(
        &mut self,
        store: &dyn ObjectStore,
        tree: &ObjectId,
        prefix: &[u8],
    ) -> Result<(), CliError> {
        scan_ord_tree(store, tree, prefix, &mut self.subtree_cache)
    }

    fn build_for_tree(
        &mut self,
        store: &dyn ObjectStore,
        tree: &ObjectId,
    ) -> Result<Attributes, CliError> {
        scan_ord_tree(store, tree, b"", &mut self.subtree_cache)?;
        self.ensure_disk_attrs()?;
        let (global, info) = self
            .disk_attrs
            .as_ref()
            .map_or((&[][..], &[][..]), |(g, i)| (g.as_slice(), i.as_slice()));
        let mut attrs = Attributes::new(self.ignore_case);
        if !global.is_empty() {
            attrs.global_bytes = global.to_vec();
            attrs.add_file(b"", global);
        }
        let attr_files = self
            .subtree_cache
            .get(tree)
            .map(|scan| scan.attr_files.clone())
            .unwrap_or_default();
        for (dir, blob_id) in attr_files {
            let contents = match self.blob_cache.entry(blob_id.clone()) {
                Entry::Occupied(entry) => entry.into_mut(),
                Entry::Vacant(slot) => slot.insert(read_file(store, &blob_id)?),
            };
            attrs.add_file(&dir, contents);
            attrs.tree_files.push((dir, contents.clone()));
        }
        attrs.info_bytes = info.to_vec();
        attrs.info = attrs.parse(info, true);
        Ok(attrs)
    }

    /// Loads and caches [`Attributes`] for `tree`.
    #[doc(hidden)]
    pub fn load(&mut self, repo: &Repo, tree: &ObjectId) -> Result<Rc<Attributes>, CliError> {
        self.load_in(repo.store(), tree)
    }

    /// Loads and caches [`Attributes`] for `tree` from `store`.
    #[doc(hidden)]
    pub fn load_in(
        &mut self,
        store: &dyn ObjectStore,
        tree: &ObjectId,
    ) -> Result<Rc<Attributes>, CliError> {
        if let Some(cached) = self.resolved.get(tree) {
            return Ok(Rc::clone(cached));
        }
        let attrs = Rc::new(self.build_for_tree(store, tree)?);
        self.resolved.insert(tree.clone(), Rc::clone(&attrs));
        Ok(attrs)
    }
}

impl Attributes {
    /// Loads rules from the tree and Git's attribute files.
    pub fn from_tree(repo: &Repo, tree: &ObjectId, cfg: &GitConfig) -> Result<Self, CliError> {
        Self::from_tree_in(repo, repo.store(), tree, cfg)
    }

    /// Loads rules from the tree in `store` and Git's attribute files.
    pub fn from_tree_in(
        repo: &Repo,
        store: &dyn ObjectStore,
        tree: &ObjectId,
        cfg: &GitConfig,
    ) -> Result<Self, CliError> {
        AttributesLoader::new(repo, cfg).build_for_tree(store, tree)
    }

    /// Loads rules from the tree and Git's attribute files, reusing `cache` so
    /// each unique [`Tree`](pqvcs_kernel::history::Tree) is decoded at most once.
    pub fn from_tree_cached(
        repo: &Repo,
        cache: &mut TreeCache<'_>,
        tree: &ObjectId,
        cfg: &GitConfig,
    ) -> Result<Self, CliError> {
        Self::from_tree_cached_with_blobs(repo, cache, repo.store(), tree, cfg)
    }

    /// Like [`Self::from_tree_cached`], reading `.gitattributes` blobs from
    /// `blob_store` (for example an ephemeral `ScanOverlayStore`).
    pub fn from_tree_cached_in(
        repo: &Repo,
        cache: &mut TreeCache<'_>,
        blob_store: &dyn ObjectStore,
        tree: &ObjectId,
        cfg: &GitConfig,
    ) -> Result<Self, CliError> {
        Self::from_tree_cached_with_blobs(repo, cache, blob_store, tree, cfg)
    }

    /// Reports whether any file entry in `entries` is a `.gitattributes` file.
    pub fn entries_have_gitattributes(entries: &BTreeMap<Vec<u8>, WcEntry>) -> bool {
        entries.iter().any(|(path, entry)| {
            matches!(entry.kind, EntryKind::File | EntryKind::Executable)
                && gitattributes_dir(path).is_some()
        })
    }

    /// Loads rules from already-flattened working-copy entries and Git's
    /// attribute files, reading `.gitattributes` blobs from `blob_store`
    /// without walking or decoding [`Tree`] objects.
    pub fn from_entries_in(
        repo: &Repo,
        blob_store: &dyn ObjectStore,
        entries: &BTreeMap<Vec<u8>, WcEntry>,
        cfg: &GitConfig,
    ) -> Result<Self, CliError> {
        let info_path = info_attributes_path(repo.root());
        Self::from_entries_in_info_path(repo, blob_store, entries, cfg, &info_path)
    }

    /// Like [`Self::from_entries_in`], using an already-resolved Git common
    /// directory to avoid repeating `.git` directory resolution.
    pub fn from_entries_in_git_dir(
        repo: &Repo,
        blob_store: &dyn ObjectStore,
        entries: &BTreeMap<Vec<u8>, WcEntry>,
        cfg: &GitConfig,
        common_dir: &Path,
    ) -> Result<Self, CliError> {
        Self::from_entries_in_info_path(
            repo,
            blob_store,
            entries,
            cfg,
            &common_dir.join("info/attributes"),
        )
    }

    fn from_entries_in_info_path(
        repo: &Repo,
        blob_store: &dyn ObjectStore,
        entries: &BTreeMap<Vec<u8>, WcEntry>,
        cfg: &GitConfig,
        info_path: &Path,
    ) -> Result<Self, CliError> {
        let mut attrs = Self::new(cfg.ignorecase);
        if let Some(file) = &cfg.attributes_file {
            let global = read_optional(&repo.root().join(file), true)?;
            if !global.is_empty() {
                attrs.global_bytes = global.clone();
                attrs.add_file(b"", &global);
            }
        }
        let mut blob_cache: HashMap<ObjectId, Vec<u8>> = HashMap::new();
        for (path, entry) in entries {
            if !matches!(entry.kind, EntryKind::File | EntryKind::Executable) {
                continue;
            }
            let Some(dir) = gitattributes_dir(path) else {
                continue;
            };
            let contents = match blob_cache.entry(entry.target.clone()) {
                Entry::Occupied(cached) => cached.into_mut(),
                Entry::Vacant(slot) => slot.insert(read_file(blob_store, &entry.target)?),
            };
            attrs.add_file(dir, contents);
            attrs.tree_files.push((dir.to_vec(), contents.clone()));
        }
        let info = read_optional(info_path, false)?;
        attrs.info_bytes = info.clone();
        attrs.info = attrs.parse(&info, true);
        Ok(attrs)
    }

    fn from_tree_cached_with_blobs(
        repo: &Repo,
        cache: &mut TreeCache<'_>,
        blob_store: &dyn ObjectStore,
        tree: &ObjectId,
        cfg: &GitConfig,
    ) -> Result<Self, CliError> {
        let mut subtree_cache = HashMap::new();
        scan_ord_tree_with(&mut |id| cache.load(id), tree, b"", &mut subtree_cache)?;
        let mut attrs = Self::new(cfg.ignorecase);
        if let Some(file) = &cfg.attributes_file {
            let global = read_optional(&repo.root().join(file), true)?;
            if !global.is_empty() {
                attrs.global_bytes = global.clone();
                attrs.add_file(b"", &global);
            }
        }
        let attr_files = subtree_cache
            .get(tree)
            .map(|scan| scan.attr_files.as_slice())
            .unwrap_or_default();
        let mut blob_cache: HashMap<ObjectId, Vec<u8>> = HashMap::new();
        for (dir, blob_id) in attr_files {
            let contents = match blob_cache.entry(blob_id.clone()) {
                Entry::Occupied(cached) => cached.into_mut(),
                Entry::Vacant(slot) => slot.insert(read_file(blob_store, blob_id)?),
            };
            attrs.add_file(dir, contents);
            attrs.tree_files.push((dir.clone(), contents.clone()));
        }
        let info = read_optional(&info_attributes_path(repo.root()), false)?;
        attrs.info_bytes = info.clone();
        attrs.info = attrs.parse(&info, true);
        Ok(attrs)
    }

    /// Loads rules from a raw Git tree (such as a staged index tree) and Git's
    /// attribute files, skipping entries that `ord` cannot represent.
    #[doc(hidden)]
    pub fn from_git_tree(
        repo: &Repo,
        reader: &mut CatFile,
        tree: &GitId,
        cfg: &GitConfig,
    ) -> Result<Self, CliError> {
        let mut attrs = Self::new(cfg.ignorecase);
        if let Some(file) = &cfg.attributes_file {
            let global = read_optional(&repo.root().join(file), true)?;
            attrs.global_bytes = global.clone();
            attrs.add_file(b"", &global);
        }
        let mut pending = vec![(Vec::new(), tree.clone(), 0usize)];
        let mut budget = TreeBudget::default();
        while let Some((dir, id, depth)) = pending.pop() {
            let body = match reader.read(&id)? {
                Some((GitObjectType::Tree, body)) => body,
                Some(_) => {
                    return Err(CliError::GitData(
                        "unexpected object type in staged Git tree",
                    ))
                }
                None => return Err(CliError::GitData("staged Git tree object is missing")),
            };
            let entries = parse_tree(cfg.object_format, &body)?;
            budget.enter_raw(
                depth,
                dir.len(),
                entries.iter().map(|entry| entry.name.len()),
            )?;
            for entry in entries {
                if check_entry_name(&entry.name).is_err() || is_hfs_repository_alias(&entry.name) {
                    continue;
                }
                match entry.mode {
                    0o040000 => {
                        pending.push((join(&dir, &entry.name), entry.id, depth.saturating_add(1)));
                    }
                    0o100644 | 0o100664 | 0o100755 if entry.name == b".gitattributes" => {
                        let contents = match reader.read(&entry.id)? {
                            Some((GitObjectType::Blob, body)) => body,
                            Some(_) => {
                                return Err(CliError::GitData(
                                    "unexpected object type in staged Git tree",
                                ))
                            }
                            None => {
                                return Err(CliError::GitData("staged Git tree object is missing"))
                            }
                        };
                        attrs.add_file(&dir, &contents);
                        attrs.tree_files.push((dir.clone(), contents));
                    }
                    _ => {}
                }
            }
        }
        let info = read_optional(&info_attributes_path(repo.root()), false)?;
        attrs.info_bytes = info.clone();
        attrs.info = attrs.parse(&info, true);
        Ok(attrs)
    }

    /// Loads working-tree attribute rules from `core.attributesFile`, root
    /// `.gitattributes`, ancestor `.gitattributes` files for `dirs`, and
    /// `$GIT_DIR/info/attributes`.
    ///
    /// Returns an error if `core.attributesFile` requires Git path expansion
    /// (`~` or `%(prefix)/`), if any attribute file fails to read or exceeds
    /// [`MAX_ATTRIBUTES_FILE_BYTES`], or if a directory in `tracked_attr_dirs`
    /// is missing its working-tree `.gitattributes`.
    pub(crate) fn from_work_tree<'a>(
        git: &Git,
        cfg: &GitConfig,
        dirs: impl IntoIterator<Item = &'a [u8]>,
        tracked_attr_dirs: &HashSet<Vec<u8>>,
    ) -> Result<Self, CliError> {
        let mut attrs = Self::new(cfg.ignorecase);
        let work_tree = git.work_tree();
        if let Some(file) = &cfg.attributes_file {
            if needs_git_path_expansion(file) {
                return Err(CliError::GitData(
                    "core.attributesFile requires Git path expansion",
                ));
            }
            let global = read_optional(&work_tree.join(file), true)?;
            if !global.is_empty() {
                attrs.add_file(b"", &global);
            }
        }
        let root_tracked = tracked_attr_dirs.contains(b"".as_slice());
        if let Some(contents) =
            read_work_tree_attr_file(&work_tree.join(".gitattributes"), root_tracked)?
        {
            attrs.add_file(b"", &contents);
        }
        let mut seen = HashSet::new();
        for dir in dirs {
            if dir.is_empty() || !seen.insert(dir) {
                continue;
            }
            let rel = relative_attr_dir(dir)?;
            let tracked = if cfg.ignorecase {
                tracked_attr_dirs.contains(&dir.to_ascii_lowercase())
            } else {
                tracked_attr_dirs.contains(dir)
            };
            let attr_path = work_tree.join(rel).join(".gitattributes");
            if let Some(contents) = read_work_tree_attr_file(&attr_path, tracked)? {
                attrs.add_file(dir, &contents);
            }
        }
        let info = read_optional(&git.common_dir().join("info").join("attributes"), false)?;
        attrs.info = attrs.parse(&info, true);
        Ok(attrs)
    }

    /// The raw `.gitattributes` files of the tree, keyed by their directory
    /// (empty for the root, otherwise `/`-separated without a trailing `/`).
    pub fn tree_files(&self) -> &[(Vec<u8>, Vec<u8>)] {
        &self.tree_files
    }

    /// The raw bytes loaded from `core.attributesFile` (empty if absent).
    pub(crate) fn global_bytes(&self) -> &[u8] {
        &self.global_bytes
    }

    /// The raw bytes loaded from `$GIT_DIR/info/attributes` (empty if absent).
    pub(crate) fn info_bytes(&self) -> &[u8] {
        &self.info_bytes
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
            ) && let Some(rules) = self.files.get(dir)
            {
                self.collect(rules, relative, &mut values);
            }
        }
        if let Some(root) = self.files.get(b"".as_slice()) {
            self.collect(root, &normalized, &mut values);
        }
        Ok(path_attrs(&values))
    }

    #[doc(hidden)]
    pub fn new(ignore_case: bool) -> Self {
        let mut attrs = Self {
            files: HashMap::new(),
            tree_files: Vec::new(),
            global_bytes: Vec::new(),
            info_bytes: Vec::new(),
            info: Vec::new(),
            macros: HashMap::new(),
            delegated_file_dirs: Vec::new(),
            ignore_case,
        };
        attrs.add_file(b"", b"[attr]binary -diff -merge -text");
        attrs
    }

    #[doc(hidden)]
    pub fn add_file(&mut self, dir: &[u8], contents: &[u8]) {
        let rules = self.parse(contents, dir.is_empty());
        if !rules.is_empty() {
            if rules
                .iter()
                .flat_map(|rule| &rule.assignments)
                .any(activates_delegated)
                && !self
                    .delegated_file_dirs
                    .iter()
                    .any(|existing| existing.as_slice() == dir)
            {
                self.delegated_file_dirs.push(dir.to_vec());
            }
            self.files.entry(dir.to_vec()).or_default().extend(rules);
        }
    }

    #[doc(hidden)]
    pub fn parse(&mut self, contents: &[u8], allow_macros: bool) -> Vec<Rule> {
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
                    if matches!(attr.value, Value::Set)
                        && let Some(body) = self.macros.get(&attr.name)
                    {
                        pending.extend(body);
                    }
                }
            }
        }
    }
}

fn info_attributes_path(repo_root: &Path) -> PathBuf {
    match super::colocate::resolve_git_dirs(repo_root) {
        Ok(dirs) => dirs.common_dir.join("info/attributes"),
        Err(_) => repo_root.join(".git/info/attributes"),
    }
}

#[doc(hidden)]
pub fn read_optional(path: &Path, follow_symlinks: bool) -> Result<Vec<u8>, CliError> {
    #[cfg(debug_assertions)]
    record_disk_attribute_read();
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

fn needs_git_path_expansion(file: &Path) -> bool {
    let bytes = file.as_os_str().as_encoded_bytes();
    bytes.first() == Some(&b'~') || bytes.starts_with(b"%(prefix)/")
}

fn read_work_tree_attr_file(path: &Path, must_exist: bool) -> Result<Option<Vec<u8>>, CliError> {
    #[cfg(debug_assertions)]
    record_disk_attribute_read();
    match read_bounded(path, MAX_ATTRIBUTES_FILE_BYTES) {
        Ok(BoundedFile::Bytes(bytes)) => Ok(Some(bytes)),
        Ok(BoundedFile::NotFound) if !must_exist => Ok(None),
        Ok(BoundedFile::NotFound) => Err(CliError::Io {
            path: path.to_owned(),
            source: io::Error::new(
                ErrorKind::NotFound,
                "tracked .gitattributes is missing from working tree",
            ),
        }),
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

fn relative_attr_dir(bytes: &[u8]) -> Result<PathBuf, CliError> {
    #[cfg(unix)]
    let path = {
        use std::ffi::OsStr;
        use std::os::unix::ffi::OsStrExt;
        Path::new(OsStr::from_bytes(bytes))
    };
    #[cfg(not(unix))]
    let path = Path::new(
        std::str::from_utf8(bytes)
            .map_err(|_| CliError::GitData("attribute directory path is not valid UTF-8"))?,
    );

    if path.as_os_str().is_empty() {
        return Err(CliError::GitData("attribute directory path is empty"));
    }
    for component in path.components() {
        match component {
            Component::Normal(_) => {}
            _ => {
                return Err(CliError::GitData(
                    "attribute directory path contains non-normal component",
                ));
            }
        }
    }
    Ok(path.to_path_buf())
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
    if let Some(rest) = line.strip_prefix(b"\"")
        && let Some((pattern, fields)) = unquote(rest)
    {
        return Some((Cow::Owned(pattern), fields));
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
    let value_of = |name: &[u8]| match get(name) {
        Some(Value::String(value)) => Some(value.clone()),
        Some(Value::Set) => Some(Vec::new()),
        _ => None,
    };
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
        filter: value_of(b"filter"),
        ident: active(b"ident"),
        encoding: value_of(b"working-tree-encoding"),
    }
}
