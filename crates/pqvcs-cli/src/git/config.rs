//! Git settings used by the bridge.

use std::ffi::OsStr;
use std::fs::{self, File};
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::time::UNIX_EPOCH;

use pqvcs_kernel::git::ObjectFormat;
use pqvcs_kernel::regular_file::{read_bounded, BoundedFile};

use super::binary::Git;
use super::MAX_GIT_CONFIG_BYTES;
use crate::display::escape;
use crate::repo::Repo;
use crate::CliError;

/// The `core.autocrlf` setting.
#[derive(Debug)]
pub enum AutoCrlf {
    /// Do not imply line-ending conversion.
    False,
    /// Normalize on input and use CRLF on checkout.
    True,
    /// Normalize on input only.
    Input,
}

/// The line ending requested by Git config or attributes.
#[derive(Debug, PartialEq, Eq)]
pub enum Eol {
    /// Use the platform's native line ending.
    Native,
    /// Use LF.
    Lf,
    /// Use CRLF.
    Crlf,
}

/// The Git ref storage backend.
#[derive(Debug)]
pub enum RefStorage {
    /// Loose and packed ref files.
    Files,
    /// The reftable backend.
    Reftable,
}

/// Effective Git configuration for a colocated repository.
#[derive(Debug)]
pub struct GitConfig {
    /// Automatic line-ending conversion mode.
    pub autocrlf: AutoCrlf,
    /// Default working-tree line ending for text files.
    pub eol: Eol,
    /// Whether Git checks out symlinks as symlinks.
    pub symlinks: bool,
    /// Whether Git treats paths as case-insensitive.
    pub ignorecase: bool,
    /// The configured commit identity name, if set.
    pub name: Option<Vec<u8>>,
    /// The configured commit identity email, if set.
    pub email: Option<Vec<u8>>,
    /// The global excludes file to read, if any.
    pub excludes_file: Option<PathBuf>,
    /// The global attributes file, if configured.
    pub attributes_file: Option<PathBuf>,
    /// The repository's Git object ID format.
    pub object_format: ObjectFormat,
    /// The ref storage backend.
    pub ref_storage: RefStorage,
    /// Whether sparse checkout is enabled in Git config.
    pub sparse_checkout: bool,
    /// The explicit work tree setting, if present.
    pub worktree: Option<Vec<u8>>,
    /// Whether Git considers the repository bare.
    pub bare: bool,
}

/// Reads the effective Git configuration for the repository.
pub fn read(git: &Git, repo: &Repo) -> Result<GitConfig, CliError> {
    let cache_path = repo.dir().join("git").join("config-cache");
    let binary = stat_key(git.exe()).map_err(|e| io_err(git.exe(), e))?;
    if let Some(cache) = read_cache(&cache_path) {
        if cache.version == git.version() && cache_key_matches(&cache, &binary) {
            return Ok(cache.config);
        }
    }

    // Refuse non-regular or oversized `.git/config` before invoking Git, which
    // would otherwise block indefinitely on a FIFO or read unbounded config.
    check_repo_config_regular(git.git_dir())?;
    // A fresh reading first lets Git discover the repository itself, so its
    // ownership check can refuse a repository owned by someone else.
    git.check_discovery()?;
    let version = git.version();
    let output = git.run(
        &[
            OsStr::new("config"),
            OsStr::new("-z"),
            OsStr::new("--list"),
            OsStr::new("--show-origin"),
        ],
        b"",
    )?;
    let entries = parse_config_output(&output)?;
    let files = config_files(&entries, repo.root())?;
    let candidates = config_candidates(git.exe());
    let config = effective_config(&entries)?;
    let cache = Cache {
        version,
        binary,
        files,
        candidates,
        home: env_bytes("HOME"),
        xdg_config_home: env_bytes("XDG_CONFIG_HOME"),
        git_config_nosystem: env_bytes("GIT_CONFIG_NOSYSTEM"),
        userprofile: env_bytes("USERPROFILE"),
        config,
    };
    write_cache(&cache_path, &cache)?;
    Ok(cache.config)
}

/// The version in a valid configuration cache for `root` and `exe`, without
/// starting Git. This is the cache lookup half of Requirement 3.6: the binary
/// and every configuration file or candidate must still have the recorded
/// path, size and modification time, and the environment that selects those
/// files must be unchanged.
pub(crate) fn cached_version(root: &Path, exe: &Path) -> Option<(u32, u32, u32)> {
    let cache_path = root.join(".sor").join("git").join("config-cache");
    let cache = read_cache(&cache_path)?;
    let binary = stat_key(exe).ok()?;
    cache_key_matches(&cache, &binary).then_some(cache.version)
}

/// Reads a still-valid cached configuration without starting Git. The cache
/// ties its version to the Git binary's file key, so an unchanged binary and
/// unchanged configuration inputs make the cached version the binary's
/// version. Returns `None` when anything does not match; the caller can then
/// use [`read`] for a fresh reading.
pub(crate) fn read_cache_valid(repo: &Repo) -> Option<GitConfig> {
    let cache_path = repo.dir().join("git").join("config-cache");
    let cache = read_cache(&cache_path)?;
    if let Some(selected) = super::binary::selected_executable() {
        if selected != cache.binary.path {
            return None;
        }
    }
    let binary = stat_key(&cache.binary.path).ok()?;
    cache_key_matches(&cache, &binary).then_some(cache.config)
}

/// Whether the non-version parts of a cache key still match the filesystem
/// and the environment that chooses Git's configuration files.
fn cache_key_matches(cache: &Cache, binary: &FileKey) -> bool {
    let files_match = cache
        .files
        .iter()
        .all(|expected| stat_key(&expected.path).is_ok_and(|current| current == *expected));
    let candidates_match = cache
        .candidates
        .iter()
        .all(|expected| stat_key(&expected.path).ok() == expected.key);
    let environment_matches = cache.home == env_bytes("HOME")
        && cache.xdg_config_home == env_bytes("XDG_CONFIG_HOME")
        && cache.git_config_nosystem == env_bytes("GIT_CONFIG_NOSYSTEM")
        && cache.userprofile == env_bytes("USERPROFILE");
    cache.binary == *binary && files_match && candidates_match && environment_matches
}

/// Reads the effective Git configuration without a Repository or its cache,
/// for checks that run before `.sor` exists. Like a fresh [`read`], it first
/// lets Git discover the repository itself, so its ownership check can
/// refuse a repository owned by someone else before any repository-controlled
/// configuration is processed.
pub fn read_uncached(git: &Git) -> Result<GitConfig, CliError> {
    check_repo_config_regular(git.git_dir())?;
    git.check_discovery()?;
    let output = git.run(
        &[
            OsStr::new("config"),
            OsStr::new("-z"),
            OsStr::new("--list"),
            OsStr::new("--show-origin"),
        ],
        b"",
    )?;
    effective_config(&parse_config_output(&output)?)
}

/// One NUL-terminated origin/key/value pair in `git config -z` output.
#[derive(Debug)]
struct ConfigEntry {
    origin: Vec<u8>,
    key: Vec<u8>,
    value: Vec<u8>,
    has_value: bool,
}

/// One file whose identity keys a cached Git configuration reading.
#[derive(Debug, Clone, PartialEq, Eq)]
struct FileKey {
    path: PathBuf,
    size: u64,
    mtime_ns: u128,
}

/// One configuration file Git would read if it existed, with its stat key
/// when it existed at the reading and an absent marker when it did not.
#[derive(Debug)]
struct CandidateFile {
    path: PathBuf,
    key: Option<FileKey>,
}

/// The serialized configuration cache.
#[derive(Debug)]
struct Cache {
    version: (u32, u32, u32),
    binary: FileKey,
    files: Vec<FileKey>,
    candidates: Vec<CandidateFile>,
    home: Option<Vec<u8>>,
    xdg_config_home: Option<Vec<u8>>,
    git_config_nosystem: Option<Vec<u8>>,
    userprofile: Option<Vec<u8>>,
    config: GitConfig,
}

/// Parses `git config -z --list --show-origin` output.
fn parse_config_output(output: &[u8]) -> Result<Vec<ConfigEntry>, CliError> {
    let mut rest = output;
    let mut entries = Vec::new();
    while !rest.is_empty() {
        let (origin, after_origin) =
            nul_field(rest).ok_or(CliError::GitData("malformed git config output"))?;
        rest = after_origin;
        let (entry, after_entry) =
            nul_field(rest).ok_or(CliError::GitData("malformed git config output"))?;
        rest = after_entry;
        let (key, value, has_value) = match entry.iter().position(|b| *b == b'\n') {
            Some(position) => {
                let (key, tail) = entry.split_at(position);
                let value = tail
                    .strip_prefix(b"\n")
                    .ok_or(CliError::GitData("malformed git config output"))?;
                (key.to_vec(), value.to_vec(), true)
            }
            None => (entry.to_vec(), Vec::new(), false),
        };
        if key.is_empty() {
            return Err(CliError::GitData("malformed git config output"));
        }
        entries.push(ConfigEntry {
            origin: origin.to_vec(),
            key,
            value,
            has_value,
        });
    }
    Ok(entries)
}

/// Splits one NUL-terminated field into the field and the remaining input.
fn nul_field(bytes: &[u8]) -> Option<(&[u8], &[u8])> {
    let position = bytes.iter().position(|b| *b == 0)?;
    let (field, tail) = bytes.split_at(position);
    let rest = tail.strip_prefix(&[0])?;
    Some((field, rest))
}

/// Applies the keys the bridge reads, in the order Git reports them. Later
/// entries win, matching Git's configuration precedence.
fn effective_config(entries: &[ConfigEntry]) -> Result<GitConfig, CliError> {
    let mut config = GitConfig {
        autocrlf: AutoCrlf::False,
        eol: Eol::Native,
        symlinks: true,
        ignorecase: false,
        name: None,
        email: None,
        excludes_file: default_config_file("ignore"),
        attributes_file: default_config_file("attributes"),
        object_format: ObjectFormat::Sha1,
        ref_storage: RefStorage::Files,
        sparse_checkout: false,
        worktree: None,
        bare: false,
    };
    for entry in entries {
        let key = ascii_lower(&entry.key);
        if key == b"core.autocrlf" {
            config.autocrlf = parse_entry_autocrlf(entry)?;
        } else if key == b"core.eol" {
            config.eol = parse_eol(&entry.value)?;
        } else if key == b"core.symlinks" {
            config.symlinks = parse_entry_bool(entry)?;
        } else if key == b"core.ignorecase" {
            config.ignorecase = parse_entry_bool(entry)?;
        } else if key == b"user.name" {
            config.name = Some(entry.value.clone());
        } else if key == b"user.email" {
            config.email = Some(entry.value.clone());
        } else if key == b"core.excludesfile" {
            config.excludes_file = optional_config_path(entry)?;
        } else if key == b"core.attributesfile" {
            config.attributes_file = optional_config_path(entry)?;
        } else if key == b"extensions.objectformat" {
            config.object_format = parse_object_format(&entry.value)?;
        } else if key == b"extensions.refstorage" {
            config.ref_storage = parse_ref_storage(&entry.value)?;
        } else if key == b"core.sparsecheckout" {
            config.sparse_checkout = parse_entry_bool(entry)?;
        } else if key == b"core.worktree" {
            config.worktree = Some(entry.value.clone());
        } else if key == b"core.bare" {
            config.bare = parse_entry_bool(entry)?;
        }
    }
    Ok(config)
}

/// The file keys for every distinct `file:` origin in the config output.
fn config_files(entries: &[ConfigEntry], root: &Path) -> Result<Vec<FileKey>, CliError> {
    let mut files = Vec::new();
    let mut seen: Vec<PathBuf> = Vec::new();
    for entry in entries {
        let Some(raw_path) = entry.origin.strip_prefix(b"file:") else {
            continue;
        };
        let path = path_from_bytes(raw_path)?;
        let path = if path.is_absolute() {
            path
        } else {
            root.join(path)
        };
        if seen.contains(&path) {
            continue;
        }
        // shortcut: a change in a file reached through include.path whose including file didn't change is seen only when another file changes; upgrade by recording included files too.
        seen.push(path.clone());
        let key = stat_key(&path).map_err(|e| io_err(&path, e))?;
        files.push(key);
    }
    Ok(files)
}

/// The files Git would read configuration from if they existed, each with
/// its stat key or an absent marker. `--show-origin` names only files that
/// supplied an entry, so a file missing or empty at the reading is invisible
/// there; keying the candidates makes one appearing later a cache mismatch.
fn config_candidates(exe: &Path) -> Vec<CandidateFile> {
    let mut raw: Vec<PathBuf> = Vec::new();
    if let Some(home) = home_dir() {
        raw.push(home.join(".gitconfig"));
    }
    if let Some(xdg_config) = default_config_file("config") {
        raw.push(xdg_config);
    }
    if !system_config_disabled() {
        raw.extend(system_config_paths(exe));
    }
    let mut candidates = Vec::new();
    for path in raw {
        if candidates.iter().any(|c: &CandidateFile| c.path == path) {
            continue;
        }
        let key = stat_key(&path).ok();
        candidates.push(CandidateFile { path, key });
    }
    candidates
}

/// Whether Git skips the system-wide configuration file. An unparseable
/// value counts as unset so the system candidates stay keyed.
fn system_config_disabled() -> bool {
    crate::env::var_os("GIT_CONFIG_NOSYSTEM")
        .and_then(|value| parse_bool(value.as_encoded_bytes()).ok())
        .unwrap_or(false)
}

/// The system-wide configuration paths Git may read. Unix builds read
/// `/etc/gitconfig` unless compiled for a different sysconfdir, so the
/// install root derived from the binary covers custom prefixes; Git for
/// Windows reads `<install>/etc/gitconfig`.
fn system_config_paths(exe: &Path) -> Vec<PathBuf> {
    let mut paths = Vec::new();
    #[cfg(unix)]
    paths.push(PathBuf::from("/etc/gitconfig"));
    let mut root = exe.parent();
    while let Some(dir) = root {
        let install_component = dir.file_name().is_some_and(|name| {
            matches!(
                ascii_lower(name.as_encoded_bytes()).as_slice(),
                b"bin" | b"cmd" | b"mingw64" | b"mingw32" | b"ucrt64" | b"clang64" | b"clangarm64"
            )
        });
        if !install_component {
            break;
        }
        root = dir.parent();
    }
    if let Some(dir) = root {
        paths.push(dir.join("etc").join("gitconfig"));
    }
    paths
}

/// An environment variable's raw bytes, keeping unset distinct from empty.
fn env_bytes(name: &str) -> Option<Vec<u8>> {
    crate::env::var_os(name).map(|value| value.as_encoded_bytes().to_vec())
}

/// The file's size and modification time in nanoseconds since the Unix epoch.
fn stat_key(path: &Path) -> io::Result<FileKey> {
    let metadata = fs::metadata(path)?;
    let mtime_ns = metadata
        .modified()?
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos();
    Ok(FileKey {
        path: path.to_path_buf(),
        size: metadata.len(),
        mtime_ns,
    })
}

/// Parses one Boolean-valued config entry. A key written without `=` is
/// true, while an explicitly empty value follows Git's normal false rules.
fn parse_entry_bool(entry: &ConfigEntry) -> Result<bool, CliError> {
    if entry.has_value {
        parse_bool(&entry.value)
    } else {
        Ok(true)
    }
}

/// Parses Git's Boolean syntax: an explicitly empty value is false, words
/// are case-insensitive, and a number is true when nonzero.
fn parse_bool(value: &[u8]) -> Result<bool, CliError> {
    if value.is_empty() {
        return Ok(false);
    }
    let lower = ascii_lower(value);
    match lower.as_slice() {
        b"true" | b"yes" | b"on" => Ok(true),
        b"false" | b"no" | b"off" => Ok(false),
        _ => std::str::from_utf8(&lower)
            .ok()
            .and_then(|text| text.parse::<i64>().ok())
            .map(|number| number != 0)
            .ok_or(CliError::GitData("invalid Git boolean setting")),
    }
}

/// Parses one `core.autocrlf` entry, including the no-`=` Boolean form.
fn parse_entry_autocrlf(entry: &ConfigEntry) -> Result<AutoCrlf, CliError> {
    if entry.has_value && ascii_lower(&entry.value) == b"input" {
        return Ok(AutoCrlf::Input);
    }
    match parse_entry_bool(entry)? {
        true => Ok(AutoCrlf::True),
        false => Ok(AutoCrlf::False),
    }
}

/// Parses `core.eol`.
fn parse_eol(value: &[u8]) -> Result<Eol, CliError> {
    match ascii_lower(value).as_slice() {
        b"native" => Ok(Eol::Native),
        b"lf" => Ok(Eol::Lf),
        b"crlf" => Ok(Eol::Crlf),
        _ => Err(CliError::GitData("invalid core.eol")),
    }
}

/// Parses `extensions.objectFormat`.
fn parse_object_format(value: &[u8]) -> Result<ObjectFormat, CliError> {
    match ascii_lower(value).as_slice() {
        b"sha1" => Ok(ObjectFormat::Sha1),
        b"sha256" => Ok(ObjectFormat::Sha256),
        _ => Err(CliError::GitData("invalid extensions.objectFormat")),
    }
}

/// Parses `extensions.refStorage`.
fn parse_ref_storage(value: &[u8]) -> Result<RefStorage, CliError> {
    match ascii_lower(value).as_slice() {
        b"files" => Ok(RefStorage::Files),
        b"reftable" => Ok(RefStorage::Reftable),
        _ => Err(CliError::GitData("invalid extensions.refStorage")),
    }
}

/// ASCII-lowercases a key or enum value.
fn ascii_lower(bytes: &[u8]) -> Vec<u8> {
    bytes.iter().map(|b| b.to_ascii_lowercase()).collect()
}

/// The default global config-data file named by git-config(1).
fn default_config_file(name: &str) -> Option<PathBuf> {
    if let Some(xdg) = crate::env::var_os("XDG_CONFIG_HOME").filter(|value| !value.is_empty()) {
        return Some(PathBuf::from(xdg).join("git").join(name));
    }
    home_dir().map(|home| home.join(".config").join("git").join(name))
}

/// Parses a pathname-valued setting. As in Git, an empty value disables the
/// setting rather than naming the current directory.
fn optional_config_path(entry: &ConfigEntry) -> Result<Option<PathBuf>, CliError> {
    if entry.value.is_empty() {
        Ok(None)
    } else {
        expand_tilde_path(&entry.value).map(Some)
    }
}

/// Expands a leading `~/` in a configured path and converts it to a host path.
fn expand_tilde_path(bytes: &[u8]) -> Result<PathBuf, CliError> {
    if bytes == b"~" {
        if let Some(home) = home_dir() {
            return Ok(home);
        }
    }
    let rest = bytes
        .strip_prefix(b"~/")
        .or_else(|| bytes.strip_prefix(b"~\\"));
    if let (Some(rest), Some(mut home)) = (rest, home_dir()) {
        if !rest.is_empty() {
            home.push(path_from_bytes(rest)?);
        }
        return Ok(home);
    }
    path_from_bytes(bytes)
}

/// The user's home directory for Git's default config paths.
fn home_dir() -> Option<PathBuf> {
    crate::env::var_os("HOME")
        .filter(|value| !value.is_empty())
        .or_else(|| crate::env::var_os("USERPROFILE").filter(|value| !value.is_empty()))
        .map(PathBuf::from)
}

/// Converts Git's bytes to a path. Unix paths are byte-exact; Windows paths
/// must be valid UTF-8 because Windows OS strings are Unicode.
fn path_from_bytes(bytes: &[u8]) -> Result<PathBuf, CliError> {
    #[cfg(unix)]
    {
        use std::os::unix::ffi::OsStringExt;
        Ok(PathBuf::from(std::ffi::OsString::from_vec(bytes.to_vec())))
    }
    #[cfg(not(unix))]
    {
        String::from_utf8(bytes.to_vec())
            .map(PathBuf::from)
            .map_err(|_| CliError::GitData("non-UTF-8 Git path"))
    }
}

/// Reads and parses a cache file, returning `None` for any unreadable or
/// malformed cache because the cache is rebuildable.
fn check_repo_config_regular(git_dir: &Path) -> Result<(), CliError> {
    let path = git_dir.join("config");
    match read_bounded(&path, MAX_GIT_CONFIG_BYTES) {
        Ok(BoundedFile::Bytes(_) | BoundedFile::NotFound) => Ok(()),
        Ok(BoundedFile::NotRegular) => Err(CliError::GitData(".git/config is not a regular file")),
        Ok(BoundedFile::TooLarge) => Err(CliError::GitData(".git/config exceeds size limit")),
        Err(source) => Err(io_err(&path, source)),
    }
}

fn read_cache(path: &Path) -> Option<Cache> {
    let BoundedFile::Bytes(bytes) = read_bounded(path, MAX_GIT_CONFIG_BYTES).ok()? else {
        return None;
    };
    parse_cache(&bytes)
}

/// Writes the cache deterministically as `key = value` lines.
fn write_cache(path: &Path, cache: &Cache) -> Result<(), CliError> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).map_err(|e| io_err(parent, e))?;
    }
    let mut file = File::create(path).map_err(|e| io_err(path, e))?;
    file.write_all(render_cache(cache).as_bytes())
        .and_then(|()| file.sync_all())
        .map_err(|e| io_err(path, e))
}

/// Renders the cache. Arbitrary bytes use `display::escape`, so the text is
/// printable ASCII even when a path or identity is not.
fn render_cache(cache: &Cache) -> String {
    let mut out = String::new();
    line(&mut out, "format", "1");
    line(
        &mut out,
        "version",
        &format!(
            "{}.{}.{}",
            cache.version.0, cache.version.1, cache.version.2
        ),
    );
    line(&mut out, "binary", &render_file_key(&cache.binary));
    line(
        &mut out,
        "autocrlf",
        match cache.config.autocrlf {
            AutoCrlf::False => "false",
            AutoCrlf::True => "true",
            AutoCrlf::Input => "input",
        },
    );
    line(
        &mut out,
        "eol",
        match cache.config.eol {
            Eol::Native => "native",
            Eol::Lf => "lf",
            Eol::Crlf => "crlf",
        },
    );
    line(&mut out, "symlinks", bool_text(cache.config.symlinks));
    line(&mut out, "ignorecase", bool_text(cache.config.ignorecase));
    line(&mut out, "name", &render_option_bytes(&cache.config.name));
    line(&mut out, "email", &render_option_bytes(&cache.config.email));
    line(
        &mut out,
        "excludes_file",
        &render_option_path(&cache.config.excludes_file),
    );
    line(
        &mut out,
        "attributes_file",
        &render_option_path(&cache.config.attributes_file),
    );
    line(
        &mut out,
        "object_format",
        match cache.config.object_format {
            ObjectFormat::Sha1 => "sha1",
            ObjectFormat::Sha256 => "sha256",
        },
    );
    line(
        &mut out,
        "ref_storage",
        match cache.config.ref_storage {
            RefStorage::Files => "files",
            RefStorage::Reftable => "reftable",
        },
    );
    line(
        &mut out,
        "sparse_checkout",
        bool_text(cache.config.sparse_checkout),
    );
    line(
        &mut out,
        "worktree",
        &render_option_bytes(&cache.config.worktree),
    );
    line(&mut out, "bare", bool_text(cache.config.bare));
    line(&mut out, "home", &render_option_bytes(&cache.home));
    line(
        &mut out,
        "xdg_config_home",
        &render_option_bytes(&cache.xdg_config_home),
    );
    line(
        &mut out,
        "git_config_nosystem",
        &render_option_bytes(&cache.git_config_nosystem),
    );
    line(
        &mut out,
        "userprofile",
        &render_option_bytes(&cache.userprofile),
    );
    for file in &cache.files {
        line(&mut out, "file", &render_file_key(file));
    }
    for candidate in &cache.candidates {
        line(&mut out, "candidate", &render_candidate(candidate));
    }
    out
}

/// Appends one `key = value` line.
fn line(out: &mut String, key: &str, value: &str) {
    out.push_str(key);
    out.push_str(" = ");
    out.push_str(value);
    out.push('\n');
}

/// Renders a Boolean cache value.
fn bool_text(value: bool) -> &'static str {
    if value {
        "true"
    } else {
        "false"
    }
}

/// Renders optional raw bytes without ambiguity for an empty or `-` value.
fn render_option_bytes(value: &Option<Vec<u8>>) -> String {
    match value {
        Some(bytes) => format!("some {}", escape(bytes)),
        None => "none".to_owned(),
    }
}

/// Renders an optional path byte-wise.
fn render_option_path(value: &Option<PathBuf>) -> String {
    match value {
        Some(path) => format!("some {}", escape(path.as_os_str().as_encoded_bytes())),
        None => "none".to_owned(),
    }
}

/// Renders a file key in the design's `file = size mtime path` form.
fn render_file_key(file: &FileKey) -> String {
    format!(
        "{} {} {}",
        file.size,
        file.mtime_ns,
        escape(file.path.as_os_str().as_encoded_bytes())
    )
}

/// Renders one candidate file as `present <size> <mtime> <path>` or
/// `absent <path>`.
fn render_candidate(candidate: &CandidateFile) -> String {
    match &candidate.key {
        Some(key) => format!("present {}", render_file_key(key)),
        None => format!(
            "absent {}",
            escape(candidate.path.as_os_str().as_encoded_bytes())
        ),
    }
}

/// Parses a cache file. Anything unexpected makes the whole cache invalid.
fn parse_cache(bytes: &[u8]) -> Option<Cache> {
    let text = std::str::from_utf8(bytes).ok()?;
    let body = text.strip_suffix('\n')?;
    let mut format = None;
    let mut version = None;
    let mut binary = None;
    let mut autocrlf = None;
    let mut eol = None;
    let mut symlinks = None;
    let mut ignorecase = None;
    let mut name = None;
    let mut email = None;
    let mut excludes_file = None;
    let mut attributes_file = None;
    let mut object_format = None;
    let mut ref_storage = None;
    let mut sparse_checkout = None;
    let mut worktree = None;
    let mut bare = None;
    let mut home = None;
    let mut xdg_config_home = None;
    let mut git_config_nosystem = None;
    let mut userprofile = None;
    let mut files = Vec::new();
    let mut candidates = Vec::new();

    for text_line in body.split('\n') {
        let (key, value) = text_line.split_once(" = ")?;
        match key {
            "format" => set_once(&mut format, parse_exact_bool_or_u64(value, "1")?)?,
            "version" => set_once(&mut version, parse_cache_version(value)?)?,
            "binary" => set_once(&mut binary, parse_file_key(value)?)?,
            "autocrlf" => set_once(&mut autocrlf, parse_cache_autocrlf(value)?)?,
            "eol" => set_once(&mut eol, parse_cache_eol(value)?)?,
            "symlinks" => set_once(&mut symlinks, parse_cache_bool(value)?)?,
            "ignorecase" => set_once(&mut ignorecase, parse_cache_bool(value)?)?,
            "name" => set_once(&mut name, parse_option_bytes(value)?)?,
            "email" => set_once(&mut email, parse_option_bytes(value)?)?,
            "excludes_file" => set_once(&mut excludes_file, parse_option_path(value)?)?,
            "attributes_file" => set_once(&mut attributes_file, parse_option_path(value)?)?,
            "object_format" => set_once(&mut object_format, parse_cache_object_format(value)?)?,
            "ref_storage" => set_once(&mut ref_storage, parse_cache_ref_storage(value)?)?,
            "sparse_checkout" => set_once(&mut sparse_checkout, parse_cache_bool(value)?)?,
            "worktree" => set_once(&mut worktree, parse_option_bytes(value)?)?,
            "bare" => set_once(&mut bare, parse_cache_bool(value)?)?,
            "home" => set_once(&mut home, parse_option_bytes(value)?)?,
            "xdg_config_home" => set_once(&mut xdg_config_home, parse_option_bytes(value)?)?,
            "git_config_nosystem" => {
                set_once(&mut git_config_nosystem, parse_option_bytes(value)?)?
            }
            "userprofile" => set_once(&mut userprofile, parse_option_bytes(value)?)?,
            "file" => files.push(parse_file_key(value)?),
            "candidate" => candidates.push(parse_candidate(value)?),
            _ => return None,
        }
    }
    if format != Some(1) {
        return None;
    }
    Some(Cache {
        version: version?,
        binary: binary?,
        files,
        candidates,
        home: home?,
        xdg_config_home: xdg_config_home?,
        git_config_nosystem: git_config_nosystem?,
        userprofile: userprofile?,
        config: GitConfig {
            autocrlf: autocrlf?,
            eol: eol?,
            symlinks: symlinks?,
            ignorecase: ignorecase?,
            name: name?,
            email: email?,
            excludes_file: excludes_file?,
            attributes_file: attributes_file?,
            object_format: object_format?,
            ref_storage: ref_storage?,
            sparse_checkout: sparse_checkout?,
            worktree: worktree?,
            bare: bare?,
        },
    })
}

/// Sets an optional cache field once.
fn set_once<T>(slot: &mut Option<T>, value: T) -> Option<()> {
    if slot.replace(value).is_some() {
        return None;
    }
    Some(())
}

/// Parses the cache format marker as either text `1` or nothing.
fn parse_exact_bool_or_u64(value: &str, expected: &str) -> Option<u64> {
    if value == expected {
        Some(1)
    } else {
        None
    }
}

/// Parses a cached version triplet.
fn parse_cache_version(value: &str) -> Option<(u32, u32, u32)> {
    let mut parts = value.split('.');
    let major = parse_u32(parts.next()?)?;
    let minor = parse_u32(parts.next()?)?;
    let patch = parse_u32(parts.next()?)?;
    if parts.next().is_some() {
        return None;
    }
    Some((major, minor, patch))
}

/// Parses a decimal `u32` with digits only.
fn parse_u32(value: &str) -> Option<u32> {
    (!value.is_empty() && value.bytes().all(|b| b.is_ascii_digit()))
        .then(|| value.parse().ok())
        .flatten()
}

/// Parses a strict cache Boolean.
fn parse_cache_bool(value: &str) -> Option<bool> {
    match value {
        "true" => Some(true),
        "false" => Some(false),
        _ => None,
    }
}

/// Parses a cached autocrlf value.
fn parse_cache_autocrlf(value: &str) -> Option<AutoCrlf> {
    match value {
        "false" => Some(AutoCrlf::False),
        "true" => Some(AutoCrlf::True),
        "input" => Some(AutoCrlf::Input),
        _ => None,
    }
}

/// Parses a cached EOL value.
fn parse_cache_eol(value: &str) -> Option<Eol> {
    match value {
        "native" => Some(Eol::Native),
        "lf" => Some(Eol::Lf),
        "crlf" => Some(Eol::Crlf),
        _ => None,
    }
}

/// Parses a cached object format.
fn parse_cache_object_format(value: &str) -> Option<ObjectFormat> {
    match value {
        "sha1" => Some(ObjectFormat::Sha1),
        "sha256" => Some(ObjectFormat::Sha256),
        _ => None,
    }
}

/// Parses a cached ref storage value.
fn parse_cache_ref_storage(value: &str) -> Option<RefStorage> {
    match value {
        "files" => Some(RefStorage::Files),
        "reftable" => Some(RefStorage::Reftable),
        _ => None,
    }
}

/// Parses optional escaped bytes.
fn parse_option_bytes(value: &str) -> Option<Option<Vec<u8>>> {
    if value == "none" {
        return Some(None);
    }
    let escaped = value.strip_prefix("some ")?;
    unescape(escaped.as_bytes()).map(Some)
}

/// Parses an optional escaped path.
fn parse_option_path(value: &str) -> Option<Option<PathBuf>> {
    match parse_option_bytes(value)? {
        Some(bytes) => path_from_bytes(&bytes).ok().map(Some),
        None => Some(None),
    }
}

/// Parses `<size> <mtime ns> <escaped path>`.
fn parse_file_key(value: &str) -> Option<FileKey> {
    let (size, rest) = value.split_once(' ')?;
    let (mtime_ns, escaped_path) = rest.split_once(' ')?;
    let bytes = unescape(escaped_path.as_bytes())?;
    Some(FileKey {
        path: path_from_bytes(&bytes).ok()?,
        size: size.parse().ok()?,
        mtime_ns: mtime_ns.parse().ok()?,
    })
}

/// Parses `present <size> <mtime ns> <escaped path>` or `absent <escaped path>`.
fn parse_candidate(value: &str) -> Option<CandidateFile> {
    if let Some(rest) = value.strip_prefix("present ") {
        let key = parse_file_key(rest)?;
        return Some(CandidateFile {
            path: key.path.clone(),
            key: Some(key),
        });
    }
    let escaped = value.strip_prefix("absent ")?;
    let bytes = unescape(escaped.as_bytes())?;
    Some(CandidateFile {
        path: path_from_bytes(&bytes).ok()?,
        key: None,
    })
}

/// Decodes the exact escaping produced by `display::escape`.
fn unescape(bytes: &[u8]) -> Option<Vec<u8>> {
    let mut out = Vec::with_capacity(bytes.len());
    let mut input = bytes.iter().copied();
    while let Some(byte) = input.next() {
        if byte != b'\\' {
            out.push(byte);
            continue;
        }
        match input.next()? {
            b'\\' => out.push(b'\\'),
            b'x' => {
                let high = input.next()?;
                let low = input.next()?;
                out.push(hex_pair(high, low)?);
            }
            _ => return None,
        }
    }
    Some(out)
}

/// Parses two hexadecimal digits as one byte.
fn hex_pair(high: u8, low: u8) -> Option<u8> {
    let pair = [high, low];
    let text = std::str::from_utf8(&pair).ok()?;
    u8::from_str_radix(text, 16).ok()
}

/// A path-based I/O error in this module.
fn io_err(path: &Path, source: io::Error) -> CliError {
    CliError::Io {
        path: path.to_path_buf(),
        source,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::git::binary::test_support::{
        fake_git, isolate_git_env, real_git, EnvGuard, TestDir,
    };
    use crate::repo::Repo;
    use pqvcs_kernel::crypto::keys::Profile;
    use pqvcs_kernel::hash::HashAlgorithm;
    use std::fs;

    #[cfg(not(windows))]
    use crate::git::binary::test_support::shell_quote;

    /// Initializes a scratch Git repository and a colocated SOR layout.
    fn init_repos(root: &Path) -> Repo {
        fs::create_dir_all(root).unwrap();
        let init = real_git(root, &["init", "--quiet", "--template="]);
        assert!(init.status.success(), "{init:?}");
        Repo::init(root, HashAlgorithm::Sha384, Profile::Default).unwrap()
    }

    /// Removes Windows' verbatim canonical-path prefix for use in a batch file.
    #[cfg(windows)]
    fn batch_path(path: &Path) -> String {
        let text = path.to_string_lossy().into_owned();
        text.strip_prefix(r"\\?\")
            .map_or_else(|| text.clone(), str::to_owned)
    }

    /// A wrapper around the real Git binary. Once `marker` exists, every
    /// invocation fails loudly, proving whether a later cache read ran Git.
    fn cached_probe_git(dir: &Path, real: &Path, marker: &Path) -> PathBuf {
        #[cfg(not(windows))]
        let unix = format!(
            "#!/bin/sh\nif [ -e {} ]; then\n    echo 'wrapper disabled' >&2\n    exit 42\nfi\nexec {} \"$@\"\n",
            shell_quote(marker),
            shell_quote(real)
        );
        #[cfg(not(windows))]
        let windows = String::new();
        #[cfg(windows)]
        let unix = String::new();
        #[cfg(windows)]
        let windows = format!(
            "@echo off\r\nif exist \"{}\" (\r\n  echo wrapper disabled 1>&2\r\n  exit /b 42\r\n)\r\n\"{}\" %*\r\nexit /b %ERRORLEVEL%\r\n",
            batch_path(marker),
            batch_path(real)
        );
        fake_git(dir, "git-probe", &unix, &windows)
    }

    /// A fake Git that accepts `version`, refuses ownership discovery, and
    /// writes `probe` if `config` is ever invoked.
    fn ownership_refusing_git(dir: &Path, probe: &Path) -> PathBuf {
        #[cfg(not(windows))]
        let unix = format!(
            "#!/bin/sh\nfor arg in \"$@\"; do\n    if [ \"$arg\" = version ]; then\n        echo 'git version 2.40.0'\n        exit 0\n    fi\n    if [ \"$arg\" = rev-parse ]; then\n        echo 'fatal: unsafe repository' >&2\n        exit 128\n    fi\n    if [ \"$arg\" = config ]; then\n        echo reached > {}\n        exit 0\n    fi\ndone\nexit 0\n",
            shell_quote(probe)
        );
        #[cfg(not(windows))]
        let windows = String::new();
        #[cfg(windows)]
        let unix = String::new();
        #[cfg(windows)]
        let windows = format!(
            "@echo off\r\n:scan\r\nif \"%~1\"==\"\" exit /b 0\r\nif \"%~1\"==\"version\" (\r\n  echo git version 2.40.0\r\n  exit /b 0\r\n)\r\nif \"%~1\"==\"rev-parse\" (\r\n  echo fatal: unsafe repository 1>&2\r\n  exit /b 128\r\n)\r\nif \"%~1\"==\"config\" (\r\n  echo reached>\"{}\"\r\n  exit /b 0\r\n)\r\nshift\r\ngoto scan\r\n",
            batch_path(probe)
        );
        fake_git(dir, "git", &unix, &windows)
    }

    fn config_output(entries: &[(&[u8], &[u8])]) -> Vec<u8> {
        let mut out = Vec::new();
        for (key, value) in entries {
            out.extend_from_slice(b"file:x\0");
            out.extend_from_slice(key);
            out.push(b'\n');
            out.extend_from_slice(value);
            out.push(0);
        }
        out
    }

    fn effective_from(entries: &[(&[u8], &[u8])]) -> Result<GitConfig, CliError> {
        effective_config(&parse_config_output(&config_output(entries)).unwrap())
    }

    fn sample_cache() -> Cache {
        Cache {
            version: (2, 40, 0),
            binary: FileKey {
                path: PathBuf::from("git"),
                size: 1,
                mtime_ns: 2,
            },
            files: Vec::new(),
            candidates: Vec::new(),
            home: None,
            xdg_config_home: None,
            git_config_nosystem: None,
            userprofile: None,
            config: GitConfig {
                autocrlf: AutoCrlf::False,
                eol: Eol::Native,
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
            },
        }
    }

    #[test]
    fn git_boolean_and_enum_spellings_follow_git_syntax() {
        for (spelling, want) in [
            (&b"true"[..], true),
            (b"YES", true),
            (b"On", true),
            (b"1", true),
            (b"-1", true),
            (b"false", false),
            (b"no", false),
            (b"OFF", false),
            (b"0", false),
            (b"", false),
        ] {
            assert_eq!(parse_bool(spelling).unwrap(), want, "{spelling:?}");
        }
        for spelling in [b"maybe".as_slice(), b"2x"] {
            assert!(
                matches!(
                    parse_bool(spelling),
                    Err(CliError::GitData("invalid Git boolean setting"))
                ),
                "{spelling:?}"
            );
        }

        let input = ConfigEntry {
            origin: b"file:x".to_vec(),
            key: b"core.autocrlf".to_vec(),
            value: b"INPUT".to_vec(),
            has_value: true,
        };
        assert!(matches!(
            parse_entry_autocrlf(&input).unwrap(),
            AutoCrlf::Input
        ));
    }

    #[test]
    fn git_config_enums_invalid_values_and_precedence_are_checked() {
        let cfg = effective_from(&[
            (b"extensions.objectFormat", b"sha256"),
            (b"extensions.refStorage", b"reftable"),
        ])
        .unwrap();
        assert_eq!(cfg.object_format, ObjectFormat::Sha256);
        assert!(matches!(cfg.ref_storage, RefStorage::Reftable));

        for (key, value, error) in [
            (&b"core.eol"[..], &b"foo"[..], "invalid core.eol"),
            (
                b"extensions.objectformat",
                b"md5",
                "invalid extensions.objectFormat",
            ),
            (
                b"extensions.refstorage",
                b"x",
                "invalid extensions.refStorage",
            ),
            (b"core.bare", b"maybe", "invalid Git boolean setting"),
        ] {
            let result = effective_from(&[(key, value)]);
            assert!(
                matches!(result, Err(CliError::GitData(message)) if message == error),
                "{key:?}={value:?}: {result:?}"
            );
        }

        let cfg =
            effective_from(&[(b"core.autocrlf", b"true"), (b"core.autocrlf", b"false")]).unwrap();
        assert!(matches!(cfg.autocrlf, AutoCrlf::False));
        let cfg =
            effective_from(&[(b"core.autocrlf", b"false"), (b"core.autocrlf", b"input")]).unwrap();
        assert!(matches!(cfg.autocrlf, AutoCrlf::Input));

        let mixed_key = effective_from(&[(b"Core.AutoCRLF", b"yes")]).unwrap();
        assert!(matches!(mixed_key.autocrlf, AutoCrlf::True));
    }

    #[test]
    fn malformed_z_config_output_is_rejected() {
        for output in [
            b"file:x\0core.bare\ntrue".as_slice(),
            b"file:x\0\nvalue\0",
            b"file:x",
        ] {
            assert!(
                matches!(
                    parse_config_output(output),
                    Err(CliError::GitData("malformed git config output"))
                ),
                "{output:?}"
            );
        }
    }

    #[test]
    fn malformed_config_cache_text_is_rejected_as_a_whole() {
        let rendered = render_cache(&sample_cache());
        assert!(parse_cache(rendered.as_bytes()).is_some());

        let truncated = &rendered[..rendered.len() - 1];
        assert!(parse_cache(truncated.as_bytes()).is_none());
        let duplicate = format!("{rendered}bare = false\n");
        assert!(parse_cache(duplicate.as_bytes()).is_none());
        let unknown = format!("{rendered}surprise = 1\n");
        assert!(parse_cache(unknown.as_bytes()).is_none());
        let missing = rendered.replacen("bare = false\n", "", 1);
        assert!(parse_cache(missing.as_bytes()).is_none());
        let broken_escape = rendered.replacen("home = none", "home = some \\xzz", 1);
        assert_ne!(broken_escape, rendered);
        assert!(parse_cache(broken_escape.as_bytes()).is_none());
        let mut not_utf8 = rendered.as_bytes().to_vec();
        not_utf8.push(0xff);
        assert!(parse_cache(&not_utf8).is_none());
    }

    #[test]
    fn boolean_keys_distinguish_missing_and_explicit_empty_values() {
        let missing = effective_config(
            &parse_config_output(b"file:x\0core.bare\0file:x\0core.autocrlf\0").unwrap(),
        )
        .unwrap();
        assert!(missing.bare);
        assert!(matches!(missing.autocrlf, AutoCrlf::True));

        let empty = effective_config(
            &parse_config_output(b"file:x\0core.bare\n\0file:x\0core.autocrlf\n\0").unwrap(),
        )
        .unwrap();
        assert!(!empty.bare);
        assert!(matches!(empty.autocrlf, AutoCrlf::False));

        let empty_path =
            effective_config(&parse_config_output(b"file:x\0core.excludesfile\n\0").unwrap())
                .unwrap();
        assert_eq!(empty_path.excludes_file, None);
    }

    #[test]
    fn cache_is_reused_without_git_and_refreshed_for_config_or_binary_change() {
        let dir = TestDir::new("config-cache");
        let root = dir.path().join("repo");
        let mut env = EnvGuard::new();
        isolate_git_env(&mut env, dir.path());
        env.remove("ORD_GIT");

        let repo = init_repos(&root);
        let real = Git::find(&root).unwrap().exe().to_path_buf();
        let bin_dir = dir.path().join("bin");
        fs::create_dir(&bin_dir).unwrap();
        let marker = dir.path().join("git-disabled");
        let wrapped = cached_probe_git(&bin_dir, &real, &marker);
        env.set("ORD_GIT", &wrapped);
        let git = Git::find(&root).unwrap();

        let first = read(&git, &repo).unwrap();
        let cache = repo.dir().join("git").join("config-cache");
        assert!(cache.exists());
        fs::write(&marker, b"disabled").unwrap();

        let second = read(&git, &repo).unwrap();
        assert_eq!(format!("{first:?}"), format!("{second:?}"));
        assert!(read_cache_valid(&repo).is_some());

        env.set("ORD_GIT", &real);
        assert!(
            read_cache_valid(&repo).is_none(),
            "a different selected Git installation must not reuse the cache"
        );
        env.set("ORD_GIT", dir.path().join("missing-git"));
        assert!(
            read_cache_valid(&repo).is_some(),
            "an unavailable Git leaves the last matching configuration usable"
        );
        env.set("ORD_GIT", &wrapped);
        assert!(read_cache_valid(&repo).is_some());

        let config_path = root.join(".git").join("config");
        let mut changed = fs::read(&config_path).unwrap();
        changed.extend_from_slice(b"\n; changed\n");
        fs::write(&config_path, changed).unwrap();
        let stale_after_config = read(&git, &repo);
        assert!(
            matches!(stale_after_config, Err(CliError::Git { .. })),
            "config change should force a fresh, now-failing Git invocation: {stale_after_config:?}"
        );

        fs::remove_file(&marker).unwrap();
        read(&git, &repo).unwrap();

        fs::write(&marker, b"disabled").unwrap();
        let mut binary = fs::OpenOptions::new().append(true).open(&wrapped).unwrap();
        use std::io::Write;
        binary.write_all(b"\n# changed\n").unwrap();
        drop(binary);
        let stale_after_binary = read(&git, &repo);
        assert!(
            matches!(stale_after_binary, Err(CliError::Git { .. })),
            "binary change should force a fresh, now-failing Git invocation: {stale_after_binary:?}"
        );
    }

    #[test]
    fn find_reuses_cached_version_without_starting_git() {
        let dir = TestDir::new("version-cache");
        let root = dir.path().join("repo");
        let mut env = EnvGuard::new();
        isolate_git_env(&mut env, dir.path());
        env.remove("ORD_GIT");

        let repo = init_repos(&root);
        let real = Git::find(&root).unwrap().exe().to_path_buf();
        let bin_dir = dir.path().join("bin");
        fs::create_dir(&bin_dir).unwrap();
        let marker = dir.path().join("git-disabled");
        let wrapped = cached_probe_git(&bin_dir, &real, &marker);
        env.set("ORD_GIT", &wrapped);
        let git = Git::find(&root).unwrap();
        read(&git, &repo).unwrap();

        fs::write(&marker, b"disabled").unwrap();
        let cached = Git::find(&root).unwrap();
        assert_eq!(cached.version(), git.version());
        read(&cached, &repo).unwrap();
    }

    #[test]
    fn appearing_global_gitconfig_invalidates_cache() {
        let dir = TestDir::new("config-appears");
        let root = dir.path().join("repo");
        let mut env = EnvGuard::new();
        isolate_git_env(&mut env, dir.path());
        env.remove("ORD_GIT");

        let repo = init_repos(&root);
        let git = Git::find(&root).unwrap();

        let first = read(&git, &repo).unwrap();
        assert_eq!(first.name, None);
        assert!(repo.dir().join("git").join("config-cache").exists());

        fs::write(
            dir.path().join(".gitconfig"),
            b"[user]\n\tname = Cache Appeared\n",
        )
        .unwrap();
        let second = read(&git, &repo).unwrap();
        assert_eq!(second.name, Some(b"Cache Appeared".to_vec()));
    }

    #[test]
    fn home_change_moves_excludes_file_in_cache() {
        let dir = TestDir::new("config-home-move");
        let root = dir.path().join("repo");
        let home1 = dir.path().join("home1");
        let home2 = dir.path().join("home2");
        fs::create_dir_all(&home1).unwrap();
        fs::create_dir_all(&home2).unwrap();
        let mut env = EnvGuard::new();
        isolate_git_env(&mut env, &home1);
        env.remove("ORD_GIT");
        env.remove("XDG_CONFIG_HOME");

        let repo = init_repos(&root);
        let git = Git::find(&root).unwrap();

        let first = read(&git, &repo).unwrap();
        assert_eq!(
            first.excludes_file,
            Some(home1.join(".config").join("git").join("ignore"))
        );

        env.set("HOME", &home2);
        let second = read(&git, &repo).unwrap();
        assert_eq!(
            second.excludes_file,
            Some(home2.join(".config").join("git").join("ignore"))
        );
    }

    #[test]
    fn ownership_refusal_stops_before_config_read() {
        let dir = TestDir::new("ownership-refusal");
        let root = dir.path().join("repo");
        let mut env = EnvGuard::new();
        isolate_git_env(&mut env, dir.path());
        let repo = init_repos(&root);
        let probe = dir.path().join("config-invoked");
        let fake = ownership_refusing_git(dir.path(), &probe);
        env.set("ORD_GIT", &fake);
        let git = Git::find(&root).unwrap();

        let result = read(&git, &repo);
        match result {
            Err(CliError::Git {
                command, stderr, ..
            }) => {
                assert_eq!(command, "rev-parse");
                assert!(
                    stderr.contains("unsafe repository"),
                    "stderr did not preserve the discovery failure"
                );
            }
            other => panic!("expected ownership discovery failure, got {other:?}"),
        }
        assert!(!probe.exists(), "git config ran despite ownership refusal");
    }

    #[test]
    fn check_repo_config_regular_rejects_oversized_and_non_regular_files() {
        let dir = TestDir::new("config-bounded");
        let git_dir = dir.path().join(".git");
        fs::create_dir_all(&git_dir).unwrap();
        let cfg = git_dir.join("config");

        check_repo_config_regular(&git_dir).unwrap();

        File::create(&cfg)
            .unwrap()
            .set_len(MAX_GIT_CONFIG_BYTES + 1)
            .unwrap();
        assert!(matches!(
            check_repo_config_regular(&git_dir),
            Err(CliError::GitData(_))
        ));
        fs::remove_file(&cfg).unwrap();

        #[cfg(unix)]
        {
            use rustix::fs::{mkfifoat, Mode, CWD};
            use std::os::unix::fs::symlink;

            mkfifoat(CWD, &cfg, Mode::RUSR | Mode::WUSR).unwrap();
            assert!(matches!(
                check_repo_config_regular(&git_dir),
                Err(CliError::GitData(_))
            ));
            fs::remove_file(&cfg).unwrap();

            symlink("/dev/null", &cfg).unwrap();
            assert!(matches!(
                check_repo_config_regular(&git_dir),
                Err(CliError::GitData(_))
            ));
            fs::remove_file(&cfg).unwrap();
        }
    }
}
