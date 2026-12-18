//! Setting up a Git repository beside ord at the same working-copy root.

use std::ffi::OsStr;
use std::fs::{self, File};
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};

use pqvcs_kernel::git::ObjectFormat;

use super::binary::Git;
use super::config::{self, GitConfig};
use crate::repo::{flush_dir, Repo};
use crate::CliError;

/// The bridge format version in `.sor/git/config`.
const FORMAT: &str = "1";
/// The line that hides the Repo_Dir from Git.
const EXCLUDE_LINE: &[u8] = b"/.sor/";
/// Maximum bytes read from `.git/info/exclude` before refusing as oversized.
const MAX_EXCLUDE_BYTES: usize = 1 << 20;

/// The contents of `.sor/git/config`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BridgeConfig {
    /// The Colocated_Git's object format.
    pub object_format: ObjectFormat,
}

/// Whether the Repository was colocated: `.sor/git/config` is present
/// (Requirement 4.8). It is written last, so a setup that stopped early
/// leaves the Bridge off.
pub fn is_colocated(repo: &Repo) -> bool {
    fs::symlink_metadata(config_path(repo)).is_ok_and(|meta| meta.is_file())
}

/// Reads `.sor/git/config`, or `None` when the Repository isn't colocated.
pub fn read_config(repo: &Repo) -> Result<Option<BridgeConfig>, CliError> {
    let path = config_path(repo);
    match fs::read(&path) {
        Ok(bytes) => parse_config(&bytes).map(Some),
        Err(source) if source.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(source) => Err(io_err(&path, source)),
    }
}

/// Runs the deterministic Git layout and history refusals of [`colocate`]
/// that need no Repository, so `ord init` can refuse before it publishes
/// `.sor` and `ord init --no-git` works right after a refusal. An unusable
/// Git binary or a missing `.git` passes: init handles those later.
pub fn preflight_init(root: &Path) -> Result<(), CliError> {
    let Ok(git) = Git::find(root) else {
        return Ok(());
    };
    let dot_git = root.join(".git");
    match fs::symlink_metadata(&dot_git) {
        Ok(meta) if meta.is_dir() => {}
        Ok(meta) if meta.is_file() => {
            return Err(CliError::NotColocatable(
                ".git is a file (a linked worktree or a submodule); run `ord init --no-git` to skip colocation",
            ));
        }
        Ok(_) => {
            return Err(CliError::NotColocatable(
                ".git is not a directory; run `ord init --no-git` to skip colocation",
            ))
        }
        Err(source) if source.kind() == io::ErrorKind::NotFound => return Ok(()),
        Err(source) => return Err(io_err(&dot_git, source)),
    }
    // Reading the configuration runs Git's ownership check before the
    // history probe, which names the Git directory explicitly.
    let git_config = config::read_uncached(&git)?;
    if let Some(layout) = UnsupportedLayout::of(&git_config) {
        return Err(CliError::NotColocatable(layout.reason(true)));
    }
    Ok(())
}

/// A Git configuration colocation refuses (Requirement 4.5), checked before
/// any history probe by both [`preflight_init`] and [`colocate`].
#[derive(Debug, Clone, Copy)]
enum UnsupportedLayout {
    Bare,
    Worktree,
}

impl UnsupportedLayout {
    fn of(git_config: &GitConfig) -> Option<Self> {
        if git_config.bare {
            Some(Self::Bare)
        } else if git_config.worktree.is_some() {
            Some(Self::Worktree)
        } else {
            None
        }
    }

    fn reason(self, no_git_hint: bool) -> &'static str {
        match (self, no_git_hint) {
            (Self::Bare, false) => "the Git repository is bare",
            (Self::Bare, true) => {
                "the Git repository is bare; run `ord init --no-git` to skip colocation"
            }
            (Self::Worktree, false) => "the Git repository sets core.worktree",
            (Self::Worktree, true) => {
                "the Git repository sets core.worktree; run `ord init --no-git` to skip colocation"
            }
        }
    }
}

/// Sets up colocation at the Repository's root (Requirements 4.2 to 4.5) and
/// returns the written `.sor/git/config`; a Repository that is already
/// colocated is left as it is. Every check runs before anything is written to
/// `.git`. Needs no signer: the first sync is recorded later by
/// `commands::finish`.
pub fn colocate(repo: &Repo) -> Result<BridgeConfig, CliError> {
    if let Some(existing) = read_config(repo)? {
        return Ok(existing);
    }
    let git =
        Git::find(repo.root()).map_err(|unavailable| CliError::NotColocatable(unavailable.0))?;
    let dot_git = repo.root().join(".git");
    match fs::symlink_metadata(&dot_git) {
        Ok(meta) if meta.is_dir() => {}
        Ok(meta) if meta.is_file() => {
            return Err(CliError::NotColocatable(
                ".git is a file (a linked worktree or a submodule)",
            ));
        }
        Ok(_) => return Err(CliError::NotColocatable(".git is not a directory")),
        Err(source) if source.kind() == io::ErrorKind::NotFound => {
            git.init(&[], repo.root())?;
        }
        Err(source) => return Err(io_err(&dot_git, source)),
    }

    let git_config = config::read(&git, repo)?;
    if let Some(layout) = UnsupportedLayout::of(&git_config) {
        return Err(CliError::NotColocatable(layout.reason(false)));
    }
    let bridge_dir = repo.dir().join("git");
    let no_hooks = bridge_dir.join("no-hooks");
    fs::create_dir_all(&no_hooks).map_err(|source| io_err(&no_hooks, source))?;
    git.init(
        &[OsStr::new("--bare"), OsStr::new("--template=")],
        &repo.dir().join(".git"),
    )?;
    add_exclude(&dot_git)?;
    let bridge = BridgeConfig {
        object_format: git_config.object_format,
    };
    write_config(&bridge_dir, &bridge)?;
    Ok(bridge)
}

fn config_path(repo: &Repo) -> PathBuf {
    repo.dir().join("git").join("config")
}

/// Appends `/.sor/` to `.git/info/exclude` unless a line already equals it.
fn add_exclude(dot_git: &Path) -> Result<(), CliError> {
    let path = dot_git.join("info").join("exclude");
    let mut file = open_exclude_file(dot_git, &path)?;
    let mut existing = Vec::new();
    Read::take(&mut file, (MAX_EXCLUDE_BYTES as u64).saturating_add(1))
        .read_to_end(&mut existing)
        .map_err(|source| io_err(&path, source))?;
    if existing.len() > MAX_EXCLUDE_BYTES {
        return Err(io_err(
            &path,
            io::Error::new(
                io::ErrorKind::InvalidData,
                "exclude file exceeds maximum size",
            ),
        ));
    }
    let present = existing
        .split(|&byte| byte == b'\n')
        .any(|line| line.strip_suffix(b"\r").unwrap_or(line) == EXCLUDE_LINE);
    if present {
        return Ok(());
    }
    let mut addition = Vec::new();
    if !existing.is_empty() && !existing.ends_with(b"\n") {
        addition.push(b'\n');
    }
    addition.extend_from_slice(EXCLUDE_LINE);
    addition.push(b'\n');
    file.write_all(&addition)
        .and_then(|()| file.sync_all())
        .map_err(|source| io_err(&path, source))
}

/// Validates `.git/info` without following symlinks and opens `.git/info/exclude`
/// once for both reading and appending, refusing symlinks, reparse points, and
/// non-regular files.
#[cfg(unix)]
fn open_exclude_file(dot_git: &Path, exclude_path: &Path) -> Result<File, CliError> {
    use rustix::fs::{mkdirat, open, openat, Mode, OFlags};
    use rustix::io::Errno;

    let info = dot_git.join("info");
    let dot_git_fd = open(
        dot_git,
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .map_err(|source| io_err(dot_git, io::Error::from(source)))?;
    match mkdirat(&dot_git_fd, "info", Mode::RWXU | Mode::RWXG | Mode::RWXO) {
        Ok(()) | Err(Errno::EXIST) => {}
        Err(source) => return Err(io_err(&info, io::Error::from(source))),
    }
    let info_fd = openat(
        &dot_git_fd,
        "info",
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .map_err(|source| io_err(&info, io::Error::from(source)))?;
    let exclude_fd = openat(
        &info_fd,
        "exclude",
        OFlags::RDWR
            | OFlags::CREATE
            | OFlags::APPEND
            | OFlags::NOFOLLOW
            | OFlags::NONBLOCK
            | OFlags::CLOEXEC,
        Mode::RUSR | Mode::WUSR | Mode::RGRP | Mode::WGRP | Mode::ROTH | Mode::WOTH,
    )
    .map_err(|source| io_err(exclude_path, io::Error::from(source)))?;
    let file = File::from(exclude_fd);
    let metadata = file
        .metadata()
        .map_err(|source| io_err(exclude_path, source))?;
    if !metadata.is_file() {
        return Err(io_err(
            exclude_path,
            io::Error::new(io::ErrorKind::InvalidData, "expected a regular file"),
        ));
    }
    Ok(file)
}

#[cfg(windows)]
fn open_exclude_file(dot_git: &Path, exclude_path: &Path) -> Result<File, CliError> {
    use std::fs::OpenOptions;
    use std::os::windows::fs::{MetadataExt, OpenOptionsExt};

    const FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x0020_0000;
    const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0000_0400;

    let info = dot_git.join("info");
    match fs::symlink_metadata(&info) {
        Ok(meta) => {
            if !meta.is_dir() || meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
                return Err(io_err(
                    &info,
                    io::Error::new(io::ErrorKind::InvalidData, "expected a directory"),
                ));
            }
        }
        Err(source) if source.kind() == io::ErrorKind::NotFound => {
            fs::create_dir(&info).map_err(|source| io_err(&info, source))?;
        }
        Err(source) => return Err(io_err(&info, source)),
    }
    let file = OpenOptions::new()
        .read(true)
        .append(true)
        .create(true)
        .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
        .open(exclude_path)
        .map_err(|source| io_err(exclude_path, source))?;
    let metadata = file
        .metadata()
        .map_err(|source| io_err(exclude_path, source))?;
    if !metadata.is_file() || metadata.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
        return Err(io_err(
            exclude_path,
            io::Error::new(io::ErrorKind::InvalidData, "expected a regular file"),
        ));
    }
    Ok(file)
}

#[cfg(not(any(unix, windows)))]
fn open_exclude_file(dot_git: &Path, exclude_path: &Path) -> Result<File, CliError> {
    use std::fs::OpenOptions;

    let info = dot_git.join("info");
    match fs::symlink_metadata(&info) {
        Ok(meta) if meta.is_dir() => {}
        Ok(_) => {
            return Err(io_err(
                &info,
                io::Error::new(io::ErrorKind::InvalidData, "expected a directory"),
            ));
        }
        Err(source) if source.kind() == io::ErrorKind::NotFound => {
            fs::create_dir(&info).map_err(|source| io_err(&info, source))?;
        }
        Err(source) => return Err(io_err(&info, source)),
    }
    let file = OpenOptions::new()
        .read(true)
        .append(true)
        .create(true)
        .open(exclude_path)
        .map_err(|source| io_err(exclude_path, source))?;
    let metadata = file
        .metadata()
        .map_err(|source| io_err(exclude_path, source))?;
    if !metadata.is_file() {
        return Err(io_err(
            exclude_path,
            io::Error::new(io::ErrorKind::InvalidData, "expected a regular file"),
        ));
    }
    Ok(file)
}

/// Writes `.sor/git/config` through a flushed temporary file and a rename.
fn write_config(bridge_dir: &Path, bridge: &BridgeConfig) -> Result<(), CliError> {
    let temporary = bridge_dir.join("config.tmp");
    let path = bridge_dir.join("config");
    let mut file = File::create(&temporary).map_err(|source| io_err(&temporary, source))?;
    file.write_all(render_config(bridge).as_bytes())
        .and_then(|()| file.sync_all())
        .map_err(|source| io_err(&temporary, source))?;
    drop(file);
    fs::rename(&temporary, &path).map_err(|source| io_err(&path, source))?;
    flush_dir(bridge_dir)
}

fn render_config(bridge: &BridgeConfig) -> String {
    format!(
        "format = {FORMAT}\nobject_format = {}\n",
        format_name(bridge.object_format)
    )
}

/// Parses `key = value` lines in the fixed order, LF endings, refusing
/// unknown, repeated or missing keys.
fn parse_config(bytes: &[u8]) -> Result<BridgeConfig, CliError> {
    const MALFORMED: CliError = CliError::GitData("malformed .sor/git/config");
    let text = std::str::from_utf8(bytes).map_err(|_| MALFORMED)?;
    let mut lines = text.strip_suffix('\n').ok_or(MALFORMED)?.split('\n');
    let format = lines
        .next()
        .and_then(|line| line.strip_prefix("format = "))
        .ok_or(MALFORMED)?;
    let object_format = lines
        .next()
        .and_then(|line| line.strip_prefix("object_format = "))
        .ok_or(MALFORMED)?;
    if lines.next().is_some() {
        return Err(MALFORMED);
    }
    if format != FORMAT {
        return Err(CliError::GitData("unsupported .sor/git/config format"));
    }
    let object_format = match object_format {
        "sha1" => ObjectFormat::Sha1,
        "sha256" => ObjectFormat::Sha256,
        _ => return Err(MALFORMED),
    };
    Ok(BridgeConfig { object_format })
}

fn format_name(format: ObjectFormat) -> &'static str {
    match format {
        ObjectFormat::Sha1 => "sha1",
        ObjectFormat::Sha256 => "sha256",
    }
}

fn io_err(path: &Path, source: io::Error) -> CliError {
    CliError::Io {
        path: path.to_path_buf(),
        source,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::git::binary::test_support::{isolate_git_env, real_git, EnvGuard, TestDir};
    use pqvcs_kernel::crypto::keys::Profile;
    use pqvcs_kernel::hash::HashAlgorithm;
    use std::collections::BTreeMap;

    /// Every file and directory under `path` (or `path` itself, if a file).
    fn tree(path: &Path) -> BTreeMap<PathBuf, Option<Vec<u8>>> {
        let mut out = BTreeMap::new();
        if path.is_file() {
            out.insert(PathBuf::new(), Some(fs::read(path).unwrap()));
            return out;
        }
        let mut pending = vec![path.to_path_buf()];
        while let Some(next) = pending.pop() {
            for entry in fs::read_dir(&next).unwrap() {
                let entry = entry.unwrap().path();
                let relative = entry.strip_prefix(path).unwrap().to_path_buf();
                if entry.is_dir() {
                    out.insert(relative, None);
                    pending.push(entry);
                } else {
                    out.insert(relative, Some(fs::read(&entry).unwrap()));
                }
            }
        }
        out
    }

    fn git_ok(dir: &Path, args: &[&str]) -> String {
        let out = real_git(dir, args);
        assert!(out.status.success(), "git {args:?}: {out:?}");
        String::from_utf8(out.stdout).unwrap()
    }

    fn sor_repo(root: &Path) -> Repo {
        fs::create_dir_all(root).unwrap();
        Repo::init(root, HashAlgorithm::Sha384, Profile::Default).unwrap()
    }

    fn isolated(name: &str) -> (TestDir, EnvGuard) {
        let dir = TestDir::new(name);
        let mut env = EnvGuard::new();
        isolate_git_env(&mut env, dir.path());
        env.remove("ORD_GIT");
        for (key, value) in [
            ("gc.auto", "0"),
            ("core.fsmonitor", "false"),
            ("maintenance.auto", "false"),
        ] {
            git_ok(dir.path(), &["config", "--global", key, value]);
        }
        (dir, env)
    }

    fn assert_set_up(repo: &Repo, format: &str) {
        let root = repo.root();
        assert!(is_colocated(repo));
        assert_eq!(
            fs::read(config_path(repo)).unwrap(),
            format!("format = 1\nobject_format = {format}\n").into_bytes()
        );
        assert!(!repo.dir().join("git").join("config.tmp").exists());
        let no_hooks = repo.dir().join("git").join("no-hooks");
        assert!(fs::read_dir(no_hooks).unwrap().next().is_none());
        let marker = repo.dir().join(".git");
        let bare = git_ok(&marker, &["rev-parse", "--is-bare-repository"]);
        assert_eq!(bare.trim(), "true");
        assert!(
            !marker.join("hooks").exists(),
            "marker has no template hooks"
        );
        let exclude = fs::read(root.join(".git").join("info").join("exclude")).unwrap();
        let lines = exclude
            .split(|&b| b == b'\n')
            .filter(|line| *line == EXCLUDE_LINE)
            .count();
        assert_eq!(lines, 1, "{}", String::from_utf8_lossy(&exclude));
        assert_eq!(git_ok(root, &["status", "--porcelain"]), "");
        let ignored = git_ok(root, &["status", "--porcelain", "--ignored"]);
        assert_eq!(
            ignored,
            "!! .sor/
"
        );
        assert_eq!(git_ok(root, &["clean", "-ndx"]), "");
        assert_eq!(git_ok(root, &["clean", "-ndX"]), "");
    }

    #[test]
    fn a_missing_git_is_created_and_set_up() {
        let (dir, _env) = isolated("colocate-missing");
        let repo = sor_repo(&dir.path().join("repo"));
        assert!(!is_colocated(&repo));
        assert_eq!(read_config(&repo).unwrap(), None);

        let bridge = colocate(&repo).unwrap();
        assert_eq!(bridge.object_format, ObjectFormat::Sha1);
        assert!(repo.root().join(".git").join("HEAD").is_file());
        assert_set_up(&repo, "sha1");
        assert_eq!(read_config(&repo).unwrap(), Some(bridge));
    }

    #[test]
    fn git_init_honors_the_users_default_object_format() {
        let (dir, _env) = isolated("colocate-sha256-default");
        git_ok(
            dir.path(),
            &["config", "--global", "init.defaultObjectFormat", "sha256"],
        );
        // Git before 2.42 has no `init.defaultObjectFormat`, so there is no
        // user default to honor (the bridge supports Git 2.34 and later).
        let probe = dir.path().join("probe");
        git_ok(dir.path(), &["init", "-q", probe.to_str().unwrap()]);
        if git_ok(&probe, &["rev-parse", "--show-object-format"]).trim() != "sha256" {
            return;
        }
        let repo = sor_repo(&dir.path().join("repo"));

        assert_eq!(colocate(&repo).unwrap().object_format, ObjectFormat::Sha256);
        assert_set_up(&repo, "sha256");
    }

    #[test]
    fn an_existing_empty_git_is_used_and_the_exclude_line_added_once() {
        let (dir, _env) = isolated("colocate-existing");
        let root = dir.path().join("repo");
        fs::create_dir_all(&root).unwrap();
        git_ok(&root, &["init", "--quiet", "--object-format=sha256"]);
        let exclude = root.join(".git").join("info").join("exclude");
        fs::write(&exclude, b"# mine\r\n*.log").unwrap();
        let git_config = fs::read(root.join(".git").join("config")).unwrap();
        let hooks = tree(&root.join(".git").join("hooks"));
        let repo = sor_repo(&root);

        assert_eq!(colocate(&repo).unwrap().object_format, ObjectFormat::Sha256);
        assert_set_up(&repo, "sha256");
        let expected = b"# mine\r\n*.log\n/.sor/\n";
        assert_eq!(fs::read(&exclude).unwrap(), expected);
        assert_eq!(
            fs::read(root.join(".git").join("config")).unwrap(),
            git_config
        );
        assert_eq!(tree(&root.join(".git").join("hooks")), hooks);

        // Already colocated: nothing is redone.
        let before = tree(&root.join(".git"));
        colocate(&repo).unwrap();
        assert_eq!(tree(&root.join(".git")), before);

        // A setup that stopped before writing `.sor/git/config` is redone
        // without a second exclude line.
        fs::remove_file(config_path(&repo)).unwrap();
        colocate(&repo).unwrap();
        assert_set_up(&repo, "sha256");
        assert_eq!(fs::read(&exclude).unwrap(), expected);
    }

    type Layout = fn(&Path, &Path);

    fn gitfile(root: &Path, elsewhere: &Path) {
        fs::write(
            root.join(".git"),
            format!("gitdir: {}\n", elsewhere.display()),
        )
        .unwrap();
    }

    fn bare(root: &Path, _: &Path) {
        git_ok(root, &["init", "--quiet", "--bare", ".git"]);
    }

    fn worktree(root: &Path, elsewhere: &Path) {
        git_ok(root, &["init", "--quiet"]);
        git_ok(
            root,
            &["config", "core.worktree", elsewhere.to_str().unwrap()],
        );
    }

    fn commits(root: &Path, _: &Path) {
        git_ok(root, &["init", "--quiet"]);
        git_ok(root, &["commit", "--quiet", "--allow-empty", "-m", "first"]);
    }

    #[test]
    fn unsupported_layouts_are_refused_with_git_unchanged() {
        let (dir, _env) = isolated("colocate-refused");
        let elsewhere = dir.path().join("elsewhere");
        fs::create_dir_all(&elsewhere).unwrap();
        let cases: [(&str, Layout, &str); 3] = [
            (
                "gitfile",
                gitfile,
                "cannot colocate with Git: .git is a file",
            ),
            (
                "bare",
                bare,
                "cannot colocate with Git: the Git repository is bare",
            ),
            (
                "worktree",
                worktree,
                "cannot colocate with Git: the Git repository sets core.worktree",
            ),
        ];
        for (name, layout, reason) in cases {
            let root = dir.path().join(name);
            fs::create_dir_all(&root).unwrap();
            layout(&root, &elsewhere);
            let before = tree(&root.join(".git"));
            let repo = sor_repo(&root);

            let error = colocate(&repo).unwrap_err();
            assert!(error.to_string().contains(reason), "{name}: {error}");
            assert_eq!(tree(&root.join(".git")), before, "{name}: .git changed");
            assert!(!is_colocated(&repo), "{name}");
            assert!(!repo.dir().join(".git").exists(), "{name}: marker written");
            assert!(!repo.dir().join("git").join("no-hooks").exists(), "{name}");
        }
    }

    fn worktree_with_commits(root: &Path, elsewhere: &Path) {
        commits(root, elsewhere);
        git_ok(root, &["config", "core.worktree", root.to_str().unwrap()]);
    }

    fn bare_with_commits(root: &Path, elsewhere: &Path) {
        commits(root, elsewhere);
        git_ok(root, &["config", "core.bare", "true"]);
    }

    #[test]
    fn preflight_names_an_unsupported_layout_before_existing_history() {
        let (dir, _env) = isolated("preflight-layout");
        let elsewhere = dir.path().join("elsewhere");
        fs::create_dir_all(&elsewhere).unwrap();
        let cases: [(&str, Layout, &str); 2] = [
            ("bare", bare_with_commits, "the Git repository is bare"),
            (
                "worktree",
                worktree_with_commits,
                "the Git repository sets core.worktree",
            ),
        ];
        for (name, layout, reason) in cases {
            let root = dir.path().join(name);
            fs::create_dir_all(&root).unwrap();
            layout(&root, &elsewhere);
            let before = tree(&root.join(".git"));

            let error = preflight_init(&root).unwrap_err();
            let message = error.to_string();
            assert!(message.contains(reason), "{name}: {message}");
            assert!(message.contains("ord init --no-git"), "{name}: {message}");
            assert_eq!(tree(&root.join(".git")), before, "{name}: .git changed");
        }
    }

    #[cfg(not(windows))]
    #[test]
    fn preflight_ownership_refusal_stops_before_the_history_probe() {
        use crate::git::binary::test_support::{fake_git, shell_quote};
        let (dir, mut env) = isolated("preflight-ownership");
        let root = dir.path().join("repo");
        fs::create_dir_all(root.join(".git")).unwrap();
        let probe = dir.path().join("probe-invoked");
        let script = format!(
            "#!/bin/sh\nfor arg in \"$@\"; do\n    if [ \"$arg\" = version ]; then\n        echo 'git version 2.40.0'\n        exit 0\n    fi\n    if [ \"$arg\" = rev-parse ]; then\n        echo 'fatal: unsafe repository' >&2\n        exit 128\n    fi\n    if [ \"$arg\" = config ] || [ \"$arg\" = rev-list ]; then\n        echo reached > {}\n        exit 0\n    fi\ndone\nexit 0\n",
            shell_quote(&probe)
        );
        env.set("ORD_GIT", fake_git(dir.path(), "git", &script, ""));

        match preflight_init(&root) {
            Err(CliError::Git { command, .. }) => assert_eq!(command, "rev-parse"),
            other => panic!("expected ownership discovery failure, got {other:?}"),
        }
        assert!(
            !probe.exists(),
            "Git config or history ran before the ownership check"
        );
    }

    #[test]
    fn unavailable_git_is_refused_before_git_init() {
        let (dir, mut env) = isolated("colocate-no-git");
        env.set("ORD_GIT", dir.path().join("missing-git"));
        let repo = sor_repo(&dir.path().join("repo"));

        let error = colocate(&repo).unwrap_err();
        assert!(matches!(error, CliError::NotColocatable(_)), "{error}");
        assert!(!repo.root().join(".git").exists());
        assert!(!is_colocated(&repo));
    }

    #[test]
    fn bridge_config_round_trips_and_refuses_anything_else() {
        for object_format in [ObjectFormat::Sha1, ObjectFormat::Sha256] {
            let bridge = BridgeConfig { object_format };
            assert_eq!(
                parse_config(render_config(&bridge).as_bytes()).unwrap(),
                bridge
            );
        }
        let malformed: [&[u8]; 11] = [
            b"",
            b"format = 1\nobject_format = sha1",
            b"format = 1\r\nobject_format = sha1\r\n",
            b"object_format = sha1\nformat = 1\n",
            b"format = 1\nformat = 1\nobject_format = sha1\n",
            b"format = 1\nobject_format = sha1\nobject_format = sha1\n",
            b"format = 1\nobject_format = sha1\nextra = 1\n",
            b"format = 1\nobject_format = md5\n",
            b"format = 1\n",
            b"format = 2\nobject_format = sha1\n",
            b"format=1\nobject_format=sha1\n",
        ];
        for bad in malformed {
            let result = parse_config(bad);
            let shown = String::from_utf8_lossy(bad);
            assert!(matches!(result, Err(CliError::GitData(_))), "{shown}");
        }
    }

    #[test]
    fn a_malformed_bridge_config_is_an_error_not_off() {
        let (dir, _env) = isolated("colocate-malformed");
        let repo = sor_repo(&dir.path().join("repo"));
        fs::create_dir_all(repo.dir().join("git")).unwrap();
        fs::write(config_path(&repo), b"format = 9\n").unwrap();
        assert!(is_colocated(&repo));
        assert!(matches!(read_config(&repo), Err(CliError::GitData(_))));
        assert!(matches!(colocate(&repo), Err(CliError::GitData(_))));
    }

    #[test]
    fn colocate_creates_missing_info_dir_and_exclude_file() {
        let (dir, _env) = isolated("colocate-missing-info");
        let root = dir.path().join("repo");
        fs::create_dir_all(&root).unwrap();
        git_ok(&root, &["init", "--quiet"]);
        let info = root.join(".git").join("info");
        if info.exists() {
            fs::remove_dir_all(&info).unwrap();
        }
        let repo = sor_repo(&root);

        colocate(&repo).unwrap();
        assert_set_up(&repo, "sha1");
        assert_eq!(fs::read(info.join("exclude")).unwrap(), b"/.sor/\n");
    }

    #[test]
    fn colocate_refuses_oversized_exclude_file() {
        let (dir, _env) = isolated("colocate-oversized-exclude");
        let root = dir.path().join("repo");
        fs::create_dir_all(&root).unwrap();
        git_ok(&root, &["init", "--quiet"]);
        let exclude = root.join(".git").join("info").join("exclude");
        let oversized = vec![b'a'; MAX_EXCLUDE_BYTES + 1];
        fs::write(&exclude, &oversized).unwrap();
        let repo = sor_repo(&root);

        let err = colocate(&repo).unwrap_err();
        assert!(matches!(err, CliError::Io { .. }), "{err}");
        assert!(!is_colocated(&repo));
        assert_eq!(fs::read(&exclude).unwrap(), oversized);
    }

    #[cfg(unix)]
    #[test]
    fn colocate_refuses_symlinked_exclude_file() {
        use std::os::unix::fs::symlink;

        let (dir, _env) = isolated("colocate-symlink-exclude");
        let root = dir.path().join("repo");
        fs::create_dir_all(&root).unwrap();
        git_ok(&root, &["init", "--quiet"]);
        let outside = dir.path().join("outside-marker");
        fs::write(&outside, b"initial\n").unwrap();
        let exclude = root.join(".git").join("info").join("exclude");
        let _ = fs::remove_file(&exclude);
        symlink(&outside, &exclude).unwrap();
        let repo = sor_repo(&root);

        let err = colocate(&repo).unwrap_err();
        assert!(matches!(err, CliError::Io { .. }), "{err}");
        assert!(!is_colocated(&repo));
        assert_eq!(fs::read(&outside).unwrap(), b"initial\n");
    }

    #[cfg(unix)]
    #[test]
    fn colocate_refuses_symlinked_info_dir() {
        use std::os::unix::fs::symlink;

        let (dir, _env) = isolated("colocate-symlink-info");
        let root = dir.path().join("repo");
        fs::create_dir_all(&root).unwrap();
        git_ok(&root, &["init", "--quiet"]);
        let outside_info = dir.path().join("outside-info");
        fs::create_dir_all(&outside_info).unwrap();
        let info = root.join(".git").join("info");
        if info.exists() {
            fs::remove_dir_all(&info).unwrap();
        }
        symlink(&outside_info, &info).unwrap();
        let repo = sor_repo(&root);

        let err = colocate(&repo).unwrap_err();
        assert!(matches!(err, CliError::Io { .. }), "{err}");
        assert!(!is_colocated(&repo));
        assert!(!outside_info.join("exclude").exists());
    }

    #[cfg(unix)]
    #[test]
    fn colocate_refuses_fifo_exclude_file() {
        use rustix::fs::{mkfifoat, Mode, CWD};

        let (dir, _env) = isolated("colocate-fifo-exclude");
        let root = dir.path().join("repo");
        fs::create_dir_all(&root).unwrap();
        git_ok(&root, &["init", "--quiet"]);
        let exclude = root.join(".git").join("info").join("exclude");
        let _ = fs::remove_file(&exclude);
        mkfifoat(CWD, &exclude, Mode::RUSR | Mode::WUSR).unwrap();
        let repo = sor_repo(&root);

        let err = colocate(&repo).unwrap_err();
        assert!(matches!(err, CliError::Io { .. }), "{err}");
        assert!(!is_colocated(&repo));
    }
}
