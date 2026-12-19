// Feature: m3-colocated-git, Property 17: Ignore rules match Git's
//!
//! For any set of `.gitignore` files, `.git/info/exclude` and
//! `core.excludesFile` contents, and any untracked path, the CLI ignores the
//! path exactly when `git check-ignore --no-index` does, and never records
//! anything under `.sor` (Requirements 5.1, 5.2).
//!
//! Task 4.1's colocation is not merged yet, so each case makes the
//! Colocated_Git itself: a real `git init` beside a hand-written
//! `.sor/git/config`, the Mark_Config of Requirement 4.4. The Snapshot is then
//! observed through `ord status`, whose `changes:` list is the Tree's paths, so
//! one run covers the read of Git's exclude files and the hiding of `.sor` at
//! once.

use std::collections::BTreeSet;
use std::ffi::OsStr;
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::sync::atomic::{AtomicUsize, Ordering};

use proptest::prelude::*;

use crate::common::{self, assert_checked_action, Sor};
use crate::git_common::{git, init_git, isolate_git};

const CASES: u32 = 100;

/// Files each case makes, so that both answers, "ignored" and "recorded", are
/// common enough to be interesting.
const MIN_FILES: usize = 8;
const MAX_FILES: usize = 15;

/// The Mark_Config colocation writes (Requirement 4.4). Task 4.1 writes it;
/// this test writes it by hand.
const MARK_CONFIG: &str = "format = 1\nobject_format = sha1\n";

/// Paths no ignore rule may let in: `.sor` holds the Repository's own files,
/// which never belong in a Tree (Requirement 5.2).
const SOR_PATHS: &[&str] = &[".sor/prop-probe/one", ".sor/prop-probe/two"];

/// Git's private directory, which the Snapshot must skip as well.
const GIT_DIR: &str = ".git";

/// The Repository's own directory.
const SOR_DIR: &str = ".sor";

/// Names a generated path can end in, chosen to overlap the pattern segments.
const NAMES: &[&str] = &[
    "a",
    "b",
    "c",
    "ab",
    "a.o",
    "b.o",
    "keep.o",
    "notes.txt",
    "x.log",
    "b.log",
    "data",
];

/// Directories a generated path can sit in, `""` being the root, repeated so
/// that root paths stay common.
const DIRS: &[&str] = &["", "", "a", "b", "ab", "sub", "sub/deep", "x", "a/b"];

/// Directories that can hold a `.gitignore` of their own.
const NESTED_DIRS: &[&str] = &["a", "b", "sub", "sub/deep", "x", "a/b"];

/// Whole path segments a generated pattern is made of.
///
/// `ignore.rs` records the gitignore(5) constructs it leaves out: a POSIX class
/// inside `[...]`, a `/` inside `[...]`, a trailing `\` and an unclosed `[`.
/// Those would not match Git's, so the generator leaves them out too and
/// Property 17 covers the rest. `**` is not a segment here: [`segments`] adds
/// it wherever it uses one.
const SEGMENTS: &[&str] = &[
    "a",
    "b",
    "c",
    "ab",
    "sub",
    "deep",
    "x",
    "a.o",
    "keep.o",
    "notes.txt",
    "*",
    "?",
    "[ab]",
    "a*",
    "*b",
    "*.o",
    "*.txt",
    "a?",
];

/// A line ending, and whether the file starts with a UTF-8 BOM. Git takes off
/// both, so every ignore file is written with a generated one.
#[derive(Clone, Copy, Debug)]
enum Endings {
    Lf,
    Crlf,
    BomLf,
    BomCrlf,
}

impl Endings {
    fn ending(self) -> &'static str {
        match self {
            Self::Lf | Self::BomLf => "\n",
            Self::Crlf | Self::BomCrlf => "\r\n",
        }
    }

    fn bom(self) -> bool {
        matches!(self, Self::BomLf | Self::BomCrlf)
    }
}

/// Where `core.excludesFile` comes from, and what that file holds.
#[derive(Clone, Debug)]
enum Excludes {
    /// No setting and no default file: Git reads no user exclude file.
    Absent,
    /// No setting, so Git reads its default `$XDG_CONFIG_HOME/git/ignore`.
    Default(Vec<String>),
    /// `core.excludesFile` in the Repository's own `.git/config`.
    Local(Vec<String>),
    /// `core.excludesFile` in the global `$HOME/.gitconfig`.
    Global(Vec<String>),
    /// An empty value: Git reads no exclude file at all, not even the default
    /// one, although that file is there.
    Off(Vec<String>),
}

/// One generated repository: its ignore files, the paths it holds, and the
/// line endings every ignore file gets.
#[derive(Clone, Debug)]
struct Case {
    root: Vec<String>,
    nested: Vec<(String, Vec<String>)>,
    info: Vec<String>,
    excludes: Excludes,
    endings: Endings,
    paths: Vec<String>,
}

/// Whole segments of one pattern: one, several deep, and `**` at the start, the
/// middle or the end. A pattern made of `**` alone is never generated, because
/// it ignores every path on both sides and so compares nothing.
fn segments() -> impl Strategy<Value = Vec<&'static str>> {
    let seg = || prop::sample::select(SEGMENTS.to_vec());
    prop_oneof![
        6 => seg().prop_map(|one| vec![one]),
        5 => (seg(), seg()).prop_map(|(one, two)| vec![one, two]),
        2 => (seg(), seg(), seg()).prop_map(|(one, two, three)| vec![one, two, three]),
        3 => seg().prop_map(|last| vec!["**", last]),
        3 => (seg(), seg()).prop_map(|(one, two)| vec![one, "**", two]),
        2 => seg().prop_map(|first| vec![first, "**"]),
    ]
}

/// One line of an ignore file: a pattern, a blank line or a comment.
fn line() -> impl Strategy<Value = String> {
    let shape = (
        segments(),
        prop::bool::weighted(0.25),
        prop::bool::weighted(0.3),
        prop::bool::weighted(0.25),
    );
    let generated = shape.prop_map(|(parts, negated, anchored, dir_only)| {
        pattern(&parts, negated, anchored, dir_only)
    });
    prop_oneof![
        1 => Just(String::new()),
        1 => Just("# a comment line".to_owned()),
        10 => generated,
    ]
}

/// Renders one pattern line: `!` for a negation, a leading `/` anchoring it to
/// the ignore file's own directory, the segments, and a trailing `/` that keeps
/// it to directories.
fn pattern(segments: &[&str], negated: bool, anchored: bool, dir_only: bool) -> String {
    let mut line = String::new();
    if negated {
        line.push('!');
    }
    if anchored {
        line.push('/');
    }
    line.push_str(&segments.join("/"));
    if dir_only {
        line.push('/');
    }
    line
}

fn endings() -> impl Strategy<Value = Endings> {
    prop::sample::select(vec![
        Endings::Lf,
        Endings::Lf,
        Endings::Lf,
        Endings::Crlf,
        Endings::BomLf,
        Endings::BomCrlf,
    ])
}

fn excludes() -> impl Strategy<Value = Excludes> {
    let lines = || prop::collection::vec(line(), 0..4);
    prop_oneof![
        2 => Just(Excludes::Absent),
        3 => lines().prop_map(Excludes::Default),
        2 => lines().prop_map(Excludes::Local),
        2 => lines().prop_map(Excludes::Global),
        2 => prop::collection::vec(line(), 1..4).prop_map(Excludes::Off),
    ]
}

fn nested_file() -> impl Strategy<Value = (String, Vec<String>)> {
    let dir = prop::sample::select(NESTED_DIRS.to_vec());
    let lines = prop::collection::vec(line(), 1..4);
    (dir, lines).prop_map(|(dir, lines)| (dir.to_owned(), lines))
}

/// One file's path: a directory from [`DIRS`] and a name from [`NAMES`].
fn path() -> impl Strategy<Value = String> {
    let dir = prop::sample::select(DIRS.to_vec());
    let name = prop::sample::select(NAMES.to_vec());
    (dir, name).prop_map(|(dir, name)| {
        if dir.is_empty() {
            name.to_owned()
        } else {
            format!("{dir}/{name}")
        }
    })
}

fn case() -> impl Strategy<Value = Case> {
    let root = prop::collection::vec(line(), 0..5);
    let nested = prop::collection::vec(nested_file(), 0..3);
    let info = prop::collection::vec(line(), 0..4);
    let paths = prop::collection::vec(path(), MIN_FILES..MAX_FILES);
    let shape = (root, nested, info, excludes(), endings(), paths);
    shape.prop_map(|(root, nested, info, excludes, endings, paths)| {
        let nested = merge(nested);
        let mut forced = BTreeSet::new();
        for (dir, _) in &nested {
            for prefix in prefixes(dir) {
                forced.insert(prefix);
            }
        }
        Case {
            root,
            nested,
            info,
            excludes,
            endings,
            paths: layout(paths, &forced),
        }
    })
}

/// One entry per directory: a directory picked twice holds one `.gitignore`
/// whose lines are the two sets in order, as a real repository would.
fn merge(nested: Vec<(String, Vec<String>)>) -> Vec<(String, Vec<String>)> {
    let mut merged: Vec<(String, Vec<String>)> = Vec::new();
    for (dir, lines) in nested {
        match merged.iter().position(|(seen, _)| *seen == dir) {
            Some(at) => {
                if let Some((_, into)) = merged.get_mut(at) {
                    into.extend(lines);
                }
            }
            None => merged.push((dir, lines)),
        }
    }
    merged
}

/// `dir` and every directory above it, so that a `.gitignore` in `a/b` also
/// keeps a file from being made at `a`.
fn prefixes(dir: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut current = String::new();
    for part in dir.split('/') {
        if !current.is_empty() {
            current.push('/');
        }
        current.push_str(part);
        out.push(current.clone());
    }
    out
}

/// The paths that can be files at once: none is another's directory and none
/// is a directory that must hold a `.gitignore`. Deeper paths win, so a
/// directory that holds a generated file stays a directory.
fn layout(paths: Vec<String>, forced: &BTreeSet<String>) -> Vec<String> {
    let unique: BTreeSet<String> = paths.into_iter().collect();
    let mut sorted: Vec<String> = unique.into_iter().collect();
    sorted.sort_by(|a, b| depth(b).cmp(&depth(a)).then_with(|| a.cmp(b)));
    let mut kept: Vec<String> = Vec::new();
    for path in sorted {
        if forced.contains(&path) || has_ancestor(&path, &kept) || holds_kept(&path, &kept) {
            continue;
        }
        kept.push(path);
    }
    kept
}

fn depth(path: &str) -> usize {
    path.matches('/').count()
}

fn has_ancestor(path: &str, kept: &[String]) -> bool {
    path.match_indices('/')
        .any(|(at, _)| kept.iter().any(|other| other.as_str() == &path[..at]))
}

fn holds_kept(path: &str, kept: &[String]) -> bool {
    kept.iter().any(|other| {
        other.len() > path.len()
            && other.starts_with(path)
            && other.as_bytes().get(path.len()) == Some(&b'/')
    })
}

/// Runs `ord` in the scratch repository's work tree, with Git's configuration
/// isolated exactly as the Git commands below see it.
fn run_sor(sor: &Sor, args: &[&str]) -> Output {
    let mut command = sor.command(args);
    isolate_git(&mut command, sor);
    command.output().expect("run ord in the scratch repository")
}

fn git_stdin<I, S>(sor: &Sor, args: I, input: &[u8]) -> Output
where
    I: IntoIterator<Item = S>,
    S: AsRef<OsStr>,
{
    let mut command = Command::new("git");
    command
        .current_dir(sor.work())
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    isolate_git(&mut command, sor);
    let mut child = command.spawn().expect("spawn Git with piped input");
    child
        .stdin
        .take()
        .expect("Git stdin")
        .write_all(input)
        .expect("write Git stdin");
    child.wait_with_output().expect("wait for Git")
}

/// Git's answer for every path at once: with `--stdin -z` it reads and writes
/// NUL-separated paths, and exits 1 when none of them is ignored.
fn git_check_ignore(sor: &Sor, paths: &[String]) -> BTreeSet<String> {
    let mut input = Vec::new();
    for path in paths {
        input.extend_from_slice(path.as_bytes());
        input.push(0);
    }
    let args = ["check-ignore", "--no-index", "--stdin", "-z"];
    let output = git_stdin(sor, args, &input);
    let code = output.status.code();
    let answered = matches!(code, Some(0) | Some(1));
    assert!(answered, "git check-ignore: {output:?}");
    output
        .stdout
        .split(|&byte| byte == 0)
        .filter(|entry| !entry.is_empty())
        .map(|entry| String::from_utf8_lossy(entry).into_owned())
        .collect()
}

/// The paths `ord status` lists under `changes:`, which are the Tree's paths.
/// Every generated name is plain ASCII and `escape` leaves it as it is, so the
/// listed text is the path.
fn recorded_paths(stdout: &str) -> BTreeSet<String> {
    let mut recorded = BTreeSet::new();
    let mut section = "";
    for line in stdout.lines() {
        let Some(item) = line.strip_prefix("  ") else {
            section = line;
            continue;
        };
        if section != "changes:" {
            continue;
        }
        if let Some(path) = item.strip_prefix("added ") {
            recorded.insert(path.to_owned());
        }
    }
    recorded
}

fn write_patterns(path: &Path, lines: &[String], endings: Endings) {
    let mut text = String::new();
    for line in lines {
        text.push_str(line);
        text.push_str(endings.ending());
    }
    let mut bytes = Vec::new();
    if endings.bom() {
        bytes.extend_from_slice(b"\xef\xbb\xbf");
    }
    bytes.extend_from_slice(text.as_bytes());
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).expect("create the ignore file's directory");
    }
    fs::write(path, bytes).expect("write an ignore file");
}

/// Git's default `core.excludesFile`: `isolate_git` sets `XDG_CONFIG_HOME` to
/// `<dir>/.config` (see `git_common`).
fn default_excludes(sor: &Sor) -> PathBuf {
    sor.dir().join(".config").join("git").join("ignore")
}

fn set_excludes(sor: &Sor, scope: &str, file: &Path) {
    let value = file.to_string_lossy().into_owned();
    let output = git(sor, ["config", scope, "core.excludesFile", value.as_str()]);
    assert_checked_action(&output, "set core.excludesFile");
}

/// Points `core.excludesFile` in `scope` at a file beside the work tree, so
/// that the Snapshot never sees the file itself, and fills that file.
fn write_scoped(sor: &Sor, scope: &str, name: &str, lines: &[String], endings: Endings) {
    let file = sor.dir().join(format!("{name}-excludes"));
    write_patterns(&file, lines, endings);
    set_excludes(sor, scope, &file);
}

fn write_ignore_files(sor: &Sor, case: &Case) {
    let endings = case.endings;
    let root = sor.work().join(".gitignore");
    write_patterns(&root, &case.root, endings);
    for (dir, lines) in &case.nested {
        let file = sor.work().join(dir).join(".gitignore");
        write_patterns(&file, lines, endings);
    }
    // `git init --template=` makes neither `.git/info/` nor the file: Git reads
    // them only when they are there, so `write_patterns` makes them.
    let info = sor.work().join(GIT_DIR).join("info").join("exclude");
    write_patterns(&info, &case.info, endings);
    match &case.excludes {
        Excludes::Absent => {}
        Excludes::Default(lines) => write_patterns(&default_excludes(sor), lines, endings),
        Excludes::Local(lines) => write_scoped(sor, "--local", "local", lines, endings),
        Excludes::Global(lines) => write_scoped(sor, "--global", "global", lines, endings),
        Excludes::Off(lines) => {
            write_patterns(&default_excludes(sor), lines, endings);
            let off = git(sor, ["config", "--local", "core.excludesFile", ""]);
            assert_checked_action(&off, "turn core.excludesFile off");
        }
    }
}

fn write_file(sor: &Sor, path: &str) {
    let full = sor.work().join(path);
    if let Some(parent) = full.parent() {
        fs::create_dir_all(parent).expect("create a test file's directory");
    }
    fs::write(full, b"x").expect("write a test file");
}

fn run_case(
    case: &Case,
    keys: &Sor,
    ignored_count: &AtomicUsize,
    recorded_count: &AtomicUsize,
) -> Result<(), TestCaseError> {
    let sor = Sor::sharing_keys("git-ignore-prop", keys);
    init_git(&sor, "false");
    // Pin case folding off, so that neither side's answer can depend on the
    // disk; every generated name is lower case, so this changes no name.
    let folding = git(&sor, ["config", "--local", "core.ignorecase", "false"]);
    assert_checked_action(&folding, "set core.ignorecase");

    let init = run_sor(&sor, &["init"]);
    assert_checked_action(&init, "ord init");

    let mark = sor.work().join(".sor").join("git");
    fs::create_dir_all(&mark).expect("create .sor/git");
    fs::write(mark.join("config"), MARK_CONFIG).expect("write .sor/git/config");

    write_ignore_files(&sor, case);
    for path in &case.paths {
        write_file(&sor, path);
    }
    // `.sor` holding files of its own is the one place the CLI must differ from
    // Git, whose "no pattern matches" answer would record them; that half of
    // the property is Requirement 5.2, checked after the comparison.
    for path in SOR_PATHS {
        write_file(&sor, path);
    }

    let from_git = git_check_ignore(&sor, &case.paths);
    let status = run_sor(&sor, &["status"]);
    assert_checked_action(&status, "ord status");
    let stdout = String::from_utf8_lossy(&status.stdout).into_owned();
    let from_cli = recorded_paths(&stdout);

    for path in &case.paths {
        let ignored = !from_cli.contains(path);
        let counter = if ignored {
            ignored_count
        } else {
            recorded_count
        };
        counter.fetch_add(1, Ordering::Relaxed);
        prop_assert!(
            ignored == from_git.contains(path),
            "the CLI {} {:?}, so Property 17 fails:\n{case:#?}\nsor status:\n{stdout}",
            if ignored { "ignored" } else { "recorded" },
            path
        );
    }

    for path in &from_cli {
        let private = [GIT_DIR, SOR_DIR].iter().any(|dir| is_under(path, dir));
        prop_assert!(
            !private,
            "the CLI recorded {path:?}, which is Git's or the Repository's own:\n{case:#?}"
        );
    }
    Ok(())
}

/// Whether `path` is `dir` itself or something below it.
fn is_under(path: &str, dir: &str) -> bool {
    path == dir
        || path
            .strip_prefix(dir)
            .is_some_and(|rest| rest.starts_with('/'))
}

const IGNORE_SHARD_SEEDS: [u64; 8] = [
    0x7c14_a892_e305_d6bf,
    0x2e9b_5137_8f4c_a06d,
    0xd406_f821_3a7e_95c3,
    0x9b53_1e80_c624_7fa1,
    0x5a82_c319_47de_0b6f,
    0xf147_6b0e_a925_38c4,
    0x38d9_04a5_61f7_e2b0,
    0xc06e_9731_d58b_4a12,
];

fn ignore_rules_match_git_shard(shard: usize) {
    let count = u32::try_from(
        common::shard_indices(common::cases(CASES), shard, IGNORE_SHARD_SEEDS.len()).len(),
    )
    .expect("shard case count fits in u32");
    if count == 0 && std::env::var_os("ORD_TEST_SEEDS").is_none() {
        return;
    }
    let keys = Sor::key_holder("git-ignore-keys");
    let ignored = AtomicUsize::new(0);
    let recorded = AtomicUsize::new(0);
    common::run_property_shard(count, IGNORE_SHARD_SEEDS[shard], case, |case| {
        run_case(case, &keys, &ignored, &recorded)
    })
    .unwrap_or_else(|failure| panic!("{failure}"));
    // The generator must reach both answers often, so that neither half of the
    // property is vacuous. A replay of chosen seeds or a 1-case quick shard is
    // too small to judge.
    if std::env::var_os("ORD_TEST_SEEDS").is_none() && count >= 2 {
        let floor = usize::try_from(count / 2).unwrap_or(usize::MAX);
        let ignored = ignored.into_inner();
        let recorded = recorded.into_inner();
        assert!(
            ignored > floor && recorded > floor,
            "the generator reached both answers too rarely for Property 17 to mean anything"
        );
    }
}

// Feature: m3-colocated-git, Property 17: Ignore rules match Git's
//
// Properties that touch the key store use 100 cases (design.md, "Testing
// Strategy"). The cases share one Device_Key per shard and run in parallel.
#[test]
fn ignore_rules_match_git_shard_0() {
    ignore_rules_match_git_shard(0);
}

#[test]
fn ignore_rules_match_git_shard_1() {
    ignore_rules_match_git_shard(1);
}

#[test]
fn ignore_rules_match_git_shard_2() {
    ignore_rules_match_git_shard(2);
}

#[test]
fn ignore_rules_match_git_shard_3() {
    ignore_rules_match_git_shard(3);
}

#[test]
fn ignore_rules_match_git_shard_4() {
    ignore_rules_match_git_shard(4);
}

#[test]
fn ignore_rules_match_git_shard_5() {
    ignore_rules_match_git_shard(5);
}

#[test]
fn ignore_rules_match_git_shard_6() {
    ignore_rules_match_git_shard(6);
}

#[test]
fn ignore_rules_match_git_shard_7() {
    ignore_rules_match_git_shard(7);
}
