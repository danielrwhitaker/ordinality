// Feature: m3-colocated-git, Property 17: Ignore rules match Git's
//!
//! For any set of `.gitignore` files, `.git/info/exclude` and
//! `core.excludesFile` contents, and any untracked path, the CLI ignores the
//! path exactly when `git check-ignore --no-index` does, and never records
//! anything under `.ord` (Requirements 5.1, 5.2).
//!
//! Task 4.1's colocation is not merged yet, so each case makes the
//! Colocated_Git itself: a real `git init` beside a hand-written
//! `.ord/git/config`, the Mark_Config of Requirement 4.4. The Snapshot is then
//! observed through `ord status`, whose `changes:` list is the Tree's paths, so
//! one run covers the read of Git's exclude files and the hiding of `.ord` at
//! once.

use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};

use pqvcs_cli::commands::status::StatusArgs;
use proptest::prelude::*;

use pqvcs_cli_test_support::git::{append_git_config, init_git, RepoTemplate};
use pqvcs_cli_test_support::git::{git_stdin, init_default_in_process, status_output_in_process};
use pqvcs_cli_test_support::{self as common, OrdHarness};

const CASES: u32 = 100;

/// Files each case makes, so that both answers, "ignored" and "recorded", are
/// common enough to be interesting.
const MIN_FILES: usize = 8;
const MAX_FILES: usize = 15;

/// The Mark_Config colocation writes (Requirement 4.4). Task 4.1 writes it;
/// this test writes it by hand.
const MARK_CONFIG: &str = "format = 1\nobject_format = sha1\n";

/// Paths no ignore rule may let in: `.ord` holds the Repository's own files,
/// which never belong in a Tree (Requirement 5.2).
const ORD_PATHS: &[&str] = &[".ord/prop-probe/one", ".ord/prop-probe/two"];

/// Git's private directory, which the Snapshot must skip as well.
const GIT_DIR: &str = ".git";

/// The Repository's own directory.
const ORD_DIR: &str = ".ord";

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
    /// `core.excludesFile` in the global `$XDG_CONFIG_HOME/git/config`.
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

/// Git's answer for every path at once: with `--stdin -z` it reads and writes
/// NUL-separated paths, and exits 1 when none of them is ignored.
fn git_check_ignore(ord: &OrdHarness, paths: &[String]) -> BTreeSet<String> {
    let mut input = Vec::new();
    for path in paths {
        input.extend_from_slice(path.as_bytes());
        input.push(0);
    }
    let args = ["check-ignore", "--no-index", "--stdin", "-z"];
    let output = git_stdin(ord, args, &input);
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
fn default_excludes(ord: &OrdHarness) -> PathBuf {
    ord.dir().join(".config").join("git").join("ignore")
}

/// Formats a value as a double-quoted Git config string, escaping backslashes
/// and quotes so Windows paths and special characters round-trip cleanly.
fn git_config_quote(value: &str) -> String {
    let mut quoted = String::with_capacity(value.len() + 2);
    quoted.push('"');
    for ch in value.chars() {
        match ch {
            '\\' => quoted.push_str("\\\\"),
            '"' => quoted.push_str("\\\""),
            '\n' => quoted.push_str("\\n"),
            '\t' => quoted.push_str("\\t"),
            _ => quoted.push(ch),
        }
    }
    quoted.push('"');
    quoted
}

fn excludes_config_entry(file: &Path) -> String {
    let value = file.to_string_lossy();
    format!("\n[core]\n\texcludesFile = {}\n", git_config_quote(&value))
}

/// Points `core.excludesFile` in `.git/config` or `$XDG_CONFIG_HOME/git/config`
/// at a file beside the work tree, so that the Snapshot never sees the file
/// itself, and fills that file.
fn write_scoped(ord: &OrdHarness, global: bool, name: &str, lines: &[String], endings: Endings) {
    let file = ord.dir().join(format!("{name}-excludes"));
    write_patterns(&file, lines, endings);
    let entry = excludes_config_entry(&file);
    if global {
        let config_path = ord.dir().join(".config").join("git").join("config");
        if let Some(parent) = config_path.parent() {
            fs::create_dir_all(parent).expect("create isolated XDG git config directory");
        }
        fs::write(&config_path, entry).expect("write isolated XDG git config");
    } else {
        append_git_config(ord, &entry);
    }
}

fn write_ignore_files(ord: &OrdHarness, case: &Case) {
    let endings = case.endings;
    let root = ord.work().join(".gitignore");
    write_patterns(&root, &case.root, endings);
    for (dir, lines) in &case.nested {
        let file = ord.work().join(dir).join(".gitignore");
        write_patterns(&file, lines, endings);
    }
    // `git init --template=` makes neither `.git/info/` nor the file: Git reads
    // them only when they are there, so `write_patterns` makes them.
    let info = ord.work().join(GIT_DIR).join("info").join("exclude");
    write_patterns(&info, &case.info, endings);
    match &case.excludes {
        Excludes::Absent => {}
        Excludes::Default(lines) => write_patterns(&default_excludes(ord), lines, endings),
        Excludes::Local(lines) => write_scoped(ord, false, "local", lines, endings),
        Excludes::Global(lines) => write_scoped(ord, true, "global", lines, endings),
        Excludes::Off(lines) => {
            write_patterns(&default_excludes(ord), lines, endings);
            append_git_config(ord, "\n[core]\n\texcludesFile = \"\"\n");
        }
    }
}

fn write_file(ord: &OrdHarness, path: &str) {
    let full = ord.work().join(path);
    if let Some(parent) = full.parent() {
        fs::create_dir_all(parent).expect("create a test file's directory");
    }
    fs::write(full, b"x").expect("write a test file");
}

fn run_case(
    case: &Case,
    template: &RepoTemplate,
    ignored_count: &AtomicUsize,
    recorded_count: &AtomicUsize,
) -> Result<(), TestCaseError> {
    let ord = template.instantiate("git-ignore-prop");

    write_ignore_files(&ord, case);
    for path in &case.paths {
        write_file(&ord, path);
    }
    // `.ord` holding files of its own is the one place the CLI must differ from
    // Git, whose "no pattern matches" answer would record them; that half of
    // the property is Requirement 5.2, checked after the comparison.
    for path in ORD_PATHS {
        write_file(&ord, path);
    }

    let from_git = git_check_ignore(&ord, &case.paths);
    let stdout = status_output_in_process(&ord, &StatusArgs::default());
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
            "the CLI {} {:?}, so Property 17 fails:\n{case:#?}\nord status:\n{stdout}",
            if ignored { "ignored" } else { "recorded" },
            path
        );
    }

    for path in &from_cli {
        let private = [GIT_DIR, ORD_DIR].iter().any(|dir| is_under(path, dir));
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
        common::shard_indices_with_offset(
            common::cases(CASES),
            shard,
            IGNORE_SHARD_SEEDS.len(),
            common::shard_offset("prop_git_ignore"),
        )
        .len(),
    )
    .expect("shard case count fits in u32");
    if count == 0 && std::env::var_os("ORD_TEST_SEEDS").is_none() {
        return;
    }
    let template = RepoTemplate::new("git-ignore-template", |ord| {
        init_git(ord, "false");
        // Pin case folding off, so that neither side's answer can depend on the
        // disk; every generated name is lower case, so this changes no name.
        append_git_config(ord, "\n[core]\n\tignorecase = false\n");

        init_default_in_process(ord);

        let mark = ord.work().join(".ord").join("git");
        fs::create_dir_all(&mark).expect("create .ord/git");
        fs::write(mark.join("config"), MARK_CONFIG).expect("write .ord/git/config");
    });
    let ignored = AtomicUsize::new(0);
    let recorded = AtomicUsize::new(0);
    common::run_property_shard(count, IGNORE_SHARD_SEEDS[shard], case, |case| {
        run_case(case, &template, &ignored, &recorded)
    })
    .unwrap_or_else(|failure| panic!("{failure}"));
    // The generator must reach both answers often, so that neither half of the
    // property is vacuous. A replay of chosen seeds or a shard of a few cases
    // (the pre-push hook runs PROPTEST_CASES=16) is too small to judge.
    if std::env::var_os("ORD_TEST_SEEDS").is_none() && count >= 8 {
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

const MIXED_NAMES: &[&str] = &[
    "a",
    "A",
    "B",
    "c",
    "Ab",
    "a.O",
    "B.o",
    "KEEP.O",
    "Notes.txt",
    "X.LOG",
    "b.Log",
    "Data",
    "abxO",
    ".ENV",
];

const MIXED_DIRS: &[&str] = &["", "", "A", "b", "Ab", "Sub", "Sub/Deep", "X", "A/b"];

const MIXED_NESTED_DIRS: &[&str] = &["A", "b", "Sub", "Sub/Deep", "X", "A/b"];

const MIXED_SEGMENTS: &[&str] = &[
    "a",
    "A",
    "b",
    "B",
    "c",
    "ab",
    "AB",
    "sub",
    "DEEP",
    "x",
    "a.o",
    "KEEP.O",
    "notes.TXT",
    ".env",
    "*",
    "?",
    "[a-b]",
    "[A-C]",
    "[!a-b]",
    "A*",
    "*b",
    "a*O",
    "*.o",
    "*.LOG",
    "*.Txt",
    "A?",
];

fn mixed_segments() -> impl Strategy<Value = Vec<&'static str>> {
    let seg = || prop::sample::select(MIXED_SEGMENTS.to_vec());
    prop_oneof![
        6 => seg().prop_map(|one| vec![one]),
        5 => (seg(), seg()).prop_map(|(one, two)| vec![one, two]),
        2 => (seg(), seg(), seg()).prop_map(|(one, two, three)| vec![one, two, three]),
        3 => seg().prop_map(|last| vec!["**", last]),
        3 => (seg(), seg()).prop_map(|(one, two)| vec![one, "**", two]),
        2 => seg().prop_map(|first| vec![first, "**"]),
    ]
}

fn mixed_line() -> impl Strategy<Value = String> {
    let shape = (
        mixed_segments(),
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

fn mixed_excludes() -> impl Strategy<Value = Excludes> {
    let lines = || prop::collection::vec(mixed_line(), 0..4);
    prop_oneof![
        2 => Just(Excludes::Absent),
        3 => lines().prop_map(Excludes::Default),
        2 => lines().prop_map(Excludes::Local),
        2 => lines().prop_map(Excludes::Global),
        2 => prop::collection::vec(mixed_line(), 1..4).prop_map(Excludes::Off),
    ]
}

fn mixed_nested_file() -> impl Strategy<Value = (String, Vec<String>)> {
    let dir = prop::sample::select(MIXED_NESTED_DIRS.to_vec());
    let lines = prop::collection::vec(mixed_line(), 1..4);
    (dir, lines).prop_map(|(dir, lines)| (dir.to_owned(), lines))
}

fn mixed_path() -> impl Strategy<Value = String> {
    let dir = prop::sample::select(MIXED_DIRS.to_vec());
    let name = prop::sample::select(MIXED_NAMES.to_vec());
    (dir, name).prop_map(|(dir, name)| {
        if dir.is_empty() {
            name.to_owned()
        } else {
            format!("{dir}/{name}")
        }
    })
}

/// Case-insensitive path layout deduplication so mixed-case generated paths
/// never collide on case-insensitive filesystems (Windows / macOS).
fn layout_ignorecase(paths: Vec<String>, forced: &BTreeSet<String>) -> Vec<String> {
    let forced_ci: BTreeSet<String> = forced.iter().map(|p| p.to_ascii_lowercase()).collect();
    let mut seen_ci = BTreeSet::new();
    let mut unique = Vec::new();
    for path in paths {
        if seen_ci.insert(path.to_ascii_lowercase()) {
            unique.push(path);
        }
    }
    unique.sort_by(|a, b| depth(b).cmp(&depth(a)).then_with(|| a.cmp(b)));
    let mut kept: Vec<String> = Vec::new();
    let mut kept_ci: Vec<String> = Vec::new();
    for path in unique {
        let lower = path.to_ascii_lowercase();
        if forced_ci.contains(&lower)
            || has_ancestor(&lower, &kept_ci)
            || holds_kept(&lower, &kept_ci)
        {
            continue;
        }
        kept_ci.push(lower);
        kept.push(path);
    }
    kept
}

fn mixed_case() -> impl Strategy<Value = Case> {
    let root = prop::collection::vec(mixed_line(), 0..5);
    let nested = prop::collection::vec(mixed_nested_file(), 0..3);
    let info = prop::collection::vec(mixed_line(), 0..4);
    let paths = prop::collection::vec(mixed_path(), MIN_FILES..MAX_FILES);
    let shape = (root, nested, info, mixed_excludes(), endings(), paths);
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
            paths: layout_ignorecase(paths, &forced),
        }
    })
}

#[test]
fn ignore_rules_match_git_ignorecase_true() {
    let count = common::cases(24);
    let template = RepoTemplate::new("git-ignore-ci-template", |ord| {
        init_git(ord, "false");
        append_git_config(ord, "\n[core]\n\tignorecase = true\n");

        init_default_in_process(ord);

        let mark = ord.work().join(".ord").join("git");
        fs::create_dir_all(&mark).expect("create .ord/git");
        fs::write(mark.join("config"), MARK_CONFIG).expect("write .ord/git/config");
    });
    let ignored = AtomicUsize::new(0);
    let recorded = AtomicUsize::new(0);
    common::run_property_shard(count, 0x91e4_7b20_c5a3_8d6f, mixed_case, |case| {
        run_case(case, &template, &ignored, &recorded)
    })
    .unwrap_or_else(|failure| panic!("{failure}"));
    if std::env::var_os("ORD_TEST_SEEDS").is_none() && count >= 8 {
        let floor = usize::try_from(count / 2).unwrap_or(usize::MAX);
        let ignored = ignored.into_inner();
        let recorded = recorded.into_inner();
        assert!(
            ignored > floor && recorded > floor,
            "the ignorecase generator reached both answers too rarely"
        );
    }
}
