// Feature: m3-colocated-git, Property 6: Import writes what `git checkout` writes
//!
//! Uses real Git checkouts as the oracle for imported file bytes, and checks
//! that unchanged Git entries reuse the parent Revision's Tree_Entry exactly
//! when `.gitattributes` is unchanged and has no delegated conversion rules.

use std::collections::{BTreeMap, BTreeSet};
use std::ffi::{OsStr, OsString};
use std::fmt;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

use pqvcs_cli::commands::status::StatusArgs;
use pqvcs_cli::ops::OpIndex;
use pqvcs_cli::repo::{LockMode, Repo};
use pqvcs_kernel::chunk::read_file;
use pqvcs_kernel::git::{GitCommitRecord, GitId, ObjectFormat, Origin};
use pqvcs_kernel::hash::ObjectId;
use pqvcs_kernel::history::{Change, EntryKind, Tree, TreeEntry};
use proptest::prelude::*;

use pqvcs_cli_test_support::fixture::copy_dir_linking_objects;
use pqvcs_cli_test_support::git::{
    append_git_config, format_git_filter_command, git_executable, init_git, init_git_on_branch,
    isolate_git, test_git_shim, RepoTemplate,
};
use pqvcs_cli_test_support::git::{
    init_default_in_process, ord_command, status_in_process, sync_records, AutoCrlfSpec, EolSpec,
};
use pqvcs_cli_test_support::{self as common, checked_action, join, load, OrdHarness};

const CASES: u32 = 100;
const FORMAT: ObjectFormat = ObjectFormat::Sha1;
const FILES_PER_CASE: usize = 4;

#[derive(Clone, Copy, PartialEq, Eq)]
enum AttrKind {
    None,
    Text,
    TextUnset,
    TextAuto,
    EolLf,
    EolCrlf,
    TextEolLf,
    TextEolCrlf,
    AutoEolLf,
    AutoEolCrlf,
    Crlf,
    CrlfUnset,
    CrlfInput,
    CrlfAuto,
    TextInput,
    Binary,
    Filter,
    FilterAuto,
    Ident,
    Encoding,
}

impl fmt::Debug for AttrKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.attributes())
    }
}

impl AttrKind {
    fn attributes(self) -> &'static str {
        match self {
            Self::None => "# no conversion attributes\n",
            Self::Text => "* text\n",
            Self::TextUnset => "* -text\n",
            Self::TextAuto => "* text=auto\n",
            Self::EolLf => "* eol=lf\n",
            Self::EolCrlf => "* eol=crlf\n",
            Self::TextEolLf => "* text eol=lf\n",
            Self::TextEolCrlf => "* text eol=crlf\n",
            Self::AutoEolLf => "* text=auto eol=lf\n",
            Self::AutoEolCrlf => "* text=auto eol=crlf\n",
            Self::Crlf => "* crlf\n",
            Self::CrlfUnset => "* -crlf\n",
            Self::CrlfInput => "* crlf=input\n",
            Self::CrlfAuto => "* crlf=auto\n",
            Self::TextInput => "* text=input\n",
            Self::Binary => "* binary\n",
            // Keep these off `.gitattributes` itself: every generated data
            // path ends in `.bin`, while a filter applied to `*` would also
            // rewrite the attribute file and erase the rule being tested.
            Self::Filter => "*.bin filter=proptest\n",
            Self::FilterAuto => "*.bin filter=proptest text=auto\n",
            Self::Ident => "*.bin ident\n",
            Self::Encoding => "*.bin working-tree-encoding=UTF-8\n",
        }
    }

    fn uses_filter(self) -> bool {
        matches!(self, Self::Filter | Self::FilterAuto)
    }

    fn has_delegated_rules(self) -> bool {
        matches!(
            self,
            Self::Filter | Self::FilterAuto | Self::Ident | Self::Encoding
        )
    }
}

#[derive(Clone, Copy, Debug)]
enum Flavor {
    LfText,
    CrlfText,
    MixedText,
    LoneCr,
    Nul,
    BinaryControls,
    RandomBytes,
    Empty,
    IdentText,
}

struct FileCase {
    path: String,
    base: Vec<u8>,
    changed: Vec<u8>,
}

impl fmt::Debug for FileCase {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "FileCase {{ path: {:?}, base: 0x{} ({} bytes), changed: 0x{} ({} bytes) }}",
            self.path,
            hex::encode(&self.base),
            self.base.len(),
            hex::encode(&self.changed),
            self.changed.len()
        )
    }
}

#[derive(Debug)]
struct Case {
    base_attrs: AttrKind,
    child_attrs: AttrKind,
    autocrlf: AutoCrlfSpec,
    core_eol: EolSpec,
    files: Vec<FileCase>,
    modify: Vec<bool>,
}

fn text_bytes(noise: &[u8], mixed: bool, crlf_only: bool) -> Vec<u8> {
    let printable: Vec<u8> = noise.iter().map(|byte| 32 + byte % 95).collect();
    let mut out = Vec::new();
    for (index, chunk) in printable.chunks(9).enumerate() {
        out.extend_from_slice(chunk);
        if crlf_only || !mixed || index % 2 == 0 {
            out.extend_from_slice(b"\r\n");
        } else {
            out.push(b'\n');
        }
    }
    out
}

fn flavor_bytes(flavor: Flavor, noise: Vec<u8>) -> Vec<u8> {
    match flavor {
        Flavor::LfText => {
            let mut out = b"alpha beta gamma\n".to_vec();
            out.extend_from_slice(&text_bytes(&noise, true, false));
            out
        }
        Flavor::CrlfText => {
            let mut out = b"alpha beta gamma\r\n".to_vec();
            out.extend_from_slice(&text_bytes(&noise, false, true));
            out
        }
        Flavor::MixedText => {
            let mut out = b"alpha beta gamma\n".to_vec();
            out.extend_from_slice(&text_bytes(&noise, true, false));
            out
        }
        Flavor::LoneCr => {
            let mut out = b"alpha beta gamma\rlone\r\n".to_vec();
            out.extend_from_slice(&text_bytes(&noise, true, false));
            out
        }
        Flavor::Nul => {
            let mut out = b"alpha beta gamma\n".to_vec();
            out.extend_from_slice(&text_bytes(&noise, false, true));
            let middle = out.len() / 2;
            out.insert(middle, 0);
            out
        }
        Flavor::BinaryControls => {
            let mut out: Vec<u8> = noise.iter().map(|byte| 1 + byte % 7).collect();
            out.extend_from_slice(b"alpha beta gamma\r\n");
            out
        }
        Flavor::RandomBytes => {
            let mut out = b"alpha beta gamma\n".to_vec();
            out.extend_from_slice(&noise);
            if !out.windows(2).any(|pair| pair == b"\r\n") {
                out.extend_from_slice(b"\r\n");
            }
            out
        }
        Flavor::Empty => Vec::new(),
        Flavor::IdentText => {
            let mut out = b"$Id$\nalpha beta gamma\n".to_vec();
            out.extend_from_slice(&text_bytes(&noise, true, false));
            out
        }
    }
}

fn mutate_bytes(base: &[u8], noise: &[u8], index: usize) -> Vec<u8> {
    let mut out = base.to_vec();
    out.extend_from_slice(format!("child change {index}\n").as_bytes());
    out.extend(noise.iter().take(8).copied());
    out
}

fn file_case(index: usize) -> impl Strategy<Value = FileCase> {
    const DIRS: &[&str] = &["", "src", "docs", "dir é", "deep/nested", "space dir/inner"];
    const NAMES: &[&str] = &[
        "alpha",
        "file name",
        "x_y",
        "é",
        "data",
        ".hidden",
        "README",
    ];
    const FLAVORS: &[Flavor] = &[
        Flavor::LfText,
        Flavor::CrlfText,
        Flavor::MixedText,
        Flavor::LoneCr,
        Flavor::Nul,
        Flavor::BinaryControls,
        Flavor::RandomBytes,
        Flavor::Empty,
        Flavor::IdentText,
    ];
    (
        prop::sample::select(DIRS.to_vec()),
        prop::sample::select(NAMES.to_vec()),
        prop::sample::select(FLAVORS.to_vec()),
        prop::collection::vec(any::<u8>(), 24..96),
    )
        .prop_map(move |(dir, name, flavor, noise)| {
            let dir = if index == 2 { "stable" } else { dir };
            let path = if dir.is_empty() {
                format!("{name}-f{index}.bin")
            } else {
                format!("{dir}/{name}-f{index}.bin")
            };
            let base = flavor_bytes(flavor, noise.clone());
            FileCase {
                path,
                changed: mutate_bytes(&base, &noise, index),
                base,
            }
        })
}

fn attr_kind() -> impl Strategy<Value = AttrKind> {
    prop::sample::select(vec![
        AttrKind::None,
        AttrKind::Text,
        AttrKind::TextUnset,
        AttrKind::TextAuto,
        AttrKind::EolLf,
        AttrKind::EolCrlf,
        AttrKind::TextEolLf,
        AttrKind::TextEolCrlf,
        AttrKind::AutoEolLf,
        AttrKind::AutoEolCrlf,
        AttrKind::Crlf,
        AttrKind::CrlfUnset,
        AttrKind::CrlfInput,
        AttrKind::CrlfAuto,
        AttrKind::TextInput,
        AttrKind::Binary,
        AttrKind::Filter,
        AttrKind::FilterAuto,
        AttrKind::Ident,
        AttrKind::Encoding,
    ])
}

fn case_input() -> impl Strategy<Value = Case> {
    (
        attr_kind(),
        attr_kind(),
        prop::sample::select(vec![
            AutoCrlfSpec::False,
            AutoCrlfSpec::True,
            AutoCrlfSpec::Input,
        ]),
        prop::sample::select(vec![EolSpec::Native, EolSpec::Lf, EolSpec::Crlf]),
        file_case(0),
        file_case(1),
        file_case(2),
        file_case(3),
        prop::collection::vec(any::<bool>(), FILES_PER_CASE..=FILES_PER_CASE),
    )
        .prop_map(
            |(base_attrs, child_attrs, autocrlf, core_eol, one, two, three, four, mut modify)| {
                modify[0] = true;
                modify[2] = false;
                Case {
                    base_attrs,
                    child_attrs,
                    autocrlf,
                    core_eol,
                    files: vec![one, two, three, four],
                    modify,
                }
            },
        )
}

fn git_at<I, S>(ord: &OrdHarness, dir: &Path, args: I) -> Output
where
    I: IntoIterator<Item = S>,
    S: AsRef<OsStr>,
{
    let mut command = Command::new(git_executable());
    command.current_dir(dir).args(args);
    isolate_git(&mut command, ord);
    command.output().expect("run Git in the scratch repository")
}

fn git_work<I, S>(ord: &OrdHarness, args: I) -> Output
where
    I: IntoIterator<Item = S>,
    S: AsRef<OsStr>,
{
    git_at(ord, &ord.work(), args)
}

fn git_ok(ord: &OrdHarness, args: &[&str], action: &str) -> Vec<u8> {
    checked_action(git_work(ord, args), action)
}

fn oid(hex_text: &str) -> GitId {
    GitId::new(FORMAT, &hex::decode(hex_text).unwrap()).unwrap()
}

fn path_below(root: &Path, path: &[u8]) -> PathBuf {
    let text = String::from_utf8(path.to_vec()).expect("generated path is UTF-8");
    let mut out = root.to_path_buf();
    for part in text.split('/') {
        out.push(part);
    }
    out
}

fn write_file(ord: &OrdHarness, path: &str, bytes: &[u8]) {
    let target = path_below(&ord.work(), path.as_bytes());
    if let Some(parent) = target.parent() {
        fs::create_dir_all(parent).expect("create generated file directory");
    }
    fs::write(target, bytes).expect("write generated file bytes");
}

fn write_tree(ord: &OrdHarness, attrs: AttrKind, case: &Case, child: bool) {
    if !child || case.child_attrs != case.base_attrs {
        fs::write(ord.work().join(".gitattributes"), attrs.attributes())
            .expect("write generated .gitattributes");
    }
    for (file, changed) in case.files.iter().zip(&case.modify) {
        if child && !*changed {
            continue;
        }
        let bytes = if child { &file.changed } else { &file.base };
        write_file(ord, &file.path, bytes);
    }
}

fn configure_repo(ord: &OrdHarness, case: &Case, filter_process: &str) {
    let mut config = format!(
        "\n[core]\n\tautocrlf = {}\n\teol = {}\n\tquotepath = false\n",
        case.autocrlf.git(),
        case.core_eol.git(),
    );
    if case.base_attrs.uses_filter() || case.child_attrs.uses_filter() {
        config.push_str(&format!(
            "\n[filter \"proptest\"]\n\tprocess = {filter_process}\n\trequired = true\n"
        ));
    }
    append_git_config(ord, &config);
}

fn git_head_id(ord: &OrdHarness) -> String {
    let git_dir = ord.work().join(".git");
    let head = fs::read_to_string(git_dir.join("HEAD")).expect("read .git/HEAD");
    let trimmed = head.trim();
    let Some(reference) = trimmed.strip_prefix("ref: ") else {
        return trimmed.to_owned();
    };
    let reference_path = git_dir.join(reference);
    if reference_path.exists() {
        return fs::read_to_string(reference_path)
            .expect("read loose HEAD ref")
            .trim()
            .to_owned();
    }
    fs::read_to_string(git_dir.join("packed-refs"))
        .expect("read packed-refs")
        .lines()
        .find_map(|line| {
            let (id, name) = line.split_once(' ')?;
            (name == reference).then(|| id.to_owned())
        })
        .unwrap_or_else(|| panic!("HEAD ref {reference} missing from loose and packed refs"))
}

fn commit_tree(ord: &OrdHarness, message: &str) -> String {
    git_ok(ord, &["add", "--", "."], "git add generated tree");
    git_ok(
        ord,
        &["commit", "-q", "-m", message],
        "git commit generated tree",
    );
    git_head_id(ord)
}

fn read_tree_checkout(ord: &OrdHarness, name: &str, commit: &str) -> PathBuf {
    let oracle = ord.dir().join(name);
    fs::create_dir_all(&oracle).expect("create oracle checkout directory");
    let index = ord.dir().join(format!("{name}.index"));
    let mut git_dir = OsString::from("--git-dir=");
    git_dir.push(ord.work().join(".git"));
    let mut work_tree = OsString::from("--work-tree=");
    work_tree.push(&oracle);
    let mut command = Command::new(git_executable());
    command.current_dir(&oracle).args([
        git_dir,
        work_tree,
        OsString::from("read-tree"),
        OsString::from("--reset"),
        OsString::from("-u"),
        OsString::from(commit),
    ]);
    isolate_git(&mut command, ord);
    command.env("GIT_INDEX_FILE", &index);
    checked_action(
        command.output().expect("run Git read-tree oracle checkout"),
        "git read-tree oracle",
    );
    oracle
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct GitEntry {
    mode: u32,
    kind: Vec<u8>,
    id: GitId,
}

type GitEntries = BTreeMap<Vec<u8>, GitEntry>;
type OrdEntries = BTreeMap<Vec<u8>, TreeEntry>;
type OracleFiles = BTreeMap<Vec<u8>, Vec<u8>>;

fn parse_ls_tree(output: &[u8]) -> GitEntries {
    let mut entries = BTreeMap::new();
    for record in output.split(|&byte| byte == 0) {
        if record.is_empty() {
            continue;
        }
        let tab = record
            .iter()
            .position(|&byte| byte == b'\t')
            .expect("ls-tree record has a tab");
        let meta = &record[..tab];
        let path = record[tab + 1..].to_vec();
        let mut fields = meta.split(|&byte| byte == b' ');
        let mode_text = fields.next().expect("ls-tree mode");
        let kind = fields.next().expect("ls-tree object type").to_vec();
        let id_text = fields.next().expect("ls-tree object ID");
        let mode = u32::from_str_radix(std::str::from_utf8(mode_text).unwrap(), 8).unwrap();
        let id = oid(std::str::from_utf8(id_text).unwrap());
        entries.insert(path, GitEntry { mode, kind, id });
    }
    entries
}

fn git_entries(ord: &OrdHarness, commit: &str) -> GitEntries {
    let output = git_ok(
        ord,
        &["ls-tree", "-r", "-t", "-z", commit],
        "git ls-tree commit",
    );
    parse_ls_tree(&output)
}

fn oracle_files(root: &Path, entries: &GitEntries) -> OracleFiles {
    entries
        .iter()
        .filter(|(_, entry)| entry.kind == b"blob")
        .map(|(path, _)| {
            let file = path_below(root, path);
            (
                path.clone(),
                fs::read(file).expect("read Git checkout oracle"),
            )
        })
        .collect()
}

fn flatten_tree(repo: &Repo, tree_id: &ObjectId, prefix: &[u8], files: &mut OrdEntries) {
    let tree: Tree = load(repo, tree_id);
    for entry in tree.entries() {
        let path = join(prefix, &entry.name);
        files.insert(path.clone(), entry.clone());
        if entry.kind == EntryKind::Directory {
            flatten_tree(repo, &entry.target, &path, files);
        }
    }
}

fn flat_tree(repo: &Repo, change: &Change) -> OrdEntries {
    let mut flat = BTreeMap::new();
    flatten_tree(repo, &change.tree, b"", &mut flat);
    flat
}

fn imported_record(repo: &Repo, idx: &OpIndex, wanted: &GitId) -> Option<GitCommitRecord> {
    for sync in sync_records(repo, idx) {
        for commit_id in &sync.commits {
            let record: GitCommitRecord = load(repo, commit_id);
            if record.id == *wanted {
                return Some(record);
            }
        }
    }
    None
}

fn blob_paths(entries: &GitEntries) -> BTreeSet<Vec<u8>> {
    entries
        .iter()
        .filter(|(_, entry)| entry.kind == b"blob")
        .map(|(path, _)| path.clone())
        .collect()
}

fn ord_file_paths(entries: &OrdEntries) -> BTreeSet<Vec<u8>> {
    entries
        .iter()
        .filter(|(_, entry)| matches!(entry.kind, EntryKind::File | EntryKind::Executable))
        .map(|(path, _)| path.clone())
        .collect()
}

fn check_file_sets(
    flat: &OrdEntries,
    git_entries: &GitEntries,
    case: &Case,
    label: &str,
) -> Result<(), TestCaseError> {
    prop_assert_eq!(
        ord_file_paths(flat),
        blob_paths(git_entries),
        "{}: imported file paths differ for {:?}",
        label,
        case
    );
    Ok(())
}

fn compare_blob(
    repo: &Repo,
    flat: &OrdEntries,
    oracle: &OracleFiles,
    path: &[u8],
    case: &Case,
    label: &str,
) -> Result<(), TestCaseError> {
    let entry = flat.get(path).unwrap_or_else(|| {
        panic!(
            "{label}: imported tree lacks {}",
            String::from_utf8_lossy(path)
        )
    });
    prop_assert!(
        matches!(entry.kind, EntryKind::File | EntryKind::Executable),
        "{}: {} is not a file in the imported Tree: {:?}",
        label,
        String::from_utf8_lossy(path),
        case
    );
    let actual = read_file(repo.store(), &entry.target).expect("read imported file bytes");
    let expected = oracle.get(path).unwrap_or_else(|| {
        panic!(
            "{label}: checkout oracle lacks {}",
            String::from_utf8_lossy(path)
        )
    });
    prop_assert_eq!(
        &actual,
        expected,
        "{}: imported bytes differ from git checkout at {} for {:?}",
        label,
        String::from_utf8_lossy(path),
        case
    );
    Ok(())
}

fn check_root_import(
    repo: &Repo,
    record: &GitCommitRecord,
    entries: &GitEntries,
    oracle: &OracleFiles,
    case: &Case,
) -> Result<(), TestCaseError> {
    prop_assert_eq!(record.origin, Origin::Observed);
    let change: Change = load(repo, &record.revision);
    prop_assert!(
        change.parents.is_empty(),
        "the colocation import unexpectedly has a mapped parent: {:?}",
        case
    );
    let flat = flat_tree(repo, &change);
    check_file_sets(&flat, entries, case, "base import")?;
    for path in blob_paths(entries) {
        compare_blob(repo, &flat, oracle, &path, case, "base import")?;
    }
    Ok(())
}

fn same_git_entry(parent: &GitEntry, child: &GitEntry) -> bool {
    parent.mode == child.mode && parent.id == child.id
}

fn check_child_import(
    repo: &Repo,
    base_record: &GitCommitRecord,
    child_record: &GitCommitRecord,
    base_entries: &GitEntries,
    child_entries: &GitEntries,
    oracle: &OracleFiles,
    case: &Case,
) -> Result<(), TestCaseError> {
    prop_assert_eq!(child_record.origin, Origin::Observed);
    let base_change: Change = load(repo, &base_record.revision);
    let child_change: Change = load(repo, &child_record.revision);
    prop_assert_eq!(
        child_change.parents.as_slice(),
        std::slice::from_ref(&base_record.revision),
        "child import did not use the mapped first parent: {:?}",
        case
    );
    let base_flat = flat_tree(repo, &base_change);
    let child_flat = flat_tree(repo, &child_change);
    check_file_sets(&child_flat, child_entries, case, "child import")?;

    let reuse_required =
        case.base_attrs == case.child_attrs && !case.child_attrs.has_delegated_rules();
    for (path, child_entry) in child_entries {
        let unchanged = base_entries
            .get(path)
            .is_some_and(|base_entry| same_git_entry(base_entry, child_entry));
        if unchanged && reuse_required {
            let base_tree_entry = base_flat.get(path).unwrap_or_else(|| {
                panic!("base imported tree lacks {}", String::from_utf8_lossy(path))
            });
            let child_tree_entry = child_flat.get(path).unwrap_or_else(|| {
                panic!(
                    "child imported tree lacks {}",
                    String::from_utf8_lossy(path)
                )
            });
            prop_assert_eq!(
                child_tree_entry,
                base_tree_entry,
                "unchanged Git entry at {} did not reuse the parent Tree_Entry: {:?}",
                String::from_utf8_lossy(path),
                case
            );
        } else if child_entry.kind == b"blob" {
            compare_blob(repo, &child_flat, oracle, path, case, "child import")?;
        } else {
            let child_tree_entry = child_flat.get(path).unwrap_or_else(|| {
                panic!(
                    "child imported tree lacks {}",
                    String::from_utf8_lossy(path)
                )
            });
            prop_assert_eq!(
                child_tree_entry.kind,
                EntryKind::Directory,
                "changed non-blob Git entry at {} is not a directory: {:?}",
                String::from_utf8_lossy(path),
                case
            );
        }
    }
    Ok(())
}

fn copy_initialized_repo(template: &Path, ord: &OrdHarness) {
    let target = ord.work().join(".ord");
    copy_dir_linking_objects(template, &target);
    fs::remove_file(target.join("git/config-cache")).unwrap();
    let exclude = ord.work().join(".git/info/exclude");
    fs::create_dir_all(exclude.parent().unwrap()).unwrap();
    let mut lines = fs::read(&exclude).unwrap_or_default();
    if !lines.ends_with(b"\n") {
        lines.push(b'\n');
    }
    lines.extend_from_slice(b"/.ord/\n");
    fs::write(exclude, lines).unwrap();
}

fn run_case(
    case: &Case,
    git_template: &RepoTemplate,
    ord_template: &Path,
    filter_process: &str,
) -> Result<(), TestCaseError> {
    let ord = git_template.instantiate("git-smudge-prop");
    configure_repo(&ord, case, filter_process);

    write_tree(&ord, case.base_attrs, case, false);
    let base_hex = commit_tree(&ord, "base");
    let base_entries = git_entries(&ord, &base_hex);
    let base_oracle_dir = read_tree_checkout(&ord, "oracle-base", &base_hex);
    let base_oracle = oracle_files(&base_oracle_dir, &base_entries);

    copy_initialized_repo(ord_template, &ord);

    write_tree(&ord, case.child_attrs, case, true);
    let child_hex = commit_tree(&ord, "child");
    let child_entries = git_entries(&ord, &child_hex);
    let child_oracle_dir = read_tree_checkout(&ord, "oracle-child", &child_hex);
    let child_oracle = oracle_files(&child_oracle_dir, &child_entries);

    status_in_process(&ord, &StatusArgs::default());

    let repo = Repo::open(&ord.work(), LockMode::Read).unwrap();
    let (idx, report) = OpIndex::open_read_only(&repo).unwrap();
    assert_eq!(report.unrecovered_tail_bytes, 0);
    let base_id = oid(&base_hex);
    let child_id = oid(&child_hex);
    let base_record = imported_record(&repo, &idx, &base_id)
        .unwrap_or_else(|| panic!("base commit {base_hex} was not imported"));
    let child_record = imported_record(&repo, &idx, &child_id)
        .unwrap_or_else(|| panic!("child commit {child_hex} was not imported"));

    check_root_import(&repo, &base_record, &base_entries, &base_oracle, case)?;
    check_child_import(
        &repo,
        &base_record,
        &child_record,
        &base_entries,
        &child_entries,
        &child_oracle,
        case,
    )?;
    Ok(())
}

const SMUDGE_SHARD_SEEDS: [u64; 8] = [
    0x51a3_c908_7d4e_2b6f,
    0xe842_07b5_19cf_63a1,
    0x3f6d_b214_a850_9ce7,
    0xa097_4e3c_651b_d824,
    0x6c35_91da_4e82_0f5b,
    0xd718_2a6f_b304_c9e2,
    0x19e4_75c0_8a63_4bd8,
    0x84b6_d029_f175_36ac,
];

/// Runs one deterministic shard of Property 6. Individual failing seeds can be
/// replayed with `ORD_TEST_SEEDS=<seed>` via [`common::run_property_shard`].
fn import_writes_what_git_checkout_writes_shard(shard: usize) {
    let count = u32::try_from(
        common::shard_indices_with_offset(
            common::cases(CASES),
            shard,
            SMUDGE_SHARD_SEEDS.len(),
            common::shard_offset("prop_git_smudge"),
        )
        .len(),
    )
    .expect("shard case count fits in u32");
    if count == 0 && std::env::var_os("ORD_TEST_SEEDS").is_none() {
        return;
    }
    let filter_process = format_git_filter_command(&test_git_shim("filter_process"));
    let ord_template_repo = OrdHarness::new("git-smudge-template");
    init_git(&ord_template_repo, "false");
    init_default_in_process(&ord_template_repo);
    let ord_template = ord_template_repo.work().join(".ord");
    let git_template =
        RepoTemplate::sharing_keys("git-smudge-git-template", &ord_template_repo, |ord| {
            init_git_on_branch(ord, "main");
        });
    common::run_property_shard(count, SMUDGE_SHARD_SEEDS[shard], case_input, |case| {
        run_case(case, &git_template, &ord_template, &filter_process)
    })
    .unwrap_or_else(|failure| panic!("{failure}"));
}

// Feature: m3-colocated-git, Property 6: Import writes what `git checkout` writes
#[test]
fn import_writes_what_git_checkout_writes_shard_0() {
    import_writes_what_git_checkout_writes_shard(0);
}

#[test]
fn import_writes_what_git_checkout_writes_shard_1() {
    import_writes_what_git_checkout_writes_shard(1);
}

#[test]
fn import_writes_what_git_checkout_writes_shard_2() {
    import_writes_what_git_checkout_writes_shard(2);
}

#[test]
fn import_writes_what_git_checkout_writes_shard_3() {
    import_writes_what_git_checkout_writes_shard(3);
}

#[test]
fn import_writes_what_git_checkout_writes_shard_4() {
    import_writes_what_git_checkout_writes_shard(4);
}

#[test]
fn import_writes_what_git_checkout_writes_shard_5() {
    import_writes_what_git_checkout_writes_shard(5);
}

#[test]
fn import_writes_what_git_checkout_writes_shard_6() {
    import_writes_what_git_checkout_writes_shard(6);
}

#[test]
fn import_writes_what_git_checkout_writes_shard_7() {
    import_writes_what_git_checkout_writes_shard(7);
}

fn ord_ok(ord: &OrdHarness, args: &[&str], action: &str) {
    checked_action(ord_command(ord, args).output().unwrap(), action);
}

#[test]
fn cli_colocated_status_import_subprocess_smoke() {
    let ord = OrdHarness::new("git-smudge-cli-smoke");
    init_git(&ord, "false");
    fs::write(ord.work().join(".gitattributes"), "* text=auto eol=lf\n").unwrap();
    write_file(&ord, "src/sample.bin", b"line one\r\nline two\n");
    let base_hex = commit_tree(&ord, "smoke base");
    ord_ok(&ord, &["init"], "initialize colocated repo for smoke test");

    write_file(&ord, "src/sample.bin", b"line one\r\nline two\nchild\r\n");
    let child_hex = commit_tree(&ord, "smoke child");
    let child_entries = git_entries(&ord, &child_hex);
    let child_oracle_dir = read_tree_checkout(&ord, "oracle-smoke", &child_hex);
    let child_oracle = oracle_files(&child_oracle_dir, &child_entries);

    ord_ok(&ord, &["status"], "cli subprocess ord status import");

    let repo = Repo::open(&ord.work(), LockMode::Read).unwrap();
    let (idx, report) = OpIndex::open_read_only(&repo).unwrap();
    assert_eq!(report.unrecovered_tail_bytes, 0);
    assert!(
        imported_record(&repo, &idx, &oid(&base_hex)).is_some(),
        "base commit {base_hex} was not imported"
    );
    let child_record = imported_record(&repo, &idx, &oid(&child_hex))
        .unwrap_or_else(|| panic!("child commit {child_hex} was not imported"));
    let child_change: Change = load(&repo, &child_record.revision);
    let child_flat = flat_tree(&repo, &child_change);
    assert_eq!(ord_file_paths(&child_flat), blob_paths(&child_entries));
    for (path, expected) in &child_oracle {
        let entry = child_flat.get(path).expect("imported file present");
        let actual = read_file(repo.store(), &entry.target).unwrap();
        assert_eq!(&actual, expected);
    }
}
