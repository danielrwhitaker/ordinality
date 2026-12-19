// Feature: m3-colocated-git, Property 6: Import writes what `git checkout` writes
//!
//! Uses real Git checkouts as the oracle for imported file bytes, and checks
//! that unchanged Git entries reuse the parent Revision's Tree_Entry exactly.

use std::collections::{BTreeMap, BTreeSet};
use std::ffi::{OsStr, OsString};
use std::fmt;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

use pqvcs_cli::ops::OpIndex;
use pqvcs_cli::repo::{LockMode, Repo};
use pqvcs_kernel::chunk::read_file;
use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::git::{GitCommitRecord, GitId, GitSyncRecord, ObjectFormat, Origin};
use pqvcs_kernel::hash::ObjectId;
use pqvcs_kernel::history::{Change, EntryKind, Tree, TreeEntry};
use pqvcs_kernel::record::{op_type, LocalOperationRecord};
use pqvcs_kernel::store::ObjectStore;
use proptest::prelude::*;

use crate::common::{self, checked_action, join, Sor};
use crate::git_common::{init_git, isolate_git};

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
}

#[derive(Clone, Copy, Debug)]
enum AutoCrlfSpec {
    False,
    True,
    Input,
}

impl AutoCrlfSpec {
    fn git(self) -> &'static str {
        match self {
            Self::False => "false",
            Self::True => "true",
            Self::Input => "input",
        }
    }
}

#[derive(Clone, Copy, Debug)]
enum EolSpec {
    Native,
    Lf,
    Crlf,
}

impl EolSpec {
    fn git(self) -> &'static str {
        match self {
            Self::Native => "native",
            Self::Lf => "lf",
            Self::Crlf => "crlf",
        }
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

fn git_at<I, S>(sor: &Sor, dir: &Path, args: I) -> Output
where
    I: IntoIterator<Item = S>,
    S: AsRef<OsStr>,
{
    let mut command = Command::new("git");
    command.current_dir(dir).args(args);
    isolate_git(&mut command, sor);
    command.output().expect("run Git in the scratch repository")
}

fn git_work<I, S>(sor: &Sor, args: I) -> Output
where
    I: IntoIterator<Item = S>,
    S: AsRef<OsStr>,
{
    git_at(sor, &sor.work(), args)
}

fn git_ok(sor: &Sor, args: &[&str], action: &str) -> Vec<u8> {
    checked_action(git_work(sor, args), action)
}

fn sor_ok(sor: &Sor, key_dir: &Path, args: &[&str], action: &str) {
    let mut command = sor.command(args);
    isolate_git(&mut command, sor);
    command.env("PQVCS_KEY_DIR", key_dir);
    command.env_remove("ORD_GIT");
    checked_action(command.output().unwrap(), action);
}

fn text(bytes: &[u8]) -> String {
    std::str::from_utf8(bytes).unwrap().trim().to_owned()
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

fn write_file(sor: &Sor, path: &str, bytes: &[u8]) {
    let target = path_below(&sor.work(), path.as_bytes());
    if let Some(parent) = target.parent() {
        fs::create_dir_all(parent).expect("create generated file directory");
    }
    fs::write(target, bytes).expect("write generated file bytes");
}

fn write_tree(sor: &Sor, attrs: AttrKind, case: &Case, child: bool) {
    fs::write(sor.work().join(".gitattributes"), attrs.attributes())
        .expect("write generated .gitattributes");
    for (file, changed) in case.files.iter().zip(&case.modify) {
        let bytes = if child && *changed {
            &file.changed
        } else {
            &file.base
        };
        write_file(sor, &file.path, bytes);
    }
}

fn configure_repo(sor: &Sor, case: &Case) {
    init_git(sor, case.autocrlf.git());
    for (args, action) in [
        (
            vec!["symbolic-ref", "HEAD", "refs/heads/main"],
            "select main branch",
        ),
        (
            vec!["config", "--local", "core.eol", case.core_eol.git()],
            "set core.eol",
        ),
        (
            vec!["config", "--local", "core.quotepath", "false"],
            "set core.quotepath",
        ),
    ] {
        git_ok(sor, &args, action);
    }
    if case.base_attrs.uses_filter() || case.child_attrs.uses_filter() {
        for args in [
            vec!["config", "--local", "filter.proptest.clean", "tr a-z A-Z"],
            vec!["config", "--local", "filter.proptest.smudge", "tr A-Z a-z"],
            vec!["config", "--local", "filter.proptest.required", "true"],
        ] {
            git_ok(sor, &args, "configure proptest filter");
        }
    }
}

fn commit_tree(sor: &Sor, message: &str) -> String {
    git_ok(sor, &["add", "--", "."], "git add generated tree");
    git_ok(
        sor,
        &[
            "-c",
            "maintenance.auto=false",
            "commit",
            "-q",
            "-m",
            message,
        ],
        "git commit generated tree",
    );
    text(&git_ok(sor, &["rev-parse", "HEAD"], "read committed HEAD"))
}

fn worktree_checkout(sor: &Sor, name: &str, commit: &str) -> PathBuf {
    let oracle = sor.dir().join(name);
    let args = vec![
        OsString::from("worktree"),
        OsString::from("add"),
        OsString::from("--quiet"),
        OsString::from("--detach"),
        oracle.as_os_str().to_os_string(),
        OsString::from(commit),
    ];
    checked_action(git_work(sor, args), "git worktree add oracle");
    oracle
}

fn checkout_oracle(sor: &Sor, oracle: &Path, commit: &str) {
    checked_action(
        git_at(
            sor,
            oracle,
            ["checkout", "--quiet", "--force", "--detach", commit],
        ),
        "git checkout oracle",
    );
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct GitEntry {
    mode: u32,
    kind: Vec<u8>,
    id: GitId,
}

type GitEntries = BTreeMap<Vec<u8>, GitEntry>;
type SorEntries = BTreeMap<Vec<u8>, TreeEntry>;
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

fn git_entries(sor: &Sor, commit: &str) -> GitEntries {
    let output = git_ok(
        sor,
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

fn load<T: Canonical>(repo: &Repo, id: &ObjectId) -> T {
    T::decode(&repo.store().get(id).unwrap()).unwrap()
}

fn flatten_tree(repo: &Repo, tree_id: &ObjectId, prefix: &[u8], files: &mut SorEntries) {
    let tree: Tree = load(repo, tree_id);
    for entry in tree.entries() {
        let path = join(prefix, &entry.name);
        files.insert(path.clone(), entry.clone());
        if entry.kind == EntryKind::Directory {
            flatten_tree(repo, &entry.target, &path, files);
        }
    }
}

fn flat_tree(repo: &Repo, change: &Change) -> SorEntries {
    let mut flat = BTreeMap::new();
    flatten_tree(repo, &change.tree, b"", &mut flat);
    flat
}

fn sync_records<'a>(
    repo: &'a Repo,
    index: &'a OpIndex,
) -> impl Iterator<Item = GitSyncRecord> + 'a {
    index
        .ops()
        .iter()
        .zip(index.records())
        .filter(|(op, _)| matches!(op.op_type, op_type::GIT_IMPORT | op_type::GIT_EXPORT))
        .map(move |(_, stored)| {
            let op = stored
                .to_signed::<LocalOperationRecord>()
                .unwrap()
                .decode_record()
                .unwrap();
            load(repo, &op.outputs[1])
        })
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

fn sor_file_paths(entries: &SorEntries) -> BTreeSet<Vec<u8>> {
    entries
        .iter()
        .filter(|(_, entry)| matches!(entry.kind, EntryKind::File | EntryKind::Executable))
        .map(|(path, _)| path.clone())
        .collect()
}

fn check_file_sets(
    flat: &SorEntries,
    git_entries: &GitEntries,
    case: &Case,
    label: &str,
) -> Result<(), TestCaseError> {
    prop_assert_eq!(
        sor_file_paths(flat),
        blob_paths(git_entries),
        "{}: imported file paths differ for {:?}",
        label,
        case
    );
    Ok(())
}

fn compare_blob(
    repo: &Repo,
    flat: &SorEntries,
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

    for (path, child_entry) in child_entries {
        let unchanged = base_entries
            .get(path)
            .is_some_and(|base_entry| same_git_entry(base_entry, child_entry));
        if unchanged {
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

fn copy_tree(source: &Path, target: &Path) {
    fs::create_dir_all(target).unwrap();
    for entry in fs::read_dir(source).unwrap() {
        let entry = entry.unwrap();
        let source_path = entry.path();
        let target_path = target.join(entry.file_name());
        let kind = entry.file_type().unwrap();
        if kind.is_dir() {
            copy_tree(&source_path, &target_path);
        } else {
            assert!(kind.is_file(), "unexpected non-file in {source_path:?}");
            fs::copy(&source_path, &target_path).unwrap();
        }
    }
}

fn copy_initialized_repo(template: &Path, sor: &Sor) {
    let target = sor.work().join(".sor");
    copy_tree(template, &target);
    fs::remove_file(target.join("git/config-cache")).unwrap();
    let exclude = sor.work().join(".git/info/exclude");
    fs::create_dir_all(exclude.parent().unwrap()).unwrap();
    let mut lines = fs::read(&exclude).unwrap_or_default();
    if !lines.ends_with(b"\n") {
        lines.push(b'\n');
    }
    lines.extend_from_slice(b"/.sor/\n");
    fs::write(exclude, lines).unwrap();
}

fn run_case(case: &Case, key_dir: &Path, template: &Path) -> Result<(), TestCaseError> {
    let sor = Sor::new("git-smudge-prop");
    configure_repo(&sor, case);

    write_tree(&sor, case.base_attrs, case, false);
    let base_hex = commit_tree(&sor, "base");
    let base_entries = git_entries(&sor, &base_hex);
    let base_oracle_dir = worktree_checkout(&sor, "oracle-base", &base_hex);
    let base_oracle = oracle_files(&base_oracle_dir, &base_entries);

    copy_initialized_repo(template, &sor);

    write_tree(&sor, case.child_attrs, case, true);
    let child_hex = commit_tree(&sor, "child");
    let child_entries = git_entries(&sor, &child_hex);
    checkout_oracle(&sor, &base_oracle_dir, &child_hex);
    let child_oracle = oracle_files(&base_oracle_dir, &child_entries);

    sor_ok(
        &sor,
        key_dir,
        &["status"],
        "ord status imports child commit",
    );

    let repo = Repo::open(&sor.work(), LockMode::Read).unwrap();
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
        common::shard_indices(common::cases(CASES), shard, SMUDGE_SHARD_SEEDS.len()).len(),
    )
    .expect("shard case count fits in u32");
    if count == 0 && std::env::var_os("ORD_TEST_SEEDS").is_none() {
        return;
    }
    let key_holder = Sor::new("git-smudge-keys");
    let key_dir = key_holder.key_dir();
    let template_repo = Sor::new("git-smudge-template");
    init_git(&template_repo, "false");
    sor_ok(
        &template_repo,
        &key_dir,
        &["init"],
        "initialize template repository",
    );
    let template = template_repo.work().join(".sor");
    common::run_property_shard(count, SMUDGE_SHARD_SEEDS[shard], case_input, |case| {
        run_case(case, &key_dir, &template)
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
