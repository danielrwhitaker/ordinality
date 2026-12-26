// Feature: m3-colocated-git, Property 4: Git object IDs and loose objects match Git
//! Property 4: Git object IDs and loose objects match Git.
//!
//! Requirements 1.3, 2.8, 7.8. The reference is the real Git binary in both
//! object formats. Each case writes a small object graph: generated blobs, a
//! tree whose input entries are intentionally unordered, and a commit whose
//! parents already exist. Every written object is compared with
//! `git hash-object` and read back with `git cat-file`; the scratch repository
//! then passes `git fsck --strict`, and a second write must leave the existing
//! object file alone.

use std::collections::HashSet;
use std::fs;
use std::path::PathBuf;
use std::process::{Command, Output, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};

use pqvcs_cli::git::objects::{commit_body, tree_body, GitTreeEntry, LooseWriter, NewCommit};
use pqvcs_kernel::git::{git_object_id, GitId, GitObjectType, ObjectFormat};
use pqvcs_kernel::history::ChangeId;
use proptest::prelude::*;
use proptest::test_runner::RngSeed;
use std::io::Write;

use pqvcs_cli_test_support::git::{cat_file_batch, git, git_executable, isolate_git};
use pqvcs_cli_test_support::OrdHarness;

struct ScratchRepo {
    ord: OrdHarness,
    format: ObjectFormat,
    fixture_parents: Vec<GitId>,
}

impl ScratchRepo {
    fn new(format: ObjectFormat) -> Self {
        let ord = OrdHarness::new(match format {
            ObjectFormat::Sha1 => "git-objects-sha1",
            ObjectFormat::Sha256 => "git-objects-sha256",
        });

        let format_arg = match format {
            ObjectFormat::Sha1 => "--object-format=sha1",
            ObjectFormat::Sha256 => "--object-format=sha256",
        };
        let init = git(&ord, ["init", "--quiet", "--template=", format_arg]);
        assert!(init.status.success(), "git init {format_arg}: {init:?}");

        let writer = LooseWriter::new(ord.work().join(".git").join("objects"), format);
        let empty_tree = writer
            .write(GitObjectType::Tree, b"")
            .expect("write fixture empty tree");
        let first = write_fixture_commit(&writer, empty_tree.clone(), &[], 0x31);
        let second = write_fixture_commit(&writer, empty_tree, std::slice::from_ref(&first), 0x32);
        writer.flush().expect("flush fixture objects");
        Self {
            ord,
            format,
            fixture_parents: vec![first, second],
        }
    }

    fn writer(&self) -> LooseWriter {
        LooseWriter::new(self.ord.work().join(".git").join("objects"), self.format)
    }
}

fn write_fixture_commit(
    writer: &LooseWriter,
    tree: GitId,
    parents: &[GitId],
    discriminator: u8,
) -> GitId {
    let body = commit_body(&NewCommit {
        tree,
        parents: parents.to_vec(),
        name: b"Fixture Author".to_vec(),
        email: b"fixture@ord.invalid".to_vec(),
        time_ms: 1_700_000_000_000,
        change_id: ChangeId([discriminator; 16]),
        message: b"fixture parent\n".to_vec(),
        ord_signer: None,
        ord_agent_run: None,
    })
    .expect("fixture commit body");
    writer
        .write(GitObjectType::Commit, &body)
        .expect("write fixture commit")
}

struct ScratchRepos {
    sha1: ScratchRepo,
    sha256: ScratchRepo,
}

impl ScratchRepos {
    fn new() -> Self {
        Self {
            sha1: ScratchRepo::new(ObjectFormat::Sha1),
            sha256: ScratchRepo::new(ObjectFormat::Sha256),
        }
    }

    fn get(&self, format: ObjectFormat) -> &ScratchRepo {
        match format {
            ObjectFormat::Sha1 => &self.sha1,
            ObjectFormat::Sha256 => &self.sha256,
        }
    }
}

fn output_summary(output: &Output) -> String {
    fn lossy(bytes: &[u8]) -> String {
        const LIMIT: usize = 512;
        let shown = if bytes.len() > LIMIT {
            &bytes[..LIMIT]
        } else {
            bytes
        };
        format!("{} ({} bytes)", String::from_utf8_lossy(shown), bytes.len())
    }
    format!(
        "status {:?}; stdout {}; stderr {}",
        output.status,
        lossy(&output.stdout),
        lossy(&output.stderr)
    )
}

fn git_with_stdin(repo: &ScratchRepo, args: &[&str], input: &[u8]) -> Result<Output, String> {
    let mut command = Command::new(git_executable());
    command
        .current_dir(repo.ord.work())
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    isolate_git(&mut command, &repo.ord);
    let mut child = command
        .spawn()
        .map_err(|error| format!("spawn git {args:?}: {error}"))?;
    let write_result = if let Some(mut stdin) = child.stdin.take() {
        let result = stdin.write_all(input);
        drop(stdin);
        Some(result)
    } else {
        None
    };
    let output = child
        .wait_with_output()
        .map_err(|error| format!("wait for git {args:?}: {error}"))?;
    if let Some(Err(error)) = write_result {
        return Err(format!("write git {args:?} stdin: {error}"));
    }
    Ok(output)
}

fn first_difference(want: &[u8], got: &[u8]) -> String {
    if let Some((position, (left, right))) = want
        .iter()
        .zip(got.iter())
        .enumerate()
        .find(|(_, (left, right))| left != right)
        .map(|(position, (left, right))| (position, (*left, *right)))
    {
        return format!("first differs at byte {position}: want {left:#04x}, got {right:#04x}");
    }
    format!("lengths differ: want {}, got {}", want.len(), got.len())
}

struct Written {
    ty: GitObjectType,
    body: Vec<u8>,
    id: GitId,
}

static HASH_BATCH_COUNTER: AtomicU64 = AtomicU64::new(0);

struct TempDirCleanup(PathBuf);

impl Drop for TempDirCleanup {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn write_loose(repo: &ScratchRepo, ty: GitObjectType, body: &[u8]) -> Result<Written, String> {
    let writer = repo.writer();
    let id = writer
        .write(ty, body)
        .map_err(|error| format!("LooseWriter::write {} failed: {error:?}", ty.as_str()))?;
    writer
        .flush()
        .map_err(|error| format!("LooseWriter::flush {} failed: {error:?}", ty.as_str()))?;
    let kernel_id = git_object_id(repo.format, ty, body);
    if id != kernel_id {
        return Err(format!(
            "LooseWriter ID differs from kernel git_object_id for {}",
            ty.as_str()
        ));
    }
    Ok(Written {
        ty,
        body: body.to_vec(),
        id,
    })
}

fn verify_written_objects(repo: &ScratchRepo, written: &[Written]) -> Result<(), String> {
    if written.is_empty() {
        return Ok(());
    }

    let batch_id = HASH_BATCH_COUNTER.fetch_add(1, Ordering::Relaxed);
    let temp_dir = repo.ord.dir().join(format!("hash-batch-{batch_id}"));
    fs::create_dir_all(&temp_dir).map_err(|error| {
        format!(
            "create hash-object temp dir {}: {error}",
            temp_dir.display()
        )
    })?;
    let _cleanup = TempDirCleanup(temp_dir.clone());

    let mut by_type: [Vec<(usize, &Written)>; 3] = [Vec::new(), Vec::new(), Vec::new()];
    for (index, object) in written.iter().enumerate() {
        let slot = match object.ty {
            GitObjectType::Blob => 0,
            GitObjectType::Tree => 1,
            GitObjectType::Commit => 2,
            GitObjectType::Tag => {
                return Err(format!(
                    "unexpected object type {} in batch verification",
                    object.ty.as_str()
                ));
            }
        };
        by_type[slot].push((index, object));
    }

    for (ty, group) in [
        (GitObjectType::Blob, &by_type[0]),
        (GitObjectType::Tree, &by_type[1]),
        (GitObjectType::Commit, &by_type[2]),
    ] {
        if group.is_empty() {
            continue;
        }
        let mut stdin_paths = String::new();
        for &(index, object) in group {
            let file_path = temp_dir.join(format!("{index}.bin"));
            fs::write(&file_path, &object.body).map_err(|error| {
                format!("write hash-object input {}: {error}", file_path.display())
            })?;
            let normalized = file_path.to_string_lossy().replace('\\', "/");
            stdin_paths.push_str(&normalized);
            stdin_paths.push('\n');
        }
        let hash_args = ["hash-object", "-t", ty.as_str(), "--stdin-paths"];
        let hash = git_with_stdin(repo, &hash_args, stdin_paths.as_bytes())?;
        if !hash.status.success() {
            return Err(format!(
                "git {hash_args:?} failed: {}",
                output_summary(&hash)
            ));
        }
        let reference = String::from_utf8(hash.stdout)
            .map_err(|error| format!("git hash-object printed non-UTF8: {error}"))?;
        let lines: Vec<&str> = reference.lines().collect();
        if lines.len() != group.len() {
            return Err(format!(
                "git {hash_args:?} returned {} IDs for {} objects",
                lines.len(),
                group.len()
            ));
        }
        for (&(_, object), line) in group.iter().zip(lines) {
            let hex_id = hex::encode(object.id.bytes());
            if line.trim() != hex_id {
                return Err(format!(
                    "{} ID mismatch: LooseWriter {hex_id}, git hash-object {}",
                    ty.as_str(),
                    line.trim()
                ));
            }
        }
    }

    let hex_ids: Vec<String> = written
        .iter()
        .map(|object| hex::encode(object.id.bytes()))
        .collect();
    let batch = cat_file_batch(&repo.ord, &hex_ids)?;
    for (object, hex_id) in written.iter().zip(&hex_ids) {
        let (actual_type, actual_body) = batch
            .get(hex_id)
            .ok_or_else(|| format!("cat-file --batch missing response for {hex_id}"))?;
        if actual_type != object.ty.as_str() {
            return Err(format!(
                "cat-file type mismatch for {hex_id}: want {}, got {actual_type}",
                object.ty.as_str(),
            ));
        }
        if actual_body != &object.body {
            return Err(format!(
                "cat-file body mismatch for {} {hex_id}: {}",
                object.ty.as_str(),
                first_difference(&object.body, actual_body)
            ));
        }
    }

    Ok(())
}

fn write_once(
    repo: &ScratchRepo,
    ty: GitObjectType,
    body: &[u8],
    written: &mut Vec<Written>,
) -> Result<GitId, String> {
    if let Some(existing) = written
        .iter()
        .find(|existing| existing.ty == ty && existing.body == body)
    {
        return Ok(existing.id.clone());
    }
    let object = write_loose(repo, ty, body)?;
    let id = object.id.clone();
    written.push(object);
    Ok(id)
}

fn check_fsck(repo: &ScratchRepo) -> Result<(), String> {
    // Loose objects only: no commit-graph or multi-pack index to verify, so
    // skip the two processes fsck would start for them.
    let out = git(
        &repo.ord,
        [
            "-c",
            "core.commitGraph=false",
            "-c",
            "core.multiPackIndex=false",
            "fsck",
            "--strict",
        ],
    );
    let stdout = String::from_utf8_lossy(&out.stdout).to_ascii_lowercase();
    let stderr = String::from_utf8_lossy(&out.stderr).to_ascii_lowercase();
    let reports_error = stdout
        .lines()
        .chain(stderr.lines())
        .any(|line| line.starts_with("error") || line.starts_with("fatal"));
    if !out.status.success() || reports_error {
        return Err(format!(
            "git fsck --strict reported an error: {}",
            output_summary(&out)
        ));
    }
    Ok(())
}

fn object_path(repo: &ScratchRepo, id: &GitId) -> PathBuf {
    let hex_id = hex::encode(id.bytes());
    let (shard, name) = hex_id.split_at(2);
    repo.ord
        .work()
        .join(".git")
        .join("objects")
        .join(shard)
        .join(name)
}

fn check_second_write_does_not_replace(repo: &ScratchRepo, object: &Written) -> Result<(), String> {
    let path = object_path(repo, &object.id);
    let original = fs::read(&path)
        .map_err(|error| format!("read written object {}: {error}", path.display()))?;
    let mut sentinel = b"ord property 4 sentinel\n".to_vec();
    sentinel.extend_from_slice(object.id.bytes());
    fs::write(&path, &sentinel)
        .map_err(|error| format!("replace object with sentinel {}: {error}", path.display()))?;

    let writer = repo.writer();
    let second = writer
        .write(object.ty, &object.body)
        .and_then(|id| writer.flush().map(|()| id));
    let after = fs::read(&path);
    let restore = fs::write(&path, &original);
    if let Err(error) = restore {
        return Err(format!(
            "restore object after no-replace check {}: {error}",
            path.display()
        ));
    }
    let second = second.map_err(|error| format!("second LooseWriter::write failed: {error:?}"))?;
    if second != object.id {
        return Err("second LooseWriter::write returned a different GitId".to_string());
    }
    let after =
        after.map_err(|error| format!("read sentinel object {}: {error}", path.display()))?;
    if after != sentinel {
        return Err(format!(
            "second LooseWriter::write replaced the existing file {}",
            path.display()
        ));
    }
    Ok(())
}

fn valid_tree_name(name: &[u8]) -> bool {
    !name.is_empty()
        && !name.contains(&b'/')
        && !name.contains(&0)
        && name != b"."
        && name != b".."
        && !name.eq_ignore_ascii_case(b".git")
}

fn valid_identity_field(field: &[u8]) -> bool {
    !field.is_empty()
        && !field
            .iter()
            .any(|&byte| matches!(byte, 0 | b'\n' | b'\r' | b'<' | b'>'))
}

fn blob_body() -> impl Strategy<Value = Vec<u8>> {
    prop_oneof![
        1 => Just(Vec::new()),
        5 => prop::collection::vec(any::<u8>(), 1usize..512),
        2 => prop::collection::vec(any::<u8>(), 1usize..512).prop_map(|mut bytes| {
            bytes.insert(0, 0xff);
            bytes
        }),
        2 => prop::collection::vec(any::<u8>(), 65_536usize..70_000),
    ]
}

fn tree_name() -> impl Strategy<Value = Vec<u8>> {
    prop_oneof![
        4 => prop::sample::select(vec![
            b"a".to_vec(),
            b"a.txt".to_vec(),
            b"a0".to_vec(),
            b"b".to_vec(),
            b"dir".to_vec(),
            b"sub".to_vec(),
            b"z".to_vec(),
            b"\xff".to_vec(),
        ]),
        2 => prop::collection::vec(any::<u8>(), 1usize..16)
            .prop_filter("valid tree name", |name| valid_tree_name(name)),
    ]
}

#[derive(Debug, Clone)]
struct EntrySpec {
    name: Vec<u8>,
    mode: u64,
    use_secondary: bool,
}

fn entry_spec() -> impl Strategy<Value = EntrySpec> {
    (
        tree_name(),
        prop::sample::select(vec![0o100644u64, 0o100755, 0o120000]),
        any::<bool>(),
    )
        .prop_map(|(name, mode, use_secondary)| EntrySpec {
            name,
            mode,
            use_secondary,
        })
}

#[derive(Debug, Clone)]
struct NestedSpec {
    name: Vec<u8>,
    entries: Vec<EntrySpec>,
}

fn nested_spec() -> impl Strategy<Value = NestedSpec> {
    (tree_name(), prop::collection::vec(entry_spec(), 0usize..3))
        .prop_map(|(name, entries)| NestedSpec { name, entries })
}

fn identity_field() -> impl Strategy<Value = Vec<u8>> {
    prop::collection::vec(any::<u8>(), 1usize..32)
        .prop_filter("valid commit identity field", |field| {
            valid_identity_field(field)
        })
}

fn message_bytes() -> impl Strategy<Value = Vec<u8>> {
    prop_oneof![
        1 => Just(Vec::new()),
        5 => prop::collection::vec(any::<u8>(), 0usize..512),
        1 => prop::collection::vec(any::<u8>(), 512usize..4_096),
    ]
    .prop_filter("Git rejects NUL bytes in commit objects", |message| {
        !message.contains(&0)
    })
}

#[derive(Debug, Clone)]
struct CommitSpec {
    name: Vec<u8>,
    email: Vec<u8>,
    time_ms: u64,
    change: [u8; 16],
    message: Vec<u8>,
    parent_count: usize,
}

fn commit_spec() -> impl Strategy<Value = CommitSpec> {
    (
        identity_field(),
        identity_field(),
        any::<u64>(),
        any::<[u8; 16]>(),
        message_bytes(),
        0usize..=2,
    )
        .prop_map(
            |(name, email, time_ms, change, message, parent_count)| CommitSpec {
                name,
                email,
                time_ms,
                change,
                message,
                parent_count,
            },
        )
}

#[derive(Debug, Clone)]
struct ObjectCase {
    format: ObjectFormat,
    primary_blob: Vec<u8>,
    secondary_blob: Option<Vec<u8>>,
    root_entries: Vec<EntrySpec>,
    nested: Option<NestedSpec>,
    commit: CommitSpec,
}

fn object_case() -> impl Strategy<Value = ObjectCase> {
    (
        any::<bool>(),
        blob_body(),
        prop::option::of(blob_body()),
        prop::collection::vec(entry_spec(), 1usize..5),
        prop::option::of(nested_spec()),
        commit_spec(),
    )
        .prop_map(
            |(sha256, primary_blob, secondary_blob, root_entries, nested, commit)| ObjectCase {
                format: if sha256 {
                    ObjectFormat::Sha256
                } else {
                    ObjectFormat::Sha1
                },
                primary_blob,
                secondary_blob,
                root_entries,
                nested,
                commit,
            },
        )
}

fn unique_name(name: &[u8], used: &mut HashSet<Vec<u8>>) -> Vec<u8> {
    let mut unique = name.to_vec();
    while !used.insert(unique.clone()) {
        unique.extend_from_slice(b"_u");
    }
    unique
}

fn make_entries(
    specs: &[EntrySpec],
    primary: &GitId,
    secondary: Option<&GitId>,
    used: &mut HashSet<Vec<u8>>,
) -> Vec<GitTreeEntry> {
    specs
        .iter()
        .map(|spec| GitTreeEntry {
            mode: spec.mode,
            name: unique_name(&spec.name, used),
            id: if spec.use_secondary {
                secondary.unwrap_or(primary).clone()
            } else {
                primary.clone()
            },
        })
        .collect()
}

fn run_case(repos: &ScratchRepos, case: ObjectCase) -> Result<(), TestCaseError> {
    run_object_case(repos, case).map_err(TestCaseError::fail)
}

fn run_object_case(repos: &ScratchRepos, case: ObjectCase) -> Result<(), String> {
    let repo = repos.get(case.format);
    let mut written = Vec::new();
    let primary = write_once(repo, GitObjectType::Blob, &case.primary_blob, &mut written)?;
    let secondary = case
        .secondary_blob
        .as_deref()
        .map(|body| write_once(repo, GitObjectType::Blob, body, &mut written))
        .transpose()?;

    let mut root_names = HashSet::new();
    let mut entries = make_entries(
        &case.root_entries,
        &primary,
        secondary.as_ref(),
        &mut root_names,
    );
    if let Some(nested) = &case.nested {
        let mut nested_names = HashSet::new();
        let nested_entries = make_entries(
            &nested.entries,
            &primary,
            secondary.as_ref(),
            &mut nested_names,
        );
        let nested_body = tree_body(&nested_entries)
            .map_err(|error| format!("nested tree_body failed: {error:?}"))?;
        let nested_id = write_once(repo, GitObjectType::Tree, &nested_body, &mut written)?;
        entries.push(GitTreeEntry {
            mode: 0o040000,
            name: unique_name(&nested.name, &mut root_names),
            id: nested_id,
        });
    }
    let root_body =
        tree_body(&entries).map_err(|error| format!("root tree_body failed: {error:?}"))?;
    let tree = write_once(repo, GitObjectType::Tree, &root_body, &mut written)?;

    let parents = repo
        .fixture_parents
        .iter()
        .take(case.commit.parent_count)
        .cloned()
        .collect();
    let commit = commit_body(&NewCommit {
        tree,
        parents,
        name: case.commit.name,
        email: case.commit.email,
        time_ms: case.commit.time_ms,
        change_id: ChangeId(case.commit.change),
        message: case.commit.message,
        ord_signer: None,
        ord_agent_run: None,
    })
    .map_err(|error| format!("commit_body failed: {error:?}"))?;
    write_once(repo, GitObjectType::Commit, &commit, &mut written)?;

    verify_written_objects(repo, &written)?;
    for object in &written {
        check_second_write_does_not_replace(repo, object)?;
    }
    Ok(())
}

fn run_blob_edge_examples(repos: &ScratchRepos) {
    let mut large = vec![0xff];
    while large.len() < 70_000 {
        let byte = u8::try_from(large.len() % 251).unwrap();
        large.push(byte);
    }
    for repo in [&repos.sha1, &repos.sha256] {
        let mut written = Vec::new();
        for body in [
            Vec::new(),
            b"not UTF-8: \xff\xc3\x28".to_vec(),
            large.clone(),
        ] {
            write_once(repo, GitObjectType::Blob, &body, &mut written)
                .unwrap_or_else(|error| panic!("blob edge example: {error}"));
        }
        verify_written_objects(repo, &written)
            .unwrap_or_else(|error| panic!("blob edge verify: {error}"));
        for object in &written {
            check_second_write_does_not_replace(repo, object)
                .unwrap_or_else(|error| panic!("blob edge rewrite: {error}"));
        }
    }
}

const OBJECT_SHARD_SEEDS: [u64; 8] = [
    0xea60_91c4_275b_83df,
    0x519c_a806_e4f2_7b39,
    0xbd28_43e1_9a05_c67e,
    0x237f_d5b8_604e_ac91,
    0x78c3_1e92_4f0a_b56d,
    0xc409_67ab_d138_2e54,
    0x3f5e_82d0_7c91_4a8b,
    0x96b1_04f7_5e2c_d830,
];

fn shard_case_count(shard: usize) -> u32 {
    pqvcs_cli_test_support::shard_case_count(
        100,
        shard,
        OBJECT_SHARD_SEEDS.len(),
        pqvcs_cli_test_support::shard_offset("prop_git_objects"),
    )
}

fn git_objects_config(shard: usize, cases: u32) -> ProptestConfig {
    // `source_file` preserves proptest's failing-seed replay record even
    // though the runner is explicit so the two scratch repositories are reused.
    let mut config = ProptestConfig::with_cases(cases);
    config.rng_seed = RngSeed::Fixed(OBJECT_SHARD_SEEDS[shard]);
    config.source_file = Some(file!());
    config
}

fn git_object_ids_and_loose_objects_match_git_shard(shard: usize) {
    let cases = shard_case_count(shard);
    if cases == 0 && shard != 0 {
        return;
    }
    let repos = ScratchRepos::new();
    if shard == 0 {
        run_blob_edge_examples(&repos);
    }
    if cases > 0 {
        let mut runner = prop::test_runner::TestRunner::new(git_objects_config(shard, cases));
        runner
            .run(&object_case(), |case| run_case(&repos, case))
            .unwrap();
    }
    check_fsck(&repos.sha1).unwrap_or_else(|error| panic!("sha1 shard fsck: {error}"));
    check_fsck(&repos.sha256).unwrap_or_else(|error| panic!("sha256 shard fsck: {error}"));
}

// Feature: m3-colocated-git, Property 4: Git object IDs and loose objects match Git
#[test]
fn git_object_ids_and_loose_objects_match_git_shard_0() {
    git_object_ids_and_loose_objects_match_git_shard(0);
}

#[test]
fn git_object_ids_and_loose_objects_match_git_shard_1() {
    git_object_ids_and_loose_objects_match_git_shard(1);
}

#[test]
fn git_object_ids_and_loose_objects_match_git_shard_2() {
    git_object_ids_and_loose_objects_match_git_shard(2);
}

#[test]
fn git_object_ids_and_loose_objects_match_git_shard_3() {
    git_object_ids_and_loose_objects_match_git_shard(3);
}

#[test]
fn git_object_ids_and_loose_objects_match_git_shard_4() {
    git_object_ids_and_loose_objects_match_git_shard(4);
}

#[test]
fn git_object_ids_and_loose_objects_match_git_shard_5() {
    git_object_ids_and_loose_objects_match_git_shard(5);
}

#[test]
fn git_object_ids_and_loose_objects_match_git_shard_6() {
    git_object_ids_and_loose_objects_match_git_shard(6);
}

#[test]
fn git_object_ids_and_loose_objects_match_git_shard_7() {
    git_object_ids_and_loose_objects_match_git_shard(7);
}
