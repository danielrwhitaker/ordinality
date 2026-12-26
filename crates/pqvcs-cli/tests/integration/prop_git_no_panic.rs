// Feature: m3-colocated-git, Property 15: No panic on arbitrary Git data

//! Arbitrary and malformed Git bytes never panic the bridge parsers, mapping
//! replay or importer. Case `n` is generated from `Rng::from_raw_seed(n)`; a failure
//! prints that seed, the target and the exact input bytes. Cases rotate over
//! parser inputs, malformed ref/config/attribute/export-marker files, corrupt
//! bridge objects, corrupt loose objects and full importer runs.

use std::fs;
use std::io::Write;
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::thread;

use pqvcs_cli::commands::status::StatusArgs;
use pqvcs_cli::git::attributes::Attributes;
use pqvcs_cli::git::config::{AutoCrlf, Eol, GitConfig, RefStorage};
use pqvcs_cli::git::mapping;
use pqvcs_cli::git::objects::parse_tree;
use pqvcs_cli::ops::OpIndex;
use pqvcs_cli::repo::{LockMode, Repo};
use pqvcs_cli::CliError;
use pqvcs_kernel::crypto::{KeyId, Profile, SigAlgorithm, Signature, MLDSA87_SIGNATURE_LEN};
use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::git::{
    git_object_id, parse_commit_body, GitCommitRecord, GitLink, GitObjectType, GitSyncRecord,
    HeadState, ObjectFormat, Origin,
};
use pqvcs_kernel::hash::{HashAlgorithm, ObjectId};
use pqvcs_kernel::history::{Change, ChangeId, EntryKind, Tree, TreeEntry, View};
use pqvcs_kernel::log::OpLogFile;
use pqvcs_kernel::object::Blob;
use pqvcs_kernel::record::{op_type, LocalOperationRecord, Payload, SignedHeader, StoredRecord};
use pqvcs_kernel::store::ObjectStore;

use pqvcs_cli_test_support::fixture;
use pqvcs_cli_test_support::git::{git_executable, init_git, isolate_git, test_git_shim};
use pqvcs_cli_test_support::git::{
    git_ok, init_default_in_process, status_in_process, try_status_with_git_shim_in_process,
};
use pqvcs_cli_test_support::{checked_args, OrdHarness, Rng};

const FORMAT: ObjectFormat = ObjectFormat::Sha1;

fn random_bytes(rng: &mut Rng, max: usize) -> Vec<u8> {
    let len = rng.below(max.saturating_add(1));
    (0..len).map(|_| rng.byte()).collect()
}

fn structured_bytes(rng: &mut Rng) -> Vec<u8> {
    const PIECES: &[&[u8]] = &[
        b"tree ",
        b"parent ",
        b"author A <a@b> 0 +0000\n",
        b"committer C <c@d> 0 +0000\n",
        b"refs/heads/main",
        b"0123456789abcdef",
        b"\n",
        b"\0",
        b" ",
        b"100644 file\0",
        b"[attr]binary -diff -merge -text\n",
        b"* text=auto eol=crlf\n",
        b"sync = ",
        b"core.autocrlf\nfalse\0",
    ];
    let mut out = Vec::new();
    for _ in 0..rng.below(32) {
        out.extend_from_slice(PIECES[rng.below(PIECES.len())]);
        if rng.below(4) == 0 {
            out.push(rng.byte());
        }
    }
    out
}

/// The case input: exact valid data, random bytes, structured text and the
/// truncation/bit-flip/splice mutations used by the M2 no-panic properties.
fn input_for(seed: u64, valid: &[u8]) -> Vec<u8> {
    let mut rng = Rng::from_raw_seed(seed);
    match seed % 8 {
        0 => random_bytes(&mut rng, 1024),
        1 => {
            let len = rng.below(valid.len().saturating_add(1));
            valid.get(..len).unwrap_or_default().to_vec()
        }
        2 => {
            let mut bytes = if valid.is_empty() {
                random_bytes(&mut rng, 1024)
            } else {
                valid.to_vec()
            };
            if !bytes.is_empty() {
                let pos = rng.below(bytes.len());
                if let Some(byte) = bytes.get_mut(pos) {
                    *byte ^= 1 << rng.below(8);
                }
            }
            bytes
        }
        3 => {
            let mut bytes = if valid.is_empty() {
                random_bytes(&mut rng, 512)
            } else {
                valid.to_vec()
            };
            let insert = random_bytes(&mut rng, 128);
            let pos = rng.below(bytes.len().saturating_add(1));
            let end = pos.saturating_add(insert.len()).min(bytes.len());
            bytes.splice(pos..end, insert);
            bytes.truncate(2048);
            bytes
        }
        4 => valid.to_vec(),
        5 => structured_bytes(&mut rng),
        6 => {
            let len = rng.below(1025);
            (0..len).map(|i| i as u8).collect()
        }
        _ => {
            let mut bytes = valid.to_vec();
            bytes.extend_from_slice(&random_bytes(&mut rng, 256));
            bytes.truncate(2048);
            bytes
        }
    }
}

fn object_format(seed: u64) -> ObjectFormat {
    if seed.is_multiple_of(2) {
        ObjectFormat::Sha1
    } else {
        ObjectFormat::Sha256
    }
}

fn hex_id(bytes: &[u8]) -> String {
    hex::encode(bytes)
}

fn valid_commit_body(format: ObjectFormat, tree_hex: &str) -> Vec<u8> {
    let _ = format;
    format!(
        "tree {tree_hex}\nauthor Property Test <git-no-panic@ord.invalid> 1700000000 +0000\ncommitter Property Test <git-no-panic@ord.invalid> 1700000000 +0000\n\nproperty input\n"
    )
    .into_bytes()
}

fn valid_tree_body(format: ObjectFormat) -> Vec<u8> {
    let mut out = b"100644 file\0".to_vec();
    out.extend_from_slice(&vec![7; format.digest_len()]);
    out
}

fn valid_config_output() -> Vec<u8> {
    let entries: &[(&[u8], &[u8])] = &[
        (b"core.autocrlf", b"false"),
        (b"core.eol", b"native"),
        (b"core.symlinks", b"true"),
        (b"core.ignorecase", b"false"),
        (b"user.name", b"Property Test"),
        (b"user.email", b"git-no-panic@ord.invalid"),
        (b"extensions.objectformat", b"sha1"),
        (b"extensions.refstorage", b"files"),
        (b"core.bare", b"false"),
    ];
    let mut out = Vec::new();
    for (key, value) in entries {
        out.extend_from_slice(b"command line\0");
        out.extend_from_slice(key);
        out.push(b'\n');
        out.extend_from_slice(value);
        out.push(0);
    }
    out
}

fn valid_export_marker() -> Vec<u8> {
    format!("sync = {}\nfrom = none\n", "0".repeat(48 * 2)).into_bytes()
}

fn valid_bridge_bytes(format: ObjectFormat) -> (Vec<u8>, Vec<u8>, Vec<u8>) {
    let id = pqvcs_kernel::git::GitId::new(format, &vec![3; format.digest_len()]).unwrap();
    let revision = ObjectId::of_encoded(HashAlgorithm::Sha384, b"revision");
    let commit = GitCommitRecord::new(
        id.clone(),
        valid_commit_body(format, &hex_id(id.bytes())),
        revision.clone(),
        Origin::Observed,
        vec![],
    )
    .unwrap()
    .encode()
    .unwrap();
    let sync = GitSyncRecord::new(
        format,
        HeadState::Attached(b"refs/heads/main".to_vec()),
        vec![(b"refs/heads/main".to_vec(), id.clone())],
        vec![revision.clone()],
        vec![revision],
    )
    .unwrap()
    .encode()
    .unwrap();
    let link = GitLink { id }.encode().unwrap();
    (commit, sync, link)
}

fn no_panic<T>(seed: u64, target: &'static str, input: &[u8], f: impl FnOnce() -> T) -> T {
    match catch_unwind(AssertUnwindSafe(f)) {
        Ok(value) => value,
        Err(payload) => panic!(
            "seed {seed}: {target} panicked: {}; input hex {}",
            pqvcs_cli_test_support::panic_text(payload.as_ref()),
            hex::encode(input)
        ),
    }
}

fn check_git_data_only(seed: u64, target: &'static str, input: &[u8], result: CliError) {
    assert!(
        matches!(
            result,
            CliError::GitData(_) | CliError::Kernel(_) | CliError::Io { .. }
        ),
        "seed {seed}: {target} returned an unexpected error: {result:?}; input hex {}",
        hex::encode(input)
    );
}

fn git_stdin(ord: &OrdHarness, args: &[&str], input: &[u8]) -> Vec<u8> {
    let mut command = Command::new(git_executable());
    command.current_dir(ord.work()).args(args);
    isolate_git(&mut command, ord);
    command.stdin(Stdio::piped()).stdout(Stdio::piped());
    let mut child = command.spawn().unwrap();
    child.stdin.take().unwrap().write_all(input).unwrap();
    let output = child.wait_with_output().unwrap();
    checked_args(output, args)
}

fn ord_output(ord: &OrdHarness, args: &[&str]) -> Output {
    let mut command = ord.command(args);
    isolate_git(&mut command, ord);
    command.env_remove("ORD_GIT");
    command.output().unwrap()
}

fn status_in_process_no_panic(
    seed: u64,
    target: &'static str,
    input: &[u8],
    ord: &OrdHarness,
    helper: Option<&Path>,
    config_payload: Option<&Path>,
    cat_file_payload: Option<&Path>,
) {
    let _ = no_panic(seed, target, input, || {
        try_status_with_git_shim_in_process(ord, &StatusArgs::default(), helper, |env| {
            if let Some(path) = config_payload {
                env.set("FAKE_GIT_CONFIG_OUTPUT", path);
            }
            if let Some(path) = cat_file_payload {
                env.set("FAKE_GIT_CAT_FILE_OUTPUT", path);
            }
        })
    });
}

fn check_process(seed: u64, target: &'static str, input: &[u8], output: &Output) {
    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        output.status.code() != Some(101) && output.status.code().is_some(),
        "seed {seed}: {target} panicked or crashed: {:?}\nstdout: {stdout}\nstderr: {stderr}\ninput hex {}",
        output.status,
        hex::encode(input)
    );
    assert!(
        matches!(output.status.code(), Some(0) | Some(1)),
        "seed {seed}: {target} returned unexpected status {:?}\nstdout: {stdout}\nstderr: {stderr}\ninput hex {}",
        output.status,
        hex::encode(input)
    );
}

fn fake_git() -> PathBuf {
    test_git_shim("fake_git")
}

struct Template {
    ord: OrdHarness,
    commit_hex: String,
}

fn instantiate(template: &Template, seed: u64) -> OrdHarness {
    let ord = OrdHarness::sharing_keys(&format!("git-no-panic-case-{seed}"), &template.ord);
    fixture::copy_dir_linking_objects(&template.ord.work(), &ord.work());
    ord
}

fn write_file(path: &Path, bytes: &[u8]) {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).unwrap();
    }
    fs::write(path, bytes).unwrap();
}

fn write_loose_ref(ord: &OrdHarness, hex: &str) {
    write_file(
        &ord.work().join(".git/refs/heads/main"),
        format!("{hex}\n").as_bytes(),
    );
}

fn sync_objects(root: &Path) -> Vec<(ObjectId, Vec<u8>, Vec<ObjectId>)> {
    let repo = Repo::open(root, LockMode::Read).unwrap();
    let prefix = OpLogFile::scan_read_only_prefix(root.join(".ord/oplog")).unwrap();
    let mut out = Vec::new();
    for stored in prefix.records() {
        let op = stored
            .to_signed::<LocalOperationRecord>()
            .unwrap()
            .decode_record()
            .unwrap();
        if !matches!(op.operation_type, op_type::GIT_IMPORT | op_type::GIT_EXPORT) {
            continue;
        }
        let Some(sync_id) = op.outputs.get(1) else {
            continue;
        };
        let bytes = repo.store().get(sync_id).unwrap();
        let sync = GitSyncRecord::decode(&bytes).unwrap();
        out.push((sync_id.clone(), bytes, sync.commits));
    }
    out
}

impl Template {
    fn build() -> Self {
        let ord = OrdHarness::new("git-no-panic-template");
        init_git(&ord, "false");
        init_default_in_process(&ord);
        fs::write(ord.work().join("probe.txt"), b"template\n").unwrap();
        git_ok(&ord, &["add", "probe.txt"]);
        git_ok(&ord, &["commit", "-m", "template"]);
        let commit_hex = String::from_utf8(git_ok(&ord, &["rev-parse", "HEAD"]))
            .unwrap()
            .trim()
            .to_owned();
        status_in_process(&ord, &StatusArgs::default());
        assert!(
            !sync_objects(&ord.work()).is_empty(),
            "template did not record a Git import or export"
        );
        Self { ord, commit_hex }
    }
}

fn direct_parsers(seed: u64) {
    let format = object_format(seed);
    let tree_id = git_object_id(format, GitObjectType::Tree, b"");
    let valid_commit = valid_commit_body(format, &hex_id(tree_id.bytes()));
    let commit_input = input_for(seed, &valid_commit);
    no_panic(seed, "kernel parse_commit_body", &commit_input, || {
        let _ = parse_commit_body(format, &commit_input);
    });

    let valid_tree = valid_tree_body(format);
    let tree_input = input_for(seed.wrapping_add(0x51), &valid_tree);
    let result = no_panic(seed, "git::objects::parse_tree", &tree_input, || {
        parse_tree(format, &tree_input)
    });
    if let Err(error) = result {
        assert!(
            matches!(error, CliError::GitData(_)),
            "seed {seed}: parse_tree returned a non-GitData error: {error:?}; input hex {}",
            hex::encode(&tree_input)
        );
    }

    let (commit_record, sync_record, link) = valid_bridge_bytes(format);

    let input = input_for(seed.wrapping_add(0x101), &commit_record);
    no_panic(seed, "Git_Commit_Record::decode", &input, || {
        let _ = GitCommitRecord::decode(&input);
    });
    let input = input_for(seed.wrapping_add(0x202), &sync_record);
    no_panic(seed, "Git_Sync_Record::decode", &input, || {
        let _ = GitSyncRecord::decode(&input);
    });
    let input = input_for(seed.wrapping_add(0x303), &link);
    no_panic(seed, "Git_Link::decode", &input, || {
        let _ = GitLink::decode(&input);
    });
}

fn fake_ord_output(
    ord: &OrdHarness,
    helper: &Path,
    config_payload: &Path,
    cat_file_payload: Option<&Path>,
) -> Output {
    let mut command = ord.command(["status"]);
    isolate_git(&mut command, ord);
    command
        .env("ORD_GIT", helper)
        .env("FAKE_GIT_CONFIG_OUTPUT", config_payload);
    if let Some(path) = cat_file_payload {
        command.env("FAKE_GIT_CAT_FILE_OUTPUT", path);
    }
    command.output().unwrap()
}

fn target_config_output(seed: u64, template: &Template, helper: &Path) {
    let ord = instantiate(template, seed);
    let input = input_for(seed, &valid_config_output());
    let payload = ord.dir().join("config-output");
    fs::write(&payload, &input).unwrap();
    // Keep even a completely valid configuration reading from continuing into
    // a long fake-Git export: the config parser runs before ref discovery.
    fs::write(ord.work().join(".git/HEAD"), b"not a valid HEAD\n").unwrap();
    status_in_process_no_panic(
        seed,
        "git config -z output",
        &input,
        &ord,
        Some(helper),
        Some(&payload),
        None,
    );
}

fn target_cat_file_output(seed: u64, template: &Template, helper: &Path) {
    let ord = instantiate(template, seed);
    let mut rng = Rng::from_raw_seed(seed.wrapping_add(0xca7));
    let raw_id: Vec<u8> = (0..FORMAT.digest_len()).map(|_| rng.byte()).collect();
    let id_hex = hex_id(&raw_id);
    write_loose_ref(&ord, &id_hex);
    let empty_tree = git_object_id(FORMAT, GitObjectType::Tree, b"");
    let body = valid_commit_body(FORMAT, &hex_id(empty_tree.bytes()));
    let mut valid = format!("{id_hex} commit {}\n", body.len()).into_bytes();
    valid.extend_from_slice(&body);
    valid.push(b'\n');
    let input = input_for(seed, &valid);
    let config_payload = ord.dir().join("config-output");
    fs::write(&config_payload, valid_config_output()).unwrap();
    let cat_payload = ord.dir().join("cat-file-output");
    fs::write(&cat_payload, &input).unwrap();
    status_in_process_no_panic(
        seed,
        "cat-file batch output",
        &input,
        &ord,
        Some(helper),
        Some(&config_payload),
        Some(&cat_payload),
    );
}

fn target_head(seed: u64, template: &Template) {
    let ord = instantiate(template, seed);
    let input = input_for(seed, b"ref: refs/heads/main\n");
    fs::write(ord.work().join(".git/HEAD"), &input).unwrap();
    status_in_process_no_panic(seed, ".git/HEAD", &input, &ord, None, None, None);
}

fn target_packed_refs(seed: u64, template: &Template) {
    let ord = instantiate(template, seed);
    let valid = format!(
        "# pack-refs with: peeled fully-peeled sorted\n{} refs/heads/main\n",
        template.commit_hex
    )
    .into_bytes();
    let input = input_for(seed, &valid);
    fs::write(ord.work().join(".git/packed-refs"), &input).unwrap();
    status_in_process_no_panic(seed, ".git/packed-refs", &input, &ord, None, None, None);
}

fn target_loose_ref(seed: u64, template: &Template) {
    let ord = instantiate(template, seed);
    let valid = format!("{}\n", template.commit_hex).into_bytes();
    let input = input_for(seed, &valid);
    write_file(&ord.work().join(".git/refs/heads/main"), &input);
    status_in_process_no_panic(seed, "loose ref", &input, &ord, None, None, None);
}

fn test_git_config() -> GitConfig {
    GitConfig {
        autocrlf: AutoCrlf::False,
        eol: Eol::Native,
        symlinks: true,
        ignorecase: false,
        name: None,
        email: None,
        editor: None,
        excludes_file: None,
        attributes_file: None,
        object_format: FORMAT,
        ref_storage: RefStorage::Files,
        sparse_checkout: false,
        worktree: None,
        bare: false,
        filters: std::collections::BTreeMap::new(),
        filter_required: std::collections::BTreeSet::new(),
        non_deterministic_filters: std::collections::BTreeSet::new(),
        lfs_storage: None,
        hooks_path: None,
        has_branch_upstream: false,
    }
}

fn target_attributes(seed: u64, template: &Template) {
    let ord = instantiate(template, seed);
    let valid = b"#root\n* text=auto eol=crlf\n[attr]binary -diff -merge -text\n".as_slice();
    let input = input_for(seed, valid);
    write_file(&ord.work().join(".git/info/attributes"), &input);
    let repo = Repo::open(&ord.work(), LockMode::Write).unwrap();
    let blob = Blob {
        content: input.clone(),
    };
    let blob_id = repo.store().put(&blob.encode().unwrap()).unwrap();
    let tree = Tree::new(vec![TreeEntry {
        name: b".gitattributes".to_vec(),
        kind: EntryKind::File,
        target: blob_id,
    }])
    .unwrap();
    let tree_id = repo.store().put(&tree.encode().unwrap()).unwrap();
    let cfg = test_git_config();
    let result = no_panic(seed, "gitattributes parsing", &input, || {
        let attrs = Attributes::from_tree(&repo, &tree_id, &cfg)?;
        attrs.for_path(&input).map(|_| ())
    });
    if let Err(error) = result {
        check_git_data_only(seed, "gitattributes parsing", &input, error);
    }
}

fn target_export_pending(seed: u64, template: &Template) {
    let ord = instantiate(template, seed);
    let input = input_for(seed, &valid_export_marker());
    write_file(&ord.work().join(".ord/git/export-pending"), &input);
    status_in_process_no_panic(
        seed,
        ".ord/git/export-pending",
        &input,
        &ord,
        None,
        None,
        None,
    );
}

fn git_write_object(ord: &OrdHarness, kind: &str, body: &[u8]) -> String {
    String::from_utf8(git_stdin(
        ord,
        &["hash-object", "-w", "--literally", "-t", kind, "--stdin"],
        body,
    ))
    .unwrap()
    .trim()
    .to_owned()
}

fn write_raw_loose_object(ord: &OrdHarness, hex: &str, bytes: &[u8]) {
    let path = ord
        .work()
        .join(".git/objects")
        .join(&hex[..2])
        .join(&hex[2..]);
    match fs::remove_file(&path) {
        Ok(()) => {}
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Err(error) => panic!("unlink loose object {path:?}: {error}"),
    }
    write_file(&path, bytes);
}

fn target_loose_object_import(seed: u64, template: &Template) {
    let ord = instantiate(template, seed);
    let mode = seed % 4;
    let input;
    match mode {
        0 => {
            input = input_for(seed, b"");
            let id = git_object_id(FORMAT, GitObjectType::Blob, &input);
            let hex = hex_id(id.bytes());
            write_raw_loose_object(&ord, &hex, &input);
            write_loose_ref(&ord, &hex);
        }
        1 => {
            let empty_tree = git_object_id(FORMAT, GitObjectType::Tree, b"");
            let valid = valid_commit_body(FORMAT, &hex_id(empty_tree.bytes()));
            input = input_for(seed, &valid);
            let hex = git_write_object(&ord, "commit", &input);
            write_loose_ref(&ord, &hex);
        }
        2 => {
            let valid_tree = valid_tree_body(FORMAT);
            input = input_for(seed, &valid_tree);
            let tree_hex = git_write_object(&ord, "tree", &input);
            let commit = valid_commit_body(FORMAT, &tree_hex);
            let commit_hex = git_write_object(&ord, "commit", &commit);
            write_loose_ref(&ord, &commit_hex);
        }
        _ => {
            input = input_for(seed, b"ordinary blob bytes\n");
            let blob_hex = git_write_object(&ord, "blob", &input);
            let blob_raw = hex::decode(&blob_hex).unwrap();
            let mut tree = b"100644 file\0".to_vec();
            tree.extend_from_slice(&blob_raw);
            let tree_hex = git_write_object(&ord, "tree", &tree);
            let commit = valid_commit_body(FORMAT, &tree_hex);
            let commit_hex = git_write_object(&ord, "commit", &commit);
            write_loose_ref(&ord, &commit_hex);
        }
    }
    status_in_process_no_panic(
        seed,
        "loose Git object import",
        &input,
        &ord,
        None,
        None,
        None,
    );
}

fn put_raw_object(repo: &Repo, bytes: &[u8]) -> ObjectId {
    let id = ObjectId::of_encoded(repo.config().hash, bytes);
    let path = repo.store().object_path(&id);
    write_file(&path, bytes);
    id
}

fn target_mapping_records(seed: u64, _template: &Template) {
    let ord = OrdHarness::new(&format!("git-no-panic-mapping-{seed}"));
    let repo = Repo::init(&ord.work(), HashAlgorithm::Sha384, Profile::Strict).unwrap();
    let tree_id = repo.store().put(&Tree::empty().encode().unwrap()).unwrap();
    let revision = repo
        .store()
        .put(
            &Change {
                id: ChangeId([seed as u8; 16]),
                parents: vec![],
                predecessors: vec![],
                tree: tree_id,
                description: vec![],
                time: 0,
            }
            .encode()
            .unwrap(),
        )
        .unwrap();
    let view_id = repo
        .store()
        .put(
            &View::new(revision.clone(), vec![])
                .unwrap()
                .encode()
                .unwrap(),
        )
        .unwrap();
    let (valid_commit, _, _) = valid_bridge_bytes(FORMAT);
    let input = input_for(seed, &valid_commit);

    // Store the exact bytes under the Object_ID those bytes hash to. The
    // operation therefore names existing store bytes, and `mapping::load`'s
    // Git_Commit_Record decoder really receives the malformed input instead of
    // an integrity failure for bytes written under the wrong ID.
    let commit_id = put_raw_object(&repo, &input);
    let sync = GitSyncRecord::new(
        FORMAT,
        HeadState::Attached(b"refs/heads/main".to_vec()),
        vec![],
        vec![commit_id],
        vec![revision],
    )
    .unwrap();
    let sync_id = repo.store().put(&sync.encode().unwrap()).unwrap();

    // Replay does not verify signatures (that is `ord verify`'s job), so a
    // well-formed signed container with fixed signature bytes is enough to
    // reach the production mapping loader without costly key generation.
    let signer = KeyId([seed as u8; 48]);
    let op = LocalOperationRecord {
        operation_type: op_type::GIT_IMPORT,
        repository: repo.config().repository.to_vec(),
        signer,
        delegation: None,
        agent_run: None,
        previous: repo.config().hash.zero(),
        inputs: vec![view_id.clone()],
        outputs: vec![view_id, sync_id],
        client_time: 0,
    };
    let payload = Payload {
        header: SignedHeader {
            profile: Profile::Strict,
            alg: SigAlgorithm::MlDsa87,
            component_key_ids: vec![signer],
        },
        record: op,
    }
    .encode()
    .unwrap();
    let stored = StoredRecord {
        payload,
        signature: Signature::new(SigAlgorithm::MlDsa87, vec![0; MLDSA87_SIGNATURE_LEN]),
    };
    let (mut log, _) = OpLogFile::open(repo.dir().join("oplog")).unwrap();
    log.append(&stored).unwrap();
    drop(log);

    let result = no_panic(seed, "mapping over bridge records", &input, || {
        let (idx, _) = OpIndex::open_read_only(&repo)?;
        mapping::load(&repo, &idx)
    });
    if let Err(error) = result {
        check_git_data_only(seed, "mapping over bridge records", &input, error);
    }
}

fn run_case(seed: u64, template: &Template, helper: &Path) {
    direct_parsers(seed);
    match seed % 9 {
        0 => target_config_output(seed, template, helper),
        1 => target_cat_file_output(seed, template, helper),
        2 => target_head(seed, template),
        3 => target_packed_refs(seed, template),
        4 => target_loose_ref(seed, template),
        5 => target_attributes(seed, template),
        6 => target_export_pending(seed, template),
        7 => target_loose_object_import(seed, template),
        _ => target_mapping_records(seed, template),
    }
}

const GIT_NO_PANIC_SHARDS: usize = 8;

fn run_git_no_panic_shard(shard: usize) {
    let range = pqvcs_cli_test_support::shard_range_with_offset(
        cases(),
        shard,
        GIT_NO_PANIC_SHARDS,
        pqvcs_cli_test_support::shard_offset("prop_git_no_panic"),
    );
    if range.is_empty() {
        return;
    }
    let template = Template::build();
    let helper = fake_git();
    let seeds: Vec<u64> = range.collect();
    let worker_count = pqvcs_cli_test_support::workers().min(seeds.len()).max(1);
    thread::scope(|scope| {
        let mut workers = Vec::new();
        for worker in 0..worker_count {
            let template = &template;
            let helper = helper.as_path();
            let seeds = &seeds;
            workers.push(scope.spawn(move || {
                let mut idx = worker;
                while idx < seeds.len() {
                    run_case(seeds[idx], template, helper);
                    idx += worker_count;
                }
            }));
        }
        for worker in workers {
            worker.join().unwrap();
        }
    });
}

// Feature: m3-colocated-git, Property 15: No panic on arbitrary Git data
#[test]
fn arbitrary_git_data_does_not_panic_the_bridge_shard_0() {
    run_git_no_panic_shard(0);
}

#[test]
fn arbitrary_git_data_does_not_panic_the_bridge_shard_1() {
    run_git_no_panic_shard(1);
}

#[test]
fn arbitrary_git_data_does_not_panic_the_bridge_shard_2() {
    run_git_no_panic_shard(2);
}

#[test]
fn arbitrary_git_data_does_not_panic_the_bridge_shard_3() {
    run_git_no_panic_shard(3);
}

#[test]
fn arbitrary_git_data_does_not_panic_the_bridge_shard_4() {
    run_git_no_panic_shard(4);
}

#[test]
fn arbitrary_git_data_does_not_panic_the_bridge_shard_5() {
    run_git_no_panic_shard(5);
}

#[test]
fn arbitrary_git_data_does_not_panic_the_bridge_shard_6() {
    run_git_no_panic_shard(6);
}

#[test]
fn arbitrary_git_data_does_not_panic_the_bridge_shard_7() {
    run_git_no_panic_shard(7);
}

/// Dedicated subprocess smoke test verifying that the real `ord` binary exits
/// cleanly with status 0 or 1 (never panic exit 101 or signal) on malformed
/// Git metadata and fake-Git output.
#[test]
fn subprocess_smoke_exit_codes_on_malformed_git_data() {
    let template = Template::build();
    let helper = fake_git();

    let ord_head = instantiate(&template, 9001);
    let bad_head = b"not a valid HEAD\n";
    fs::write(ord_head.work().join(".git/HEAD"), bad_head).unwrap();
    let head_out = ord_output(&ord_head, &["status"]);
    check_process(9001, ".git/HEAD subprocess smoke", bad_head, &head_out);

    let ord_cfg = instantiate(&template, 9002);
    let bad_cfg = b"core.autocrlf\n\xff\x00broken";
    let payload = ord_cfg.dir().join("config-output");
    fs::write(&payload, bad_cfg).unwrap();
    fs::write(ord_cfg.work().join(".git/HEAD"), bad_head).unwrap();
    let cfg_out = fake_ord_output(&ord_cfg, &helper, &payload, None);
    check_process(9002, "git config -z subprocess smoke", bad_cfg, &cfg_out);
}

/// 100 cases, or fewer under `PROPTEST_CASES` (see `common::cases`).
fn cases() -> u32 {
    pqvcs_cli_test_support::cases(100)
}
