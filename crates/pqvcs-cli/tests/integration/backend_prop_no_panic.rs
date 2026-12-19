// Feature: m2-local-daily-driver, Property 4: No panic on arbitrary M2 bytes

//! Arbitrary and malformed repository bytes never panic the M2 decoders or the
//! `ord` process. Case `n` is generated from `Rng::new(n)`; a failure prints
//! that seed, the target and command, and the exact input bytes.

use std::fs;
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::path::{Path, PathBuf};
use std::process::Output;
use std::sync::LazyLock;

use pqvcs_cli::keys::{
    delegation_path, publish_delegation, signer_path, Signer, LOCAL_WORKLOAD_PREFIX,
};
use pqvcs_cli::ops::{record, OpIndex};
use pqvcs_cli::repo::{Config, Repo};
use pqvcs_cli::wc::state::WcState;
use pqvcs_cli::wc::{checkout, scan};
use pqvcs_kernel::chunk::{store_file, ChunkerParams};
use pqvcs_kernel::crypto::{default_composite_algorithm, KeyPair, Profile};
use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::hash::{HashAlgorithm, ObjectId};
use pqvcs_kernel::history::{
    Change, ChangeId, Conflict, ConflictOrigin, ConflictSide, EntryKind, Tree, TreeEntry, View,
};
use pqvcs_kernel::log::OpLogFile;
use pqvcs_kernel::object::{check_object, Blob, Chunk, FileManifest};
use pqvcs_kernel::record::{
    op_type, ActionType, DelegationRecord, DelegationScope, LocalOperationRecord, PublicKeyFile,
    SignedRecord, StoredRecord,
};
use pqvcs_kernel::store::ObjectStore;
use pqvcs_keystore::{device_entry_name, KeyStore};

use crate::common::{Rng, Sor};

const HASH: HashAlgorithm = HashAlgorithm::Sha384;
const PROFILE: Profile = Profile::Default;
const SMALL_CONTENT: &[u8] = b"small file for no-panic fixture\n";

#[derive(Debug, Clone)]
struct FileBytes {
    rel: PathBuf,
    bytes: Vec<u8>,
}

#[derive(Debug, Clone, Default)]
struct TargetPaths {
    signer: PathBuf,
    delegation: PathBuf,
    active: PathBuf,
    object_view: PathBuf,
    object_change: PathBuf,
    object_tree: PathBuf,
    object_blob: PathBuf,
    object_manifest: PathBuf,
    object_chunk: PathBuf,
    object_conflict: PathBuf,
}

#[derive(Debug, Clone)]
struct Template {
    sor_files: Vec<FileBytes>,
    key_files: Vec<FileBytes>,
    paths: TargetPaths,
}

fn capture_tree(root: &Path) -> Vec<FileBytes> {
    fn walk(dir: &Path, root: &Path, out: &mut Vec<FileBytes>) {
        for entry in fs::read_dir(dir).unwrap() {
            let path = entry.unwrap().path();
            let meta = fs::symlink_metadata(&path).unwrap();
            if meta.is_dir() {
                walk(&path, root, out);
            } else if meta.is_file() {
                out.push(FileBytes {
                    rel: path.strip_prefix(root).unwrap().to_path_buf(),
                    bytes: fs::read(&path).unwrap(),
                });
            }
        }
    }
    let mut out = Vec::new();
    walk(root, root, &mut out);
    out.sort_by(|a, b| a.rel.cmp(&b.rel));
    out
}

fn write_tree(root: &Path, files: &[FileBytes]) {
    fs::create_dir_all(root).unwrap();
    for file in files {
        let path = root.join(&file.rel);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(&path, &file.bytes).unwrap();
    }
}

#[cfg(unix)]
fn protect_key_dir(dir: &Path, files: &[FileBytes]) {
    use std::os::unix::fs::PermissionsExt;

    fs::set_permissions(dir, fs::Permissions::from_mode(0o700)).unwrap();
    for file in files {
        fs::set_permissions(dir.join(&file.rel), fs::Permissions::from_mode(0o600)).unwrap();
    }
}

#[cfg(not(unix))]
fn protect_key_dir(_dir: &Path, _files: &[FileBytes]) {}

fn object_rel(repo: &Repo, id: &ObjectId) -> PathBuf {
    repo.store()
        .object_path(id)
        .strip_prefix(repo.dir())
        .unwrap()
        .to_path_buf()
}

fn build_template() -> Template {
    let sor = Sor::new("no-panic-template");
    let repo = Repo::init(&sor.work(), HASH, PROFILE).unwrap();
    let (mut idx, _) = OpIndex::open(&repo).unwrap();
    let entry = device_entry_name(default_composite_algorithm());
    let (secret, _) = KeyStore::file(sor.key_dir())
        .load_or_create(entry, PROFILE)
        .unwrap();
    let device = Signer::Device(secret.key_pair().unwrap());

    let blob_id = repo
        .store()
        .put(
            &Blob {
                content: SMALL_CONTENT.to_vec(),
            }
            .encode()
            .unwrap(),
        )
        .unwrap();

    // A real chunked file, so the object corpus has manifests and chunks a
    // checkout command genuinely traverses.
    let big_len = (1 << 20) + 257;
    let mut big = Vec::with_capacity(big_len);
    while big.len() < big_len {
        big.extend_from_slice(b"0123456789abcdef");
    }
    big.truncate(big_len);
    let manifest_id = store_file(repo.store(), HASH, &big, &ChunkerParams::default()).unwrap();
    let manifest = FileManifest::decode(&repo.store().get(&manifest_id).unwrap()).unwrap();
    let chunk_id = manifest.chunks[0].0.clone();

    // Store every M2 history object kind, including a valid conflict object.
    let conflict = Conflict {
        origin: ConflictOrigin::UndoRun,
        base: ConflictSide::entry(EntryKind::File, blob_id.clone()),
        current: ConflictSide::entry(EntryKind::File, blob_id.clone()),
        other: ConflictSide::absent(),
    };
    let conflict_id = repo.store().put(&conflict.encode().unwrap()).unwrap();

    let tree = Tree::new(vec![
        TreeEntry {
            name: b"file.txt".to_vec(),
            kind: EntryKind::File,
            target: blob_id.clone(),
        },
        TreeEntry {
            name: b"big.bin".to_vec(),
            kind: EntryKind::File,
            target: manifest_id.clone(),
        },
    ])
    .unwrap();
    let tree_id = repo.store().put(&tree.encode().unwrap()).unwrap();
    let change = Change {
        id: ChangeId::random().unwrap(),
        parents: vec![],
        predecessors: vec![],
        tree: tree_id.clone(),
        description: b"no-panic fixture".to_vec(),
        time: 1,
    };
    let change_id = repo.store().put(&change.encode().unwrap()).unwrap();
    let view = View::new(change_id.clone(), vec![]).unwrap();
    record(
        &repo,
        &mut idx,
        &device,
        op_type::INIT,
        &view,
        std::slice::from_ref(&change_id),
        None,
    )
    .unwrap();

    // Scan a matching working copy so `.sor/wc-state` is a real non-empty
    // WC_State file rather than only an empty encoding.
    fs::write(sor.work().join("file.txt"), SMALL_CONTENT).unwrap();
    fs::write(sor.work().join("big.bin"), &big).unwrap();
    scan::snapshot(&repo, &mut idx, &device).unwrap();

    // Add a Conflict entry after the scan, so the current View genuinely has
    // one even though the working-copy cache has no conflict record for it.
    // Restoring that path therefore exercises Conflict object decoding.
    let conflict_tree = Tree::new(vec![
        TreeEntry {
            name: b"file.txt".to_vec(),
            kind: EntryKind::File,
            target: blob_id.clone(),
        },
        TreeEntry {
            name: b"big.bin".to_vec(),
            kind: EntryKind::File,
            target: manifest_id.clone(),
        },
        TreeEntry {
            name: b"conflicted.txt".to_vec(),
            kind: EntryKind::Conflict,
            target: conflict_id.clone(),
        },
    ])
    .unwrap();
    let conflict_tree_id = repo.store().put(&conflict_tree.encode().unwrap()).unwrap();
    let conflict_change = Change {
        id: ChangeId::random().unwrap(),
        parents: vec![change_id.clone()],
        predecessors: vec![],
        tree: conflict_tree_id.clone(),
        description: b"add conflict fixture".to_vec(),
        time: 2,
    };
    let conflict_change_id = repo
        .store()
        .put(&conflict_change.encode().unwrap())
        .unwrap();
    let conflict_view = View::new(conflict_change_id.clone(), vec![]).unwrap();
    record(
        &repo,
        &mut idx,
        &device,
        op_type::SNAPSHOT,
        &conflict_view,
        std::slice::from_ref(&conflict_change_id),
        None,
    )
    .unwrap();

    // A dead agent run: real delegation and active files in `.sor/runs`.
    let run = [0x42; 16];
    let agent_key = KeyPair::generate(PROFILE).unwrap();
    let delegation_record = DelegationRecord {
        delegator: device.key().key_id(),
        agent_public_key: agent_key.public().clone(),
        workload: [LOCAL_WORKLOAD_PREFIX, b"no-panic"].concat(),
        agent_run: run.to_vec(),
        scopes: vec![DelegationScope {
            repository: repo.config().repository.to_vec(),
            patterns: vec![b"**".to_vec()],
            actions: ActionType::ALL.to_vec(),
        }],
        not_before: 0,
        expiry: u64::MAX,
    };
    let delegation = SignedRecord::sign(&delegation_record, device.key(), PROFILE).unwrap();
    publish_delegation(&repo, &run, &delegation, device.key().public()).unwrap();
    let active = repo
        .dir()
        .join("runs")
        .join(hex::encode(run))
        .join("active");
    fs::write(&active, b"").unwrap();
    let current_view_id = idx.current_view().unwrap().clone();
    let current_view = View::decode(&repo.store().get(&current_view_id).unwrap()).unwrap();
    let agent = Signer::Agent {
        key: agent_key,
        delegation: delegation.clone(),
        delegation_id: delegation.entry_id(HASH),
        run,
    };
    record(
        &repo,
        &mut idx,
        &agent,
        op_type::RUN_START,
        &current_view,
        &[],
        None,
    )
    .unwrap();

    // A valid interrupted-checkout marker. It names the same Tree twice, so
    // an unmutated marker is a harmless no-op checkout.
    checkout::begin(&repo, &conflict_tree_id, &conflict_tree_id).unwrap();

    let paths = TargetPaths {
        signer: signer_path(&repo, &device.key().key_id())
            .strip_prefix(repo.dir())
            .unwrap()
            .to_path_buf(),
        delegation: delegation_path(&repo, &run)
            .strip_prefix(repo.dir())
            .unwrap()
            .to_path_buf(),
        active: active.strip_prefix(repo.dir()).unwrap().to_path_buf(),
        object_view: object_rel(&repo, idx.current_view().unwrap()),
        object_change: object_rel(&repo, &conflict_change_id),
        object_tree: object_rel(&repo, &conflict_tree_id),
        object_blob: object_rel(&repo, &blob_id),
        object_manifest: object_rel(&repo, &manifest_id),
        object_chunk: object_rel(&repo, &chunk_id),
        object_conflict: object_rel(&repo, &conflict_id),
    };

    drop(idx);
    drop(repo);
    let template = Template {
        sor_files: capture_tree(&sor.work().join(".sor")),
        key_files: capture_tree(&sor.key_dir()),
        paths,
    };
    drop(sor);
    template
}

fn template() -> &'static Template {
    static TEMPLATE: LazyLock<Template> = LazyLock::new(build_template);
    &TEMPLATE
}

fn golden_encodings() -> &'static [Vec<u8>] {
    static GOLDEN: LazyLock<Vec<Vec<u8>>> = LazyLock::new(|| {
        let texts = [
            include_str!("../../../pqvcs-kernel/vectors/history/tree.txt"),
            include_str!("../../../pqvcs-kernel/vectors/history/change.txt"),
            include_str!("../../../pqvcs-kernel/vectors/history/view.txt"),
            include_str!("../../../pqvcs-kernel/vectors/history/conflict.txt"),
            include_str!("../../../pqvcs-kernel/vectors/history/stored-record.txt"),
            include_str!("../../../pqvcs-kernel/vectors/history/public-key.txt"),
            include_str!("../../../pqvcs-kernel/vectors/history/operations.txt"),
            include_str!("../../../pqvcs-kernel/vectors/objects/blob.txt"),
            include_str!("../../../pqvcs-kernel/vectors/objects/chunk.txt"),
            include_str!("../../../pqvcs-kernel/vectors/objects/manifest.txt"),
        ];
        let mut out = Vec::new();
        for text in texts {
            for line in text.lines() {
                if let Some(hex_bytes) = line.trim().strip_prefix("encoding = ") {
                    out.push(hex::decode(hex_bytes).unwrap());
                }
            }
        }
        assert!(!out.is_empty());
        out
    });
    GOLDEN.as_slice()
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Target {
    Config,
    Oplog,
    WcState,
    CheckoutPending,
    Active,
    Delegation,
    Signer,
    Lock,
    ObjectView,
    ObjectChange,
    ObjectTree,
    ObjectBlob,
    ObjectManifest,
    ObjectChunk,
    ObjectConflict,
}

const TARGETS: [Target; 15] = [
    Target::Config,
    Target::Oplog,
    Target::WcState,
    Target::CheckoutPending,
    Target::Active,
    Target::Delegation,
    Target::Signer,
    Target::Lock,
    Target::ObjectView,
    Target::ObjectChange,
    Target::ObjectTree,
    Target::ObjectBlob,
    Target::ObjectManifest,
    Target::ObjectChunk,
    Target::ObjectConflict,
];

impl Target {
    fn label(self) -> &'static str {
        match self {
            Self::Config => ".sor/config",
            Self::Oplog => ".sor/oplog",
            Self::WcState => ".sor/wc-state",
            Self::CheckoutPending => ".sor/checkout-pending",
            Self::Active => "run active file",
            Self::Delegation => "run delegation",
            Self::Signer => "signer file",
            Self::Lock => ".sor/lock",
            Self::ObjectView => "View object",
            Self::ObjectChange => "Change object",
            Self::ObjectTree => "Tree object",
            Self::ObjectBlob => "Blob object",
            Self::ObjectManifest => "FileManifest object",
            Self::ObjectChunk => "Chunk object",
            Self::ObjectConflict => "Conflict object",
        }
    }

    fn rel(self, t: &Template) -> PathBuf {
        match self {
            Self::Config => PathBuf::from("config"),
            Self::Oplog => PathBuf::from("oplog"),
            Self::WcState => PathBuf::from("wc-state"),
            Self::CheckoutPending => PathBuf::from("checkout-pending"),
            Self::Active => t.paths.active.clone(),
            Self::Delegation => t.paths.delegation.clone(),
            Self::Signer => t.paths.signer.clone(),
            Self::Lock => PathBuf::from("lock"),
            Self::ObjectView => t.paths.object_view.clone(),
            Self::ObjectChange => t.paths.object_change.clone(),
            Self::ObjectTree => t.paths.object_tree.clone(),
            Self::ObjectBlob => t.paths.object_blob.clone(),
            Self::ObjectManifest => t.paths.object_manifest.clone(),
            Self::ObjectChunk => t.paths.object_chunk.clone(),
            Self::ObjectConflict => t.paths.object_conflict.clone(),
        }
    }
}

#[derive(Debug, Clone, Copy)]
enum Command {
    Status,
    Log,
    LogOps,
    Verify,
    WhoFile,
    RestoreFile,
    RestoreBig,
    RestoreConflict,
    Save,
}

impl Command {
    fn label(self) -> &'static str {
        match self {
            Self::Status => "ord status",
            Self::Log => "ord log",
            Self::LogOps => "ord log --ops",
            Self::Verify => "ord verify",
            Self::WhoFile => "ord who file.txt",
            Self::RestoreFile => "ord restore --from @ file.txt",
            Self::RestoreBig => "ord restore --from @ big.bin",
            Self::RestoreConflict => "ord restore --from @ conflicted.txt",
            Self::Save => "ord save --allow-empty -m probe",
        }
    }

    fn run(self, sor: &Sor) -> Output {
        match self {
            Self::Status => sor.run(["status"]),
            Self::Log => sor.run(["log"]),
            Self::LogOps => sor.run(["log", "--ops"]),
            Self::Verify => sor.run(["verify"]),
            Self::WhoFile => sor.run(["who", "file.txt"]),
            Self::RestoreFile => sor.run(["restore", "--from", "@", "file.txt"]),
            Self::RestoreBig => sor.run(["restore", "--from", "@", "big.bin"]),
            Self::RestoreConflict => sor.run(["restore", "--from", "@", "conflicted.txt"]),
            Self::Save => sor.run(["save", "--allow-empty", "-m", "probe"]),
        }
    }
}

fn command_for(target: Target, seed: u64) -> Command {
    use Command::*;
    use Target::*;
    let round = (seed as usize / TARGETS.len()) % 5;
    let choices = match target {
        Config | Lock => [Status, LogOps, Verify, WhoFile, Save],
        Oplog => [Log, LogOps, WhoFile, Status, Verify],
        WcState | CheckoutPending | Active => [Save, Status, Verify, Save, Log],
        Delegation => [LogOps, LogOps, Verify, Status, Log],
        Signer => [Save, Verify, Status, Save, LogOps],
        ObjectView | ObjectChange => [Log, Verify, LogOps, Status, WhoFile],
        ObjectTree => [WhoFile, Verify, RestoreBig, Status, Log],
        ObjectBlob => [RestoreFile, Verify, Status, LogOps, Save],
        ObjectManifest | ObjectChunk => [RestoreBig, Verify, Status, LogOps, Save],
        ObjectConflict => [RestoreConflict, Verify, Status, LogOps, Save],
    };
    choices[round]
}

fn random_bytes(rng: &mut Rng) -> Vec<u8> {
    let len = rng.below(769);
    (0..len).map(|_| rng.byte()).collect()
}

fn truncated(valid: &[u8], rng: &mut Rng) -> Vec<u8> {
    if valid.is_empty() {
        return Vec::new();
    }
    valid[..rng.below(valid.len())].to_vec()
}

fn bit_flipped(valid: &[u8], rng: &mut Rng) -> Vec<u8> {
    let mut out = valid.to_vec();
    if out.is_empty() {
        out.push(rng.byte());
        return out;
    }
    for _ in 0..=rng.below(8) {
        let at = rng.below(out.len());
        out[at] ^= 1 << rng.below(8);
    }
    out
}

fn spliced(valid: &[u8], rng: &mut Rng) -> Vec<u8> {
    let start = rng.below(valid.len().saturating_add(1));
    let remove = rng.below(33).min(valid.len().saturating_sub(start));
    let insert_len = rng.below(65);
    let mut out = Vec::with_capacity(
        valid
            .len()
            .saturating_sub(remove)
            .saturating_add(insert_len),
    );
    out.extend_from_slice(&valid[..start]);
    out.extend((0..insert_len).map(|_| rng.byte()));
    out.extend_from_slice(&valid[start.saturating_add(remove)..]);
    if out == valid {
        out = bit_flipped(valid, rng);
    }
    out
}

fn input_for(seed: u64, valid: &[u8]) -> Vec<u8> {
    let mut rng = Rng::from_raw_seed(seed);
    let golden = &golden_encodings()[rng.below(golden_encodings().len())];
    match seed % 8 {
        0 => random_bytes(&mut rng),
        1 => truncated(valid, &mut rng),
        2 => bit_flipped(valid, &mut rng),
        3 => spliced(valid, &mut rng),
        4 => valid.to_vec(),
        5 => golden.clone(),
        6 => truncated(golden, &mut rng),
        _ => spliced(golden, &mut rng),
    }
}

fn find_file<'a>(files: &'a [FileBytes], rel: &Path) -> &'a [u8] {
    files
        .iter()
        .find(|f| f.rel == rel)
        .unwrap_or_else(|| panic!("captured repository file {} is missing", rel.display()))
        .bytes
        .as_slice()
}

fn instantiate(seed: u64, input: &[u8], target: Target) -> Sor {
    let t = template();
    let sor = Sor::new("no-panic-case");
    let sor_root = sor.work().join(".sor");
    write_tree(&sor_root, &t.sor_files);
    write_tree(&sor.key_dir(), &t.key_files);
    protect_key_dir(&sor.key_dir(), &t.key_files);
    let path = sor_root.join(target.rel(t));
    fs::create_dir_all(path.parent().unwrap()).unwrap();
    fs::write(&path, input).unwrap_or_else(|e| {
        panic!(
            "seed {seed}: couldn't replace {} at {}: {e}",
            target.label(),
            path.display()
        )
    });
    sor
}

fn check_output(seed: u64, target: Target, command: Command, input: &[u8], out: &Output) {
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    let detail = format!(
        "seed {seed}; target {}; command {}; input hex {}\nstatus {:?}\nstdout {stdout}\nstderr {stderr}",
        target.label(),
        command.label(),
        hex::encode(input),
        out.status.code()
    );
    assert!(
        out.status.code().is_some(),
        "process ended by a panic-like signal\n{detail}"
    );
    assert_ne!(
        out.status.code(),
        Some(101),
        "process exited with Rust's panic status\n{detail}"
    );
    assert!(
        matches!(out.status.code(), Some(0) | Some(1)),
        "process did not exit as an ordinary CLI result\n{detail}"
    );
    assert!(
        !stdout.contains("panicked at") && !stderr.contains("panicked at"),
        "process printed a panic message\n{detail}"
    );
}

fn panic_message(payload: Box<dyn std::any::Any + Send>) -> String {
    if let Some(s) = payload.downcast_ref::<&str>() {
        (*s).to_owned()
    } else if let Some(s) = payload.downcast_ref::<String>() {
        s.clone()
    } else {
        "non-string panic payload".to_owned()
    }
}

fn no_decoder_panic(seed: u64, decoder: &'static str, input: &[u8], f: impl FnOnce() + Send) {
    if let Err(payload) = catch_unwind(AssertUnwindSafe(f)) {
        panic!(
            "seed {seed}: decoder {decoder} panicked: {}; input hex {}",
            panic_message(payload),
            hex::encode(input)
        );
    }
}

fn decode_in_process(seed: u64, input: &[u8], sor: &Sor) {
    no_decoder_panic(seed, "Blob", input, || {
        let _ = Blob::decode(input);
    });
    no_decoder_panic(seed, "Chunk", input, || {
        let _ = Chunk::decode(input);
    });
    no_decoder_panic(seed, "FileManifest", input, || {
        let _ = FileManifest::decode(input);
    });
    no_decoder_panic(seed, "Tree", input, || {
        let _ = Tree::decode(input);
    });
    no_decoder_panic(seed, "Change", input, || {
        let _ = Change::decode(input);
    });
    no_decoder_panic(seed, "View", input, || {
        let _ = View::decode(input);
    });
    no_decoder_panic(seed, "Conflict", input, || {
        let _ = Conflict::decode(input);
    });
    no_decoder_panic(seed, "object dispatch", input, || {
        let _ = check_object(input);
    });
    no_decoder_panic(seed, "StoredRecord", input, || {
        let _ = StoredRecord::decode(input);
    });
    no_decoder_panic(seed, "StoredRecord as LocalOperationRecord", input, || {
        if let Ok(stored) = StoredRecord::decode(input) {
            let _ = stored.to_signed::<LocalOperationRecord>();
        }
    });
    no_decoder_panic(seed, "StoredRecord as DelegationRecord", input, || {
        if let Ok(stored) = StoredRecord::decode(input) {
            let _ = stored.to_signed::<DelegationRecord>();
        }
    });
    no_decoder_panic(seed, "PublicKeyFile", input, || {
        let _ = PublicKeyFile::decode(input);
    });
    no_decoder_panic(seed, "WC_State", input, || {
        let _ = WcState::decode(input);
    });
    no_decoder_panic(seed, ".sor/config", input, || {
        let _ = Config::parse(input);
    });

    // Opening the same bytes as an Operation_Log exercises the frame decoder,
    // recovery rules, Stored_Record decoder and Local_Operation_Record decoder
    // exactly as a repository open does. Do it in the writable and read-only
    // modes; either may return a corruption error, but neither may panic.
    let path = sor.dir().join(format!("oplog-input-{seed}"));
    fs::write(&path, input).unwrap();
    no_decoder_panic(seed, "Operation_Log open", input, || {
        let _ = OpLogFile::open(&path);
    });
    fs::write(&path, input).unwrap();
    no_decoder_panic(seed, "Operation_Log read-only open", input, || {
        let _ = OpLogFile::open_read_only(&path);
    });
}

fn run_case(seed: u64) {
    let t = template();
    let target = TARGETS[seed as usize % TARGETS.len()];
    let valid = find_file(&t.sor_files, &target.rel(t));
    let input = input_for(seed, valid);
    let command = command_for(target, seed);
    let sor = instantiate(seed, &input, target);

    decode_in_process(seed, &input, &sor);

    let out = command.run(&sor);
    check_output(seed, target, command, &input, &out);
}

const NO_PANIC_SHARDS: usize = 8;

fn run_no_panic_shard(shard: usize) {
    // Contiguous balanced ranges keep every `seed % 8` mutation mode present
    // in every shard while partitioning all 100 deterministic cases with zero
    // overlap, respecting `ORD_TEST_WORKERS` and `NEXTEST` concurrency.
    let range = crate::common::shard_range(cases(), shard, NO_PANIC_SHARDS);
    if range.is_empty() {
        return;
    }
    let seeds: Vec<u64> = range.collect();
    let worker_count = crate::common::workers().min(seeds.len()).max(1);
    std::thread::scope(|scope| {
        let mut workers = Vec::new();
        for worker in 0..worker_count {
            let seeds = &seeds;
            workers.push(scope.spawn(move || {
                let mut idx = worker;
                while idx < seeds.len() {
                    run_case(seeds[idx]);
                    idx += worker_count;
                }
            }));
        }
        for worker in workers {
            worker.join().unwrap();
        }
    });
}

// Feature: m2-local-daily-driver, Property 4: No panic on arbitrary M2 bytes
#[test]
fn arbitrary_bytes_do_not_panic_in_m2_decoders_or_commands_shard_0() {
    run_no_panic_shard(0);
}

#[test]
fn arbitrary_bytes_do_not_panic_in_m2_decoders_or_commands_shard_1() {
    run_no_panic_shard(1);
}

#[test]
fn arbitrary_bytes_do_not_panic_in_m2_decoders_or_commands_shard_2() {
    run_no_panic_shard(2);
}

#[test]
fn arbitrary_bytes_do_not_panic_in_m2_decoders_or_commands_shard_3() {
    run_no_panic_shard(3);
}

#[test]
fn arbitrary_bytes_do_not_panic_in_m2_decoders_or_commands_shard_4() {
    run_no_panic_shard(4);
}

#[test]
fn arbitrary_bytes_do_not_panic_in_m2_decoders_or_commands_shard_5() {
    run_no_panic_shard(5);
}

#[test]
fn arbitrary_bytes_do_not_panic_in_m2_decoders_or_commands_shard_6() {
    run_no_panic_shard(6);
}

#[test]
fn arbitrary_bytes_do_not_panic_in_m2_decoders_or_commands_shard_7() {
    run_no_panic_shard(7);
}

/// 100 cases, or fewer under `PROPTEST_CASES` (see `common::cases`).
fn cases() -> u32 {
    crate::common::cases(100)
}
