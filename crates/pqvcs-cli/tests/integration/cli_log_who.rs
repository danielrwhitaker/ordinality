//! `ord log` and `ord who` (Requirements 15.1 to 15.5), run as the binary
//! over repositories built through the library: `ord init` and the writing
//! commands are other tasks, so each test records its Operations with
//! `ops::record`, signed by a Device_Key kept in the test's `PQVCS_KEY_DIR`.

use std::path::{Path, PathBuf};
use std::process::Output;

use pqvcs_cli::keys::{delegation_path, Signer};
use pqvcs_cli::ops::{record, OpIndex};
use pqvcs_cli::repo::{LockMode, Repo, LOCK_WAIT_ENV};
use pqvcs_kernel::crypto::{default_composite_algorithm, KeyPair, Profile};
use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::hash::{HashAlgorithm, ObjectId};
use pqvcs_kernel::history::{Change, ChangeId, EntryKind, Tree, TreeEntry, View};
use pqvcs_kernel::log::MAX_OP_RECORD;
use pqvcs_kernel::object::Blob;
use pqvcs_kernel::record::{
    op_type, ActionType, DelegationRecord, DelegationScope, SignedRecord, StoredRecord,
};
use pqvcs_kernel::store::ObjectStore;
use pqvcs_keystore::{device_entry_name, KeyStore};

use crate::common::Sor;

/// Who signs an Operation in a fixture.
#[derive(Clone, Copy)]
enum By {
    /// This test's Device_Key.
    You,
    /// Another device's key.
    Other,
    /// The agent run at this index of `Built::agents`.
    Agent(usize),
}

/// A repository in the test's working directory, open for building.
struct Built {
    sor: Sor,
    repo: Repo,
    idx: OpIndex,
    you: Signer,
    other: Signer,
    agents: Vec<Signer>,
}

const ALG: HashAlgorithm = HashAlgorithm::Sha384;

/// Marks every Operation's time as "recent" without pinning it.
fn looks_like_time(s: &str) -> bool {
    let b = s.as_bytes();
    b.len() == 20
        && s.starts_with("20")
        && b.get(10) == Some(&b'T')
        && b.last() == Some(&b'Z')
        && s.bytes().filter(u8::is_ascii_digit).count() == 14
}

impl Built {
    /// A repository with `profile`; the Device_Key is stored in the key
    /// directory only when `store_key` is set.
    fn new(name: &str, profile: Profile, store_key: bool) -> Self {
        let sor = Sor::new(name);
        let repo = Repo::init(&sor.work(), ALG, profile).unwrap();
        let (idx, _) = OpIndex::open(&repo).unwrap();
        let you = if store_key {
            let key_dir = sor.key_dir();
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                std::fs::set_permissions(&key_dir, std::fs::Permissions::from_mode(0o700)).unwrap();
            }
            let alg = default_composite_algorithm();
            let (secret, _) = KeyStore::file(key_dir)
                .load_or_create(device_entry_name(alg), profile)
                .unwrap();
            Signer::Device(secret.key_pair().unwrap())
        } else {
            Signer::Device(KeyPair::generate(profile).unwrap())
        };
        let other = Signer::Device(KeyPair::generate(profile).unwrap());
        Self {
            sor,
            repo,
            idx,
            you,
            other,
            agents: Vec::new(),
        }
    }

    /// An agent run `run` of workload `workload`, with its Delegation file
    /// where `ord` reads it.
    fn agent(&mut self, run: [u8; 16], workload: &[u8]) -> By {
        let key = KeyPair::generate(self.repo.config().profile).unwrap();
        let delegation = SignedRecord::sign(
            &DelegationRecord {
                delegator: self.you.key().key_id(),
                agent_public_key: key.public().clone(),
                workload: workload.to_vec(),
                agent_run: run.to_vec(),
                scopes: vec![DelegationScope {
                    repository: self.repo.config().repository.to_vec(),
                    patterns: vec![b"**".to_vec()],
                    actions: vec![ActionType::Land],
                }],
                not_before: 0,
                expiry: u64::MAX,
            },
            self.you.key(),
            self.repo.config().profile,
        )
        .unwrap();
        let path = delegation_path(&self.repo, &run);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(
            &path,
            StoredRecord::from_signed(&delegation).encode().unwrap(),
        )
        .unwrap();
        let delegation_id = delegation.entry_id(ALG);
        self.agents.push(Signer::Agent {
            key,
            delegation,
            delegation_id,
            run,
        });
        By::Agent(self.agents.len() - 1)
    }

    fn put<T: Canonical>(&self, object: &T) -> ObjectId {
        self.repo.store().put(&object.encode().unwrap()).unwrap()
    }

    /// A stored Tree of `(name, kind, target)` entries.
    fn tree(&self, entries: &[(&[u8], EntryKind, &ObjectId)]) -> ObjectId {
        let entries = entries
            .iter()
            .map(|(name, kind, target)| TreeEntry {
                name: name.to_vec(),
                kind: *kind,
                target: (*target).clone(),
            })
            .collect();
        self.put(&Tree::new(entries).unwrap())
    }

    /// A stored Revision.
    fn change(
        &self,
        id: ChangeId,
        parent: Option<&ObjectId>,
        tree: &ObjectId,
        description: &[u8],
        time: u64,
    ) -> ObjectId {
        self.put(&Change {
            id,
            parents: parent.into_iter().cloned().collect(),
            predecessors: vec![],
            tree: tree.clone(),
            description: description.to_vec(),
            time,
        })
    }

    /// The View of the last Operation, unchanged.
    fn same_view(&self) -> View {
        let id = self.idx.current_view().unwrap();
        View::decode(&self.repo.store().get(id).unwrap()).unwrap()
    }

    /// Records an Operation whose Working_Copy_Change is `wc`.
    fn record(
        &mut self,
        by: By,
        t: u64,
        wc: &ObjectId,
        created: &[ObjectId],
        second: Option<&ObjectId>,
    ) -> ObjectId {
        let view = View::new(wc.clone(), vec![]).unwrap();
        self.record_view(by, t, &view, created, second)
    }

    fn record_view(
        &mut self,
        by: By,
        t: u64,
        view: &View,
        created: &[ObjectId],
        second: Option<&ObjectId>,
    ) -> ObjectId {
        let signer = match by {
            By::You => &self.you,
            By::Other => &self.other,
            By::Agent(i) => &self.agents[i],
        };
        record(&self.repo, &mut self.idx, signer, t, view, created, second).unwrap()
    }

    /// Releases the repository lock and returns the environment.
    fn finish(self) -> Sor {
        let Self { sor, repo, idx, .. } = self;
        drop(idx);
        drop(repo);
        sor
    }
}

fn hex12(id: &ObjectId) -> String {
    hex::encode(id.digest())[..12].to_owned()
}

fn change8(id: ChangeId) -> String {
    id.render()[..8].to_owned()
}

fn key12(signer: &Signer) -> String {
    hex::encode(signer.key().key_id().as_bytes())[..12].to_owned()
}

fn text(out: &Output) -> String {
    String::from_utf8(out.stdout.clone()).unwrap()
}

fn lines(out: &Output) -> Vec<String> {
    text(out).lines().map(str::to_owned).collect()
}

fn ok(out: Output) -> Output {
    assert_eq!(
        out.status.code(),
        Some(0),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    out
}

/// The text of one `log --ops` line, cut at two or more spaces.
fn fields(line: &str) -> Vec<&str> {
    line.split("  ")
        .map(str::trim)
        .filter(|f| !f.is_empty())
        .collect()
}

/// Every file under `dir` with its length, sorted, to compare before and after.
fn listing(dir: &Path) -> Vec<(String, u64)> {
    fn walk(dir: &Path, base: &Path, out: &mut Vec<(String, u64)>) {
        for entry in std::fs::read_dir(dir).unwrap() {
            let entry = entry.unwrap();
            let meta = entry.metadata().unwrap();
            let rel = entry
                .path()
                .strip_prefix(base)
                .unwrap()
                .display()
                .to_string();
            if meta.is_dir() {
                walk(&entry.path(), base, out);
            } else {
                out.push((rel, meta.len()));
            }
        }
    }
    let mut out = Vec::new();
    walk(dir, dir, &mut out);
    out.sort();
    out
}

/// A history with one of everything: Revisions by this device, another
/// device and an agent run, and rescue and run closed Operations.
///
/// Returns the environment with, newest first, the Revisions `log` lists and
/// the Operations `log --ops` lists.
struct History {
    sor: Sor,
    you_key: String,
    other_key: String,
    changes: Vec<(ChangeId, ObjectId)>,
    ops: Vec<ObjectId>,
}

const T0: u64 = 1_000_000_000_000; // 2001-09-09T01:46:40Z
const HOSTILE: &[u8] = b"edit\x1b[2J\n\\x41 \xff\xc3\xa9\x00";
const HOSTILE_SHOWN: &str = "edit\\x1b[2J\\x0a\\\\x41 \\xff\\xc3\\xa9\\x00";
const WORKLOAD: &[u8] = b"local:ci\x1b[31m\\bot";
const WORKLOAD_SHOWN: &str = "local:ci\\x1b[31m\\\\bot";

fn history() -> History {
    let mut b = Built::new("history", Profile::Default, true);
    let empty = b.tree(&[]);
    let ids: Vec<ChangeId> = (0..6).map(|_| ChangeId::random().unwrap()).collect();

    // init (you): the first Revision.
    let r0 = b.change(ids[0], None, &empty, b"", T0);
    let init = b.record(By::You, op_type::INIT, &r0, std::slice::from_ref(&r0), None);
    // save (you): the described Revision and a new Working_Copy_Change.
    let d1 = b.change(ids[1], Some(&r0), &empty, b"first save", T0 + 60_000);
    let w1 = b.change(ids[5], Some(&d1), &empty, b"", T0 + 60_000);
    let save = b.record(By::You, op_type::SAVE, &w1, &[d1.clone(), w1.clone()], None);
    // snapshot (another device).
    let o1 = b.change(
        ids[2],
        Some(&d1),
        &empty,
        b"from the other device",
        T0 + 120_000,
    );
    let other = b.record(
        By::Other,
        op_type::SNAPSHOT,
        &o1,
        std::slice::from_ref(&o1),
        None,
    );
    // An agent run: start, snapshot with a hostile description, end.
    let run_a = b.agent([0xa1; 16], WORKLOAD);
    let wc = b.same_view().working_copy;
    let start_a = b.record(run_a, op_type::RUN_START, &wc, &[], None);
    let a1 = b.change(ids[3], Some(&o1), &empty, HOSTILE, T0 + 180_000);
    let agent = b.record(
        run_a,
        op_type::SNAPSHOT,
        &a1,
        std::slice::from_ref(&a1),
        None,
    );
    let end_a = b.record(run_a, op_type::RUN_END, &a1, &[], None);
    // A second run, closed by this device.
    let run_b = b.agent([0xb2; 16], b"local:other");
    let start_b = b.record(run_b, op_type::RUN_START, &a1, &[], None);
    let x = b.change(ids[4], Some(&a1), &empty, b"closed run", T0 + 240_000);
    let closed = b.record(
        By::You,
        op_type::RUN_CLOSED,
        &x,
        std::slice::from_ref(&x),
        Some(&start_b),
    );
    // rescue (you): the View stays.
    let rescued = b.change(
        ChangeId::random().unwrap(),
        Some(&w1),
        &empty,
        b"rescued",
        T0,
    );
    let view = b.same_view();
    let rescue = b.record_view(
        By::You,
        op_type::RESCUE,
        &view,
        std::slice::from_ref(&rescued),
        None,
    );

    let you_key = key12(&b.you);
    let other_key = key12(&b.other);
    History {
        sor: b.finish(),
        you_key,
        other_key,
        // Newest first, as `log` lists them.
        changes: vec![
            (ids[4], x),
            (ids[3], a1),
            (ids[2], o1),
            (ids[1], d1),
            (ids[0], r0),
        ],
        ops: vec![
            rescue, closed, start_b, end_a, agent, start_a, other, save, init,
        ],
    }
}

#[test]
fn log_lists_revisions_with_each_signer_kind() {
    let h = history();
    let out = ok(h.sor.run(["log"]));
    let rows = lines(&out);
    let [x, a1, o1, d1, r0] = &h.changes[..] else {
        unreachable!()
    };
    let row = |marker: &str, c: &(ChangeId, ObjectId), time: &str, rest: &str| {
        format!("{marker} {} {} {time} {rest}", change8(c.0), hex12(&c.1))
    };
    let expected = [
        // The run closed Operation is this device's, and is named.
        row(
            "@",
            x,
            "2001-09-09T01:50:40Z",
            &format!("you {} [run closed]  closed run", h.you_key),
        ),
        row(
            "o",
            a1,
            "2001-09-09T01:49:40Z",
            &format!("agent a1a1a1a1 {WORKLOAD_SHOWN}  {HOSTILE_SHOWN}"),
        ),
        row(
            "o",
            o1,
            "2001-09-09T01:48:40Z",
            &format!("other device {}  from the other device", h.other_key),
        ),
        row(
            "o",
            d1,
            "2001-09-09T01:47:40Z",
            &format!("you {}  first save", h.you_key),
        ),
        // An empty description leaves nothing after the signer.
        row(
            "o",
            r0,
            "2001-09-09T01:46:40Z",
            &format!("you {}", h.you_key),
        ),
    ];
    assert_eq!(rows, expected);

    // `--no-graph` prints flat lines without graph characters.
    let flat_rows = lines(&ok(h.sor.run(["log", "--no-graph"])));
    let expected_flat = [
        row(
            "@",
            x,
            "2001-09-09T01:50:40Z",
            &format!("you {} [run closed]  closed run", h.you_key),
        ),
        row(
            " ",
            a1,
            "2001-09-09T01:49:40Z",
            &format!("agent a1a1a1a1 {WORKLOAD_SHOWN}  {HOSTILE_SHOWN}"),
        ),
        row(
            " ",
            o1,
            "2001-09-09T01:48:40Z",
            &format!("other device {}  from the other device", h.other_key),
        ),
        row(
            " ",
            d1,
            "2001-09-09T01:47:40Z",
            &format!("you {}  first save", h.you_key),
        ),
        row(
            " ",
            r0,
            "2001-09-09T01:46:40Z",
            &format!("you {}", h.you_key),
        ),
    ];
    assert_eq!(flat_rows, expected_flat);
}

#[test]
fn log_count_limits_the_revisions() {
    let h = history();
    let all = lines(&ok(h.sor.run(["log"])));
    assert_eq!(all.len(), 5);
    for n in 0..=7usize {
        let shown = lines(&ok(h.sor.run(["log", "-n", &n.to_string()])));
        assert_eq!(shown, all[..n.min(5)], "-n {n}");
    }
    let out = h.sor.run(["log", "-n", "many"]);
    assert_eq!(out.status.code(), Some(2));
}

#[test]
fn log_ops_lists_operations_newest_first() {
    let h = history();
    let out = ok(h.sor.run(["log", "--ops"]));
    let rows = lines(&out);
    assert_eq!(rows.len(), 9);
    let you = format!("you {}", h.you_key);
    let other = format!("other device {}", h.other_key);
    let agent_a = format!("agent a1a1a1a1 {WORKLOAD_SHOWN}");
    let agent_b = "agent b2b2b2b2 local:other".to_owned();
    let expected = [
        ("rescue", &you),
        ("run closed", &you),
        ("run start", &agent_b),
        ("run end", &agent_a),
        ("snapshot", &agent_a),
        ("run start", &agent_a),
        ("snapshot", &other),
        ("save", &you),
        ("init", &you),
    ];
    for ((row, op), (type_name, signer)) in rows.iter().zip(&h.ops).zip(expected) {
        let f = fields(row);
        assert_eq!(f.len(), 4, "{row}");
        assert_eq!(f[0], hex12(op), "{row}");
        assert!(looks_like_time(f[1]), "{row}");
        assert_eq!(f[2], type_name, "{row}");
        assert_eq!(f[3], signer.as_str(), "{row}");
    }
    let one = lines(&ok(h.sor.run(["log", "--ops", "-n", "2"])));
    assert_eq!(one, rows[..2]);
}

#[test]
fn log_ops_marks_undone_operations() {
    let mut b = Built::new("undone", Profile::Default, true);
    let empty = b.tree(&[]);
    let r0 = b.change(ChangeId::random().unwrap(), None, &empty, b"", T0);
    let init = b.record(By::You, op_type::INIT, &r0, std::slice::from_ref(&r0), None);
    let r1 = b.change(ChangeId::random().unwrap(), None, &empty, b"one", T0);
    let s1 = b.record(
        By::You,
        op_type::SNAPSHOT,
        &r1,
        std::slice::from_ref(&r1),
        None,
    );
    let r2 = b.change(ChangeId::random().unwrap(), None, &empty, b"two", T0);
    let s2 = b.record(
        By::You,
        op_type::SNAPSHOT,
        &r2,
        std::slice::from_ref(&r2),
        None,
    );
    let before = b.idx.by_id(&s2).unwrap().input_view.clone().unwrap();
    let view = View::decode(&b.repo.store().get(&before).unwrap()).unwrap();
    let undo = b.record_view(By::You, op_type::UNDO, &view, &[], Some(&s2));
    let sor = b.finish();

    let rows = lines(&ok(sor.run(["log", "--ops"])));
    let shown: Vec<(String, String, bool)> = rows
        .iter()
        .map(|r| {
            let f = fields(r);
            (
                f[0].to_owned(),
                f[2].to_owned(),
                f.last() == Some(&"(undone)"),
            )
        })
        .collect();
    let expected = [
        (&undo, "undo", false),
        (&s2, "snapshot", true),
        (&s1, "snapshot", false),
        (&init, "init", false),
    ]
    .map(|(id, name, undone)| (hex12(id), name.to_owned(), undone));
    assert_eq!(shown, expected);
}
// Feature: m2-local-daily-driver, Property 18: Displayed untrusted text is safe and unambiguous
#[test]
fn every_listing_is_printable_ascii() {
    let h = history();
    for args in [&["log"][..], &["log", "--ops"]] {
        let out = ok(h.sor.run(args));
        assert!(
            out.stdout
                .iter()
                .all(|&b| b == b'\n' || (0x20..=0x7e).contains(&b)),
            "ord {args:?}"
        );
    }
    // The hostile description and workload are shown as `escape` shows them.
    let shown = text(&ok(h.sor.run(["log"])));
    assert!(shown.contains(HOSTILE_SHOWN));
    assert!(shown.contains(WORKLOAD_SHOWN));
}

#[test]
fn log_and_who_read_without_writing() {
    let h = history();
    // Untracked work that a Snapshot would record.
    std::fs::write(h.sor.work().join("new.txt"), b"not yet snapshotted").unwrap();
    let before = listing(&h.sor.work().join(".sor"));
    for args in [
        &["log"][..],
        &["log", "--ops"],
        &["who"],
        &["who", "new.txt"],
    ] {
        ok(h.sor.run(args));
    }
    assert_eq!(listing(&h.sor.work().join(".sor")), before);
}

#[test]
fn log_runs_from_a_subdirectory() {
    let h = history();
    let sub = h.sor.work().join("a").join("b");
    std::fs::create_dir_all(&sub).unwrap();
    let from_sub = ok(h.sor.command_in(&sub, ["log"]).output().unwrap());
    assert_eq!(text(&from_sub), text(&ok(h.sor.run(["log"]))));
}

#[test]
fn an_empty_operation_log_lists_nothing() {
    let b = Built::new("empty-log", Profile::Default, true);
    let sor = b.finish();
    for args in [&["log"][..], &["log", "--ops"]] {
        let out = ok(sor.run(args));
        assert!(out.stdout.is_empty(), "ord {args:?}");
    }
}

#[test]
fn readers_share_the_lock_and_a_writer_excludes_them() {
    let h = history();
    let work = h.sor.work();
    {
        // Another reader holds the shared lock: log, log --ops and who go on.
        let _reader = Repo::open(&work, LockMode::Read).unwrap();
        for args in [&["log"][..], &["log", "--ops"], &["who"]] {
            ok(h.sor.run(args));
        }
    }
    let _writer = Repo::open(&work, LockMode::Write).unwrap();
    for args in [&["log"][..], &["log", "--ops"], &["who"], &["who", "a"]] {
        let out = h
            .sor
            .command(args)
            .env(LOCK_WAIT_ENV, "200")
            .output()
            .unwrap();
        assert_eq!(out.status.code(), Some(1), "ord {args:?}");
        assert!(out.stdout.is_empty());
        assert!(String::from_utf8_lossy(&out.stderr).contains("locked"));
    }
}

#[test]
fn who_shows_the_device_key() {
    let b = Built::new("who-key", Profile::Default, true);
    let key_id = hex::encode(b.you.key().key_id().as_bytes());
    let sor = b.finish();
    let out = ok(sor.run(["who"]));
    let alg = String::from_utf8_lossy(default_composite_algorithm().id()).into_owned();
    assert_eq!(
        lines(&out),
        [
            format!("Key_ID:    {key_id}"),
            "Profile:   default".to_owned(),
            format!("Algorithm: {alg}"),
            format!("Key store: {}", sor.key_dir().display()),
        ]
    );
    assert_eq!(key_id.len(), 96);
}

#[test]
fn who_shows_the_run_inside_an_agent_run() {
    let b = Built::new("who-run", Profile::Default, true);
    let sor = b.finish();
    let run = "0123456789abcdef0123456789ABCDEF";
    let out = ok(sor
        .command(["who"])
        .env("ORD_AGENT_RUN", run)
        .output()
        .unwrap());
    let rows = lines(&out);
    assert_eq!(rows.len(), 5);
    assert_eq!(rows[4], format!("Run_ID:    {}", run.to_ascii_lowercase()));
    // A value that is not a Run_ID is not shown, and does not fail `who`.
    for bad in ["nothex", "\u{1b}[31m", "0123456789abcdef"] {
        let out = ok(sor
            .command(["who"])
            .env("ORD_AGENT_RUN", bad)
            .output()
            .unwrap());
        assert_eq!(lines(&out).len(), 4, "{bad:?}");
    }
}

#[test]
fn who_never_creates_a_device_key() {
    for (profile, name, alg) in [
        (Profile::Default, "Profile:   default", {
            String::from_utf8_lossy(default_composite_algorithm().id()).into_owned()
        }),
        (Profile::Strict, "Profile:   strict", "ML-DSA-87".to_owned()),
    ] {
        let b = Built::new("who-nokey", profile, false);
        let sor = b.finish();
        let out = ok(sor.run(["who"]));
        let rows = lines(&out);
        assert!(rows[0].starts_with("Key_ID:    none yet"), "{rows:?}");
        assert_eq!(rows[1], name);
        assert_eq!(rows[2], format!("Algorithm: {alg}"));
        ok(sor.run(["log"]));
        assert_eq!(std::fs::read_dir(sor.key_dir()).unwrap().count(), 0);
    }
}

#[test]
fn log_shows_every_signer_as_another_device_without_a_device_key() {
    let mut b = Built::new("log-nokey", Profile::Default, false);
    let empty = b.tree(&[]);
    let r0 = b.change(ChangeId::random().unwrap(), None, &empty, b"", T0);
    b.record(By::You, op_type::INIT, &r0, std::slice::from_ref(&r0), None);
    let key = key12(&b.you);
    let sor = b.finish();
    let rows = lines(&ok(sor.run(["log"])));
    assert!(rows[0].contains(&format!("other device {key}")), "{rows:?}");
    assert_eq!(std::fs::read_dir(sor.key_dir()).unwrap().count(), 0);
}

/// A history over files, newest last:
///
/// - V0 (you): nothing.
/// - V1 (you): adds `a.txt`.
/// - V2 (other device): adds `dir/b.txt`.
/// - V3 (agent run): changes `dir/b.txt`.
/// - V4 (you, hostile description): changes `a.txt`.
/// - V5 (you): deletes `dir`.
struct Files {
    sor: Sor,
    revisions: Vec<ObjectId>,
    you_key: String,
    other_key: String,
}

const EVIL: &[u8] = b"evil\x1b[0m";

fn files() -> Files {
    let mut b = Built::new("who-path", Profile::Default, true);
    let blob = |s: &[u8]| ObjectId::of_encoded(ALG, s);
    let (a1, a2) = (blob(b"a1"), blob(b"a2"));
    let (b1, b2) = (blob(b"b1"), blob(b"b2"));
    let tree = |b: &Built, a: Option<&ObjectId>, inner: Option<&ObjectId>| -> ObjectId {
        let mut entries: Vec<(&[u8], EntryKind, &ObjectId)> = Vec::new();
        if let Some(a) = a {
            entries.push((b"a.txt", EntryKind::File, a));
        }
        let dir;
        if let Some(f) = inner {
            dir = b.tree(&[(b"b.txt", EntryKind::File, f), (EVIL, EntryKind::File, f)]);
            entries.push((b"dir", EntryKind::Directory, &dir));
        }
        b.tree(&entries)
    };
    let trees = [
        tree(&b, None, None),
        tree(&b, Some(&a1), None),
        tree(&b, Some(&a1), Some(&b1)),
        tree(&b, Some(&a1), Some(&b2)),
        tree(&b, Some(&a2), Some(&b2)),
        tree(&b, Some(&a2), None),
    ];
    let run = b.agent([0xc3; 16], b"local:helper");
    let signers = [By::You, By::You, By::Other, run, By::You, By::You];
    let mut revisions: Vec<ObjectId> = Vec::new();
    for (i, (t, by)) in trees.iter().zip(signers).enumerate() {
        let description: &[u8] = if i == 4 { HOSTILE } else { b"step" };
        let rev = b.change(
            ChangeId::random().unwrap(),
            revisions.last(),
            t,
            description,
            T0 + 1000 * i as u64,
        );
        let op = if i == 0 {
            op_type::INIT
        } else {
            op_type::SNAPSHOT
        };
        b.record(by, op, &rev, std::slice::from_ref(&rev), None);
        revisions.push(rev);
    }
    let you_key = key12(&b.you);
    let other_key = key12(&b.other);
    Files {
        sor: b.finish(),
        revisions,
        you_key,
        other_key,
    }
}

fn rows_without_ids(f: &Files, out: &Output) -> Vec<String> {
    // Each row is `<verb> <change8> <rev12> <time> <signer>  <description>`;
    // check the Revision prefix by position and drop the two ids.
    let rows = lines(out);
    rows.iter()
        .map(|row| {
            let parts: Vec<&str> = row.splitn(5, ' ').collect();
            let rev = f
                .revisions
                .iter()
                .position(|r| hex12(r) == parts[2])
                .unwrap_or_else(|| panic!("unknown revision in {row}"));
            format!("V{rev} {} {}", parts[0], parts[4])
        })
        .collect()
}

#[test]
fn who_path_lists_the_revisions_that_changed_it() {
    let f = files();
    let you = format!("you {}", f.you_key);
    let other = format!("other device {}", f.other_key);
    let agent = "agent c3c3c3c3 local:helper".to_owned();

    let a = rows_without_ids(&f, &ok(f.sor.run(["who", "a.txt"])));
    assert_eq!(
        a,
        [
            format!("V4 changed {you}  {HOSTILE_SHOWN}"),
            format!("V1 added {you}  step"),
        ]
    );

    let b = rows_without_ids(&f, &ok(f.sor.run(["who", "dir/b.txt"])));
    assert_eq!(
        b,
        [
            format!("V5 deleted {you}  step"),
            format!("V3 changed {agent}  step"),
            format!("V2 added {other}  step"),
        ]
    );

    // A directory changes when anything below it does.
    let dir = rows_without_ids(&f, &ok(f.sor.run(["who", "dir"])));
    assert_eq!(dir, b);

    // The root changes with every Revision.
    let root = rows_without_ids(&f, &ok(f.sor.run(["who", "."])));
    assert_eq!(root.len(), 6);
    assert!(root[0].starts_with("V5 "));
    assert!(root[5].starts_with("V0 added "));

    // A path that was never there, below a file, or below nothing.
    for path in ["nothing", "a.txt/below", "dir/nested/deeper"] {
        let out = ok(f.sor.run(["who", path]));
        assert_eq!(text(&out), format!("no revision changed {path}\n"));
    }
}

#[test]
fn who_path_is_read_from_the_current_directory() {
    let f = files();
    let dir = f.sor.work().join("dir");
    std::fs::create_dir_all(&dir).unwrap();
    let from_root = text(&ok(f.sor.run(["who", "dir/b.txt"])));
    let from_dir = |arg: &str| text(&ok(f.sor.command_in(&dir, ["who", arg]).output().unwrap()));
    assert_eq!(from_dir("b.txt"), from_root);
    assert_eq!(from_dir("./b.txt"), from_root);
    assert_eq!(from_dir("../dir/b.txt"), from_root);
    assert_eq!(
        text(&ok(f
            .sor
            .command_in(&dir, ["who", "../a.txt"])
            .output()
            .unwrap())),
        text(&ok(f.sor.run(["who", "a.txt"])))
    );
    // `who` with no argument from a subdirectory is still the device key.
    ok(f.sor.command_in(&dir, ["who"]).output().unwrap());
}

#[test]
fn who_path_shows_hostile_names_escaped() {
    let f = files();
    // A Tree entry whose name holds an escape sequence is found by that name.
    let evil = String::from_utf8_lossy(EVIL).into_owned();
    let out = ok(f.sor.run(["who", &format!("dir/{evil}")]));
    assert_eq!(lines(&out).len(), 3, "added, changed, deleted");
    // A name no Revision has is shown as `escape` shows it.
    for (name, shown) in [
        ("ghost\u{1b}[31m", "ghost\\x1b[31m"),
        ("caf\u{e9}", "caf\\xc3\\xa9"),
    ] {
        let out = ok(f.sor.run(["who", name]));
        assert_eq!(text(&out), format!("no revision changed {shown}\n"));
    }
}
#[test]
fn who_rejects_paths_outside_the_repository() {
    let f = files();
    for path in ["..", "../x", "dir/../../x"] {
        let out = f.sor.run(["who", path]);
        assert_eq!(out.status.code(), Some(1), "{path}");
        assert!(out.stdout.is_empty());
        assert!(String::from_utf8_lossy(&out.stderr).contains("outside the repository"));
    }
}

/// Stores `bytes` under their own Object_ID without checking they are an
/// object, as a damaged repository would hold them.
fn put_raw(b: &Built, bytes: &[u8]) -> ObjectId {
    let id = ObjectId::of_encoded(ALG, bytes);
    let path = b.repo.store().object_path(&id);
    std::fs::create_dir_all(path.parent().unwrap()).unwrap();
    std::fs::write(path, bytes).unwrap();
    id
}

#[test]
fn who_reports_a_damaged_tree_instead_of_a_deletion() {
    let mut b = Built::new("who-damaged", Profile::Default, true);
    let file = ObjectId::of_encoded(ALG, b"notes");
    let good = b.tree(&[(b"notes.txt", EntryKind::File, &file)]);
    let good_bytes = b.repo.store().get(&good).unwrap();
    let damaged = put_raw(&b, &good_bytes[..good_bytes.len() - 3]);
    let r0 = b.change(ChangeId::random().unwrap(), None, &good, b"good", T0);
    b.record(By::You, op_type::INIT, &r0, std::slice::from_ref(&r0), None);
    let r1 = b.change(
        ChangeId::random().unwrap(),
        Some(&r0),
        &damaged,
        b"damaged",
        T0,
    );
    b.record(
        By::You,
        op_type::SNAPSHOT,
        &r1,
        std::slice::from_ref(&r1),
        None,
    );
    let sor = b.finish();

    for path in ["notes.txt", "other", "."] {
        let out = sor.run(["who", path]);
        if path == "." {
            // The root is compared by Object_ID and never decoded.
            assert_eq!(out.status.code(), Some(0), "who {path}");
            continue;
        }
        assert_eq!(out.status.code(), Some(1), "who {path}");
        assert!(out.stdout.is_empty(), "no false deletion for {path}");
        assert!(!out.stderr.is_empty());
    }
    // `log` reads no Trees.
    ok(sor.run(["log"]));
}

#[test]
fn who_treats_a_directory_entry_that_is_not_a_tree_as_absent() {
    let mut b = Built::new("who-mismatch", Profile::Default, true);
    let file = ObjectId::of_encoded(ALG, b"b");
    let inner = b.tree(&[(b"b.txt", EntryKind::File, &file)]);
    let with_dir = b.tree(&[(b"dir", EntryKind::Directory, &inner)]);
    // `dir` is a Directory entry whose target is a Blob (Requirement 3.6).
    let blob = b.put(&Blob {
        content: b"not a tree".to_vec(),
    });
    let mismatched = b.tree(&[(b"dir", EntryKind::Directory, &blob)]);
    let r0 = b.change(ChangeId::random().unwrap(), None, &with_dir, b"", T0);
    b.record(By::You, op_type::INIT, &r0, std::slice::from_ref(&r0), None);
    let r1 = b.change(ChangeId::random().unwrap(), Some(&r0), &mismatched, b"", T0);
    b.record(
        By::You,
        op_type::SNAPSHOT,
        &r1,
        std::slice::from_ref(&r1),
        None,
    );
    let sor = b.finish();
    let rows = lines(&ok(sor.run(["who", "dir/b.txt"])));
    assert_eq!(rows.len(), 2, "{rows:?}");
    assert!(rows[0].starts_with("deleted "));
    assert!(rows[1].starts_with("added "));
}

#[test]
fn a_missing_operation_log_is_an_error_not_an_empty_listing() {
    let b = Built::new("no-oplog", Profile::Default, true);
    let sor = b.finish();
    let oplog = sor.work().join(".sor").join("oplog");
    std::fs::remove_file(&oplog).unwrap();
    for args in [&["log"][..], &["log", "--ops"], &["who", "a"]] {
        let out = sor.run(args);
        assert_eq!(out.status.code(), Some(1), "ord {args:?}");
        assert!(out.stdout.is_empty());
        assert!(!out.stderr.is_empty());
    }
    assert!(!oplog.exists(), "the listing must not create the log");
}

/// Makes `path` read-only (files 0444 and directories 0555 on Unix; the
/// read-only attribute on Windows files), or writable again.
fn set_read_only(path: &Path, on: bool) {
    let mut perms = std::fs::metadata(path).unwrap().permissions();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        perms.set_mode(match (path.is_dir(), on) {
            (true, true) => 0o555,
            (true, false) => 0o755,
            (false, true) => 0o444,
            (false, false) => 0o644,
        });
    }
    #[cfg(not(unix))]
    {
        if path.is_dir() {
            return;
        }
        perms.set_readonly(on);
    }
    std::fs::set_permissions(path, perms).unwrap();
}

/// Everything under a directory made read-only, made writable again on drop
/// so the test directory can be removed.
struct ReadOnlyTree(Vec<PathBuf>);

impl ReadOnlyTree {
    fn new(dir: &Path) -> Self {
        fn walk(dir: &Path, out: &mut Vec<PathBuf>) {
            for entry in std::fs::read_dir(dir).unwrap() {
                let path = entry.unwrap().path();
                if path.is_dir() {
                    walk(&path, out);
                }
                out.push(path);
            }
        }
        let mut paths = Vec::new();
        walk(dir, &mut paths);
        paths.push(dir.to_path_buf());
        for path in &paths {
            set_read_only(path, true);
        }
        Self(paths)
    }
}

impl Drop for ReadOnlyTree {
    fn drop(&mut self) {
        for path in self.0.iter().rev() {
            let _ = std::panic::catch_unwind(|| set_read_only(path, false));
        }
    }
}

const READERS: [&[&str]; 4] = [&["log"], &["log", "--ops"], &["who"], &["who", "a"]];

/// Each reader's standard output on the intact history.
fn reader_outputs(sor: &Sor) -> Vec<String> {
    READERS
        .iter()
        .map(|args| text(&ok(sor.run(*args))))
        .collect()
}

#[test]
fn log_and_who_work_on_a_read_only_repository() {
    let h = history();
    let sor_dir = h.sor.work().join(".sor");
    let expected = reader_outputs(&h.sor);
    let before = listing(&sor_dir);
    let oplog = std::fs::read(sor_dir.join("oplog")).unwrap();
    {
        let _read_only = ReadOnlyTree::new(&sor_dir);
        for (args, want) in READERS.iter().zip(&expected) {
            let out = ok(h.sor.run(*args));
            assert_eq!(&text(&out), want, "ord {args:?}");
            assert!(out.stderr.is_empty(), "ord {args:?}");
        }
    }
    assert_eq!(listing(&sor_dir), before);
    assert_eq!(std::fs::read(sor_dir.join("oplog")).unwrap(), oplog);
}

#[test]
fn a_torn_tail_is_not_shown_and_is_left_for_the_next_writer() {
    let h = history();
    let sor_dir = h.sor.work().join(".sor");
    let oplog = sor_dir.join("oplog");
    let expected = reader_outputs(&h.sor);
    // The start of a frame whose write never finished.
    let mut torn = std::fs::read(&oplog).unwrap();
    let start: Vec<u8> = torn.iter().take(40).copied().collect();
    torn.extend_from_slice(&start);
    std::fs::write(&oplog, &torn).unwrap();
    let before = listing(&sor_dir);
    let check = || {
        for (args, want) in READERS.iter().zip(&expected) {
            let out = ok(h.sor.run(*args));
            assert_eq!(&text(&out), want, "ord {args:?}");
            let stderr = String::from_utf8_lossy(&out.stderr);
            let warned = stderr.contains("warning: the operation log ends in 40 bytes");
            // `who` without a path shows the key and replays nothing.
            assert_eq!(warned, *args != ["who"], "ord {args:?}: {stderr}");
        }
        assert_eq!(std::fs::read(&oplog).unwrap(), torn);
        assert_eq!(listing(&sor_dir), before, "no sidecar, nothing truncated");
    };
    check();
    {
        let _read_only = ReadOnlyTree::new(&sor_dir);
        check();
    }
    // A writer, under the exclusive lock, recovers the tail.
    {
        let repo = Repo::open(&h.sor.work(), LockMode::Write).unwrap();
        let (_, report) = OpIndex::open(&repo).unwrap();
        assert_eq!(report.discarded_tail_bytes, 40);
        assert!(report.sidecar.is_some());
    }
    let out = ok(h.sor.run(["log", "--ops"]));
    assert_eq!(text(&out), expected[1]);
    assert!(out.stderr.is_empty());
}

#[test]
fn a_tail_longer_than_one_frame_fails_and_changes_nothing() {
    let h = history();
    let oplog = h.sor.work().join(".sor").join("oplog");
    let mut bytes = std::fs::read(&oplog).unwrap();
    bytes.resize(bytes.len() + MAX_OP_RECORD + 9, 0);
    std::fs::write(&oplog, &bytes).unwrap();
    let before = listing(&h.sor.work().join(".sor"));
    for args in [&["log"][..], &["log", "--ops"], &["who", "a"]] {
        let out = h.sor.run(args);
        assert_eq!(out.status.code(), Some(1), "ord {args:?}");
        assert!(out.stdout.is_empty(), "ord {args:?}");
        assert!(!out.stderr.is_empty(), "ord {args:?}");
    }
    assert_eq!(std::fs::read(&oplog).unwrap(), bytes);
    assert_eq!(listing(&h.sor.work().join(".sor")), before);
}

#[test]
fn log_revision_starts_at_branch_or_offset_and_marks_only_working_copy() {
    let mut b = Built::new("log-rev", Profile::Default, true);
    let empty = b.tree(&[]);
    let r0 = b.change(ChangeId::random().unwrap(), None, &empty, b"r0", T0);
    b.record(By::You, op_type::INIT, &r0, std::slice::from_ref(&r0), None);
    let m1 = b.change(
        ChangeId::random().unwrap(),
        Some(&r0),
        &empty,
        b"m1",
        T0 + 1000,
    );
    b.record(
        By::You,
        op_type::SNAPSHOT,
        &m1,
        std::slice::from_ref(&m1),
        None,
    );
    let t1 = b.change(
        ChangeId::random().unwrap(),
        Some(&r0),
        &empty,
        b"t1",
        T0 + 2000,
    );
    b.record(
        By::You,
        op_type::SNAPSHOT,
        &t1,
        std::slice::from_ref(&t1),
        None,
    );
    let t2 = b.change(
        ChangeId::random().unwrap(),
        Some(&t1),
        &empty,
        b"t2",
        T0 + 3000,
    );
    let wc = b.change(
        ChangeId::random().unwrap(),
        Some(&m1),
        &empty,
        b"wc",
        T0 + 4000,
    );
    let v = View::new(
        wc.clone(),
        vec![
            (b"main".to_vec(), m1.clone()),
            (b"topic".to_vec(), t2.clone()),
            (b"parked:HEAD:1".to_vec(), t1.clone()),
        ],
    )
    .unwrap();
    b.record_view(By::You, op_type::SAVE, &v, &[t2.clone(), wc.clone()], None);
    let sor = b.finish();

    let topic_rows = lines(&ok(sor.run(["log", "-r", "topic"])));
    assert_eq!(topic_rows.len(), 3);
    assert!(
        topic_rows[0].starts_with("o ")
            && topic_rows[0].contains(" [topic]")
            && topic_rows[0].ends_with("  t2")
    );
    assert!(
        topic_rows[1].starts_with("o ")
            && topic_rows[1].contains(" [parked:HEAD:1]")
            && topic_rows[1].ends_with("  t1")
    );
    assert!(topic_rows[2].starts_with("o ") && topic_rows[2].ends_with("  r0"));

    let limited = lines(&ok(sor.run(["log", "-r", "topic", "-n", "2"])));
    assert_eq!(limited, topic_rows[..2]);

    let offset = lines(&ok(sor.run(["log", "-r", "topic~1"])));
    assert_eq!(offset, topic_rows[1..]);

    let parked = lines(&ok(sor.run(["log", "-r", "parked:HEAD:1"])));
    assert_eq!(parked, topic_rows[1..]);

    // `@` appears only on view.working_copy.
    let at_rows = lines(&ok(sor.run(["log", "-r", "@"])));
    assert_eq!(at_rows.len(), 3);
    assert!(at_rows[0].starts_with("@ ") && at_rows[0].ends_with("  wc"));
    assert!(
        at_rows[1].starts_with("o ")
            && at_rows[1].contains(" [main]")
            && at_rows[1].ends_with("  m1")
    );
    assert!(at_rows[2].starts_with("o ") && at_rows[2].ends_with("  r0"));

    // `--no-graph` omits graph glyphs and branch badges.
    let flat_topic = lines(&ok(sor.run(["log", "--no-graph", "-r", "topic"])));
    assert_eq!(flat_topic.len(), 3);
    assert!(flat_topic[0].starts_with("  ") && flat_topic[0].ends_with("  t2"));
    assert!(flat_topic[1].starts_with("  ") && flat_topic[1].ends_with("  t1"));
    assert!(flat_topic[2].starts_with("  ") && flat_topic[2].ends_with("  r0"));

    // Invalid revision fails with exit status 1.
    let bad = sor.run(["log", "-r", "topic~5"]);
    assert_eq!(bad.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&bad.stderr).contains("topic~5"));
}

#[test]
fn log_path_filters_and_who_revision_and_count() {
    let f = files();
    let before = listing(&f.sor.work().join(".sor"));

    // `ord log a.txt` lists only V4 and V1 (neither is V5 = @, so neither has '@').
    let a_rows = lines(&ok(f.sor.run(["log", "a.txt"])));
    assert_eq!(a_rows.len(), 2, "{a_rows:?}");
    assert!(a_rows[0].starts_with("o "), "{a_rows:?}");
    assert!(!a_rows[0].starts_with("@ "), "{a_rows:?}");
    assert!(a_rows[0].contains(&hex12(&f.revisions[4])));
    assert!(a_rows[1].contains(&hex12(&f.revisions[1])));

    // `ord log dir` lists V5 (@), V3, V2.
    let dir_rows = lines(&ok(f.sor.run(["log", "dir"])));
    assert_eq!(dir_rows.len(), 3, "{dir_rows:?}");
    assert!(dir_rows[0].starts_with("@ ") && dir_rows[0].contains(&hex12(&f.revisions[5])));
    assert!(dir_rows[1].starts_with("o ") && dir_rows[1].contains(&hex12(&f.revisions[3])));
    assert!(dir_rows[2].starts_with("o ") && dir_rows[2].contains(&hex12(&f.revisions[2])));

    // Multiple paths match the union: V5, V4, V3, V2, V1.
    let both = lines(&ok(f.sor.run(["log", "a.txt", "dir/b.txt"])));
    assert_eq!(both.len(), 5, "{both:?}");
    assert!(both[0].starts_with("@ ") && both[0].contains(&hex12(&f.revisions[5])));
    assert!(both[1].contains(&hex12(&f.revisions[4])));
    assert!(both[2].contains(&hex12(&f.revisions[3])));
    assert!(both[3].contains(&hex12(&f.revisions[2])));
    assert!(both[4].contains(&hex12(&f.revisions[1])));

    // `-r @~2` starts at V3, so `dir/b.txt` matches V3 and V2 only; `-n 1` caps to V3.
    let from_v3 = lines(&ok(f.sor.run(["log", "-r", "@~2", "dir/b.txt"])));
    assert_eq!(from_v3.len(), 2, "{from_v3:?}");
    assert!(from_v3[0].starts_with("o ") && from_v3[0].contains(&hex12(&f.revisions[3])));
    assert!(from_v3[1].starts_with("o ") && from_v3[1].contains(&hex12(&f.revisions[2])));

    let from_v3_one = lines(&ok(f.sor.run(["log", "-r", "@~2", "-n", "1", "dir/b.txt"])));
    assert_eq!(from_v3_one, from_v3[..1]);

    // Unmatched path produces empty output and exit 0.
    let none = ok(f.sor.run(["log", "missing.txt"]));
    assert!(none.stdout.is_empty());

    // `ord who -r @~2 -n 1 dir/b.txt` starts at V3 and stops after 1 match.
    let who_v3 = rows_without_ids(&f, &ok(f.sor.run(["who", "-r", "@~2", "dir/b.txt"])));
    assert_eq!(who_v3.len(), 2);
    assert!(who_v3[0].starts_with("V3 changed "));
    assert!(who_v3[1].starts_with("V2 added "));

    let who_v3_one = rows_without_ids(
        &f,
        &ok(f.sor.run(["who", "-r", "@~2", "-n", "1", "dir/b.txt"])),
    );
    assert_eq!(who_v3_one, who_v3[..1]);

    let who_zero = ok(f.sor.run(["who", "-n", "0", "dir/b.txt"]));
    assert!(who_zero.stdout.is_empty());

    // Neither `ord log` nor `ord who` wrote anything to `.sor`.
    assert_eq!(listing(&f.sor.work().join(".sor")), before);
}

#[test]
fn log_and_who_reject_conflicting_or_missing_arguments() {
    let f = files();
    for args in [
        &["log", "--ops", "-r", "@"][..],
        &["log", "--ops", "--all"],
        &["log", "--ops", "--no-graph"],
        &["log", "--ops", "--grep", "fix"],
        &["log", "--ops", "--author", "you"],
        &["log", "--ops", "a.txt"],
        &["who", "-r", "@"],
        &["who", "-n", "5"],
        &["who", "-r", "@", "-n", "5"],
    ] {
        let out = f.sor.run(args);
        assert_eq!(out.status.code(), Some(2), "ord {args:?}");
        assert!(!out.stderr.is_empty(), "ord {args:?}");
    }
}

#[test]
fn log_dag_graph_all_ranges_filters_and_invalid_revsets() {
    let mut b = Built::new("dag-log", Profile::Default, true);
    let blob = |s: &[u8]| ObjectId::of_encoded(ALG, s);
    let f_a = blob(b"a");
    let f_b = blob(b"b");
    let t_empty = b.tree(&[]);
    let t_a = b.tree(&[(b"a.txt", EntryKind::File, &f_a)]);
    let t_b = b.tree(&[(b"b.txt", EntryKind::File, &f_b)]);
    let t_ab = b.tree(&[
        (b"a.txt", EntryKind::File, &f_a),
        (b"b.txt", EntryKind::File, &f_b),
    ]);

    let make_change =
        |b: &Built, parents: Vec<ObjectId>, tree: &ObjectId, desc: &[u8], time: u64| {
            let change = Change {
                id: ChangeId::random().unwrap(),
                parents,
                predecessors: vec![],
                tree: tree.clone(),
                description: desc.to_vec(),
                time,
            };
            b.repo.store().put(&change.encode().unwrap()).unwrap()
        };

    // Build a DAG with a merge (2 parents) and a parallel branch:
    //   r0 (you, T0)
    //   ├─ m1 (you, T0+1000, a.txt, "main base")      <- branch: main
    //   ├─ f1 (agent, T0+2000, b.txt, "fix feature")
    //   │   └─ merge (you, T0+3000, parents=[m1, f1], "merge fix") <- @
    //   └─ s1 (other device, T0+2500, "side work")    <- branch: side\x1b[31m
    let r0 = make_change(&b, vec![], &t_empty, b"root", T0);
    b.record(By::You, op_type::INIT, &r0, std::slice::from_ref(&r0), None);

    let m1 = make_change(&b, vec![r0.clone()], &t_a, b"main base", T0 + 1000);
    b.record(
        By::You,
        op_type::SNAPSHOT,
        &m1,
        std::slice::from_ref(&m1),
        None,
    );

    let run = b.agent([0xc3; 16], b"local:fixer");
    b.record(run, op_type::RUN_START, &m1, &[], None);
    let f1 = make_change(&b, vec![r0.clone()], &t_b, b"fix feature", T0 + 2000);
    b.record(run, op_type::SNAPSHOT, &f1, std::slice::from_ref(&f1), None);
    b.record(run, op_type::RUN_END, &f1, &[], None);

    let s1 = make_change(&b, vec![r0.clone()], &t_empty, b"side work", T0 + 2500);
    b.record(
        By::Other,
        op_type::SNAPSHOT,
        &s1,
        std::slice::from_ref(&s1),
        None,
    );

    let merge = make_change(
        &b,
        vec![m1.clone(), f1.clone()],
        &t_ab,
        b"merge fix",
        T0 + 3000,
    );
    let v = View::new(
        merge.clone(),
        vec![
            (b"main".to_vec(), m1.clone()),
            (b"side\x1b[31m".to_vec(), s1.clone()),
        ],
    )
    .unwrap();
    b.record_view(
        By::You,
        op_type::SNAPSHOT,
        &v,
        std::slice::from_ref(&merge),
        None,
    );

    let sor = b.finish();
    let before = listing(&sor.work().join(".sor"));

    // 1. Default `ord log` walks all parents of `@` (including non-first merge parent `f1`)
    //    and renders an ASCII DAG graph with `@`, `|\`, `|/`, and `[main]`.
    let default_text = text(&ok(sor.run(["log"])));
    assert!(default_text.contains("@ "), "{default_text}");
    assert!(default_text.contains("|\\"), "{default_text}");
    assert!(default_text.contains("|/"), "{default_text}");
    assert!(default_text.contains(" [main]"), "{default_text}");
    assert!(default_text.contains("  merge fix"), "{default_text}");
    assert!(default_text.contains("  fix feature"), "{default_text}");
    assert!(default_text.contains("  main base"), "{default_text}");
    assert!(default_text.contains("  root"), "{default_text}");
    assert!(!default_text.contains("  side work"), "{default_text}");

    // 2. `ord log --all` and `ord log -r "all()"` produce identical output including escaped branch labels.
    let all_flag = text(&ok(sor.run(["log", "--all"])));
    let all_revset = text(&ok(sor.run(["log", "-r", "all()"])));
    assert_eq!(all_flag, all_revset);
    assert!(all_flag.contains("  side work"), "{all_flag}");
    assert!(all_flag.contains(" [side\\x1b[31m]"), "{all_flag}");
    assert!(!all_flag.contains('\x1b'), "{all_flag}");

    // 3. `ord log -r main..@` lists revisions reachable from `@` and not `main` (merge and non-first parent f1).
    let range_rows = lines(&ok(sor.run(["log", "--no-graph", "-r", "main..@"])));
    assert_eq!(range_rows.len(), 2, "{range_rows:?}");
    assert!(range_rows[0].starts_with("@ ") && range_rows[0].ends_with("  merge fix"));
    assert!(range_rows[1].starts_with("  ") && range_rows[1].ends_with("  fix feature"));

    // 4. `--grep`, `--author`, and revset equivalents compose with `-r`, `-n`, and `[PATH]...`.
    let grep_and_author = lines(&ok(sor.run([
        "log",
        "--no-graph",
        "-r",
        "main..@",
        "--grep",
        "fix",
        "--author",
        "agent",
    ])));
    let revset_equiv = lines(&ok(sor.run([
        "log",
        "--no-graph",
        "-r",
        "main..@ & description(fix) & author(agent)",
    ])));
    assert_eq!(grep_and_author, revset_equiv);
    assert_eq!(grep_and_author.len(), 1, "{grep_and_author:?}");
    assert!(grep_and_author[0].ends_with("  fix feature"));

    // `--author` matches `other device` and `-n` caps results.
    let other_rows = lines(&ok(sor.run([
        "log",
        "--all",
        "--no-graph",
        "--author",
        "other device",
    ])));
    assert_eq!(other_rows.len(), 1, "{other_rows:?}");
    assert!(other_rows[0].ends_with("  side work"));

    // Path filtering composes with `--grep` and `-n`.
    let path_and_grep = lines(&ok(sor.run([
        "log",
        "--no-graph",
        "--grep",
        "fix",
        "b.txt",
    ])));
    assert_eq!(path_and_grep.len(), 1, "{path_and_grep:?}");
    assert!(path_and_grep[0].ends_with("  fix feature"));

    let capped = lines(&ok(sor.run([
        "log",
        "--no-graph",
        "-r",
        "main..@",
        "-n",
        "1",
    ])));
    assert_eq!(capped.len(), 1, "{capped:?}");
    assert!(capped[0].ends_with("  merge fix"));

    // 5. Invalid revset syntax returns exit status 1 with a clear error message.
    let invalid = sor.run(["log", "-r", "main..@ & ("]);
    assert_eq!(invalid.status.code(), Some(1));
    assert!(
        String::from_utf8_lossy(&invalid.stderr).contains("invalid revset"),
        "{}",
        String::from_utf8_lossy(&invalid.stderr)
    );

    // Read-only guarantee: `.sor` is completely untouched.
    assert_eq!(listing(&sor.work().join(".sor")), before);
}
