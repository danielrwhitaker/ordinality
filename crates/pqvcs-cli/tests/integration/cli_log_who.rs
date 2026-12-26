//! `ord log` and `ord who` (Requirements 15.1 to 15.5), run as the binary
//! over repositories built through the library: `ord init` and the writing
//! commands are other tasks, so each test records its Operations with
//! `ops::record`, signed by a Device_Key kept in the test's `PQVCS_KEY_DIR`.

use std::path::{Path, PathBuf};
use std::process::Output;

use pqvcs_cli::keys::Signer;
use pqvcs_cli::ops::OpIndex;
use pqvcs_cli::repo::{LockMode, Repo, LOCK_WAIT_ENV};
use pqvcs_kernel::crypto::{default_composite_algorithm, Profile};
use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::hash::{HashAlgorithm, ObjectId};
use pqvcs_kernel::history::{Change, ChangeId, EntryKind, View};
use pqvcs_kernel::log::MAX_OP_RECORD;
use pqvcs_kernel::object::Blob;
use pqvcs_kernel::record::op_type;
use pqvcs_kernel::store::ObjectStore;

use pqvcs_cli_test_support::fixture::{Built, By};
use pqvcs_cli_test_support::{
    ok_output as ok, set_case_insensitive, stderr, stdout as text, OrdHarness,
};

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

fn hex12(id: &ObjectId) -> String {
    hex::encode(id.digest())[..12].to_owned()
}

fn change8(id: ChangeId) -> String {
    id.render()[..8].to_owned()
}

fn key12(signer: &Signer) -> String {
    hex::encode(signer.key().key_id().as_bytes())[..12].to_owned()
}

fn exec<I, S>(ord: &OrdHarness, args: I) -> Output
where
    I: IntoIterator<Item = S>,
    S: AsRef<std::ffi::OsStr>,
{
    ord.run_in_process(args)
}

fn lines(out: &Output) -> Vec<String> {
    text(out).lines().map(str::to_owned).collect()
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
    ord: OrdHarness,
    you_key: String,
    other_key: String,
    changes: Vec<(ChangeId, ObjectId)>,
    ops: Vec<ObjectId>,
}

const T0: u64 = 1_000_000_000_000; // 2001-09-09T01:46:40Z
const HOSTILE: &[u8] = b"edit\x1b[2J\n\\x41 \xff\xc3\xa9\xe2\x80\xae\x00";
const HOSTILE_SHOWN: &str = "edit\\x1b[2J\\x0a\\\\x41 \\xff\u{e9}\\xe2\\x80\\xae\\x00";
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
        ord: b.finish(),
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
    let out = ok(exec(&h.ord, ["log"]));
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
            "a",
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
    let flat_rows = lines(&ok(exec(&h.ord, ["log", "--no-graph"])));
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
    let all = lines(&ok(exec(&h.ord, ["log"])));
    assert_eq!(all.len(), 5);
    for n in 0..=7usize {
        let shown = lines(&ok(exec(&h.ord, ["log", "-n", &n.to_string()])));
        assert_eq!(shown, all[..n.min(5)], "-n {n}");
    }
    let out = exec(&h.ord, ["log", "-n", "many"]);
    assert_eq!(out.status.code(), Some(2));
}

#[test]
fn log_ops_lists_operations_newest_first() {
    let h = history();
    let out = ok(exec(&h.ord, ["log", "--ops"]));
    let rows = lines(&out);
    assert_eq!(rows.len(), 9);
    let you = format!("you {}", h.you_key);
    let other = format!("other device {}", h.other_key);
    let agent_a = format!("agent a1a1a1a1 {WORKLOAD_SHOWN}");
    let agent_b = "agent b2b2b2b2 local:other".to_owned();
    let expected = [
        ("rescue", &you, true),
        ("run closed", &you, true),
        ("run start", &agent_b, false),
        ("run end", &agent_a, false),
        ("snapshot", &agent_a, true),
        ("run start", &agent_a, false),
        ("snapshot", &other, true),
        ("save", &you, true),
        ("init", &you, true),
    ];
    for ((row, op), (type_name, signer, has_created)) in rows.iter().zip(&h.ops).zip(expected) {
        let f = fields(row);
        if has_created {
            assert_eq!(f.len(), 5, "{row}");
            assert!(f[4].contains("(0 files)"), "{row}");
        } else {
            assert_eq!(f.len(), 4, "{row}");
        }
        assert_eq!(f[0], hex12(op), "{row}");
        assert!(looks_like_time(f[1]), "{row}");
        assert_eq!(f[2], type_name, "{row}");
        assert_eq!(f[3], signer.as_str(), "{row}");
    }
    let one = lines(&ok(exec(&h.ord, ["log", "--ops", "-n", "2"])));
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
    let ord = b.finish();

    let rows = lines(&ok(exec(&ord, ["log", "--ops"])));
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
fn every_listing_is_safe_utf8() {
    let h = history();
    for args in [&["log"][..], &["log", "--ops"]] {
        let out = ok(exec(&h.ord, args));
        let rendered = String::from_utf8(out.stdout).expect("valid UTF-8");
        assert!(
            rendered.chars().all(|ch| {
                ch == '\n'
                    || !matches!(
                        ch,
                        '\u{0000}'..='\u{001f}'
                            | '\u{007f}'..='\u{009f}'
                            | '\u{061c}'
                            | '\u{200e}'
                            | '\u{200f}'
                            | '\u{2028}'..='\u{202e}'
                            | '\u{2066}'..='\u{2069}'
                    )
            }),
            "ord {args:?}: {rendered:?}"
        );
    }
    // The hostile description and workload are shown as `escape` shows them.
    let shown = text(&ok(exec(&h.ord, ["log"])));
    assert!(shown.contains(HOSTILE_SHOWN));
    assert!(shown.contains(WORKLOAD_SHOWN));
}

#[test]
fn log_and_who_read_without_writing() {
    let h = history();
    // Untracked work that a Snapshot would record.
    std::fs::write(h.ord.work().join("new.txt"), b"not yet snapshotted").unwrap();
    let before = listing(&h.ord.work().join(".ord"));
    for args in [
        &["log"][..],
        &["log", "--ops"],
        &["who"],
        &["who", "new.txt"],
    ] {
        ok(exec(&h.ord, args));
    }
    assert_eq!(listing(&h.ord.work().join(".ord")), before);
}

#[test]
fn log_runs_from_a_subdirectory() {
    let h = history();
    let sub = h.ord.work().join("a").join("b");
    std::fs::create_dir_all(&sub).unwrap();
    let from_sub = ok(h.ord.command_in(&sub, ["log"]).output().unwrap());
    assert_eq!(text(&from_sub), text(&ok(exec(&h.ord, ["log"]))));
}

#[test]
fn an_empty_operation_log_lists_nothing() {
    let b = Built::new("empty-log", Profile::Default, true);
    let ord = b.finish();
    for args in [&["log"][..], &["log", "--ops"]] {
        let out = ok(exec(&ord, args));
        assert!(out.stdout.is_empty(), "ord {args:?}");
    }
}

#[test]
fn readers_share_the_lock_and_a_writer_excludes_them() {
    let h = history();
    let work = h.ord.work();
    {
        // Another reader holds the shared lock: log, log --ops and who go on.
        let _reader = Repo::open(&work, LockMode::Read).unwrap();
        for args in [&["log"][..], &["log", "--ops"], &["who"]] {
            ok(exec(&h.ord, args));
        }
    }
    let _writer = Repo::open(&work, LockMode::Write).unwrap();
    for args in [&["log"][..], &["log", "--ops"], &["who"], &["who", "a"]] {
        let out = h
            .ord
            .command(args)
            .env(LOCK_WAIT_ENV, "0")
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
    let ord = b.finish();
    let out = ok(exec(&ord, ["who"]));
    let alg = String::from_utf8_lossy(default_composite_algorithm().id()).into_owned();
    assert_eq!(
        lines(&out),
        [
            format!("Key_ID:    {key_id}"),
            "Profile:   default".to_owned(),
            format!("Algorithm: {alg}"),
            format!("Key store: {}", ord.key_dir().display()),
        ]
    );
    assert_eq!(key_id.len(), 96);
}

#[test]
fn who_shows_the_run_inside_an_agent_run() {
    let b = Built::new("who-run", Profile::Default, true);
    let ord = b.finish();
    let run = "0123456789abcdef0123456789ABCDEF";
    let out = ok(ord
        .command(["who"])
        .env("ORD_AGENT_RUN", run)
        .output()
        .unwrap());
    let rows = lines(&out);
    assert_eq!(rows.len(), 5);
    assert_eq!(rows[4], format!("Run_ID:    {}", run.to_ascii_lowercase()));
    // A value that is not a Run_ID is not shown, and does not fail `who`.
    for bad in ["nothex", "\u{1b}[31m", "0123456789abcdef"] {
        let out = ok(ord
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
        let ord = b.finish();
        let out = ok(exec(&ord, ["who"]));
        let rows = lines(&out);
        assert!(rows[0].starts_with("Key_ID:    none yet"), "{rows:?}");
        assert_eq!(rows[1], name);
        assert_eq!(rows[2], format!("Algorithm: {alg}"));
        ok(exec(&ord, ["log"]));
        assert_eq!(std::fs::read_dir(ord.key_dir()).unwrap().count(), 0);
    }
}

#[test]
fn log_shows_every_signer_as_another_device_without_a_device_key() {
    let mut b = Built::new("log-nokey", Profile::Default, false);
    let empty = b.tree(&[]);
    let r0 = b.change(ChangeId::random().unwrap(), None, &empty, b"", T0);
    b.record(By::You, op_type::INIT, &r0, std::slice::from_ref(&r0), None);
    let key = key12(&b.you);
    let ord = b.finish();
    let rows = lines(&ok(exec(&ord, ["log"])));
    assert!(rows[0].contains(&format!("other device {key}")), "{rows:?}");
    assert_eq!(std::fs::read_dir(ord.key_dir()).unwrap().count(), 0);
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
    ord: OrdHarness,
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
        ord: b.finish(),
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

    let a = rows_without_ids(&f, &ok(exec(&f.ord, ["who", "a.txt"])));
    assert_eq!(
        a,
        [
            format!("V4 changed {you}  {HOSTILE_SHOWN}"),
            format!("V1 added {you}  step"),
        ]
    );

    let b = rows_without_ids(&f, &ok(exec(&f.ord, ["who", "dir/b.txt"])));
    assert_eq!(
        b,
        [
            format!("V5 deleted {you}  step"),
            format!("V3 changed {agent}  step"),
            format!("V2 added {other}  step"),
        ]
    );

    // A directory changes when anything below it does.
    let dir = rows_without_ids(&f, &ok(exec(&f.ord, ["who", "dir"])));
    assert_eq!(dir, b);

    // The root changes with every Revision.
    let root = rows_without_ids(&f, &ok(exec(&f.ord, ["who", "."])));
    assert_eq!(root.len(), 6);
    assert!(root[0].starts_with("V5 "));
    assert!(root[5].starts_with("V0 added "));

    // A path that was never there, below a file, or below nothing.
    for path in ["nothing", "a.txt/below", "dir/nested/deeper"] {
        let out = ok(exec(&f.ord, ["who", path]));
        assert_eq!(text(&out), format!("no revision changed {path}\n"));
    }
}

#[test]
fn who_path_is_read_from_the_current_directory() {
    let f = files();
    let dir = f.ord.work().join("dir");
    std::fs::create_dir_all(&dir).unwrap();
    let from_root = text(&ok(exec(&f.ord, ["who", "dir/b.txt"])));
    let from_dir = |arg: &str| text(&ok(f.ord.command_in(&dir, ["who", arg]).output().unwrap()));
    assert_eq!(from_dir("b.txt"), from_root);
    assert_eq!(from_dir("./b.txt"), from_root);
    assert_eq!(from_dir("../dir/b.txt"), from_root);
    assert_eq!(
        text(&ok(f
            .ord
            .command_in(&dir, ["who", "../a.txt"])
            .output()
            .unwrap())),
        text(&ok(exec(&f.ord, ["who", "a.txt"])))
    );
    // `who` with no argument from a subdirectory is still the device key.
    ok(f.ord.command_in(&dir, ["who"]).output().unwrap());
}

#[test]
fn who_path_shows_hostile_names_escaped() {
    let f = files();
    // A Tree entry whose name holds an escape sequence is found by that name.
    let evil = String::from_utf8_lossy(EVIL).into_owned();
    let out = ok(exec(&f.ord, ["who", &format!("dir/{evil}")]));
    assert_eq!(lines(&out).len(), 3, "added, changed, deleted");
    // A name no Revision has is shown as `escape` shows it.
    for (name, shown) in [
        ("ghost\u{1b}[31m", "ghost\\x1b[31m"),
        ("caf\u{e9}", "caf\u{e9}"),
        ("spoof\u{202e}txt", "spoof\\xe2\\x80\\xaetxt"),
    ] {
        let out = ok(exec(&f.ord, ["who", name]));
        assert_eq!(text(&out), format!("no revision changed {shown}\n"));
    }
}
#[test]
fn who_rejects_paths_outside_the_repository() {
    let f = files();
    for path in ["..", "../x", "dir/../../x"] {
        let out = exec(&f.ord, ["who", path]);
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
    let ord = b.finish();

    for path in ["notes.txt", "other", "."] {
        let out = exec(&ord, ["who", path]);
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
    ok(exec(&ord, ["log"]));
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
    let ord = b.finish();
    let rows = lines(&ok(exec(&ord, ["who", "dir/b.txt"])));
    assert_eq!(rows.len(), 2, "{rows:?}");
    assert!(rows[0].starts_with("deleted "));
    assert!(rows[1].starts_with("added "));
}

#[test]
fn a_missing_operation_log_is_an_error_not_an_empty_listing() {
    let b = Built::new("no-oplog", Profile::Default, true);
    let ord = b.finish();
    let oplog = ord.work().join(".ord").join("oplog");
    std::fs::remove_file(&oplog).unwrap();
    for args in [&["log"][..], &["log", "--ops"], &["who", "a"]] {
        let out = exec(&ord, args);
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
fn reader_outputs(ord: &OrdHarness) -> Vec<String> {
    READERS
        .iter()
        .map(|args| text(&ok(exec(ord, *args))))
        .collect()
}

#[test]
fn log_and_who_work_on_a_read_only_repository() {
    let h = history();
    let ord_dir = h.ord.work().join(".ord");
    let expected = reader_outputs(&h.ord);
    let before = listing(&ord_dir);
    let oplog = std::fs::read(ord_dir.join("oplog")).unwrap();
    {
        let _read_only = ReadOnlyTree::new(&ord_dir);
        for (args, want) in READERS.iter().zip(&expected) {
            let out = ok(exec(&h.ord, *args));
            assert_eq!(&text(&out), want, "ord {args:?}");
            assert!(out.stderr.is_empty(), "ord {args:?}");
        }
    }
    assert_eq!(listing(&ord_dir), before);
    assert_eq!(std::fs::read(ord_dir.join("oplog")).unwrap(), oplog);
}

#[test]
fn a_torn_tail_is_not_shown_and_is_left_for_the_next_writer() {
    let h = history();
    let ord_dir = h.ord.work().join(".ord");
    let oplog = ord_dir.join("oplog");
    let expected = reader_outputs(&h.ord);
    // The start of a frame whose write never finished.
    let mut torn = std::fs::read(&oplog).unwrap();
    let start: Vec<u8> = torn.iter().take(40).copied().collect();
    torn.extend_from_slice(&start);
    std::fs::write(&oplog, &torn).unwrap();
    let before = listing(&ord_dir);
    let check = || {
        for (args, want) in READERS.iter().zip(&expected) {
            let out = ok(exec(&h.ord, *args));
            assert_eq!(&text(&out), want, "ord {args:?}");
            let stderr = String::from_utf8_lossy(&out.stderr);
            let warned = stderr.contains("warning: the operation log ends in 40 bytes");
            // `who` without a path shows the key and replays nothing.
            assert_eq!(warned, *args != ["who"], "ord {args:?}: {stderr}");
        }
        assert_eq!(std::fs::read(&oplog).unwrap(), torn);
        assert_eq!(listing(&ord_dir), before, "no sidecar, nothing truncated");
    };
    check();
    {
        let _read_only = ReadOnlyTree::new(&ord_dir);
        check();
    }
    // A writer, under the exclusive lock, recovers the tail.
    {
        let repo = Repo::open(&h.ord.work(), LockMode::Write).unwrap();
        let (_, report) = OpIndex::open(&repo).unwrap();
        assert_eq!(report.discarded_tail_bytes, 40);
        assert!(report.sidecar.is_some());
    }
    let out = ok(exec(&h.ord, ["log", "--ops"]));
    assert_eq!(text(&out), expected[1]);
    assert!(out.stderr.is_empty());
}

#[test]
fn a_tail_longer_than_one_frame_fails_and_changes_nothing() {
    let h = history();
    let oplog = h.ord.work().join(".ord").join("oplog");
    let mut bytes = std::fs::read(&oplog).unwrap();
    bytes.resize(bytes.len() + MAX_OP_RECORD + 9, 0);
    std::fs::write(&oplog, &bytes).unwrap();
    let before = listing(&h.ord.work().join(".ord"));
    for args in [&["log"][..], &["log", "--ops"], &["who", "a"]] {
        let out = exec(&h.ord, args);
        assert_eq!(out.status.code(), Some(1), "ord {args:?}");
        assert!(out.stdout.is_empty(), "ord {args:?}");
        assert!(!out.stderr.is_empty(), "ord {args:?}");
    }
    assert_eq!(std::fs::read(&oplog).unwrap(), bytes);
    assert_eq!(listing(&h.ord.work().join(".ord")), before);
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
    let ord = b.finish();

    let topic_rows = lines(&ok(exec(&ord, ["log", "-r", "topic"])));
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

    let limited = lines(&ok(exec(&ord, ["log", "-r", "topic", "-n", "2"])));
    assert_eq!(limited, topic_rows[..2]);

    let offset = lines(&ok(exec(&ord, ["log", "-r", "topic~1"])));
    assert_eq!(offset, topic_rows[1..]);

    let parked = lines(&ok(exec(&ord, ["log", "-r", "parked:HEAD:1"])));
    assert_eq!(parked, topic_rows[1..]);

    // `@` appears only on view.working_copy.
    let at_rows = lines(&ok(exec(&ord, ["log", "-r", "@"])));
    assert_eq!(at_rows.len(), 3);
    assert!(at_rows[0].starts_with("@ ") && at_rows[0].ends_with("  wc"));
    assert!(
        at_rows[1].starts_with("o ")
            && at_rows[1].contains(" [main]")
            && at_rows[1].ends_with("  m1")
    );
    assert!(at_rows[2].starts_with("o ") && at_rows[2].ends_with("  r0"));

    // `--no-graph` omits graph glyphs and branch badges.
    let flat_topic = lines(&ok(exec(&ord, ["log", "--no-graph", "-r", "topic"])));
    assert_eq!(flat_topic.len(), 3);
    assert!(flat_topic[0].starts_with("  ") && flat_topic[0].ends_with("  t2"));
    assert!(flat_topic[1].starts_with("  ") && flat_topic[1].ends_with("  t1"));
    assert!(flat_topic[2].starts_with("  ") && flat_topic[2].ends_with("  r0"));

    // Invalid revision fails with exit status 1.
    let bad = exec(&ord, ["log", "-r", "topic~5"]);
    assert_eq!(bad.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&bad.stderr).contains("topic~5"));
}

#[test]
fn log_path_filters_and_who_revision_and_count() {
    let f = files();
    let before = listing(&f.ord.work().join(".ord"));

    // `ord log a.txt` lists only V4 and V1 (neither is V5 = @, so neither has '@').
    let a_rows = lines(&ok(exec(&f.ord, ["log", "a.txt"])));
    assert_eq!(a_rows.len(), 2, "{a_rows:?}");
    assert!(a_rows[0].starts_with("o "), "{a_rows:?}");
    assert!(!a_rows[0].starts_with("@ "), "{a_rows:?}");
    assert!(a_rows[0].contains(&hex12(&f.revisions[4])));
    assert!(a_rows[1].contains(&hex12(&f.revisions[1])));

    // `ord log dir` lists V5 (@), V3 (agent: a), V2 (o).
    let dir_rows = lines(&ok(exec(&f.ord, ["log", "dir"])));
    assert_eq!(dir_rows.len(), 3, "{dir_rows:?}");
    assert!(dir_rows[0].starts_with("@ ") && dir_rows[0].contains(&hex12(&f.revisions[5])));
    assert!(dir_rows[1].starts_with("a ") && dir_rows[1].contains(&hex12(&f.revisions[3])));
    assert!(dir_rows[2].starts_with("o ") && dir_rows[2].contains(&hex12(&f.revisions[2])));

    // Multiple paths match the union: V5, V4, V3, V2, V1.
    let both = lines(&ok(exec(&f.ord, ["log", "a.txt", "dir/b.txt"])));
    assert_eq!(both.len(), 5, "{both:?}");
    assert!(both[0].starts_with("@ ") && both[0].contains(&hex12(&f.revisions[5])));
    assert!(both[1].contains(&hex12(&f.revisions[4])));
    assert!(both[2].contains(&hex12(&f.revisions[3])));
    assert!(both[3].contains(&hex12(&f.revisions[2])));
    assert!(both[4].contains(&hex12(&f.revisions[1])));

    // `-r @~2` starts at V3 (agent: a), so `dir/b.txt` matches V3 and V2 only; `-n 1` caps to V3.
    let from_v3 = lines(&ok(exec(&f.ord, ["log", "-r", "@~2", "dir/b.txt"])));
    assert_eq!(from_v3.len(), 2, "{from_v3:?}");
    assert!(from_v3[0].starts_with("a ") && from_v3[0].contains(&hex12(&f.revisions[3])));
    assert!(from_v3[1].starts_with("o ") && from_v3[1].contains(&hex12(&f.revisions[2])));

    let from_v3_one = lines(&ok(exec(
        &f.ord,
        ["log", "-r", "@~2", "-n", "1", "dir/b.txt"],
    )));
    assert_eq!(from_v3_one, from_v3[..1]);

    // Unmatched path produces empty output and exit 0.
    let none = ok(exec(&f.ord, ["log", "missing.txt"]));
    assert!(none.stdout.is_empty());

    // `ord who -r @~2 -n 1 dir/b.txt` starts at V3 and stops after 1 match.
    let who_v3 = rows_without_ids(&f, &ok(exec(&f.ord, ["who", "-r", "@~2", "dir/b.txt"])));
    assert_eq!(who_v3.len(), 2);
    assert!(who_v3[0].starts_with("V3 changed "));
    assert!(who_v3[1].starts_with("V2 added "));

    let who_v3_one = rows_without_ids(
        &f,
        &ok(f
            .ord
            .run_in_process(["who", "-r", "@~2", "-n", "1", "dir/b.txt"])),
    );
    assert_eq!(who_v3_one, who_v3[..1]);

    let who_zero = ok(exec(&f.ord, ["who", "-n", "0", "dir/b.txt"]));
    assert!(who_zero.stdout.is_empty());

    // Neither `ord log` nor `ord who` wrote anything to `.ord`.
    assert_eq!(listing(&f.ord.work().join(".ord")), before);
}

#[test]
fn log_and_who_reject_conflicting_or_missing_arguments() {
    let f = files();
    for args in [
        &["log", "--ops", "-r", "@"][..],
        &["log", "--ops", "--all"],
        &["log", "--ops", "--no-graph"],
        &["log", "--ops", "--graph-style", "unicode"],
        &["log", "--ops", "--format", "dot"],
        &["log", "--ops", "--format", "mermaid"],
        &["log", "--ops", "--format", "html"],
        &["log", "--ops", "--grep", "fix"],
        &["log", "--ops", "--stat"],
        &["log", "--ops", "--name-status"],
        &["log", "--ops", "a.txt"],
        &["who", "-r", "@"],
        &["who", "-n", "5"],
        &["who", "-r", "@", "-n", "5"],
    ] {
        let out = exec(&f.ord, args);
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

    let ord = b.finish();
    let before = listing(&ord.work().join(".ord"));

    // 1. Default `ord log` walks all parents of `@` (including non-first merge parent `f1`)
    //    and renders an ASCII DAG graph with `@`, `|\`, `|/`, and `[main]`.
    let default_text = text(&ok(exec(&ord, ["log"])));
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
    let all_flag = text(&ok(exec(&ord, ["log", "--all"])));
    let all_revset = text(&ok(exec(&ord, ["log", "-r", "all()"])));
    assert_eq!(all_flag, all_revset);
    assert!(all_flag.contains("  side work"), "{all_flag}");
    assert!(all_flag.contains(" [side\\x1b[31m]"), "{all_flag}");
    assert!(!all_flag.contains('\x1b'), "{all_flag}");

    // 3. `ord log -r main..@` lists revisions reachable from `@` and not `main` (merge and non-first parent f1).
    let range_rows = lines(&ok(exec(&ord, ["log", "--no-graph", "-r", "main..@"])));
    assert_eq!(range_rows.len(), 2, "{range_rows:?}");
    assert!(range_rows[0].starts_with("@ ") && range_rows[0].ends_with("  merge fix"));
    assert!(range_rows[1].starts_with("  ") && range_rows[1].ends_with("  fix feature"));

    // 4. `--grep`, `--author`, and revset equivalents compose with `-r`, `-n`, and `[PATH]...`.
    let grep_and_author = lines(&ok(exec(
        &ord,
        [
            "log",
            "--no-graph",
            "-r",
            "main..@",
            "--grep",
            "fix",
            "--author",
            "agent",
        ],
    )));
    let revset_equiv = lines(&ok(exec(
        &ord,
        [
            "log",
            "--no-graph",
            "-r",
            "main..@ & description(fix) & author(agent)",
        ],
    )));
    assert_eq!(grep_and_author, revset_equiv);
    assert_eq!(grep_and_author.len(), 1, "{grep_and_author:?}");
    assert!(grep_and_author[0].ends_with("  fix feature"));

    // `--author` matches `other device` and `-n` caps results.
    let other_rows = lines(&ok(exec(
        &ord,
        ["log", "--all", "--no-graph", "--author", "other device"],
    )));
    assert_eq!(other_rows.len(), 1, "{other_rows:?}");
    assert!(other_rows[0].ends_with("  side work"));

    // Path filtering composes with `--grep` and `-n`.
    let path_and_grep = lines(&ok(exec(
        &ord,
        ["log", "--no-graph", "--grep", "fix", "b.txt"],
    )));
    assert_eq!(path_and_grep.len(), 1, "{path_and_grep:?}");
    assert!(path_and_grep[0].ends_with("  fix feature"));

    let capped = lines(&ok(exec(
        &ord,
        ["log", "--no-graph", "-r", "main..@", "-n", "1"],
    )));
    assert_eq!(capped.len(), 1, "{capped:?}");
    assert!(capped[0].ends_with("  merge fix"));

    // 5. Invalid revset syntax returns exit status 1 with a clear error message.
    let invalid = exec(&ord, ["log", "-r", "main..@ & ("]);
    assert_eq!(invalid.status.code(), Some(1));
    assert!(
        String::from_utf8_lossy(&invalid.stderr).contains("invalid revset"),
        "{}",
        String::from_utf8_lossy(&invalid.stderr)
    );

    // Read-only guarantee: `.ord` is completely untouched.
    assert_eq!(listing(&ord.work().join(".ord")), before);
}

#[test]
fn log_rich_graph_styles_colors_conflicts_and_exports() {
    let mut b = Built::new("rich-log-exports", Profile::Default, true);
    let blob = |s: &[u8]| {
        b.put(&Blob {
            content: s.to_vec(),
        })
    };
    let f_a = blob(b"a");
    let f_conflict = blob(b"conflict-placeholder");
    let t_empty = b.tree(&[]);
    let t_a = b.tree(&[(b"a.txt", EntryKind::File, &f_a)]);
    let t_conflict = b.tree(&[(b"c.txt", EntryKind::Conflict, &f_conflict)]);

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

    // r0 (regular)
    // ├─ c1 (conflicted) <- branch: broken
    // ├─ a1 (agent)
    // └─ wc (working copy + conflicted, parents=[c1, a1]) <- branch: main
    let r0 = make_change(&b, vec![], &t_empty, b"root", T0);
    b.record(By::You, op_type::INIT, &r0, std::slice::from_ref(&r0), None);

    let c1 = make_change(
        &b,
        vec![r0.clone()],
        &t_conflict,
        b"conflict \"here\"",
        T0 + 1000,
    );
    b.record(
        By::You,
        op_type::SNAPSHOT,
        &c1,
        std::slice::from_ref(&c1),
        None,
    );

    let run = b.agent([0xd4; 16], b"local:agent");
    b.record(run, op_type::RUN_START, &c1, &[], None);
    let a1 = make_change(&b, vec![r0.clone()], &t_a, b"agent <edit> & fix", T0 + 2000);
    b.record(run, op_type::SNAPSHOT, &a1, std::slice::from_ref(&a1), None);
    b.record(run, op_type::RUN_END, &a1, &[], None);

    let wc = make_change(
        &b,
        vec![c1.clone(), a1.clone()],
        &t_conflict,
        b"wc \"merge\"\x1b[31m",
        T0 + 3000,
    );
    let v = View::new(
        wc.clone(),
        vec![
            (b"main".to_vec(), wc.clone()),
            (b"broken".to_vec(), c1.clone()),
        ],
    )
    .unwrap();
    b.record_view(
        By::You,
        op_type::SNAPSHOT,
        &v,
        std::slice::from_ref(&wc),
        None,
    );

    let ord = b.finish();
    let before = listing(&ord.work().join(".ord"));

    // 1. Default non-TTY and NO_COLOR=1 produce deterministic plain ASCII with zero ANSI bytes.
    let plain = text(&ok(exec(&ord, ["log", "--all"])));
    assert!(!plain.contains('\x1b'), "{plain}");
    assert!(
        plain.contains("@ ") && plain.contains("[conflict] [main]"),
        "{plain}"
    );
    assert!(
        plain.contains("a ") && plain.contains("agent <edit> & fix"),
        "{plain}"
    );
    assert!(
        plain.contains("! ") && plain.contains("[conflict] [broken]"),
        "{plain}"
    );
    assert!(plain.contains("o ") && plain.contains("root"), "{plain}");
    assert!(plain.contains("|\\"), "{plain}");
    assert!(plain.contains("|/"), "{plain}");

    let no_color = text(&ok(ord
        .command(["log", "--all"])
        .env("NO_COLOR", "1")
        .output()
        .unwrap()));
    assert_eq!(no_color, plain);
    assert!(!no_color.contains('\x1b'), "{no_color}");

    // 2. Explicit Unicode + no color renders Unicode box-drawing connectors and glyphs with zero ANSI.
    let unicode = text(&ok(exec(
        &ord,
        ["log", "--all", "--graph-style=unicode", "--color=never"],
    )));
    assert!(!unicode.contains('\x1b'), "{unicode}");
    assert!(unicode.contains("├─╮"), "{unicode}");
    assert!(unicode.contains("├─╯"), "{unicode}");
    assert!(unicode.contains("◆ "), "{unicode}");
    assert!(unicode.contains("× "), "{unicode}");
    assert!(unicode.contains("○ "), "{unicode}");

    // 3. Explicit `--color=always` emits ANSI escape sequences.
    let colored = text(&ok(exec(
        &ord,
        ["log", "--all", "--graph-style=unicode", "--color=always"],
    )));
    assert!(colored.contains("\x1b["), "{colored}");
    assert!(colored.contains("\x1b[0m"), "{colored}");

    // 4. `--format=dot` emits a valid DOT digraph with child->parent edges and escaped labels.
    let dot = text(&ok(exec(&ord, ["log", "--all", "--format=dot"])));
    assert!(
        dot.starts_with("digraph ord_log {\n  rankdir=TB;\n"),
        "{dot}"
    );
    assert!(dot.ends_with("}\n"), "{dot}");
    assert!(
        dot.contains(&format!("r_{} -> r_{};", hex12(&wc), hex12(&c1))),
        "{dot}"
    );
    assert!(
        dot.contains(&format!("r_{} -> r_{};", hex12(&wc), hex12(&a1))),
        "{dot}"
    );
    assert!(
        dot.contains(&format!("r_{} -> r_{};", hex12(&c1), hex12(&r0))),
        "{dot}"
    );
    assert!(
        dot.contains(&format!("r_{} -> r_{};", hex12(&a1), hex12(&r0))),
        "{dot}"
    );
    assert!(dot.contains("conflict \\\"here\\\""), "{dot}");
    assert!(dot.contains("wc \\\"merge\\\"\\\\x1b[31m"), "{dot}");
    assert!(dot.contains("[conflict] [main]"), "{dot}");
    assert!(dot.contains("shape=diamond"), "{dot}");
    assert!(dot.contains("shape=octagon"), "{dot}");
    assert!(!dot.contains('\x1b'), "{dot}");

    // 5. `--format=mermaid` emits a valid Mermaid flowchart with child->parent edges and escaped labels.
    let mermaid = text(&ok(exec(&ord, ["log", "--all", "--format=mermaid"])));
    assert!(mermaid.starts_with("flowchart TD\n"), "{mermaid}");
    assert!(
        mermaid.contains(&format!("r_{} --> r_{}", hex12(&wc), hex12(&c1))),
        "{mermaid}"
    );
    assert!(
        mermaid.contains(&format!("r_{} --> r_{}", hex12(&wc), hex12(&a1))),
        "{mermaid}"
    );
    assert!(
        mermaid.contains(&format!("r_{} --> r_{}", hex12(&c1), hex12(&r0))),
        "{mermaid}"
    );
    assert!(
        mermaid.contains(&format!("r_{} --> r_{}", hex12(&a1), hex12(&r0))),
        "{mermaid}"
    );
    assert!(mermaid.contains("conflict &quot;here&quot;"), "{mermaid}");
    assert!(
        mermaid.contains("agent &lt;edit&gt; &amp; fix"),
        "{mermaid}"
    );
    assert!(mermaid.contains("classDef workingCopy"), "{mermaid}");
    assert!(mermaid.contains("classDef conflicted"), "{mermaid}");
    assert!(mermaid.contains("classDef agent"), "{mermaid}");
    assert!(!mermaid.contains('\x1b'), "{mermaid}");

    // Read-only guarantee.
    assert_eq!(listing(&ord.work().join(".ord")), before);
}

#[test]
fn log_ops_enriches_save_merge_and_rebase_operations() {
    let mut b = Built::new("ops-details", Profile::Default, true);
    let blob = |s: &[u8]| {
        b.put(&Blob {
            content: s.to_vec(),
        })
    };
    let f1 = blob(b"one");
    let f2 = blob(b"two");
    let f3 = blob(b"three");
    let t_empty = b.tree(&[]);
    let t1 = b.tree(&[(b"a.txt", EntryKind::File, &f1)]);
    let t2 = b.tree(&[
        (b"a.txt", EntryKind::File, &f1),
        (b"b.txt", EntryKind::File, &f2),
    ]);
    let t3 = b.tree(&[
        (b"a.txt", EntryKind::File, &f1),
        (b"b.txt", EntryKind::File, &f2),
        (b"c.txt", EntryKind::File, &f3),
    ]);

    let r0_cid = ChangeId::random().unwrap();
    let r0 = b.change(r0_cid, None, &t_empty, b"", T0);
    b.record(By::You, op_type::INIT, &r0, std::slice::from_ref(&r0), None);

    // save: adds 1 file (a.txt) with hostile description
    let s1_cid = ChangeId::random().unwrap();
    let s1 = b.change(s1_cid, Some(&r0), &t1, b"save \x1b[31mone", T0 + 1000);
    let wc1 = b.change(ChangeId::random().unwrap(), Some(&s1), &t1, b"", T0 + 1000);
    b.record(
        By::You,
        op_type::SAVE,
        &wc1,
        &[s1.clone(), wc1.clone()],
        None,
    );

    // merge: adds 2 files relative to r0 (a.txt, b.txt)
    let m1_cid = ChangeId::random().unwrap();
    let m1 = b.put(&Change {
        id: m1_cid,
        parents: vec![r0.clone(), s1.clone()],
        predecessors: vec![],
        tree: t2.clone(),
        description: b"merge branch".to_vec(),
        time: T0 + 2000,
    });
    b.record(
        By::You,
        op_type::MERGE,
        &m1,
        std::slice::from_ref(&m1),
        None,
    );

    // rebase: adds 1 file (c.txt) relative to m1
    let rb_cid = ChangeId::random().unwrap();
    let rb = b.change(rb_cid, Some(&m1), &t3, b"rebased commit", T0 + 3000);
    b.record(
        By::You,
        op_type::REBASE,
        &rb,
        std::slice::from_ref(&rb),
        None,
    );

    let ord = b.finish();
    let out = text(&ok(exec(&ord, ["log", "--ops"])));
    assert!(!out.contains('\x1b'), "{out}");

    let save_row = out
        .lines()
        .find(|line| line.contains("  save "))
        .unwrap_or_else(|| panic!("missing save row: {out}"));
    assert!(save_row.contains(&change8(s1_cid)), "{save_row}");
    assert!(save_row.contains(&hex12(&s1)), "{save_row}");
    assert!(save_row.contains("(1 file)"), "{save_row}");
    assert!(save_row.contains("save \\x1b[31mone"), "{save_row}");

    let merge_row = out
        .lines()
        .find(|line| line.contains("  merge "))
        .unwrap_or_else(|| panic!("missing merge row: {out}"));
    assert!(merge_row.contains(&change8(m1_cid)), "{merge_row}");
    assert!(merge_row.contains(&hex12(&m1)), "{merge_row}");
    assert!(merge_row.contains("(2 files)"), "{merge_row}");
    assert!(merge_row.contains("merge branch"), "{merge_row}");

    let rebase_row = out
        .lines()
        .find(|line| line.contains("  rebase "))
        .unwrap_or_else(|| panic!("missing rebase row: {out}"));
    assert!(rebase_row.contains(&change8(rb_cid)), "{rebase_row}");
    assert!(rebase_row.contains(&hex12(&rb)), "{rebase_row}");
    assert!(rebase_row.contains("(1 file)"), "{rebase_row}");
    assert!(rebase_row.contains("rebased commit"), "{rebase_row}");
}

#[test]
fn log_stat_name_status_reverse_and_new_revsets_work_in_graph_and_no_graph() {
    let mut b = Built::new("log-stat-reverse", Profile::Default, true);
    let run1 = [0x11; 16];
    let agent1 = b.agent(run1, b"run1");

    let blob_a1 = pqvcs_kernel::chunk::store_file(
        b.repo.store(),
        ALG,
        b"line1\nline2\n",
        &pqvcs_kernel::chunk::ChunkerParams::default(),
    )
    .unwrap();
    let blob_a2 = pqvcs_kernel::chunk::store_file(
        b.repo.store(),
        ALG,
        b"line1\nline2-edited\nline3\n",
        &pqvcs_kernel::chunk::ChunkerParams::default(),
    )
    .unwrap();
    let blob_b1 = pqvcs_kernel::chunk::store_file(
        b.repo.store(),
        ALG,
        b"branch-b\n",
        &pqvcs_kernel::chunk::ChunkerParams::default(),
    )
    .unwrap();

    let t_root = b.tree(&[(b"a.txt", EntryKind::File, &blob_a1)]);
    let t_main = b.tree(&[(b"a.txt", EntryKind::File, &blob_a2)]);
    let t_feat = b.tree(&[
        (b"a.txt", EntryKind::File, &blob_a1),
        (b"b.txt", EntryKind::File, &blob_b1),
    ]);
    let t_merge = b.tree(&[
        (b"a.txt", EntryKind::File, &blob_a2),
        (b"b.txt", EntryKind::File, &blob_b1),
    ]);
    let t_del = b.tree(&[(b"b.txt", EntryKind::File, &blob_b1)]);

    let t0 = 1_796_083_200_000; // 2026-12-01T00:00:00Z
    let r0 = b.change(ChangeId([1; 16]), None, &t_root, b"root rev", t0);
    let m1 = b.change(
        ChangeId([2; 16]),
        Some(&r0),
        &t_main,
        b"main edit",
        t0 + 10_000,
    );
    let f1 = b.change(
        ChangeId([3; 16]),
        Some(&r0),
        &t_feat,
        b"agent feat",
        t0 + 20_000,
    );
    let merge_rev = b.put(&Change {
        id: ChangeId([4; 16]),
        parents: vec![m1.clone(), f1.clone()],
        predecessors: vec![],
        tree: t_merge,
        description: b"merge feat".to_vec(),
        time: t0 + 30_000,
    });
    let del_rev = b.change(
        ChangeId([5; 16]),
        Some(&merge_rev),
        &t_del,
        b"delete a",
        t0 + 40_000,
    );

    b.record(By::You, op_type::INIT, &r0, std::slice::from_ref(&r0), None);
    b.record(
        By::You,
        op_type::SNAPSHOT,
        &m1,
        std::slice::from_ref(&m1),
        None,
    );
    b.record(
        agent1,
        op_type::SNAPSHOT,
        &f1,
        std::slice::from_ref(&f1),
        None,
    );
    b.record(
        By::You,
        op_type::MERGE,
        &merge_rev,
        std::slice::from_ref(&merge_rev),
        None,
    );
    let final_view = View::new(del_rev.clone(), vec![(b"main".to_vec(), m1.clone())]).unwrap();
    b.record_view(
        By::You,
        op_type::SNAPSHOT,
        &final_view,
        std::slice::from_ref(&del_rev),
        None,
    );

    let ord = b.finish();
    let before = listing(&ord.work().join(".ord"));

    // 1. `--name-status` in `--no-graph` mode covers root (A), linear (M, D), and merge (A b.txt).
    let ns_no_graph = text(&ok(exec(&ord, ["log", "--no-graph", "--name-status"])));
    assert!(ns_no_graph.contains("  D a.txt\n"), "{ns_no_graph}");
    assert!(ns_no_graph.contains("  A b.txt\n"), "{ns_no_graph}");
    assert!(ns_no_graph.contains("  M a.txt\n"), "{ns_no_graph}");
    assert!(ns_no_graph.contains("  A a.txt\n"), "{ns_no_graph}");

    // 2. `--stat` in graph mode renders file statistics and summary line.
    let stat_graph = text(&ok(exec(&ord, ["log", "--stat"])));
    assert!(stat_graph.contains("1 file changed"), "{stat_graph}");
    assert!(stat_graph.contains("a.txt"), "{stat_graph}");
    assert!(stat_graph.contains("b.txt"), "{stat_graph}");

    // 3. `--reverse` prints oldest-first in both `--no-graph` and graph modes.
    let rev_no_graph = lines(&ok(exec(
        &ord,
        ["log", "--no-graph", "--reverse", "--name-status"],
    )));
    let first_rev_line = &rev_no_graph[0];
    assert!(
        first_rev_line.ends_with("  root rev"),
        "expected root rev first in --reverse, got: {rev_no_graph:?}"
    );
    let last_commit_line = rev_no_graph
        .iter()
        .rev()
        .find(|l| l.starts_with("@ "))
        .unwrap();
    assert!(
        last_commit_line.ends_with("  delete a"),
        "expected @ delete a last in --reverse, got: {rev_no_graph:?}"
    );

    let rev_graph = text(&ok(exec(&ord, ["log", "--reverse", "--name-status"])));
    let root_pos = rev_graph.find("root rev").unwrap();
    let merge_pos = rev_graph.find("merge feat").unwrap();
    let del_pos = rev_graph.find("delete a").unwrap();
    assert!(root_pos < merge_pos && merge_pos < del_pos, "{rev_graph}");

    // 4. New revset predicates work in `ord log -r`: `@-^2`, `merges()`, `agent(run1)`, `mine()`.
    let second_parent = lines(&ok(exec(&ord, ["log", "--no-graph", "-r", "@-^2"])));
    assert_eq!(second_parent.len(), 2, "{second_parent:?}");
    assert!(second_parent[0].ends_with("  agent feat"));
    assert!(second_parent[1].ends_with("  root rev"));

    let merges_only = lines(&ok(exec(&ord, ["log", "--no-graph", "-r", "merges()"])));
    assert_eq!(merges_only.len(), 1, "{merges_only:?}");
    assert!(merges_only[0].ends_with("  merge feat"));

    let agent_only = lines(&ok(exec(&ord, ["log", "--no-graph", "-r", "agent(run1)"])));
    assert_eq!(agent_only.len(), 1, "{agent_only:?}");
    assert!(agent_only[0].ends_with("  agent feat"));

    let mine_only = lines(&ok(exec(&ord, ["log", "--no-graph", "-r", "mine()"])));
    assert_eq!(mine_only.len(), 4, "{mine_only:?}");
    assert!(!mine_only.iter().any(|l| l.contains("agent feat")));

    // Read-only guarantee: `.ord` is completely untouched.
    assert_eq!(listing(&ord.work().join(".ord")), before);
}

#[test]
fn log_ops_filters_by_type_author_time_reverse_and_rejects_revision_only_flags() {
    let mut b = Built::new("log-ops-filters", Profile::Default, true);
    let run1 = [0x22; 16];
    let agent1 = b.agent(run1, b"worker-1");
    let empty = b.tree(&[]);

    let r0 = b.change(ChangeId([1; 16]), None, &empty, b"init", 100);
    let r1 = b.change(ChangeId([2; 16]), Some(&r0), &empty, b"save 1", 200);
    let r2 = b.change(ChangeId([3; 16]), Some(&r1), &empty, b"rebase 1", 300);

    b.record(By::You, op_type::INIT, &r0, std::slice::from_ref(&r0), None);
    b.record(
        agent1,
        op_type::SNAPSHOT,
        &r1,
        std::slice::from_ref(&r1),
        None,
    );
    b.record(
        By::You,
        op_type::REBASE,
        &r2,
        std::slice::from_ref(&r2),
        None,
    );

    let ord = b.finish();

    // Filter by `--op-type`.
    let rebase_ops = lines(&ok(exec(&ord, ["log", "--ops", "--op-type", "rebase"])));
    assert_eq!(rebase_ops.len(), 1, "{rebase_ops:?}");
    assert!(rebase_ops[0].contains("rebase"), "{rebase_ops:?}");

    // Filter by `--author`.
    let agent_ops = lines(&ok(exec(&ord, ["log", "--ops", "--author", "worker-1"])));
    assert_eq!(agent_ops.len(), 1, "{agent_ops:?}");
    assert!(
        agent_ops[0].contains("agent 22222222 worker-1"),
        "{agent_ops:?}"
    );

    // `--reverse` reverses operation log order (oldest first).
    let normal_ops = lines(&ok(exec(&ord, ["log", "--ops"])));
    let reversed_ops = lines(&ok(exec(&ord, ["log", "--ops", "--reverse"])));
    assert_eq!(normal_ops.len(), 3, "{normal_ops:?}");
    assert_eq!(reversed_ops.len(), 3, "{reversed_ops:?}");
    assert_eq!(normal_ops[0], reversed_ops[2]);
    assert_eq!(normal_ops[2], reversed_ops[0]);

    // `--since` and `--until` filter by operation client timestamp.
    let all_since_past = lines(&ok(exec(&ord, ["log", "--ops", "--since", "2000-01-01"])));
    assert_eq!(all_since_past.len(), 3, "{all_since_past:?}");
    let none_until_past = lines(&ok(exec(&ord, ["log", "--ops", "--until", "2000-01-01"])));
    assert!(none_until_past.is_empty(), "{none_until_past:?}");
    let none_since_future = lines(&ok(exec(&ord, ["log", "--ops", "--since", "2099-01-01"])));
    assert!(none_since_future.is_empty(), "{none_since_future:?}");

    // Revision-only flags are still rejected when `--ops` is set.
    for bad_args in [
        vec!["log", "--ops", "-r", "@"],
        vec!["log", "--ops", "--all"],
        vec!["log", "--ops", "--stat"],
        vec!["log", "--ops", "--name-status"],
        vec!["log", "--ops", "--no-graph"],
        vec!["log", "--ops", "--grep", "init"],
        vec!["log", "--ops", "a.txt"],
    ] {
        let out = exec(&ord, &bad_args);
        assert!(
            !out.status.success(),
            "expected failure for {bad_args:?}, got success"
        );
    }
}

#[test]
fn log_and_revsets_display_and_match_non_ascii_utf8() {
    let mut b = Built::new("log-utf8-search", Profile::Default, true);
    let agent_run = b.agent([0xdd; 16], "bot:café-日本語".as_bytes());
    let file_blob = b.put(&Blob {
        content: "héllo café 日本語\n".as_bytes().to_vec(),
    });
    let empty = b.tree(&[]);
    let with_cafe = b.tree(&[("café file.txt".as_bytes(), EntryKind::File, &file_blob)]);

    let r0 = b.change(ChangeId([10; 16]), None, &empty, b"init", T0);
    let r1 = b.change(
        ChangeId([11; 16]),
        Some(&r0),
        &with_cafe,
        "Add café résumé".as_bytes(),
        T0 + 60_000,
    );
    let r2 = b.change(
        ChangeId([12; 16]),
        Some(&r1),
        &with_cafe,
        "Update 日本語 notes".as_bytes(),
        T0 + 120_000,
    );

    b.record(By::You, op_type::INIT, &r0, std::slice::from_ref(&r0), None);
    b.record(
        agent_run,
        op_type::SNAPSHOT,
        &r1,
        std::slice::from_ref(&r1),
        None,
    );
    b.record(
        By::You,
        op_type::SNAPSHOT,
        &r2,
        std::slice::from_ref(&r2),
        None,
    );

    let ord = b.finish();

    // `ord log` displays valid UTF-8 descriptions and agent workloads without `\xHH` escapes.
    let log_out = text(&ok(exec(&ord, ["log"])));
    assert!(log_out.contains("Add café résumé"), "{log_out}");
    assert!(log_out.contains("bot:café-日本語"), "{log_out}");
    assert!(log_out.contains("Update 日本語 notes"), "{log_out}");
    assert!(!log_out.contains("\\xc3\\xa9"), "{log_out}");

    // `ord file list` and `ord file search` preserve UTF-8 paths and lines.
    let list_out = text(&ok(exec(&ord, ["file", "list"])));
    assert!(list_out.contains("café file.txt"), "{list_out}");
    assert!(!list_out.contains("\\xc3\\xa9"), "{list_out}");

    let search_out = text(&ok(exec(&ord, ["file", "search", "café"])));
    assert!(search_out.contains("café file.txt"), "{search_out}");
    assert!(search_out.contains("héllo café 日本語"), "{search_out}");
    assert!(!search_out.contains("\\xc3\\xa9"), "{search_out}");

    // Bounded default log path (`-n` / default limit): case-insensitive `--grep`.
    for query in ["café", "CAFÉ", "résumé", "RÉSUMÉ"] {
        let rows = lines(&ok(exec(&ord, ["log", "--grep", query])));
        assert_eq!(rows.len(), 1, "bounded --grep {query}: {rows:?}");
        assert!(rows[0].contains("Add café résumé"), "{rows:?}");
    }

    // Unbounded/revset log path (`-r ancestors(@)`): `--grep` matches non-ASCII queries.
    for query in ["café", "CAFÉ", "日本語"] {
        let rows = lines(&ok(exec(
            &ord,
            ["log", "-r", "ancestors(@)", "--grep", query],
        )));
        assert_eq!(rows.len(), 1, "revset --grep {query}: {rows:?}");
    }

    // Revset `description()`, `author()`, and `agent()` match non-ASCII queries.
    let desc_rows = lines(&ok(exec(&ord, ["log", "-r", "description(\"café\")"])));
    assert_eq!(desc_rows.len(), 1, "{desc_rows:?}");
    assert!(desc_rows[0].contains("Add café résumé"), "{desc_rows:?}");

    let desc_upper = lines(&ok(exec(&ord, ["log", "-r", "description(\"CAFÉ\")"])));
    assert_eq!(desc_upper.len(), 1, "{desc_upper:?}");
    assert!(desc_upper[0].contains("Add café résumé"), "{desc_upper:?}");

    let author_bounded = lines(&ok(exec(&ord, ["log", "--author", "CAFÉ-日本語"])));
    assert_eq!(author_bounded.len(), 1, "{author_bounded:?}");
    assert!(
        author_bounded[0].contains("bot:café-日本語"),
        "{author_bounded:?}"
    );

    let author_revset = lines(&ok(exec(&ord, ["log", "-r", "author(\"café-日本語\")"])));
    assert_eq!(author_revset.len(), 1, "{author_revset:?}");
    assert!(
        author_revset[0].contains("bot:café-日本語"),
        "{author_revset:?}"
    );

    let agent_revset = lines(&ok(exec(&ord, ["log", "-r", "agent(\"CAFÉ\")"])));
    assert_eq!(agent_revset.len(), 1, "{agent_revset:?}");
    assert!(
        agent_revset[0].contains("bot:café-日本語"),
        "{agent_revset:?}"
    );
}

#[test]
fn log_diff_search_pickaxe_regex_and_revset_diff_contains() {
    use pqvcs_kernel::chunk::{store_file, ChunkerParams};

    let mut b = Built::new("diff-search", Profile::Default, true);
    let agent_run = b.agent([0x42; 16], b"local:audit-bot");
    let params = ChunkerParams::default();

    let cid = |n: u8| ChangeId([n; 16]);
    let make_nested_tree = |b: &Built,
                            src_lib: Option<&[u8]>,
                            cli_mod: Option<&[u8]>,
                            extra: &[(&[u8], &[u8])]|
     -> ObjectId {
        let mut root_entries: Vec<(&[u8], EntryKind, ObjectId)> = Vec::new();
        if let Some(content) = src_lib {
            let blob = b.blob(content);
            let src_tree = b.tree(&[(b"lib.rs", EntryKind::File, &blob)]);
            root_entries.push((b"src", EntryKind::Directory, src_tree));
        }
        if let Some(content) = cli_mod {
            let blob = b.blob(content);
            let pqvcs_cli_tree = b.tree(&[(b"mod.rs", EntryKind::File, &blob)]);
            let crates_tree = b.tree(&[(b"pqvcs-cli", EntryKind::Directory, &pqvcs_cli_tree)]);
            root_entries.push((b"crates", EntryKind::Directory, crates_tree));
        }
        for (name, content) in extra {
            let blob = store_file(b.repo.store(), ALG, content, &params).unwrap();
            root_entries.push((name, EntryKind::File, blob));
        }
        let refs: Vec<(&[u8], EntryKind, &ObjectId)> =
            root_entries.iter().map(|(n, k, id)| (*n, *k, id)).collect();
        b.tree(&refs)
    };

    // r0 (root): introduces `verify_legacy_token` in src/lib.rs.
    let t0 = make_nested_tree(&b, Some(b"fn verify_legacy_token() {}\n"), None, &[]);
    let r0 = b.change(cid(1), None, &t0, b"r0 add legacy token", T0);

    // r1: edits src/lib.rs without changing occurrence count of `verify_legacy_token`
    // and adds a TODO line.
    let t1 = make_nested_tree(
        &b,
        Some(b"// TODO: clean up\nfn verify_legacy_token() { /* kept */ }\n"),
        None,
        &[],
    );
    let r1 = b.change(
        cid(2),
        Some(&r0),
        &t1,
        b"r1 edit surrounding line",
        T0 + 1_000,
    );

    // r2 (agent): adds an `unsafe {` block under crates/pqvcs-cli/mod.rs.
    let t2 = make_nested_tree(
        &b,
        Some(b"// TODO: clean up\nfn verify_legacy_token() { /* kept */ }\n"),
        Some(b"pub fn fast() { unsafe { /* ptr */ } }\n"),
        &[],
    );
    let r2 = b.change(cid(3), Some(&r1), &t2, b"r2 agent unsafe", T0 + 2_000);

    // r3: deletes src/lib.rs (removes `verify_legacy_token` and `TODO`), adds binary & oversized files.
    let mut big_blob = vec![b'x'; 1024 * 1024 + 32];
    big_blob.extend_from_slice(b"\nverify_legacy_token\nunsafe { }\n");
    let t3 = make_nested_tree(
        &b,
        None,
        Some(b"pub fn fast() { unsafe { /* ptr */ } }\n"),
        &[
            (b"bin.dat", b"\x00\x01verify_legacy_token\nunsafe { }\n"),
            (b"big.txt", &big_blob),
        ],
    );
    let r3 = b.change(
        cid(4),
        Some(&r2),
        &t3,
        b"r3 delete src and add bin",
        T0 + 3_000,
    );

    // r4: modifies only binary and oversized blobs with the needle (should be skipped).
    let mut big_blob_v2 = vec![b'y'; 1024 * 1024 + 32];
    big_blob_v2.extend_from_slice(b"\nverify_legacy_token\nFIXME: ignored\n");
    let t4 = make_nested_tree(
        &b,
        None,
        Some(b"pub fn fast() { unsafe { /* ptr */ } }\n"),
        &[
            (b"bin.dat", b"\x00\x02verify_legacy_token\nFIXME: ignored\n"),
            (b"big.txt", &big_blob_v2),
        ],
    );
    let r4 = b.change(
        cid(5),
        Some(&r3),
        &t4,
        b"r4 only binary and big",
        T0 + 4_000,
    );

    b.record(By::You, op_type::INIT, &r0, std::slice::from_ref(&r0), None);
    b.record(
        By::You,
        op_type::SNAPSHOT,
        &r1,
        std::slice::from_ref(&r1),
        None,
    );
    b.record(
        agent_run,
        op_type::SNAPSHOT,
        &r2,
        std::slice::from_ref(&r2),
        None,
    );
    b.record(
        By::You,
        op_type::SNAPSHOT,
        &r3,
        std::slice::from_ref(&r3),
        None,
    );
    b.record(
        By::You,
        op_type::SNAPSHOT,
        &r4,
        std::slice::from_ref(&r4),
        None,
    );

    let ord = b.finish();
    let ord_dir_before = listing(&ord.work().join(".ord"));

    // 1. `-S verify_legacy_token` finds r0 (added) and r3 (deleted), skipping r1 (unchanged count)
    //    and r4 (only binary/oversized).
    let pickaxe_rows = lines(&ok(exec(
        &ord,
        ["log", "--no-graph", "-S", "verify_legacy_token"],
    )));
    assert_eq!(pickaxe_rows.len(), 2, "{pickaxe_rows:?}");
    assert!(
        pickaxe_rows[0].contains("r3 delete src"),
        "{pickaxe_rows:?}"
    );
    assert!(
        pickaxe_rows[1].contains("r0 add legacy token"),
        "{pickaxe_rows:?}"
    );

    // 2. Bounded `-n 1 -S verify_legacy_token` returns only the newest match (r3).
    let bounded_s = lines(&ok(exec(
        &ord,
        ["log", "--no-graph", "-n", "1", "-S", "verify_legacy_token"],
    )));
    assert_eq!(bounded_s.len(), 1, "{bounded_s:?}");
    assert!(bounded_s[0].contains("r3 delete src"), "{bounded_s:?}");

    // 3. `-G "TODO|FIXME"` matches r1 (added TODO) and r3 (deleted TODO), skipping r4 (binary/big).
    let regex_rows = lines(&ok(exec(&ord, ["log", "--no-graph", "-G", "TODO|FIXME"])));
    assert_eq!(regex_rows.len(), 2, "{regex_rows:?}");
    assert!(regex_rows[0].contains("r3 delete src"), "{regex_rows:?}");
    assert!(
        regex_rows[1].contains("r1 edit surrounding line"),
        "{regex_rows:?}"
    );

    // 4. Path restriction with `-S` and `-G`.
    let path_s = lines(&ok(exec(
        &ord,
        ["log", "--no-graph", "-S", "verify_legacy_token", "crates"],
    )));
    assert!(path_s.is_empty(), "{path_s:?}");

    let path_g = lines(&ok(exec(
        &ord,
        ["log", "--no-graph", "-G", "TODO|FIXME", "src"],
    )));
    assert_eq!(path_g.len(), 2, "{path_g:?}");

    // 5. Bounded `-n 1 -G` returns newest match only.
    let bounded_g = lines(&ok(exec(
        &ord,
        ["log", "--no-graph", "-n", "1", "-G", "TODO|FIXME", "src"],
    )));
    assert_eq!(bounded_g.len(), 1, "{bounded_g:?}");
    assert!(bounded_g[0].contains("r3 delete src"), "{bounded_g:?}");

    // 6. Invalid regex for `-G` fails cleanly with an invalid pattern error.
    let bad_regex = exec(&ord, ["log", "-G", "[unclosed"]);
    assert!(!bad_regex.status.success());

    // 7. `-S` and `-G` conflict with `--ops`.
    assert!(!ord
        .run_in_process(["log", "--ops", "-S", "foo"])
        .status
        .success());
    assert!(!ord
        .run_in_process(["log", "--ops", "-G", "foo"])
        .status
        .success());

    // 8. Revset `agent() & diff_contains("unsafe\\s*\\{", "crates/pqvcs-cli")` matches r2 only.
    let revset_agent = lines(&ok(exec(
        &ord,
        [
            "log",
            "--no-graph",
            "-r",
            r#"agent() & diff_contains("unsafe\\s*\\{", "crates/pqvcs-cli")"#,
        ],
    )));
    assert_eq!(revset_agent.len(), 1, "{revset_agent:?}");
    assert!(
        revset_agent[0].contains("r2 agent unsafe"),
        "{revset_agent:?}"
    );

    // 9. Revset `diff_contains("TODO", "src/lib.rs")` matches r1 and r3,
    // and Windows backslash separators work identically in `files(...)` and
    // `diff_contains(..., path)` while absolute, drive, and `..` paths fail.
    let revset_file = lines(&ok(exec(
        &ord,
        [
            "log",
            "--no-graph",
            "-r",
            r#"diff_contains("TODO", "src/lib.rs")"#,
        ],
    )));
    assert_eq!(revset_file.len(), 2, "{revset_file:?}");

    let log_r = |rev: &str| lines(&ok(exec(&ord, ["log", "--no-graph", "-r", rev])));
    assert_eq!(
        log_r(r#"diff_contains("TODO", "src\\lib.rs")"#),
        revset_file
    );
    let files_slash = log_r(r#"files("src/lib.rs")"#);
    assert!(!files_slash.is_empty());
    assert_eq!(log_r(r#"files("src\\lib.rs")"#), files_slash);
    assert_eq!(log_r(r"files(src\lib.rs)"), files_slash);

    for bad in [
        r#"files("\\abs")"#,
        r#"files("C:\\abs")"#,
        r#"files("..\\escape")"#,
    ] {
        let out = exec(&ord, ["log", "--no-graph", "-r", bad]);
        assert!(
            !out.status.success(),
            "expected {bad} to fail: {}",
            String::from_utf8_lossy(&out.stdout)
        );
    }

    // 10. Read-only guarantee: `.ord/` was not mutated.
    assert_eq!(listing(&ord.work().join(".ord")), ord_dir_before);
}

#[test]
fn log_patch_renders_unified_diffs_with_limits_stat_and_path_filters() {
    let ord = OrdHarness::new("log-patch-e2e");
    ok(ord.run(["init", "--no-git"]));

    std::fs::write(ord.work().join("a.txt"), b"alpha1\n").unwrap();
    std::fs::write(ord.work().join("b.txt"), b"beta1\n").unwrap();
    ok(ord.run(["save", "-m", "r1 add files"]));

    std::fs::write(ord.work().join("a.txt"), b"alpha1\nalpha2\n").unwrap();
    std::fs::write(ord.work().join("b.txt"), b"beta1\nbeta2\n").unwrap();
    ok(ord.run(["save", "-m", "r2 update both"]));

    let ord_dir_before = listing(&ord.work().join(".ord"));

    // `ord log -p` renders unified diffs for listed revisions.
    let full = text(&ok(ord.run([
        "--color=never",
        "log",
        "--no-graph",
        "-p",
        "-n",
        "2",
        "-r",
        "@-",
    ])));
    assert!(full.contains("r2 update both"), "{full}");
    assert!(full.contains("diff --ord a/a.txt b/a.txt"), "{full}");
    assert!(full.contains("+alpha2"), "{full}");
    assert!(full.contains("diff --ord a/b.txt b/b.txt"), "{full}");
    assert!(full.contains("+beta2"), "{full}");

    // `ord log --patch --stat` renders both stat and patch, respecting path filter.
    let filtered = text(&ok(ord.run([
        "--color=never",
        "log",
        "--no-graph",
        "--patch",
        "--stat",
        "-n",
        "1",
        "-r",
        "@-",
        "a.txt",
    ])));
    assert!(filtered.contains("a.txt | 1 +"), "{filtered}");
    assert!(
        filtered.contains("diff --ord a/a.txt b/a.txt"),
        "{filtered}"
    );
    assert!(filtered.contains("+alpha2"), "{filtered}");
    assert!(!filtered.contains("diff --ord a/b.txt"), "{filtered}");

    // Read-only guarantee.
    assert_eq!(listing(&ord.work().join(".ord")), ord_dir_before);
}

#[test]
fn log_who_and_revsets_respect_case_insensitive_and_strict_modes() {
    let mut b = Built::new_default("log-who-case-insensitive");
    let r1_readme = b.blob(b"alpha_tok\n");
    let r1_old = b.blob(b"hist_tok\n");
    let t1 = b.tree(&[
        (b"README.md", EntryKind::File, &r1_readme),
        (b"OldName.txt", EntryKind::File, &r1_old),
    ]);
    let r1 = b.change_with_parents(
        ChangeId([1; 16]),
        &[],
        &t1,
        b"r1 add readme and oldname",
        1_700_000_000_000,
    );
    b.record_wc(By::You, op_type::INIT, &r1);

    let r2_readme = b.blob(b"alpha_tok\nbeta_tok\n");
    let r2_old = b.blob(b"hist_tok\nrenamed_tok\n");
    let t2 = b.tree(&[
        (b"README.md", EntryKind::File, &r2_readme),
        (b"OLDNAME.txt", EntryKind::File, &r2_old),
    ]);
    let r2 = b.change_with_parents(
        ChangeId([2; 16]),
        &[&r1],
        &t2,
        b"r2 edit readme and rename oldname",
        1_700_000_060_000,
    );
    b.record_wc(By::You, op_type::SNAPSHOT, &r2);

    // r3 deletes OLDNAME.txt while leaving README.md untouched.
    let t3 = b.tree(&[(b"README.md", EntryKind::File, &r2_readme)]);
    let r3 = b.change_with_parents(
        ChangeId([3; 16]),
        &[&r2],
        &t3,
        b"r3 delete oldname",
        1_700_000_120_000,
    );
    b.record_wc(By::You, op_type::SNAPSHOT, &r3);

    let ord = b.finish();

    // Case-insensitive mode resolves case-variant paths for active and deleted historical files.
    set_case_insensitive(&ord, true);

    let log_readme = text(&ok(exec(&ord, ["log", "--no-graph", "--", "readme.md"])));
    assert!(log_readme.contains("r1 add readme"), "{log_readme}");
    assert!(log_readme.contains("r2 edit readme"), "{log_readme}");
    assert!(!log_readme.contains("r3 delete oldname"), "{log_readme}");

    let log_s = text(&ok(exec(
        &ord,
        ["log", "--no-graph", "-S", "beta_tok", "--", "readme.md"],
    )));
    assert!(log_s.contains("r2 edit readme"), "{log_s}");
    assert!(!log_s.contains("r1 add readme"), "{log_s}");

    let log_g = text(&ok(exec(
        &ord,
        ["log", "--no-graph", "-G", "beta_tok", "--", "readme.md"],
    )));
    assert!(log_g.contains("r2 edit readme"), "{log_g}");
    assert!(!log_g.contains("r1 add readme"), "{log_g}");

    let log_files = text(&ok(exec(
        &ord,
        ["log", "--no-graph", "-r", "files(readme.md)"],
    )));
    assert!(log_files.contains("r1 add readme"), "{log_files}");
    assert!(log_files.contains("r2 edit readme"), "{log_files}");
    assert!(!log_files.contains("r3 delete oldname"), "{log_files}");

    let log_dc = text(&ok(exec(
        &ord,
        [
            "log",
            "--no-graph",
            "-r",
            "diff_contains(\"beta_tok\", \"readme.md\")",
        ],
    )));
    assert!(log_dc.contains("r2 edit readme"), "{log_dc}");
    assert!(!log_dc.contains("r1 add readme"), "{log_dc}");

    let who_readme = text(&ok(exec(&ord, ["who", "readme.md"])));
    assert!(who_readme.contains(&hex12(&r2)), "{who_readme}");
    assert!(who_readme.contains(&hex12(&r1)), "{who_readme}");

    // Deleted historical case-variant file (`OldName.txt` -> `OLDNAME.txt` -> deleted).
    let log_old = text(&ok(exec(&ord, ["log", "--no-graph", "--", "oldname.txt"])));
    assert!(log_old.contains("r1 add readme"), "{log_old}");
    assert!(log_old.contains("r2 edit readme"), "{log_old}");
    assert!(log_old.contains("r3 delete oldname"), "{log_old}");

    let log_old_s = text(&ok(exec(
        &ord,
        ["log", "--no-graph", "-S", "hist_tok", "--", "oldname.txt"],
    )));
    assert!(log_old_s.contains("r1 add readme"), "{log_old_s}");
    assert!(log_old_s.contains("r2 edit readme"), "{log_old_s}");
    assert!(log_old_s.contains("r3 delete oldname"), "{log_old_s}");

    let log_old_g = text(&ok(exec(
        &ord,
        [
            "log",
            "--no-graph",
            "-G",
            "renamed_tok",
            "--",
            "oldname.txt",
        ],
    )));
    assert!(log_old_g.contains("r2 edit readme"), "{log_old_g}");
    assert!(log_old_g.contains("r3 delete oldname"), "{log_old_g}");
    assert!(!log_old_g.contains("r1 add readme"), "{log_old_g}");

    let log_old_files = text(&ok(exec(
        &ord,
        ["log", "--no-graph", "-r", "files(oldname.txt)"],
    )));
    assert!(log_old_files.contains("r1 add readme"), "{log_old_files}");
    assert!(log_old_files.contains("r2 edit readme"), "{log_old_files}");
    assert!(
        log_old_files.contains("r3 delete oldname"),
        "{log_old_files}"
    );

    let log_old_dc = text(&ok(exec(
        &ord,
        [
            "log",
            "--no-graph",
            "-r",
            "diff_contains(\"renamed_tok\", \"oldname.txt\")",
        ],
    )));
    assert!(log_old_dc.contains("r2 edit readme"), "{log_old_dc}");
    assert!(log_old_dc.contains("r3 delete oldname"), "{log_old_dc}");

    let who_old = text(&ok(exec(&ord, ["who", "oldname.txt"])));
    assert!(who_old.contains(&hex12(&r3)), "{who_old}");
    assert!(who_old.contains(&hex12(&r2)), "{who_old}");
    assert!(who_old.contains(&hex12(&r1)), "{who_old}");

    // Strict mode keeps exact byte behavior.
    set_case_insensitive(&ord, false);
    for args in [
        vec!["log", "--no-graph", "--", "readme.md"],
        vec!["log", "--no-graph", "-S", "beta_tok", "--", "readme.md"],
        vec!["log", "--no-graph", "-G", "beta_tok", "--", "readme.md"],
        vec!["log", "--no-graph", "-r", "files(readme.md)"],
        vec![
            "log",
            "--no-graph",
            "-r",
            "diff_contains(\"beta_tok\", \"readme.md\")",
        ],
    ] {
        let out = text(&ok(exec(&ord, args.clone())));
        assert!(
            out.trim().is_empty(),
            "expected empty strict-mode output for {args:?}, got:\n{out}"
        );
    }
    let strict_who_miss = text(&ok(exec(&ord, ["who", "readme.md"])));
    assert!(
        strict_who_miss.contains("no revision changed readme.md"),
        "{strict_who_miss}"
    );

    // Exact spelling still matches in strict mode.
    let strict_log = text(&ok(exec(&ord, ["log", "--no-graph", "--", "README.md"])));
    assert!(strict_log.contains("r1 add readme"), "{strict_log}");
    assert!(strict_log.contains("r2 edit readme"), "{strict_log}");
    let strict_who = text(&ok(exec(&ord, ["who", "README.md"])));
    assert!(strict_who.contains(&hex12(&r2)), "{strict_who}");
}

#[test]
fn log_and_who_error_on_ambiguous_case_siblings_and_prefer_exact() {
    let mut b = Built::new_default("log-who-case-ambiguity");
    let upper = b.blob(b"UPPER\n");
    let mixed = b.blob(b"Mixed\n");
    let t1 = b.tree(&[
        (b"README.md", EntryKind::File, &upper),
        (b"Readme.md", EntryKind::File, &mixed),
    ]);
    let r1 = b.change_with_parents(ChangeId([1; 16]), &[], &t1, b"r1 both", 1_700_000_000_000);
    b.record_wc(By::You, op_type::INIT, &r1);
    let ord = b.finish();

    set_case_insensitive(&ord, true);
    for args in [
        vec!["log", "--no-graph", "--", "readme.md"],
        vec!["log", "--no-graph", "-r", "files(readme.md)"],
        vec!["who", "readme.md"],
    ] {
        let out = exec(&ord, args.clone());
        assert_ne!(
            out.status.code(),
            Some(0),
            "expected ambiguity for {args:?}"
        );
        assert!(
            stderr(&out).contains("ambiguous path differing only in case"),
            "unexpected stderr for {args:?}: {}",
            stderr(&out)
        );
    }

    // Exact spelling succeeds.
    let exact_log = text(&ok(exec(&ord, ["log", "--no-graph", "--", "README.md"])));
    assert!(exact_log.contains("r1 both"), "{exact_log}");
    let exact_who = text(&ok(exec(&ord, ["who", "README.md"])));
    assert!(exact_who.contains(&hex12(&r1)), "{exact_who}");
}
