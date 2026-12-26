//! Integration tests for case-aware read-side tree lookup and path matching
//! across `ord file`, `ord log`, revsets, and `ord who`.

use pqvcs_kernel::hash::ObjectId;
use pqvcs_kernel::history::{ChangeId, EntryKind};
use pqvcs_kernel::record::op_type;

use pqvcs_cli_test_support::fixture::{Built, By};
use pqvcs_cli_test_support::{ok_output as ok, set_case_insensitive, stderr, stdout};

fn hex12(id: &ObjectId) -> String {
    hex::encode(id.digest())[..12].to_owned()
}

#[test]
fn file_commands_respect_case_insensitive_and_strict_modes() {
    let mut b = Built::new_default("file-case-insensitive");
    let r1_readme = b.blob(b"line one\nneedle_token\n");
    let r1_old = b.blob(b"legacy_v1\n");
    let t1 = b.tree(&[
        (b"README.md", EntryKind::File, &r1_readme),
        (b"OldName.txt", EntryKind::File, &r1_old),
    ]);
    let r1 = b.change_with_parents(ChangeId([1; 16]), &[], &t1, b"r1 init", 1_700_000_000_000);
    b.record_wc(By::You, op_type::INIT, &r1);

    let r2_readme = b.blob(b"line one\nneedle_token\nline three\n");
    let r2_old = b.blob(b"legacy_v1\nlegacy_v2\n");
    let t2 = b.tree(&[
        (b"README.md", EntryKind::File, &r2_readme),
        (b"OLDNAME.txt", EntryKind::File, &r2_old),
    ]);
    let r2 = b.change_with_parents(
        ChangeId([2; 16]),
        &[&r1],
        &t2,
        b"r2 edit and case rename",
        1_700_000_060_000,
    );
    b.record_wc(By::You, op_type::SNAPSHOT, &r2);

    // r3 deletes OLDNAME.txt while keeping README.md.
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

    // Case-insensitive mode resolves case-variant paths across all `ord file` subcommands.
    set_case_insensitive(&ord, true);

    let show = ord.run_in_process(["file", "show", "readme.md"]);
    assert_eq!(show.status.code(), Some(0), "{}", stderr(&show));
    assert_eq!(stdout(&show), "line one\nneedle_token\nline three\n");

    let list = ord.run_in_process(["file", "list", "readme.md"]);
    assert_eq!(list.status.code(), Some(0), "{}", stderr(&list));
    assert_eq!(stdout(&list), "README.md\n");

    let search = ord.run_in_process(["file", "search", "needle_token", "readme.md"]);
    assert_eq!(search.status.code(), Some(0), "{}", stderr(&search));
    assert!(
        stdout(&search).contains("README.md:2:needle_token"),
        "{}",
        stdout(&search)
    );

    let annotate = ord.run_in_process(["file", "annotate", "readme.md"]);
    assert_eq!(annotate.status.code(), Some(0), "{}", stderr(&annotate));
    let ann_text = stdout(&annotate);
    let ann_lines: Vec<&str> = ann_text.lines().collect();
    assert_eq!(ann_lines.len(), 3, "{ann_text}");
    assert!(ann_lines[0].contains(&hex12(&r1)), "{}", ann_lines[0]);
    assert!(ann_lines[2].contains(&hex12(&r2)), "{}", ann_lines[2]);

    // Historical case-variant file that was case-renamed and then deleted in `@`.
    let hist_show = ord.run_in_process(["file", "show", "-r", "@-", "oldname.txt"]);
    assert_eq!(hist_show.status.code(), Some(0), "{}", stderr(&hist_show));
    assert_eq!(stdout(&hist_show), "legacy_v1\nlegacy_v2\n");

    let hist_ann = ord.run_in_process(["file", "annotate", "-r", "@-", "oldname.txt"]);
    assert_eq!(hist_ann.status.code(), Some(0), "{}", stderr(&hist_ann));
    let hist_text = stdout(&hist_ann);
    let hist_lines: Vec<&str> = hist_text.lines().collect();
    assert_eq!(hist_lines.len(), 2, "{hist_text}");
    assert!(hist_lines[0].contains(&hex12(&r1)), "{}", hist_lines[0]);
    assert!(hist_lines[1].contains(&hex12(&r2)), "{}", hist_lines[1]);

    // Strict mode preserves exact byte matching.
    set_case_insensitive(&ord, false);
    for args in [
        vec!["file", "show", "readme.md"],
        vec!["file", "list", "readme.md"],
        vec!["file", "search", "needle_token", "readme.md"],
        vec!["file", "annotate", "readme.md"],
    ] {
        let out = ord.run_in_process(args.clone());
        assert_ne!(
            out.status.code(),
            Some(0),
            "expected strict mode failure for {args:?}, got stdout={}",
            stdout(&out)
        );
    }

    let exact_show = ord.run_in_process(["file", "show", "README.md"]);
    assert_eq!(exact_show.status.code(), Some(0), "{}", stderr(&exact_show));
    let exact_list = ord.run_in_process(["file", "list", "README.md"]);
    assert_eq!(exact_list.status.code(), Some(0), "{}", stderr(&exact_list));
    let exact_search = ord.run_in_process(["file", "search", "needle_token", "README.md"]);
    assert_eq!(
        exact_search.status.code(),
        Some(0),
        "{}",
        stderr(&exact_search)
    );
    let exact_annotate = ord.run_in_process(["file", "annotate", "README.md"]);
    assert_eq!(
        exact_annotate.status.code(),
        Some(0),
        "{}",
        stderr(&exact_annotate)
    );
}

#[test]
fn file_commands_disambiguate_exact_and_error_on_ambiguous_case_siblings() {
    let mut b = Built::new_default("file-case-ambiguity");
    let upper = b.blob(b"UPPER_CONTENT\n");
    let mixed = b.blob(b"Mixed_Content\n");
    let t1 = b.tree(&[
        (b"README.md", EntryKind::File, &upper),
        (b"Readme.md", EntryKind::File, &mixed),
    ]);
    let r1 = b.change_with_parents(ChangeId([1; 16]), &[], &t1, b"r1", 1_700_000_000_000);
    b.record_wc(By::You, op_type::INIT, &r1);
    let ord = b.finish();

    set_case_insensitive(&ord, true);

    for args in [
        vec!["file", "show", "readme.md"],
        vec!["file", "list", "readme.md"],
        vec!["file", "search", "Content", "readme.md"],
        vec!["file", "annotate", "readme.md"],
    ] {
        let out = ord.run_in_process(args.clone());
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

    // Exact spelling resolves unambiguously to README.md only.
    let show = ord.run_in_process(["file", "show", "README.md"]);
    assert_eq!(show.status.code(), Some(0), "{}", stderr(&show));
    assert_eq!(stdout(&show), "UPPER_CONTENT\n");

    let list = ord.run_in_process(["file", "list", "README.md"]);
    assert_eq!(list.status.code(), Some(0), "{}", stderr(&list));
    assert_eq!(stdout(&list), "README.md\n");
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

    let log_readme = stdout(&ok(ord.run_in_process([
        "log",
        "--no-graph",
        "--",
        "readme.md",
    ])));
    assert!(log_readme.contains("r1 add readme"), "{log_readme}");
    assert!(log_readme.contains("r2 edit readme"), "{log_readme}");
    assert!(!log_readme.contains("r3 delete oldname"), "{log_readme}");

    let log_s = stdout(&ok(ord.run_in_process([
        "log",
        "--no-graph",
        "-S",
        "beta_tok",
        "--",
        "readme.md",
    ])));
    assert!(log_s.contains("r2 edit readme"), "{log_s}");
    assert!(!log_s.contains("r1 add readme"), "{log_s}");

    let log_g = stdout(&ok(ord.run_in_process([
        "log",
        "--no-graph",
        "-G",
        "beta_tok",
        "--",
        "readme.md",
    ])));
    assert!(log_g.contains("r2 edit readme"), "{log_g}");
    assert!(!log_g.contains("r1 add readme"), "{log_g}");

    let log_files = stdout(&ok(ord.run_in_process([
        "log",
        "--no-graph",
        "-r",
        "files(readme.md)",
    ])));
    assert!(log_files.contains("r1 add readme"), "{log_files}");
    assert!(log_files.contains("r2 edit readme"), "{log_files}");
    assert!(!log_files.contains("r3 delete oldname"), "{log_files}");

    let log_dc = stdout(&ok(ord.run_in_process([
        "log",
        "--no-graph",
        "-r",
        "diff_contains(\"beta_tok\", \"readme.md\")",
    ])));
    assert!(log_dc.contains("r2 edit readme"), "{log_dc}");
    assert!(!log_dc.contains("r1 add readme"), "{log_dc}");

    let who_readme = stdout(&ok(ord.run_in_process(["who", "readme.md"])));
    assert!(who_readme.contains(&hex12(&r2)), "{who_readme}");
    assert!(who_readme.contains(&hex12(&r1)), "{who_readme}");

    // Deleted historical case-variant file (`OldName.txt` -> `OLDNAME.txt` -> deleted).
    let log_old = stdout(&ok(ord.run_in_process([
        "log",
        "--no-graph",
        "--",
        "oldname.txt",
    ])));
    assert!(log_old.contains("r1 add readme"), "{log_old}");
    assert!(log_old.contains("r2 edit readme"), "{log_old}");
    assert!(log_old.contains("r3 delete oldname"), "{log_old}");

    let log_old_s = stdout(&ok(ord.run_in_process([
        "log",
        "--no-graph",
        "-S",
        "hist_tok",
        "--",
        "oldname.txt",
    ])));
    assert!(log_old_s.contains("r1 add readme"), "{log_old_s}");
    assert!(log_old_s.contains("r2 edit readme"), "{log_old_s}");
    assert!(log_old_s.contains("r3 delete oldname"), "{log_old_s}");

    let log_old_g = stdout(&ok(ord.run_in_process([
        "log",
        "--no-graph",
        "-G",
        "renamed_tok",
        "--",
        "oldname.txt",
    ])));
    assert!(log_old_g.contains("r2 edit readme"), "{log_old_g}");
    assert!(log_old_g.contains("r3 delete oldname"), "{log_old_g}");
    assert!(!log_old_g.contains("r1 add readme"), "{log_old_g}");

    let log_old_files = stdout(&ok(ord.run_in_process([
        "log",
        "--no-graph",
        "-r",
        "files(oldname.txt)",
    ])));
    assert!(log_old_files.contains("r1 add readme"), "{log_old_files}");
    assert!(log_old_files.contains("r2 edit readme"), "{log_old_files}");
    assert!(
        log_old_files.contains("r3 delete oldname"),
        "{log_old_files}"
    );

    let log_old_dc = stdout(&ok(ord.run_in_process([
        "log",
        "--no-graph",
        "-r",
        "diff_contains(\"renamed_tok\", \"oldname.txt\")",
    ])));
    assert!(log_old_dc.contains("r2 edit readme"), "{log_old_dc}");
    assert!(log_old_dc.contains("r3 delete oldname"), "{log_old_dc}");

    let who_old = stdout(&ok(ord.run_in_process(["who", "oldname.txt"])));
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
        let out = stdout(&ok(ord.run_in_process(args.clone())));
        assert!(
            out.trim().is_empty(),
            "expected empty strict-mode output for {args:?}, got:\n{out}"
        );
    }
    let strict_who_miss = stdout(&ok(ord.run_in_process(["who", "readme.md"])));
    assert!(
        strict_who_miss.contains("no revision changed readme.md"),
        "{strict_who_miss}"
    );

    // Exact spelling still matches in strict mode.
    let strict_log = stdout(&ok(ord.run_in_process([
        "log",
        "--no-graph",
        "--",
        "README.md",
    ])));
    assert!(strict_log.contains("r1 add readme"), "{strict_log}");
    assert!(strict_log.contains("r2 edit readme"), "{strict_log}");
    let strict_who = stdout(&ok(ord.run_in_process(["who", "README.md"])));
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
        let out = ord.run_in_process(args.clone());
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
    let exact_log = stdout(&ok(ord.run_in_process([
        "log",
        "--no-graph",
        "--",
        "README.md",
    ])));
    assert!(exact_log.contains("r1 both"), "{exact_log}");
    let exact_who = stdout(&ok(ord.run_in_process(["who", "README.md"])));
    assert!(exact_who.contains(&hex12(&r1)), "{exact_who}");
}
