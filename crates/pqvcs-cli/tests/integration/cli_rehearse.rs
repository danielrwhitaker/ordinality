//! `ord rehearse inventory` (M9a-1, SCRUM-324): availability states, order,
//! bound, opt-in GitHub listing and read-only behavior.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::Output;
use std::sync::OnceLock;

use pqvcs_cli_test_support::git::{git_ok, ord_command};
use pqvcs_cli_test_support::git::{git_stdin, git_text, init_git, RepoTemplate};
use pqvcs_cli_test_support::git_in_process::{
    init_default_in_process, init_in_process, save_message_in_process,
};
use pqvcs_cli_test_support::m9_support::{digest_diff, tree_digest};
use pqvcs_cli_test_support::{shared_keys, stdout, OrdHarness, TestDir};

const OID_B: &str = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";

static COLOCATED: OnceLock<RepoTemplate> = OnceLock::new();
static STANDALONE: OnceLock<RepoTemplate> = OnceLock::new();

/// A colocated repository with one saved revision and Git branch `feature`
/// one commit ahead of `main`.
fn colocated(name: &str) -> OrdHarness {
    COLOCATED
        .get_or_init(|| {
            RepoTemplate::sharing_keys("m9-inv-colocated-template", shared_keys(), |ord| {
                init_git(ord, "false");
                init_default_in_process(ord);
                fs::write(ord.work().join("app.txt"), b"one\n").unwrap();
                save_message_in_process(ord, "one", false);
                git_ok(ord, &["branch", "feature"]);
                git_ok(ord, &["switch", "--quiet", "feature"]);
                fs::write(ord.work().join("feature.txt"), b"f\n").unwrap();
                git_ok(ord, &["add", "feature.txt"]);
                git_ok(ord, &["commit", "--quiet", "-m", "feature"]);
                git_ok(ord, &["switch", "--quiet", "-"]);
            })
        })
        .instantiate(name)
}

fn inventory(ord: &OrdHarness, extra: &[&str]) -> Output {
    let mut args = vec!["rehearse", "inventory", "--json"];
    args.extend_from_slice(extra);
    pqvcs_cli_test_support::git::run_ord_in_process(ord, &args)
}

/// `(source, name, state)` of every candidate in a JSON listing.
fn rows(json: &str) -> Vec<(String, String, String)> {
    let field = |chunk: &str, key: &str| -> String {
        let marker = format!("\"{key}\":\"");
        let start = chunk.find(&marker).unwrap() + marker.len();
        chunk[start..].split('"').next().unwrap().to_owned()
    };
    json.split("{\"source\":\"")
        .skip(1)
        .map(|chunk| {
            let chunk = format!("{{\"source\":\"{chunk}");
            (
                field(&chunk, "source"),
                field(&chunk, "name"),
                field(&chunk, "state"),
            )
        })
        .collect()
}

fn state_of(json: &str, source: &str, name: &str) -> String {
    rows(json)
        .into_iter()
        .find(|row| row.0 == source && row.1 == name)
        .unwrap_or_else(|| panic!("no {source} row named {name} in {json}"))
        .2
}

fn row_chunk<'a>(json: &'a str, name: &str) -> &'a str {
    let marker = format!("\"name\":\"{name}\"");
    let start = json.find(&marker).unwrap();
    let end = json[start..].find('}').unwrap();
    &json[start..start + end]
}

#[test]
fn m9_rehearse_inventory_lists_ord_branches_and_git_refs_as_available() {
    let ord = colocated("m9-inv-available");
    let out = inventory(&ord, &[]);
    assert!(out.status.success(), "{out:?}");
    let json = stdout(&out);
    assert!(
        json.starts_with("{\"schema\":\"ordinality.cli.v1\",\"command\":\"rehearse inventory\"")
    );
    assert!(json.contains("\"schema\":\"pqvcs/rehearsal-inventory/v1\""));
    assert_eq!(
        state_of(&json, "git-ref", "refs/heads/feature"),
        "available"
    );
    assert!(rows(&json).iter().all(|row| row.2 == "available"), "{json}");
    assert!(
        rows(&json).iter().any(|row| row.0 == "ord-branch"),
        "{json}"
    );
    let feature = row_chunk(&json, "refs/heads/feature");
    assert!(feature.contains("\"base\":\""), "{feature}");
    assert!(feature.contains("\"reason\":null"), "{feature}");

    let text = stdout(
        &ord_command(&ord, &["rehearse", "inventory"])
            .output()
            .unwrap(),
    );
    assert!(text.contains("available"), "{text}");
    assert!(text.contains("refs/heads/feature"), "{text}");
}

#[test]
fn m9_rehearse_inventory_reports_missing_objects_with_the_fetch_command() {
    let ord = colocated("m9-inv-missing");
    let tree = git_text(&ord, &["rev-parse", "feature^{tree}"]);
    let loose = ord
        .work()
        .join(".git")
        .join("objects")
        .join(&tree[..2])
        .join(&tree[2..]);
    let mut perms = fs::metadata(&loose).unwrap().permissions();
    #[allow(clippy::permissions_set_readonly_false)]
    perms.set_readonly(false);
    fs::set_permissions(&loose, perms).unwrap();
    fs::remove_file(&loose).unwrap();

    let json = stdout(&inventory(&ord, &[]));
    assert_eq!(
        state_of(&json, "git-ref", "refs/heads/feature"),
        "missing-objects"
    );
    let chunk = row_chunk(&json, "refs/heads/feature");
    assert!(
        chunk.contains("\"next_step\":\"git fetch origin "),
        "{chunk}"
    );
    assert_eq!(state_of(&json, "git-ref", "refs/heads/main"), "available");
}

#[test]
fn m9_rehearse_inventory_reports_a_shallow_base_and_never_calls_it_available() {
    let ord = OrdHarness::new("m9-inv-shallow");
    let source = TestDir::new("m9-inv-shallow-src");
    let src = source.path().to_str().unwrap().to_owned();
    git_ok(&ord, &["init", "--quiet", "--template=", &src]);
    pqvcs_cli_test_support::git::disable_git_maintenance_at(source.path());
    let at = |args: &[&str]| {
        let mut full = vec!["-C", src.as_str()];
        full.extend_from_slice(args);
        git_ok(&ord, &full);
    };
    at(&["checkout", "--quiet", "-b", "main"]);
    fs::write(source.path().join("a.txt"), b"a\n").unwrap();
    at(&["add", "a.txt"]);
    at(&["commit", "--quiet", "-m", "a"]);
    at(&["checkout", "--quiet", "-b", "feature"]);
    fs::write(source.path().join("b.txt"), b"b\n").unwrap();
    at(&["add", "b.txt"]);
    at(&["commit", "--quiet", "-m", "b"]);
    at(&["checkout", "--quiet", "main"]);
    fs::write(source.path().join("a.txt"), b"a2\n").unwrap();
    at(&["commit", "--quiet", "-am", "a2"]);

    let url = format!("file://{}", src.replace('\\', "/"));
    let work = ord.work().to_str().unwrap().to_owned();
    git_ok(
        &ord,
        &[
            "clone",
            "--quiet",
            "--depth",
            "1",
            "--no-single-branch",
            &url,
            &work,
        ],
    );
    pqvcs_cli_test_support::git::disable_git_maintenance_at(&ord.work());
    pqvcs_cli_test_support::git::ok_ord_in_process(&ord, &["init"]);

    let json = stdout(&inventory(&ord, &[]));
    let rows = rows(&json);
    let shallow: Vec<_> = rows.iter().filter(|row| row.2 == "shallow").collect();
    assert!(!shallow.is_empty(), "{json}");
    assert!(
        rows.iter()
            .filter(|row| row.0 == "git-ref")
            .all(|row| row.2 != "available"),
        "{json}"
    );
    assert!(json.contains("git fetch --unshallow"), "{json}");
}

#[test]
fn m9_rehearse_inventory_reports_a_format_mismatch_for_the_other_hash_length() {
    let ord = colocated("m9-inv-format");
    let sha256_id = "a".repeat(64);
    let json = stdout(&inventory(&ord, &["--candidate", &sha256_id]));
    assert_eq!(state_of(&json, "explicit", &sha256_id), "format-mismatch");
    let chunk = row_chunk(&json, &sha256_id);
    assert!(chunk.contains("uses sha1"), "{chunk}");
}

#[test]
fn m9_rehearse_inventory_reports_a_git_mode_that_import_refuses() {
    let ord = colocated("m9-inv-mode");
    let blob = {
        let out = git_stdin(&ord, ["hash-object", "-w", "--stdin"], b"x\n");
        assert!(out.status.success(), "{out:?}");
        String::from_utf8(out.stdout).unwrap().trim().to_owned()
    };
    let mut tree = b"100600 odd\0".to_vec();
    tree.extend(hex::decode(&blob).unwrap());
    let out = git_stdin(
        &ord,
        ["hash-object", "-t", "tree", "-w", "--stdin", "--literally"],
        &tree,
    );
    assert!(out.status.success(), "{out:?}");
    let tree_id = String::from_utf8(out.stdout).unwrap().trim().to_owned();
    let commit = git_text(&ord, &["commit-tree", &tree_id, "-p", "HEAD", "-m", "odd"]);
    git_ok(&ord, &["branch", "odd", &commit]);

    let json = stdout(&inventory(&ord, &[]));
    assert_eq!(state_of(&json, "git-ref", "refs/heads/odd"), "unsupported");
    let chunk = row_chunk(&json, "refs/heads/odd");
    assert!(chunk.contains("Git mode 100600"), "{chunk}");
}

fn object_file(ord: &OrdHarness, id: &str) -> PathBuf {
    let (alg, hex) = id.split_once(':').unwrap();
    ord.work()
        .join(".ord")
        .join("objects")
        .join(alg)
        .join(&hex[..2])
        .join(&hex[2..])
}

fn ord_branch_head(json: &str) -> String {
    let chunk = row_chunk(json, "main");
    let marker = "\"head\":\"";
    let start = chunk.find(marker).unwrap() + marker.len();
    chunk[start..].split('"').next().unwrap().to_owned()
}

#[test]
fn m9_rehearse_inventory_tells_a_missing_ord_object_from_an_unreadable_one() {
    let ord = colocated("m9-inv-ord-objects");
    let json = stdout(&inventory(&ord, &[]));
    let head = ord_branch_head(&json);
    let path = object_file(&ord, &head);
    let bytes = fs::read(&path).unwrap();

    // The object is a directory: the read fails, which is not absence.
    let mut perms = fs::metadata(&path).unwrap().permissions();
    #[allow(clippy::permissions_set_readonly_false)]
    perms.set_readonly(false);
    fs::set_permissions(&path, perms).unwrap();
    fs::remove_file(&path).unwrap();
    fs::create_dir(&path).unwrap();
    let json = stdout(&inventory(&ord, &[]));
    assert_eq!(state_of(&json, "ord-branch", "main"), "unreadable");

    // The object is gone: that is absence.
    fs::remove_dir(&path).unwrap();
    let json = stdout(&inventory(&ord, &[]));
    assert_eq!(state_of(&json, "ord-branch", "main"), "missing-objects");
    fs::write(&path, bytes).unwrap();
    let json = stdout(&inventory(&ord, &[]));
    assert_eq!(state_of(&json, "ord-branch", "main"), "available");
}

#[test]
fn m9_rehearse_inventory_marks_a_name_nobody_knows_as_unknown() {
    let ord = colocated("m9-inv-unknown-name");
    let json = stdout(&inventory(&ord, &["--candidate", "no-such-thing"]));
    assert_eq!(state_of(&json, "explicit", "no-such-thing"), "unknown");
}

fn fake_gh(dir: &Path, body: &str, exit: i32) -> PathBuf {
    fs::write(dir.join("prs.tsv"), body).unwrap();
    #[cfg(windows)]
    let (path, script) = (
        dir.join("gh.cmd"),
        format!(
            "@echo off\r\necho called> \"%~dp0marker\"\r\ntype \"%~dp0prs.tsv\"\r\nexit /b {exit}\r\n"
        ),
    );
    #[cfg(not(windows))]
    let (path, script) = (
        dir.join("gh"),
        format!(
            "#!/bin/sh\necho called > \"$(dirname \"$0\")/marker\"\ncat \"$(dirname \"$0\")/prs.tsv\"\nexit {exit}\n"
        ),
    );
    fs::write(&path, script).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&path, fs::Permissions::from_mode(0o755)).unwrap();
    }
    path
}

#[test]
fn m9_rehearse_inventory_uses_the_network_only_with_github_and_marks_failures_unknown() {
    let ord = colocated("m9-inv-github");
    let head = git_text(&ord, &["rev-parse", "feature"]);
    let tools = TestDir::new_executable("m9-inv-gh");
    let gh = fake_gh(
        tools.path(),
        &format!("7\t{head}\tfeature\n8\t{OID_B}\tlost\n"),
        0,
    );
    let marker = tools.path().join("marker");
    let run = |extra: &[&str]| {
        let mut args = vec!["rehearse", "inventory", "--json"];
        args.extend_from_slice(extra);
        let mut command = ord_command(&ord, &args);
        command.env("ORD_GH", &gh);
        command.output().unwrap()
    };

    // Without --github gh is never started.
    let plain = stdout(&run(&[]));
    assert!(!marker.exists());
    assert!(!plain.contains("github-pr"));

    let json = stdout(&run(&["--github", "acme/widgets"]));
    assert!(marker.exists());
    assert_eq!(state_of(&json, "github-pr", "#7 feature"), "available");
    assert_eq!(state_of(&json, "github-pr", "#8 lost"), "missing-objects");
    assert!(json.contains("git fetch origin pull/8/head"), "{json}");

    // gh fails: the listing says unknown and still succeeds.
    fs::remove_file(&marker).unwrap();
    let failing = fake_gh(tools.path(), "", 1);
    let mut command = ord_command(
        &ord,
        &[
            "rehearse",
            "inventory",
            "--json",
            "--github",
            "acme/widgets",
        ],
    );
    command.env("ORD_GH", &failing);
    let out = command.output().unwrap();
    assert!(out.status.success(), "{out:?}");
    assert_eq!(
        state_of(&stdout(&out), "github-pr", "acme/widgets"),
        "unknown"
    );

    // gh is not installed at all.
    let mut command = ord_command(
        &ord,
        &[
            "rehearse",
            "inventory",
            "--json",
            "--github",
            "acme/widgets",
        ],
    );
    command.env("ORD_GH", tools.path().join("absent"));
    let out = command.output().unwrap();
    assert!(out.status.success(), "{out:?}");
    assert_eq!(
        state_of(&stdout(&out), "github-pr", "acme/widgets"),
        "unknown"
    );

    // A value that could pass as a gh option is refused.
    let bad = ord_command(&ord, &["rehearse", "inventory", "--github=-x/y"])
        .output()
        .unwrap();
    assert_eq!(bad.status.code(), Some(1));
}

fn standalone(name: &str) -> OrdHarness {
    STANDALONE
        .get_or_init(|| {
            RepoTemplate::sharing_keys("m9-inv-standalone-template", shared_keys(), |ord| {
                init_in_process(
                    ord,
                    &pqvcs_cli::commands::init::InitArgs {
                        git: false,
                        no_git: true,
                        strict: false,
                        sha512: false,
                        directory: None,
                    },
                );
                fs::write(ord.work().join("a.txt"), b"a\n").unwrap();
                save_message_in_process(ord, "a", false);
            })
        })
        .instantiate(name)
}

fn many(ord: &OrdHarness, count: usize, extra: &[&str]) -> String {
    let names: Vec<String> = (0..count)
        .map(|n| format!("--candidate=zz{n:05}"))
        .collect();
    let mut args = vec!["rehearse", "inventory", "--json"];
    args.extend(names.iter().map(String::as_str));
    args.extend_from_slice(extra);
    let out = pqvcs_cli_test_support::git::run_ord_in_process(ord, &args);
    assert!(out.status.success(), "{out:?}");
    stdout(&out)
}

#[test]
fn m9_rehearse_inventory_lists_1024_candidates_and_reports_truncation_at_1025() {
    let ord = standalone("m9-inv-bound");
    // The repository also has the ord branch `main`, which sorts last.
    let full = many(&ord, 1023, &["--limit", "1024"]);
    assert!(full.contains("\"truncated\":false"));
    assert!(full.contains("\"omitted\":0"));
    assert_eq!(rows(&full).len(), 1024);

    let cut = many(&ord, 1024, &["--limit", "1024"]);
    assert!(cut.contains("\"truncated\":true"));
    assert!(cut.contains("\"omitted\":1"));
    assert!(cut.contains("\"total\":1025"));
    assert_eq!(
        rows(&cut).iter().filter(|r| r.0 == "explicit").count(),
        1024
    );
    assert!(rows(&cut).iter().all(|r| r.0 == "explicit"));

    // The default bound is 256.
    let default = many(&ord, 300, &[]);
    assert!(default.contains("\"limit\":256"));
    assert!(default.contains("\"omitted\":45"));

    let over = ord_command(&ord, &["rehearse", "inventory", "--limit", "1025"])
        .output()
        .unwrap();
    assert!(!over.status.success());
}

#[test]
fn m9_rehearse_inventory_order_is_identical_across_runs_and_independent_of_argument_order() {
    let ord = colocated("m9-inv-order");
    git_ok(&ord, &["branch", "Zed"]);
    git_ok(&ord, &["branch", "alpha"]);
    let first = stdout(&inventory(
        &ord,
        &["--candidate", "zz2", "--candidate", "zz1"],
    ));
    let second = stdout(&inventory(
        &ord,
        &["--candidate", "zz1", "--candidate", "zz2"],
    ));
    assert_eq!(first, second);
    let names: Vec<String> = rows(&first).into_iter().map(|row| row.1).collect();
    let git_refs: Vec<&String> = names.iter().filter(|n| n.starts_with("refs/")).collect();
    // Byte order, not locale order: uppercase sorts before lowercase.
    let mut sorted = git_refs.clone();
    sorted.sort();
    assert_eq!(git_refs, sorted);
    assert!(names.iter().position(|n| n == "zz1") < names.iter().position(|n| n == "zz2"));
}

#[test]
fn m9_rehearse_inventory_leaves_the_working_tree_ord_directory_git_and_refs_unchanged() {
    let ord = colocated("m9-inv-readonly");
    git_ok(&ord, &["branch", "extra"]);
    let tools = TestDir::new_executable("m9-inv-readonly-gh");
    let gh = fake_gh(tools.path(), "", 1);
    fs::write(ord.work().join("dirty.txt"), b"unsaved\n").unwrap();

    let before = tree_digest(&ord.work());
    for extra in [
        &[][..],
        &["--candidate", "feature", "--candidate", "no-such-thing"][..],
        &["--candidate", "main", "--limit", "1"][..],
        &["--github", "acme/widgets"][..],
    ] {
        for json in [true, false] {
            let mut args = vec!["rehearse", "inventory"];
            if json {
                args.push("--json");
            }
            args.extend_from_slice(extra);
            let mut command = ord_command(&ord, &args);
            command.env("ORD_GH", &gh);
            let out = command.output().unwrap();
            assert!(out.status.success(), "{out:?}");
            let after = tree_digest(&ord.work());
            assert_eq!(
                digest_diff(&before, &after),
                Vec::<String>::new(),
                "{args:?} changed the repository"
            );
        }
    }
    assert!(ord.work().join("dirty.txt").exists());

    let plain = standalone("m9-inv-readonly-standalone");
    let before = tree_digest(&plain.work());
    pqvcs_cli_test_support::git::ok_ord_in_process(
        &plain,
        &["rehearse", "inventory", "--candidate", "@-"],
    );
    assert_eq!(
        digest_diff(&before, &tree_digest(&plain.work())),
        Vec::<String>::new()
    );
}

#[cfg(unix)]
#[test]
fn m9_rehearse_pr_inspects_metadata_and_diff_read_only() {
    use std::os::unix::fs::PermissionsExt;

    let ord = colocated("m9-rehearse-pr");
    let tools = TestDir::new_executable("m9-rehearse-pr-gh");
    let gh = tools.path().join("fake-gh.sh");
    let script = r#"#!/bin/sh
set -eu
if [ "${GH_PROMPT_DISABLED:-}" != "1" ]; then
  echo "GH_PROMPT_DISABLED not set" >&2
  exit 2
fi
if [ "$1" = "pr" ] && [ "$2" = "view" ]; then
  printf '42\tAdd native review\tOPEN\talice\tmain\tfeat/review\t0123456789abcdef\thttps://github.com/acme/widgets/pull/42\tSummary line 1\\nSummary line 2\n'
  exit 0
fi
if [ "$1" = "pr" ] && [ "$2" = "diff" ]; then
  printf 'diff --git a/app.txt b/app.txt\n--- a/app.txt\n+++ b/app.txt\n@@ -1 +1 @@\n-one\n+two\n'
  exit 0
fi
echo "unexpected gh args: $*" >&2
exit 1
"#;
    fs::write(&gh, script).unwrap();
    fs::set_permissions(&gh, fs::Permissions::from_mode(0o755)).unwrap();

    let before = tree_digest(&ord.work());

    // Human-readable output includes metadata and diff.
    let out = ord_command(&ord, &["rehearse", "pr", "42", "--github", "acme/widgets"])
        .env("ORD_GH", &gh)
        .output()
        .unwrap();
    assert!(out.status.success(), "{out:?}");
    let text = stdout(&out);
    assert!(text.contains("PR #42: Add native review"), "{text}");
    assert!(text.contains("Author: alice"), "{text}");
    assert!(text.contains("Refs:   main <- feat/review"), "{text}");
    assert!(text.contains("Summary line 1\nSummary line 2"), "{text}");
    assert!(text.contains("diff --git a/app.txt b/app.txt"), "{text}");

    // `--no-diff` omits diff.
    let no_diff = ord_command(
        &ord,
        &[
            "rehearse",
            "pr",
            "42",
            "--github",
            "acme/widgets",
            "--no-diff",
        ],
    )
    .env("ORD_GH", &gh)
    .output()
    .unwrap();
    assert!(no_diff.status.success(), "{no_diff:?}");
    let no_diff_text = stdout(&no_diff);
    assert!(
        no_diff_text.contains("PR #42: Add native review"),
        "{no_diff_text}"
    );
    assert!(!no_diff_text.contains("diff --git"), "{no_diff_text}");

    // `--json` emits CLI v1 envelope with metadata and diff.
    let json_out = ord_command(
        &ord,
        &["rehearse", "pr", "42", "--github", "acme/widgets", "--json"],
    )
    .env("ORD_GH", &gh)
    .output()
    .unwrap();
    assert!(json_out.status.success(), "{json_out:?}");
    let json_text = stdout(&json_out);
    assert!(
        json_text.contains("\"command\":\"rehearse pr\""),
        "{json_text}"
    );
    assert!(json_text.contains("\"number\":42"), "{json_text}");
    assert!(
        json_text.contains("\"title\":\"Add native review\""),
        "{json_text}"
    );
    assert!(json_text.contains("\"diff\":\"diff --git"), "{json_text}");

    // Rejects invalid repo spec and PR number 0.
    let bad_repo = ord_command(&ord, &["rehearse", "pr", "42", "--github", "--evil"])
        .env("ORD_GH", &gh)
        .output()
        .unwrap();
    assert!(!bad_repo.status.success());

    let bad_num = ord_command(&ord, &["rehearse", "pr", "0", "--github", "acme/widgets"])
        .env("ORD_GH", &gh)
        .output()
        .unwrap();
    assert!(!bad_num.status.success());

    // Repository is completely untouched.
    assert_eq!(
        digest_diff(&before, &tree_digest(&ord.work())),
        Vec::<String>::new()
    );
}

fn strip_ansi(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut chars = s.chars().peekable();
    while let Some(ch) = chars.next() {
        if ch == '\x1b' && chars.peek() == Some(&'[') {
            chars.next();
            for c in chars.by_ref() {
                if c == 'm' {
                    break;
                }
            }
        } else {
            out.push(ch);
        }
    }
    out
}

#[test]
fn m9_rehearse_inventory_styling_color_always_and_never() {
    let ord = colocated("m9-inv-color");

    let piped = ord_command(&ord, &["rehearse", "inventory"])
        .output()
        .unwrap();
    assert!(piped.status.success(), "{piped:?}");
    assert!(!piped.stdout.contains(&0x1b));

    let never = ord_command(&ord, &["--color=never", "rehearse", "inventory"])
        .output()
        .unwrap();
    assert!(never.status.success(), "{never:?}");
    assert!(!never.stdout.contains(&0x1b));
    assert_eq!(piped.stdout, never.stdout);

    let always = ord_command(&ord, &["--color=always", "rehearse", "inventory"])
        .output()
        .unwrap();
    assert!(always.status.success(), "{always:?}");
    assert!(always.stdout.contains(&0x1b));
    assert_eq!(strip_ansi(&stdout(&always)), stdout(&never));

    let json_plain = inventory(&ord, &[]);
    let mut json_forced_cmd =
        ord_command(&ord, &["--color=always", "rehearse", "inventory", "--json"]);
    json_forced_cmd
        .env("CLICOLOR_FORCE", "1")
        .env("ORD_PAGER", "/nonexistent-ord-pager")
        .env_remove("NO_COLOR");
    let json_forced = json_forced_cmd.output().unwrap();
    assert!(json_forced.status.success(), "{json_forced:?}");
    assert!(!json_forced.stdout.contains(&0x1b));
    assert_eq!(json_forced.stdout, json_plain.stdout);
}

#[cfg(unix)]
#[test]
fn m9_rehearse_pr_auto_detects_github_and_gitlab_remotes_read_only() {
    use std::os::unix::fs::PermissionsExt;

    // 1. Auto-detect GitHub remote without `--github`.
    let gh_ord = colocated("m9-rehearse-pr-autodetect-gh");
    git_ok(
        &gh_ord,
        &["remote", "add", "origin", "git@github.com:acme/widgets.git"],
    );
    let tools = TestDir::new_executable("m9-rehearse-pr-autodetect-tools");
    let gh = tools.path().join("fake-gh.sh");
    fs::write(
        &gh,
        r#"#!/bin/sh
set -eu
if [ "$1" = "pr" ] && [ "$2" = "view" ]; then
  printf '42\tAuto GH PR\tOPEN\talice\tmain\tfeat/auto\t0123456789abcdef\thttps://github.com/acme/widgets/pull/42\tBody\n'
  exit 0
fi
if [ "$1" = "pr" ] && [ "$2" = "diff" ]; then
  printf 'diff --git a/a b/a\n+gh\n'
  exit 0
fi
exit 1
"#,
    )
    .unwrap();
    fs::set_permissions(&gh, fs::Permissions::from_mode(0o755)).unwrap();

    let gh_before = tree_digest(&gh_ord.work());
    let gh_out = ord_command(&gh_ord, &["rehearse", "pr", "42", "--json"])
        .env("ORD_GH", &gh)
        .output()
        .unwrap();
    assert!(gh_out.status.success(), "{gh_out:?}");
    let gh_json = stdout(&gh_out);
    assert!(gh_json.contains("\"forge\":\"github\""), "{gh_json}");
    assert!(gh_json.contains("\"repo\":\"acme/widgets\""), "{gh_json}");
    assert!(gh_json.contains("\"title\":\"Auto GH PR\""), "{gh_json}");
    assert_eq!(
        digest_diff(&gh_before, &tree_digest(&gh_ord.work())),
        Vec::<String>::new()
    );

    // 2. Auto-detect GitLab remote without `--github` or `--forge`.
    let gl_ord = colocated("m9-rehearse-pr-autodetect-gl");
    git_ok(
        &gl_ord,
        &[
            "remote",
            "add",
            "origin",
            "https://gitlab.com/acme/team/widgets.git",
        ],
    );
    let glab = tools.path().join("fake-glab.sh");
    fs::write(
        &glab,
        r#"#!/bin/sh
set -eu
if [ "$1" = "mr" ] && [ "$2" = "view" ]; then
  printf '{"iid":19,"title":"Auto GL MR","state":"opened","author":{"username":"bob"},"target_branch":"main","source_branch":"feat/gl","sha":"abcdef0123456789","web_url":"https://gitlab.com/acme/team/widgets/-/merge_requests/19","description":"GL body","draft":false}\n'
  exit 0
fi
if [ "$1" = "mr" ] && [ "$2" = "diff" ]; then
  printf 'diff --git a/a b/a\n+gl\n'
  exit 0
fi
exit 1
"#,
    )
    .unwrap();
    fs::set_permissions(&glab, fs::Permissions::from_mode(0o755)).unwrap();

    let gl_before = tree_digest(&gl_ord.work());
    let gl_out = ord_command(&gl_ord, &["rehearse", "pr", "19", "--json"])
        .env("ORD_GLAB", &glab)
        .output()
        .unwrap();
    assert!(gl_out.status.success(), "{gl_out:?}");
    let gl_json = stdout(&gl_out);
    assert!(gl_json.contains("\"forge\":\"gitlab\""), "{gl_json}");
    assert!(
        gl_json.contains("\"repo\":\"acme/team/widgets\""),
        "{gl_json}"
    );
    assert!(gl_json.contains("\"title\":\"Auto GL MR\""), "{gl_json}");
    assert_eq!(
        digest_diff(&gl_before, &tree_digest(&gl_ord.work())),
        Vec::<String>::new()
    );
}

#[cfg(unix)]
#[test]
fn m9_rehearse_inventory_forge_opt_in_auto_detects_gitlab_and_stays_offline_by_default() {
    use std::os::unix::fs::PermissionsExt;

    let ord = colocated("m9-inv-forge-gl");
    git_ok(
        &ord,
        &[
            "remote",
            "add",
            "origin",
            "https://gitlab.com/acme/widgets.git",
        ],
    );
    let head_sha = git_text(&ord, &["rev-parse", "HEAD"]);
    let head_sha = head_sha.trim().to_owned();

    let tools = TestDir::new_executable("m9-inv-forge-gl-tools");
    let marker = tools.path().join("glab-called.marker");
    let glab = tools.path().join("fake-glab.sh");
    fs::write(
        &glab,
        format!(
            r#"#!/bin/sh
set -eu
touch "{marker}"
if [ "$1" = "mr" ] && [ "$2" = "list" ]; then
  printf '[{{"iid":77,"title":"GL MR","state":"opened","author":{{"username":"bob"}},"target_branch":"main","source_branch":"feat/gl","sha":"{sha}","web_url":"https://gitlab.com/acme/widgets/-/merge_requests/77"}}]\n'
  exit 0
fi
exit 1
"#,
            marker = marker.display(),
            sha = head_sha
        ),
    )
    .unwrap();
    fs::set_permissions(&glab, fs::Permissions::from_mode(0o755)).unwrap();

    // Without `--forge` or `--github`, `ord rehearse inventory` stays strictly offline.
    let offline = ord_command(&ord, &["rehearse", "inventory", "--json"])
        .env("ORD_GLAB", &glab)
        .output()
        .unwrap();
    assert!(offline.status.success(), "{offline:?}");
    assert!(
        !marker.exists(),
        "default inventory must stay offline even with a GitLab remote"
    );

    // With `--forge`, `ord rehearse inventory` auto-detects GitLab and lists gitlab-mr candidates.
    let before = tree_digest(&ord.work());
    let online = ord_command(&ord, &["rehearse", "inventory", "--forge", "--json"])
        .env("ORD_GLAB", &glab)
        .output()
        .unwrap();
    assert!(online.status.success(), "{online:?}");
    assert!(marker.exists(), "expected --forge to invoke glab");
    let online_json = stdout(&online);
    assert!(
        online_json.contains("\"source\":\"gitlab-mr\""),
        "{online_json}"
    );
    assert!(
        online_json.contains("\"name\":\"#77 feat/gl\""),
        "{online_json}"
    );
    assert_eq!(
        digest_diff(&before, &tree_digest(&ord.work())),
        Vec::<String>::new()
    );
}
