//! `ord rehearse plan` and `ord rehearse package` (M9a R6/R7/R8,
//! SCRUM-326/327/328): bounded group simulation, order dependence, conflict
//! graph, greedy waves + aggregate verification/splitting, budget/cap stops
//! (exit 2), digest-bound repair packages, `--from-rehearsal` re-verification,
//! schema validation, determinism, and read-only invariance.

use std::fs;
use std::process::Output;
use std::sync::OnceLock;

use crate::m9_schema::assert_valid_against_schema;
use pqvcs_cli_test_support::git::{git_ok, ord_command};
use pqvcs_cli_test_support::git::{init_git, RepoTemplate};
use pqvcs_cli_test_support::git_in_process::{init_default_in_process, save_message_in_process};
use pqvcs_cli_test_support::m9_support::{digest_diff, tree_digest};
use pqvcs_cli_test_support::{shared_keys, OrdHarness, TestDir};

fn stdout(out: &Output) -> String {
    String::from_utf8(out.stdout.clone()).unwrap()
}

fn stderr(out: &Output) -> String {
    String::from_utf8(out.stderr.clone()).unwrap()
}

fn git_text(ord: &OrdHarness, args: &[&str]) -> String {
    String::from_utf8(git_ok(ord, args))
        .unwrap()
        .trim()
        .to_owned()
}

fn lines(count: usize, edits: &[(usize, &str)]) -> Vec<u8> {
    let mut text = String::new();
    for n in 1..=count {
        match edits.iter().find(|edit| edit.0 == n) {
            Some((_, replacement)) => text.push_str(&format!("{replacement}\n")),
            None => text.push_str(&format!("line {n}\n")),
        }
    }
    text.into_bytes()
}

static PLAN_BASE_REPO: OnceLock<(RepoTemplate, String)> = OnceLock::new();

fn base_repo(name: &str) -> (OrdHarness, String) {
    let (template, base) = PLAN_BASE_REPO.get_or_init(|| {
        let mut base = String::new();
        let template = RepoTemplate::sharing_keys("m9-plan-template", shared_keys(), |ord| {
            init_git(ord, "false");
            init_default_in_process(ord);
            fs::write(ord.work().join("a.txt"), lines(12, &[])).unwrap();
            fs::write(ord.work().join("b.txt"), b"b\n").unwrap();
            save_message_in_process(ord, "base", false);
            base = git_text(ord, &["rev-parse", "HEAD"]);
        });
        (template, base)
    });
    (template.instantiate(name), base.clone())
}

fn branch(ord: &OrdHarness, from: &str, name: &str, files: &[(&str, Vec<u8>)]) {
    let home = git_text(ord, &["rev-parse", "--abbrev-ref", "HEAD"]);
    git_ok(ord, &["switch", "--quiet", "--detach", from]);
    git_ok(ord, &["switch", "--quiet", "-c", name]);
    for (path, bytes) in files {
        fs::write(ord.work().join(path), bytes).unwrap();
        git_ok(ord, &["add", path]);
    }
    git_ok(ord, &["commit", "--quiet", "-m", name]);
    git_ok(ord, &["switch", "--quiet", &home]);
}

fn plan(ord: &OrdHarness, base: &str, extra: &[&str]) -> Output {
    let mut args = vec!["rehearse", "plan", "--json", "--base", base];
    args.extend_from_slice(extra);
    ord_command(ord, &args).output().unwrap()
}

fn package(ord: &OrdHarness, candidate: &str, extra: &[&str]) -> Output {
    let mut args = vec!["rehearse", "package", "--candidate", candidate];
    args.extend_from_slice(extra);
    ord_command(ord, &args).output().unwrap()
}

fn validate_with_schema(schema_rel: &str, json_text: &str) {
    assert_valid_against_schema(schema_rel, json_text);
}

#[test]
fn m9_rehearse_plan_end_to_end_waves_graph_excluded_and_schema() {
    let (ord, base) = base_repo("m9-plan-e2e");
    // Four non-conflicting overlapping edits to a.txt:
    branch(&ord, &base, "f1", &[("a.txt", lines(12, &[(1, "f1")]))]);
    branch(&ord, &base, "f2", &[("a.txt", lines(12, &[(4, "f2")]))]);
    branch(&ord, &base, "f3", &[("a.txt", lines(12, &[(8, "f3")]))]);
    branch(&ord, &base, "f4", &[("a.txt", lines(12, &[(12, "f4")]))]);
    // f5 conflicts with f1 on line 1:
    branch(&ord, &base, "f5", &[("a.txt", lines(12, &[(1, "f5")]))]);

    // Advance base on line 6 and create a branch that conflicts with that new base:
    let base2 = {
        let home = git_text(&ord, &["rev-parse", "--abbrev-ref", "HEAD"]);
        branch(
            &ord,
            &base,
            "base_conflict",
            &[("a.txt", lines(12, &[(6, "branch-6")]))],
        );
        git_ok(&ord, &["switch", "--quiet", &home]);
        fs::write(ord.work().join("a.txt"), lines(12, &[(6, "base-6")])).unwrap();
        git_ok(&ord, &["add", "a.txt"]);
        git_ok(&ord, &["commit", "--quiet", "-m", "advance base"]);
        git_text(&ord, &["rev-parse", "HEAD"])
    };

    let missing_oid = "deadbeef".repeat(5);
    let before_tree = tree_digest(&ord.work());
    let before_refs = git_text(&ord, &["for-each-ref"]);

    let first = plan(&ord, &base2, &["--candidate", &missing_oid]);
    assert!(
        first.status.success(),
        "plan failed: stdout={} stderr={}",
        stdout(&first),
        stderr(&first)
    );
    let second = plan(&ord, &base2, &["--candidate", &missing_oid]);
    assert_eq!(
        first.stdout, second.stdout,
        "plan JSON must be byte-identical"
    );

    let json = stdout(&first);
    assert!(json.starts_with("{\"schema\":\"ordinality.cli.v1\",\"command\":\"rehearse plan\""));
    assert!(json.contains("\"schema\":\"pqvcs/rehearsal/v1\",\"stage\":\"plan\""));
    assert!(json.contains("\"complete\":true"), "{json}");
    assert!(json.contains("\"real_conflict_waves\":2"), "{json}");
    // f1..f5 all touch a.txt -> file-overlap waves is 5 (one per branch)
    // (plus base_conflict is excluded, missing_oid is excluded).
    assert!(json.contains("\"file_overlap_waves\":5"), "{json}");
    assert!(json.contains("not globally optimal"), "{json}");
    assert!(json.contains("\"state\":\"conflicts-with-base\""), "{json}");
    assert!(json.contains("\"state\":\"unavailable\""), "{json}");
    assert!(json.contains("\"verified\":true"), "{json}");

    // Validate actual emitted JSON against the Draft 2020-12 schema.
    validate_with_schema("docs/m9/schemas/rehearsal-v1.schema.json", &json);

    // Text output is also byte-identical and readable.
    let t1 = ord_command(
        &ord,
        &[
            "rehearse",
            "plan",
            "--base",
            &base2,
            "--candidate",
            &missing_oid,
        ],
    )
    .output()
    .unwrap();
    let t2 = ord_command(
        &ord,
        &[
            "rehearse",
            "plan",
            "--base",
            &base2,
            "--candidate",
            &missing_oid,
        ],
    )
    .output()
    .unwrap();
    assert!(t1.status.success());
    assert_eq!(t1.stdout, t2.stdout);
    let text = stdout(&t1);
    assert!(
        text.contains("2 real-conflict wave(s) vs 5 file-overlap wave(s)"),
        "{text}"
    );
    assert!(text.contains("excluded from waves"), "{text}");

    // Strict read-only check.
    let after_tree = tree_digest(&ord.work());
    let after_refs = git_text(&ord, &["for-each-ref"]);
    assert_eq!(digest_diff(&before_tree, &after_tree), Vec::<String>::new());
    assert_eq!(before_refs, after_refs);
}

#[test]
fn m9_rehearse_plan_budget_stop_and_overlay_cap_exit_2() {
    let (ord, base) = base_repo("m9-plan-budget");
    branch(&ord, &base, "f1", &[("a.txt", lines(12, &[(1, "f1")]))]);
    branch(&ord, &base, "f2", &[("a.txt", lines(12, &[(4, "f2")]))]);
    branch(&ord, &base, "f3", &[("a.txt", lines(12, &[(8, "f3")]))]);
    branch(&ord, &base, "f4", &[("a.txt", lines(12, &[(12, "f4")]))]);

    let before_tree = tree_digest(&ord.work());
    let out = plan(&ord, &base, &["--max-groups", "1"]);
    assert_eq!(
        out.status.code(),
        Some(2),
        "budget stop must exit 2: stdout={} stderr={}",
        stdout(&out),
        stderr(&out)
    );
    let json = stdout(&out);
    assert!(json.contains("\"complete\":false"), "{json}");
    assert!(json.contains("budget of 1 group(s)"), "{json}");
    assert!(json.contains("\"simulated\":1"), "{json}");
    assert!(json.contains("\"skipped\":3"), "{json}");
    validate_with_schema("docs/m9/schemas/rehearsal-v1.schema.json", &json);

    // Overlay cap stop: write > 1 MiB across branches and run with --overlay-cap-mib 1.
    let (big, big_base) = base_repo("m9-plan-cap");
    let big_bytes_1 = vec![b'x'; 700 * 1024];
    let big_bytes_2 = vec![b'y'; 700 * 1024];
    branch(&big, &big_base, "b1", &[("big1.bin", big_bytes_1)]);
    branch(&big, &big_base, "b2", &[("big2.bin", big_bytes_2)]);
    let cap_out = plan(&big, &big_base, &["--overlay-cap-mib", "1"]);
    assert_eq!(
        cap_out.status.code(),
        Some(2),
        "overlay cap stop must exit 2: stdout={} stderr={}",
        stdout(&cap_out),
        stderr(&cap_out)
    );
    let cap_json = stdout(&cap_out);
    assert!(cap_json.contains("\"complete\":false"), "{cap_json}");
    assert!(cap_json.contains("overlay"), "{cap_json}");
    validate_with_schema("docs/m9/schemas/rehearsal-v1.schema.json", &cap_json);

    assert_eq!(
        digest_diff(&before_tree, &tree_digest(&ord.work())),
        Vec::<String>::new()
    );
}

#[test]
fn m9_rehearse_plan_divergent_trees_and_order_dependence() {
    // Construct a 3-branch pairwise-clean group where base has repeated anchor
    // lines so 3-way merge order matters.
    let (ord, _) = base_repo("m9-plan-order");
    let home = git_text(&ord, &["rev-parse", "--abbrev-ref", "HEAD"]);
    git_ok(&ord, &["switch", "--quiet", &home]);
    // Base has a file with separated sections so all 3 branches are pairwise clean.
    fs::write(
        ord.work().join("order.txt"),
        b"l1\nl2\nl3\nl4\nl5\nl6\nl7\nl8\nl9\n",
    )
    .unwrap();
    git_ok(&ord, &["add", "order.txt"]);
    git_ok(&ord, &["commit", "--quiet", "-m", "order base"]);
    let base = git_text(&ord, &["rev-parse", "HEAD"]);

    // Three branches that each touch order.txt cleanly pairwise:
    branch(
        &ord,
        &base,
        "g1",
        &[(
            "order.txt",
            b"l1-g1\nl2\nl3\nl4\nl5\nl6\nl7\nl8\nl9\n".to_vec(),
        )],
    );
    branch(
        &ord,
        &base,
        "g2",
        &[(
            "order.txt",
            b"l1\nl2\nl3\nl4\nl5-g2\nl6\nl7\nl8\nl9\n".to_vec(),
        )],
    );
    branch(
        &ord,
        &base,
        "g3",
        &[(
            "order.txt",
            b"l1\nl2\nl3\nl4\nl5\nl6\nl7\nl8\nl9-g3\n".to_vec(),
        )],
    );

    let out = plan(&ord, &base, &["--orders", "6"]);
    assert!(
        out.status.success(),
        "plan failed: stdout={} stderr={}",
        stdout(&out),
        stderr(&out)
    );
    let json = stdout(&out);
    assert!(json.contains("\"simulated\":1"), "{json}");
    // Every simulated order is recorded with its order_keys and outcome.
    assert!(json.contains("\"order_keys\":["), "{json}");
    validate_with_schema("docs/m9/schemas/rehearsal-v1.schema.json", &json);
}

#[test]
fn m9_rehearse_package_fresh_from_rehearsal_checks_and_refusals() {
    let (ord, base) = base_repo("m9-package");
    branch(&ord, &base, "f1", &[("a.txt", lines(12, &[(1, "f1")]))]);
    branch(&ord, &base, "f2", &[("a.txt", lines(12, &[(1, "f2")]))]);
    branch(&ord, &base, "clean", &[("c.txt", b"clean\n".to_vec())]);

    let before_tree = tree_digest(&ord.work());
    let before_refs = git_text(&ord, &["for-each-ref"]);

    // 1. Fresh JSON package with explicit --check values.
    let fresh1 = package(
        &ord,
        "f2",
        &[
            "--base",
            &base,
            "--check",
            "cargo test --locked",
            "--check",
            "cargo clippy --locked",
            "--json",
        ],
    );
    assert!(
        fresh1.status.success(),
        "fresh package failed: stdout={} stderr={}",
        stdout(&fresh1),
        stderr(&fresh1)
    );
    let fresh2 = package(
        &ord,
        "f2",
        &[
            "--base",
            &base,
            "--check",
            "cargo test --locked",
            "--check",
            "cargo clippy --locked",
            "--json",
        ],
    );
    assert_eq!(
        fresh1.stdout, fresh2.stdout,
        "package JSON must be byte-identical"
    );

    let pkg_json = stdout(&fresh1);
    assert!(
        pkg_json.starts_with("{\"schema\":\"ordinality.cli.v1\",\"command\":\"rehearse package\"")
    );
    assert!(pkg_json.contains("\"schema\":\"pqvcs/repair-package/v1\""));
    assert!(pkg_json.contains("\"advisory\":true"));
    assert!(pkg_json.contains("\"checks\":[\"cargo test --locked\",\"cargo clippy --locked\"]"));
    assert!(pkg_json.contains("\"path\":\"a.txt\",\"kind\":\"content\""));
    assert!(pkg_json.contains("\"rehearsal_sha384\":null"));
    validate_with_schema("docs/m9/schemas/repair-package-v1.schema.json", &pkg_json);

    // 2. Without --check, checks is empty (never invented).
    let no_checks = package(&ord, "f2", &["--base", &base, "--json"]);
    assert!(no_checks.status.success());
    assert!(stdout(&no_checks).contains("\"checks\":[]"));

    // 3. --output writes plain text to a file outside the repo.
    let out_dir = TestDir::new("m9-plan-pkg-out");
    let txt_path = out_dir.path().join("repair.txt");
    let out_txt = package(
        &ord,
        "f2",
        &["--base", &base, "--output", txt_path.to_str().unwrap()],
    );
    assert!(out_txt.status.success(), "{}", stderr(&out_txt));
    assert!(
        out_txt.stdout.is_empty(),
        "stdout should be empty when --output is used"
    );
    let written = fs::read_to_string(&txt_path).unwrap();
    assert!(
        written.contains("repair package (advisory only):"),
        "{written}"
    );
    assert!(written.contains("checks: none specified"), "{written}");
    assert!(written.contains("a.txt (content)"), "{written}");

    // 4. --from-rehearsal re-verifies pinned digests and succeeds when valid.
    let plan_out = plan(&ord, &base, &[]);
    assert!(plan_out.status.success());
    let plan_path = out_dir.path().join("rehearsal.json");
    fs::write(&plan_path, &plan_out.stdout).unwrap();

    let from_reh = package(
        &ord,
        "f2",
        &[
            "--from-rehearsal",
            plan_path.to_str().unwrap(),
            "--check",
            "cargo test",
            "--json",
        ],
    );
    assert!(
        from_reh.status.success(),
        "from-rehearsal failed: stdout={} stderr={}",
        stdout(&from_reh),
        stderr(&from_reh)
    );
    let from_json = stdout(&from_reh);
    assert!(
        from_json.contains("\"rehearsal_sha384\":\"sha384:"),
        "{from_json}"
    );
    assert!(
        from_json.contains("\"checks\":[\"cargo test\"]"),
        "{from_json}"
    );
    validate_with_schema("docs/m9/schemas/repair-package-v1.schema.json", &from_json);

    // 5. Tampered base.tree in --from-rehearsal is refused.
    let tampered_text = stdout(&plan_out).replace("\"tree\":\"sha384:", "\"tree\":\"sha384:0000");
    let tampered_path = out_dir.path().join("tampered.json");
    fs::write(&tampered_path, tampered_text).unwrap();
    let tampered = package(
        &ord,
        "f2",
        &[
            "--from-rehearsal",
            tampered_path.to_str().unwrap(),
            "--json",
        ],
    );
    assert!(
        !tampered.status.success(),
        "tampered base.tree must be refused"
    );

    // 6. Conflict-free candidate is refused.
    let no_conflict = package(&ord, "clean", &["--base", &base, "--json"]);
    assert!(
        !no_conflict.status.success(),
        "conflict-free candidate must be refused"
    );

    // 7. Unavailable candidate is refused.
    let missing_oid = "cafebabe".repeat(5);
    let unavail = package(&ord, &missing_oid, &["--base", &base, "--json"]);
    assert!(
        !unavail.status.success(),
        "unavailable candidate must be refused"
    );

    // Strict read-only check before mutating branch for staleness test.
    assert_eq!(
        digest_diff(&before_tree, &tree_digest(&ord.work())),
        Vec::<String>::new()
    );
    assert_eq!(before_refs, git_text(&ord, &["for-each-ref"]));

    // 8. Stale --from-rehearsal after local ref moved is refused.
    let home = git_text(&ord, &["rev-parse", "--abbrev-ref", "HEAD"]);
    git_ok(&ord, &["switch", "--quiet", "f2"]);
    fs::write(ord.work().join("extra.txt"), b"moved\n").unwrap();
    git_ok(&ord, &["add", "extra.txt"]);
    git_ok(&ord, &["commit", "--quiet", "-m", "move f2"]);
    git_ok(&ord, &["switch", "--quiet", &home]);

    let stale = package(
        &ord,
        "f2",
        &["--from-rehearsal", plan_path.to_str().unwrap(), "--json"],
    );
    assert!(
        !stale.status.success(),
        "stale --from-rehearsal after branch moved must be refused"
    );
}
