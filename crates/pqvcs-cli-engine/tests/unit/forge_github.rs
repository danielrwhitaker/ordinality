use pqvcs_cli_engine::forge::github::parse_pr_list;
use pqvcs_cli_engine::forge::github::GitHubAdapter;
use pqvcs_cli_engine::forge::CreateChangeRequest;
use pqvcs_cli_engine::forge::ForgeKind;
use pqvcs_cli_engine::forge::ForgeTarget;
use pqvcs_cli_engine::forge::MergeMethod;
use pqvcs_cli_engine::forge::MergeRequestOptions;
use pqvcs_cli_engine::forge::PlannedForgeOp;

#[test]
fn plans_github_commands_for_dry_run() {
    let target = ForgeTarget {
        kind: ForgeKind::GitHub,
        host: None,
        repo: "acme/widgets".to_owned(),
    };
    let create = CreateChangeRequest {
        title: "Stack 1".to_owned(),
        body: "Details".to_owned(),
        base_ref: "main".to_owned(),
        head_ref: "feat/one".to_owned(),
        draft: true,
    };
    let cmd = GitHubAdapter.plan_command(&target, PlannedForgeOp::Create(&create));
    assert_eq!(
        cmd,
        vec![
            "gh",
            "pr",
            "create",
            "--repo",
            "acme/widgets",
            "--base",
            "main",
            "--head",
            "feat/one",
            "--title",
            "Stack 1",
            "--body",
            "Details",
            "--draft"
        ]
    );

    let merge = MergeRequestOptions {
        number: 42,
        method: MergeMethod::Squash,
        delete_branch: true,
        auto: true,
    };
    let merge_cmd = GitHubAdapter.plan_command(&target, PlannedForgeOp::Merge(&merge));
    assert_eq!(
        merge_cmd,
        vec![
            "gh",
            "pr",
            "merge",
            "42",
            "--repo",
            "acme/widgets",
            "--squash",
            "--delete-branch",
            "--auto"
        ]
    );
}

#[test]
fn parses_legacy_three_column_and_full_tsv_list() {
    let legacy = parse_pr_list("7\tABCDEF\tfeat/one\n").unwrap();
    assert_eq!(legacy.len(), 1);
    assert_eq!(legacy[0].number, 7);
    assert_eq!(legacy[0].head_oid, "abcdef");
    assert_eq!(legacy[0].head_ref, "feat/one");

    let full = parse_pr_list(
        "42\tAdd PRs\tOPEN\talice\tmain\tfeat/pr\t1234AB\thttps://github.com/a/b/pull/42\n",
    )
    .unwrap();
    assert_eq!(full[0].number, 42);
    assert_eq!(full[0].title, "Add PRs");
    assert_eq!(full[0].base_ref, "main");
    assert_eq!(full[0].head_ref, "feat/pr");
}
