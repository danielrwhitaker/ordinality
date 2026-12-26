use pqvcs_cli_engine::forge::gitlab::parse_mr_list_json;
use pqvcs_cli_engine::forge::gitlab::parse_mr_view_json;
use pqvcs_cli_engine::forge::gitlab::GitLabAdapter;
use pqvcs_cli_engine::forge::CreateChangeRequest;
use pqvcs_cli_engine::forge::ForgeKind;
use pqvcs_cli_engine::forge::ForgeTarget;
use pqvcs_cli_engine::forge::PlannedForgeOp;

#[test]
fn parses_gitlab_mr_list_and_view_json() {
    let list_json = r#"[{"iid":17,"title":"Add GitLab adapter","state":"opened","author":{"username":"bob"},"target_branch":"main","source_branch":"feat/gitlab","sha":"ABCDEF1234","web_url":"https://gitlab.com/acme/sub/repo/-/merge_requests/17"}]"#;
    let list = parse_mr_list_json(list_json).unwrap();
    assert_eq!(list.len(), 1);
    assert_eq!(list[0].number, 17);
    assert_eq!(list[0].state, "OPEN");
    assert_eq!(list[0].author, "bob");
    assert_eq!(list[0].base_ref, "main");
    assert_eq!(list[0].head_ref, "feat/gitlab");
    assert_eq!(list[0].head_oid, "abcdef1234");

    let view_json = r#"{"iid":17,"title":"Add GitLab adapter","state":"opened","author":{"username":"bob"},"target_branch":"main","source_branch":"feat/gitlab","sha":"ABCDEF1234","web_url":"https://gitlab.com/acme/sub/repo/-/merge_requests/17","description":"Body text","draft":true}"#;
    let view = parse_mr_view_json(view_json).unwrap();
    assert_eq!(view.number, 17);
    assert_eq!(view.body, "Body text");
    assert!(view.is_draft);
}

#[test]
fn plans_gitlab_commands_for_dry_run() {
    let target = ForgeTarget {
        kind: ForgeKind::GitLab,
        host: Some("gitlab.corp.example".to_owned()),
        repo: "team/app".to_owned(),
    };
    let req = CreateChangeRequest {
        title: "MR 1".to_owned(),
        body: "Desc".to_owned(),
        base_ref: "main".to_owned(),
        head_ref: "feat/a".to_owned(),
        draft: false,
    };
    assert_eq!(
        GitLabAdapter.plan_command(&target, PlannedForgeOp::Create(&req)),
        vec![
            "glab",
            "mr",
            "create",
            "--repo",
            "gitlab.corp.example/team/app",
            "--source-branch",
            "feat/a",
            "--target-branch",
            "main",
            "--title",
            "MR 1",
            "--description",
            "Desc",
            "--yes"
        ]
    );
}
