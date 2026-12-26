use pqvcs_cli_engine::forge::validate_branch_name;
use pqvcs_cli_engine::forge::validate_host;
use pqvcs_cli_engine::forge::validate_pr_number;
use pqvcs_cli_engine::forge::validate_remote_name;
use pqvcs_cli_engine::forge::validate_repo_path;
use pqvcs_cli_engine::forge::ForgeKind;

#[test]
fn validates_repo_paths_and_rejects_flag_injection() {
    assert!(validate_repo_path(ForgeKind::GitHub, "Ordinality-Labs/ordinality").is_ok());
    assert!(validate_repo_path(ForgeKind::GitHub, "a/b/c").is_err());
    assert!(validate_repo_path(ForgeKind::GitHub, "--flag/repo").is_err());
    assert!(validate_repo_path(ForgeKind::GitHub, "owner/-repo").is_err());
    assert!(validate_repo_path(ForgeKind::GitHub, "owner/..").is_err());

    assert!(validate_repo_path(ForgeKind::GitLab, "group/project").is_ok());
    assert!(validate_repo_path(ForgeKind::GitLab, "group/sub/project").is_ok());
    assert!(validate_repo_path(ForgeKind::GitLab, "--flag/project").is_err());
    assert!(validate_repo_path(ForgeKind::GitLab, "group").is_err());
}

#[test]
fn validates_branch_host_remote_and_number() {
    assert!(validate_branch_name("feat/stack-1").is_ok());
    assert!(validate_branch_name("main").is_ok());
    assert!(validate_branch_name("--base").is_err());
    assert!(validate_branch_name("feat..bad").is_err());
    assert!(validate_branch_name("feat bad").is_err());
    assert!(validate_branch_name("feat.lock").is_err());

    assert!(validate_host("github.com").is_ok());
    assert!(validate_host("gitlab.corp.example:8443").is_ok());
    assert!(validate_host("--evil").is_err());
    assert!(validate_host("host/path").is_err());

    assert!(validate_remote_name("origin").is_ok());
    assert!(validate_remote_name("--upload-pack=evil").is_err());

    assert!(validate_pr_number(0).is_err());
    assert!(validate_pr_number(42).is_ok());
}
