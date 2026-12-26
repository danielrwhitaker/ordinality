use pqvcs_cli_engine::forge::remote::parse_remote_url;
use pqvcs_cli_engine::forge::remote::parse_repo_spec;
use pqvcs_cli_engine::forge::ForgeKind;
use pqvcs_cli_engine::forge::ForgeTarget;

#[test]
fn parses_github_ssh_and_https_urls() {
    assert_eq!(
        parse_remote_url("git@github.com:Ordinality-Labs/ordinality.git", None).unwrap(),
        ForgeTarget {
            kind: ForgeKind::GitHub,
            host: None,
            repo: "Ordinality-Labs/ordinality".to_owned(),
        }
    );
    assert_eq!(
        parse_remote_url("https://github.com/Ordinality-Labs/ordinality.git", None).unwrap(),
        ForgeTarget {
            kind: ForgeKind::GitHub,
            host: None,
            repo: "Ordinality-Labs/ordinality".to_owned(),
        }
    );
    assert_eq!(
        parse_remote_url("ssh://git@github.com/Ordinality-Labs/ordinality", None).unwrap(),
        ForgeTarget {
            kind: ForgeKind::GitHub,
            host: None,
            repo: "Ordinality-Labs/ordinality".to_owned(),
        }
    );
}

#[test]
fn parses_gitlab_nested_groups_and_self_hosted_urls() {
    assert_eq!(
        parse_remote_url("git@gitlab.com:acme/platform/core.git", None).unwrap(),
        ForgeTarget {
            kind: ForgeKind::GitLab,
            host: None,
            repo: "acme/platform/core".to_owned(),
        }
    );
    assert_eq!(
        parse_remote_url("https://gitlab.corp.example/team/sub/repo.git", None).unwrap(),
        ForgeTarget {
            kind: ForgeKind::GitLab,
            host: Some("gitlab.corp.example".to_owned()),
            repo: "team/sub/repo".to_owned(),
        }
    );
    assert_eq!(
        parse_remote_url(
            "ssh://git@git.internal.example:2222/org/service.git",
            Some(ForgeKind::GitHub)
        )
        .unwrap(),
        ForgeTarget {
            kind: ForgeKind::GitHub,
            host: Some("git.internal.example".to_owned()),
            repo: "org/service".to_owned(),
        }
    );
}

#[test]
fn rejects_unknown_host_without_override() {
    let err = parse_remote_url("https://git.internal.example/org/service.git", None).unwrap_err();
    assert!(err.to_string().contains("--forge"), "{err}");
}

#[test]
fn parses_explicit_repo_spec_with_and_without_host() {
    assert_eq!(
        parse_repo_spec(ForgeKind::GitHub, "ghe.corp.example/acme/app").unwrap(),
        ForgeTarget {
            kind: ForgeKind::GitHub,
            host: Some("ghe.corp.example".to_owned()),
            repo: "acme/app".to_owned(),
        }
    );
    assert_eq!(
        parse_repo_spec(ForgeKind::GitLab, "acme/sub/app").unwrap(),
        ForgeTarget {
            kind: ForgeKind::GitLab,
            host: None,
            repo: "acme/sub/app".to_owned(),
        }
    );
}
