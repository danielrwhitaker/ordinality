//! GitLab forge adapter backed by the `glab` CLI (`ORD_GLAB`).

use std::process::{Command, Stdio};

use crate::error::CliError;
use crate::forge::github::extract_trailing_number;
use crate::forge::json_parse::{self, Value};
use crate::forge::{
    validate_branch_name, validate_list_state, validate_pr_number, ChangeRequestSummary,
    ChangeRequestView, CreateChangeRequest, ForgeAdapter, ForgeKind, ForgeTarget, MergeMethod,
    MergeRequestOptions, PlannedForgeOp, ReviewAction, ReviewRequest,
};

/// Environment variable overriding the `glab` executable (used in tests and custom installs).
pub(crate) const GLAB_ENV: &str = "ORD_GLAB";

/// GitLab adapter delegating to `glab` with interactive prompts disabled.
#[derive(Debug, Default, Clone, Copy)]
pub(crate) struct GitLabAdapter;

impl GitLabAdapter {
    fn run(&self, args: &[String]) -> Result<String, CliError> {
        let exe = crate::env::var_os(GLAB_ENV).unwrap_or_else(|| "glab".into());
        let mut command = Command::new(exe);
        command
            .args(args)
            .env("GLAB_NO_PROMPT", "1")
            .env("NO_PROMPT", "1")
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        crate::env::apply_to_command(&mut command);
        let output = command
            .output()
            .map_err(|error| CliError::Forge(format!("glab could not be started: {error}")))?;
        if !output.status.success() {
            let stderr = String::from_utf8_lossy(&output.stderr);
            let first = stderr.lines().next().unwrap_or("no message").trim();
            return Err(CliError::Forge(format!("glab failed: {first}")));
        }
        Ok(String::from_utf8_lossy(&output.stdout).into_owned())
    }
}

impl ForgeAdapter for GitLabAdapter {
    fn kind(&self) -> ForgeKind {
        ForgeKind::GitLab
    }

    fn list(
        &self,
        target: &ForgeTarget,
        state: &str,
        limit: usize,
    ) -> Result<Vec<ChangeRequestSummary>, CliError> {
        target.validate()?;
        validate_list_state(state)?;
        let mut args = vec![
            "mr".to_owned(),
            "list".to_owned(),
            "--repo".to_owned(),
            target.repo_arg(),
            "--per-page".to_owned(),
            limit.to_string(),
            "--output".to_owned(),
            "json".to_owned(),
        ];
        match state {
            "closed" => args.push("--closed".to_owned()),
            "merged" => args.push("--merged".to_owned()),
            "all" => args.push("--all".to_owned()),
            _ => {}
        }
        let stdout = self.run(&args)?;
        parse_mr_list_json(&stdout)
    }

    fn view(&self, target: &ForgeTarget, number: u64) -> Result<ChangeRequestView, CliError> {
        target.validate()?;
        validate_pr_number(number)?;
        let args = vec![
            "mr".to_owned(),
            "view".to_owned(),
            number.to_string(),
            "--repo".to_owned(),
            target.repo_arg(),
            "--output".to_owned(),
            "json".to_owned(),
        ];
        let stdout = self.run(&args)?;
        parse_mr_view_json(&stdout)
    }

    fn diff(&self, target: &ForgeTarget, number: u64) -> Result<String, CliError> {
        target.validate()?;
        validate_pr_number(number)?;
        let args = vec![
            "mr".to_owned(),
            "diff".to_owned(),
            number.to_string(),
            "--repo".to_owned(),
            target.repo_arg(),
        ];
        self.run(&args)
    }

    fn create(
        &self,
        target: &ForgeTarget,
        request: &CreateChangeRequest,
    ) -> Result<ChangeRequestView, CliError> {
        target.validate()?;
        validate_branch_name(&request.base_ref)?;
        validate_branch_name(&request.head_ref)?;
        let args = build_create_args(target, request);
        let stdout = self.run(&args)?;
        let trimmed = stdout.trim();
        if trimmed.starts_with('{') {
            return parse_mr_view_json(trimmed);
        }
        let url = trimmed
            .lines()
            .rev()
            .find(|line| {
                let l = line.trim();
                l.starts_with("http://") || l.starts_with("https://")
            })
            .or_else(|| trimmed.lines().rev().find(|line| !line.trim().is_empty()))
            .map(str::trim)
            .unwrap_or_default()
            .to_owned();
        let number = extract_trailing_number(&url).unwrap_or(0);
        Ok(ChangeRequestView {
            number,
            title: request.title.clone(),
            state: if request.draft {
                "DRAFT".to_owned()
            } else {
                "OPEN".to_owned()
            },
            author: String::new(),
            base_ref: request.base_ref.clone(),
            head_ref: request.head_ref.clone(),
            head_oid: String::new(),
            url,
            body: request.body.clone(),
            is_draft: request.draft,
        })
    }

    fn update_base(
        &self,
        target: &ForgeTarget,
        number: u64,
        base_ref: &str,
    ) -> Result<ChangeRequestView, CliError> {
        target.validate()?;
        validate_pr_number(number)?;
        validate_branch_name(base_ref)?;
        let args = build_update_base_args(target, number, base_ref);
        let stdout = self.run(&args)?;
        let trimmed = stdout.trim();
        if trimmed.starts_with('{') {
            return parse_mr_view_json(trimmed);
        }
        let url = trimmed
            .lines()
            .rev()
            .find(|line| {
                let l = line.trim();
                l.starts_with("http://") || l.starts_with("https://")
            })
            .unwrap_or_default()
            .trim()
            .to_owned();
        Ok(ChangeRequestView {
            number,
            title: String::new(),
            state: "OPEN".to_owned(),
            author: String::new(),
            base_ref: base_ref.to_owned(),
            head_ref: String::new(),
            head_oid: String::new(),
            url,
            body: String::new(),
            is_draft: false,
        })
    }

    fn review(&self, target: &ForgeTarget, request: &ReviewRequest) -> Result<(), CliError> {
        target.validate()?;
        validate_pr_number(request.number)?;
        let primary = build_review_args(target, request);
        let _ = self.run(&primary)?;
        if matches!(
            request.action,
            ReviewAction::Approve | ReviewAction::RequestChanges
        ) && let Some(body) = request.body.as_deref().filter(|b| !b.is_empty())
        {
            let note_args = build_note_args(target, request.number, body);
            let _ = self.run(&note_args)?;
        }
        Ok(())
    }

    fn merge(&self, target: &ForgeTarget, options: &MergeRequestOptions) -> Result<(), CliError> {
        target.validate()?;
        validate_pr_number(options.number)?;
        let args = build_merge_args(target, options);
        let _ = self.run(&args)?;
        Ok(())
    }

    fn plan_command(&self, target: &ForgeTarget, op: PlannedForgeOp<'_>) -> Vec<String> {
        let mut argv = vec!["glab".to_owned()];
        match op {
            PlannedForgeOp::Create(req) => argv.extend(build_create_args(target, req)),
            PlannedForgeOp::UpdateBase { number, base_ref } => {
                argv.extend(build_update_base_args(target, number, base_ref));
            }
            PlannedForgeOp::Review(req) => argv.extend(build_review_args(target, req)),
            PlannedForgeOp::Merge(opts) => argv.extend(build_merge_args(target, opts)),
        }
        argv
    }
}

fn build_create_args(target: &ForgeTarget, request: &CreateChangeRequest) -> Vec<String> {
    let mut args = vec![
        "mr".to_owned(),
        "create".to_owned(),
        "--repo".to_owned(),
        target.repo_arg(),
        "--source-branch".to_owned(),
        request.head_ref.clone(),
        "--target-branch".to_owned(),
        request.base_ref.clone(),
        "--title".to_owned(),
        request.title.clone(),
        "--description".to_owned(),
        request.body.clone(),
        "--yes".to_owned(),
    ];
    if request.draft {
        args.push("--draft".to_owned());
    }
    args
}

fn build_update_base_args(target: &ForgeTarget, number: u64, base_ref: &str) -> Vec<String> {
    vec![
        "mr".to_owned(),
        "update".to_owned(),
        number.to_string(),
        "--repo".to_owned(),
        target.repo_arg(),
        "--target-branch".to_owned(),
        base_ref.to_owned(),
    ]
}

fn build_review_args(target: &ForgeTarget, request: &ReviewRequest) -> Vec<String> {
    match request.action {
        ReviewAction::Approve => vec![
            "mr".to_owned(),
            "approve".to_owned(),
            request.number.to_string(),
            "--repo".to_owned(),
            target.repo_arg(),
        ],
        ReviewAction::RequestChanges => vec![
            "mr".to_owned(),
            "revoke".to_owned(),
            request.number.to_string(),
            "--repo".to_owned(),
            target.repo_arg(),
        ],
        ReviewAction::Comment => build_note_args(
            target,
            request.number,
            request.body.as_deref().unwrap_or_default(),
        ),
    }
}

fn build_note_args(target: &ForgeTarget, number: u64, body: &str) -> Vec<String> {
    vec![
        "mr".to_owned(),
        "note".to_owned(),
        number.to_string(),
        "--repo".to_owned(),
        target.repo_arg(),
        "--message".to_owned(),
        body.to_owned(),
    ]
}

fn build_merge_args(target: &ForgeTarget, options: &MergeRequestOptions) -> Vec<String> {
    let mut args = vec![
        "mr".to_owned(),
        "merge".to_owned(),
        options.number.to_string(),
        "--repo".to_owned(),
        target.repo_arg(),
        "--yes".to_owned(),
    ];
    match options.method {
        MergeMethod::Merge => {}
        MergeMethod::Squash => args.push("--squash".to_owned()),
        MergeMethod::Rebase => args.push("--rebase".to_owned()),
    }
    if options.delete_branch {
        args.push("--remove-source-branch".to_owned());
    }
    if options.auto {
        args.push("--auto-merge".to_owned());
    }
    args
}

fn normalize_gitlab_state(raw: &str) -> String {
    match raw.to_ascii_lowercase().as_str() {
        "opened" | "open" => "OPEN".to_owned(),
        "closed" => "CLOSED".to_owned(),
        "merged" => "MERGED".to_owned(),
        other => other.to_ascii_uppercase(),
    }
}

fn parse_mr_list_json(stdout: &str) -> Result<Vec<ChangeRequestSummary>, CliError> {
    let trimmed = stdout.trim();
    if trimmed.is_empty() {
        return Ok(Vec::new());
    }
    let value = json_parse::parse(trimmed)?;
    let items = value
        .as_array()
        .ok_or_else(|| CliError::Forge("glab mr list JSON was not an array".to_owned()))?;
    let mut mrs = Vec::with_capacity(items.len());
    for item in items {
        let obj = item
            .as_object()
            .ok_or_else(|| CliError::Forge("glab mr list element was not an object".to_owned()))?;
        let number = obj
            .get("iid")
            .and_then(Value::as_u64)
            .ok_or_else(|| CliError::Forge("glab mr list item missing iid".to_owned()))?;
        let author = obj
            .get("author")
            .and_then(Value::as_object)
            .and_then(|a| a.get("username"))
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_owned();
        let state =
            normalize_gitlab_state(obj.get("state").and_then(Value::as_str).unwrap_or("opened"));
        let head_oid = obj
            .get("sha")
            .and_then(Value::as_str)
            .or_else(|| {
                obj.get("diff_refs")
                    .and_then(Value::as_object)
                    .and_then(|d| d.get("head_sha"))
                    .and_then(Value::as_str)
            })
            .unwrap_or_default()
            .to_ascii_lowercase();
        mrs.push(ChangeRequestSummary {
            number,
            title: obj
                .get("title")
                .and_then(Value::as_str)
                .unwrap_or_default()
                .to_owned(),
            state,
            author,
            base_ref: obj
                .get("target_branch")
                .and_then(Value::as_str)
                .unwrap_or_default()
                .to_owned(),
            head_ref: obj
                .get("source_branch")
                .and_then(Value::as_str)
                .unwrap_or_default()
                .to_owned(),
            head_oid,
            url: obj
                .get("web_url")
                .and_then(Value::as_str)
                .unwrap_or_default()
                .to_owned(),
        });
    }
    Ok(mrs)
}

fn parse_mr_view_json(stdout: &str) -> Result<ChangeRequestView, CliError> {
    let trimmed = stdout.trim();
    if trimmed.is_empty() {
        return Err(CliError::Forge(
            "glab returned empty output for mr view".to_owned(),
        ));
    }
    let value = json_parse::parse(trimmed)?;
    let obj = value
        .as_object()
        .ok_or_else(|| CliError::Forge("glab mr view JSON was not an object".to_owned()))?;
    let number = obj
        .get("iid")
        .and_then(Value::as_u64)
        .ok_or_else(|| CliError::Forge("glab mr view JSON missing iid".to_owned()))?;
    let author = obj
        .get("author")
        .and_then(Value::as_object)
        .and_then(|a| a.get("username"))
        .and_then(Value::as_str)
        .unwrap_or_default()
        .to_owned();
    let state =
        normalize_gitlab_state(obj.get("state").and_then(Value::as_str).unwrap_or("opened"));
    let head_oid = obj
        .get("sha")
        .and_then(Value::as_str)
        .or_else(|| {
            obj.get("diff_refs")
                .and_then(Value::as_object)
                .and_then(|d| d.get("head_sha"))
                .and_then(Value::as_str)
        })
        .unwrap_or_default()
        .to_ascii_lowercase();
    let is_draft = obj
        .get("draft")
        .and_then(Value::as_bool)
        .or_else(|| obj.get("work_in_progress").and_then(Value::as_bool))
        .unwrap_or(false);
    Ok(ChangeRequestView {
        number,
        title: obj
            .get("title")
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_owned(),
        state,
        author,
        base_ref: obj
            .get("target_branch")
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_owned(),
        head_ref: obj
            .get("source_branch")
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_owned(),
        head_oid,
        url: obj
            .get("web_url")
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_owned(),
        body: obj
            .get("description")
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_owned(),
        is_draft,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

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
}
