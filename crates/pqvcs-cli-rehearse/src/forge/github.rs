//! GitHub forge adapter backed by the `gh` CLI (`ORD_GH`).

use std::process::{Command, Stdio};

use crate::error::CliError;
use crate::forge::json_parse::{self, Value};
use crate::forge::{
    validate_branch_name, validate_list_state, validate_pr_number, ChangeRequestSummary,
    ChangeRequestView, CreateChangeRequest, ForgeAdapter, ForgeKind, ForgeTarget, MergeMethod,
    MergeRequestOptions, PlannedForgeOp, ReviewAction, ReviewRequest,
};

/// Environment variable overriding the `gh` executable (used in tests and custom installs).
pub(crate) const GH_ENV: &str = "ORD_GH";

/// GitHub adapter delegating to `gh` with interactive prompts disabled.
#[derive(Debug, Default, Clone, Copy)]
pub(crate) struct GitHubAdapter;

impl GitHubAdapter {
    fn run(&self, args: &[String]) -> Result<String, CliError> {
        let exe = crate::env::var_os(GH_ENV).unwrap_or_else(|| "gh".into());
        let mut command = Command::new(exe);
        command
            .args(args)
            .env("GH_PROMPT_DISABLED", "1")
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        crate::env::apply_to_command(&mut command);
        let output = command
            .output()
            .map_err(|error| CliError::Forge(format!("gh could not be started: {error}")))?;
        if !output.status.success() {
            let stderr = String::from_utf8_lossy(&output.stderr);
            let first = stderr.lines().next().unwrap_or("no message").trim();
            return Err(CliError::Forge(format!("gh failed: {first}")));
        }
        Ok(String::from_utf8_lossy(&output.stdout).into_owned())
    }
}

impl ForgeAdapter for GitHubAdapter {
    fn kind(&self) -> ForgeKind {
        ForgeKind::GitHub
    }

    fn list(
        &self,
        target: &ForgeTarget,
        state: &str,
        limit: usize,
    ) -> Result<Vec<ChangeRequestSummary>, CliError> {
        target.validate()?;
        validate_list_state(state)?;
        let repo = target.repo_arg();
        let args = vec![
            "pr".to_owned(),
            "list".to_owned(),
            "--repo".to_owned(),
            repo,
            "--state".to_owned(),
            state.to_owned(),
            "--limit".to_owned(),
            limit.to_string(),
            "--json".to_owned(),
            "number,title,state,author,baseRefName,headRefName,headRefOid,url".to_owned(),
            "--jq".to_owned(),
            r#".[] | [.number, (.title // ""), (.state // ""), (.author.login // ""), (.baseRefName // ""), (.headRefName // ""), (.headRefOid // ""), (.url // "")] | @tsv"#.to_owned(),
        ];
        let stdout = self.run(&args)?;
        parse_pr_list(&stdout)
    }

    fn view(&self, target: &ForgeTarget, number: u64) -> Result<ChangeRequestView, CliError> {
        target.validate()?;
        validate_pr_number(number)?;
        let repo = target.repo_arg();
        let args = vec![
            "pr".to_owned(),
            "view".to_owned(),
            number.to_string(),
            "--repo".to_owned(),
            repo,
            "--json".to_owned(),
            "number,title,state,author,baseRefName,headRefName,headRefOid,url,body,isDraft"
                .to_owned(),
            "--jq".to_owned(),
            r#"[.number, (.title // ""), (.state // ""), (.author.login // ""), (.baseRefName // ""), (.headRefName // ""), (.headRefOid // ""), (.url // ""), (.body // ""), (.isDraft // false)] | @tsv"#.to_owned(),
        ];
        let stdout = self.run(&args)?;
        parse_pr_view(&stdout)
    }

    fn diff(&self, target: &ForgeTarget, number: u64) -> Result<String, CliError> {
        target.validate()?;
        validate_pr_number(number)?;
        let args = vec![
            "pr".to_owned(),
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
            return parse_pr_view_json(trimmed);
        }
        let url = trimmed
            .lines()
            .rev()
            .find(|line| !line.trim().is_empty())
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
            return parse_pr_view_json(trimmed);
        }
        let url = trimmed
            .lines()
            .rev()
            .find(|line| !line.trim().is_empty())
            .map(str::trim)
            .unwrap_or_default()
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
        let args = build_review_args(target, request);
        let _ = self.run(&args)?;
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
        let mut argv = vec!["gh".to_owned()];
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
        "pr".to_owned(),
        "create".to_owned(),
        "--repo".to_owned(),
        target.repo_arg(),
        "--base".to_owned(),
        request.base_ref.clone(),
        "--head".to_owned(),
        request.head_ref.clone(),
        "--title".to_owned(),
        request.title.clone(),
        "--body".to_owned(),
        request.body.clone(),
    ];
    if request.draft {
        args.push("--draft".to_owned());
    }
    args
}

fn build_update_base_args(target: &ForgeTarget, number: u64, base_ref: &str) -> Vec<String> {
    vec![
        "pr".to_owned(),
        "edit".to_owned(),
        number.to_string(),
        "--repo".to_owned(),
        target.repo_arg(),
        "--base".to_owned(),
        base_ref.to_owned(),
    ]
}

fn build_review_args(target: &ForgeTarget, request: &ReviewRequest) -> Vec<String> {
    let mut args = vec![
        "pr".to_owned(),
        "review".to_owned(),
        request.number.to_string(),
        "--repo".to_owned(),
        target.repo_arg(),
    ];
    match request.action {
        ReviewAction::Approve => args.push("--approve".to_owned()),
        ReviewAction::Comment => args.push("--comment".to_owned()),
        ReviewAction::RequestChanges => args.push("--request-changes".to_owned()),
    }
    if let Some(body) = request.body.as_deref().filter(|b| !b.is_empty()) {
        args.push("--body".to_owned());
        args.push(body.to_owned());
    }
    args
}

fn build_merge_args(target: &ForgeTarget, options: &MergeRequestOptions) -> Vec<String> {
    let mut args = vec![
        "pr".to_owned(),
        "merge".to_owned(),
        options.number.to_string(),
        "--repo".to_owned(),
        target.repo_arg(),
    ];
    match options.method {
        MergeMethod::Merge => args.push("--merge".to_owned()),
        MergeMethod::Squash => args.push("--squash".to_owned()),
        MergeMethod::Rebase => args.push("--rebase".to_owned()),
    }
    if options.delete_branch {
        args.push("--delete-branch".to_owned());
    }
    if options.auto {
        args.push("--auto".to_owned());
    }
    args
}

pub(crate) fn extract_trailing_number(text: &str) -> Option<u64> {
    let trimmed = text.trim().trim_end_matches('/');
    let last = trimmed.rsplit('/').next()?;
    last.parse::<u64>().ok().filter(|&n| n > 0)
}

fn parse_pr_list(stdout: &str) -> Result<Vec<ChangeRequestSummary>, CliError> {
    let trimmed = stdout.trim();
    if trimmed.is_empty() {
        return Ok(Vec::new());
    }
    if trimmed.starts_with('[') {
        let value = json_parse::parse(trimmed)?;
        let items = value
            .as_array()
            .ok_or_else(|| CliError::Forge("gh pr list JSON was not an array".to_owned()))?;
        let mut prs = Vec::with_capacity(items.len());
        for item in items {
            let obj = item.as_object().ok_or_else(|| {
                CliError::Forge("gh pr list element was not an object".to_owned())
            })?;
            let number = obj
                .get("number")
                .and_then(Value::as_u64)
                .ok_or_else(|| CliError::Forge("gh pr list item missing number".to_owned()))?;
            let author = obj
                .get("author")
                .and_then(Value::as_object)
                .and_then(|a| a.get("login"))
                .and_then(Value::as_str)
                .unwrap_or_default()
                .to_owned();
            prs.push(ChangeRequestSummary {
                number,
                title: obj
                    .get("title")
                    .and_then(Value::as_str)
                    .unwrap_or_default()
                    .to_owned(),
                state: obj
                    .get("state")
                    .and_then(Value::as_str)
                    .unwrap_or("OPEN")
                    .to_owned(),
                author,
                base_ref: obj
                    .get("baseRefName")
                    .and_then(Value::as_str)
                    .unwrap_or_default()
                    .to_owned(),
                head_ref: obj
                    .get("headRefName")
                    .and_then(Value::as_str)
                    .unwrap_or_default()
                    .to_owned(),
                head_oid: obj
                    .get("headRefOid")
                    .and_then(Value::as_str)
                    .unwrap_or_default()
                    .to_ascii_lowercase(),
                url: obj
                    .get("url")
                    .and_then(Value::as_str)
                    .unwrap_or_default()
                    .to_owned(),
            });
        }
        return Ok(prs);
    }

    let mut prs = Vec::new();
    for line in stdout.lines().filter(|line| !line.is_empty()) {
        let fields: Vec<&str> = line.split('\t').collect();
        if fields.len() >= 8 {
            let number_raw = fields.first().copied().unwrap_or_default();
            let number = number_raw.parse::<u64>().map_err(|_| {
                CliError::Forge("gh printed a PR number this version cannot read".to_owned())
            })?;
            prs.push(ChangeRequestSummary {
                number,
                title: unescape_tsv_field(fields.get(1).copied().unwrap_or_default()),
                state: unescape_tsv_field(fields.get(2).copied().unwrap_or_default()),
                author: unescape_tsv_field(fields.get(3).copied().unwrap_or_default()),
                base_ref: unescape_tsv_field(fields.get(4).copied().unwrap_or_default()),
                head_ref: unescape_tsv_field(fields.get(5).copied().unwrap_or_default()),
                head_oid: unescape_tsv_field(fields.get(6).copied().unwrap_or_default())
                    .to_ascii_lowercase(),
                url: unescape_tsv_field(fields.get(7).copied().unwrap_or_default()),
            });
        } else if fields.len() == 3 {
            // Backward-compatible 3-column TSV (`number`, `head_oid`, `head_ref`).
            let number_raw = fields.first().copied().unwrap_or_default();
            let number = number_raw.parse::<u64>().map_err(|_| {
                CliError::Forge("gh printed a PR number this version cannot read".to_owned())
            })?;
            prs.push(ChangeRequestSummary {
                number,
                title: String::new(),
                state: "OPEN".to_owned(),
                author: String::new(),
                base_ref: String::new(),
                head_ref: unescape_tsv_field(fields.get(2).copied().unwrap_or_default()),
                head_oid: unescape_tsv_field(fields.get(1).copied().unwrap_or_default())
                    .to_ascii_lowercase(),
                url: String::new(),
            });
        } else {
            return Err(CliError::Forge(
                "gh printed a line this version cannot read".to_owned(),
            ));
        }
    }
    Ok(prs)
}

fn parse_pr_view(stdout: &str) -> Result<ChangeRequestView, CliError> {
    let trimmed = stdout.trim();
    if trimmed.is_empty() {
        return Err(CliError::Forge(
            "gh returned empty output for pr view".to_owned(),
        ));
    }
    if trimmed.starts_with('{') {
        return parse_pr_view_json(trimmed);
    }
    let line = stdout
        .lines()
        .find(|line| !line.is_empty())
        .ok_or_else(|| CliError::Forge("gh returned empty output for pr view".to_owned()))?;
    parse_pr_view_tsv(line)
}

fn parse_pr_view_json(input: &str) -> Result<ChangeRequestView, CliError> {
    let value = json_parse::parse(input)?;
    let obj = value
        .as_object()
        .ok_or_else(|| CliError::Forge("gh pr view JSON was not an object".to_owned()))?;
    let number = obj
        .get("number")
        .and_then(Value::as_u64)
        .ok_or_else(|| CliError::Forge("gh pr view JSON missing number".to_owned()))?;
    let author = obj
        .get("author")
        .and_then(Value::as_object)
        .and_then(|a| a.get("login"))
        .and_then(Value::as_str)
        .unwrap_or_default()
        .to_owned();
    Ok(ChangeRequestView {
        number,
        title: obj
            .get("title")
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_owned(),
        state: obj
            .get("state")
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_owned(),
        author,
        base_ref: obj
            .get("baseRefName")
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_owned(),
        head_ref: obj
            .get("headRefName")
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_owned(),
        head_oid: obj
            .get("headRefOid")
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_ascii_lowercase(),
        url: obj
            .get("url")
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_owned(),
        body: obj
            .get("body")
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_owned(),
        is_draft: obj.get("isDraft").and_then(Value::as_bool).unwrap_or(false),
    })
}

fn parse_pr_view_tsv(line: &str) -> Result<ChangeRequestView, CliError> {
    let fields: Vec<&str> = line.split('\t').collect();
    if fields.len() < 9 {
        return Err(CliError::Forge(
            "gh printed a pr view line this version cannot read".to_owned(),
        ));
    }
    let number_raw = fields.first().copied().unwrap_or_default();
    let number = number_raw.parse::<u64>().map_err(|_| {
        CliError::Forge("gh printed a PR number this version cannot read".to_owned())
    })?;
    let is_draft = fields
        .get(9)
        .copied()
        .is_some_and(|raw| raw.trim().eq_ignore_ascii_case("true"));
    Ok(ChangeRequestView {
        number,
        title: unescape_tsv_field(fields.get(1).copied().unwrap_or_default()),
        state: unescape_tsv_field(fields.get(2).copied().unwrap_or_default()),
        author: unescape_tsv_field(fields.get(3).copied().unwrap_or_default()),
        base_ref: unescape_tsv_field(fields.get(4).copied().unwrap_or_default()),
        head_ref: unescape_tsv_field(fields.get(5).copied().unwrap_or_default()),
        head_oid: unescape_tsv_field(fields.get(6).copied().unwrap_or_default())
            .to_ascii_lowercase(),
        url: unescape_tsv_field(fields.get(7).copied().unwrap_or_default()),
        body: unescape_tsv_field(fields.get(8).copied().unwrap_or_default()),
        is_draft,
    })
}

fn unescape_tsv_field(field: &str) -> String {
    let mut out = String::with_capacity(field.len());
    let mut chars = field.chars();
    while let Some(ch) = chars.next() {
        if ch == '\\' {
            match chars.next() {
                Some('n') => out.push('\n'),
                Some('r') => out.push('\r'),
                Some('t') => out.push('\t'),
                Some('\\') => out.push('\\'),
                Some(other) => {
                    out.push('\\');
                    out.push(other);
                }
                None => out.push('\\'),
            }
        } else {
            out.push(ch);
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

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
}
