use clap::Parser;
use pqvcs_sign::setup_ci::SetupCiArgs;

use pqvcs_sign::error::ToolError;

#[derive(Debug, Parser)]
struct SetupCiHarness {
    #[arg(long)]
    json: bool,
    #[arg(short = 'q', long)]
    quiet: bool,
    #[command(flatten)]
    args: SetupCiArgs,
}

#[test]
fn ci_needs_key_hint_includes_required_repo_flag_and_parses() {
    let msg = ToolError::CiNeedsKey.to_string();
    assert!(
        msg.contains("pqvcs-sign setup-ci --repo <owner/name>"),
        "{msg}"
    );
    let parsed = SetupCiHarness::try_parse_from(["setup-ci", "--repo", "owner/name"])
        .expect("printed setup-ci hint should parse cleanly with clap");
    assert_eq!(parsed.args.repo, "owner/name");
}
