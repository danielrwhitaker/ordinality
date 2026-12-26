//! CLI integration tests for agent run metadata resilience and message validation.

use std::fs;

use pqvcs_cli::ops::record;
use pqvcs_kernel::record::op_type;

use pqvcs_cli_test_support::{
    agent_signer as build_agent_signer, current_view, init_repo, with_write_repo, OrdHarness,
};

#[test]
fn agent_metadata_handles_historical_missing_and_malformed_files() {
    let ord = OrdHarness::shared("agent-metadata-missing-malformed");
    init_repo(&ord);

    let historical_run = [0xe1; 16];
    let malformed_run = [0xe2; 16];
    let oversized_run = [0xe3; 16];

    with_write_repo(&ord, |repo, idx, device| {
        for (run, workload) in [
            (historical_run, &b"local:old-bot"[..]),
            (malformed_run, &b"local:bad-meta"[..]),
            (oversized_run, &b"local:big-meta"[..]),
        ] {
            let agent = build_agent_signer(repo, device, run, workload, true);
            let v = current_view(repo, idx);
            record(repo, idx, &agent, op_type::RUN_START, &v, &[], None).unwrap();
            record(repo, idx, &agent, op_type::RUN_END, &v, &[], None).unwrap();
        }
    });

    // Write corrupt and oversized metadata files for e2 and e3; leave e1 without metadata.
    fs::write(
        ord.work()
            .join(".ord/runs")
            .join(hex::encode(malformed_run))
            .join("metadata"),
        b"not-valid-metadata",
    )
    .unwrap();
    fs::write(
        ord.work()
            .join(".ord/runs")
            .join(hex::encode(oversized_run))
            .join("metadata"),
        vec![b'z'; 70_000],
    )
    .unwrap();

    // `agent list` and `agent list --json` succeed cleanly.
    let list = ord.run_in_process(["agent", "list"]);
    assert_eq!(list.status.code(), Some(0));
    assert!(list.stderr.is_empty());
    let list_text = String::from_utf8(list.stdout).unwrap();
    assert_eq!(list_text.lines().count(), 4, "{list_text}");

    let list_json = ord.run_in_process(["agent", "list", "--json"]);
    assert_eq!(list_json.status.code(), Some(0));
    assert!(list_json.stderr.is_empty());
    let list_json_text = String::from_utf8(list_json.stdout).unwrap();
    assert_eq!(
        list_json_text
            .matches("\"description\":null,\"command\":null,\"exit_code\":null")
            .count(),
        3,
        "{list_json_text}"
    );

    // `agent show` on each omits missing metadata lines and emits nulls in JSON.
    for prefix in ["e1e1e1e1", "e2e2e2e2", "e3e3e3e3"] {
        let show = ord.run_in_process(["agent", "show", prefix]);
        assert_eq!(show.status.code(), Some(0));
        assert!(show.stderr.is_empty());
        let text = String::from_utf8(show.stdout).unwrap();
        assert!(!text.contains("message:"), "{prefix}: {text}");
        assert!(!text.contains("command:"), "{prefix}: {text}");
        assert!(!text.contains("exit_code:"), "{prefix}: {text}");

        let show_json = ord.run_in_process(["agent", "show", prefix, "--json"]);
        assert_eq!(show_json.status.code(), Some(0));
        assert!(show_json.stderr.is_empty());
        let json_text = String::from_utf8(show_json.stdout).unwrap();
        assert!(
            json_text.contains("\"description\":null,\"command\":null,\"exit_code\":null"),
            "{prefix}: {json_text}"
        );
    }
}

#[test]
fn agent_metadata_rejects_empty_and_oversized_message() {
    let ord = OrdHarness::shared("agent-message-validation");
    init_repo(&ord);

    let empty = ord.run(["agent", "-m", "", "--", "true"]);
    assert_eq!(empty.status.code(), Some(1));
    assert!(
        String::from_utf8_lossy(&empty.stderr).contains("--message"),
        "{}",
        String::from_utf8_lossy(&empty.stderr)
    );

    let too_long = "a".repeat(4_097);
    let oversized = ord.run(["agent", "--message", &too_long, "--", "true"]);
    assert_eq!(oversized.status.code(), Some(1));
    assert!(
        String::from_utf8_lossy(&oversized.stderr).contains("--message"),
        "{}",
        String::from_utf8_lossy(&oversized.stderr)
    );
}
