use pqvcs_cli_inspect::commands::bisect::state::{BisectState, BisectStep, StepVerdict};
use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::hash::HashAlgorithm;
use pqvcs_kernel::hash::ObjectId;
use pqvcs_kernel::object::Blob;
use pqvcs_kernel::store::{MemoryStore, ObjectStore};

fn oid(seed: u8) -> ObjectId {
    let store = MemoryStore::new(HashAlgorithm::Sha384);
    let bytes = Blob {
        content: vec![seed],
    }
    .encode()
    .unwrap();
    store.put(&bytes).unwrap()
}

#[test]
fn state_json_round_trip() {
    let state = BisectState {
        original_revision: oid(1),
        original_tree: oid(2),
        checked_out_tree: oid(3),
        bad: oid(4),
        good: vec![oid(5), oid(6)],
        skipped: vec![oid(7)],
        current: Some(oid(8)),
        culprit: None,
        steps: vec![
            BisectStep {
                revision: oid(5),
                verdict: StepVerdict::Good,
                exit_code: Some(0),
            },
            BisectStep {
                revision: oid(7),
                verdict: StepVerdict::Skip,
                exit_code: Some(125),
            },
            BisectStep {
                revision: oid(4),
                verdict: StepVerdict::Bad,
                exit_code: None,
            },
        ],
    };
    let rendered = state.to_json_string();
    let parsed = BisectState::from_json_str(&rendered).unwrap();
    assert_eq!(parsed, state);
}

#[test]
fn rejects_unknown_schema_version() {
    let bad = r#"{"schema":"pqvcs/bisect-state/v99"}"#;
    let err = BisectState::from_json_str(bad).unwrap_err();
    assert!(err.to_string().contains("unsupported bisect state schema"));
}

#[test]
fn rejects_corrupt_json() {
    let err = BisectState::from_json_str("{not valid json").unwrap_err();
    assert!(err.to_string().contains("corrupt bisect state file"));
}
