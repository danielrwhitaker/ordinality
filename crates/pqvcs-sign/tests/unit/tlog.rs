use std::path::Path;

use pqvcs_sign::tlog::{verify_tlog_proof_file, verify_tlog_proof_json};

#[test]
fn offline_tlog_verification_requires_pinned_trust_anchor() {
    let err = verify_tlog_proof_json("{}", b"", None, None).unwrap_err();
    assert_eq!(err.stable_kind(), "tlog_verification_failed");
    assert!(err.to_string().contains("pinned trust anchor"), "{err}");

    let err_empty = verify_tlog_proof_json("{}", b"", None, Some("")).unwrap_err();
    assert_eq!(err_empty.stable_kind(), "tlog_verification_failed");
    assert!(err_empty.to_string().contains("--tlog-root"), "{err_empty}");

    let err_ws = verify_tlog_proof_json("{}", b"", None, Some("   \t\n")).unwrap_err();
    assert_eq!(err_ws.stable_kind(), "tlog_verification_failed");
    assert!(err_ws.to_string().contains("--tlog-root"), "{err_ws}");

    let err_file =
        verify_tlog_proof_file(Path::new("/nonexistent.tlog.json"), b"", None, None).unwrap_err();
    assert_eq!(err_file.stable_kind(), "tlog_verification_failed");
    assert!(
        err_file.to_string().contains("pinned trust anchor"),
        "{err_file}"
    );
}
