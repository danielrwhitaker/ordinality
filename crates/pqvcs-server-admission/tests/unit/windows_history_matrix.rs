use pqvcs_server_admission::windows_history_matrix::platform_matches;
use pqvcs_server_admission::windows_history_matrix::{
    windows_matrix_fixture_bytes, windows_matrix_fixture_digest, MatrixHostPlatform,
    WindowsHistoryMatrixCase, WINDOWS_MATRIX_CASE_COUNT,
};
use pqvcs_server_foundation::rec_codec::HashAlg;

#[test]
fn fixture_manifest_is_deterministic_and_closed() {
    assert_eq!(
        windows_matrix_fixture_bytes(),
        windows_matrix_fixture_bytes()
    );
    assert_eq!(
        windows_matrix_fixture_digest().digest.len(),
        HashAlg::Sha384.width()
    );
    let cases = WindowsHistoryMatrixCase::all();
    assert_eq!(cases.len(), WINDOWS_MATRIX_CASE_COUNT);
    for case in cases {
        assert_eq!(WindowsHistoryMatrixCase::parse(case.as_str()), Some(case));
    }
}

#[test]
fn platform_labels_require_os_prefix() {
    assert!(platform_matches(
        b"windows-x86_64",
        MatrixHostPlatform::Windows
    ));
    assert!(platform_matches(b"linux-x86_64", MatrixHostPlatform::Linux));
    assert!(!platform_matches(
        b"linux-x86_64",
        MatrixHostPlatform::Windows
    ));
    assert!(!platform_matches(b"windows", MatrixHostPlatform::Windows));
}
