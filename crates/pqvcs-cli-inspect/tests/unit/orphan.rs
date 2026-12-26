use pqvcs_cli_inspect::commands::orphan::detect_foreign_path;

#[test]
fn detects_foreign_wsl_and_windows_paths() {
    assert!(detect_foreign_path("/mnt/c/Users/dev/repo", true).is_some());
    assert!(detect_foreign_path("/mnt/d", true).is_some());
    assert!(detect_foreign_path("C:\\Users\\dev\\repo", true).is_none());
    assert!(detect_foreign_path("/mnt/c/Users/dev/repo", false).is_none());

    assert!(detect_foreign_path("C:\\Users\\dev\\repo", false).is_some());
    assert!(detect_foreign_path("D:/work/repo", false).is_some());
    assert!(detect_foreign_path("/home/dev/repo", false).is_none());
}
