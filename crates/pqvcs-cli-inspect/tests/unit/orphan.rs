use pqvcs_cli_inspect::commands::orphan::{detect_foreign_path, RecoveryGuidance};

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

#[test]
fn recovery_guidance_formats_commands_and_manual_steps_distinctly() {
    let cmd = RecoveryGuidance::command("ord workspace forget secondary");
    assert_eq!(
        cmd.command.as_deref(),
        Some("ord workspace forget secondary")
    );
    assert_eq!(cmd.next_line(), "run 'ord workspace forget secondary'");

    let manual = RecoveryGuidance::manual("wait for the active ord process to finish");
    assert_eq!(manual.command, None);
    assert_eq!(
        manual.next_line(),
        "wait for the active ord process to finish"
    );
}
