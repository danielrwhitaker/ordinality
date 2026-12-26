use pqvcs_cli_core::repo::config::resolve_hook_timeout;
use std::time::Duration;

#[test]
fn resolve_hook_timeout_honors_disabled_and_valid_ms_override() {
    assert_eq!(resolve_hook_timeout(0, None), None);
    assert_eq!(resolve_hook_timeout(0, Some("100")), None);
    assert_eq!(resolve_hook_timeout(5, None), Some(Duration::from_secs(5)));
    assert_eq!(
        resolve_hook_timeout(5, Some("100")),
        Some(Duration::from_millis(100))
    );
    assert_eq!(
        resolve_hook_timeout(5, Some("0")),
        Some(Duration::from_secs(5))
    );
    assert_eq!(
        resolve_hook_timeout(5, Some("invalid")),
        Some(Duration::from_secs(5))
    );
    assert_eq!(
        resolve_hook_timeout(5, Some("-10")),
        Some(Duration::from_secs(5))
    );
}
