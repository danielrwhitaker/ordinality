use pqvcs_cli_core::env::{var, var_os, EnvGuard};
use std::ffi::OsString;

#[test]
fn nested_guards_restore_previous_overrides_and_isolate_threads() {
    const KEY: &str = "ORD_TEST_THREAD_LOCAL_OVERLAY_KEY";
    assert_eq!(var_os(KEY), std::env::var_os(KEY));

    let mut outer = EnvGuard::new();
    outer.set(KEY, "outer");
    assert_eq!(var_os(KEY), Some(OsString::from("outer")));
    assert_eq!(var(KEY).as_deref(), Ok("outer"));

    // Another thread does not see this thread's override.
    let other_thread = std::thread::spawn(|| var_os(KEY)).join().unwrap();
    assert_eq!(other_thread, std::env::var_os(KEY));

    {
        let mut inner = EnvGuard::new();
        inner.remove(KEY);
        assert_eq!(var_os(KEY), None);
        inner.set(KEY, "inner");
        assert_eq!(var_os(KEY), Some(OsString::from("inner")));
    }

    assert_eq!(var_os(KEY), Some(OsString::from("outer")));
    drop(outer);
    assert_eq!(var_os(KEY), std::env::var_os(KEY));
}
