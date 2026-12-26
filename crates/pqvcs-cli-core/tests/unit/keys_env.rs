use boundary::ensure_key_store_outside_repo;
use pqvcs_cli_core::keys::{boundary, device_key_store, AGENT_KEY_VAR, AGENT_RUN_VAR};
use std::ffi::OsString;

use std::sync::{Arc, Barrier};

use pqvcs_keystore::file::DEVICE_KEY_DIR_VAR;

use pqvcs_cli_core::env::EnvGuard;

#[test]
fn device_key_store_and_agent_env_honor_thread_local_overrides_across_threads() {
    const THREADS: usize = 4;
    let barrier = Arc::new(Barrier::new(THREADS));
    let mut handles = Vec::with_capacity(THREADS);

    for idx in 0..THREADS {
        let barrier = Arc::clone(&barrier);
        handles.push(std::thread::spawn(move || {
            let unique_dir = std::env::temp_dir()
                .join(format!("ord-test-keystore-tl-{}-{idx}", std::process::id()));
            let mut guard = EnvGuard::new();
            guard.set(DEVICE_KEY_DIR_VAR, &unique_dir);
            guard.set(AGENT_RUN_VAR, format!("{idx:032x}"));
            guard.remove(AGENT_KEY_VAR);

            // Synchronize all threads while overrides are active to catch
            // any cross-thread leakage.
            barrier.wait();

            let store = device_key_store().expect("thread-local key dir resolves");
            assert_eq!(store.dir(), unique_dir.as_path());
            assert_eq!(
                pqvcs_cli_core::env::var_os(AGENT_RUN_VAR),
                Some(OsString::from(format!("{idx:032x}")))
            );
            assert_eq!(pqvcs_cli_core::env::var_os(AGENT_KEY_VAR), None);

            // Verify ensure_key_store_outside_repo uses thread-local
            // XDG_DATA_HOME / HOME / LOCALAPPDATA when suggesting a safe default.
            let safe_base = std::env::temp_dir()
                .join(format!("ord-test-safe-base-{}-{idx}", std::process::id()));
            #[cfg(windows)]
            guard.set("LOCALAPPDATA", &safe_base);
            #[cfg(not(windows))]
            guard.set("XDG_DATA_HOME", &safe_base);

            let repo_root = unique_dir.clone();
            let err = ensure_key_store_outside_repo(&repo_root, &store).unwrap_err();
            let msg = err.to_string();
            assert!(
                msg.contains(&safe_base.display().to_string()),
                "expected thread-local safe default {} in error: {msg}",
                safe_base.display()
            );

            barrier.wait();
            drop(guard);
        }));
    }

    for handle in handles {
        handle.join().expect("worker thread succeeded");
    }
}
