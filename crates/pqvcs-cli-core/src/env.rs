//! Process environment lookups with thread-local test overlays.
//!
//! In production release builds (neither `test` nor `debug_assertions`), this
//! module delegates directly to `std::env` with zero thread-local state.
//! In test and debug builds, [`EnvGuard`] installs per-thread overrides
//! that are consulted before `std::env::var_os` and applied to child
//! [`std::process::Command`]s via [`apply_to_command`], eliminating process-wide
//! `std::env::set_var` / `std::env::remove_var` mutations.

#[cfg(not(debug_assertions))]
mod prod {
    use std::ffi::OsString;
    use std::process::Command;

    /// Looks up an environment variable as an [`OsString`].
    pub fn var_os(name: &str) -> Option<OsString> {
        std::env::var_os(name)
    }

    /// Looks up an environment variable as UTF-8.
    pub fn var(name: &str) -> Result<String, std::env::VarError> {
        std::env::var(name)
    }

    /// No-op in release builds without thread-local environment overrides.
    pub fn apply_to_command(_command: &mut Command) {}

    /// Zero-sized snapshot of thread-local overrides in release builds.
    #[derive(Debug, Clone, Default)]
    pub struct EnvSnapshot;

    /// Captures the calling thread's environment overrides (no-op in release builds).
    pub fn snapshot_overrides() -> EnvSnapshot {
        EnvSnapshot
    }

    impl EnvSnapshot {
        /// Runs `f` with the captured overrides active on the current thread.
        pub fn apply_scoped<R>(&self, f: impl FnOnce() -> R) -> R {
            f()
        }
    }
}

#[cfg(not(debug_assertions))]
pub use prod::{apply_to_command, snapshot_overrides, var, var_os, EnvSnapshot};

#[cfg(debug_assertions)]
mod overlay {
    use std::cell::RefCell;
    use std::collections::BTreeMap;
    use std::ffi::{OsStr, OsString};
    use std::marker::PhantomData;
    use std::process::Command;
    use std::rc::Rc;

    thread_local! {
        static OVERRIDES: RefCell<BTreeMap<String, Option<OsString>>> =
            const { RefCell::new(BTreeMap::new()) };
    }

    /// Looks up an environment variable as an [`OsString`], consulting active
    /// thread-local [`EnvGuard`] overrides first.
    pub fn var_os(name: &str) -> Option<OsString> {
        OVERRIDES.with(|cell| {
            if let Some(entry) = cell.borrow().get(name) {
                return entry.clone();
            }
            std::env::var_os(name)
        })
    }

    /// Looks up an environment variable as UTF-8, consulting active
    /// thread-local [`EnvGuard`] overrides first.
    pub fn var(name: &str) -> Result<String, std::env::VarError> {
        match var_os(name) {
            Some(value) => value.into_string().map_err(std::env::VarError::NotUnicode),
            None => Err(std::env::VarError::NotPresent),
        }
    }

    /// Applies the calling thread's active environment overrides to `command`.
    pub fn apply_to_command(command: &mut Command) {
        OVERRIDES.with(|cell| {
            for (name, value) in cell.borrow().iter() {
                match value {
                    Some(value) => {
                        command.env(name, value);
                    }
                    None => {
                        command.env_remove(name);
                    }
                }
            }
        });
    }

    /// Snapshot of the calling thread's environment overrides for propagation
    /// into scoped worker threads.
    #[derive(Debug, Clone, Default)]
    pub struct EnvSnapshot {
        overrides: BTreeMap<String, Option<OsString>>,
    }

    /// Captures the calling thread's active environment overrides.
    pub fn snapshot_overrides() -> EnvSnapshot {
        EnvSnapshot {
            overrides: OVERRIDES.with(|cell| cell.borrow().clone()),
        }
    }

    impl EnvSnapshot {
        /// Runs `f` with the captured overrides active on the current thread,
        /// restoring the previous overrides when `f` returns or unwinds.
        pub fn apply_scoped<R>(&self, f: impl FnOnce() -> R) -> R {
            if self.overrides.is_empty() {
                return f();
            }
            struct Restore(BTreeMap<String, Option<OsString>>);
            impl Drop for Restore {
                fn drop(&mut self) {
                    OVERRIDES.with(|cell| {
                        *cell.borrow_mut() = std::mem::take(&mut self.0);
                    });
                }
            }
            let previous = OVERRIDES.with(|cell| {
                let mut map = cell.borrow_mut();
                let prev = map.clone();
                for (name, value) in &self.overrides {
                    map.insert(name.clone(), value.clone());
                }
                prev
            });
            let _restore = Restore(previous);
            f()
        }
    }

    /// Restores thread-local environment overrides when dropped.
    #[derive(Debug, Default)]
    pub struct EnvGuard {
        saved: BTreeMap<String, Option<Option<OsString>>>,
        _not_send: PhantomData<Rc<()>>,
    }

    impl EnvGuard {
        /// Starts recording thread-local environment overrides.
        pub fn new() -> Self {
            Self {
                saved: BTreeMap::new(),
                _not_send: PhantomData,
            }
        }

        /// Sets `name` to `value` in the calling thread's overlay, remembering
        /// the previous overlay entry once.
        pub fn set(&mut self, name: &str, value: impl AsRef<OsStr>) {
            self.remember(name);
            let value = value.as_ref().to_os_string();
            OVERRIDES.with(|cell| {
                cell.borrow_mut().insert(name.to_owned(), Some(value));
            });
        }

        /// Marks `name` as unset in the calling thread's overlay, remembering
        /// the previous overlay entry once.
        pub fn remove(&mut self, name: &str) {
            self.remember(name);
            OVERRIDES.with(|cell| {
                cell.borrow_mut().insert(name.to_owned(), None);
            });
        }

        fn remember(&mut self, name: &str) {
            if !self.saved.contains_key(name) {
                let previous = OVERRIDES.with(|cell| cell.borrow().get(name).cloned());
                self.saved.insert(name.to_owned(), previous);
            }
        }
    }

    impl Drop for EnvGuard {
        fn drop(&mut self) {
            OVERRIDES.with(|cell| {
                let mut map = cell.borrow_mut();
                for (name, previous) in &self.saved {
                    match previous {
                        Some(value) => {
                            map.insert(name.clone(), value.clone());
                        }
                        None => {
                            map.remove(name);
                        }
                    }
                }
            });
        }
    }
}

#[cfg(debug_assertions)]
pub use overlay::{apply_to_command, snapshot_overrides, var, var_os, EnvGuard, EnvSnapshot};
