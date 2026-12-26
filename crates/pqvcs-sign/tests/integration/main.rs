//! Consolidated integration tests for `pqvcs-sign`.
//!
//! `smoke.rs` remains its own test binary so targeted smoke runs can invoke
//! `cargo test -p pqvcs-sign --test smoke`.

mod common {
    #![allow(dead_code)]

    use std::ffi::OsStr;
    use std::path::{Path, PathBuf};
    use std::process::{Command, Output};

    #[cfg(unix)]
    pub use pqvcs_sign_test_support::{StandInGh, TestDir};

    /// The `pqvcs-sign` binary Cargo built for this test run.
    pub fn binary() -> PathBuf {
        std::env::var_os("NEXTEST_BIN_EXE_pqvcs-sign")
            .or_else(|| std::env::var_os("CARGO_BIN_EXE_pqvcs-sign"))
            .map(PathBuf::from)
            .unwrap_or_else(|| PathBuf::from(env!("CARGO_BIN_EXE_pqvcs-sign")))
    }

    /// Runs `pqvcs-sign` in an isolated environment inside one [`TestDir`].
    pub struct Tool(pqvcs_sign_test_support::Tool);

    impl Tool {
        pub fn new(name: &str) -> Self {
            Self(pqvcs_sign_test_support::Tool::with_binary(name, binary()))
        }

        pub fn dir(&self) -> &Path {
            self.0.dir()
        }

        pub fn home(&self) -> PathBuf {
            self.0.home()
        }

        pub fn xdg_data_home(&self) -> PathBuf {
            self.0.xdg_data_home()
        }

        pub fn local_app_data(&self) -> PathBuf {
            self.0.local_app_data()
        }

        pub fn command<I, S>(&self, args: I) -> Command
        where
            I: IntoIterator<Item = S>,
            S: AsRef<OsStr>,
        {
            self.0.command(args)
        }

        pub fn run<I, S>(&self, args: I) -> Output
        where
            I: IntoIterator<Item = S>,
            S: AsRef<OsStr>,
        {
            self.0.run(args)
        }
    }
}

mod backend_cli_json_quiet;
mod backend_cli_keys;
mod backend_cli_output;
mod backend_cli_setup_ci;
mod backend_cli_sign;
mod backend_cli_verify;
mod backend_cli_version;
mod backend_git_oidc_revocation;
mod backend_hardware_signers;
#[cfg(not(feature = "https-transport"))]
mod backend_https_disabled;
mod backend_https_helpers;
mod backend_oidc_tlog_tsa;
mod backend_prop_keystore;
mod cold_start_entropy;
mod format_doc;
mod prop_display;
mod scaffold;

#[cfg(not(feature = "mldsa-context"))]
mod backend_smoke;
