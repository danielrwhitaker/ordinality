//! Minimal isolated `ord` binary and Git helper utilities for hosted-service
//! integration tests.

use std::ffi::OsStr;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::sync::atomic::{AtomicU64, Ordering};

static TEMP_COUNTER: AtomicU64 = AtomicU64::new(0);

struct TestDir(PathBuf);

impl TestDir {
    fn new(name: &str) -> Self {
        let n = TEMP_COUNTER.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!(
            "pqvcs-hosted-service-{name}-{}-{n}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&path);
        fs::create_dir_all(&path).unwrap();
        Self(path)
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TestDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(self.path());
    }
}

fn workspace_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .and_then(Path::parent)
        .unwrap()
        .to_path_buf()
}

fn target_debug() -> PathBuf {
    let exe = std::env::current_exe().unwrap();
    for ancestor in exe.ancestors().skip(1) {
        if ancestor.file_name().is_some_and(|name| name == "debug") {
            return ancestor.to_path_buf();
        }
    }
    workspace_root().join("target/debug")
}

/// Resolves the `ord` binary from nextest/cargo environment variables or
/// `target/debug/ord`, building `pqvcs-cli` on demand if missing.
pub fn binary() -> PathBuf {
    if let Some(path) =
        std::env::var_os("NEXTEST_BIN_EXE_ord").or_else(|| std::env::var_os("CARGO_BIN_EXE_ord"))
    {
        return PathBuf::from(path);
    }
    let binary = target_debug().join(if cfg!(windows) { "ord.exe" } else { "ord" });
    if !binary.is_file() {
        let cargo = std::env::var("CARGO").unwrap_or_else(|_| "cargo".to_owned());
        let status = Command::new(cargo)
            .args(["build", "--locked", "-p", "pqvcs-cli"])
            .current_dir(workspace_root())
            .status()
            .unwrap();
        assert!(status.success(), "cargo build -p pqvcs-cli failed");
    }
    assert!(
        binary.is_file(),
        "ord binary is missing at {}",
        binary.display()
    );
    binary
}

/// Isolated `ord` execution environment with dedicated device and signing key
/// directories and a scratch working tree.
pub struct Sor {
    dir: TestDir,
}

impl Sor {
    pub fn new(name: &str) -> Self {
        let dir = TestDir::new(name);
        for sub in ["device-keys", "sign-keys", "work"] {
            let path = dir.path().join(sub);
            fs::create_dir_all(&path).unwrap();
            #[cfg(unix)]
            if sub != "work" {
                use std::os::unix::fs::PermissionsExt;
                fs::set_permissions(&path, fs::Permissions::from_mode(0o700)).unwrap();
            }
        }
        Self { dir }
    }

    pub fn dir(&self) -> &Path {
        self.dir.path()
    }

    pub fn work(&self) -> PathBuf {
        self.dir().join("work")
    }

    pub fn key_dir(&self) -> PathBuf {
        self.dir().join("device-keys")
    }

    pub fn sign_key_dir(&self) -> PathBuf {
        self.dir().join("sign-keys")
    }

    pub fn command<I, S>(&self, args: I) -> Command
    where
        I: IntoIterator<Item = S>,
        S: AsRef<OsStr>,
    {
        let mut cmd = Command::new(binary());
        cmd.args(args)
            .current_dir(self.work())
            .env("PQVCS_KEY_DIR", self.key_dir())
            .env("PQVCS_SIGN_KEY_DIR", self.sign_key_dir())
            .env_remove("ORD_AGENT_RUN")
            .env_remove("ORD_AGENT_KEY");
        cmd
    }
}

pub mod git {
    use super::*;

    /// Isolates Git configuration for a Git command or an `ord` command that
    /// invokes Git.
    pub fn isolate_git(command: &mut Command, sor: &Sor) {
        command
            .env("HOME", sor.dir())
            .env("USERPROFILE", sor.dir())
            .env("XDG_CONFIG_HOME", sor.dir().join(".config"))
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .env("GIT_ATTR_NOSYSTEM", "1")
            .env("GIT_TERMINAL_PROMPT", "0")
            .env("LC_ALL", "C")
            .env("GIT_AUTHOR_NAME", "Sor Test Author")
            .env("GIT_AUTHOR_EMAIL", "author@ord.invalid")
            .env("GIT_COMMITTER_NAME", "Sor Test Committer")
            .env("GIT_COMMITTER_EMAIL", "committer@ord.invalid");
        for variable in [
            "GIT_DIR",
            "GIT_WORK_TREE",
            "GIT_COMMON_DIR",
            "GIT_INDEX_FILE",
            "GIT_OBJECT_DIRECTORY",
            "GIT_ALTERNATE_OBJECT_DIRECTORIES",
            "GIT_NAMESPACE",
            "GIT_CEILING_DIRECTORIES",
            "GIT_DISCOVERY_ACROSS_FILESYSTEM",
            "GIT_REPLACE_REF_BASE",
            "GIT_NO_REPLACE_OBJECTS",
            "GIT_CONFIG",
            "GIT_CONFIG_COUNT",
            "GIT_CONFIG_PARAMETERS",
            "GIT_CONFIG_GLOBAL",
            "GIT_CONFIG_SYSTEM",
            "GIT_DEFAULT_HASH",
            "GIT_DEFAULT_REF_FORMAT",
            "GIT_TEMPLATE_DIR",
            "ORD_AGENT_KEY",
            "ORD_AGENT_RUN",
            "ORD_TEST_INDEX_RETRY_MS",
        ] {
            command.env_remove(variable);
        }
    }

    fn run_git(sor: &Sor, args: &[&str]) -> Output {
        let mut command = Command::new("git");
        command.current_dir(sor.work()).args(args);
        isolate_git(&mut command, sor);
        command.output().expect("run Git in the scratch repository")
    }

    /// Initializes the scratch Git repository and sets its local `core.autocrlf`.
    pub fn init_git(sor: &Sor, autocrlf: &str) {
        for args in [
            &["init", "--quiet", "--template="][..],
            &["config", "--local", "core.autocrlf", autocrlf],
        ] {
            let out = run_git(sor, args);
            assert!(out.status.success(), "git {args:?}: {out:?}");
        }
    }
}
