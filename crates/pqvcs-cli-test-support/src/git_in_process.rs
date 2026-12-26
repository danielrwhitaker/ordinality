//! In-process `RunContext` helpers for colocated Git bridge integration tests.

#![allow(dead_code)]

use std::path::Path;

use super::OrdHarness;

/// Installs thread-local [`pqvcs_cli::test_env::EnvGuard`] overrides mirroring
/// [`super::git::isolate_git`] so in-process colocated Git commands stay
/// isolated from host Git configuration without mutating process-global
/// environment variables.
pub fn isolate_git_env(ord: &OrdHarness) -> pqvcs_cli::test_env::EnvGuard {
    pqvcs_cli::register_runtime_hooks();
    let mut env = pqvcs_cli::test_env::EnvGuard::new();
    env.set("HOME", ord.dir());
    env.set("USERPROFILE", ord.dir());
    env.set("XDG_CONFIG_HOME", ord.dir().join(".config"));
    env.set("ORD_CONFIG_HOME", ord.dir().join("config-home"));
    env.set("PQVCS_KEY_DIR", ord.key_dir());
    env.set("PQVCS_SIGN_KEY_DIR", ord.sign_key_dir());
    env.set("GIT_CONFIG_NOSYSTEM", "1");
    env.set("GIT_ATTR_NOSYSTEM", "1");
    env.set("LC_ALL", "C");
    env.set("GIT_AUTHOR_NAME", "Ord Test Author");
    env.set("GIT_AUTHOR_EMAIL", "author@ord.invalid");
    env.set("GIT_COMMITTER_NAME", "Ord Test Committer");
    env.set("GIT_COMMITTER_EMAIL", "committer@ord.invalid");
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
        "ORD_GIT",
        "ORD_TEST_INDEX_RETRY_MS",
        "FAKE_GIT_CONFIG_OUTPUT",
        "FAKE_GIT_CAT_FILE_OUTPUT",
        "TEST_GIT_MODE",
        "TEST_GIT_READY",
        "TEST_GIT_RELEASE",
    ] {
        env.remove(variable);
    }
    env
}

/// Runs `ord init` in-process with isolated Git environment overrides.
pub fn init_in_process(ord: &OrdHarness, args: &pqvcs_cli::commands::init::InitArgs) {
    let _env = isolate_git_env(ord);
    let ctx = super::run_context(ord);
    pqvcs_cli::commands::init::init(args, &ctx)
        .unwrap_or_else(|error| panic!("in-process ord init failed: {error}"));
}

/// Runs default `ord init` (colocated Git enabled) in-process.
pub fn init_default_in_process(ord: &OrdHarness) {
    init_in_process(
        ord,
        &pqvcs_cli::commands::init::InitArgs {
            git: false,
            no_git: false,
            strict: false,
            sha512: false,
            directory: None,
        },
    );
}

/// Runs `ord save` in-process with isolated Git environment overrides.
pub fn save_in_process(ord: &OrdHarness, args: &pqvcs_cli::commands::save::SaveArgs) {
    let _env = isolate_git_env(ord);
    let ctx = super::run_context(ord);
    pqvcs_cli::commands::save::save(args, &ctx)
        .unwrap_or_else(|error| panic!("in-process ord save failed: {error}"));
}

/// Runs `ord save -m <message>` in-process with isolated Git environment overrides.
pub fn save_message_in_process(ord: &OrdHarness, message: &str, allow_empty: bool) {
    save_in_process(
        ord,
        &pqvcs_cli::commands::save::SaveArgs {
            message: Some(message.to_owned()),
            include: Vec::new(),
            allow_empty,
            amend: false,
            no_verify: false,
            verbose: false,
            patch: false,
            paths: Vec::new(),
        },
    );
}

/// Runs `ord save` in-process with an explicit Git shim executable and
/// thread-local environment overrides, returning the command result.
pub fn try_save_with_git_shim_in_process(
    ord: &OrdHarness,
    args: &pqvcs_cli::commands::save::SaveArgs,
    git_exe: &Path,
    configure_env: impl FnOnce(&mut pqvcs_cli::test_env::EnvGuard),
) -> Result<(), pqvcs_cli::CliError> {
    let mut env = isolate_git_env(ord);
    configure_env(&mut env);
    let ctx = super::run_context(ord).with_git_executable(git_exe);
    pqvcs_cli::commands::save::save(args, &ctx)
}

/// Runs `ord undo` in-process with isolated Git environment overrides.
pub fn undo_in_process(ord: &OrdHarness, args: &pqvcs_cli::commands::undo::UndoArgs) {
    let _env = isolate_git_env(ord);
    let ctx = super::run_context(ord);
    pqvcs_cli::commands::undo::undo(args, &ctx)
        .unwrap_or_else(|error| panic!("in-process ord undo failed: {error}"));
}

/// Runs `ord undo --run` in-process with isolated Git environment overrides.
pub fn undo_run_in_process(ord: &OrdHarness, args: &pqvcs_cli::commands::undo::UndoArgs) {
    let _env = isolate_git_env(ord);
    let ctx = super::run_context(ord);
    pqvcs_cli::commands::undo_run::undo_run(args, &ctx)
        .unwrap_or_else(|error| panic!("in-process ord undo --run failed: {error}"));
}

/// Runs `ord status` in-process, discarding rendered output to avoid flooding
/// parallel property test stdout.
pub fn status_in_process(ord: &OrdHarness, args: &pqvcs_cli::commands::status::StatusArgs) {
    let _env = isolate_git_env(ord);
    let ctx = super::run_context(ord);
    let mut sink = std::io::sink();
    pqvcs_cli::commands::status::status_to_writer(args, &ctx, &mut sink)
        .unwrap_or_else(|error| panic!("in-process ord status failed: {error}"));
}

/// Runs `ord status` in-process and returns its rendered output without
/// touching global standard output.
pub fn status_output_in_process(
    ord: &OrdHarness,
    args: &pqvcs_cli::commands::status::StatusArgs,
) -> String {
    let _env = isolate_git_env(ord);
    let ctx = super::run_context(ord);
    let mut out = Vec::new();
    pqvcs_cli::commands::status::status_to_writer(args, &ctx, &mut out)
        .unwrap_or_else(|error| panic!("in-process ord status failed: {error}"));
    String::from_utf8(out).expect("ord status output is valid UTF-8")
}

/// Runs `ord status` in-process with an optional explicit Git shim executable
/// and custom thread-local environment overrides, discarding rendered output.
pub fn try_status_with_git_shim_in_process(
    ord: &OrdHarness,
    args: &pqvcs_cli::commands::status::StatusArgs,
    git_exe: Option<&Path>,
    configure_env: impl FnOnce(&mut pqvcs_cli::test_env::EnvGuard),
) -> Result<(), pqvcs_cli::CliError> {
    let mut env = isolate_git_env(ord);
    configure_env(&mut env);
    let mut ctx = super::run_context(ord);
    if let Some(exe) = git_exe {
        ctx = ctx.with_git_executable(exe);
    }
    let mut sink = std::io::sink();
    pqvcs_cli::commands::status::status_to_writer(args, &ctx, &mut sink)
}

/// Runs `ord git sync` in-process with isolated Git environment overrides,
/// returning any [`pqvcs_cli::CliError`] to the caller.
pub fn try_git_sync_in_process(ord: &OrdHarness) -> Result<(), pqvcs_cli::CliError> {
    let _env = isolate_git_env(ord);
    let ctx = super::run_context(ord);
    pqvcs_cli::commands::git::git(
        &pqvcs_cli::commands::git::GitCommand::Sync(pqvcs_cli::commands::git::SyncArgs::default()),
        &ctx,
    )
}

/// Runs `ord git sync` in-process with isolated Git environment overrides and
/// panics on failure.
pub fn git_sync_in_process(ord: &OrdHarness) {
    try_git_sync_in_process(ord)
        .unwrap_or_else(|error| panic!("in-process ord git sync failed: {error}"));
}

/// Runs `ord agent` in-process while spawning the real target child process.
pub fn run_agent_in_process(
    ord: &OrdHarness,
    args: &pqvcs_cli::commands::agent::AgentArgs,
    configure_env: impl FnOnce(&mut pqvcs_cli::test_env::EnvGuard),
) -> Result<i32, pqvcs_cli::CliError> {
    let mut env = isolate_git_env(ord);
    configure_env(&mut env);
    let ctx = super::run_context_with_child_dir(ord);
    pqvcs_cli::commands::agent::run_agent_in_process(args, &ctx)
}
