use pqvcs_cli_core::CliError;
use std::ffi::OsStr;
#[cfg(unix)]
use std::io::Write;
use std::path::Path;

use pqvcs_cli_git::git::binary::test_support::{
    fake_git, isolate_git_env, real_git, EnvGuard, TestDir,
};
#[cfg(unix)]
use pqvcs_cli_git::git::binary::HOOKS_OVERRIDE;
use pqvcs_cli_git::git::binary::{
    current_executable_override, override_executable, resolved_path, selected_executable,
    unwrap_cmd_trampoline, Git,
};
use std::fs;

/// Initializes a scratch Git repository.
fn init_git(root: &Path) {
    fs::create_dir_all(root).unwrap();
    let init = real_git(root, &["init", "--quiet", "--template="]);
    assert!(init.status.success(), "{init:?}");
}

#[test]
fn find_caches_verified_version_per_resolved_executable() {
    let dir = TestDir::new("find-version-cache");
    let root = dir.path().join("repo");
    fs::create_dir(&root).unwrap();
    let count_a = dir.path().join("count-a");
    let count_b = dir.path().join("count-b");
    #[cfg(not(windows))]
    let make_counting_git = |name: &str, version: &str, log: &Path| {
        let log_quoted = pqvcs_cli_git::git::binary::test_support::shell_quote(log);
        fake_git(
            dir.path(),
            name,
            &format!("#!/bin/sh\necho x >> {log_quoted}\necho 'git version {version}'\n"),
            "",
        )
    };
    #[cfg(windows)]
    let make_counting_git = |name: &str, version: &str, log: &Path| {
        let log_str = log.to_string_lossy();
        fake_git(
            dir.path(),
            name,
            "",
            &format!("@echo off\r\necho x>>\"{log_str}\"\r\necho git version {version}\r\n"),
        )
    };
    let git_a = make_counting_git("git-a", "2.41.0", &count_a);
    let git_b = make_counting_git("git-b", "2.42.1", &count_b);

    let mut env = EnvGuard::new();
    env.set("ORD_GIT", &git_a);
    let first = Git::find(&root).unwrap();
    let second = Git::find(&root).unwrap();
    assert_eq!(first.version(), (2, 41, 0));
    assert_eq!(second.version(), (2, 41, 0));
    assert_eq!(
        fs::read_to_string(&count_a).unwrap().lines().count(),
        1,
        "second Git::find for the same executable should hit the in-process cache"
    );

    env.set("ORD_GIT", &git_b);
    let other = Git::find(&root).unwrap();
    assert_eq!(other.version(), (2, 42, 1));
    assert_eq!(
        fs::read_to_string(&count_b).unwrap().lines().count(),
        1,
        "switching ORD_GIT to a different executable must probe the new binary"
    );
}

#[cfg(unix)]
#[test]
fn batch_drop_closes_stdin_before_waiting() {
    let dir = TestDir::new("batch-drop-eof");
    let root = dir.path().join("repo");
    fs::create_dir(&root).unwrap();
    let marker = dir.path().join("eof.marker");
    let marker_quoted = pqvcs_cli_git::git::binary::test_support::shell_quote(&marker);
    let fake = fake_git(
        dir.path(),
        "git-eof",
        &format!(
            "#!/bin/sh\nfor arg in \"$@\"; do\n  if [ \"$arg\" = \"version\" ]; then\n    echo 'git version 2.40.0'\n    exit 0\n  fi\ndone\ncat >/dev/null\necho eof > {marker_quoted}\nexit 0\n"
        ),
        "",
    );
    let mut env = EnvGuard::new();
    env.set("ORD_GIT", &fake);
    let git = Git::find(&root).unwrap();
    {
        let mut batch = git
            .batch(&[OsStr::new("cat-file"), OsStr::new("--batch")])
            .unwrap();
        writeln!(batch, "ping").unwrap();
        batch.flush().unwrap();
    }
    assert_eq!(
        fs::read_to_string(&marker).unwrap().trim(),
        "eof",
        "Batch::drop should close stdin and let the child exit cleanly on EOF"
    );
}

#[cfg(windows)]
#[test]
fn path_entry_with_spaces_works() {
    let dir = TestDir::new("path spaces");
    let bin = dir.path().join("bin with spaces");
    fs::create_dir(&bin).unwrap();
    fake_git(
        &bin,
        "git",
        "#!/bin/sh\necho 'git version 2.34.0'\n",
        "@echo off\r\necho git version 2.34.0\r\n",
    );
    let root = dir.path().join("repo");
    fs::create_dir(&root).unwrap();
    let mut env = EnvGuard::new();
    env.remove("ORD_GIT");
    env.set("PATH", &bin);
    env.set("PATHEXT", ".COM;.EXE;.BAT;.CMD");

    let git = Git::find(&root).unwrap();
    assert_eq!(git.version(), (2, 34, 0));
}

#[test]
fn empty_stdin_runs_without_piping_and_non_empty_pipes_input() {
    let dir = TestDir::new("empty-stdin");
    let root = dir.path().join("repo");
    let mut env = EnvGuard::new();
    isolate_git_env(&mut env, dir.path());
    env.remove("ORD_GIT");
    init_git(&root);

    let git = Git::find(&root).unwrap();
    let empty_hash = git
        .run(&[OsStr::new("hash-object"), OsStr::new("--stdin")], b"")
        .unwrap();
    assert_eq!(
        String::from_utf8(empty_hash).unwrap().trim(),
        "e69de29bb2d1d6434b8b29ae775ad8c2e48c5391"
    );

    let non_empty_hash = git
        .run(
            &[OsStr::new("hash-object"), OsStr::new("--stdin")],
            b"hello\n",
        )
        .unwrap();
    assert_eq!(
        String::from_utf8(non_empty_hash).unwrap().trim(),
        "ce013625030ba8dba906f756967f9e9ca394464a"
    );

    let index = dir.path().join("alt-index");
    let run_in_empty = git
        .run_in(
            &root,
            &index,
            &[OsStr::new("hash-object"), OsStr::new("--stdin")],
            b"",
        )
        .unwrap();
    assert_eq!(
        String::from_utf8(run_in_empty).unwrap().trim(),
        "e69de29bb2d1d6434b8b29ae775ad8c2e48c5391"
    );
    let run_in_non_empty = git
        .run_in(
            &root,
            &index,
            &[OsStr::new("hash-object"), OsStr::new("--stdin")],
            b"hello\n",
        )
        .unwrap();
    assert_eq!(
        String::from_utf8(run_in_non_empty).unwrap().trim(),
        "ce013625030ba8dba906f756967f9e9ca394464a"
    );
}

#[test]
fn selected_executable_caches_positive_results_per_env_and_never_caches_none() {
    let dir = TestDir::new("selected-exe-cache");
    let bin_a = dir.path().join("bin-a");
    let bin_b = dir.path().join("bin-b");
    fs::create_dir_all(&bin_a).unwrap();
    fs::create_dir_all(&bin_b).unwrap();

    let mut env = EnvGuard::new();
    env.remove("ORD_GIT");
    env.set("PATH", &bin_a);
    env.remove("MSYSTEM");

    // Missing executable returns None and is NOT cached.
    assert_eq!(selected_executable(), None);

    let git_a = fake_git(
        &bin_a,
        "git",
        "#!/bin/sh\necho 'git version 2.40.0'\n",
        "@echo off\r\necho git version 2.40.0\r\n",
    );
    let expected_a = resolved_path(&git_a);
    assert_eq!(selected_executable(), Some(expected_a.clone()));

    // Positive lookup is cached for the same environment key even if the file disappears.
    fs::remove_file(&git_a).unwrap();
    assert_eq!(selected_executable(), Some(expected_a));

    // Changing PATH misses the cache and probes the new environment.
    let git_b = fake_git(
        &bin_b,
        "git",
        "#!/bin/sh\necho 'git version 2.41.0'\n",
        "@echo off\r\necho git version 2.41.0\r\n",
    );
    let expected_b = resolved_path(&git_b);
    env.set("PATH", &bin_b);
    assert_eq!(selected_executable(), Some(expected_b));

    // Changing ORD_GIT overrides PATH and caches separately.
    let custom_dir = dir.path().join("custom");
    fs::create_dir_all(&custom_dir).unwrap();
    let custom_missing = custom_dir.join("git");
    env.set("ORD_GIT", &custom_missing);
    assert_eq!(selected_executable(), None);
    let custom_git = fake_git(
        &custom_dir,
        "git",
        "#!/bin/sh\necho 'git version 2.42.0'\n",
        "@echo off\r\necho git version 2.42.0\r\n",
    );
    env.set("ORD_GIT", &custom_git);
    let expected_custom = resolved_path(&custom_git);
    assert_eq!(selected_executable(), Some(expected_custom));
}

#[test]
fn unwrap_cmd_trampoline_respects_msystem_and_sh_on_path() {
    let make_exec = |path: &Path| {
        fs::write(path, b"stub").unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(path, fs::Permissions::from_mode(0o755)).unwrap();
        }
    };

    let dir = TestDir::new("msystem-trampoline");
    let installation = dir.path().join("Git");
    let cmd = installation.join("cmd");
    let mingw_bin = installation.join("mingw64").join("bin");
    let fallback_bin = installation.join("bin");
    let usr_bin = installation.join("usr").join("bin");
    fs::create_dir_all(&cmd).unwrap();
    fs::create_dir_all(&mingw_bin).unwrap();
    fs::create_dir_all(&fallback_bin).unwrap();
    fs::create_dir_all(&usr_bin).unwrap();

    let trampoline = cmd.join("git.exe");
    let mingw_git = mingw_bin.join("git.exe");
    let fallback_git = fallback_bin.join("git.exe");
    let sh_exe = usr_bin.join("sh.exe");
    make_exec(&trampoline);
    make_exec(&mingw_git);
    make_exec(&fallback_git);
    make_exec(&sh_exe);

    let path_without_sh = std::env::join_paths([&cmd]).unwrap();
    let path_with_sh = std::env::join_paths([&cmd, &usr_bin]).unwrap();

    let mut env = EnvGuard::new();
    // MSYSTEM unset: unwraps to mingw64\bin\git.exe even without sh.exe on PATH.
    env.remove("MSYSTEM");
    assert_eq!(
        unwrap_cmd_trampoline(trampoline.clone(), &path_without_sh),
        mingw_git
    );

    // MSYSTEM set and sh.exe absent from PATH: keeps trampoline.
    env.set("MSYSTEM", "MINGW64");
    assert_eq!(
        unwrap_cmd_trampoline(trampoline.clone(), &path_without_sh),
        trampoline
    );

    // MSYSTEM set and sh.exe present on PATH: unwraps to mingw64\bin\git.exe.
    assert_eq!(
        unwrap_cmd_trampoline(trampoline.clone(), &path_with_sh),
        mingw_git
    );

    // Fallback to bin\git.exe when mingw64\bin\git.exe is absent.
    fs::remove_file(&mingw_git).unwrap();
    assert_eq!(
        unwrap_cmd_trampoline(trampoline.clone(), &path_with_sh),
        fallback_git
    );
}

#[test]
fn check_discovery_rejects_mismatched_git_dir() {
    let dir = TestDir::new("discovery-mismatch");
    let root = dir.path().join("repo");
    let foreign = dir.path().join("foreign");
    init_git(&root);
    init_git(&foreign);
    let foreign_git = foreign.join(".git");

    #[cfg(not(windows))]
    let unix = format!(
        "#!/bin/sh\nfor arg in \"$@\"; do\n  if [ \"$arg\" = version ]; then echo 'git version 2.40.0'; exit 0; fi\n  if [ \"$arg\" = rev-parse ]; then printf '%s\\n' {}; exit 0; fi\ndone\nexit 0\n",
        pqvcs_cli_git::git::binary::test_support::shell_quote(&foreign_git)
    );
    #[cfg(not(windows))]
    let windows = String::new();
    #[cfg(windows)]
    let unix = String::new();
    #[cfg(windows)]
    let windows = format!(
        "@echo off\r\n:scan\r\nif \"%~1\"==\"\" exit /b 0\r\nif \"%~1\"==\"version\" (\r\n  echo git version 2.40.0\r\n  exit /b 0\r\n)\r\nif \"%~1\"==\"rev-parse\" (\r\n  echo {}\r\n  exit /b 0\r\n)\r\nshift\r\ngoto scan\r\n",
        foreign_git.to_string_lossy()
    );
    let fake = fake_git(dir.path(), "git-mismatch", &unix, &windows);
    let mut env = EnvGuard::new();
    env.set("ORD_GIT", &fake);
    let git = Git::find(&root).unwrap();

    let err = git.check_discovery().unwrap_err();
    assert!(matches!(err, CliError::NotColocatable(_)), "{err}");
    assert_eq!(err.stable_kind(), "not_colocatable");
}

#[cfg(unix)]
#[test]
fn check_discovery_succeeds_under_symlinked_parent_directory() {
    use std::os::unix::fs::symlink;

    let dir = TestDir::new("discovery-symlink-parent");
    let real_parent = dir.path().join("real-parent");
    let link_parent = dir.path().join("link-parent");
    let root = real_parent.join("repo");
    init_git(&root);
    symlink(&real_parent, &link_parent).unwrap();

    let mut env = EnvGuard::new();
    isolate_git_env(&mut env, dir.path());
    env.remove("ORD_GIT");

    let git = Git::find(&link_parent.join("repo")).unwrap();
    git.check_discovery().unwrap();
}

#[cfg(unix)]
#[test]
fn run_interactive_scrubs_env_applies_hooks_override_and_respects_tty() {
    let dir = TestDir::new("interactive-env-tty");
    let root = dir.path().join("repo");
    fs::create_dir(&root).unwrap();
    let capture_tty = dir.path().join("capture-tty.txt");
    let capture_pipe = dir.path().join("capture-pipe.txt");
    let fake = fake_git(
        dir.path(),
        "git-interactive-probe",
        "#!/bin/sh\n\
         for arg in \"$@\"; do\n\
           if [ \"$arg\" = \"version\" ]; then\n\
             echo 'git version 2.40.0'\n\
             exit 0\n\
           fi\n\
         done\n\
         {\n\
           printf 'ARGS=%s\\n' \"$*\"\n\
           printf 'ORD_AGENT_KEY=%s\\n' \"${ORD_AGENT_KEY-<unset>}\"\n\
           printf 'GIT_DIR=%s\\n' \"${GIT_DIR-<unset>}\"\n\
           printf 'GIT_CONFIG_GLOBAL=%s\\n' \"${GIT_CONFIG_GLOBAL-<unset>}\"\n\
           printf 'GIT_TERMINAL_PROMPT=%s\\n' \"${GIT_TERMINAL_PROMPT-<unset>}\"\n\
         } > \"$ORD_TEST_CAPTURE\"\n\
         exit 0\n",
        "",
    );

    let mut env = EnvGuard::new();
    env.set("ORD_GIT", &fake);
    env.set("ORD_AGENT_KEY", "secret-agent-key");
    env.set("GIT_DIR", "/tmp/bogus-git-dir");
    env.set("GIT_CONFIG_GLOBAL", "/tmp/bogus-global-config");
    env.remove("GIT_TERMINAL_PROMPT");

    let git = Git::find(&root).unwrap();

    env.set("ORD_TEST_CAPTURE", &capture_tty);
    git.run_interactive_with_tty(&[OsStr::new("fetch")], true)
        .unwrap();
    let tty_out = fs::read_to_string(&capture_tty).unwrap();
    assert!(
        tty_out.contains(&format!("-c {HOOKS_OVERRIDE}")),
        "expected hooks override in args:\n{tty_out}"
    );
    assert!(
        tty_out.contains("ORD_AGENT_KEY=<unset>\n"),
        "expected ORD_AGENT_KEY scrubbed:\n{tty_out}"
    );
    assert!(
        tty_out.contains("GIT_DIR=<unset>\n"),
        "expected GIT_DIR scrubbed:\n{tty_out}"
    );
    assert!(
        tty_out.contains("GIT_CONFIG_GLOBAL=<unset>\n"),
        "expected GIT_CONFIG_GLOBAL scrubbed:\n{tty_out}"
    );
    assert!(
        tty_out.contains("GIT_TERMINAL_PROMPT=<unset>\n"),
        "expected GIT_TERMINAL_PROMPT not forced to 0 on TTY:\n{tty_out}"
    );

    env.set("ORD_TEST_CAPTURE", &capture_pipe);
    git.run_interactive_with_tty(&[OsStr::new("fetch")], false)
        .unwrap();
    let pipe_out = fs::read_to_string(&capture_pipe).unwrap();
    assert!(
        pipe_out.contains("GIT_TERMINAL_PROMPT=0\n"),
        "expected GIT_TERMINAL_PROMPT=0 when stdin is not a TTY:\n{pipe_out}"
    );

    let capture_hooks = dir.path().join("capture-hooks.txt");
    env.set("ORD_TEST_CAPTURE", &capture_hooks);
    git.run_interactive_with_hooks_and_tty(&[OsStr::new("push")], false)
        .unwrap();
    let hooks_out = fs::read_to_string(&capture_hooks).unwrap();
    assert!(
        !hooks_out.contains(HOOKS_OVERRIDE),
        "expected HOOKS_OVERRIDE omitted when allow_hooks=true:\n{hooks_out}"
    );
    assert!(
        hooks_out.contains("ORD_AGENT_KEY=<unset>\n"),
        "expected ORD_AGENT_KEY still scrubbed:\n{hooks_out}"
    );
    assert!(
        hooks_out.contains("GIT_DIR=<unset>\n"),
        "expected GIT_DIR still scrubbed:\n{hooks_out}"
    );
    assert!(
        hooks_out.contains("GIT_TERMINAL_PROMPT=0\n"),
        "expected GIT_TERMINAL_PROMPT=0 when stdin is not a TTY:\n{hooks_out}"
    );
}

#[test]
fn override_executable_is_thread_local_and_restores_on_drop() {
    let dir = TestDir::new("override-executable");
    let root = dir.path().join("repo");
    fs::create_dir(&root).unwrap();
    let custom = fake_git(
        dir.path(),
        "scoped-git",
        "#!/bin/sh\necho 'git version 2.41.0'\n",
        "@echo off\r\necho git version 2.41.0\r\n",
    );

    let mut env = EnvGuard::new();
    env.remove("ORD_GIT");
    let baseline = selected_executable();

    let expected = resolved_path(&custom);
    let guard = override_executable(custom);
    assert_eq!(selected_executable(), Some(expected.clone()));
    let found = Git::find(&root).unwrap();
    assert_eq!(found.exe(), expected.as_path());
    assert_eq!(found.version(), (2, 41, 0));

    // Other threads do not see this thread's override.
    let other_thread = std::thread::spawn(current_executable_override)
        .join()
        .unwrap();
    assert_eq!(other_thread, None);

    drop(guard);
    assert_eq!(selected_executable(), baseline);
}

#[cfg(unix)]
#[test]
fn worktree_helpers_use_ord_git_scrub_env_and_disable_hooks() {
    use std::os::unix::fs::PermissionsExt;

    let dir = TestDir::new("git-worktree-helpers");
    let root = dir.path().join("repo");
    init_git(&root);

    let git_exe = pqvcs_cli_git::git::binary::find_on_path()
        .expect("real git binary must be on PATH for unit tests");

    // Create an initial commit in `root`.
    fs::write(root.join("hello.txt"), "hello\n").unwrap();
    let add = real_git(&root, &["add", "hello.txt"]);
    assert!(add.status.success(), "{add:?}");
    let commit = real_git(
        &root,
        &[
            "-c",
            "user.name=Test",
            "-c",
            "user.email=test@example.com",
            "commit",
            "-q",
            "-m",
            "init",
        ],
    );
    assert!(commit.status.success(), "{commit:?}");

    // Install a post-checkout hook that would create a marker if HOOKS_OVERRIDE were omitted.
    let hook_marker = dir.path().join("hook-ran.marker");
    let hook_path = root.join(".git").join("hooks").join("post-checkout");
    fs::create_dir_all(hook_path.parent().unwrap()).unwrap();
    fs::write(
        &hook_path,
        format!(
            "#!/bin/sh\necho ran > {}\n",
            pqvcs_cli_git::git::binary::test_support::shell_quote(&hook_marker)
        ),
    )
    .unwrap();
    fs::set_permissions(&hook_path, fs::Permissions::from_mode(0o755)).unwrap();

    // Isolate PATH to /nonexistent, set ORD_GIT to the real git binary, and
    // plant hostile GIT_DIR / ORD_AGENT_KEY env vars that must be scrubbed.
    let mut env = EnvGuard::new();
    env.set("ORD_GIT", &git_exe);
    env.set("PATH", "/nonexistent");
    env.set("GIT_DIR", "/nonexistent/git-dir");
    env.set("ORD_AGENT_KEY", "secret-agent-key");

    let git = Git::find(&root).expect("Git::find must honor ORD_GIT even with PATH=/nonexistent");
    let head = git.rev_parse_head().expect("rev_parse_head should succeed");
    assert_eq!(head.len(), 40, "expected 40-char SHA-1 hex, got {head}");

    let wt = dir.path().join("wt1");
    git.worktree_add(&wt, &head)
        .expect("worktree_add should succeed");
    assert!(wt.join("hello.txt").is_file());
    assert!(wt.join(".git").is_file());
    assert!(
        !hook_marker.exists(),
        "HOOKS_OVERRIDE must prevent post-checkout hook from running during worktree_add"
    );

    git.worktree_remove(&wt)
        .expect("worktree_remove should succeed");
    assert!(!wt.exists(), "worktree directory should be removed");
}
