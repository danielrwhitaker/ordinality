use std::ffi::OsStr;
use std::fs;
use std::path::Path;

use pqvcs_cli_core::error::CliError;
use pqvcs_cli_core::keys::{AGENT_KEY_VAR, AGENT_RUN_VAR};
use pqvcs_cli_core::repo::Config;
use pqvcs_cli_core::repo::{
    DEFAULT_GIT_PROVENANCE_TRAILERS, DEFAULT_HOOK_TIMEOUT_SECONDS, DEFAULT_MAX_NEW_FILE_SIZE,
};
use pqvcs_cli_git::git::binary::test_support::{isolate_git_env, real_git, EnvGuard, TestDir};
use pqvcs_cli_git::hooks::shebang::{
    parse_shebang, read_shebang_line, resolve_shebang_command_with, ShebangTarget,
    MAX_SHEBANG_BYTES,
};
#[cfg(any(windows, debug_assertions))]
use pqvcs_cli_git::hooks::{build_powershell_hook_command, windows_hook_candidates};
use pqvcs_cli_git::hooks::{
    resolve_git_pre_commit_hook, run_commit_msg, run_post_save, run_pre_push, run_pre_save,
    verify_no_symlink_components, SignerKind,
};
use pqvcs_kernel::crypto::keys::Profile;
use pqvcs_kernel::hash::HashAlgorithm;

fn sample_config() -> Config {
    Config {
        format: 1,
        repository: [0x11; 16],
        hash: HashAlgorithm::Sha384,
        profile: Profile::Default,
        case_insensitive: false,
        normalization: pqvcs_cli_core::wc::portable::Normalization::None,
        max_new_file_size: DEFAULT_MAX_NEW_FILE_SIZE,
        git_provenance_trailers: DEFAULT_GIT_PROVENANCE_TRAILERS,
        mergetool: None,
        pre_save_hook: None,
        commit_msg_hook: None,
        post_save_hook: None,
        pre_push_hook: None,
        allow_tracked_pre_save_hook: false,
        allow_tracked_hooks: false,
        git_pre_commit_hook: false,
        git_hooks: false,
        git_pre_push_hook: false,
        hook_timeout_seconds: DEFAULT_HOOK_TIMEOUT_SECONDS,
        lock_timeout_ms: None,
        auto_pack_loose_objects: pqvcs_cli_core::repo::DEFAULT_AUTO_PACK_LOOSE_OBJECTS,
        auto_pack_loose_bytes: pqvcs_cli_core::repo::DEFAULT_AUTO_PACK_LOOSE_BYTES,
    }
}

fn write_hook(path: &Path, unix: &str, windows: &str) {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).unwrap();
    }
    #[cfg(windows)]
    {
        let _ = unix;
        fs::write(path, windows).unwrap();
    }
    #[cfg(not(windows))]
    {
        let _ = windows;
        fs::write(path, unix).unwrap();
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(path, fs::Permissions::from_mode(0o755)).unwrap();
    }
}

#[test]
fn configured_hook_scrubs_agent_env_and_sets_metadata() {
    let dir = TestDir::new("hook-env-scrub");
    let root = dir.path().join("repo");
    fs::create_dir_all(&root).unwrap();
    let report = root.join("env-report.txt");
    let mut env = EnvGuard::new();
    env.set(AGENT_KEY_VAR, "secret-agent-key-material");
    env.set(AGENT_RUN_VAR, "0123456789abcdef0123456789abcdef");
    env.set("GIT_DIR", "/tmp/wrong-git");

    let mut cfg = sample_config();
    #[cfg(not(windows))]
    {
        cfg.pre_save_hook = Some(
            "printf 'key=%s\\nrun=%s\\ngit=%s\\nsigner=%s\\nstage=%s\\nroot=%s\\ncwd=%s\\n' \
             \"${ORD_AGENT_KEY:-absent}\" \"${ORD_AGENT_RUN:-absent}\" \
             \"${GIT_DIR:-absent}\" \"$ORD_SIGNER_KIND\" \"$ORD_HOOK_STAGE\" \"$ORD_REPO_ROOT\" \"$(pwd)\" \
             > env-report.txt"
                .to_owned(),
        );
    }
    #[cfg(windows)]
    {
        cfg.pre_save_hook = Some(
            "(echo key=%ORD_AGENT_KEY%& echo run=%ORD_AGENT_RUN%& echo git=%GIT_DIR%& \
             echo signer=%ORD_SIGNER_KIND%& echo stage=%ORD_HOOK_STAGE%& echo root=%ORD_REPO_ROOT%& echo cwd=%CD%) > env-report.txt"
                .to_owned(),
        );
    }

    run_pre_save(&root, &cfg, false, SignerKind::Agent).unwrap();
    let text = fs::read_to_string(&report).unwrap();
    assert!(!text.contains("secret-agent-key-material"), "{text}");
    assert!(!text.contains("0123456789abcdef0123456789abcdef"), "{text}");
    assert!(!text.contains("/tmp/wrong-git"), "{text}");
    assert!(text.contains("signer=agent"), "{text}");
    assert!(text.contains("stage=pre-save"), "{text}");
    assert!(
        text.contains(&format!("root={}", root.display())),
        "missing repo root in {text}"
    );
}

#[test]
fn native_hook_is_skipped_unless_explicitly_allowed() {
    let dir = TestDir::new("hook-default-opt-out");
    let root = dir.path().join("repo");
    fs::create_dir_all(&root).unwrap();
    #[cfg(windows)]
    let hook_path = root.join(".ord").join("hooks").join("pre-save.cmd");
    #[cfg(not(windows))]
    let hook_path = root.join(".ord").join("hooks").join("pre-save");
    write_hook(
        &hook_path,
        "#!/bin/sh\necho ran > marker.txt\n",
        "@echo off\r\necho ran> marker.txt\r\n",
    );

    let mut cfg = sample_config();
    assert!(!cfg.allow_tracked_pre_save_hook);
    assert!(!cfg.allow_tracked_hooks);
    run_pre_save(&root, &cfg, false, SignerKind::Device).unwrap();
    assert!(
        !root.join("marker.txt").exists(),
        "native hook must not execute when allow_tracked_pre_save_hook and allow_tracked_hooks are false"
    );

    cfg.allow_tracked_pre_save_hook = true;
    run_pre_save(&root, &cfg, false, SignerKind::Device).unwrap();
    assert!(root.join("marker.txt").is_file());
    fs::remove_file(root.join("marker.txt")).unwrap();

    // allow_tracked_hooks also enables pre-save when allow_tracked_pre_save_hook is false.
    cfg.allow_tracked_pre_save_hook = false;
    cfg.allow_tracked_hooks = true;
    run_pre_save(&root, &cfg, false, SignerKind::Device).unwrap();
    assert!(root.join("marker.txt").is_file());
}

#[test]
fn commit_msg_post_save_and_pre_push_stages_execute_and_respect_opt_in() {
    let dir = TestDir::new("hook-all-stages");
    let root = dir.path().join("repo");
    fs::create_dir_all(&root).unwrap();

    #[cfg(windows)]
    let ext = ".cmd";
    #[cfg(not(windows))]
    let ext = "";

    let commit_msg_path = root
        .join(".ord")
        .join("hooks")
        .join(format!("commit-msg{ext}"));
    let post_save_path = root
        .join(".ord")
        .join("hooks")
        .join(format!("post-save{ext}"));
    let pre_push_path = root
        .join(".ord")
        .join("hooks")
        .join(format!("pre-push{ext}"));

    write_hook(
        &commit_msg_path,
        "#!/bin/sh\nprintf '[NATIVE] %s\\n' \"$(cat \"$1\")\" > \"$1\"\n",
        "@echo off\r\nset /p msg=<\"%ORD_COMMIT_MSG_FILE%\"\r\necho [NATIVE] %msg%> \"%ORD_COMMIT_MSG_FILE%\"\r\n",
    );
    write_hook(
        &post_save_path,
        "#!/bin/sh\necho \"$ORD_HOOK_STAGE\" > post-save.txt\n",
        "@echo off\r\necho %ORD_HOOK_STAGE%> post-save.txt\r\n",
    );
    write_hook(
        &pre_push_path,
        "#!/bin/sh\necho \"$ORD_HOOK_STAGE\" > pre-push.txt\n",
        "@echo off\r\necho %ORD_HOOK_STAGE%> pre-push.txt\r\n",
    );

    let mut cfg = sample_config();
    // All tracked hooks skipped by default.
    let unchanged = run_commit_msg(&root, &cfg, false, SignerKind::Device, "hello").unwrap();
    assert_eq!(unchanged, "hello");
    run_post_save(&root, &cfg, SignerKind::Device).unwrap();
    run_pre_push(&root, &cfg, SignerKind::Device).unwrap();
    assert!(!root.join("post-save.txt").exists());
    assert!(!root.join("pre-push.txt").exists());

    // Opting in via allow_tracked_hooks enables commit-msg, post-save, and pre-push.
    cfg.allow_tracked_hooks = true;
    #[cfg(not(windows))]
    {
        cfg.commit_msg_hook = Some("printf '%s [CFG]\\n' \"$(cat \"$1\")\" > \"$1\"".to_owned());
        cfg.post_save_hook = Some("echo cfg-post >> post-save.txt".to_owned());
        cfg.pre_push_hook = Some("echo cfg-push >> pre-push.txt".to_owned());
    }
    #[cfg(windows)]
    {
        cfg.post_save_hook = Some("echo cfg-post>> post-save.txt".to_owned());
        cfg.pre_push_hook = Some("echo cfg-push>> pre-push.txt".to_owned());
    }

    let updated = run_commit_msg(&root, &cfg, false, SignerKind::Device, "hello").unwrap();
    #[cfg(not(windows))]
    assert_eq!(updated, "[NATIVE] hello [CFG]");
    #[cfg(windows)]
    assert!(updated.contains("[NATIVE]"), "{updated}");

    run_post_save(&root, &cfg, SignerKind::Device).unwrap();
    let post_text = fs::read_to_string(root.join("post-save.txt")).unwrap();
    assert!(post_text.contains("post-save"), "{post_text}");
    assert!(post_text.contains("cfg-post"), "{post_text}");

    run_pre_push(&root, &cfg, SignerKind::Device).unwrap();
    let push_text = fs::read_to_string(root.join("pre-push.txt")).unwrap();
    assert!(push_text.contains("pre-push"), "{push_text}");
    assert!(push_text.contains("cfg-push"), "{push_text}");
}

#[test]
fn timed_out_hook_is_terminated_and_reports_stage_and_timeout() {
    let dir = TestDir::new("hook-timeout");
    let root = dir.path().join("repo");
    fs::create_dir_all(&root).unwrap();

    let mut cfg = sample_config();
    cfg.hook_timeout_seconds = 1;
    #[cfg(not(windows))]
    {
        cfg.pre_push_hook = Some("sleep 30".to_owned());
    }
    #[cfg(windows)]
    {
        cfg.pre_push_hook = Some("ping -n 30 127.0.0.1 >nul".to_owned());
    }

    let start = std::time::Instant::now();
    let err = run_pre_push(&root, &cfg, SignerKind::Device).unwrap_err();
    let elapsed = start.elapsed();
    assert!(
        elapsed < std::time::Duration::from_secs(10),
        "timed-out hook took too long to terminate: {elapsed:?}"
    );
    match &err {
        CliError::HookFailed {
            stage,
            hook,
            reason,
        } => {
            assert_eq!(stage, "pre-push");
            assert_eq!(hook, "config pre_push_hook");
            assert!(reason.contains("timed out after 1s"), "{reason}");
        }
        other => panic!("expected HookFailed, got {other:?}"),
    }
    let rendered = err.to_string();
    assert!(rendered.contains("pre-push hook"), "{rendered}");
    assert!(rendered.contains("timed out after 1s"), "{rendered}");
}

#[test]
fn timeout_zero_disables_timeout_enforcement() {
    let dir = TestDir::new("hook-timeout-disabled");
    let root = dir.path().join("repo");
    fs::create_dir_all(&root).unwrap();

    let mut cfg = sample_config();
    cfg.hook_timeout_seconds = 0;
    assert_eq!(cfg.hook_timeout(), None);
    #[cfg(not(windows))]
    {
        cfg.post_save_hook = Some("echo ok > done.txt".to_owned());
    }
    #[cfg(windows)]
    {
        cfg.post_save_hook = Some("echo ok> done.txt".to_owned());
    }

    run_post_save(&root, &cfg, SignerKind::Device).unwrap();
    assert!(root.join("done.txt").is_file());
}

#[test]
fn non_regular_hook_files_are_refused() {
    let dir = TestDir::new("hook-non-regular");
    let root = dir.path().join("repo");
    let hook_path = root.join(".ord").join("hooks").join("pre-save");
    fs::create_dir_all(&hook_path).unwrap();

    let mut cfg = sample_config();
    cfg.allow_tracked_pre_save_hook = true;

    let err = run_pre_save(&root, &cfg, false, SignerKind::Device).unwrap_err();
    assert!(
        matches!(err, CliError::HookFailed { ref stage, .. } if stage == "pre-save"),
        "expected HookFailed for directory, got {err:?}"
    );
    fs::remove_dir(&hook_path).unwrap();

    #[cfg(unix)]
    {
        use std::os::unix::fs::symlink;

        // Broken symlink is refused.
        symlink(root.join("does-not-exist"), &hook_path).unwrap();
        let err = run_pre_save(&root, &cfg, false, SignerKind::Device).unwrap_err();
        assert!(
            matches!(err, CliError::HookFailed { .. }),
            "expected HookFailed for broken symlink, got {err:?}"
        );
        fs::remove_file(&hook_path).unwrap();

        // Valid symlink pointing to an executable regular file is also refused.
        let target_script = dir.path().join("real-hook.sh");
        write_hook(
            &target_script,
            "#!/bin/sh\necho symlink-ran > symlink-marker.txt\n",
            "",
        );
        symlink(&target_script, &hook_path).unwrap();
        let err = run_pre_save(&root, &cfg, false, SignerKind::Device).unwrap_err();
        assert!(
            matches!(err, CliError::HookFailed { .. }),
            "expected HookFailed for valid symlink, got {err:?}"
        );
        assert!(!root.join("symlink-marker.txt").exists());
        fs::remove_file(&hook_path).unwrap();

        // FIFO is refused without blocking.
        pqvcs_cli_git::mkfifo_for_test(&hook_path, "0700");
        let err = run_pre_save(&root, &cfg, false, SignerKind::Device).unwrap_err();
        assert!(
            matches!(err, CliError::HookFailed { .. }),
            "expected HookFailed for FIFO, got {err:?}"
        );
        fs::remove_file(&hook_path).unwrap();

        // Symlinked parent directory (.ord/hooks -> external dir) is refused.
        let external_hooks = dir.path().join("external-hooks");
        write_hook(
            &external_hooks.join("pre-save"),
            "#!/bin/sh\necho parent-symlink-ran > parent-marker.txt\n",
            "",
        );
        let hooks_dir = root.join(".ord").join("hooks");
        fs::remove_dir(&hooks_dir).unwrap();
        symlink(&external_hooks, &hooks_dir).unwrap();
        let err = run_pre_save(&root, &cfg, false, SignerKind::Device).unwrap_err();
        assert!(
            matches!(err, CliError::HookFailed { .. }),
            "expected HookFailed for symlinked parent directory, got {err:?}"
        );
        assert!(!root.join("parent-marker.txt").exists());
    }
}

#[test]
fn git_pre_commit_resolution_respects_core_hooks_path_and_default_fallback() {
    let dir = TestDir::new("hook-git-path");
    let home = TestDir::new("hook-git-home");
    let mut env = EnvGuard::new();
    isolate_git_env(&mut env, home.path());
    env.remove("ORD_GIT");

    let root = dir.path().join("repo");
    fs::create_dir_all(&root).unwrap();
    assert!(real_git(&root, &["init", "--quiet", "--template="])
        .status
        .success());

    // Default fallback: .git/hooks/pre-commit.
    #[cfg(windows)]
    let default_hook = root.join(".git/hooks/pre-commit.cmd");
    #[cfg(not(windows))]
    let default_hook = root.join(".git/hooks/pre-commit");
    write_hook(
        &default_hook,
        "#!/bin/sh\necho default > ran.txt\n",
        "@echo off\r\necho default> ran.txt\r\n",
    );
    assert_eq!(
        resolve_git_pre_commit_hook(&root).unwrap(),
        Some(default_hook.clone())
    );

    // Relative core.hooksPath overrides default.
    assert!(real_git(&root, &["config", "core.hooksPath", ".githooks"])
        .status
        .success());
    #[cfg(windows)]
    let custom_rel = root.join(".githooks/pre-commit.cmd");
    #[cfg(not(windows))]
    let custom_rel = root.join(".githooks/pre-commit");
    write_hook(
        &custom_rel,
        "#!/bin/sh\necho custom-rel > ran.txt\n",
        "@echo off\r\necho custom-rel> ran.txt\r\n",
    );
    assert_eq!(
        resolve_git_pre_commit_hook(&root).unwrap(),
        Some(custom_rel.clone())
    );

    // Absolute core.hooksPath overrides relative.
    let abs_dir = dir.path().join("abs-hooks");
    #[cfg(windows)]
    let custom_abs = abs_dir.join("pre-commit.cmd");
    #[cfg(not(windows))]
    let custom_abs = abs_dir.join("pre-commit");
    write_hook(
        &custom_abs,
        "#!/bin/sh\necho custom-abs > ran.txt\n",
        "@echo off\r\necho custom-abs> ran.txt\r\n",
    );
    assert!(real_git(
        &root,
        &["config", "core.hooksPath", abs_dir.to_str().unwrap()]
    )
    .status
    .success());
    assert_eq!(
        resolve_git_pre_commit_hook(&root).unwrap(),
        Some(custom_abs)
    );
}
#[test]
fn shebang_parsing_supports_posix_shells_env_split_crlf_and_rejects_malformed() {
    assert_eq!(
        parse_shebang("/bin/sh", "pre-save", "hook").unwrap(),
        ShebangTarget::PosixShell {
            raw: "/bin/sh".to_owned(),
            args: vec![],
        }
    );
    assert_eq!(
        parse_shebang("/usr/bin/sh -e", "pre-save", "hook").unwrap(),
        ShebangTarget::PosixShell {
            raw: "/usr/bin/sh".to_owned(),
            args: vec!["-e".to_owned()],
        }
    );
    assert_eq!(
        parse_shebang("/bin/bash", "pre-save", "hook").unwrap(),
        ShebangTarget::PosixShell {
            raw: "/bin/bash".to_owned(),
            args: vec![],
        }
    );
    assert_eq!(
        parse_shebang("/usr/bin/bash", "pre-save", "hook").unwrap(),
        ShebangTarget::PosixShell {
            raw: "/usr/bin/bash".to_owned(),
            args: vec![],
        }
    );
    assert_eq!(
        parse_shebang("/usr/bin/env python3", "pre-save", "hook").unwrap(),
        ShebangTarget::Command {
            raw: "python3".to_owned(),
            program: "python3".to_owned(),
            args: vec![],
        }
    );
    assert_eq!(
        parse_shebang("/usr/bin/env node", "pre-save", "hook").unwrap(),
        ShebangTarget::Command {
            raw: "node".to_owned(),
            program: "node".to_owned(),
            args: vec![],
        }
    );
    assert_eq!(
        parse_shebang("/usr/bin/env pwsh", "pre-save", "hook").unwrap(),
        ShebangTarget::Command {
            raw: "pwsh".to_owned(),
            program: "pwsh".to_owned(),
            args: vec![],
        }
    );
    assert_eq!(
        parse_shebang("/usr/bin/env -S python3 -u", "pre-save", "hook").unwrap(),
        ShebangTarget::Command {
            raw: "python3".to_owned(),
            program: "python3".to_owned(),
            args: vec!["-u".to_owned()],
        }
    );
    assert_eq!(
        parse_shebang(
            "/usr/bin/env -S node --no-warnings \"arg with spaces\"",
            "pre-save",
            "hook"
        )
        .unwrap(),
        ShebangTarget::Command {
            raw: "node".to_owned(),
            program: "node".to_owned(),
            args: vec!["--no-warnings".to_owned(), "arg with spaces".to_owned()],
        }
    );
    assert_eq!(
        parse_shebang("/usr/bin/python3", "pre-save", "hook").unwrap(),
        ShebangTarget::Command {
            raw: "/usr/bin/python3".to_owned(),
            program: "/usr/bin/python3".to_owned(),
            args: vec![],
        }
    );

    for bad in [
        "",
        "   ",
        "/usr/bin/env",
        "/usr/bin/env   ",
        "/usr/bin/env -S",
        "/usr/bin/env -S   ",
        "/usr/bin/env -S \"unterminated",
        "/usr/bin/env -i",
        "/usr/bin/",
    ] {
        let err = parse_shebang(bad, "pre-save", "hook").unwrap_err();
        assert!(
            matches!(err, CliError::HookFailed { .. }),
            "expected HookFailed for {bad:?}, got {err:?}"
        );
    }

    // Bounded first-line reading handles CRLF, non-shebang files, and overlong lines.
    let dir = TestDir::new("hook-shebang-read");
    let crlf_hook = dir.path().join("crlf-hook");
    fs::write(&crlf_hook, "#!/usr/bin/env python3\r\nprint('hi')\r\n").unwrap();
    assert_eq!(
        read_shebang_line(&crlf_hook, "pre-save", "hook").unwrap(),
        Some("/usr/bin/env python3".to_owned())
    );

    let no_shebang = dir.path().join("plain-hook");
    fs::write(&no_shebang, "echo hello\n").unwrap();
    assert_eq!(
        read_shebang_line(&no_shebang, "pre-save", "hook").unwrap(),
        None
    );

    let overlong = dir.path().join("overlong-hook");
    let mut long_line = String::from("#!/usr/bin/env ");
    long_line.push_str(&"a".repeat(MAX_SHEBANG_BYTES + 16));
    long_line.push('\n');
    fs::write(&overlong, long_line).unwrap();
    let err = read_shebang_line(&overlong, "pre-save", "hook").unwrap_err();
    assert!(matches!(err, CliError::HookFailed { .. }), "{err:?}");
}

#[test]
fn shebang_resolution_resolves_path_interpreters_and_errors_when_missing() {
    let dir = TestDir::new("hook-shebang-resolve");
    let bin = dir.path().join("bin");
    fs::create_dir_all(&bin).unwrap();

    #[cfg(windows)]
    let (py_name, node_name) = ("ord-test-python3.cmd", "ord-test-node.cmd");
    #[cfg(not(windows))]
    let (py_name, node_name) = ("ord-test-python3", "ord-test-node");

    let py_shim = bin.join(py_name);
    let node_shim = bin.join(node_name);
    write_hook(&py_shim, "#!/bin/sh\nexit 0\n", "@echo off\r\n");
    write_hook(&node_shim, "#!/bin/sh\nexit 0\n", "@echo off\r\n");

    let mut env = EnvGuard::new();
    env.set("PATH", &bin);
    #[cfg(windows)]
    env.set("PATHEXT", ".CMD;.EXE;.BAT");

    let hook_path = dir.path().join("pre-save");
    let fake_sh = bin.join("sh.exe");

    // 1. POSIX shell maps to find_sh().
    let sh_target = parse_shebang("/bin/sh -e", "pre-save", "hook").unwrap();
    let sh_cmd = resolve_shebang_command_with(&sh_target, &hook_path, "pre-save", "hook", || {
        Some(fake_sh.clone())
    })
    .unwrap();
    assert_eq!(sh_cmd.get_program(), fake_sh.as_os_str());
    assert_eq!(
        sh_cmd.get_args().collect::<Vec<_>>(),
        vec![OsStr::new("-e"), hook_path.as_os_str()]
    );

    // Missing POSIX shell returns descriptive HookFailed.
    let err = resolve_shebang_command_with(&sh_target, &hook_path, "pre-save", "hook", || None)
        .unwrap_err();
    assert!(matches!(err, CliError::HookFailed { .. }), "{err:?}");

    // 2. `#!/usr/bin/env -S ord-test-python3 -u` resolves via PATH and preserves `-u`.
    let env_py = parse_shebang("/usr/bin/env -S ord-test-python3 -u", "pre-save", "hook").unwrap();
    let py_cmd =
        resolve_shebang_command_with(&env_py, &hook_path, "pre-save", "hook", || None).unwrap();
    assert!(
        py_cmd
            .get_program()
            .to_string_lossy()
            .to_ascii_lowercase()
            .ends_with(py_name),
        "unexpected program: {:?}",
        py_cmd.get_program()
    );
    assert_eq!(
        py_cmd.get_args().collect::<Vec<_>>(),
        vec![OsStr::new("-u"), hook_path.as_os_str()]
    );

    // 3. `#!/usr/bin/env ord-test-node` resolves via PATH.
    let env_node = parse_shebang("/usr/bin/env ord-test-node", "pre-save", "hook").unwrap();
    let node_cmd =
        resolve_shebang_command_with(&env_node, &hook_path, "pre-save", "hook", || None).unwrap();
    assert!(
        node_cmd
            .get_program()
            .to_string_lossy()
            .to_ascii_lowercase()
            .ends_with(node_name),
        "unexpected program: {:?}",
        node_cmd.get_program()
    );
    assert_eq!(
        node_cmd.get_args().collect::<Vec<_>>(),
        vec![hook_path.as_os_str()]
    );

    // 4. POSIX absolute path `/usr/bin/ord-test-python3` falls back to basename on PATH.
    let abs_py = parse_shebang("/usr/bin/ord-test-python3", "pre-save", "hook").unwrap();
    let abs_cmd =
        resolve_shebang_command_with(&abs_py, &hook_path, "pre-save", "hook", || None).unwrap();
    assert!(
        abs_cmd
            .get_program()
            .to_string_lossy()
            .to_ascii_lowercase()
            .ends_with(py_name),
        "unexpected program: {:?}",
        abs_cmd.get_program()
    );

    // 5. Missing interpreter returns descriptive HookFailed.
    let missing = parse_shebang(
        "/usr/bin/env definitely-missing-interp-xyz",
        "pre-save",
        "hook",
    )
    .unwrap();
    let err = resolve_shebang_command_with(&missing, &hook_path, "pre-save", "hook", || None)
        .unwrap_err();
    assert!(
        matches!(err, CliError::HookFailed { ref reason, .. } if reason.contains("definitely-missing-interp-xyz")),
        "expected descriptive HookFailed, got {err:?}"
    );

    let missing_abs =
        parse_shebang("/usr/bin/definitely-missing-interp-xyz", "pre-save", "hook").unwrap();
    let err = resolve_shebang_command_with(&missing_abs, &hook_path, "pre-save", "hook", || None)
        .unwrap_err();
    assert!(
        matches!(err, CliError::HookFailed { ref reason, .. } if reason.contains("definitely-missing-interp-xyz")),
        "expected descriptive HookFailed, got {err:?}"
    );
}

#[cfg(unix)]
#[test]
fn verify_no_symlink_components_walks_nested_intermediate_directories() {
    use std::os::unix::fs::symlink;

    let dir = TestDir::new("hook-nested-symlink");
    let root = dir.path().join("repo");
    let external = dir.path().join("external");
    fs::create_dir_all(&root).unwrap();
    fs::create_dir_all(external.join("sub")).unwrap();

    let target_hook = external.join("sub").join("pre-commit");
    write_hook(&target_hook, "#!/bin/sh\nexit 0\n", "");

    // repo/link -> external, so repo/link/sub/pre-commit has a real immediate
    // parent (`sub`) and real file (`pre-commit`), but an intermediate symlink (`link`).
    symlink(&external, root.join("link")).unwrap();
    let hook_path = root.join("link").join("sub").join("pre-commit");
    let err =
        verify_no_symlink_components(&root, &hook_path, "pre-save", "git pre-commit").unwrap_err();
    assert!(
        matches!(err, CliError::HookFailed { ref reason, .. } if reason.contains("refusing symlink")),
        "expected symlink refusal for intermediate dir, got {err:?}"
    );
}

#[cfg(windows)]
#[test]
fn verify_no_symlink_components_walks_intermediate_dirs_across_windows_prefix_and_drive_case() {
    use std::path::PathBuf;
    use std::process::Command;

    let dir = TestDir::new("hook-win-prefix-junction");
    let root = dir.path().join("repo");
    let external = dir.path().join("external");
    fs::create_dir_all(&root).unwrap();
    fs::create_dir_all(external.join("sub")).unwrap();

    let target_hook = external.join("sub").join("pre-commit.cmd");
    write_hook(&target_hook, "", "@echo off\r\n");

    // Create a directory junction at repo\link -> external (no admin privileges needed).
    let link = root.join("link");
    let status = Command::new("cmd")
        .arg("/C")
        .arg("mklink")
        .arg("/J")
        .arg(&link)
        .arg(&external)
        .status()
        .unwrap();
    assert!(status.success(), "mklink /J failed");

    let canon_root = fs::canonicalize(&root).unwrap();
    let canon_str = canon_root.to_str().unwrap();
    let non_verbatim = canon_str.strip_prefix(r"\\?\").unwrap_or(canon_str);
    let non_verbatim_root = PathBuf::from(non_verbatim);

    // 1. Verbatim `repo_root` vs non-verbatim `hook_path`.
    let hook_non_verbatim = non_verbatim_root
        .join("link")
        .join("sub")
        .join("pre-commit.cmd");
    let err = verify_no_symlink_components(
        &canon_root,
        &hook_non_verbatim,
        "pre-save",
        "git pre-commit",
    )
    .unwrap_err();
    assert!(
        matches!(err, CliError::HookFailed { ref reason, .. } if reason.contains("refusing symlink")),
        "expected symlink refusal across verbatim mismatch, got {err:?}"
    );

    // 2. Different drive-letter casing between `repo_root` and `hook_path`.
    let mut flipped = non_verbatim.to_owned();
    if let Some(first) = flipped.chars().next() {
        let toggled = if first.is_ascii_uppercase() {
            first.to_ascii_lowercase()
        } else {
            first.to_ascii_uppercase()
        };
        flipped.replace_range(..first.len_utf8(), &toggled.to_string());
    }
    let hook_flipped_drive = PathBuf::from(flipped)
        .join("link")
        .join("sub")
        .join("pre-commit.cmd");
    let err = verify_no_symlink_components(
        &non_verbatim_root,
        &hook_flipped_drive,
        "pre-save",
        "git pre-commit",
    )
    .unwrap_err();
    assert!(
        matches!(err, CliError::HookFailed { ref reason, .. } if reason.contains("refusing symlink")),
        "expected symlink refusal across drive-letter casing mismatch, got {err:?}"
    );
}

#[cfg(any(windows, debug_assertions))]
#[test]
fn windows_hook_candidates_include_ps1_and_powershell_command_preserves_arg_order() {
    let dir = TestDir::new("hook-ps1-dispatch");
    let base = dir.path().join(".ord").join("hooks").join("pre-save");
    let candidates = windows_hook_candidates(&base);
    assert!(
        candidates.contains(&dir.path().join(".ord").join("hooks").join("pre-save.ps1")),
        "expected .ps1 candidate in {candidates:?}"
    );
    assert_eq!(
        candidates,
        vec![
            base.clone(),
            dir.path().join(".ord").join("hooks").join("pre-save.cmd"),
            dir.path().join(".ord").join("hooks").join("pre-save.bat"),
            dir.path().join(".ord").join("hooks").join("pre-save.exe"),
            dir.path().join(".ord").join("hooks").join("pre-save.ps1"),
        ]
    );

    let bin_pwsh = dir.path().join("bin-pwsh");
    let bin_legacy = dir.path().join("bin-legacy");
    let bin_empty = dir.path().join("bin-empty");
    fs::create_dir_all(&bin_pwsh).unwrap();
    fs::create_dir_all(&bin_legacy).unwrap();
    fs::create_dir_all(&bin_empty).unwrap();

    #[cfg(windows)]
    let (pwsh_name, ps_name) = ("pwsh.exe", "powershell.exe");
    #[cfg(not(windows))]
    let (pwsh_name, ps_name) = ("pwsh", "powershell");

    write_hook(&bin_pwsh.join(pwsh_name), "#!/bin/sh\nexit 0\n", "");
    write_hook(&bin_pwsh.join(ps_name), "#!/bin/sh\nexit 0\n", "");
    write_hook(&bin_legacy.join(ps_name), "#!/bin/sh\nexit 0\n", "");

    let hook_path = dir.path().join(".ord").join("hooks").join("commit-msg.ps1");
    let mut env = EnvGuard::new();
    #[cfg(windows)]
    env.set("PATHEXT", ".EXE;.CMD;.BAT");

    // 1. Prefers `pwsh` and preserves `-NoProfile -ExecutionPolicy Bypass -File <hook_path> <extra_args...>`.
    env.set("PATH", &bin_pwsh);
    let mut cmd =
        build_powershell_hook_command(&hook_path, "commit-msg", ".ord/hooks/commit-msg").unwrap();
    cmd.args([OsStr::new("COMMIT_EDITMSG"), OsStr::new("message")]);
    assert!(
        cmd.get_program()
            .to_string_lossy()
            .to_ascii_lowercase()
            .ends_with(pwsh_name),
        "expected pwsh, got {:?}",
        cmd.get_program()
    );
    assert_eq!(
        cmd.get_args().collect::<Vec<_>>(),
        vec![
            OsStr::new("-NoProfile"),
            OsStr::new("-ExecutionPolicy"),
            OsStr::new("Bypass"),
            OsStr::new("-File"),
            hook_path.as_os_str(),
            OsStr::new("COMMIT_EDITMSG"),
            OsStr::new("message"),
        ]
    );

    // 2. Falls back to `powershell` when `pwsh` is absent.
    env.set("PATH", &bin_legacy);
    let fallback =
        build_powershell_hook_command(&hook_path, "commit-msg", ".ord/hooks/commit-msg").unwrap();
    assert!(
        fallback
            .get_program()
            .to_string_lossy()
            .to_ascii_lowercase()
            .ends_with(ps_name),
        "expected powershell, got {:?}",
        fallback.get_program()
    );

    // 3. Returns clear CliError::HookFailed when neither `pwsh` nor `powershell` is on PATH.
    env.set("PATH", &bin_empty);
    let err =
        build_powershell_hook_command(&hook_path, "pre-save", ".ord/hooks/pre-save").unwrap_err();
    assert!(
        matches!(
            err,
            CliError::HookFailed {
                ref stage,
                ref hook,
                ref reason
            } if stage == "pre-save"
                && hook == ".ord/hooks/pre-save"
                && reason.contains("pwsh")
                && reason.contains("powershell")
        ),
        "expected descriptive HookFailed, got {err:?}"
    );
}
