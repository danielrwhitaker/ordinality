use pqvcs_cli_core::prefs::{
    expand_command_alias, global_preferences_path, is_builtin_command, read_preferences_if_exists,
    validate_command_alias_name, write_preferences, AgentProfileField, LayeredPreferences,
    LogPlaceholder, LogTemplate, PrefKey, PrefScope, Preferences, TemplateSegment, CONFIG_HOME_ENV,
    MAX_COMMAND_ALIAS_DEPTH, MAX_PREFS_LEN,
};
use std::collections::BTreeMap;
use std::fs;
use std::path::PathBuf;

use pqvcs_cli_core::env::EnvGuard;
use std::sync::atomic::{AtomicU64, Ordering};

static COUNTER: AtomicU64 = AtomicU64::new(0);

struct TestDir(PathBuf);

impl TestDir {
    fn new(tag: &str) -> Self {
        let n = COUNTER.fetch_add(1, Ordering::Relaxed);
        let p = pqvcs_cli_core::test_tmp::temp_root()
            .join(format!("pqvcs-cli-prefs-{tag}-{}-{n}", std::process::id()));
        let _ = fs::remove_dir_all(&p);
        fs::create_dir_all(&p).unwrap();
        Self(p)
    }
}

impl Drop for TestDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

#[test]
fn preferences_parse_render_and_roundtrip() {
    let mut prefs = Preferences::new();
    prefs
        .set(PrefKey::CoreEditor, "code --wait".to_owned())
        .unwrap();
    prefs
        .set(PrefKey::UserName, "Ada Lovelace".to_owned())
        .unwrap();
    prefs
        .set(PrefKey::UserEmail, "ada@example.com".to_owned())
        .unwrap();
    prefs.set(PrefKey::MergeTool, "meld".to_owned()).unwrap();
    prefs
        .set(PrefKey::LogDefaultRevset, "@-".to_owned())
        .unwrap();
    prefs
        .set(
            PrefKey::LogTemplate,
            "{change_id_short} {description}".to_owned(),
        )
        .unwrap();
    prefs
        .set(PrefKey::Alias("st".to_owned()), "status".to_owned())
        .unwrap();
    prefs
        .set(PrefKey::RevsetAlias("prev".to_owned()), "@-".to_owned())
        .unwrap();

    let rendered = prefs.render();
    let parsed = Preferences::parse(rendered.as_bytes()).unwrap();
    assert_eq!(parsed, prefs);
}

#[test]
fn preferences_reject_invalid_utf8_duplicates_unknowns_and_shadowing() {
    assert!(Preferences::parse(&[0xff, 0xfe, b'\n']).is_err());
    assert!(Preferences::parse(b"unknown.key = 1\n").is_err());
    assert!(Preferences::parse(b"merge.tool = meld\nmerge.tool = vimdiff\n").is_err());
    assert!(Preferences::parse(b"alias.status = log\n").is_err());
    assert!(Preferences::parse(b"revset-alias.all = @\n").is_err());
    assert!(Preferences::parse(b"merge.tool=meld\n").is_err());
}

#[test]
fn preferences_atomic_write_and_size_limit() {
    let dir = TestDir::new("atomic");
    let path = dir.0.join("nested").join("preferences");
    let mut prefs = Preferences::new();
    prefs.set(PrefKey::MergeTool, "meld".to_owned()).unwrap();
    write_preferences(&path, &prefs).unwrap();

    let loaded = read_preferences_if_exists(&path).unwrap();
    assert_eq!(loaded, prefs);

    // No leftover temp files.
    let entries: Vec<_> = fs::read_dir(path.parent().unwrap())
        .unwrap()
        .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
        .collect();
    assert_eq!(entries, vec!["preferences".to_owned()]);

    // Oversized file is refused unread.
    let huge = format!("log.template = {}\n", "a".repeat(MAX_PREFS_LEN as usize));
    fs::write(&path, huge).unwrap();
    assert!(read_preferences_if_exists(&path).is_err());
}

#[test]
fn read_preferences_if_exists_handles_empty_exact_limit_and_limit_plus_one() {
    let dir = TestDir::new("bounds");

    let empty_path = dir.0.join("empty");
    fs::write(&empty_path, b"").unwrap();
    assert_eq!(
        read_preferences_if_exists(&empty_path).unwrap(),
        Preferences::new()
    );

    let max_len = usize::try_from(MAX_PREFS_LEN).unwrap();
    let exact_path = dir.0.join("exact");
    let mut exact = String::from("merge.tool = meld\n# ");
    exact.push_str(&"a".repeat(max_len - exact.len() - 1));
    exact.push('\n');
    assert_eq!(exact.len(), max_len);
    fs::write(&exact_path, &exact).unwrap();
    let loaded = read_preferences_if_exists(&exact_path).unwrap();
    assert_eq!(loaded.get(&PrefKey::MergeTool), Some("meld"));

    let over_path = dir.0.join("over");
    let mut over = exact;
    over.push('\n');
    assert_eq!(over.len(), max_len + 1);
    fs::write(&over_path, &over).unwrap();
    assert!(read_preferences_if_exists(&over_path).is_err());
}

#[test]
fn layered_precedence_local_overrides_global_and_default() {
    let mut global = Preferences::new();
    global.set(PrefKey::MergeTool, "meld".to_owned()).unwrap();
    global
        .set(PrefKey::LogTemplate, "{change_id_short}".to_owned())
        .unwrap();

    let mut local = Preferences::new();
    local.set(PrefKey::MergeTool, "vimdiff".to_owned()).unwrap();

    let layered = LayeredPreferences::from_layers(global, local);
    assert_eq!(
        layered.effective_get(&PrefKey::MergeTool),
        Some(("vimdiff".to_owned(), PrefScope::Local))
    );
    assert_eq!(
        layered.effective_get(&PrefKey::LogTemplate),
        Some(("{change_id_short}".to_owned(), PrefScope::Global))
    );
    assert_eq!(
        layered.effective_get(&PrefKey::LogDefaultRevset),
        Some(("@".to_owned(), PrefScope::Default))
    );
}

#[test]
fn global_path_honors_ord_config_home_and_xdg() {
    let dir = TestDir::new("env");
    let mut env = EnvGuard::new();
    env.set(CONFIG_HOME_ENV, dir.0.join("ord-home"));
    assert_eq!(
        global_preferences_path().unwrap(),
        dir.0.join("ord-home").join("preferences")
    );

    #[cfg(not(windows))]
    {
        env.remove(CONFIG_HOME_ENV);
        env.set("XDG_CONFIG_HOME", dir.0.join("xdg"));
        assert_eq!(
            global_preferences_path().unwrap(),
            dir.0.join("xdg").join("ord").join("preferences")
        );
        env.remove("XDG_CONFIG_HOME");
        env.set("HOME", dir.0.join("home"));
        assert_eq!(
            global_preferences_path().unwrap(),
            dir.0
                .join("home")
                .join(".config")
                .join("ord")
                .join("preferences")
        );
    }
}

#[test]
fn command_alias_expansion_handles_chaining_cycles_and_depth() {
    let mut aliases = BTreeMap::new();
    aliases.insert("st".to_owned(), "status".to_owned());
    aliases.insert("ll".to_owned(), "log -n 5 --no-graph".to_owned());
    aliases.insert("l2".to_owned(), "ll -r @-".to_owned());
    aliases.insert("cyc1".to_owned(), "cyc2".to_owned());
    aliases.insert("cyc2".to_owned(), "cyc1".to_owned());

    assert_eq!(
        expand_command_alias("st", &aliases).unwrap(),
        Some(vec!["status".to_owned()])
    );
    assert_eq!(
        expand_command_alias("l2", &aliases).unwrap(),
        Some(vec![
            "log".to_owned(),
            "-n".to_owned(),
            "5".to_owned(),
            "--no-graph".to_owned(),
            "-r".to_owned(),
            "@-".to_owned(),
        ])
    );
    assert_eq!(expand_command_alias("status", &aliases).unwrap(), None);
    assert!(expand_command_alias("cyc1", &aliases).is_err());

    // Depth limit check.
    let mut deep = BTreeMap::new();
    for i in 0..=MAX_COMMAND_ALIAS_DEPTH {
        deep.insert(format!("a{i}"), format!("a{}", i + 1));
    }
    deep.insert(
        format!("a{}", MAX_COMMAND_ALIAS_DEPTH + 1),
        "status".to_owned(),
    );
    assert!(expand_command_alias("a0", &deep).is_err());
}

#[test]
fn log_template_parses_placeholders_escapes_and_rejects_unknown() {
    let tpl = LogTemplate::parse("{change_id_short} {{lit}} {description}\\n").unwrap();
    assert_eq!(
        tpl.segments(),
        &[
            TemplateSegment::Placeholder(LogPlaceholder::ChangeIdShort),
            TemplateSegment::Literal(" {lit} ".to_owned()),
            TemplateSegment::Placeholder(LogPlaceholder::Description),
            TemplateSegment::Literal("\n".to_owned()),
        ]
    );
    assert!(LogTemplate::parse("").is_err());
    assert!(LogTemplate::parse("{unknown}").is_err());
    assert!(LogTemplate::parse("{change_id").is_err());
    assert!(LogTemplate::parse("bad}").is_err());
}

#[test]
fn log_template_diagnostics_include_carets_hints_and_full_placeholder_list() {
    let err = LogTemplate::parse_cli("{chng} {desc}").unwrap_err();
    assert_eq!(err.stable_kind(), "invalid_template");
    let msg = err.to_string();
    assert!(msg.contains("invalid log template:"), "{msg}");
    assert!(msg.contains("{chng} {desc}"), "{msg}");
    assert!(msg.contains("^~~~~~"), "{msg}");
    assert!(msg.contains("did you mean 'change'?"), "{msg}");
    for placeholder in [
        "change_id",
        "change_id_short",
        "revision",
        "revision_short",
        "time",
        "signer",
        "description",
        "branches",
        "tags",
        "git",
        "git_author",
        "git_committer",
        "op_tag",
        "working_copy",
    ] {
        assert!(
            msg.contains(placeholder),
            "missing {placeholder} in:\n{msg}"
        );
    }

    // Config parse preserves `invalid_config` kind without 64-character truncation.
    let cfg_err = LogTemplate::parse("{chng} {desc}").unwrap_err();
    assert_eq!(cfg_err.stable_kind(), "invalid_config");
    let cfg_msg = cfg_err.to_string();
    assert!(cfg_msg.contains("working_copy"), "{cfg_msg}");
    assert!(cfg_msg.contains("^~~~~~"), "{cfg_msg}");

    // Unclosed, nested, and unmatched braces point to the offending span.
    let unclosed = LogTemplate::parse_cli("hi {change_id")
        .unwrap_err()
        .to_string();
    assert!(unclosed.contains("   ^~~~~~~~~~"), "{unclosed}");
    let nested = LogTemplate::parse_cli("{a{b}").unwrap_err().to_string();
    assert!(nested.contains("  ^"), "{nested}");
    let unmatched = LogTemplate::parse_cli("bad}").unwrap_err().to_string();
    assert!(unmatched.contains("   ^"), "{unmatched}");

    // Control characters are escaped and never leak raw ANSI bytes.
    let esc = LogTemplate::parse_cli("\x1b{chng}")
        .unwrap_err()
        .to_string();
    assert!(!esc.contains('\x1b'), "{esc}");
    assert!(esc.contains("\\x1b{chng}"), "{esc}");
}

#[test]
fn agent_guardrail_keys_parse_validate_roundtrip_and_merge_additively() {
    let mut global = Preferences::new();
    global
        .set(PrefKey::AgentDefaultName, "global-bot".to_owned())
        .unwrap();
    global
        .set(PrefKey::AgentDefaultHours, "4".to_owned())
        .unwrap();
    global
        .set(PrefKey::AgentDefaultScope, "crates/**,docs/**".to_owned())
        .unwrap();
    global
        .set(PrefKey::AgentDenyPaths, ".env*,secrets/**".to_owned())
        .unwrap();
    global
        .set(
            PrefKey::AgentProfile {
                name: "docs".to_owned(),
                field: AgentProfileField::Name,
            },
            "docs-bot".to_owned(),
        )
        .unwrap();
    global
        .set(
            PrefKey::AgentProfile {
                name: "docs".to_owned(),
                field: AgentProfileField::Hours,
            },
            "2".to_owned(),
        )
        .unwrap();
    global
        .set(
            PrefKey::AgentProfile {
                name: "docs".to_owned(),
                field: AgentProfileField::Scope,
            },
            "docs/**".to_owned(),
        )
        .unwrap();
    global
        .set(
            PrefKey::AgentProfile {
                name: "docs".to_owned(),
                field: AgentProfileField::DenyPaths,
            },
            "docs/internal/**".to_owned(),
        )
        .unwrap();

    // Roundtrip render + parse preserves all agent keys.
    let rendered = global.render();
    let parsed = Preferences::parse(rendered.as_bytes()).unwrap();
    assert_eq!(parsed, global);

    let mut local = Preferences::new();
    local
        .set(PrefKey::AgentDefaultName, "local-bot".to_owned())
        .unwrap();
    local
        .set(PrefKey::AgentDenyPaths, "secrets/**,Cargo.lock".to_owned())
        .unwrap();
    local
        .set(
            PrefKey::AgentProfile {
                name: "coder".to_owned(),
                field: AgentProfileField::Scope,
            },
            "crates/**".to_owned(),
        )
        .unwrap();

    let layered = LayeredPreferences::from_layers(global, local);
    assert_eq!(
        layered.effective_get(&PrefKey::AgentDefaultName),
        Some(("local-bot".to_owned(), PrefScope::Local))
    );
    assert_eq!(
        layered.effective_get(&PrefKey::AgentDefaultHours),
        Some(("4".to_owned(), PrefScope::Global))
    );
    // Additive deny paths merge global + local deduplicated in order.
    assert_eq!(
        layered.effective_get(&PrefKey::AgentDenyPaths),
        Some((".env*,secrets/**,Cargo.lock".to_owned(), PrefScope::Merged))
    );
    assert_eq!(
        layered.agent_profile_names(),
        vec!["coder".to_owned(), "docs".to_owned()]
    );
    assert!(layered.has_agent_profile("docs"));
    assert!(layered.has_agent_profile("coder"));
    assert!(!layered.has_agent_profile("missing"));

    // Built-in defaults when nothing is configured.
    let empty = LayeredPreferences::default();
    assert_eq!(
        empty.effective_get(&PrefKey::AgentDefaultName),
        Some(("agent".to_owned(), PrefScope::Default))
    );
    assert_eq!(
        empty.effective_get(&PrefKey::AgentDefaultHours),
        Some(("8".to_owned(), PrefScope::Default))
    );
    assert_eq!(
        empty.effective_get(&PrefKey::AgentDefaultScope),
        Some(("**".to_owned(), PrefScope::Default))
    );
    assert_eq!(empty.effective_get(&PrefKey::AgentDenyPaths), None);
}

#[test]
fn agent_guardrail_validation_rejects_invalid_keys_and_values() {
    // Invalid profile names & unknown profile fields.
    assert!(PrefKey::parse("agent.profile..scope").is_err());
    assert!(PrefKey::parse("agent.profile.-bad.scope").is_err());
    assert!(PrefKey::parse("agent.profile.bad!name.scope").is_err());
    assert!(PrefKey::parse("agent.profile.a.b.scope").is_err());
    assert!(PrefKey::parse("agent.profile.docs.unknown").is_err());
    assert!(PrefKey::parse("agent.profile.docs").is_err());
    assert!(PrefKey::parse("agent.unknown").is_err());

    // Invalid values rejected on Preferences::parse (file load).
    for bad_line in [
        "agent.default_hours = 0\n",
        "agent.default_hours = 169\n",
        "agent.default_hours = abc\n",
        "agent.default_hours = -1\n",
        "agent.default_hours = +2\n",
        "agent.profile.docs.hours = 0\n",
        "agent.profile.docs.hours = 200\n",
        "agent.default_name =    \n",
        "agent.default_scope = ../outside\n",
        "agent.default_scope = /etc/passwd\n",
        "agent.default_scope = !Cargo.lock\n",
        "agent.default_scope = docs/**,\n",
        "agent.deny_paths = C:/Windows\n",
        "agent.deny_paths = a//b\n",
        "agent.profile.docs.deny_paths = docs\\secret\n",
    ] {
        assert!(
            Preferences::parse(bad_line.as_bytes()).is_err(),
            "expected parse error for {bad_line:?}"
        );
    }

    // Oversized agent name (> 64 bytes) rejected.
    let long_name = format!("agent.default_name = {}\n", "a".repeat(65));
    assert!(Preferences::parse(long_name.as_bytes()).is_err());
}

#[test]
fn builtin_commands_block_alias_shadowing_and_expansion_for_key_redo_provenance_gc() {
    let mut aliases = BTreeMap::new();
    for name in ["key", "redo", "provenance", "gc"] {
        assert!(
            is_builtin_command(name),
            "expected {name:?} to be recognized as a built-in command"
        );
        let err = validate_command_alias_name(name)
            .expect_err(&format!("expected alias.{name} to be rejected"));
        assert!(
            err.to_string().contains("cannot shadow a built-in command"),
            "unexpected error for alias.{name}: {err}"
        );
        assert!(
            Preferences::parse(format!("alias.{name} = status\n").as_bytes()).is_err(),
            "expected Preferences::parse to reject alias.{name}"
        );
        aliases.insert(name.to_owned(), "status".to_owned());
        assert_eq!(
            expand_command_alias(name, &aliases).unwrap(),
            None,
            "expected expand_command_alias({name:?}) to return Ok(None)"
        );
    }
}
