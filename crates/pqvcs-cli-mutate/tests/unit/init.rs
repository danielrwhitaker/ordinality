use std::path::Path;

use pqvcs_cli_mutate::commands::init::format_init_summary;
use pqvcs_cli_runtime::term::Style;

#[test]
fn format_init_summary_preserves_plain_and_emits_ansi_when_colored() {
    let root = Path::new("/tmp/demo-repo");
    let plain = format_init_summary(
        root,
        "active",
        true,
        "default",
        "000000000001",
        3,
        Style::plain(),
    );
    assert_eq!(
        plain,
        concat!(
            "initialized ord repository at /tmp/demo-repo\n",
            "  git colocation: active\n",
            "  signing profile: default\n",
            "  device key: 000000000001\n",
            "  tracked files: 3\n",
            "next: ord status, ord save -m \"<message>\", ord agent -- <cmd>, ord proof create, ord verify\n",
        )
    );
    assert!(!plain.contains('\x1b'));

    let colored = format_init_summary(
        root,
        "active",
        true,
        "default",
        "000000000001",
        3,
        Style::colored(),
    );
    assert!(colored.contains("\x1b[1;32minitialized ord repository at\x1b[0m"));
    assert!(colored.contains("\x1b[35m/tmp/demo-repo\x1b[0m"));
    assert!(colored.contains("\x1b[1mgit colocation:\x1b[0m \x1b[1;32mactive\x1b[0m"));
    assert!(colored.contains("\x1b[1;34m000000000001\x1b[0m"));
    assert!(colored.contains("\x1b[1mnext:\x1b[0m"));
    assert!(colored.contains(
        "\x1b[2mord status, ord save -m \"<message>\", ord agent -- <cmd>, ord proof create, ord verify\x1b[0m"
    ));

    let off = format_init_summary(
        root,
        "off (skipped with --no-git)",
        false,
        "strict",
        "000000000002",
        0,
        Style::colored(),
    );
    assert!(off.contains("\x1b[2moff (skipped with --no-git)\x1b[0m"));
}
