use std::collections::BTreeMap;

use clap::Command as ClapCommand;

use super::COMMAND_CATEGORIES;
use crate::cli::build_cli_command;

#[test]
fn every_visible_top_level_command_appears_in_exactly_one_help_category() {
    let mut cmd = build_cli_command();
    let visible: Vec<&str> = cmd
        .get_subcommands()
        .filter(|sub| !sub.is_hide_set() && sub.get_name() != "help")
        .map(ClapCommand::get_name)
        .collect();
    let hidden: Vec<&str> = cmd
        .get_subcommands()
        .filter(|sub| sub.is_hide_set())
        .map(ClapCommand::get_name)
        .collect();

    assert!(
        hidden.contains(&"hosted") && hidden.contains(&"rehearse"),
        "expected hosted and rehearse to remain hidden, got {hidden:?}"
    );

    let mut counts: BTreeMap<&str, usize> = BTreeMap::new();
    for category in COMMAND_CATEGORIES {
        for &name in category.commands {
            assert!(
                !hidden.contains(&name),
                "hidden command `{name}` must not appear in help category {:?}",
                category.heading
            );
            *counts.entry(name).or_insert(0) += 1;
        }
    }

    for &name in &visible {
        assert_eq!(
            counts.get(name).copied().unwrap_or(0),
            1,
            "visible command `{name}` must appear in exactly one help category"
        );
    }
    for (&name, &count) in &counts {
        assert_eq!(
            count, 1,
            "command `{name}` appeared {count} times across help categories"
        );
        assert!(
            visible.contains(&name),
            "categorized command `{name}` is not a visible top-level subcommand"
        );
    }

    let rendered = cmd.render_long_help().to_string();
    for heading in [
        "Repository and everyday workflow:",
        "History editing and conflict resolution:",
        "Agent control, proofs, and verification:",
        "Inspection and Git colocation:",
    ] {
        assert!(
            rendered.contains(heading),
            "expected category heading {heading:?} in rendered top-level help:\n{rendered}"
        );
    }
    assert!(rendered.contains("ord help revsets"), "{rendered}");
    assert!(rendered.contains("ord help templates"), "{rendered}");
}
