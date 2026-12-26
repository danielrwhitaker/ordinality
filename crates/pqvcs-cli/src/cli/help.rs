//! Built-in CLI help topic text, categorized top-level help rendering, and
//! topic lookup for `ord help <topic>`.

use std::collections::BTreeMap;
use std::ffi::{OsStr, OsString};
use std::fmt::Write as _;

use clap::Command as ClapCommand;

pub(super) struct HelpCategory {
    pub(super) heading: &'static str,
    pub(super) commands: &'static [&'static str],
}

/// Top-level command categories matching `README.md`'s command reference.
pub(super) const COMMAND_CATEGORIES: &[HelpCategory] = &[
    HelpCategory {
        heading: "Repository and everyday workflow",
        commands: &[
            "init",
            "clone",
            "pull",
            "workspace",
            "status",
            "diff",
            "save",
            "branch",
            "switch",
            "stash",
            "tag",
            "restore",
            "shelve",
            "apply",
            "undo",
            "redo",
            "gc",
            "doctor",
            "config",
            "version",
            "completions",
            "bugreport",
        ],
    },
    HelpCategory {
        heading: "History editing and conflict resolution",
        commands: &[
            "describe",
            "squash",
            "split",
            "abandon",
            "rebase",
            "merge",
            "duplicate",
            "resolve",
        ],
    },
    HelpCategory {
        heading: "Agent control, proofs, and verification",
        commands: &["agent", "proof", "verify", "provenance", "who", "key"],
    },
    HelpCategory {
        heading: "Inspection and Git colocation",
        commands: &[
            "show",
            "range-diff",
            "log",
            "evolog",
            "op",
            "file",
            "blame",
            "bisect",
            "git",
            "pr",
        ],
    },
];

/// Applies the four-category top-level command listing to `ord`'s root
/// `clap::Command` while keeping all subcommand definitions, aliases, hidden
/// commands, global options, and `CLI_AFTER_HELP` topics intact.
pub(super) fn with_categorized_help(cmd: ClapCommand) -> ClapCommand {
    let subcommands: BTreeMap<String, (String, Vec<String>)> = cmd
        .get_subcommands()
        .filter(|sub| !sub.is_hide_set() && sub.get_name() != "help")
        .map(|sub| {
            let about = sub.get_about().map(|s| s.to_string()).unwrap_or_default();
            let aliases = sub.get_visible_aliases().map(str::to_owned).collect();
            (sub.get_name().to_owned(), (about, aliases))
        })
        .collect();

    let name_width = COMMAND_CATEGORIES
        .iter()
        .flat_map(|cat| cat.commands.iter())
        .filter(|&&name| subcommands.contains_key(name))
        .map(|name| name.len())
        .max()
        .unwrap_or(0);

    let mut sections = String::new();
    for (idx, category) in COMMAND_CATEGORIES.iter().enumerate() {
        if idx > 0 {
            sections.push('\n');
        }
        let _ = writeln!(sections, "{}:", category.heading);
        for &name in category.commands {
            let Some((about, aliases)) = subcommands.get(name) else {
                continue;
            };
            if aliases.is_empty() {
                let _ = writeln!(sections, "  {name:<name_width$}  {about}");
            } else {
                let _ = writeln!(
                    sections,
                    "  {name:<name_width$}  {about} [aliases: {}]",
                    aliases.join(", ")
                );
            }
        }
    }

    let template = format!(
        "{{before-help}}{{about-with-newline}}\n\
         {{usage-heading}} {{usage}}\n\n\
         {sections}\n\
         Options:\n\
         {{options}}{{after-help}}"
    );
    cmd.help_template(template)
}

pub(super) const CLI_AFTER_HELP: &str = "\
Additional help topics:
  ord help revsets     Complete revset syntax, operators, and all 17 functions
  ord help templates   Complete log template placeholders, escapes, and styling rules

Experimental preview commands (hidden from the default list):
  Run `ord hosted --help` (local-only offline pins/policies; no remote server) or `ord rehearse --help` (unstable candidate rehearsal preview) to opt in.";

pub(super) const REVSETS_HELP: &str = "\
Ordinality Revset Syntax Guide

SYMBOLS
  @                     Working-copy revision in the current view
  <branch>              Local branch name (exact match takes priority over operators/aliases)
  tag:<name>            Explicit tag lookup
  remote:<name>         Explicit remote-tracking branch (also refs/remotes/<name>)
  <change_id>           Change_ID prefix (letters k-z, at least 4 characters)
  <revision>            Revision hex digest prefix (at least 6 hex digits, optional <hash>: prefix)
  run:<prefix>          After-run working-copy revision of an agent run
  run:<prefix>:before   Pre-run working-copy revision of an agent run
  <alias>               Revset alias defined under revset-alias.<name>

PARENT OFFSETS
  rev-                  First parent (repeatable: @--, main-)
  rev~N                 Walk N first-parents (N >= 1, e.g. @~2, main~3)
  rev^ / rev^N          1-indexed parent selector (N >= 1, e.g. @^2 for second merge parent)

OPERATORS (highest to lowest precedence)
  (expr)                Grouping
  A..B                  Revisions reachable from B that are not ancestors of A
  ..B                   Ancestors of B (inclusive)
  A..                   Revisions reachable from any head that are not ancestors of A
  A & B                 Set intersection
  A ~ B                 Set difference (in A and not in B)
  A | B                 Set union

FUNCTIONS (17 built-in)
  all()                 All revisions reachable from @, branches, tags, and remotes
  heads([x])            Heads of x (or of all() when omitted)
  ancestors(x)          x and all of its ancestors
  descendants(x)        x and all of its descendants
  children(x)           Direct children of revisions in x
  parents(x)            Direct parents of revisions in x
  conflicts()           Revisions whose tree contains conflict entries
  files(path)           Revisions that changed repository-relative path
  diff_contains(p[,f])  Revisions whose diff matches regex p (optionally restricted to path f)
  empty()               Revisions with no tree changes relative to their first parent
  merges()              Revisions with two or more parents
  description(text)     Revisions whose description contains text (case-insensitive)
  author(text)          Revisions whose signer or Git author contains text (case-insensitive)
  agent([text])         Revisions created by an agent run (optionally matching workload/run text)
  mine()                Revisions signed by this computer's local device key
  after(date)           Revisions at or after date (YYYY-MM-DD, RFC 3339 UTC, 7d, 2h, today, yesterday, now)
  before(date)          Revisions at or before date

EXAMPLES
  ord log -r 'main..@'
  ord log -r 'ancestors(@) & author(alice)'
  ord log -r 'heads() | conflicts()'
  ord log -r 'after(7d) & files(crates/pqvcs-cli/src/revset.rs)'
";

pub(super) const TEMPLATES_HELP: &str = "\
Ordinality Log Template Syntax Guide

USAGE
  ord log -T '<TEMPLATE>'
  ord config set log.template '<TEMPLATE>'

PLACEHOLDERS (14 canonical + 4 shorthands)
  {change_id}           Full 32-character Change_ID (shortest-unique prefix highlighted)
  {change_id_short}     Short 8-character Change_ID prefix (shorthand: {change})
  {revision}            Full hex Revision digest (shorthand: {commit_id})
  {revision_short}      Short 12-character Revision hex prefix (shorthand: {rev})
  {time}                Timestamp (relative age on TTY or --time=relative; UTC otherwise)
  {signer}              Signer label (you / agent / other device)
  {description}         Escaped revision description (shorthand: {desc})
  {branches}            Comma-separated escaped local branch names
  {tags}                Comma-separated escaped tag names
  {git}                 Mapped 12-character Git commit hex, if colocated
  {git_author}          Escaped observed Git author, if any
  {git_committer}       Escaped observed Git committer, if any
  {op_tag}              Operation tag (rescue / run closed), if any
  {working_copy}        '@' for the working-copy revision, empty otherwise

ESCAPES
  {{ / }}               Literal '{' or '}'
  \\n, \\t, \\\\          Newline, tab, or literal backslash
  \\{, \\}              Literal '{' or '}'

STYLING & COLOR
  Custom templates follow the same presentation rules as default 'ord log':
  - Shortest-unique Change_ID and Revision prefixes are highlighted on TTYs
  - Branches, tags, timestamps, signers, git hashes, op tags, and '@' use semantic ANSI colors
  - Pipes, NO_COLOR, TERM=dumb, and --color=never emit zero ANSI escape bytes
  - All untrusted repository bytes are escaped before rendering

EXAMPLES
  ord log -T '{working_copy} {change_id_short} {time} {branches} {description}'
  ord log --no-graph -T '{change} {rev} {signer} {desc}'
";

/// Returns the built-in topic text when `args` (excluding argv[0]) invoke
/// `ord help revsets` or `ord help templates`.
pub(super) fn help_topic_text(args: &[OsString]) -> Option<&'static str> {
    let [cmd, topic] = args else {
        return None;
    };
    if cmd.as_os_str() != OsStr::new("help") {
        return None;
    }
    match topic.to_str()? {
        "revsets" => Some(REVSETS_HELP),
        "templates" => Some(TEMPLATES_HELP),
        _ => None,
    }
}

#[cfg(test)]
mod tests;
