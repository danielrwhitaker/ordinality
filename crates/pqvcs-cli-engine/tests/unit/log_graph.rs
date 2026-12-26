use pqvcs_cli_engine::commands::log_graph::render;
use pqvcs_cli_engine::commands::log_graph::render_with_options;
use pqvcs_cli_engine::commands::log_graph::GraphNode;
use pqvcs_cli_engine::commands::log_graph::GraphStyle;
use pqvcs_cli_engine::commands::log_graph::NodeKind;
use pqvcs_cli_engine::commands::log_graph::RenderOptions;
use pqvcs_cli_engine::commands::log_graph::ANSI_AGENT;
use pqvcs_cli_engine::commands::log_graph::ANSI_CONFLICTED;
use pqvcs_kernel::hash::ObjectId;

use pqvcs_kernel::hash::HashAlgorithm;

fn id(name: &[u8]) -> ObjectId {
    ObjectId::of_encoded(HashAlgorithm::Sha384, name)
}

fn node(name: &[u8], parents: &[&[u8]], wc: bool, label: &str) -> GraphNode {
    GraphNode {
        id: id(name),
        parents: parents.iter().map(|p| id(p)).collect(),
        kind: if wc {
            NodeKind::WorkingCopy
        } else {
            NodeKind::Regular
        },
        has_conflict: false,
        row: label.to_owned(),
        details: Vec::new(),
    }
}

fn typed_node(
    name: &[u8],
    parents: &[&[u8]],
    kind: NodeKind,
    has_conflict: bool,
    label: &str,
) -> GraphNode {
    GraphNode {
        id: id(name),
        parents: parents.iter().map(|p| id(p)).collect(),
        kind,
        has_conflict,
        row: label.to_owned(),
        details: Vec::new(),
    }
}

fn strip_ansi(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut chars = s.chars().peekable();
    while let Some(ch) = chars.next() {
        if ch == '\x1b' && chars.peek() == Some(&'[') {
            chars.next();
            for next in chars.by_ref() {
                if next == 'm' {
                    break;
                }
            }
        } else {
            out.push(ch);
        }
    }
    out
}

#[test]
fn linear_chain_is_compact_one_line_per_node() {
    let out = render(&[
        node(b"c2", &[b"c1"], true, "c2"),
        node(b"c1", &[b"c0"], false, "c1"),
        node(b"c0", &[], false, "c0"),
    ]);
    assert_eq!(out, "@ c2\no c1\no c0\n");

    let unicode = render_with_options(
        &[
            node(b"c2", &[b"c1"], true, "c2"),
            node(b"c1", &[b"c0"], false, "c1"),
            node(b"c0", &[], false, "c0"),
        ],
        RenderOptions {
            style: GraphStyle::Unicode,
            use_color: false,
        },
    );
    assert_eq!(unicode, "@ c2\n○ c1\n○ c0\n");
}

#[test]
fn diamond_merge_renders_fork_and_join_in_ascii_and_unicode() {
    let nodes = [
        node(b"m", &[b"a", b"b"], true, "merge"),
        node(b"b", &[b"r0"], false, "branch"),
        node(b"a", &[b"r0"], false, "main"),
        node(b"r0", &[], false, "root"),
    ];
    let expected_ascii = "\
@ merge
|\\
| o branch
o | main
|/
o root
";
    assert_eq!(render(&nodes), expected_ascii);

    let expected_unicode = "\
@ merge
├─╮
│ ○ branch
○ │ main
├─╯
○ root
";
    let unicode = render_with_options(
        &nodes,
        RenderOptions {
            style: GraphStyle::Unicode,
            use_color: false,
        },
    );
    assert_eq!(unicode, expected_unicode);

    let colored = render_with_options(
        &nodes,
        RenderOptions {
            style: GraphStyle::Unicode,
            use_color: true,
        },
    );
    assert!(colored.contains("\x1b["));
    assert_eq!(strip_ansi(&colored), expected_unicode);
}

#[test]
fn parallel_branches_converge_onto_common_ancestor() {
    let nodes = [
        node(b"wc", &[b"m1"], true, "wc"),
        node(b"t1", &[b"r0"], false, "topic"),
        node(b"m1", &[b"r0"], false, "main"),
        node(b"r0", &[], false, "root"),
    ];
    let expected_ascii = "\
@ wc
| o topic
o | main
|/
o root
";
    assert_eq!(render(&nodes), expected_ascii);

    let expected_unicode = "\
@ wc
│ ○ topic
○ │ main
├─╯
○ root
";
    let unicode = render_with_options(
        &nodes,
        RenderOptions {
            style: GraphStyle::Unicode,
            use_color: false,
        },
    );
    assert_eq!(unicode, expected_unicode);
}

#[test]
fn disconnected_roots_shift_remaining_lanes_cleanly() {
    let nodes = [
        node(b"a1", &[], true, "a1"),
        node(b"b1", &[b"b0"], false, "b1"),
        node(b"b0", &[], false, "b0"),
    ];
    assert_eq!(render(&nodes), "@ a1\no b1\no b0\n");

    // Two active lanes where the leftmost root closes and shifts the right lane left.
    let shifted = [
        node(b"a1", &[b"a0"], true, "a1"),
        node(b"b1", &[b"b0"], false, "b1"),
        node(b"a0", &[], false, "a0"),
        node(b"b0", &[], false, "b0"),
    ];
    let ascii = render(&shifted);
    assert_eq!(ascii, "@ a1\n| o b1\no | a0\n /\no b0\n");
    let unicode = render_with_options(
        &shifted,
        RenderOptions {
            style: GraphStyle::Unicode,
            use_color: false,
        },
    );
    assert_eq!(unicode, "@ a1\n│ ○ b1\n○ │ a0\n╭╯\n○ b0\n");
}

#[test]
fn semantic_node_glyphs_and_colors_cover_all_kinds() {
    let nodes = [
        typed_node(
            b"wc",
            &[b"c1"],
            NodeKind::WorkingCopy,
            true,
            "wc [conflict]",
        ),
        typed_node(b"c1", &[b"a1"], NodeKind::Conflicted, true, "conflicted"),
        typed_node(b"a1", &[b"r0"], NodeKind::Agent, false, "agent"),
        typed_node(b"r0", &[], NodeKind::Regular, false, "regular"),
    ];

    let ascii_plain = render_with_options(&nodes, RenderOptions::ascii_plain());
    assert_eq!(
        ascii_plain,
        "@ wc [conflict]\n! conflicted\na agent\no regular\n"
    );
    assert!(!ascii_plain.contains('\x1b'));

    let unicode_plain = render_with_options(
        &nodes,
        RenderOptions {
            style: GraphStyle::Unicode,
            use_color: false,
        },
    );
    assert_eq!(
        unicode_plain,
        "@ wc [conflict]\n× conflicted\n◆ agent\n○ regular\n"
    );
    assert!(!unicode_plain.contains('\x1b'));

    let unicode_color = render_with_options(
        &nodes,
        RenderOptions {
            style: GraphStyle::Unicode,
            use_color: true,
        },
    );
    assert!(unicode_color.contains(ANSI_CONFLICTED));
    assert!(unicode_color.contains(ANSI_AGENT));
    assert_eq!(strip_ansi(&unicode_color), unicode_plain);

    let ascii_color = render_with_options(
        &nodes,
        RenderOptions {
            style: GraphStyle::Ascii,
            use_color: true,
        },
    );
    assert!(ascii_color.contains(ANSI_CONFLICTED));
    assert!(ascii_color.contains(ANSI_AGENT));
    assert_eq!(strip_ansi(&ascii_color), ascii_plain);
}

#[test]
fn empty_input_renders_empty_string() {
    assert_eq!(render(&[]), "");
    assert_eq!(
        render_with_options(
            &[],
            RenderOptions {
                style: GraphStyle::Unicode,
                use_color: true,
            }
        ),
        ""
    );
}

#[test]
fn renders_detail_lines_with_continuation_lanes() {
    let mut n2 = node(b"c2", &[b"c1"], true, "c2");
    n2.details = vec!["M a.txt".to_owned(), "A b.txt".to_owned()];
    let mut n1 = node(b"c1", &[], false, "c1");
    n1.details = vec!["A a.txt".to_owned()];
    let out = render(&[n2, n1]);
    let expected = "\
@ c2
| M a.txt
| A b.txt
o c1
  A a.txt
";
    assert_eq!(out, expected);
}
