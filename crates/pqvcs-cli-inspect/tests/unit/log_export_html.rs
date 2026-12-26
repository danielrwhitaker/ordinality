use pqvcs_kernel::hash::{HashAlgorithm, ObjectId};

use pqvcs_cli_core::display::escape;
use pqvcs_cli_engine::commands::log_graph::NodeKind;
use pqvcs_cli_inspect::commands::log_export::ExportNode;
use pqvcs_cli_inspect::commands::log_export_html::render_html;

fn id(name: &[u8]) -> ObjectId {
    ObjectId::of_encoded(HashAlgorithm::Sha384, name)
}

fn rich_nodes() -> Vec<ExportNode> {
    let r0 = id(b"r0");
    let a1 = id(b"a1");
    let a2 = id(b"a2");
    let b1 = id(b"b1");
    let wc = id(b"wc");
    vec![
        ExportNode {
            id: wc,
            parents: vec![a2.clone(), b1.clone()],
            change_prefix: "kkkkkkkk".to_owned(),
            rev_prefix: "aaaaaaaaaaaa".to_owned(),
            description: escape(b"merge parallel agent runs"),
            branches: vec![escape(b"main")],
            tags: vec![escape(b"v2.0")],
            remotes: vec![escape(b"origin/main")],
            run_id: None,
            kind: NodeKind::WorkingCopy,
            has_conflict: false,
        },
        ExportNode {
            id: a2,
            parents: vec![a1.clone()],
            change_prefix: "jjjjjjjj".to_owned(),
            rev_prefix: "bbbbbbbbbbbb".to_owned(),
            description: escape(b"agent A step 2"),
            branches: vec![],
            tags: vec![],
            remotes: vec![],
            run_id: Some("aabbccdd".to_owned()),
            kind: NodeKind::Agent,
            has_conflict: false,
        },
        ExportNode {
            id: b1,
            parents: vec![r0.clone()],
            change_prefix: "mmmmmmmm".to_owned(),
            rev_prefix: "cccccccccccc".to_owned(),
            description: escape(b"agent B conflict"),
            branches: vec![escape(b"agent-b")],
            tags: vec![],
            remotes: vec![],
            run_id: Some("11223344".to_owned()),
            kind: NodeKind::Conflicted,
            has_conflict: true,
        },
        ExportNode {
            id: a1,
            parents: vec![r0.clone()],
            change_prefix: "llllllll".to_owned(),
            rev_prefix: "dddddddddddd".to_owned(),
            description: escape(b"agent A step 1"),
            branches: vec![],
            tags: vec![],
            remotes: vec![],
            run_id: Some("aabbccdd".to_owned()),
            kind: NodeKind::Agent,
            has_conflict: false,
        },
        ExportNode {
            id: r0,
            parents: vec![],
            change_prefix: "nnnnnnnn".to_owned(),
            rev_prefix: "eeeeeeeeeeee".to_owned(),
            description: String::new(),
            branches: vec![],
            tags: vec![escape(b"v1.0")],
            remotes: vec![],
            run_id: None,
            kind: NodeKind::Regular,
            has_conflict: false,
        },
    ]
}

#[test]
fn html_empty_state_is_valid_self_contained_document() {
    let html = render_html(&[]);
    assert!(html.starts_with("<!DOCTYPE html>"));
    assert!(html.ends_with("</html>\n"));
    assert!(html.contains("No revisions to display"));
    assert!(!html.contains("<svg"));
}

#[test]
fn html_renders_svg_clusters_edges_controls_and_is_deterministic() {
    let nodes = rich_nodes();
    let html1 = render_html(&nodes);
    let html2 = render_html(&nodes);
    assert_eq!(html1, html2, "HTML output must be deterministic");

    assert!(html1.contains("<svg id=\"dag-svg\""));
    assert!(html1.contains("class=\"run-cluster\" data-run=\"aabbccdd\""));
    assert!(html1.contains("class=\"run-cluster\" data-run=\"11223344\""));
    assert!(html1.contains("Agent run aabbccdd (2 revs)"));
    assert!(html1.contains("Agent run 11223344 (1 rev)"));
    assert!(html1.contains("class=\"dag-edge\""));
    assert!(html1.contains("id=\"run-filter\""));
    assert!(html1.contains("id=\"zoom-in\""));
    assert!(html1.contains("id=\"detail-panel\""));
    assert!(html1.contains("[main]"));
    assert!(html1.contains("[tag:v2.0]"));
    assert!(html1.contains("[origin/main]"));

    // Zero external scripts, stylesheets, or font URLs.
    assert!(!html1.contains("<script src="));
    assert!(!html1.contains("<link "));
    assert!(!html1.contains("https://"));
}

#[test]
fn html_escapes_adversarial_markup_and_script_breakout() {
    let payload = b"</script><img src=x onerror=\"alert('xss')\">&<b>bold</b>";
    let nodes = vec![ExportNode {
        id: id(b"adv"),
        parents: vec![],
        change_prefix: "kkkkkkkk".to_owned(),
        rev_prefix: "ffffffffffff".to_owned(),
        description: escape(payload),
        branches: vec![escape(b"br\"<script>&'")],
        tags: vec![escape(b"tag</script>&")],
        remotes: vec![escape(b"origin/<img&>")],
        run_id: Some("run</script>\"".to_owned()),
        kind: NodeKind::Agent,
        has_conflict: false,
    }];
    let html = render_html(&nodes);

    // No unescaped closing script tag anywhere except the two real closing script tags.
    assert_eq!(html.matches("</script>").count(), 2, "{html}");
    // No unescaped adversarial HTML tags.
    assert!(!html.contains("<img "), "{html}");
    assert!(!html.contains("<b>bold</b>"), "{html}");
    // Escaped forms must be present in SVG/HTML and JSON blocks.
    assert!(html.contains("&lt;/script&gt;"), "{html}");
    assert!(html.contains("\\u003c/script\\u003e"), "{html}");
    assert!(html.contains("&quot;"), "{html}");
    assert!(html.contains("&amp;"), "{html}");
}
