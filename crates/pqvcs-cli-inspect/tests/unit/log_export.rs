use pqvcs_cli_engine::commands::log_graph::NodeKind;
use pqvcs_cli_inspect::commands::log_export::{
    render_dot, render_html, render_mermaid, ExportNode,
};
use pqvcs_kernel::hash::HashAlgorithm;
use pqvcs_kernel::hash::ObjectId;

use pqvcs_cli_core::display::escape;

fn id(name: &[u8]) -> ObjectId {
    ObjectId::of_encoded(HashAlgorithm::Sha384, name)
}

fn sample_nodes() -> Vec<ExportNode> {
    let r0 = id(b"r0");
    let a1 = id(b"a1");
    let a2 = id(b"a2");
    let c1 = id(b"c1");
    let wc = id(b"wc");
    vec![
        ExportNode {
            id: wc,
            parents: vec![a2.clone(), c1.clone()],
            change_prefix: "kkkkkkkk".to_owned(),
            rev_prefix: "aaaaaaaaaaaa".to_owned(),
            description: escape(b"merge \"quoted\" & <script>\\n"),
            branches: vec![escape(b"main")],
            tags: vec![escape(b"v1.0")],
            remotes: vec![escape(b"origin/main")],
            run_id: None,
            kind: NodeKind::WorkingCopy,
            has_conflict: false,
        },
        ExportNode {
            id: a2,
            parents: vec![a1.clone()],
            change_prefix: "jjjjjjjj".to_owned(),
            rev_prefix: "eeeeeeeeeeee".to_owned(),
            description: escape(b"agent followup"),
            branches: vec![],
            tags: vec![],
            remotes: vec![],
            run_id: Some("deadbeef".to_owned()),
            kind: NodeKind::Agent,
            has_conflict: false,
        },
        ExportNode {
            id: a1,
            parents: vec![r0.clone()],
            change_prefix: "llllllll".to_owned(),
            rev_prefix: "bbbbbbbbbbbb".to_owned(),
            description: escape(b"agent fix"),
            branches: vec![],
            tags: vec![],
            remotes: vec![],
            run_id: Some("deadbeef".to_owned()),
            kind: NodeKind::Agent,
            has_conflict: false,
        },
        ExportNode {
            id: c1,
            parents: vec![r0.clone()],
            change_prefix: "mmmmmmmm".to_owned(),
            rev_prefix: "cccccccccccc".to_owned(),
            description: escape(b"conflicted edit"),
            branches: vec![escape(b"side\"branch")],
            tags: vec![escape(b"tag<1>&")],
            remotes: vec![escape(b"origin/side\"1")],
            run_id: None,
            kind: NodeKind::Conflicted,
            has_conflict: true,
        },
        ExportNode {
            id: r0,
            parents: vec![],
            change_prefix: "nnnnnnnn".to_owned(),
            rev_prefix: "dddddddddddd".to_owned(),
            description: String::new(),
            branches: vec![],
            tags: vec![],
            remotes: vec![],
            run_id: None,
            kind: NodeKind::Regular,
            has_conflict: false,
        },
    ]
}

#[test]
fn dot_renders_nodes_edges_clusters_refs_and_escapes_labels() {
    let out = render_dot(&sample_nodes());
    assert!(out.starts_with("digraph ord_log {\n  rankdir=TB;\n"));
    assert!(out.ends_with("}\n"));
    assert!(
        out.contains(
            "r_aaaaaaaaaaaa [label=\"kkkkkkkk aaaaaaaaaaaa [main] [tag: v1.0] [origin/main]\\nmerge \\\"quoted\\\" & <script>\\\\\\\\n\""
        ),
        "{out}"
    );
    assert!(out.contains("  subgraph cluster_run_deadbeef {\n"), "{out}");
    assert!(out.contains("    label=\"Agent run deadbeef\";\n"), "{out}");
    assert!(
        out.contains(
            "    r_eeeeeeeeeeee [label=\"jjjjjjjj eeeeeeeeeeee\\nagent followup\", shape=diamond"
        ),
        "{out}"
    );
    assert!(
        out.contains(
            "    r_bbbbbbbbbbbb [label=\"llllllll bbbbbbbbbbbb\\nagent fix\", shape=diamond"
        ),
        "{out}"
    );
    assert!(
        out.contains(
            "r_cccccccccccc [label=\"mmmmmmmm cccccccccccc [conflict] [side\\\"branch] [tag: tag<1>&] [origin/side\\\"1]\\nconflicted edit\", shape=octagon"
        ),
        "{out}"
    );
    assert!(out.contains(
        "r_dddddddddddd [label=\"nnnnnnnn dddddddddddd\", shape=box, style=\"rounded,filled\""
    ));
    assert!(out.contains("  r_aaaaaaaaaaaa -> r_eeeeeeeeeeee;\n"));
    assert!(out.contains("  r_eeeeeeeeeeee -> r_bbbbbbbbbbbb;\n"));
    assert!(out.contains("  r_aaaaaaaaaaaa -> r_cccccccccccc;\n"));
    assert!(out.contains("  r_bbbbbbbbbbbb -> r_dddddddddddd;\n"));
    assert!(out.contains("  r_cccccccccccc -> r_dddddddddddd;\n"));
}

#[test]
fn mermaid_renders_nodes_edges_clusters_refs_and_escapes_labels() {
    let out = render_mermaid(&sample_nodes());
    assert!(out.starts_with("flowchart TD\n"));
    assert!(
        out.contains(
            "r_aaaaaaaaaaaa([\"kkkkkkkk aaaaaaaaaaaa [main] [tag: v1.0] [origin/main]<br/>merge &quot;quoted&quot; &amp; &lt;script&gt;\\\\n\"])"
        ),
        "{out}"
    );
    assert!(out.contains("class r_aaaaaaaaaaaa workingCopy"));
    assert!(
        out.contains("  subgraph run_deadbeef [\"Agent run deadbeef\"]\n"),
        "{out}"
    );
    assert!(
        out.contains("    r_eeeeeeeeeeee{\"jjjjjjjj eeeeeeeeeeee<br/>agent followup\"}"),
        "{out}"
    );
    assert!(
        out.contains("    r_bbbbbbbbbbbb{\"llllllll bbbbbbbbbbbb<br/>agent fix\"}"),
        "{out}"
    );
    assert!(out.contains("    class r_bbbbbbbbbbbb agent"), "{out}");
    assert!(
        out.contains(
            "r_cccccccccccc{{\"mmmmmmmm cccccccccccc [conflict] [side&quot;branch] [tag: tag&lt;1&gt;&amp;] [origin/side&quot;1]<br/>conflicted edit\"}}"
        ),
        "{out}"
    );
    assert!(out.contains("class r_cccccccccccc conflicted"));
    assert!(out.contains("r_dddddddddddd[\"nnnnnnnn dddddddddddd\"]"));
    assert!(out.contains("class r_dddddddddddd regular"));
    assert!(out.contains("  r_aaaaaaaaaaaa --> r_eeeeeeeeeeee\n"));
    assert!(out.contains("  r_eeeeeeeeeeee --> r_bbbbbbbbbbbb\n"));
    assert!(out.contains("  r_aaaaaaaaaaaa --> r_cccccccccccc\n"));
    assert!(out.contains("  r_bbbbbbbbbbbb --> r_dddddddddddd\n"));
    assert!(out.contains("  r_cccccccccccc --> r_dddddddddddd\n"));
}

#[test]
fn single_revision_agent_run_emits_cluster_in_dot_and_mermaid() {
    let nodes = vec![ExportNode {
        id: id(b"solo"),
        parents: vec![],
        change_prefix: "aaaaaaaa".to_owned(),
        rev_prefix: "111111111111".to_owned(),
        description: escape(b"solo agent change"),
        branches: vec![],
        tags: vec![],
        remotes: vec![],
        run_id: Some("cafe1234".to_owned()),
        kind: NodeKind::Agent,
        has_conflict: false,
    }];
    let dot = render_dot(&nodes);
    assert!(dot.contains("  subgraph cluster_run_cafe1234 {\n"), "{dot}");
    assert!(dot.contains("    label=\"Agent run cafe1234\";\n"), "{dot}");
    assert!(dot.contains("    r_111111111111 ["), "{dot}");

    let mermaid = render_mermaid(&nodes);
    assert!(
        mermaid.contains("  subgraph run_cafe1234 [\"Agent run cafe1234\"]\n"),
        "{mermaid}"
    );
    assert!(mermaid.contains("    r_111111111111{"), "{mermaid}");
}

#[test]
fn empty_exports_produce_valid_empty_graphs() {
    assert_eq!(render_dot(&[]), "digraph ord_log {\n  rankdir=TB;\n}\n");
    assert_eq!(render_mermaid(&[]), "flowchart TD\n");
    let html = render_html(&[]);
    assert!(html.starts_with("<!DOCTYPE html>"), "{html}");
    assert!(html.contains("No revisions to display"), "{html}");
}
