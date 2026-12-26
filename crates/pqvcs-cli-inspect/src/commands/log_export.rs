//! Pure-Rust Graphviz DOT, Mermaid, and self-contained HTML DAG serializers for `ord log`.
//!
//! All untrusted text fields (`description`, `branches`, `tags`, `remotes`) must
//! already be passed through [`crate::display::escape`] before reaching this
//! module; this module applies format-specific quoting to prevent DOT, Mermaid,
//! HTML, SVG, or inline-JSON injection.

use std::collections::{HashMap, HashSet};
use std::fmt::Write as _;

use pqvcs_kernel::hash::ObjectId;

use super::log_export_html;
use super::log_graph::NodeKind;

/// One revision node to serialize into DOT, Mermaid, or HTML DAG output.
#[derive(Debug, Clone)]
#[doc(hidden)]
pub struct ExportNode {
    /// Full Object_ID of this revision.
    pub id: ObjectId,
    /// Effective parent revisions present in the displayed DAG (in parent order).
    pub parents: Vec<ObjectId>,
    /// Short Change_ID prefix.
    pub change_prefix: String,
    /// Short Revision hex prefix.
    pub rev_prefix: String,
    /// Already-escaped description (empty if none).
    pub description: String,
    /// Already-escaped branch names attached to this revision.
    pub branches: Vec<String>,
    /// Already-escaped tag names attached to this revision.
    pub tags: Vec<String>,
    /// Already-escaped remote-tracking branch names attached to this revision.
    pub remotes: Vec<String>,
    /// Short hex prefix of the agent run ID if created by an agent run.
    pub run_id: Option<String>,
    /// Semantic kind of this revision.
    pub kind: NodeKind,
    /// Whether this revision's tree contains unresolved conflicts.
    pub has_conflict: bool,
}

/// Deterministic grouping of revisions sharing an agent `run_id`.
#[derive(Debug, Clone)]
pub(crate) struct RunCluster {
    /// Display run ID prefix (as stored in [`ExportNode::run_id`]).
    pub run_id: String,
    /// Sanitized, collision-free identifier suffix safe for DOT/Mermaid subgraphs.
    pub safe_id: String,
    /// Indices into the `nodes` slice belonging to this run, in input order.
    pub node_indices: Vec<usize>,
}

/// Assigns deterministic, valid DOT/Mermaid/HTML node identifiers (`r_<rev_prefix>`,
/// disambiguated with `_<idx>` only if a prefix collision occurs).
pub(crate) fn build_node_ids(nodes: &[ExportNode]) -> HashMap<ObjectId, String> {
    let mut counts: HashMap<&str, usize> = HashMap::with_capacity(nodes.len());
    for node in nodes {
        let entry = counts.entry(node.rev_prefix.as_str()).or_insert(0);
        *entry = entry.saturating_add(1);
    }
    let mut ids = HashMap::with_capacity(nodes.len());
    for (idx, node) in nodes.iter().enumerate() {
        let key = if counts.get(node.rev_prefix.as_str()).copied().unwrap_or(0) > 1 {
            format!("r_{}_{idx}", node.rev_prefix)
        } else {
            format!("r_{}", node.rev_prefix)
        };
        ids.insert(node.id.clone(), key);
    }
    ids
}

/// Sanitizes an arbitrary run identifier into an ASCII identifier fragment
/// containing only `[A-Za-z0-9_]`.
fn sanitize_run_id(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for ch in raw.chars() {
        if ch.is_ascii_alphanumeric() || ch == '_' {
            out.push(ch);
        } else {
            out.push('_');
        }
    }
    if out.is_empty() {
        out.push_str("unknown");
    }
    out
}

/// Groups revisions that share an agent `run_id` in deterministic
/// first-appearance order.
pub(crate) fn build_run_clusters(nodes: &[ExportNode]) -> Vec<RunCluster> {
    let mut index_by_run: HashMap<&str, usize> = HashMap::new();
    let mut used_safe_ids: HashSet<String> = HashSet::new();
    let mut clusters: Vec<RunCluster> = Vec::new();

    for (idx, node) in nodes.iter().enumerate() {
        let Some(run_id) = node.run_id.as_deref() else {
            continue;
        };
        if let Some(&cluster_idx) = index_by_run.get(run_id) {
            if let Some(cluster) = clusters.get_mut(cluster_idx) {
                cluster.node_indices.push(idx);
            }
            continue;
        }
        let base = sanitize_run_id(run_id);
        let mut safe_id = base.clone();
        let mut suffix: usize = 1;
        while !used_safe_ids.insert(safe_id.clone()) {
            safe_id = format!("{base}_{suffix}");
            suffix = suffix.saturating_add(1);
        }
        let cluster_idx = clusters.len();
        index_by_run.insert(run_id, cluster_idx);
        clusters.push(RunCluster {
            run_id: run_id.to_owned(),
            safe_id,
            node_indices: vec![idx],
        });
    }

    clusters
}

/// Builds the plain-text header line for a node label:
/// `<change_prefix> <rev_prefix>[ [conflict]][ [branch1, branch2]][ [tag: t1, t2]][ [remote1, remote2]]`.
fn header_line(node: &ExportNode) -> String {
    let mut line = format!("{} {}", node.change_prefix, node.rev_prefix);
    if node.has_conflict {
        line.push_str(" [conflict]");
    }
    if !node.branches.is_empty() {
        line.push_str(" [");
        line.push_str(&node.branches.join(", "));
        line.push(']');
    }
    if !node.tags.is_empty() {
        line.push_str(" [tag: ");
        line.push_str(&node.tags.join(", "));
        line.push(']');
    }
    if !node.remotes.is_empty() {
        line.push_str(" [");
        line.push_str(&node.remotes.join(", "));
        line.push(']');
    }
    line
}

pub(crate) use pqvcs_cli_engine::commands::log_helpers::{escape_dot_label, escape_mermaid_label};

fn write_dot_node(out: &mut String, indent: &str, node_id: &str, node: &ExportNode) {
    let header = escape_dot_label(&header_line(node));
    let label = if node.description.is_empty() {
        header
    } else {
        format!("{header}\\n{}", escape_dot_label(&node.description))
    };
    let attrs = match node.kind {
        NodeKind::WorkingCopy if node.has_conflict => {
            "shape=box, style=\"filled,bold\", fillcolor=\"#f8d7da\", color=\"#dc3545\""
        }
        NodeKind::WorkingCopy => {
            "shape=box, style=\"filled,bold\", fillcolor=\"#d4edda\", color=\"#198754\""
        }
        NodeKind::Conflicted => {
            "shape=octagon, style=\"filled,bold\", fillcolor=\"#f8d7da\", color=\"#dc3545\""
        }
        NodeKind::Agent => {
            "shape=diamond, style=\"filled\", fillcolor=\"#e8daef\", color=\"#6f42c1\""
        }
        NodeKind::Regular => {
            "shape=box, style=\"rounded,filled\", fillcolor=\"#f8f9fa\", color=\"#495057\""
        }
    };
    let _ = writeln!(out, "{indent}{node_id} [label=\"{label}\", {attrs}];");
}

fn write_mermaid_node(out: &mut String, indent: &str, node_id: &str, node: &ExportNode) {
    let header = escape_mermaid_label(&header_line(node));
    let label = if node.description.is_empty() {
        header
    } else {
        format!("{header}<br/>{}", escape_mermaid_label(&node.description))
    };
    let (open, close, class_name) = match node.kind {
        NodeKind::WorkingCopy if node.has_conflict => ("([\"", "\"])", "conflicted"),
        NodeKind::WorkingCopy => ("([\"", "\"])", "workingCopy"),
        NodeKind::Conflicted => ("{{\"", "\"}}", "conflicted"),
        NodeKind::Agent => ("{\"", "\"}", "agent"),
        NodeKind::Regular => ("[\"", "\"]", "regular"),
    };
    let _ = writeln!(out, "{indent}{node_id}{open}{label}{close}");
    let _ = writeln!(out, "{indent}class {node_id} {class_name}");
}

/// Renders `nodes` (in topological order, children before parents) as a Graphviz
/// DOT digraph with edges pointing from child to parent and deterministic
/// `subgraph cluster_run_<prefix>` blocks for agent runs.
#[doc(hidden)]
pub fn render_dot(nodes: &[ExportNode]) -> String {
    let mut out = String::from("digraph ord_log {\n  rankdir=TB;\n");
    let node_ids = build_node_ids(nodes);

    for node in nodes {
        if node.run_id.is_some() {
            continue;
        }
        if let Some(node_id) = node_ids.get(&node.id) {
            write_dot_node(&mut out, "  ", node_id, node);
        }
    }

    for cluster in build_run_clusters(nodes) {
        let cluster_label = escape_dot_label(&format!("Agent run {}", cluster.run_id));
        let _ = writeln!(out, "  subgraph cluster_run_{} {{", cluster.safe_id);
        let _ = writeln!(out, "    label=\"{cluster_label}\";");
        out.push_str("    style=\"rounded,dashed\";\n");
        out.push_str("    color=\"#6f42c1\";\n");
        out.push_str("    bgcolor=\"#f5f0fa\";\n");
        for idx in cluster.node_indices {
            if let Some(node) = nodes.get(idx)
                && let Some(node_id) = node_ids.get(&node.id)
            {
                write_dot_node(&mut out, "    ", node_id, node);
            }
        }
        out.push_str("  }\n");
    }

    for node in nodes {
        let Some(from_id) = node_ids.get(&node.id) else {
            continue;
        };
        for parent in &node.parents {
            if let Some(to_id) = node_ids.get(parent) {
                let _ = writeln!(out, "  {from_id} -> {to_id};");
            }
        }
    }

    out.push_str("}\n");
    out
}

/// Renders `nodes` (in topological order, children before parents) as a Mermaid
/// top-down flowchart with edges pointing from child to parent and deterministic
/// `subgraph run_<prefix>` blocks for agent runs.
#[doc(hidden)]
pub fn render_mermaid(nodes: &[ExportNode]) -> String {
    let mut out = String::from("flowchart TD\n");
    if nodes.is_empty() {
        return out;
    }

    out.push_str("  classDef workingCopy fill:#d4edda,stroke:#198754,stroke-width:2px\n");
    out.push_str("  classDef conflicted fill:#f8d7da,stroke:#dc3545,stroke-width:2px\n");
    out.push_str("  classDef agent fill:#e8daef,stroke:#6f42c1,stroke-width:2px\n");
    out.push_str("  classDef regular fill:#f8f9fa,stroke:#495057,stroke-width:1px\n");

    let node_ids = build_node_ids(nodes);

    for node in nodes {
        if node.run_id.is_some() {
            continue;
        }
        if let Some(node_id) = node_ids.get(&node.id) {
            write_mermaid_node(&mut out, "  ", node_id, node);
        }
    }

    for cluster in build_run_clusters(nodes) {
        let cluster_label = escape_mermaid_label(&format!("Agent run {}", cluster.run_id));
        let _ = writeln!(
            out,
            "  subgraph run_{} [\"{cluster_label}\"]",
            cluster.safe_id
        );
        for idx in cluster.node_indices {
            if let Some(node) = nodes.get(idx)
                && let Some(node_id) = node_ids.get(&node.id)
            {
                write_mermaid_node(&mut out, "    ", node_id, node);
            }
        }
        out.push_str("  end\n");
    }

    for node in nodes {
        let Some(from_id) = node_ids.get(&node.id) else {
            continue;
        };
        for parent in &node.parents {
            if let Some(to_id) = node_ids.get(parent) {
                let _ = writeln!(out, "  {from_id} --> {to_id}");
            }
        }
    }

    out
}

/// Renders `nodes` (in topological order, children before parents) as a
/// self-contained offline HTML + inline SVG DAG viewer.
#[doc(hidden)]
pub fn render_html(nodes: &[ExportNode]) -> String {
    log_export_html::render_html(nodes)
}
