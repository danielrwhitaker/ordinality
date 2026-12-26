//! Pure-Rust self-contained HTML + inline SVG DAG viewer for `ord log --format html`.
//!
//! Zero external Cargo dependencies and zero external network assets (scripts,
//! stylesheets, or fonts) so the exported file works completely offline and
//! under strict Content Security Policy rules.
//!
//! All untrusted text fields (`description`, `branches`, `tags`, `remotes`,
//! `run_id`) must already be passed through [`crate::display::escape`] before
//! reaching this module; this module additionally applies strict HTML/SVG and
//! script-safe JSON escaping.

use std::collections::HashMap;
use std::fmt::Write as _;

use pqvcs_kernel::hash::ObjectId;

use super::log_export::{build_node_ids, build_run_clusters, ExportNode, RunCluster};
use super::log_graph::NodeKind;

mod assets;

use assets::{CSS, JS};

const LANE_WIDTH: usize = 44;
const ROW_HEIGHT: usize = 74;
const PAD_X: usize = 44;
const PAD_Y: usize = 52;
const CARD_WIDTH: usize = 560;
const CARD_HEIGHT: usize = 52;
const MAX_SVG_DESC_CHARS: usize = 70;
const MAX_SVG_REFS_CHARS: usize = 52;

const LANE_COLORS: [&str; 6] = [
    "#0284c7", // sky-600
    "#059669", // emerald-600
    "#d97706", // amber-600
    "#7c3aed", // violet-600
    "#e11d48", // rose-600
    "#0891b2", // cyan-600
];

const RUN_ACCENTS: [&str; 6] = [
    "#7c3aed", // violet
    "#0284c7", // sky
    "#0d9488", // teal
    "#d97706", // amber
    "#db2777", // pink
    "#4f46e5", // indigo
];

fn lane_color(col: usize) -> &'static str {
    col.checked_rem(LANE_COLORS.len())
        .and_then(|i| LANE_COLORS.get(i))
        .copied()
        .unwrap_or("#475569")
}

fn run_accent(cluster_idx: usize) -> &'static str {
    cluster_idx
        .checked_rem(RUN_ACCENTS.len())
        .and_then(|i| RUN_ACCENTS.get(i))
        .copied()
        .unwrap_or("#7c3aed")
}

/// Escapes untrusted text for HTML attributes, HTML text nodes, and SVG `<text>` nodes.
pub(crate) fn escape_html(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for ch in text.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            _ => out.push(ch),
        }
    }
    out
}

/// Escapes untrusted text as a JSON string literal (without surrounding quotes)
/// that is also safe inside an HTML `<script>` element (`<`, `>`, `&` are
/// unicode-escaped so `</script>` and `<!--` can never appear).
pub(crate) fn escape_json_string(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for ch in text.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            '\u{08}' => out.push_str("\\b"),
            '\u{0c}' => out.push_str("\\f"),
            '<' => out.push_str("\\u003c"),
            '>' => out.push_str("\\u003e"),
            '&' => out.push_str("\\u0026"),
            '\u{2028}' => out.push_str("\\u2028"),
            '\u{2029}' => out.push_str("\\u2029"),
            c if (c as u32) < 0x20 => {
                let _ = write!(out, "\\u{:04x}", c as u32);
            }
            c => out.push(c),
        }
    }
    out
}

fn truncate_chars(text: &str, max_chars: usize) -> String {
    let count = text.chars().count();
    if count <= max_chars {
        return text.to_owned();
    }
    let keep = max_chars.saturating_sub(1);
    let mut out: String = text.chars().take(keep).collect();
    out.push('…');
    out
}

/// Deterministic topological lane assignment for `nodes` (children before parents).
/// Returns `(lane_by_index, total_lanes)`.
fn assign_lanes(nodes: &[ExportNode]) -> (Vec<usize>, usize) {
    let mut active_lanes: Vec<Option<ObjectId>> = Vec::new();
    let mut node_lanes: Vec<usize> = Vec::with_capacity(nodes.len());
    let mut max_lanes: usize = 0;

    for node in nodes {
        let existing_col = active_lanes
            .iter()
            .position(|slot| slot.as_ref() == Some(&node.id));
        let col = if let Some(col) = existing_col {
            // Clear any duplicate expectations for the same node.
            for (idx, slot) in active_lanes.iter_mut().enumerate() {
                if idx != col && slot.as_ref() == Some(&node.id) {
                    *slot = None;
                }
            }
            col
        } else if let Some(free) = active_lanes.iter().position(Option::is_none) {
            free
        } else {
            let idx = active_lanes.len();
            active_lanes.push(None);
            idx
        };

        node_lanes.push(col);
        max_lanes = max_lanes.max(active_lanes.len());

        if let Some(first_parent) = node.parents.first() {
            let already_tracked = active_lanes
                .iter()
                .enumerate()
                .any(|(i, slot)| i != col && slot.as_ref() == Some(first_parent));
            if let Some(slot) = active_lanes.get_mut(col) {
                if already_tracked {
                    *slot = None;
                } else {
                    *slot = Some(first_parent.clone());
                }
            }
        } else if let Some(slot) = active_lanes.get_mut(col) {
            *slot = None;
        }

        for extra_parent in node.parents.iter().skip(1) {
            let already_tracked = active_lanes
                .iter()
                .any(|slot| slot.as_ref() == Some(extra_parent));
            if !already_tracked {
                if let Some(free) = active_lanes.iter_mut().find(|slot| slot.is_none()) {
                    *free = Some(extra_parent.clone());
                } else {
                    active_lanes.push(Some(extra_parent.clone()));
                }
            }
        }

        while active_lanes.last().is_some_and(Option::is_none) {
            active_lanes.pop();
        }
        max_lanes = max_lanes.max(active_lanes.len());
    }

    (node_lanes, max_lanes.max(1))
}

fn kind_label(kind: NodeKind, has_conflict: bool) -> &'static str {
    match kind {
        NodeKind::WorkingCopy if has_conflict => "Working copy (conflicted)",
        NodeKind::WorkingCopy => "Working copy",
        NodeKind::Conflicted => "Conflicted",
        NodeKind::Agent => "Agent",
        NodeKind::Regular => "Regular",
    }
}

fn kind_class(kind: NodeKind, has_conflict: bool) -> &'static str {
    match kind {
        NodeKind::WorkingCopy if has_conflict => "conflicted",
        NodeKind::WorkingCopy => "working-copy",
        NodeKind::Conflicted => "conflicted",
        NodeKind::Agent => "agent",
        NodeKind::Regular => "regular",
    }
}

fn node_center_x(col: usize) -> usize {
    PAD_X.saturating_add(col.saturating_mul(LANE_WIDTH))
}

fn node_center_y(row: usize) -> usize {
    PAD_Y.saturating_add(row.saturating_mul(ROW_HEIGHT))
}

fn format_refs_summary(node: &ExportNode) -> String {
    let mut parts: Vec<String> = Vec::new();
    if node.has_conflict {
        parts.push("[conflict]".to_owned());
    }
    for b in &node.branches {
        parts.push(format!("[{b}]"));
    }
    for t in &node.tags {
        parts.push(format!("[tag:{t}]"));
    }
    for r in &node.remotes {
        parts.push(format!("[{r}]"));
    }
    if let Some(run_id) = &node.run_id {
        parts.push(format!("[run:{run_id}]"));
    }
    parts.join(" ")
}

fn write_json_string_array(out: &mut String, items: &[String]) {
    out.push('[');
    for (idx, item) in items.iter().enumerate() {
        if idx > 0 {
            out.push(',');
        }
        out.push('"');
        out.push_str(&escape_json_string(item));
        out.push('"');
    }
    out.push(']');
}

fn build_json_payload(
    nodes: &[ExportNode],
    node_ids: &HashMap<ObjectId, String>,
    index_by_id: &HashMap<&ObjectId, usize>,
    clusters: &[RunCluster],
) -> String {
    let mut out = String::from("{\"nodes\":[");
    for (idx, node) in nodes.iter().enumerate() {
        if idx > 0 {
            out.push(',');
        }
        let dom_id = node_ids.get(&node.id).map_or("", String::as_str);
        let _ = write!(
            out,
            "{{\"idx\":{idx},\"id\":\"{}\",\"change\":\"{}\",\"rev\":\"{}\",\"kind\":\"{}\",\"kindClass\":\"{}\",\"hasConflict\":{},\"description\":\"{}\",\"runId\":",
            escape_json_string(dom_id),
            escape_json_string(&node.change_prefix),
            escape_json_string(&node.rev_prefix),
            escape_json_string(kind_label(node.kind, node.has_conflict)),
            escape_json_string(kind_class(node.kind, node.has_conflict)),
            node.has_conflict,
            escape_json_string(&node.description),
        );
        match &node.run_id {
            Some(run_id) => {
                out.push('"');
                out.push_str(&escape_json_string(run_id));
                out.push('"');
            }
            None => out.push_str("null"),
        }
        out.push_str(",\"branches\":");
        write_json_string_array(&mut out, &node.branches);
        out.push_str(",\"tags\":");
        write_json_string_array(&mut out, &node.tags);
        out.push_str(",\"remotes\":");
        write_json_string_array(&mut out, &node.remotes);
        out.push_str(",\"parents\":[");
        let mut first_parent = true;
        for parent in &node.parents {
            if let Some(&p_idx) = index_by_id.get(parent) {
                if !first_parent {
                    out.push(',');
                }
                first_parent = false;
                let p_rev = nodes.get(p_idx).map_or("", |n| n.rev_prefix.as_str());
                let p_change = nodes.get(p_idx).map_or("", |n| n.change_prefix.as_str());
                let _ = write!(
                    out,
                    "{{\"idx\":{p_idx},\"change\":\"{}\",\"rev\":\"{}\"}}",
                    escape_json_string(p_change),
                    escape_json_string(p_rev)
                );
            }
        }
        out.push_str("]}");
    }
    out.push_str("],\"runs\":[");
    for (c_idx, cluster) in clusters.iter().enumerate() {
        if c_idx > 0 {
            out.push(',');
        }
        let _ = write!(
            out,
            "{{\"runId\":\"{}\",\"safeId\":\"{}\",\"count\":{},\"accent\":\"{}\"}}",
            escape_json_string(&cluster.run_id),
            escape_json_string(&cluster.safe_id),
            cluster.node_indices.len(),
            run_accent(c_idx),
        );
    }
    out.push_str("]}");
    out
}

fn render_svg(
    nodes: &[ExportNode],
    node_ids: &HashMap<ObjectId, String>,
    index_by_id: &HashMap<&ObjectId, usize>,
    clusters: &[RunCluster],
) -> String {
    let (lanes, num_lanes) = assign_lanes(nodes);
    let card_x = PAD_X
        .saturating_add(num_lanes.saturating_mul(LANE_WIDTH))
        .saturating_add(16);
    let svg_width = card_x.saturating_add(CARD_WIDTH).saturating_add(44);
    let svg_height = PAD_Y
        .saturating_add(nodes.len().saturating_mul(ROW_HEIGHT))
        .saturating_add(36);

    let mut run_accent_by_id: HashMap<&str, &'static str> = HashMap::new();
    for (c_idx, cluster) in clusters.iter().enumerate() {
        run_accent_by_id.insert(cluster.run_id.as_str(), run_accent(c_idx));
    }

    let mut svg = String::new();
    let _ = writeln!(
        svg,
        "<svg id=\"dag-svg\" xmlns=\"http://www.w3.org/2000/svg\" viewBox=\"0 0 {svg_width} {svg_height}\" width=\"{svg_width}\" height=\"{svg_height}\" role=\"img\" aria-label=\"Ordinality revision DAG\">"
    );
    svg.push_str("<g id=\"dag-canvas\">\n");

    // 1. Agent run cluster frames (drawn behind edges and nodes).
    svg.push_str("<g id=\"dag-clusters\">\n");
    for (c_idx, cluster) in clusters.iter().enumerate() {
        let Some(&min_row) = cluster.node_indices.iter().min() else {
            continue;
        };
        let Some(&max_row) = cluster.node_indices.iter().max() else {
            continue;
        };
        let min_col = cluster
            .node_indices
            .iter()
            .filter_map(|&i| lanes.get(i).copied())
            .min()
            .unwrap_or(0);
        let accent = run_accent(c_idx);
        let frame_x = node_center_x(min_col).saturating_sub(24);
        let frame_y = node_center_y(min_row).saturating_sub(34);
        let frame_bottom = node_center_y(max_row).saturating_add(34);
        let frame_h = frame_bottom.saturating_sub(frame_y);
        let frame_right = card_x.saturating_add(CARD_WIDTH).saturating_add(14);
        let frame_w = frame_right.saturating_sub(frame_x);
        let escaped_run = escape_html(&cluster.run_id);
        let count = cluster.node_indices.len();
        let rev_word = if count == 1 { "rev" } else { "revs" };
        let pill_text = format!("Agent run {} ({count} {rev_word})", cluster.run_id);
        let pill_w = pill_text
            .chars()
            .count()
            .saturating_mul(7)
            .saturating_add(20)
            .max(120);
        let pill_x = frame_right.saturating_sub(pill_w).saturating_sub(10);
        let pill_y = frame_y.saturating_sub(11);

        let _ = writeln!(
            svg,
            "  <g class=\"run-cluster\" data-run=\"{escaped_run}\" data-cluster-id=\"run_{}\">",
            escape_html(&cluster.safe_id)
        );
        let _ = writeln!(
            svg,
            "    <rect x=\"{frame_x}\" y=\"{frame_y}\" width=\"{frame_w}\" height=\"{frame_h}\" rx=\"12\" fill=\"{accent}\" fill-opacity=\"0.06\" stroke=\"{accent}\" stroke-width=\"1.5\" stroke-dasharray=\"6 4\"/>"
        );
        let _ = writeln!(
            svg,
            "    <rect x=\"{pill_x}\" y=\"{pill_y}\" width=\"{pill_w}\" height=\"20\" rx=\"10\" fill=\"{accent}\"/>"
        );
        let _ = writeln!(
            svg,
            "    <text x=\"{}\" y=\"{}\" fill=\"#ffffff\" font-size=\"11\" font-weight=\"600\" font-family=\"ui-monospace, SFMono-Regular, Menlo, Consolas, monospace\">{}</text>",
            pill_x.saturating_add(10),
            pill_y.saturating_add(14),
            escape_html(&pill_text)
        );
        svg.push_str("  </g>\n");
    }
    svg.push_str("</g>\n");

    // 2. Parent edges (cubic Bezier curves from child to parent).
    svg.push_str("<g id=\"dag-edges\" fill=\"none\">\n");
    for (row, node) in nodes.iter().enumerate() {
        let col = lanes.get(row).copied().unwrap_or(0);
        let x1 = node_center_x(col);
        let y1 = node_center_y(row);
        let stroke = node
            .run_id
            .as_deref()
            .and_then(|r| run_accent_by_id.get(r).copied())
            .unwrap_or_else(|| lane_color(col));
        let run_attr = node.run_id.as_deref().map(escape_html).unwrap_or_default();
        for parent in &node.parents {
            let Some(&p_row) = index_by_id.get(parent) else {
                continue;
            };
            let p_col = lanes.get(p_row).copied().unwrap_or(0);
            let x2 = node_center_x(p_col);
            let y2 = node_center_y(p_row);
            let path = if x1 == x2 {
                format!("M {x1} {y1} L {x2} {y2}")
            } else {
                let mid_y = y1.saturating_add(y2) / 2;
                format!("M {x1} {y1} C {x1} {mid_y}, {x2} {mid_y}, {x2} {y2}")
            };
            let _ = writeln!(
                svg,
                "  <path class=\"dag-edge\" data-from=\"{row}\" data-to=\"{p_row}\" data-run=\"{run_attr}\" d=\"{path}\" stroke=\"{stroke}\" stroke-width=\"2.2\" stroke-linecap=\"round\" opacity=\"0.85\"/>"
            );
        }
    }
    svg.push_str("</g>\n");

    // 3. Revision nodes and info cards.
    svg.push_str("<g id=\"dag-nodes\">\n");
    for (row, node) in nodes.iter().enumerate() {
        let col = lanes.get(row).copied().unwrap_or(0);
        let cx = node_center_x(col);
        let cy = node_center_y(row);
        let dom_id = node_ids.get(&node.id).map_or("", String::as_str);
        let run_attr = node.run_id.as_deref().map(escape_html).unwrap_or_default();
        let k_class = kind_class(node.kind, node.has_conflict);
        let accent = node
            .run_id
            .as_deref()
            .and_then(|r| run_accent_by_id.get(r).copied())
            .unwrap_or_else(|| lane_color(col));
        let aria = escape_html(&format!(
            "{} {} {}",
            node.change_prefix, node.rev_prefix, node.description
        ));

        let _ = writeln!(
            svg,
            "  <g class=\"dag-node kind-{k_class}\" data-idx=\"{row}\" data-id=\"{}\" data-run=\"{run_attr}\" tabindex=\"0\" role=\"button\" aria-label=\"{aria}\">",
            escape_html(dom_id)
        );

        // Connector stub from node glyph to its revision card.
        let stub_start = cx.saturating_add(13);
        let _ = writeln!(
            svg,
            "    <line class=\"card-link\" x1=\"{stub_start}\" y1=\"{cy}\" x2=\"{card_x}\" y2=\"{cy}\" stroke=\"#cbd5e1\" stroke-width=\"1.2\" stroke-dasharray=\"3 3\"/>"
        );

        // Semantic node glyph.
        match node.kind {
            NodeKind::WorkingCopy if node.has_conflict => {
                let _ = writeln!(
                    svg,
                    "    <circle class=\"node-glyph\" cx=\"{cx}\" cy=\"{cy}\" r=\"12\" fill=\"#fee2e2\" stroke=\"#dc2626\" stroke-width=\"2.5\"/>"
                );
                let _ = writeln!(
                    svg,
                    "    <text x=\"{cx}\" y=\"{}\" text-anchor=\"middle\" fill=\"#b91c1c\" font-size=\"13\" font-weight=\"700\" font-family=\"ui-monospace, monospace\">@</text>",
                    cy.saturating_add(4)
                );
            }
            NodeKind::WorkingCopy => {
                let _ = writeln!(
                    svg,
                    "    <circle class=\"node-glyph\" cx=\"{cx}\" cy=\"{cy}\" r=\"12\" fill=\"#dcfce7\" stroke=\"#16a34a\" stroke-width=\"2.5\"/>"
                );
                let _ = writeln!(
                    svg,
                    "    <text x=\"{cx}\" y=\"{}\" text-anchor=\"middle\" fill=\"#15803d\" font-size=\"13\" font-weight=\"700\" font-family=\"ui-monospace, monospace\">@</text>",
                    cy.saturating_add(4)
                );
            }
            NodeKind::Conflicted => {
                let _ = writeln!(
                    svg,
                    "    <circle class=\"node-glyph\" cx=\"{cx}\" cy=\"{cy}\" r=\"12\" fill=\"#fee2e2\" stroke=\"#dc2626\" stroke-width=\"2.5\"/>"
                );
                let _ = writeln!(
                    svg,
                    "    <text x=\"{cx}\" y=\"{}\" text-anchor=\"middle\" fill=\"#b91c1c\" font-size=\"14\" font-weight=\"700\" font-family=\"ui-monospace, monospace\">!</text>",
                    cy.saturating_add(5)
                );
            }
            NodeKind::Agent => {
                let top = cy.saturating_sub(13);
                let bottom = cy.saturating_add(13);
                let left = cx.saturating_sub(13);
                let right = cx.saturating_add(13);
                let _ = writeln!(
                    svg,
                    "    <polygon class=\"node-glyph\" points=\"{cx},{top} {right},{cy} {cx},{bottom} {left},{cy}\" fill=\"#f3e8ff\" stroke=\"{accent}\" stroke-width=\"2.3\"/>"
                );
                let _ = writeln!(
                    svg,
                    "    <circle cx=\"{cx}\" cy=\"{cy}\" r=\"3.5\" fill=\"{accent}\"/>"
                );
            }
            NodeKind::Regular => {
                let _ = writeln!(
                    svg,
                    "    <circle class=\"node-glyph\" cx=\"{cx}\" cy=\"{cy}\" r=\"9.5\" fill=\"#ffffff\" stroke=\"{accent}\" stroke-width=\"2.5\"/>"
                );
                let _ = writeln!(
                    svg,
                    "    <circle cx=\"{cx}\" cy=\"{cy}\" r=\"3\" fill=\"{accent}\"/>"
                );
            }
        }

        // Revision card.
        let card_y = cy.saturating_sub(CARD_HEIGHT / 2);
        let card_stroke = match node.kind {
            NodeKind::WorkingCopy if node.has_conflict => "#fca5a5",
            NodeKind::WorkingCopy => "#86efac",
            NodeKind::Conflicted => "#fca5a5",
            NodeKind::Agent => "#d8b4fe",
            NodeKind::Regular => "#cbd5e1",
        };
        let _ = writeln!(
            svg,
            "    <rect class=\"node-card\" x=\"{card_x}\" y=\"{card_y}\" width=\"{CARD_WIDTH}\" height=\"{CARD_HEIGHT}\" rx=\"8\" fill=\"#ffffff\" stroke=\"{card_stroke}\" stroke-width=\"1.4\"/>"
        );

        let refs_summary = truncate_chars(&format_refs_summary(node), MAX_SVG_REFS_CHARS);
        let text_x = card_x.saturating_add(14);
        let line1_y = card_y.saturating_add(21);
        let line2_y = card_y.saturating_add(40);

        let _ = write!(
            svg,
            "    <text x=\"{text_x}\" y=\"{line1_y}\" font-size=\"12.5\" font-family=\"ui-monospace, SFMono-Regular, Menlo, Consolas, monospace\">"
        );
        let _ = write!(
            svg,
            "<tspan fill=\"#0f172a\" font-weight=\"700\">{}</tspan> ",
            escape_html(&node.change_prefix)
        );
        let _ = write!(
            svg,
            "<tspan fill=\"#64748b\">{}</tspan>",
            escape_html(&node.rev_prefix)
        );
        if !refs_summary.is_empty() {
            let ref_fill = if node.has_conflict {
                "#dc2626"
            } else if node.run_id.is_some() {
                accent
            } else {
                "#0369a1"
            };
            let _ = write!(
                svg,
                " <tspan fill=\"{ref_fill}\" font-weight=\"600\">{}</tspan>",
                escape_html(&refs_summary)
            );
        }
        svg.push_str("</text>\n");

        if node.description.is_empty() {
            let _ = writeln!(
                svg,
                "    <text x=\"{text_x}\" y=\"{line2_y}\" font-size=\"12\" font-style=\"italic\" fill=\"#94a3b8\" font-family=\"system-ui, -apple-system, sans-serif\">(no description)</text>"
            );
        } else {
            let desc = truncate_chars(&node.description, MAX_SVG_DESC_CHARS);
            let _ = writeln!(
                svg,
                "    <text x=\"{text_x}\" y=\"{line2_y}\" font-size=\"12.5\" fill=\"#334155\" font-family=\"system-ui, -apple-system, sans-serif\">{}</text>",
                escape_html(&desc)
            );
        }
        svg.push_str("  </g>\n");
    }
    svg.push_str("</g>\n");
    svg.push_str("</g>\n</svg>\n");
    svg
}

/// Renders `nodes` (in topological order, children before parents) as a
/// self-contained, offline HTML5 document with an inline SVG DAG, agent run
/// clusters, pan/zoom controls, run filtering, and a node detail panel.
#[doc(hidden)]
pub fn render_html(nodes: &[ExportNode]) -> String {
    let clusters = build_run_clusters(nodes);
    let conflict_count = nodes.iter().filter(|n| n.has_conflict).count();
    let rev_word = if nodes.len() == 1 {
        "revision"
    } else {
        "revisions"
    };
    let run_word = if clusters.len() == 1 {
        "agent run"
    } else {
        "agent runs"
    };

    let mut out = String::from("<!DOCTYPE html>\n<html lang=\"en\">\n<head>\n");
    out.push_str("<meta charset=\"utf-8\">\n");
    out.push_str("<meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">\n");
    out.push_str("<title>Ordinality DAG Viewer</title>\n");
    out.push_str("<style>");
    out.push_str(CSS);
    out.push_str("</style>\n</head>\n<body>\n");

    // Top bar.
    out.push_str("<header class=\"topbar\">\n");
    out.push_str("  <div class=\"brand\"><span>Ordinality DAG Viewer</span>");
    let _ = write!(
        out,
        "<span class=\"stats\">{} {rev_word} &middot; {} {run_word}",
        nodes.len(),
        clusters.len()
    );
    if conflict_count > 0 {
        let conflict_word = if conflict_count == 1 {
            "conflict"
        } else {
            "conflicts"
        };
        let _ = write!(out, " &middot; {conflict_count} {conflict_word}");
    }
    out.push_str("</span></div>\n");

    if nodes.is_empty() {
        out.push_str("</header>\n");
        out.push_str("<main class=\"empty-state\">\n");
        out.push_str("  <h2>No revisions to display</h2>\n");
        out.push_str("  <p>The selected revset or filter matched zero revisions.</p>\n");
        out.push_str("</main>\n</body>\n</html>\n");
        return out;
    }

    // Interactive toolbar controls.
    out.push_str("  <div class=\"controls\">\n");
    out.push_str("    <select id=\"run-filter\" aria-label=\"Filter by agent run\">\n");
    out.push_str("      <option value=\"all\">All revisions</option>\n");
    out.push_str("      <option value=\"agents\">Agent runs only</option>\n");
    out.push_str("      <option value=\"human\">Non-agent only</option>\n");
    for cluster in &clusters {
        let escaped_run = escape_html(&cluster.run_id);
        let _ = writeln!(
            out,
            "      <option value=\"run:{escaped_run}\">Agent run {escaped_run} ({})</option>",
            cluster.node_indices.len()
        );
    }
    out.push_str("    </select>\n");
    out.push_str(
        "    <input id=\"search-input\" type=\"search\" placeholder=\"Search rev, ref, description...\" aria-label=\"Search revisions\">\n",
    );
    out.push_str("    <button id=\"zoom-out\" type=\"button\" title=\"Zoom out\">-</button>\n");
    out.push_str("    <button id=\"zoom-reset\" type=\"button\" title=\"Reset zoom\"><span id=\"zoom-label\">100%</span></button>\n");
    out.push_str("    <button id=\"zoom-in\" type=\"button\" title=\"Zoom in\">+</button>\n");
    out.push_str("    <button id=\"zoom-fit\" type=\"button\" title=\"Fit graph to viewport\">Fit</button>\n");
    out.push_str("  </div>\n");
    out.push_str("</header>\n");

    let node_ids = build_node_ids(nodes);
    let index_by_id: HashMap<&ObjectId, usize> = nodes
        .iter()
        .enumerate()
        .map(|(idx, n)| (&n.id, idx))
        .collect();
    let svg = render_svg(nodes, &node_ids, &index_by_id, &clusters);
    let json = build_json_payload(nodes, &node_ids, &index_by_id, &clusters);

    out.push_str("<main class=\"workspace\">\n");
    out.push_str("  <section id=\"dag-viewport\" class=\"viewport\">\n");
    out.push_str(&svg);
    out.push_str("    <div class=\"legend\" aria-label=\"Legend\">\n");
    out.push_str("      <span><i class=\"dot wc\"></i>Working copy (@)</span>\n");
    out.push_str("      <span><i class=\"dot agent\"></i>Agent run</span>\n");
    out.push_str("      <span><i class=\"dot conflict\"></i>Conflicted (!)</span>\n");
    out.push_str("      <span><i class=\"dot regular\"></i>Regular</span>\n");
    out.push_str("    </div>\n");
    out.push_str("  </section>\n");
    out.push_str("  <aside id=\"detail-panel\" class=\"sidebar\">\n");
    out.push_str("    <h2>Revision Details</h2>\n");
    out.push_str("    <div id=\"detail-body\" class=\"detail-empty\">Click any revision node in the graph to inspect its metadata, refs, and parents.</div>\n");
    out.push_str("  </aside>\n");
    out.push_str("</main>\n");

    out.push_str("<script type=\"application/json\" id=\"ord-dag-data\">");
    out.push_str(&json);
    out.push_str("</script>\n");
    out.push_str("<script>");
    out.push_str(JS);
    out.push_str("</script>\n</body>\n</html>\n");
    out
}
