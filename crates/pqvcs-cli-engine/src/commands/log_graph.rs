//! Zero-dependency ASCII and Unicode DAG graph renderer for `ord log`.
//!
//! Renders topologically ordered revisions (children before parents) into
//! compact lanes with semantic node glyphs:
//! - Unicode: `@` (working copy), `×` (conflicted), `◆` (agent), `○` (regular),
//!   with box-drawing connectors (`│`, `├`, `┤`, `╭`, `╮`, `╰`, `╯`, `─`).
//! - ASCII: `@` (working copy), `!` (conflicted), `a` (agent), `o` (regular),
//!   with plain connectors (`|`, `\`, `/`, `_`).
//!
//! Optional zero-dependency ANSI SGR colors can be enabled for active lanes
//! and semantic glyphs; when disabled, zero ANSI escape sequences are emitted.

use std::fmt::Write as _;

use pqvcs_kernel::hash::ObjectId;

/// Connector and glyph character set for `ord log` graph rendering.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GraphStyle {
    /// Plain ASCII connectors and glyphs (`|`, `\`, `/`, `_`, `@`, `!`, `a`, `o`).
    Ascii,
    /// Unicode box-drawing connectors and glyphs (`│`, `├`, `┤`, `╭`, `╮`, `╰`, `╯`, `─`, `@`, `×`, `◆`, `○`).
    Unicode,
}

/// Rendering options controlling graph style and ANSI color emission.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RenderOptions {
    /// Connector and node glyph character set.
    pub style: GraphStyle,
    /// Whether to emit ANSI SGR color sequences for lanes and semantic glyphs.
    pub use_color: bool,
}

impl RenderOptions {
    /// Plain deterministic ASCII with no ANSI escape sequences.
    pub const fn ascii_plain() -> Self {
        Self {
            style: GraphStyle::Ascii,
            use_color: false,
        }
    }
}

/// Semantic kind of a revision node in the log DAG.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NodeKind {
    /// Current `View::working_copy` revision.
    WorkingCopy,
    /// Revision whose tree contains at least one unresolved `EntryKind::Conflict`.
    Conflicted,
    /// Revision created by an agent run (`IndexedOp.run.is_some()`).
    Agent,
    /// Regular non-working-copy, non-conflicted, human/device revision.
    Regular,
}

/// One revision row to place in the DAG graph.
#[derive(Debug, Clone)]
pub struct GraphNode {
    /// This revision's Object_ID.
    pub id: ObjectId,
    /// Effective parent revisions present in the displayed DAG (in parent order).
    pub parents: Vec<ObjectId>,
    /// Semantic kind determining the node's glyph and styling.
    pub kind: NodeKind,
    /// Whether this revision's tree contains unresolved conflicts (used to style
    /// conflicted working copies distinctly while keeping the `@` glyph).
    pub has_conflict: bool,
    /// Formatted revision metadata line (without leading graph prefix).
    pub row: String,
    /// Optional detail lines rendered underneath `row` (such as `--stat` or
    /// `--name-status` file summaries).
    pub details: Vec<String>,
}

const ANSI_RESET: &str = "\x1b[0m";
const ANSI_WORKING_COPY: &str = "\x1b[1;32m";
#[doc(hidden)]
pub const ANSI_CONFLICTED: &str = "\x1b[1;31m";
#[doc(hidden)]
pub const ANSI_AGENT: &str = "\x1b[1;35m";
const LANE_COLORS: [&str; 6] = [
    "\x1b[36m", // cyan
    "\x1b[32m", // green
    "\x1b[33m", // yellow
    "\x1b[35m", // magenta
    "\x1b[34m", // blue
    "\x1b[96m", // bright cyan
];

fn lane_color(col: usize) -> &'static str {
    col.checked_rem(LANE_COLORS.len())
        .and_then(|idx| LANE_COLORS.get(idx))
        .copied()
        .unwrap_or("")
}

fn node_glyph(kind: NodeKind, style: GraphStyle) -> char {
    match (style, kind) {
        (_, NodeKind::WorkingCopy) => '@',
        (GraphStyle::Unicode, NodeKind::Conflicted) => '×',
        (GraphStyle::Unicode, NodeKind::Agent) => '◆',
        (GraphStyle::Unicode, NodeKind::Regular) => '○',
        (GraphStyle::Ascii, NodeKind::Conflicted) => '!',
        (GraphStyle::Ascii, NodeKind::Agent) => 'a',
        (GraphStyle::Ascii, NodeKind::Regular) => 'o',
    }
}

fn node_color(node: &GraphNode, col: usize) -> &'static str {
    match node.kind {
        NodeKind::WorkingCopy if node.has_conflict => ANSI_CONFLICTED,
        NodeKind::WorkingCopy => ANSI_WORKING_COPY,
        NodeKind::Conflicted => ANSI_CONFLICTED,
        NodeKind::Agent => ANSI_AGENT,
        NodeKind::Regular => lane_color(col),
    }
}

fn push_colored(out: &mut String, text: &str, color: &str, use_color: bool) {
    if use_color && !color.is_empty() {
        out.push_str(color);
        out.push_str(text);
        out.push_str(ANSI_RESET);
    } else {
        out.push_str(text);
    }
}

fn push_colored_char(out: &mut String, ch: char, color: &str, use_color: bool) {
    if use_color && !color.is_empty() {
        out.push_str(color);
        out.push(ch);
        out.push_str(ANSI_RESET);
    } else {
        out.push(ch);
    }
}

/// Renders `nodes` (in topological order, children before parents) with a plain
/// ASCII DAG graph prefix and no ANSI escape sequences.
#[cfg(debug_assertions)]
#[doc(hidden)]
pub fn render(nodes: &[GraphNode]) -> String {
    render_with_options(nodes, RenderOptions::ascii_plain())
}

/// Renders `nodes` (in topological order, children before parents) with a DAG
/// graph prefix formatted according to `opts`.
pub fn render_with_options(nodes: &[GraphNode], opts: RenderOptions) -> String {
    let mut out = String::new();
    let mut lanes: Vec<ObjectId> = Vec::new();
    let total = nodes.len();

    for (idx, node) in nodes.iter().enumerate() {
        let is_last = idx.saturating_add(1) >= total;

        // Find the first lane waiting for this node, or open a new rightmost lane.
        let col = if let Some(pos) = lanes.iter().position(|lane| lane == &node.id) {
            pos
        } else {
            lanes.push(node.id.clone());
            lanes.len().saturating_sub(1)
        };

        // Render the revision line itself.
        let symbol = node_glyph(node.kind, opts.style);
        let pipe = match opts.style {
            GraphStyle::Ascii => "|",
            GraphStyle::Unicode => "│",
        };
        let mut prefix = String::with_capacity(lanes.len().saturating_mul(2));
        for c in 0..lanes.len() {
            if c == col {
                push_colored_char(&mut prefix, symbol, node_color(node, col), opts.use_color);
                prefix.push(' ');
            } else {
                push_colored(&mut prefix, pipe, lane_color(c), opts.use_color);
                prefix.push(' ');
            }
        }
        let _ = writeln!(out, "{prefix}{}", node.row);

        if !node.details.is_empty() {
            let mut detail_prefix = String::with_capacity(lanes.len().saturating_mul(2));
            for c in 0..lanes.len() {
                if is_last || (c == col && node.parents.is_empty()) {
                    detail_prefix.push_str("  ");
                } else {
                    push_colored(&mut detail_prefix, pipe, lane_color(c), opts.use_color);
                    detail_prefix.push(' ');
                }
            }
            for detail in &node.details {
                let _ = writeln!(out, "{detail_prefix}{detail}");
            }
        }

        if is_last {
            break;
        }

        // Collapse any duplicate lanes that were also waiting for `node.id`
        // (defensive: normal updates collapse eagerly below).
        let mut extra_same: Vec<usize> = lanes
            .iter()
            .enumerate()
            .filter_map(|(i, lane)| (i > col && lane == &node.id).then_some(i))
            .collect();
        while let Some(drop_col) = extra_same.pop() {
            emit_collapse_line(&mut out, lanes.len(), col, drop_col, opts);
            lanes.remove(drop_col);
        }

        // Update active lanes according to `node.parents`.
        match node.parents.as_slice() {
            [] => {
                // Root or truncated edge: close `col` and shift lanes to its right left.
                let old_len = lanes.len();
                lanes.remove(col);
                if col.saturating_add(1) < old_len {
                    emit_shift_left_line(&mut out, old_len, col, opts);
                }
            }
            [only_parent] => {
                if let Some(slot) = lanes.get_mut(col) {
                    *slot = only_parent.clone();
                }
                collapse_duplicates(&mut out, &mut lanes, only_parent, opts);
            }
            [first_parent, rest @ ..] => {
                if let Some(slot) = lanes.get_mut(col) {
                    *slot = first_parent.clone();
                }
                // Extra parents not already tracked in a lane open new lanes to the right of `col`.
                let mut new_parents: Vec<ObjectId> = Vec::new();
                for parent in rest {
                    if parent != first_parent
                        && !lanes.contains(parent)
                        && !new_parents.contains(parent)
                    {
                        new_parents.push(parent.clone());
                    }
                }
                if !new_parents.is_empty() {
                    let old_len = lanes.len();
                    let added = new_parents.len();
                    emit_fork_line(&mut out, old_len, col, added, opts);
                    let insert_at = col.saturating_add(1);
                    for (offset, parent) in new_parents.into_iter().enumerate() {
                        lanes.insert(insert_at.saturating_add(offset), parent);
                    }
                } else {
                    // All extra parents are already tracked in existing lanes; show a
                    // merge connector if any extra parent sits in another lane.
                    if let Some(target) = rest
                        .iter()
                        .filter_map(|p| lanes.iter().position(|l| l == p))
                        .find(|&pos| pos != col)
                    {
                        emit_existing_merge_line(&mut out, lanes.len(), col, target, opts);
                    }
                }
                collapse_duplicates(&mut out, &mut lanes, first_parent, opts);
            }
        }
    }

    out
}

/// If `target` appears in more than one lane, collapses later occurrences into
/// the leftmost occurrence and emits a merge connector line for each collapse.
fn collapse_duplicates(
    out: &mut String,
    lanes: &mut Vec<ObjectId>,
    target: &ObjectId,
    opts: RenderOptions,
) {
    let Some(keep) = lanes.iter().position(|lane| lane == target) else {
        return;
    };
    while let Some(drop_rel) = lanes
        .get(keep.saturating_add(1)..)
        .and_then(|tail| tail.iter().position(|lane| lane == target))
    {
        let drop_col = keep.saturating_add(1).saturating_add(drop_rel);
        emit_collapse_line(out, lanes.len(), keep, drop_col, opts);
        lanes.remove(drop_col);
    }
}

/// Emits a connector line when `col` forks `added` new lanes immediately to its right.
fn emit_fork_line(out: &mut String, old_len: usize, col: usize, added: usize, opts: RenderOptions) {
    let mut line = String::new();
    match opts.style {
        GraphStyle::Ascii => {
            for c in 0..col {
                push_colored(&mut line, "|", lane_color(c), opts.use_color);
                line.push(' ');
            }
            push_colored(&mut line, "|", lane_color(col), opts.use_color);
            for i in 0..added {
                let branch_col = col.saturating_add(1).saturating_add(i);
                if i == 0 {
                    push_colored(&mut line, "\\", lane_color(branch_col), opts.use_color);
                } else {
                    line.push(' ');
                    push_colored(&mut line, "\\", lane_color(branch_col), opts.use_color);
                }
            }
            let after = old_len.saturating_sub(col.saturating_add(1));
            for i in 0..after {
                let shifted_col = col
                    .saturating_add(1)
                    .saturating_add(added)
                    .saturating_add(i);
                line.push(' ');
                push_colored(&mut line, "\\", lane_color(shifted_col), opts.use_color);
            }
        }
        GraphStyle::Unicode => {
            for c in 0..col {
                push_colored(&mut line, "│", lane_color(c), opts.use_color);
                line.push(' ');
            }
            push_colored(&mut line, "├", lane_color(col), opts.use_color);
            for i in 0..added {
                let branch_col = col.saturating_add(1).saturating_add(i);
                push_colored(&mut line, "─╮", lane_color(branch_col), opts.use_color);
            }
            let after = old_len.saturating_sub(col.saturating_add(1));
            for i in 0..after {
                let shifted_col = col
                    .saturating_add(1)
                    .saturating_add(added)
                    .saturating_add(i);
                push_colored(&mut line, "╰╮", lane_color(shifted_col), opts.use_color);
            }
        }
    }
    let _ = writeln!(out, "{line}");
}

/// Emits a connector line when `col` merges to a parent already tracked at `target`
/// without opening a new lane.
fn emit_existing_merge_line(
    out: &mut String,
    len: usize,
    col: usize,
    target: usize,
    opts: RenderOptions,
) {
    let mut line = String::new();
    match opts.style {
        GraphStyle::Ascii => {
            for c in 0..len {
                let is_last = c.saturating_add(1) >= len;
                if c == col && target > col {
                    push_colored(&mut line, "|", lane_color(c), opts.use_color);
                    push_colored(&mut line, "\\", lane_color(target), opts.use_color);
                } else if c == col && target < col {
                    push_colored(&mut line, "/", lane_color(target), opts.use_color);
                    push_colored(&mut line, "|", lane_color(c), opts.use_color);
                } else {
                    push_colored(&mut line, "|", lane_color(c), opts.use_color);
                    if !is_last {
                        line.push(' ');
                    }
                }
            }
        }
        GraphStyle::Unicode => {
            let (left, right) = if col < target {
                (col, target)
            } else {
                (target, col)
            };
            let merge_color = lane_color(target);
            for c in 0..len {
                let is_last = c.saturating_add(1) >= len;
                if c < left || c > right {
                    push_colored(&mut line, "│", lane_color(c), opts.use_color);
                    if !is_last {
                        line.push(' ');
                    }
                } else if c == left {
                    push_colored(&mut line, "├", lane_color(c), opts.use_color);
                    push_colored(&mut line, "─", merge_color, opts.use_color);
                } else if c == right {
                    push_colored(&mut line, "┤", lane_color(c), opts.use_color);
                    if !is_last {
                        line.push(' ');
                    }
                } else {
                    push_colored(&mut line, "│", lane_color(c), opts.use_color);
                    push_colored(&mut line, "─", merge_color, opts.use_color);
                }
            }
        }
    }
    let _ = writeln!(out, "{line}");
}

/// Emits a connector line collapsing `drop_col` into `keep_col` (`keep_col < drop_col`)
/// and shifting lanes after `drop_col` left by one column.
fn emit_collapse_line(
    out: &mut String,
    old_len: usize,
    keep_col: usize,
    drop_col: usize,
    opts: RenderOptions,
) {
    let mut line = String::new();
    match opts.style {
        GraphStyle::Ascii => {
            for c in 0..keep_col {
                push_colored(&mut line, "|", lane_color(c), opts.use_color);
                line.push(' ');
            }
            push_colored(&mut line, "|", lane_color(keep_col), opts.use_color);
            let between = drop_col.saturating_sub(keep_col.saturating_add(1));
            for i in 0..between {
                let c = keep_col.saturating_add(1).saturating_add(i);
                push_colored(&mut line, "_", lane_color(drop_col), opts.use_color);
                push_colored(&mut line, "|", lane_color(c), opts.use_color);
            }
            push_colored(&mut line, "/", lane_color(drop_col), opts.use_color);
            let after = old_len.saturating_sub(drop_col.saturating_add(1));
            for i in 0..after {
                let c = drop_col.saturating_add(1).saturating_add(i);
                line.push(' ');
                push_colored(&mut line, "/", lane_color(c), opts.use_color);
            }
        }
        GraphStyle::Unicode => {
            for c in 0..keep_col {
                push_colored(&mut line, "│", lane_color(c), opts.use_color);
                line.push(' ');
            }
            push_colored(&mut line, "├", lane_color(keep_col), opts.use_color);
            push_colored(&mut line, "─", lane_color(drop_col), opts.use_color);
            let between = drop_col.saturating_sub(keep_col.saturating_add(1));
            for i in 0..between {
                let c = keep_col.saturating_add(1).saturating_add(i);
                push_colored(&mut line, "│", lane_color(c), opts.use_color);
                push_colored(&mut line, "─", lane_color(drop_col), opts.use_color);
            }
            push_colored(&mut line, "╯", lane_color(drop_col), opts.use_color);
            let after = old_len.saturating_sub(drop_col.saturating_add(1));
            for i in 0..after {
                let c = drop_col.saturating_add(1).saturating_add(i);
                push_colored(&mut line, "╭╯", lane_color(c), opts.use_color);
            }
        }
    }
    let _ = writeln!(out, "{line}");
}

/// Emits a connector line shifting all lanes after closed root lane `closed_col` left by one.
fn emit_shift_left_line(out: &mut String, old_len: usize, closed_col: usize, opts: RenderOptions) {
    let mut line = String::new();
    match opts.style {
        GraphStyle::Ascii => {
            for c in 0..closed_col {
                push_colored(&mut line, "|", lane_color(c), opts.use_color);
                line.push(' ');
            }
            let after = old_len.saturating_sub(closed_col.saturating_add(1));
            for i in 0..after {
                let c = closed_col.saturating_add(1).saturating_add(i);
                line.push(' ');
                push_colored(&mut line, "/", lane_color(c), opts.use_color);
            }
        }
        GraphStyle::Unicode => {
            for c in 0..closed_col {
                push_colored(&mut line, "│", lane_color(c), opts.use_color);
                line.push(' ');
            }
            let after = old_len.saturating_sub(closed_col.saturating_add(1));
            for i in 0..after {
                let c = closed_col.saturating_add(1).saturating_add(i);
                push_colored(&mut line, "╭╯", lane_color(c), opts.use_color);
            }
        }
    }
    let _ = writeln!(out, "{line}");
}
