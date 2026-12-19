//! Zero-dependency ASCII DAG graph renderer for `ord log`.
//!
//! Renders topologically ordered revisions (children before parents) into
//! compact ASCII lanes using `@` for the working-copy revision, `o` for other
//! revisions, `|` for pass-through edges, `\` for branching/merge forks, and
//! `/` for converging lanes. Linear chains render at one line per revision.

use std::fmt::Write as _;

use pqvcs_kernel::hash::ObjectId;

/// One revision row to place in the ASCII DAG graph.
#[derive(Debug, Clone)]
pub(crate) struct GraphNode {
    /// This revision's Object_ID.
    pub id: ObjectId,
    /// Effective parent revisions present in the displayed DAG (in parent order).
    pub parents: Vec<ObjectId>,
    /// Whether this revision is the current `View::working_copy`.
    pub is_working_copy: bool,
    /// Formatted revision metadata line (without leading graph prefix).
    pub row: String,
}

/// Renders `nodes` (in topological order, children before parents) with an
/// ASCII DAG graph prefix.
pub(crate) fn render(nodes: &[GraphNode]) -> String {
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
        let symbol = if node.is_working_copy { '@' } else { 'o' };
        let mut prefix = String::with_capacity(lanes.len().saturating_mul(2));
        for c in 0..lanes.len() {
            if c == col {
                prefix.push(symbol);
                prefix.push(' ');
            } else {
                prefix.push_str("| ");
            }
        }
        let _ = writeln!(out, "{prefix}{}", node.row);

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
            emit_collapse_line(&mut out, lanes.len(), col, drop_col);
            lanes.remove(drop_col);
        }

        // Update active lanes according to `node.parents`.
        match node.parents.as_slice() {
            [] => {
                // Root or truncated edge: close `col` and shift lanes to its right left.
                let old_len = lanes.len();
                lanes.remove(col);
                if col.saturating_add(1) < old_len {
                    emit_shift_left_line(&mut out, old_len, col);
                }
            }
            [only_parent] => {
                if let Some(slot) = lanes.get_mut(col) {
                    *slot = only_parent.clone();
                }
                collapse_duplicates(&mut out, &mut lanes, only_parent);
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
                    emit_fork_line(&mut out, old_len, col, added);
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
                        emit_existing_merge_line(&mut out, lanes.len(), col, target);
                    }
                }
                collapse_duplicates(&mut out, &mut lanes, first_parent);
            }
        }
    }

    out
}

/// If `target` appears in more than one lane, collapses later occurrences into
/// the leftmost occurrence and emits a merge connector line for each collapse.
fn collapse_duplicates(out: &mut String, lanes: &mut Vec<ObjectId>, target: &ObjectId) {
    let Some(keep) = lanes.iter().position(|lane| lane == target) else {
        return;
    };
    while let Some(drop_rel) = lanes
        .get(keep.saturating_add(1)..)
        .and_then(|tail| tail.iter().position(|lane| lane == target))
    {
        let drop_col = keep.saturating_add(1).saturating_add(drop_rel);
        emit_collapse_line(out, lanes.len(), keep, drop_col);
        lanes.remove(drop_col);
    }
}

/// Emits a connector line when `col` forks `added` new lanes immediately to its right.
fn emit_fork_line(out: &mut String, old_len: usize, col: usize, added: usize) {
    let mut line = String::new();
    for _ in 0..col {
        line.push_str("| ");
    }
    line.push('|');
    for i in 0..added {
        if i == 0 {
            line.push('\\');
        } else {
            line.push_str(" \\");
        }
    }
    let after = old_len.saturating_sub(col.saturating_add(1));
    for _ in 0..after {
        line.push_str(" \\");
    }
    let _ = writeln!(out, "{line}");
}

/// Emits a connector line when `col` merges to a parent already tracked at `target`
/// without opening a new lane.
fn emit_existing_merge_line(out: &mut String, len: usize, col: usize, target: usize) {
    let mut line = String::new();
    for c in 0..len {
        if c == col && target > col {
            line.push_str("|\\");
        } else if c == col && target < col {
            line.push_str("/|");
        } else {
            line.push_str("| ");
        }
    }
    let trimmed = line.trim_end();
    let _ = writeln!(out, "{trimmed}");
}

/// Emits a connector line collapsing `drop_col` into `keep_col` (`keep_col < drop_col`)
/// and shifting lanes after `drop_col` left by one column.
fn emit_collapse_line(out: &mut String, old_len: usize, keep_col: usize, drop_col: usize) {
    let mut line = String::new();
    for _ in 0..keep_col {
        line.push_str("| ");
    }
    line.push('|');
    let between = drop_col.saturating_sub(keep_col.saturating_add(1));
    for _ in 0..between {
        line.push_str("_|");
    }
    line.push('/');
    let after = old_len.saturating_sub(drop_col.saturating_add(1));
    for _ in 0..after {
        line.push_str(" /");
    }
    let _ = writeln!(out, "{line}");
}

/// Emits a connector line shifting all lanes after closed root lane `closed_col` left by one.
fn emit_shift_left_line(out: &mut String, old_len: usize, closed_col: usize) {
    let mut line = String::new();
    for _ in 0..closed_col {
        line.push_str("| ");
    }
    let after = old_len.saturating_sub(closed_col.saturating_add(1));
    for _ in 0..after {
        line.push_str(" /");
    }
    let _ = writeln!(out, "{line}");
}

#[cfg(test)]
mod tests {
    use pqvcs_kernel::hash::HashAlgorithm;

    use super::*;

    fn id(name: &[u8]) -> ObjectId {
        ObjectId::of_encoded(HashAlgorithm::Sha384, name)
    }

    fn node(name: &[u8], parents: &[&[u8]], wc: bool, label: &str) -> GraphNode {
        GraphNode {
            id: id(name),
            parents: parents.iter().map(|p| id(p)).collect(),
            is_working_copy: wc,
            row: label.to_owned(),
        }
    }

    #[test]
    fn linear_chain_is_compact_one_line_per_node() {
        let out = render(&[
            node(b"c2", &[b"c1"], true, "c2"),
            node(b"c1", &[b"c0"], false, "c1"),
            node(b"c0", &[], false, "c0"),
        ]);
        assert_eq!(out, "@ c2\no c1\no c0\n");
    }

    #[test]
    fn diamond_merge_renders_fork_and_join() {
        let out = render(&[
            node(b"m", &[b"a", b"b"], true, "merge"),
            node(b"b", &[b"r0"], false, "branch"),
            node(b"a", &[b"r0"], false, "main"),
            node(b"r0", &[], false, "root"),
        ]);
        let expected = "\
@ merge
|\\
| o branch
o | main
|/
o root
";
        assert_eq!(out, expected);
    }

    #[test]
    fn parallel_branches_converge_onto_common_ancestor() {
        let out = render(&[
            node(b"wc", &[b"m1"], true, "wc"),
            node(b"t1", &[b"r0"], false, "topic"),
            node(b"m1", &[b"r0"], false, "main"),
            node(b"r0", &[], false, "root"),
        ]);
        let expected = "\
@ wc
| o topic
o | main
|/
o root
";
        assert_eq!(out, expected);
    }

    #[test]
    fn disconnected_roots_shift_remaining_lanes_cleanly() {
        let out = render(&[
            node(b"a1", &[], true, "a1"),
            node(b"b1", &[b"b0"], false, "b1"),
            node(b"b0", &[], false, "b0"),
        ]);
        assert_eq!(out, "@ a1\no b1\no b0\n");
    }

    #[test]
    fn empty_input_renders_empty_string() {
        assert_eq!(render(&[]), "");
    }
}
