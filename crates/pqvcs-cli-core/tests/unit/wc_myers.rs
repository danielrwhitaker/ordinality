use pqvcs_cli_core::wc::myers::collect_matches;

fn to_slices<'a>(lines: &'a [&'a str]) -> Vec<&'a [u8]> {
    lines.iter().map(|s| s.as_bytes()).collect()
}

#[test]
fn duplicate_shared_lines_interleaved_with_non_shared_lines_map_and_coalesce() {
    let a = to_slices(&["head", "u1", "dup", "dup", "u2", "mid", "mid", "tail"]);
    let b = to_slices(&["head", "v1", "dup", "dup", "mid", "v2", "mid", "tail"]);

    let mut runs = Vec::new();
    collect_matches(&a, 0, a.len(), &b, 0, b.len(), &mut runs);

    // head -> (0, 0, 1)
    // dup, dup -> contiguous on both sides -> (2, 2, 2)
    // mid -> (5, 4, 1) (separated from (2, 2, 2) by u2 on side a)
    // mid -> (6, 6, 1) (separated from (5, 4, 1) by v2 on side b)
    // tail -> (7, 7, 1) -> coalesces with (6, 6, 1) into (6, 6, 2)!
    assert_eq!(runs, vec![(0, 0, 1), (2, 2, 2), (5, 4, 1), (6, 6, 2)]);
}

#[test]
fn disjoint_middle_returns_only_prefix_and_suffix_runs() {
    let a = to_slices(&["p1", "p2", "only_a1", "only_a2", "s1"]);
    let b = to_slices(&["p1", "p2", "only_b1", "only_b2", "only_b3", "s1"]);

    let mut runs = Vec::new();
    collect_matches(&a, 0, a.len(), &b, 0, b.len(), &mut runs);

    assert_eq!(runs, vec![(0, 0, 2), (4, 5, 1)]);
}
