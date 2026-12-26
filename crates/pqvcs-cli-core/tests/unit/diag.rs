use pqvcs_cli_core::diag::{closest_match, format_span_diagnostic, levenshtein_bounded};

#[test]
fn levenshtein_and_closest_match_cover_typos_and_bounds() {
    assert_eq!(levenshtein_bounded("ancestrs", "ancestors", 2), Some(1));
    assert_eq!(levenshtein_bounded("mian", "main", 2), Some(2));
    assert_eq!(levenshtein_bounded("chng", "change", 2), Some(2));
    assert_eq!(levenshtein_bounded("abcdef", "xyz", 2), None);
    assert_eq!(
        closest_match("ancestrs", ["all", "ancestors", "descendants"], 2),
        Some("ancestors")
    );
    assert_eq!(
        closest_match("mian", ["main", "dev", "release"], 2),
        Some("main")
    );
    assert_eq!(
        closest_match("chng", ["change_id", "change", "tags"], 2),
        Some("change")
    );
    assert_eq!(closest_match("zzzzzz", ["main", "dev"], 2), None);
}

#[test]
fn caret_diagnostic_aligns_with_ascii_and_escaped_bytes() {
    let diag = format_span_diagnostic(
        "ancestrs(@) | mian",
        0,
        8,
        "unknown revset function 'ancestrs'",
        Some("did you mean 'ancestors'?"),
    );
    assert_eq!(
        diag,
        "unknown revset function 'ancestrs'\n  ancestrs(@) | mian\n  ^~~~~~~~\nhint: did you mean 'ancestors'?"
    );

    let tpl_diag = format_span_diagnostic(
        "{chng} {desc}",
        0,
        6,
        "unknown placeholder 'chng'",
        Some("did you mean 'change'?"),
    );
    assert_eq!(
        tpl_diag,
        "unknown placeholder 'chng'\n  {chng} {desc}\n  ^~~~~~\nhint: did you mean 'change'?"
    );

    // Control bytes before the failing span expand via `escape`, and the caret tracks the escaped column.
    let esc_diag = format_span_diagnostic("\x1b{bad}", 1, 6, "unknown placeholder 'bad'", None);
    assert_eq!(
        esc_diag,
        "unknown placeholder 'bad'\n  \\x1b{bad}\n      ^~~~~"
    );
    assert!(!esc_diag.contains('\x1b'));
}
