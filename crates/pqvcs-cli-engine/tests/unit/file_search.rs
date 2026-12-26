use pqvcs_cli_engine::commands::file_search::is_binary_content;
use pqvcs_cli_engine::commands::file_search::PatternMatcher;
#[test]
fn fixed_strings_match_case_sensitively_and_insensitively() {
    let m = PatternMatcher::compile("a.b", true, false).unwrap();
    assert!(m.is_match(b"xx a.b yy"));
    assert!(!m.is_match(b"xx axb yy"));
    assert!(!m.is_match(b"xx A.B yy"));

    let ci = PatternMatcher::compile("a.b", true, true).unwrap();
    assert!(ci.is_match(b"xx A.B yy"));
    assert!(!ci.is_match(b"xx axb yy"));
}

#[test]
fn regex_supports_core_syntax_and_anchors() {
    let m = PatternMatcher::compile(r"^fn\s+[a-z_][a-z0-9_]*\(\)$", false, false).unwrap();
    assert!(m.is_match(b"fn hello_1()"));
    assert!(!m.is_match(b"  fn hello_1()"));
    assert!(!m.is_match(b"fn hello_1(x)"));

    let alt = PatternMatcher::compile(r"(foo|bar)\d{2,3}", false, false).unwrap();
    assert!(alt.is_match(b"prefix bar42 suffix"));
    assert!(alt.is_match(b"foo123"));
    assert!(!alt.is_match(b"foo1"));
}

#[test]
fn regex_ignore_case_matches_literals_and_classes() {
    let m = PatternMatcher::compile(r"[a-c]+_test", false, true).unwrap();
    assert!(m.is_match(b"ABC_TEST"));
    assert!(m.is_match(b"aBc_tEsT"));
    assert!(!m.is_match(b"def_test"));
}

#[test]
fn invalid_regex_returns_error() {
    assert!(PatternMatcher::compile("(unclosed", false, false).is_err());
    assert!(PatternMatcher::compile("[a-z", false, false).is_err());
    assert!(PatternMatcher::compile("*leading", false, false).is_err());
    assert!(PatternMatcher::compile("a{5,2}", false, false).is_err());
    assert!(PatternMatcher::compile("a{999999}", false, false).is_err());
}

#[test]
fn binary_detection_skips_nul_blobs() {
    assert!(!is_binary_content(b"hello world\nsecond line\n"));
    assert!(is_binary_content(b"\x89PNG\r\n\x1a\n\x00\x00"));
    assert!(is_binary_content(b"text\x00more"));
}

#[test]
fn regex_supports_word_boundaries_and_string_anchors() {
    let wb = PatternMatcher::compile(r"\bmain\b", false, false).unwrap();
    assert!(wb.is_match(b"fn main() {}"));
    assert!(wb.is_match(b"main"));
    assert!(!wb.is_match(b"fn domain() {}"));
    assert!(!wb.is_match(b"main_helper"));
    assert!(!wb.is_match(b""));

    let nwb = PatternMatcher::compile(r"\Bmain\b", false, false).unwrap();
    assert!(nwb.is_match(b"fn domain() {}"));
    assert!(!nwb.is_match(b"fn main() {}"));

    let empty_nwb = PatternMatcher::compile(r"\B", false, false).unwrap();
    assert!(empty_nwb.is_match(b""));
    assert!(empty_nwb.is_match(b"---"));

    let start_end = PatternMatcher::compile(r"\Afoo\z", false, false).unwrap();
    assert!(start_end.is_match(b"foo"));
    assert!(!start_end.is_match(b" foo"));
    assert!(!start_end.is_match(b"foo "));

    let upper_z = PatternMatcher::compile(r"\Abar\Z", false, false).unwrap();
    assert!(upper_z.is_match(b"bar"));
    assert!(!upper_z.is_match(b"bar!"));
}

#[test]
fn regex_rejects_unsupported_alphanumeric_escapes_but_allows_punctuation() {
    for bad in [
        r"\x41", r"\p{L}", r"\u0041", r"\1", r"[\x41]", r"[\b]", r"[\p]",
    ] {
        let err = PatternMatcher::compile(bad, false, false).unwrap_err();
        assert_eq!(err.stable_kind(), "invalid_pattern", "pattern {bad}");
    }

    // Escaped regex metacharacters and punctuation remain literals.
    let punct = PatternMatcher::compile(r"a\.b\(c\)\[\-\]\_\\", false, false).unwrap();
    assert!(punct.is_match(br"a.b(c)[-]_\"));
    assert!(!punct.is_match(br"axb(c)[-]_\"));
}

#[test]
fn literal_occurrence_counter_is_non_overlapping() {
    let m = PatternMatcher::compile("aa", true, false).unwrap();
    assert_eq!(m.count_literal_occurrences(b""), 0);
    assert_eq!(m.count_literal_occurrences(b"a"), 0);
    assert_eq!(m.count_literal_occurrences(b"aa"), 1);
    assert_eq!(m.count_literal_occurrences(b"aaa"), 1);
    assert_eq!(m.count_literal_occurrences(b"aaaa"), 2);
    assert_eq!(m.count_literal_occurrences(b"baaaabaa"), 3);

    let empty = PatternMatcher::compile("", true, false).unwrap();
    assert_eq!(empty.count_literal_occurrences(b"anything"), 0);

    let ci = PatternMatcher::compile("ab", true, true).unwrap();
    assert_eq!(ci.count_literal_occurrences(b"ABabAb"), 3);

    let re = PatternMatcher::compile("a+", false, false).unwrap();
    assert_eq!(re.count_literal_occurrences(b"aaa"), 0);
}
