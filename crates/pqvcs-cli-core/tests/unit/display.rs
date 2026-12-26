use pqvcs_cli_core::display::{
    display_width, escape, escape_ascii, escape_cow, escape_preserving_tabs,
    pad_right_display_width, shell_quote, utf8_or_escape,
};
use std::borrow::Cow;

#[test]
fn escape_examples() {
    assert_eq!(escape(b"app-1.0.tar.gz"), "app-1.0.tar.gz");
    assert_eq!(escape(b"a\\b"), "a\\\\b");
    assert_eq!(escape(b"\x1b[31m\n\x7f\xff "), "\\x1b[31m\\x0a\\x7f\\xff ");
    assert_eq!(escape("é".as_bytes()), "é");
    assert_eq!(escape("café 日本語 😀".as_bytes()), "café 日本語 😀");
    assert_eq!(escape(b"\\x41"), "\\\\x41");
    assert_eq!(escape(b""), "");
    // C1 controls, Unicode bidirectional controls, and line/paragraph separators.
    assert_eq!(
        escape("\u{0080}\u{009f}".as_bytes()),
        "\\xc2\\x80\\xc2\\x9f"
    );
    assert_eq!(escape("\u{061c}".as_bytes()), "\\xd8\\x9c");
    assert_eq!(
        escape("\u{200e}\u{200f}".as_bytes()),
        "\\xe2\\x80\\x8e\\xe2\\x80\\x8f"
    );
    assert_eq!(
        escape("\u{2028}\u{2029}\u{202a}\u{202e}".as_bytes()),
        "\\xe2\\x80\\xa8\\xe2\\x80\\xa9\\xe2\\x80\\xaa\\xe2\\x80\\xae"
    );
    assert_eq!(
        escape("\u{2066}\u{2069}".as_bytes()),
        "\\xe2\\x81\\xa6\\xe2\\x81\\xa9"
    );
    // `escape` still hex-escapes horizontal tabs.
    assert_eq!(escape(b"a\tb"), "a\\x09b");
}

#[test]
fn escape_preserving_tabs_examples() {
    assert_eq!(
        escape_preserving_tabs(b"\tindented\tline"),
        "\tindented\tline"
    );
    assert_eq!(
        escape_preserving_tabs(b"\t\x1b[31mred\x1b[0m\r\n\\x\xff"),
        "\t\\x1b[31mred\\x1b[0m\\x0d\\x0a\\\\x\\xff"
    );
    assert_eq!(
        escape_preserving_tabs("café\t日本語\u{202e}rtl".as_bytes()),
        "café\t日本語\\xe2\\x80\\xaertl"
    );
}

#[test]
fn display_width_and_padding_handle_multibyte_combining_and_cjk() {
    assert_eq!(display_width("abc"), 3);
    assert_eq!(display_width("café"), 4);
    assert_eq!(display_width("e\u{0301}"), 1);
    assert_eq!(display_width("日本語"), 6);

    assert_eq!(pad_right_display_width("abc", 6), "abc   ");
    assert_eq!(pad_right_display_width("café", 6), "café  ");
    assert_eq!(pad_right_display_width("e\u{0301}", 4), "e\u{0301}   ");
    assert_eq!(pad_right_display_width("日本語", 8), "日本語  ");
    // Target narrower than text width uses saturating subtraction (no panic, no truncation).
    assert_eq!(pad_right_display_width("日本語", 4), "日本語");
}

#[test]
fn escape_cow_borrows_clean_paths_and_matches_escape() {
    assert!(matches!(
        escape_cow(b"crates/pqvcs-cli/src/main.rs"),
        Cow::Borrowed("crates/pqvcs-cli/src/main.rs")
    ));
    assert!(matches!(escape_cow(b""), Cow::Borrowed("")));
    assert!(matches!(
        escape_cow("café 日本語 😀".as_bytes()),
        Cow::Borrowed("café 日本語 😀")
    ));

    for sample in [
        b"a\\b".as_slice(),
        b"\x1b[31m\n\x7f\xff ",
        b"\\x41",
        "\u{0080}\u{009f}".as_bytes(),
        "\u{061c}".as_bytes(),
        "\u{200e}\u{200f}".as_bytes(),
        "\u{2028}\u{2029}\u{202a}\u{202e}".as_bytes(),
        "\u{2066}\u{2069}".as_bytes(),
    ] {
        let cow = escape_cow(sample);
        assert!(matches!(cow, Cow::Owned(_)));
        assert_eq!(cow.as_ref(), escape(sample));
    }
}

#[test]
fn escape_ascii_examples() {
    assert_eq!(escape_ascii(b"app-1.0.tar.gz"), "app-1.0.tar.gz");
    assert_eq!(escape_ascii(b"a\\b"), "a\\\\b");
    assert_eq!(
        escape_ascii(b"\x1b[31m\n\x7f\xff "),
        "\\x1b[31m\\x0a\\x7f\\xff "
    );
    assert_eq!(escape_ascii("é".as_bytes()), "\\xc3\\xa9");
    assert_eq!(escape_ascii(b""), "");
}

#[test]
fn utf8_or_escape_examples() {
    assert_eq!(utf8_or_escape("café résumé".as_bytes()), "café résumé");
    assert_eq!(utf8_or_escape(b"bad\xffcaf\xc3\xa9"), "bad\\xffcafé");
}

#[test]
fn shell_quote_examples() {
    assert_eq!(shell_quote("big.bin"), "big.bin");
    assert_eq!(shell_quote("dir/a-1_b.tar.gz"), "dir/a-1_b.tar.gz");
    assert_eq!(shell_quote(""), "''");
    assert_eq!(shell_quote("a b"), "'a b'");
    assert_eq!(shell_quote("$(touch x);`id`"), "'$(touch x);`id`'");
    assert_eq!(shell_quote("it's"), "'it'\\''s'");
}
