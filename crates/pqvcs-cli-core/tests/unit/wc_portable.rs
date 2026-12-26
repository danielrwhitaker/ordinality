#[cfg(not(windows))]
use pqvcs_cli_core::wc::portable::exact_utf16_units;
use pqvcs_cli_core::wc::portable::{is_hfs_repository_alias, portability_warnings, Problem};
use std::path::{Path, PathBuf};

#[cfg(not(windows))]
#[test]
fn non_utf8_length_bytes_are_not_collapsed() {
    assert_eq!(exact_utf16_units(b"a\xffb"), 3);
    assert_eq!(exact_utf16_units(b"\xe2\x82"), 2);
    assert_eq!(exact_utf16_units("\u{1F600}".as_bytes()), 2);
}

#[test]
fn portability_warnings_reserved_names_and_reason_strings() {
    let root = Path::new("/r");
    let paths: Vec<&[u8]> = vec![b"CON", b"dir/nul.txt", b"dir/ok.txt", b"sub/COM1/file"];
    let got = portability_warnings(root, &paths);
    assert_eq!(
        got,
        vec![
            (b"CON".as_slice(), Problem::ReservedName),
            (b"dir/nul.txt".as_slice(), Problem::ReservedName),
            (b"sub/COM1/file".as_slice(), Problem::ReservedName),
        ]
    );
    assert_eq!(got[0].1.reason(), "reserved name");
}

#[test]
fn portability_warnings_case_clashes_ascii_unicode_and_unsorted() {
    let root = Path::new("/r");
    // Unsorted input with ASCII clash, Unicode long-s clash (`S` vs `ſ`),
    // and directory clash propagating to descendants.
    let paths: Vec<&[u8]> = vec![
        b"readme",
        b"README",
        b"docs/b",
        b"Docs/a",
        "dir/ſ".as_bytes(),
        b"dir/S",
    ];
    let got = portability_warnings(root, &paths);
    assert_eq!(
        got,
        vec![
            (b"readme".as_slice(), Problem::CaseClash),
            (b"docs/b".as_slice(), Problem::CaseClash),
            ("dir/ſ".as_bytes(), Problem::CaseClash),
        ]
    );
    assert_eq!(got[0].1.reason(), "case clash");
}

#[test]
fn portability_warnings_ascii_map_promotion_above_linear_limit() {
    let root = Path::new("/r");
    let mut owned: Vec<Vec<u8>> = (0..24)
        .map(|i| format!("dir/File{i:02}.txt").into_bytes())
        .collect();
    owned.push(b"dir/file05.txt".to_vec());
    owned.sort();
    let refs: Vec<&[u8]> = owned.iter().map(Vec::as_slice).collect();
    let got = portability_warnings(root, &refs);
    assert_eq!(
        got,
        vec![(b"dir/file05.txt".as_slice(), Problem::CaseClash)]
    );
}

#[test]
fn portability_warnings_non_utf8_and_max_path_chars() {
    let root = PathBuf::from(format!("/{}", "r".repeat(230)));
    let long_ok = "a".repeat(28);
    let long_over = "b".repeat(29);
    let paths: Vec<&[u8]> = vec![b"bad/\xffname", long_ok.as_bytes(), long_over.as_bytes()];
    let got = portability_warnings(&root, &paths);
    assert_eq!(
        got,
        vec![
            (b"bad/\xffname".as_slice(), Problem::NotUtf8),
            (long_over.as_bytes(), Problem::PathTooLong),
        ]
    );
    assert_eq!(got[0].1.reason(), "not UTF-8");
    assert_eq!(got[1].1.reason(), "path too long");
}

#[test]
fn hfs_repository_alias_detects_control_bytes_unicode_folding_and_format_chars() {
    let aliases = [
        // ASCII control ranges ignored by HFS+ FastUnicodeCompare
        ".\x01git",
        ".\x08ord",
        ".\x0egit",
        ".\x1ford",
        ".\x7fgit",
        ".\x7fORD",
        "\x01.\x08g\x0ei\x1ft\x7f",
        // Unicode simple-uppercase folding via `fold` (dotless i U+0131 -> 'I')
        ".\x01g\u{0131}t",
        ".g\u{0131}t",
        // Existing Unicode format-character aliases
        ".g\u{200c}it",
        ".o\u{feff}rd",
        "\u{200e}.GIT",
        ".g\u{206f}i\u{202a}t",
        // Direct case variants
        ".git",
        ".GIT",
        ".ord",
        ".ORD",
    ];
    for alias in aliases {
        assert!(
            is_hfs_repository_alias(alias.as_bytes()),
            "expected alias match for {alias:?}"
        );
    }

    let ordinary = [
        b"readme.md".as_slice(),
        b".gitignore".as_slice(),
        b".ordignore".as_slice(),
        b".gitx".as_slice(),
        b".ordx".as_slice(),
        b"git".as_slice(),
        b"ord".as_slice(),
        b".\x01gitignore".as_slice(),
        b"a\x01b".as_slice(),
        b"notes\x7f.txt".as_slice(),
        // Non-ignorable ASCII control bytes (0x00, 0x09..=0x0D)
        b".\x00git".as_slice(),
        b".\tgit".as_slice(),
        b".\ngit".as_slice(),
        b".\x0bgit".as_slice(),
        b".\x0cgit".as_slice(),
        b".\rgit".as_slice(),
        b". git".as_slice(),
        // Invalid UTF-8
        b".g\xffit".as_slice(),
    ];
    for name in ordinary {
        assert!(
            !is_hfs_repository_alias(name),
            "expected non-alias for {name:?}"
        );
    }
}
