//! Public-API `wc::portable` unit tests relocated from `src/wc/portable.rs`.

#[cfg(unix)]
use std::ffi::OsStr;
use std::path::{Path, PathBuf};

use pqvcs_cli::wc::portable::{
    case_clashes, fold, portability_warnings, portability_warnings_for_added, windows_name_problem,
    NameFolding, Normalization, Problem,
};

fn problem(name: &str) -> Option<Problem> {
    windows_name_problem(name.as_bytes())
}

#[test]
fn name_examples() {
    assert_eq!(problem("nul.txt"), Some(Problem::ReservedName));
    assert_eq!(problem("COM¹"), Some(Problem::ReservedName));
    assert_eq!(problem("LPT0"), Some(Problem::ReservedName));
    assert_eq!(problem("aux"), Some(Problem::ReservedName));
    assert_eq!(problem("a."), Some(Problem::TrailingDotOrSpace));
    assert_eq!(problem("a "), Some(Problem::TrailingDotOrSpace));
    assert_eq!(problem("a:b"), Some(Problem::BadCharacter));
    assert_eq!(problem("a\tb"), Some(Problem::BadCharacter));
    assert_eq!(windows_name_problem(b"a\xffb"), Some(Problem::NotUtf8));
    assert_eq!(problem(&"a".repeat(255)), None);
    assert_eq!(problem(&"a".repeat(256)), Some(Problem::ComponentTooLong));
    // 128 characters of two UTF-16 units each.
    assert_eq!(problem(&"\u{1F600}".repeat(127)), None);
    assert_eq!(
        problem(&"\u{1F600}".repeat(128)),
        Some(Problem::ComponentTooLong)
    );
    for fine in [
        "README",
        "console",
        "com10",
        "COM",
        "nul_",
        "a.b",
        ".gitignore",
        "COM¹²",
    ] {
        assert_eq!(problem(fine), None, "{fine}");
    }
}

#[test]
fn fold_examples() {
    assert_eq!(fold("readme"), "README");
    assert_eq!(fold("ſ"), "S");
    // `ß` uppercases to two characters, so it stays.
    assert_eq!(fold("ß"), "ß");
}

#[test]
fn name_folding_follows_the_volume() {
    let nfc = "caf\u{e9}".as_bytes();
    let nfd = "cafe\u{301}".as_bytes();
    let nfd_upper = "CAFE\u{301}".as_bytes();
    let j_lower = "j\u{30c}".as_bytes();
    let j_upper = "J\u{30c}".as_bytes();
    let j_composed = "\u{1f0}".as_bytes();

    let none = NameFolding::default();
    assert!(!none.any());
    assert_ne!(none.key(b"README"), none.key(b"readme"));
    assert_ne!(none.key(nfc), none.key(nfd));

    // NTFS: case only, on the original spelling.
    let ntfs = NameFolding {
        case: true,
        normalization: Normalization::None,
    };
    assert_eq!(ntfs.key(b"README"), ntfs.key(b"readme"));
    assert_ne!(ntfs.key(nfc), ntfs.key(nfd));
    assert_eq!(ntfs.key(j_lower), ntfs.key(j_upper));
    assert_ne!(ntfs.key(j_composed), ntfs.key(j_upper));
    assert_eq!(ntfs.key(&[0xff, b'a']), ntfs.key(&[0xff, b'A']));

    // Normalization only (case-sensitive APFS).
    let norm = NameFolding {
        case: false,
        normalization: Normalization::Canonical,
    };
    assert_eq!(norm.key(nfc), norm.key(nfd));
    assert_ne!(norm.key(b"README"), norm.key(b"readme"));
    assert_ne!(norm.key(j_lower), norm.key(j_upper));
    assert_eq!(norm.key(j_composed), norm.key(j_lower));

    // APFS and HFS+: both.
    let apfs = NameFolding {
        case: true,
        normalization: Normalization::Canonical,
    };
    assert_eq!(apfs.key(nfc), apfs.key(nfd));
    assert_eq!(apfs.key(nfc), apfs.key(nfd_upper));
    assert_eq!(apfs.key(j_lower), apfs.key(j_upper));
    assert_eq!(apfs.key(j_composed), apfs.key(j_upper));
    assert_ne!(apfs.key(b"cafe"), apfs.key(nfc));
}

#[test]
fn hfs_folding_keeps_tn1150_exclusions_apart() {
    let hfs = NameFolding {
        case: false,
        normalization: Normalization::Hfs,
    };
    let canonical = NameFolding {
        case: false,
        normalization: Normalization::Canonical,
    };
    let compatibility = "\u{f900}".as_bytes();
    let unified = "\u{8c48}".as_bytes();
    assert_ne!(hfs.key(compatibility), hfs.key(unified));
    assert_eq!(canonical.key(compatibility), canonical.key(unified));

    // TN1150 also excludes the whole U+2000..=U+2FFF block: U+2126
    // (OHM SIGN) and U+03A9 (GREEK CAPITAL LETTER OMEGA) stay apart on HFS+.
    assert_ne!(
        hfs.key("\u{2126}".as_bytes()),
        hfs.key("\u{3a9}".as_bytes())
    );
    assert_eq!(
        canonical.key("\u{2126}".as_bytes()),
        canonical.key("\u{3a9}".as_bytes())
    );

    // Unicode 3.2 did not yet encode these Balinese decompositions, so
    // the HFS+ kernel leaves them composed even though current NFD doesn't.
    let balinese = "\u{1b06}".as_bytes();
    let balinese_decomposed = "\u{1b05}\u{1b35}".as_bytes();
    assert_ne!(hfs.key(balinese), hfs.key(balinese_decomposed));
    assert_eq!(canonical.key(balinese), canonical.key(balinese_decomposed));
}

#[test]
fn hfs_decomposition_orders_combining_marks() {
    let hfs = NameFolding {
        case: false,
        normalization: Normalization::Hfs,
    };
    let canonical = NameFolding {
        case: false,
        normalization: Normalization::Canonical,
    };
    // U+0315 has class 232 and U+0300 class 230. HFS+ ordering outside the
    // excluded ranges is the same canonical ordering as NFD.
    let reordered = "a\u{315}\u{300}".as_bytes();
    let ordered = "a\u{300}\u{315}".as_bytes();
    assert_eq!(hfs.key(reordered), hfs.key(ordered));
    assert_eq!(hfs.key(reordered), canonical.key(ordered));
    // Hangul syllables are outside TN1150's exclusions and decompose.
    assert_eq!(
        hfs.key("\u{ac01}".as_bytes()),
        hfs.key("\u{1100}\u{1161}\u{11a8}".as_bytes())
    );
}

#[test]
fn clash_examples() {
    let names: [&[u8]; 4] = [b"README", b"b", b"readme", b"Readme"];
    assert_eq!(case_clashes(&names), vec![2, 3]);
    // The first in byte order wins, whatever the input order.
    let names: [&[u8]; 2] = [b"readme", b"README"];
    assert_eq!(case_clashes(&names), vec![0]);
}

#[test]
fn warning_examples() {
    let root = Path::new("/r");
    let long = format!("{}/{}", "d".repeat(130), "f".repeat(130));
    let paths: Vec<&[u8]> = vec![
        b"README",
        b"readme",
        b"src/nul.txt",
        b"Docs/a",
        b"docs/b",
        b"ok/file",
        long.as_bytes(),
    ];
    let got = portability_warnings(root, &paths);
    let want: Vec<(&[u8], Problem)> = vec![
        (b"readme", Problem::CaseClash),
        (b"src/nul.txt", Problem::ReservedName),
        (b"docs/b", Problem::CaseClash),
        (long.as_bytes(), Problem::PathTooLong),
    ];
    assert_eq!(got, want);
    // `/r` is two units and the join separator is one, so a 257-unit
    // tree path fills the joined path exactly to the 260-unit limit.
    let at_limit = "a".repeat(100) + "/" + &"b".repeat(156);
    assert_eq!(at_limit.len(), 257);
    assert!(portability_warnings(root, &[at_limit.as_bytes()]).is_empty());
}

#[test]
fn path_length_includes_the_repository_root() {
    // The root is 201 units. Joining adds one separator unit, so tree
    // paths of 58 and 59 units land exactly at and just over the limit.
    let root = PathBuf::from(format!("/{}", "r".repeat(200)));
    let at = "a".repeat(58);
    assert!(portability_warnings(&root, &[at.as_bytes()]).is_empty());
    let over = "a".repeat(59);
    let got = portability_warnings(&root, &[over.as_bytes()]);
    assert_eq!(got, vec![(over.as_bytes(), Problem::PathTooLong)]);
}

#[test]
fn path_length_counts_utf16_units_exactly() {
    // `/r` plus the join separator is three units. These tree paths are
    // 257 units, and every component also fits the tree format's 255-byte
    // name limit. In bytes the `é` form is far longer; in Unicode scalar
    // values the astral form is far shorter. Neither mistake may change
    // the verdict.
    let root = Path::new("/r");
    let bmp = format!("{}/{}/x", "é".repeat(127), "é".repeat(127));
    assert!(portability_warnings(root, &[bmp.as_bytes()]).is_empty());
    let astral = format!("{}/{}/xxx", "\u{1F600}".repeat(63), "\u{1F600}".repeat(63));
    assert!(portability_warnings(root, &[astral.as_bytes()]).is_empty());
    let over = format!("{}/{}/xxxx", "\u{1F600}".repeat(63), "\u{1F600}".repeat(63));
    assert_eq!(
        portability_warnings(root, &[over.as_bytes()]),
        vec![(over.as_bytes(), Problem::PathTooLong)]
    );
}

#[cfg(unix)]
#[test]
fn non_utf8_root_bytes_are_not_collapsed() {
    use std::os::unix::ffi::OsStrExt as _;

    // `/`, 198 ASCII bytes and two bytes of an incomplete UTF-8 sequence
    // are 201 units by the lossless rule above. The join separator and a
    // 58-unit tree path fill the joined path exactly to the limit.
    let mut root_bytes = b"/".to_vec();
    root_bytes.extend_from_slice("r".repeat(198).as_bytes());
    root_bytes.extend_from_slice(b"\xe2\x82");
    let root = Path::new(OsStr::from_bytes(&root_bytes));
    let at = "a".repeat(58);
    assert!(portability_warnings(root, &[at.as_bytes()]).is_empty());
    let over = "a".repeat(59);
    let got = portability_warnings(root, &[over.as_bytes()]);
    assert_eq!(got, vec![(over.as_bytes(), Problem::PathTooLong)]);
}

#[test]
fn reserved_name_ascii_case_variants() {
    for reserved in [
        "con",
        "Con",
        "CON",
        "prn",
        "PrN.log",
        "aux",
        "AuX.tar.gz",
        "nul",
        "NuL.txt",
        "com0",
        "CoM9.bin",
        "com\u{b9}",
        "cOm\u{b2}.txt",
        "COM\u{b3}",
        "lpt0",
        "LpT5",
        "lpt\u{b9}",
        "Lpt\u{b2}.doc",
        "LPT\u{b3}",
    ] {
        assert_eq!(problem(reserved), Some(Problem::ReservedName), "{reserved}");
    }
    for fine in [
        "com",
        "lpt",
        "com10",
        "lpt10",
        "coma",
        "lpt_",
        "com\u{b9}1",
        "éé",
        "éa",
        "nul_",
        "acon",
        "",
    ] {
        assert_eq!(problem(fine), None, "{fine}");
    }
}

#[test]
fn path_length_handles_trailing_separators_empty_root_and_edge_paths() {
    // Root `/` already ends in a separator, so joining adds no extra unit:
    // 1 + 259 = 260 (ok), 1 + 260 = 261 (too long).
    let slash = Path::new("/");
    let at_259 = format!("{}/{}", "a".repeat(129), "b".repeat(129));
    let at_260 = format!("{}/{}", "a".repeat(130), "b".repeat(129));
    assert!(portability_warnings(slash, &[at_259.as_bytes()]).is_empty());
    assert_eq!(
        portability_warnings(slash, &[at_260.as_bytes()]),
        vec![(at_260.as_bytes(), Problem::PathTooLong)]
    );

    // Trailing separator on `/r/` should match `/r` (3 base units).
    let trailing = Path::new("/r/");
    let at_257 = format!("{}/{}", "a".repeat(100), "b".repeat(156));
    let at_258 = format!("{}/{}", "a".repeat(100), "b".repeat(157));
    assert!(portability_warnings(trailing, &[at_257.as_bytes()]).is_empty());
    assert_eq!(
        portability_warnings(trailing, &[at_258.as_bytes()]),
        vec![(at_258.as_bytes(), Problem::PathTooLong)]
    );

    // Empty root has 0 base units: 260 ok, 261 too long.
    let empty_root = Path::new("");
    let at_261 = format!("{}/{}", "a".repeat(130), "b".repeat(130));
    assert!(portability_warnings(empty_root, &[at_260.as_bytes()]).is_empty());
    assert_eq!(
        portability_warnings(empty_root, &[at_261.as_bytes()]),
        vec![(at_261.as_bytes(), Problem::PathTooLong)]
    );

    // Empty path and leading-slash path fall back to `path_too_long`.
    let long_root = PathBuf::from(format!("/{}", "r".repeat(260)));
    assert_eq!(
        portability_warnings(&long_root, &[b""]),
        vec![(b"".as_slice(), Problem::PathTooLong)]
    );
    assert!(portability_warnings(&long_root, &[b"/short"]).is_empty());
}

#[test]
fn precedence_across_shared_directories() {
    let root = PathBuf::from(format!("/{}", "r".repeat(240)));
    let long_clashing_child = format!("docs/{}", "f".repeat(30));
    let paths: Vec<&[u8]> = vec![
        b"Docs/ok",
        // Parent `docs` loses a case clash, but child `nul` has a
        // `windows_name_problem` which takes precedence over `CaseClash`.
        b"docs/nul",
        // Parent `docs` loses a case clash and total path exceeds 260;
        // `CaseClash` takes precedence over `PathTooLong`.
        long_clashing_child.as_bytes(),
        // Shared bad ancestor `con` (ReservedName) takes precedence over
        // child `a.` (TrailingDotOrSpace) because components are checked
        // from root to leaf.
        b"con/a.",
        b"con/ok",
    ];
    let got = portability_warnings(&root, &paths);
    assert_eq!(
        got,
        vec![
            (b"docs/nul".as_slice(), Problem::ReservedName),
            (long_clashing_child.as_bytes(), Problem::CaseClash),
            (b"con/a.".as_slice(), Problem::ReservedName),
            (b"con/ok".as_slice(), Problem::ReservedName),
        ]
    );
}

#[test]
fn portability_warnings_for_added_handles_ancestors_and_sub_slash_siblings() {
    use pqvcs_cli_core::wc::state::{Entry, FlatEntries};
    use pqvcs_kernel::hash::{HashAlgorithm, ObjectId};
    use pqvcs_kernel::history::EntryKind;
    use std::collections::BTreeMap;

    let dummy = Entry {
        kind: EntryKind::File,
        target: ObjectId::of_encoded(HashAlgorithm::Sha384, b""),
    };
    let root = PathBuf::from(format!("/{}", "r".repeat(240)));
    let long_clashing_child = format!("docs/{}", "f".repeat(30));

    let mut old: BTreeMap<Vec<u8>, ()> = BTreeMap::new();
    let mut flat_old = FlatEntries::new();
    for p in [
        b"Docs/existing".as_slice(),
        b"a-1/file.txt".as_slice(),
        b"a.txt".as_slice(),
        b"a/deep/one.txt".as_slice(),
        b"a/deep/two.txt".as_slice(),
        b"unrelated/NUL".as_slice(),
    ] {
        old.insert(p.to_vec(), ());
        flat_old.insert(p, dummy.clone());
    }

    // No newly added paths -> no warnings (existing `unrelated/NUL` is ignored).
    assert!(portability_warnings_for_added(&root, &[], &flat_old).is_empty());

    let mut new = old.clone();
    let mut flat_new = flat_old;
    // Add a sibling that clashes with `a-1` (byte `-` < `/`), a sibling under
    // losing directory `docs` with a Windows name error, a long path under
    // losing directory `docs`, and a clean path under `a`.
    for p in [
        b"A-1/new.txt".as_slice(),
        b"a-1/another.txt".as_slice(),
        b"a/new_ok.txt".as_slice(),
        b"docs/nul".as_slice(),
        long_clashing_child.as_bytes(),
    ] {
        new.insert(p.to_vec(), ());
        flat_new.insert(p, dummy.clone());
    }

    let all_paths: Vec<&[u8]> = new.keys().map(Vec::as_slice).collect();
    let added: Vec<&[u8]> = new
        .keys()
        .filter(|k| !old.contains_key(*k))
        .map(Vec::as_slice)
        .collect();
    let expected: Vec<(&[u8], Problem)> = portability_warnings(&root, &all_paths)
        .into_iter()
        .filter(|(p, _)| !old.contains_key(*p))
        .collect();
    let got = portability_warnings_for_added(&root, &added, &flat_new);
    assert_eq!(got, expected);
    // `A-1` wins in byte order over `a-1`, so `a-1/another.txt` loses with CaseClash;
    // `docs/nul` gets ReservedName (beats CaseClash); `docs/fff...` gets CaseClash (beats PathTooLong).
    assert_eq!(
        got,
        vec![
            (b"a-1/another.txt".as_slice(), Problem::CaseClash),
            (long_clashing_child.as_bytes(), Problem::CaseClash),
            (b"docs/nul".as_slice(), Problem::ReservedName),
        ]
    );
}

#[test]
#[ignore = "manual scaling microbenchmark: run with -- --ignored --nocapture"]
fn portability_warnings_for_added_10k_microbench() {
    use pqvcs_cli_core::wc::state::{Entry, FlatEntries};
    use pqvcs_kernel::hash::{HashAlgorithm, ObjectId};
    use pqvcs_kernel::history::EntryKind;
    use std::collections::BTreeMap;
    use std::hint::black_box;
    use std::time::Instant;

    let dummy = Entry {
        kind: EntryKind::File,
        target: ObjectId::of_encoded(HashAlgorithm::Sha384, b""),
    };
    let root = Path::new("/repo");
    let mut old: BTreeMap<Vec<u8>, ()> = BTreeMap::new();
    let mut flat_new = FlatEntries::new();
    for dir in 0..100u32 {
        for file in 0..100u32 {
            let p = format!("dir_{dir:03}/file_{file:03}.rs").into_bytes();
            flat_new.insert(p.as_slice(), dummy.clone());
            old.insert(p, ());
        }
    }
    let mut new = old.clone();
    new.insert(b"dir_042/new_file.rs".to_vec(), ());
    flat_new.insert(b"dir_042/new_file.rs".as_slice(), dummy);
    let added = [b"dir_042/new_file.rs".as_slice()];

    let iters = 200u32;

    let t_full = Instant::now();
    for _ in 0..iters {
        let all: Vec<&[u8]> = new.keys().map(Vec::as_slice).collect();
        let res: Vec<_> = portability_warnings(root, &all)
            .into_iter()
            .filter(|(p, _)| !old.contains_key(*p))
            .collect();
        black_box(res);
    }
    let full_us = t_full.elapsed().as_secs_f64() * 1e6 / f64::from(iters);

    let t_inc = Instant::now();
    for _ in 0..iters {
        let res = portability_warnings_for_added(root, &added, &flat_new);
        black_box(res);
    }
    let inc_us = t_inc.elapsed().as_secs_f64() * 1e6 / f64::from(iters);

    eprintln!(
        "10k-tree 1-added-file microbench ({iters} iters): full={full_us:.1} us, incremental={inc_us:.1} us, speedup={:.1}x",
        full_us / inc_us
    );
    assert!(
        inc_us < full_us,
        "expected incremental ({inc_us:.1} us) to beat full scan ({full_us:.1} us)"
    );
}
