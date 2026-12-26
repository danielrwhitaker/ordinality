//! Property 9: Portability rules match the reference predicate.
//!
//! Requirements 10.1, 10.2, 10.9.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use pqvcs_cli::wc::portable::{
    case_clashes, fold, portability_warnings, portability_warnings_for_added, windows_name_problem,
    Problem,
};
use proptest::prelude::*;

use pqvcs_cli_test_support::reference::windows_names::{
    clash_losers, warning, windows_problem, Why,
};

fn why(p: Problem) -> Why {
    match p {
        Problem::CaseClash => Why::CaseClash,
        Problem::ReservedName => Why::ReservedName,
        Problem::BadCharacter => Why::BadCharacter,
        Problem::TrailingDotOrSpace => Why::TrailingDotOrSpace,
        Problem::NotUtf8 => Why::NotUtf8,
        Problem::ComponentTooLong => Why::ComponentTooLong,
        Problem::PathTooLong => Why::PathTooLong,
        Problem::ShortNameAlias => panic!("needs the disk; never returned by the pure rules"),
    }
}

/// Pieces that build interesting names: letters in both cases, characters
/// whose uppercase is one, two or no other character, Windows' special
/// characters, device names, and bytes that are not UTF-8.
const PIECES: &[&[u8]] = &[
    b"a",
    b"B",
    b"c",
    b"README",
    b"readme",
    b"Readme",
    b".",
    b".",
    b" ",
    b":",
    b"\"",
    b"*",
    b"|",
    b"\x07",
    b"\x1f",
    b"nul",
    b"NUL",
    b"Con",
    b"prn",
    b"AUX",
    b"com",
    b"LPT",
    b"1",
    b"0",
    b"9",
    b"10",
    "¹".as_bytes(),
    "²".as_bytes(),
    "³".as_bytes(),
    "é".as_bytes(),
    "É".as_bytes(),
    "ſ".as_bytes(),
    "ß".as_bytes(),
    "ı".as_bytes(),
    "i".as_bytes(),
    "\u{212a}".as_bytes(),
    "k".as_bytes(),
    "\u{1F600}".as_bytes(),
    b"\xff",
    b"\xc3",
    b".txt",
    b"x",
];

fn piece() -> impl Strategy<Value = &'static [u8]> {
    prop::sample::select(PIECES.to_vec())
}

/// A name near the 255-unit limit, plain or made of two-unit characters.
fn long_name() -> impl Strategy<Value = Vec<u8>> {
    (
        any::<bool>(),
        250usize..=260,
        prop::bool::weighted(1.0 / 3.0),
    )
        .prop_map(|(ascii, units, extra)| {
            let unit: &[u8] = if ascii { b"a" } else { "\u{1F600}".as_bytes() };
            let width = if ascii { 1 } else { 2 };
            let mut n = unit.repeat(units / width);
            if extra {
                n.push(b'b');
            }
            n
        })
}

fn name() -> impl Strategy<Value = Vec<u8>> {
    prop_oneof![
        1 => long_name(),
        9 => prop::collection::vec(piece(), 0..5).prop_map(|pieces| {
            let mut n = Vec::new();
            for piece in pieces {
                n.extend_from_slice(piece);
            }
            n
        }),
    ]
}

fn portable_config() -> ProptestConfig {
    ProptestConfig::with_cases(pqvcs_cli_test_support::cases(256))
}

proptest! {
    #![proptest_config(portable_config())]

    // Feature: m2-local-daily-driver, Property 9: Portability rules match the reference predicate
    #[test]
    fn windows_name_problem_matches_the_reference(names in prop::collection::vec(name(), 40)) {
        for n in names {
            prop_assert_eq!(
                windows_name_problem(&n).map(why),
                windows_problem(&n),
                "name {:?}",
                n
            );
        }
    }
}

#[test]
fn windows_name_examples() {
    let cases: &[(&str, Option<Why>)] = &[
        ("nul.txt", Some(Why::ReservedName)),
        ("COM¹", Some(Why::ReservedName)),
        ("LPT0", Some(Why::ReservedName)),
        ("aux", Some(Why::ReservedName)),
        ("a.", Some(Why::TrailingDotOrSpace)),
        ("a ", Some(Why::TrailingDotOrSpace)),
        ("a:b", Some(Why::BadCharacter)),
        ("README", None),
        ("com10", None),
    ];
    for (n, want) in cases {
        assert_eq!(windows_problem(n.as_bytes()), *want, "{n}");
        assert_eq!(windows_name_problem(n.as_bytes()).map(why), *want, "{n}");
    }
    let long = "a".repeat(256);
    assert_eq!(
        windows_name_problem(long.as_bytes()).map(why),
        Some(Why::ComponentTooLong)
    );
    assert_eq!(
        windows_problem(long.as_bytes()),
        Some(Why::ComponentTooLong)
    );
}

proptest! {
    #![proptest_config(portable_config())]

    // Feature: m2-local-daily-driver, Property 9: Portability rules match the reference predicate
    #[test]
    fn case_clashes_keep_the_first_of_each_group(names in prop::collection::vec(name(), 0..11)) {
        let refs: Vec<&[u8]> = names.iter().map(Vec::as_slice).collect();
        let got = case_clashes(&refs);
        prop_assert_eq!(got.clone(), clash_losers(&refs), "names {:?}", names);
        // Written out: whatever is not a loser is the first, in byte order,
        // of its group, and no two survivors fold to the same name.
        let survivors: Vec<&[u8]> = (0..refs.len())
            .filter(|i| !got.contains(i))
            .map(|i| refs[i])
            .collect();
        for (i, a) in survivors.iter().enumerate() {
            for b in &survivors[i + 1..] {
                if let (Ok(x), Ok(y)) = (std::str::from_utf8(a), std::str::from_utf8(b)) {
                    prop_assert_ne!(fold(x), fold(y));
                }
            }
        }
    }
}

#[test]
fn case_clash_examples() {
    let names: [&[u8]; 3] = [b"README", b"readme", b"other"];
    assert_eq!(case_clashes(&names), vec![1]);
    let names: [&[u8]; 2] = [b"readme", b"README"];
    assert_eq!(case_clashes(&names), vec![0]);
}

const POOL: &[&str] = &[
    "a", "A", "b", "docs", "Docs", "DOCS", "readme", "README", "nul", "Nul.txt", "ok.c", "OK.C",
    "x.", "é", "É", "ſ", "S", "ß", "a:b", "com¹",
];

fn path() -> impl Strategy<Value = Vec<u8>> {
    prop::collection::vec(prop::sample::select(POOL.to_vec()), 1..5)
        .prop_map(|parts| parts.join("/").into_bytes())
}

fn long_path() -> impl Strategy<Value = Vec<u8>> {
    let long = vec![
        "d".repeat(129),
        "D".repeat(129),
        "f".repeat(130),
        "e".repeat(131),
    ];
    (
        prop::sample::select(long.clone()),
        prop::sample::select(long),
    )
        .prop_map(|(first, second)| format!("{first}/{second}").into_bytes())
}

fn root() -> impl Strategy<Value = PathBuf> {
    prop_oneof![
        2 => (0usize..=40).prop_map(|len| PathBuf::from(format!("/{}", "r".repeat(len)))),
        2 => (180usize..=240).prop_map(|len| PathBuf::from(format!("/{}", "r".repeat(len)))),
        1 => (80usize..=120).prop_map(|len| PathBuf::from(format!("/{}", "\u{1F600}".repeat(len)))),
    ]
}

/// One portability input: a repository root, one to eight ordinary paths, and
/// half the time one to three paths around the 260-unit joined-path limit.
fn warning_case() -> impl Strategy<Value = (PathBuf, Vec<Vec<u8>>)> {
    (
        root(),
        prop::collection::vec(path(), 1..9),
        prop::bool::weighted(0.5),
        prop::collection::vec(long_path(), 1..4),
    )
        .prop_map(|(root, mut paths, add_long, long_paths)| {
            if add_long {
                paths.extend(long_paths);
            }
            (root, paths)
        })
}

proptest! {
    #![proptest_config(portable_config())]

    // Feature: m2-local-daily-driver, Property 9: Portability rules match the reference predicate
    #[test]
    fn portability_warnings_match_the_reference(case in warning_case()) {
        let (root, paths) = case;
        let want: Vec<(Vec<u8>, Why)> = paths
            .iter()
            .filter_map(|p| warning(&root, p, &paths).map(|w| (p.clone(), w)))
            .collect();
        let path_refs: Vec<&[u8]> = paths.iter().map(Vec::as_slice).collect();
        let got: Vec<(Vec<u8>, Why)> = portability_warnings(&root, &path_refs)
            .into_iter()
            .map(|(p, problem)| (p.to_vec(), why(problem)))
            .collect();
        prop_assert_eq!(got, want, "root {:?}, paths {:?}", root, paths);
    }
}

#[test]
fn path_length_boundary() {
    // `/r` is two units and the join separator is one, so the tree path is
    // three units shorter than the joined-path total being tested.
    let root = Path::new("/r");
    let at = |total: usize| {
        let tree_len = total - 3;
        format!("{}/{}", "a".repeat(100), "b".repeat(tree_len - 101)).into_bytes()
    };
    let ok = at(260);
    assert!(portability_warnings(root, &[ok.as_slice()]).is_empty());
    let over = at(261);
    let got = portability_warnings(root, &[over.as_slice()]);
    assert_eq!(got.len(), 1);
    assert_eq!(got[0].1, Problem::PathTooLong);
}

const INCREMENTAL_POOL: &[&str] = &[
    "a", "A", "a-1", "A-1", "a.txt", "A.txt", "b", "docs", "Docs", "DOCS", "readme", "README",
    "nul", "Nul.txt", "ok.c", "OK.C", "x.", "é", "É", "ſ", "S", "ß", "a:b", "com¹", "sub", "SUB",
];

fn incremental_path() -> impl Strategy<Value = Vec<u8>> {
    prop::collection::vec(prop::sample::select(INCREMENTAL_POOL.to_vec()), 1..6)
        .prop_map(|parts| parts.join("/").into_bytes())
}

type TreeMap = BTreeMap<Vec<u8>, ()>;

fn incremental_case() -> impl Strategy<Value = (PathBuf, TreeMap, TreeMap)> {
    (
        root(),
        prop::collection::vec(incremental_path(), 0..24),
        prop::collection::vec(incremental_path(), 0..12),
        prop::bool::weighted(0.4),
        prop::collection::vec(long_path(), 1..4),
    )
        .prop_map(|(root, old_paths, added_paths, add_long, long_paths)| {
            let old: BTreeMap<Vec<u8>, ()> = old_paths.into_iter().map(|p| (p, ())).collect();
            let mut new = old.clone();
            // Exercise deletions alongside additions by removing every 5th old entry.
            let to_remove: Vec<Vec<u8>> = old.keys().step_by(5).cloned().collect();
            for p in to_remove {
                new.remove(&p);
            }
            for p in added_paths {
                new.insert(p, ());
            }
            if add_long {
                for p in long_paths {
                    new.insert(p, ());
                }
            }
            (root, old, new)
        })
}

proptest! {
    #![proptest_config(portable_config())]

    #[test]
    fn portability_warnings_for_added_matches_full_scan_filtered(case in incremental_case()) {
        use pqvcs_cli_core::wc::state::{Entry, FlatEntries};
        use pqvcs_kernel::hash::{HashAlgorithm, ObjectId};
        use pqvcs_kernel::history::EntryKind;

        let (root, old, new) = case;
        let all_paths: Vec<&[u8]> = new.keys().map(Vec::as_slice).collect();
        let want: Vec<(&[u8], Problem)> = portability_warnings(&root, &all_paths)
            .into_iter()
            .filter(|(p, _)| !old.contains_key(*p))
            .collect();
        let dummy = Entry {
            kind: EntryKind::File,
            target: ObjectId::of_encoded(HashAlgorithm::Sha384, b""),
        };
        let mut flat_new = FlatEntries::new();
        let mut added: Vec<&[u8]> = Vec::new();
        for key in new.keys() {
            flat_new.insert(key.as_slice(), dummy.clone());
            if !old.contains_key(key) {
                added.push(key.as_slice());
            }
        }
        let got = portability_warnings_for_added(&root, &added, &flat_new);
        prop_assert_eq!(got, want, "root {:?}, old {:?}, new {:?}", root, old.keys().collect::<Vec<_>>(), new.keys().collect::<Vec<_>>());
    }
}
