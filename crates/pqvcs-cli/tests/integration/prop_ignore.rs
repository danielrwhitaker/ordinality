//! Property 8: Ignore matching matches the reference matcher.
//!
//! Requirements 8.5. (That a path the Working_Copy_Change's Tree has is never
//! skipped belongs to the scan, which asks these rules only about paths the
//! Tree lacks.)

use std::sync::atomic::{AtomicUsize, Ordering};

use pqvcs_cli::wc::ignore::IgnoreRules;
use proptest::prelude::*;

use pqvcs_cli_test_support::reference::ignore::{ignored, RefFile};

/// Whole segments, from plain names to every kind of glob.
const SEGMENTS: &[&str] = &[
    "a", "b", "c", "ab", "*", "**", "**", "?", "[ab]", "[!a]", "[^b]", "[a-b]", "[]a]", "[a-]",
    "[\\]]", "*.o", "a*", "*b", "a?", "?b", "a*b", "a**b", "***", "keep.o", "\\#x", "\\*", "\\?",
    "x\\ y", "é", "?\u{a9}",
];
/// Segments that can only end a pattern, because they end in a `\` or never close.
const LAST_ONLY: &[&str] = &["[ab", "a\\", "[a-"];
/// Names for paths and directories.
const NAMES: &[&str] = &[
    "a", "b", "c", "ab", "a.o", "b.o", "keep.o", "#x", "x y", "é", "*", "?", "[", "a b", "ac", "b ",
];
const DIRS: &[&[u8]] = &[b"", b"", b"a", b"b", b"a/b", b"a/c", b"ab"];

fn line() -> impl Strategy<Value = Vec<u8>> {
    let generated = (
        prop::bool::weighted(0.25),
        prop::bool::weighted(0.25),
        prop::collection::vec(prop::sample::select(SEGMENTS.to_vec()), 1..4),
        prop::bool::weighted(1.0 / 12.0),
        prop::sample::select(LAST_ONLY.to_vec()),
        prop::bool::weighted(0.25),
        prop::bool::weighted(1.0 / 6.0),
        prop::sample::select(vec!["  ", " ", "\\ ", "\\  "]),
    )
        .prop_map(
            |(
                negated,
                anchored,
                mut segments,
                use_last_only,
                last_only,
                trailing_dir,
                trailing_space,
                space,
            )| {
                let mut s = String::new();
                if negated {
                    s.push('!');
                }
                if anchored {
                    s.push('/');
                }
                if use_last_only && let Some(last) = segments.last_mut() {
                    *last = last_only;
                }
                s.push_str(&segments.join("/"));
                if !s.ends_with('\\') && trailing_dir {
                    s.push('/');
                }
                if trailing_space {
                    s.push_str(space);
                }
                s.into_bytes()
            },
        );
    prop_oneof![
        1 => Just(b"".to_vec()),
        1 => Just(b"# a comment".to_vec()),
        1 => Just(b"\\#name".to_vec()),
        1 => Just(b"\\!b".to_vec()),
        1 => Just(b"doc/ ".to_vec()),
        1 => Just(b"a\\  ".to_vec()),
        8 => generated,
    ]
}

fn ref_file() -> impl Strategy<Value = RefFile> {
    (
        prop::sample::select(DIRS.to_vec()),
        prop::collection::vec(line(), 1..7),
    )
        .prop_map(|(dir, lines)| RefFile {
            dir: dir.to_vec(),
            lines,
        })
}

fn check_path(dirs: Vec<Vec<u8>>) -> impl Strategy<Value = (Vec<u8>, bool)> {
    (
        prop::bool::weighted(2.0 / 3.0),
        prop::sample::select(dirs),
        prop::collection::vec(prop::sample::select(NAMES.to_vec()), 1..4),
        prop::bool::weighted(1.0 / 3.0),
    )
        .prop_map(|(use_dir, dir, names, is_dir)| {
            let mut p = Vec::new();
            if use_dir {
                p.extend_from_slice(&dir);
            }
            for name in names {
                if !p.is_empty() {
                    p.push(b'/');
                }
                p.extend_from_slice(name.as_bytes());
            }
            (p, is_dir)
        })
}

/// One generated repository: 1 to 4 ignore files, then the same 30 path
/// checks as before in each of the 128 proptest cases.
fn ignore_case() -> impl Strategy<Value = (Vec<RefFile>, Vec<(Vec<u8>, bool)>)> {
    prop::collection::vec(ref_file(), 1..5).prop_flat_map(|files| {
        let dirs = files.iter().map(|f| f.dir.clone()).collect::<Vec<_>>();
        (Just(files), prop::collection::vec(check_path(dirs), 30))
    })
}

fn ignore_config() -> ProptestConfig {
    ProptestConfig::with_cases(pqvcs_cli_test_support::cases(128))
}

// Feature: m2-local-daily-driver, Property 8: Ignore matching matches the reference matcher
#[test]
fn ignore_matches_the_reference() {
    let ignored_count = AtomicUsize::new(0);
    let kept_count = AtomicUsize::new(0);
    let config = ignore_config();
    let cases = config.cases;
    let mut runner = prop::test_runner::TestRunner::new(config);
    runner
        .run(&ignore_case(), |case| {
            let (files, checks) = case;
            let mut rules = IgnoreRules::new();
            for f in &files {
                rules.add_file(&f.dir, &f.lines.join(&b'\n'));
            }
            for (p, is_dir) in checks {
                let want = ignored(&files, &p, is_dir);
                let parent_ignored = p
                    .iter()
                    .enumerate()
                    .filter(|&(_, &b)| b == b'/')
                    .any(|(i, _)| ignored(&files, &p[..i], true));
                if !parent_ignored {
                    prop_assert_eq!(
                        rules.is_ignored_entry(&p, is_dir),
                        want,
                        "is_ignored_entry mismatch: path {:?} (dir: {:?}), files {:?}",
                        String::from_utf8_lossy(&p),
                        is_dir,
                        files
                    );

                    // Verify walk-stack cursor matches the reference evaluator
                    // when ancestor `.gitignore` scopes are pushed shallow-to-deep
                    // and popped on exit.
                    let mut scoped = IgnoreRules::new();
                    for f in &files {
                        if f.dir.is_empty() {
                            scoped.add_file(b"", &f.lines.join(&b'\n'));
                        }
                    }
                    let mut pushed = 0usize;
                    for (i, &b) in p.iter().enumerate() {
                        if b == b'/' {
                            let ancestor = &p[..i];
                            for f in &files {
                                if f.dir.as_slice() == ancestor
                                    && scoped.push_scope(ancestor, &f.lines.join(&b'\n'))
                                {
                                    pushed += 1;
                                }
                            }
                        }
                    }
                    let basename = match p.iter().rposition(|&b| b == b'/') {
                        Some(idx) => &p[idx + 1..],
                        None => p.as_slice(),
                    };
                    prop_assert_eq!(
                        scoped.is_ignored_in_scope(&p, is_dir),
                        want,
                        "is_ignored_in_scope mismatch: path {:?} (dir: {:?}), files {:?}",
                        String::from_utf8_lossy(&p),
                        is_dir,
                        files
                    );
                    prop_assert_eq!(
                        scoped.is_ignored_in_scope_with_basename(&p, basename, is_dir),
                        want,
                        "is_ignored_in_scope_with_basename mismatch: path {:?} (dir: {:?}), files {:?}",
                        String::from_utf8_lossy(&p),
                        is_dir,
                        files
                    );
                    for _ in 0..pushed {
                        scoped.pop_scope();
                    }
                }
                if want {
                    ignored_count.fetch_add(1, Ordering::Relaxed);
                } else {
                    kept_count.fetch_add(1, Ordering::Relaxed);
                }
                prop_assert_eq!(
                    rules.is_ignored(&p, is_dir),
                    want,
                    "path {:?} (dir: {:?}), files {:?}",
                    String::from_utf8_lossy(&p),
                    is_dir,
                    files
                );
            }
            Ok(())
        })
        .unwrap();
    // The generator must reach both answers often.
    let ignored_count = ignored_count.into_inner();
    let kept_count = kept_count.into_inner();
    if cases >= 8 {
        let min_count = (cases as usize * 250) / 128;
        assert!(
            ignored_count > min_count && kept_count > min_count,
            "{ignored_count} / {kept_count} (min > {min_count} for {cases} cases)"
        );
    }
}

/// The examples of gitignore(5) from the task, run through both matchers.
#[test]
fn examples_agree_with_the_reference() {
    /// A path, whether it is a directory, and whether it is ignored.
    type Check = (&'static str, bool, bool);
    let lines: &[(&str, &[Check])] = &[
        (
            "*.o",
            &[
                ("a.o", false, true),
                ("x/y.o", false, true),
                ("a.c", false, false),
            ],
        ),
        (
            "/build",
            &[("build", false, true), ("src/build", false, false)],
        ),
        (
            "doc/",
            &[
                ("doc", true, true),
                ("doc", false, false),
                ("a/doc/x", false, true),
            ],
        ),
        (
            "**/logs",
            &[("logs", true, true), ("a/b/logs", false, true)],
        ),
        (
            "a/**/b",
            &[
                ("a/b", false, true),
                ("a/x/y/b", false, true),
                ("b", false, false),
            ],
        ),
        ("\\#name", &[("#name", false, true)]),
        (
            "trail   ",
            &[("trail", false, true), ("trail ", false, false)],
        ),
        (
            "trail\\ ",
            &[("trail ", false, true), ("trail", false, false)],
        ),
    ];
    for (pattern, checks) in lines {
        let files = [RefFile {
            dir: Vec::new(),
            lines: vec![pattern.as_bytes().to_vec()],
        }];
        let mut rules = IgnoreRules::new();
        rules.add_file(b"", pattern.as_bytes());
        for (p, is_dir, want) in *checks {
            assert_eq!(
                ignored(&files, p.as_bytes(), *is_dir),
                *want,
                "reference: {pattern} {p}"
            );
            assert_eq!(
                rules.is_ignored(p.as_bytes(), *is_dir),
                *want,
                "{pattern} {p}"
            );
        }
    }
    // `!keep.o` re-includes, but not below an excluded directory.
    let files = [RefFile {
        dir: Vec::new(),
        lines: vec![b"*.o".to_vec(), b"!keep.o".to_vec()],
    }];
    let mut rules = IgnoreRules::new();
    rules.add_file(b"", b"*.o\n!keep.o");
    for (p, want) in [("keep.o", false), ("a/keep.o", false), ("b.o", true)] {
        assert_eq!(ignored(&files, p.as_bytes(), false), want);
        assert_eq!(rules.is_ignored(p.as_bytes(), false), want);
    }
}

/// Deterministic benchmark for working-copy ignore matching on large trees.
///
/// Run with:
/// `cargo test --release -p pqvcs-cli --test integration bench_ignore_large_trees -- --ignored --nocapture`
#[test]
#[ignore = "benchmark"]
fn bench_ignore_large_trees() {
    use std::hint::black_box;
    use std::time::Instant;

    const ROOT_GITIGNORE: &str = "\
# Build outputs
target/
/build/
/dist/
out/**
*.o
*.a
*.so
*.dylib
*.dll
*.exe
*.pdb
*.rlib
*.rmeta
*.d
*.pyc
*.pyo
*.class
*.log
*.tmp
*.swp
*.swo
*.bak
*~
.DS_Store
Thumbs.db
node_modules/
__pycache__/
.venv/
.idea/
.vscode/
coverage/
*.lcov
*.profraw
*.profdata
docs/**/generated
**/cache
src/generated/*.rs
temp-*
*.min.js
*.min.css
*.map
!keep.o
!important.log
";

    const NESTED_GITIGNORE: &str = "\
*.gen.rs
local_tmp/
/bench_out/
!keep.gen.rs
";

    // Build 50,000 realistic paths across 30 packages, depth 3..=6.
    let mut paths: Vec<(Vec<u8>, bool)> = Vec::with_capacity(50_000);
    let subdirs = [
        "src",
        "src/wc",
        "src/ops",
        "src/crypto",
        "tests/unit",
        "benches/hot",
    ];
    let exts = [
        "rs", "toml", "md", "json", "txt", "o", "log", "tmp", "gen.rs",
    ];
    for pkg in 0..30usize {
        let pkg_dir = format!("crates/pkg-{pkg:02}");
        for (si, sub) in subdirs.iter().enumerate() {
            for f in 0..278usize {
                let ext = exts[(pkg + si + f) % exts.len()];
                let p = if f % 40 == 0 {
                    format!("{pkg_dir}/{sub}/keep.{ext}")
                } else {
                    format!("{pkg_dir}/{sub}/mod_{f:03}.{ext}")
                };
                paths.push((p.into_bytes(), false));
                if paths.len() >= 50_000 {
                    break;
                }
            }
            if paths.len() >= 50_000 {
                break;
            }
        }
        if paths.len() >= 50_000 {
            break;
        }
    }

    // Build 20,000 deep paths (depth 10).
    let mut deep_paths: Vec<(Vec<u8>, bool)> = Vec::with_capacity(20_000);
    for i in 0..20_000usize {
        let ext = exts[i % exts.len()];
        let p = format!("a/b/c/d/e/f/g/h/dir_{:02}/file_{:04}.{ext}", i % 50, i);
        deep_paths.push((p.into_bytes(), false));
    }

    let run_bench =
        |name: &str, rules: &IgnoreRules, entries: &[(Vec<u8>, bool)], entry_only: bool| {
            let check = |p: &[u8], is_dir: bool| {
                if entry_only {
                    rules.is_ignored_entry(p, is_dir)
                } else {
                    rules.is_ignored(p, is_dir)
                }
            };
            // Warmup
            let mut hits = 0usize;
            for (p, is_dir) in entries.iter().take(1_000) {
                if check(p, *is_dir) {
                    hits += 1;
                }
            }
            black_box(hits);

            let iters = 5usize;
            let mut best_ns = u128::MAX;
            let mut total_hits = 0usize;
            for _ in 0..iters {
                let start = Instant::now();
                let mut h = 0usize;
                for (p, is_dir) in entries {
                    if check(black_box(p), *is_dir) {
                        h += 1;
                    }
                }
                let elapsed = start.elapsed().as_nanos();
                best_ns = best_ns.min(elapsed);
                total_hits = h;
            }
            let ms = best_ns as f64 / 1_000_000.0;
            let ns_per_path = best_ns as f64 / entries.len() as f64;
            println!(
                "{name}: {ms:.2} ms ({ns_per_path:.1} ns/path, {} paths, {total_hits} ignored)",
                entries.len()
            );
        };

    // Scenario A: root .gitignore only, 50k paths
    let mut root_only = IgnoreRules::new();
    root_only.add_file(b"", ROOT_GITIGNORE.as_bytes());
    run_bench("A_root_only_is_ignored", &root_only, &paths, false);
    run_bench("A_root_only_is_ignored_entry", &root_only, &paths, true);

    // Scenario B: root + 30 nested .gitignore files, 50k paths
    let mut nested = root_only.clone();
    for pkg in 0..30usize {
        let dir = format!("crates/pkg-{pkg:02}");
        nested.add_file(dir.as_bytes(), NESTED_GITIGNORE.as_bytes());
    }
    run_bench("B_nested30_is_ignored", &nested, &paths, false);
    run_bench("B_nested30_is_ignored_entry", &nested, &paths, true);

    // Scenario C: depth-10 paths, root .gitignore only, 20k paths
    run_bench("C_deep10_is_ignored", &root_only, &deep_paths, false);
    run_bench("C_deep10_is_ignored_entry", &root_only, &deep_paths, true);
}
