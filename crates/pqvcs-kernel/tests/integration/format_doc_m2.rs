//! Checks every worked example, history vector file coverage, M2 domain tag,
//! and `ConflictOrigin` code in `docs/m2/format.md` against the kernel and its
//! golden vectors (`crates/pqvcs-kernel/vectors/history/`).
//!
//! A block opened with ```` ```hex <vector file> <tcId> <field> ```` lists hex
//! bytes or `{key}` / `{key[n]}` references to that case, optionally followed
//! by `;` and a comment. Joined, the items must equal `<field>` (or `<field>[n]`)
//! byte for byte, or, when the opening line ends with `contains`, appear as a
//! contiguous slice inside it. A block opened with
//! ```` ```text <vector file> <tcId> <field> ```` holds the field's ASCII bytes.

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

use pqvcs_kernel::encoding::DomainTag;
use pqvcs_kernel::history::ConflictOrigin;

use pqvcs_kernel_test_support::vector_file::{parse, Case};

fn repo_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../..")
}

fn load_cases(file: &str) -> Vec<Case> {
    let path = repo_root()
        .join("crates/pqvcs-kernel/vectors/history")
        .join(file);
    let text = std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("{}: {e}", path.display()));
    parse(&text)
}

/// Resolves `name` or `name[n]` against `case`.
fn resolve_field<'a>(file: &str, case: &'a Case, spec: &str) -> &'a [u8] {
    if let Some((name, rest)) = spec.split_once('[') {
        let idx_str = rest
            .strip_suffix(']')
            .unwrap_or_else(|| panic!("{file} {}: malformed indexed field {spec}", case.id));
        let idx: usize = idx_str
            .parse()
            .unwrap_or_else(|e| panic!("{file} {}: bad index in {spec}: {e}", case.id));
        let all = case.all(name);
        all.get(idx).unwrap_or_else(|| {
            panic!(
                "{file} {}: field {name}[{idx}] out of range (len {})",
                case.id,
                all.len()
            )
        })
    } else {
        case.one(spec)
    }
}

fn section<'a>(doc: &'a str, heading_prefix: &str, next_heading_prefix: &str) -> &'a str {
    let start = doc
        .find(heading_prefix)
        .unwrap_or_else(|| panic!("docs/m2/format.md missing section `{heading_prefix}`"));
    let tail = &doc[start..];
    let end = tail
        .find(next_heading_prefix)
        .unwrap_or_else(|| panic!("docs/m2/format.md missing section `{next_heading_prefix}`"));
    &tail[..end]
}

#[test]
fn every_m2_worked_example_matches_its_vector() {
    let doc = std::fs::read_to_string(repo_root().join("docs/m2/format.md")).unwrap();
    let mut lines = doc.lines();
    let mut seen_files = BTreeSet::new();
    let mut blocks = 0usize;

    while let Some(line) = lines.next() {
        let Some(info) = line.strip_prefix("```") else {
            continue;
        };
        let words: Vec<&str> = info.split_whitespace().collect();
        let (kind, file, tc_id, field, contains) = match words.as_slice() {
            [kind @ ("hex" | "text"), file, tc_id, field] => (*kind, *file, *tc_id, *field, false),
            ["hex", file, tc_id, field, "contains"] => ("hex", *file, *tc_id, *field, true),
            ["hex", ..] => {
                panic!("docs/m2/format.md has malformed hex block header: ```{info}");
            }
            _ => {
                if !info.is_empty() {
                    for l in lines.by_ref() {
                        if l == "```" {
                            break;
                        }
                    }
                }
                continue;
            }
        };

        let cases = load_cases(file);
        let case = cases
            .iter()
            .find(|c| c.id == tc_id)
            .unwrap_or_else(|| panic!("{file} has no tcId `{tc_id}`"));
        let expected = resolve_field(file, case, field);
        let body: Vec<&str> = lines.by_ref().take_while(|l| *l != "```").collect();

        let actual: Vec<u8> = if kind == "text" {
            assert_eq!(
                body.len(),
                1,
                "{file} {tc_id} {field}: expected one line of text"
            );
            body[0].as_bytes().to_vec()
        } else {
            let mut bytes = Vec::new();
            for l in &body {
                let items = l.split_once(';').map_or(*l, |(items, _)| items);
                for item in items.split_whitespace() {
                    match item.strip_prefix('{').and_then(|i| i.strip_suffix('}')) {
                        Some(reference) => {
                            bytes.extend_from_slice(resolve_field(file, case, reference));
                        }
                        None => {
                            bytes.extend(hex::decode(item).unwrap_or_else(|e| {
                                panic!("{file} {tc_id} {field}: invalid hex `{item}`: {e}")
                            }));
                        }
                    }
                }
            }
            bytes
        };

        if contains {
            assert!(
                !actual.is_empty()
                    && expected
                        .windows(actual.len())
                        .any(|w| w == actual.as_slice()),
                "{file} {tc_id} {field}: worked example bytes not found in vector field"
            );
        } else {
            assert_eq!(
                hex::encode(&actual),
                hex::encode(expected),
                "{file} {tc_id} {field}: worked example differs from vector"
            );
        }

        seen_files.insert(file.to_owned());
        blocks += 1;
    }

    assert!(blocks >= 25, "only {blocks} checked M2 worked examples");

    // Every file in crates/pqvcs-kernel/vectors/history/ must appear in at least one worked example.
    let all_files: BTreeSet<String> =
        std::fs::read_dir(repo_root().join("crates/pqvcs-kernel/vectors/history"))
            .unwrap()
            .map(|e| e.unwrap().file_name().into_string().unwrap())
            .filter(|n| n.ends_with(".txt"))
            .collect();
    assert_eq!(
        seen_files, all_files,
        "docs/m2/format.md must cover every .txt file in crates/pqvcs-kernel/vectors/history/"
    );
}

#[test]
fn every_m2_domain_tag_is_documented() {
    let doc = std::fs::read_to_string(repo_root().join("docs/m2/format.md")).unwrap();
    let sec2 = section(&doc, "## 2. Domain tags", "## 3. ");

    // Explicit M2 domain tags plus any future version under an M2 tag family.
    let m2_prefixes = [
        "pqvcs/tree/",
        "pqvcs/change/",
        "pqvcs/view/",
        "pqvcs/conflict/",
        "pqvcs/storedrecord/",
        "pqvcs/publickey/",
        "pqvcs/wcstate/",
    ];
    let mut m2_tags: BTreeSet<&'static str> = [
        DomainTag::TREE.name(),
        DomainTag::CHANGE.name(),
        DomainTag::VIEW.name(),
        DomainTag::VIEW_V2.name(),
        DomainTag::CONFLICT.name(),
        DomainTag::CONFLICT_V2.name(),
        DomainTag::STORED_RECORD.name(),
        DomainTag::PUBLIC_KEY.name(),
        DomainTag::WC_STATE.name(),
    ]
    .into_iter()
    .collect();

    for tag in DomainTag::ALL {
        let name = tag.name();
        if m2_prefixes.iter().any(|p| name.starts_with(p)) {
            m2_tags.insert(name);
        }
    }

    for tag in m2_tags {
        let row_marker = format!("| `{tag}` |");
        assert!(
            sec2.contains(&row_marker),
            "docs/m2/format.md Section 2 domain tag table is missing `{tag}`"
        );
    }
}

#[test]
fn every_conflict_origin_code_is_documented() {
    let doc = std::fs::read_to_string(repo_root().join("docs/m2/format.md")).unwrap();
    let sec7 = section(&doc, "## 7. Conflict", "## 8. ");

    let mut checked = 0usize;
    for code in 0..=255u64 {
        let Some(origin) = ConflictOrigin::from_code(code) else {
            continue;
        };
        // Exhaustive match so adding a new ConflictOrigin variant fails to compile
        // until it is documented in docs/m2/format.md and checked here.
        let (variant_name, keyword) = match origin {
            ConflictOrigin::UndoRun => ("UndoRun", "undo"),
            ConflictOrigin::Merge => ("Merge", "merge"),
            ConflictOrigin::Rebase => ("Rebase", "rebase"),
        };
        let code_row = format!("| {code} | `{variant_name}` |");
        assert!(
            sec7.contains(&code_row),
            "docs/m2/format.md Section 7 ConflictOrigin table is missing `{code_row}`"
        );
        assert!(
            sec7.to_ascii_lowercase().contains(keyword),
            "docs/m2/format.md Section 7 is missing description `{keyword}` for ConflictOrigin::{origin:?}"
        );
        checked += 1;
    }
    assert!(
        checked >= 3,
        "expected at least 3 ConflictOrigin codes, found {checked}"
    );
}
