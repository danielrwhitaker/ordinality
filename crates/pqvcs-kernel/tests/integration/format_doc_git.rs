//! Checks every worked example and known-answer table row in `docs/m3/format.md`
//! against the kernel's M3 Git bridge golden vectors in
//! `crates/pqvcs-kernel/vectors/git/`, byte for byte.
//!
//! A fenced block opened with ```` ```hex <vector file> <tcId> <field> ````
//! lists hex bytes with optional `;` comments. Removing comments and joining
//! hex tokens across spaces and lines must equal `<field>` in `<vector file>`
//! case `<tcId>`. The Section 3 known-answer table checks `format`, `type`,
//! `body` (`(empty)` for zero bytes), and `id` against `object-ids.txt`.

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

use pqvcs_kernel_test_support::vector_file::{self, Case};

const OBJECT_IDS_FILE: &str = "object-ids.txt";
const KNOWN_ANSWER_HEADER: &str = "| Case (`tcId`) | `format` | `type` | `body` | `id` |";

fn repo_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../..")
}

fn load_git_vectors() -> BTreeMap<String, Vec<Case>> {
    let dir = repo_root().join("crates/pqvcs-kernel/vectors/git");
    let mut files = BTreeMap::new();
    for entry in std::fs::read_dir(&dir).unwrap_or_else(|e| panic!("{}: {e}", dir.display())) {
        let entry = entry.unwrap_or_else(|e| panic!("{}: {e}", dir.display()));
        let name = entry.file_name().into_string().unwrap();
        if !name.ends_with(".txt") {
            continue;
        }
        let path = entry.path();
        let text =
            std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("{}: {e}", path.display()));
        files.insert(name, vector_file::parse(&text));
    }
    assert!(
        !files.is_empty(),
        "no vector files found in {}",
        dir.display()
    );
    files
}

fn lookup_case<'a>(
    vectors: &'a BTreeMap<String, Vec<Case>>,
    file: &str,
    tc_id: &str,
) -> Result<&'a Case, String> {
    let cases = vectors
        .get(file)
        .ok_or_else(|| format!("unknown vector file `{file}` referenced by `{tc_id}`"))?;
    cases
        .iter()
        .find(|case| case.id == tc_id)
        .ok_or_else(|| format!("{file}: unknown tcId `{tc_id}`"))
}

fn lookup_field<'a>(
    case: &'a Case,
    file: &str,
    tc_id: &str,
    field: &str,
) -> Result<&'a [u8], String> {
    let mut matches = case.fields().iter().filter(|(k, _)| k == field);
    let (_, value) = matches
        .next()
        .ok_or_else(|| format!("{file} {tc_id}: missing field `{field}`"))?;
    if matches.next().is_some() {
        return Err(format!(
            "{file} {tc_id}: field `{field}` appears multiple times"
        ));
    }
    Ok(value.as_slice())
}

fn decode_table_cell(cell: &str, tc_id: &str, field: &str) -> Result<Vec<u8>, String> {
    let trimmed = cell.trim();
    if trimmed == "(empty)" {
        return Ok(Vec::new());
    }
    let hex_str = trimmed
        .strip_prefix('`')
        .and_then(|s| s.strip_suffix('`'))
        .ok_or_else(|| {
            format!("{OBJECT_IDS_FILE} {tc_id} {field}: expected backticked hex or `(empty)`, got `{trimmed}`")
        })?;
    hex::decode(hex_str)
        .map_err(|e| format!("{OBJECT_IDS_FILE} {tc_id} {field}: invalid hex `{hex_str}`: {e}"))
}

fn verify_m3_format_doc(doc: &str, vectors: &BTreeMap<String, Vec<Case>>) -> Result<(), String> {
    let mut seen_cases: BTreeSet<(String, String)> = BTreeSet::new();
    let mut hex_blocks = 0usize;
    let mut table_rows = 0usize;
    let mut found_known_answer_table = false;

    let mut lines = doc.lines().peekable();
    while let Some(line) = lines.next() {
        if line.trim() == KNOWN_ANSWER_HEADER {
            found_known_answer_table = true;
            // Skip Markdown table separator row.
            let separator = lines
                .next()
                .ok_or_else(|| "Section 3 known-answer table missing separator row".to_owned())?;
            if !separator.trim().starts_with('|') {
                return Err(format!(
                    "Section 3 known-answer table expected separator row, got `{separator}`"
                ));
            }
            while let Some(&row) = lines.peek() {
                let trimmed = row.trim();
                if !trimmed.starts_with('|') {
                    break;
                }
                lines.next();
                let cells: Vec<&str> = trimmed
                    .trim_matches('|')
                    .split('|')
                    .map(str::trim)
                    .collect();
                if cells.len() != 5 {
                    return Err(format!(
                        "Section 3 known-answer table expected 5 columns, got {}: `{trimmed}`",
                        cells.len()
                    ));
                }
                let tc_id = cells[0]
                    .strip_prefix('`')
                    .and_then(|s| s.strip_suffix('`'))
                    .ok_or_else(|| {
                        format!(
                            "Section 3 known-answer table expected backticked tcId, got `{}`",
                            cells[0]
                        )
                    })?;
                let case = lookup_case(vectors, OBJECT_IDS_FILE, tc_id)?;
                for (field, cell) in [
                    ("format", cells[1]),
                    ("type", cells[2]),
                    ("body", cells[3]),
                    ("id", cells[4]),
                ] {
                    let expected = lookup_field(case, OBJECT_IDS_FILE, tc_id, field)?;
                    let actual = decode_table_cell(cell, tc_id, field)?;
                    if actual != expected {
                        return Err(format!(
                            "{OBJECT_IDS_FILE} {tc_id} {field}: table value differs from vector (doc={}, vector={})",
                            hex::encode(&actual),
                            hex::encode(expected)
                        ));
                    }
                }
                seen_cases.insert((OBJECT_IDS_FILE.to_owned(), tc_id.to_owned()));
                table_rows += 1;
            }
            continue;
        }

        let Some(info) = line.strip_prefix("```") else {
            continue;
        };
        let body: Vec<&str> = lines.by_ref().take_while(|l| *l != "```").collect();
        let words: Vec<&str> = info.split_whitespace().collect();
        let (file, tc_id, field) = match words.as_slice() {
            ["hex", file, tc_id, field] => (*file, *tc_id, *field),
            ["hex", ..] => {
                return Err(format!(
                    "malformed hex fence header `{line}`: expected ```hex <file> <tcId> <field>"
                ));
            }
            _ => continue,
        };

        let case = lookup_case(vectors, file, tc_id)?;
        let expected = lookup_field(case, file, tc_id, field)?;

        let mut actual = Vec::new();
        for l in &body {
            let items = l.split_once(';').map_or(*l, |(items, _)| items);
            for item in items.split_whitespace() {
                let decoded = hex::decode(item)
                    .map_err(|e| format!("{file} {tc_id} {field}: invalid hex `{item}`: {e}"))?;
                actual.extend(decoded);
            }
        }
        if actual != expected {
            return Err(format!(
                "{file} {tc_id} {field}: worked example differs from vector (doc={} bytes, vector={} bytes)",
                actual.len(),
                expected.len()
            ));
        }

        seen_cases.insert((file.to_owned(), tc_id.to_owned()));
        hex_blocks += 1;
    }

    if !found_known_answer_table || table_rows == 0 {
        return Err(
            "Section 3 known-answer table not found or empty in docs/m3/format.md".to_owned(),
        );
    }
    if hex_blocks == 0 {
        return Err("no ```hex <file> <tcId> <field> blocks found in docs/m3/format.md".to_owned());
    }

    let all_cases: BTreeSet<(String, String)> = vectors
        .iter()
        .flat_map(|(file, cases)| cases.iter().map(move |c| (file.clone(), c.id.clone())))
        .collect();

    if seen_cases != all_cases {
        let missing: Vec<String> = all_cases
            .difference(&seen_cases)
            .map(|(file, tc_id)| format!("{file}:{tc_id}"))
            .collect();
        let extra: Vec<String> = seen_cases
            .difference(&all_cases)
            .map(|(file, tc_id)| format!("{file}:{tc_id}"))
            .collect();
        return Err(format!(
            "docs/m3/format.md vector coverage mismatch (missing: [{}], unexpected: [{}])",
            missing.join(", "),
            extra.join(", ")
        ));
    }

    Ok(())
}

#[test]
fn m3_format_doc_matches_git_vectors() {
    let doc_path = repo_root().join("docs/m3/format.md");
    let doc = std::fs::read_to_string(&doc_path)
        .unwrap_or_else(|e| panic!("{}: {e}", doc_path.display()));
    let vectors = load_git_vectors();

    let total_cases: usize = vectors.values().map(Vec::len).sum();
    assert_eq!(vectors.len(), 6, "expected 6 Git vector files");
    assert_eq!(total_cases, 27, "expected 27 Git vector cases");

    verify_m3_format_doc(&doc, &vectors).unwrap_or_else(|err| panic!("{err}"));
}

#[test]
fn m3_format_doc_detects_modified_hex_byte() {
    let doc_path = repo_root().join("docs/m3/format.md");
    let doc = std::fs::read_to_string(&doc_path)
        .unwrap_or_else(|e| panic!("{}: {e}", doc_path.display()));
    let vectors = load_git_vectors();

    let needle = "4f6c57b3c3afb1acbc7748f970e975d0a778fad8df747bb901512bf24a9202885737c847a4b2cbe8a7bcd8470ea5f905";
    let mutated = doc.replacen(
        needle,
        "4f6c57b3c3afb1acbc7748f970e975d0a778fad8df747bb901512bf24a9202885737c847a4b2cbe8a7bcd8470ea5f904",
        1,
    );
    assert_ne!(doc, mutated, "mutation must change the document");

    let err = verify_m3_format_doc(&mutated, &vectors).unwrap_err();
    assert!(
        err.contains("commit-records.txt")
            && err.contains("sha1-exported-empty")
            && err.contains("sha384"),
        "expected diagnostic naming file, tcId, and field, got: {err}"
    );
}

#[test]
fn m3_format_doc_detects_uncovered_vector_case() {
    let doc_path = repo_root().join("docs/m3/format.md");
    let doc = std::fs::read_to_string(&doc_path)
        .unwrap_or_else(|e| panic!("{}: {e}", doc_path.display()));
    let mut vectors = load_git_vectors();

    let synthetic =
        vector_file::parse("tcId = synthetic-uncovered-case\nformat = 0000000000000001\n");
    vectors.get_mut("links.txt").unwrap().extend(synthetic);

    let err = verify_m3_format_doc(&doc, &vectors).unwrap_err();
    assert!(
        err.contains("links.txt:synthetic-uncovered-case"),
        "expected diagnostic naming uncovered file and tcId, got: {err}"
    );
}
