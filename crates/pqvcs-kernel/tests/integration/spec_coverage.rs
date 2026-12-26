//! Open format specification coverage checks for `DomainTag::ALL`.
//!
//! Ensures every tag in [`DomainTag::ALL`] is listed in
//! `docs/format-spec/01-encoding.md` and every signed record tag links to a
//! relative specification document whose target section heading exists.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};

use pqvcs_kernel::encoding::DomainTag;

/// Parsed row from the domain tag table in `docs/format-spec/01-encoding.md`.
#[derive(Debug, Clone)]
struct TagTableRow {
    hex: String,
    used_for: String,
}

fn repo_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .expect("crates/ directory")
        .parent()
        .expect("repository root")
        .to_path_buf()
}

fn collect_rs_files(dir: &Path, out: &mut Vec<PathBuf>) {
    for entry in fs::read_dir(dir).unwrap() {
        let path = entry.unwrap().path();
        if path.is_dir() {
            collect_rs_files(&path, out);
        } else if path.extension().and_then(|e| e.to_str()) == Some("rs") {
            out.push(path);
        }
    }
}

/// Maps `DomainTag` constant names (e.g. `AGENT_CHANGE_WARRANT`) to their tag
/// strings (e.g. `pqvcs/agent-change-warrant/v1`) from `encoding.rs`.
fn parse_domain_tag_consts(encoding_rs: &str) -> BTreeMap<String, String> {
    let mut map = BTreeMap::new();
    for line in encoding_rs.lines().map(str::trim) {
        let Some(rest) = line.strip_prefix("pub const ") else {
            continue;
        };
        let Some((ident, rhs)) = rest.split_once(": Self = Self(\"") else {
            continue;
        };
        let Some((tag_name, _)) = rhs.split_once("\");") else {
            continue;
        };
        map.insert(ident.trim().to_string(), tag_name.to_string());
    }
    map
}

/// Discovers every `DomainTag` used in an `impl Signable for ...` block under
/// `crates/pqvcs-kernel-primitives/src/` and `crates/pqvcs-kernel/src/`.
fn discover_signed_record_tags(kernel_src: &Path) -> BTreeSet<String> {
    let primitives_src = kernel_src
        .parent()
        .and_then(Path::parent)
        .expect("crates/pqvcs-kernel/src has crate and crates/ parents")
        .join("pqvcs-kernel-primitives/src");
    let encoding_rs = fs::read_to_string(primitives_src.join("encoding.rs")).unwrap();
    let const_map = parse_domain_tag_consts(&encoding_rs);
    assert!(
        const_map.len() >= DomainTag::ALL.len(),
        "failed to parse DomainTag constants from encoding.rs"
    );

    let mut rs_files = Vec::new();
    collect_rs_files(&primitives_src, &mut rs_files);
    collect_rs_files(kernel_src, &mut rs_files);

    let mut signed_tags = BTreeSet::new();
    for path in rs_files {
        let content = fs::read_to_string(&path).unwrap();
        let lines: Vec<&str> = content.lines().collect();
        for (idx, line) in lines.iter().enumerate() {
            if !line.trim().starts_with("impl Signable for ") {
                continue;
            }
            let mut found = false;
            for body_line in lines.iter().skip(idx + 1).take(10) {
                let trimmed = body_line.trim();
                if let Some(rest) = trimmed.strip_prefix("const TAG: DomainTag = DomainTag::")
                    && let Some((ident, _)) = rest.split_once(';')
                {
                    let tag_name = const_map.get(ident.trim()).unwrap_or_else(|| {
                        panic!(
                            "Signable impl in {} references unknown DomainTag::{ident}",
                            path.display()
                        )
                    });
                    signed_tags.insert(tag_name.clone());
                    found = true;
                    break;
                }
            }
            assert!(
                found,
                "could not find `const TAG: DomainTag = DomainTag::...;` in Signable impl in {}:{}",
                path.display(),
                idx + 1
            );
        }
    }
    signed_tags
}

/// Parses the `| \`tag\` | \`hex\` | used for |` table from `01-encoding.md`.
fn parse_encoding_tag_table(markdown: &str) -> BTreeMap<String, TagTableRow> {
    let mut rows = BTreeMap::new();
    for line in markdown.lines().map(str::trim) {
        if !line.starts_with("| `pqvcs/") {
            continue;
        }
        let cols: Vec<&str> = line.split('|').map(str::trim).collect();
        // Leading and trailing pipes give empty first/last elements.
        if cols.len() < 5 {
            continue;
        }
        let tag = cols[1].trim_matches('`').to_string();
        let hex = cols[2].trim_matches('`').to_string();
        let used_for = cols[3].to_string();
        let prev = rows.insert(tag.clone(), TagTableRow { hex, used_for });
        assert!(prev.is_none(), "duplicate tag `{tag}` in 01-encoding.md");
    }
    rows
}

/// Extracts the first relative Markdown link target `[...](target)` from `cell`.
fn extract_relative_md_link(cell: &str) -> Option<&str> {
    let mut rest = cell;
    while let Some(open) = rest.find("](") {
        let after = &rest[open + 2..];
        let close = after.find(')')?;
        let target = after[..close].trim();
        if !target.starts_with("http://") && !target.starts_with("https://") && !target.is_empty() {
            return Some(target);
        }
        rest = &after[close + 1..];
    }
    None
}

/// Computes the GitHub-flavored Markdown anchor slug for a heading line.
fn heading_slug(heading_text: &str) -> String {
    let mut slug = String::new();
    for ch in heading_text.trim().chars() {
        let lower = ch.to_ascii_lowercase();
        if lower.is_ascii_alphanumeric() || lower == '_' || lower == '-' {
            slug.push(lower);
        } else if lower == ' ' {
            slug.push('-');
        }
    }
    slug
}

/// Extracts `(raw_heading_text, slug)` for every Markdown heading outside code fences.
fn parse_markdown_headings(markdown: &str) -> Vec<(String, String)> {
    let mut headings = Vec::new();
    let mut in_fence = false;
    for line in markdown.lines() {
        let trimmed = line.trim_start();
        if trimmed.starts_with("```") {
            in_fence = !in_fence;
            continue;
        }
        if in_fence || !trimmed.starts_with('#') {
            continue;
        }
        let hashes = trimmed.bytes().take_while(|&b| b == b'#').count();
        if (1..=6).contains(&hashes) {
            let rest = &trimmed[hashes..];
            if let Some(title) = rest.strip_prefix(' ') {
                let title = title.trim().to_string();
                let slug = heading_slug(&title);
                headings.push((title, slug));
            }
        }
    }
    headings
}

/// Validates that every tag in `all_tags` appears in `encoding_md` with its
/// exact hex encoding, and that every tag in `signed_tags` has a relative spec
/// link whose target file and section heading exist under `spec_dir`.
fn verify_signed_tag_spec_coverage(
    all_tags: &[&str],
    signed_tags: &BTreeSet<String>,
    encoding_md: &str,
    spec_dir: &Path,
) -> Result<(), Vec<String>> {
    let table = parse_encoding_tag_table(encoding_md);
    let mut errors = Vec::new();

    for &tag in all_tags {
        let Some(row) = table.get(tag) else {
            errors.push(format!(
                "DomainTag `{tag}` is missing from docs/format-spec/01-encoding.md"
            ));
            continue;
        };

        let mut expected_bytes = tag.as_bytes().to_vec();
        expected_bytes.push(0);
        let expected_hex = hex::encode(expected_bytes);
        if row.hex != expected_hex {
            errors.push(format!(
                "DomainTag `{tag}` has hex `{}` in 01-encoding.md, expected `{expected_hex}`",
                row.hex
            ));
        }

        if !signed_tags.contains(tag) {
            continue;
        }

        let Some(link_target) = extract_relative_md_link(&row.used_for) else {
            errors.push(format!(
                "signed record tag `{tag}` in 01-encoding.md has no relative spec link (found: `{}`)",
                row.used_for
            ));
            continue;
        };

        let (rel_path, fragment) = match link_target.split_once('#') {
            Some((path, frag)) => (path, Some(frag)),
            None => (link_target, None),
        };
        let target_file = spec_dir.join(rel_path);
        let Ok(target_md) = fs::read_to_string(&target_file) else {
            errors.push(format!(
                "signed record tag `{tag}` links to missing spec file `{}`",
                target_file.display()
            ));
            continue;
        };

        let headings = parse_markdown_headings(&target_md);
        match fragment {
            Some(anchor) => {
                if !headings.iter().any(|(_, slug)| slug == anchor) {
                    errors.push(format!(
                        "signed record tag `{tag}` links to `{link_target}`, but heading `#{anchor}` does not exist in `{}`",
                        target_file.display()
                    ));
                }
            }
            None => {
                if !headings.iter().any(|(title, _)| title.contains(tag)) {
                    errors.push(format!(
                        "signed record tag `{tag}` links to `{link_target}` without a `#heading` anchor and no heading in `{}` names `{tag}`",
                        target_file.display()
                    ));
                }
            }
        }
    }

    if errors.is_empty() {
        Ok(())
    } else {
        Err(errors)
    }
}

#[test]
fn all_signed_domain_tags_have_format_spec_links_and_headings() {
    let root = repo_root();
    let kernel_src = root.join("crates/pqvcs-kernel/src");
    let spec_dir = root.join("docs/format-spec");
    let encoding_md = fs::read_to_string(spec_dir.join("01-encoding.md")).unwrap();

    let all_tags: Vec<&str> = DomainTag::ALL.iter().map(DomainTag::name).collect();
    let signed_tags = discover_signed_record_tags(&kernel_src);
    assert!(
        signed_tags.contains(DomainTag::AGENT_CHANGE_WARRANT.name()),
        "expected AgentChangeWarrant in discovered signed tags"
    );
    assert!(
        signed_tags.contains(DomainTag::HOSTED_POLICY_RELEASE.name()),
        "expected HostedPolicyRelease in discovered signed tags"
    );
    assert!(
        signed_tags.contains(DomainTag::HOSTED_POLICY_DECISION.name()),
        "expected HostedPolicyDecision in discovered signed tags"
    );

    if let Err(errors) =
        verify_signed_tag_spec_coverage(&all_tags, &signed_tags, &encoding_md, &spec_dir)
    {
        panic!(
            "format spec coverage check failed for DomainTag::ALL:\n- {}",
            errors.join("\n- ")
        );
    }
}

#[test]
fn spec_coverage_rejects_missing_link_and_missing_heading() {
    let spec_dir = repo_root().join("docs/format-spec");
    let tag = "pqvcs/example-signed/v1";
    let mut raw = tag.as_bytes().to_vec();
    raw.push(0);
    let hex_tag = hex::encode(raw);
    let signed = BTreeSet::from([tag.to_string()]);

    // Missing relative spec link (e.g. only a Rust source path).
    let no_link_md = format!(
        "| `{tag}` | `{hex_tag}` | Example signed payload (`crates/pqvcs-kernel/src/record/example.rs`) |\n"
    );
    let err = verify_signed_tag_spec_coverage(&[tag], &signed, &no_link_md, &spec_dir).unwrap_err();
    assert!(
        err.iter().any(|msg| msg.contains("no relative spec link")),
        "expected missing-link error, got: {err:?}"
    );

    // Link pointing to a nonexistent heading in 04-signed-records.md.
    let bad_heading_md = format!(
        "| `{tag}` | `{hex_tag}` | [Example](04-signed-records.md#499-nonexistent-section) |\n"
    );
    let err =
        verify_signed_tag_spec_coverage(&[tag], &signed, &bad_heading_md, &spec_dir).unwrap_err();
    assert!(
        err.iter()
            .any(|msg| msg.contains("#499-nonexistent-section") && msg.contains("does not exist")),
        "expected missing-heading error, got: {err:?}"
    );

    // Missing tag row entirely.
    let err = verify_signed_tag_spec_coverage(&[tag], &signed, "", &spec_dir).unwrap_err();
    assert!(
        err.iter().any(|msg| msg.contains("missing from")),
        "expected missing-tag error, got: {err:?}"
    );
}
