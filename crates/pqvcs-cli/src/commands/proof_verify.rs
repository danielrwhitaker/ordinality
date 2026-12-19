//! Offline proof verification command.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io::Read;
use std::path::{Path, PathBuf};

use clap::Args;
use pqvcs_server_core::change_proof::{
    evaluate_at_with_objects, missing_dependencies, sha384, IncompleteProof, MissingDependency,
    ProofVerdict, RefusalCode,
};
use pqvcs_server_core::offline_bundle::{
    read_change_proof_bundle, OfflineBundleBudget, SliceBundleBytes,
};

use super::RunContext;
use crate::error::CliError;
use crate::json::Json;

/// Arguments for the proof verifier.
#[derive(Debug, Args)]
pub struct ProofVerifyArgs {
    /// Canonical .ocp proof bundle.
    pub path: PathBuf,
    /// Optional read-only repository path.
    #[arg(long = "repo")]
    pub repo: Option<PathBuf>,
    /// Explicit read-only content-addressed object root.
    #[arg(long = "object-root", value_name = "PATH")]
    pub object_roots: Vec<PathBuf>,
    /// Logical evaluation time for warrant predicates.
    #[arg(long)]
    pub evaluation_time: Option<u64>,
    /// Emit the stable JSON result projection.
    #[arg(long)]
    pub json: bool,
}

const CONTRACT: &str = "pqvcs/read-only-verifier-contract/v1";
const RESULT_SCHEMA: &str = "pqvcs/proof-verify-result/v1";
const REFUSAL_SCHEMA: &str = "pqvcs/proof-refusal/v1";
const INCOMPLETE_SCHEMA: &str = "pqvcs/proof-incomplete/v1";

fn budget_json() -> Json {
    Json::Object(vec![
        ("max_bytes", Json::Number(268_435_456)),
        ("max_framed_items", Json::Number(65_536)),
        ("max_paths", Json::Number(4_096)),
        ("max_objects", Json::Number(4_096)),
        ("max_path_bytes", Json::Number(4_096)),
        ("max_path_segment_bytes", Json::Number(255)),
        ("max_nesting", Json::Number(32)),
        ("max_proof_path_nodes", Json::Number(64)),
        ("max_proof_work", Json::Number(65_536)),
    ])
}

fn input_json() -> Json {
    Json::Object(vec![
        ("format", Json::text("pqvcs/change-proof/v1")),
        ("canonical", Json::Bool(true)),
        (
            "digest_basis",
            Json::text("pqvcs/change-proof/envelope-transport-digest/v1"),
        ),
    ])
}

fn evidence(status: &str) -> Json {
    Json::Object(vec![("status", Json::text(status))])
}

fn evidence_map(statuses: [&str; 8]) -> Json {
    Json::Object(vec![
        ("repository", evidence(statuses[0])),
        ("proposal", evidence(statuses[1])),
        ("policy", evidence(statuses[2])),
        ("warrant", evidence(statuses[3])),
        ("authorization", evidence(statuses[4])),
        ("integration", evidence(statuses[5])),
        ("durability", evidence(statuses[6])),
        ("publication", evidence(statuses[7])),
    ])
}

fn hex(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len().saturating_mul(2));
    for byte in bytes {
        out.push_str(&format!("{byte:02x}"));
    }
    out
}

fn digest(bytes: &[u8; 48]) -> Json {
    Json::text(format!("sha384:{}", hex(bytes)))
}

fn missing_json(missing: &BTreeSet<MissingDependency>) -> Json {
    Json::Array(
        missing
            .iter()
            .map(|item| match item {
                MissingDependency::Object { field, object_id } => Json::Object(vec![
                    ("category", Json::text("object")),
                    ("field", Json::text(*field)),
                    ("object_id", Json::text(hex(object_id))),
                ]),
                MissingDependency::CapsuleSection(section) => Json::Object(vec![
                    ("category", Json::text("capsule-section")),
                    ("section", Json::Number(*section)),
                ]),
                other => Json::Object(vec![("category", Json::text(other.category()))]),
            })
            .collect(),
    )
}

fn incomplete_output(incomplete: &IncompleteProof, evaluation_time: Option<u64>) -> String {
    Json::Object(vec![
        ("schema", Json::text(INCOMPLETE_SCHEMA)),
        ("contract", Json::text(CONTRACT)),
        ("accepted", Json::Bool(false)),
        ("status", Json::text("incomplete")),
        ("code", Json::text("ERR_PCC_MISSING_OBJECT")),
        ("field", Json::text("proof.evidence")),
        ("path", Json::Null),
        ("next_action", Json::text("supply-evidence-object")),
        ("evidence", evidence_map(["not_checked"; 8])),
        ("missing_dependencies", missing_json(&incomplete.missing)),
        ("resource_budget", budget_json()),
        (
            "evaluation_time",
            evaluation_time.map_or(Json::Null, Json::Number),
        ),
        ("input", input_json()),
        ("offset", Json::Null),
    ])
    .render()
        + "\n"
}

fn refusal_output(
    refusal: &pqvcs_server_core::change_proof::PccRefusal,
    evaluation_time: Option<u64>,
) -> String {
    let mut statuses = ["not_checked"; 8];
    let category = if refusal.field.starts_with("repository.") {
        0
    } else if refusal.field.starts_with("proposal.") {
        1
    } else if refusal.field.starts_with("policy.") {
        2
    } else if refusal.field.starts_with("warrant.") {
        3
    } else if refusal.field.starts_with("authorization.") {
        4
    } else if refusal.field.starts_with("integration.") {
        5
    } else if refusal.field.starts_with("durability.") {
        6
    } else if refusal.field.starts_with("publication.") {
        7
    } else {
        0
    };
    for status in statuses.iter_mut().take(category) {
        *status = "verified";
    }
    if let Some(status) = statuses.get_mut(category) {
        *status = "refused";
    }
    Json::Object(vec![
        ("schema", Json::text(REFUSAL_SCHEMA)),
        ("contract", Json::text(CONTRACT)),
        ("accepted", Json::Bool(false)),
        ("status", Json::text("refused")),
        ("code", Json::text(refusal.code_str())),
        ("field", Json::text(refusal.field)),
        (
            "path",
            refusal
                .path
                .as_ref()
                .map_or(Json::Null, |path| Json::text(String::from_utf8_lossy(path))),
        ),
        ("next_action", Json::text(refusal.next_action())),
        ("evidence", evidence_map(statuses)),
        ("missing_dependencies", Json::Array(Vec::new())),
        ("resource_budget", budget_json()),
        (
            "evaluation_time",
            evaluation_time.map_or(Json::Null, Json::Number),
        ),
        ("input", input_json()),
        (
            "offset",
            refusal
                .offset
                .map_or(Json::Null, |offset| Json::Number(offset as u64)),
        ),
    ])
    .render()
        + "\n"
}

fn accepted_output(
    digests: &pqvcs_server_core::change_proof::ProofDigests,
    evaluation_time: Option<u64>,
) -> String {
    Json::Object(vec![
        ("schema", Json::text(RESULT_SCHEMA)),
        ("contract", Json::text(CONTRACT)),
        ("accepted", Json::Bool(true)),
        ("status", Json::text("accepted")),
        ("code", Json::text("OK")),
        ("proof_digest", digest(&digests.change_proof_envelope)),
        ("capsule_digest", digest(&digests.capsule)),
        ("evidence", evidence_map(["verified"; 8])),
        (
            "verifier_status",
            Json::Object(vec![
                ("integrity", Json::text("verified")),
                ("authorization", Json::text("verified")),
                ("witness_quorum", Json::text("not_required")),
            ]),
        ),
        ("missing_dependencies", Json::Array(Vec::new())),
        ("resource_budget", budget_json()),
        (
            "evaluation_time",
            evaluation_time.map_or(Json::Null, Json::Number),
        ),
        ("input", input_json()),
    ])
    .render()
        + "\n"
}

fn validate_read_only(path: &Path) -> Result<(), CliError> {
    let metadata = fs::metadata(path).map_err(|source| CliError::Io {
        path: path.to_path_buf(),
        source,
    })?;
    if !metadata.is_dir() {
        return Err(CliError::Io {
            path: path.to_path_buf(),
            source: std::io::Error::from(std::io::ErrorKind::InvalidInput),
        });
    }
    let _ = fs::read_dir(path).map_err(|source| CliError::Io {
        path: path.to_path_buf(),
        source,
    })?;
    Ok(())
}

const MAX_OBJECT_ROOT_FILE_BYTES: u64 = 256 << 20;
const MAX_OBJECT_ROOT_FILES: usize = 4_096;
const MAX_OBJECT_ROOT_TOTAL_BYTES: u64 = 256 << 20;

#[derive(Debug, Clone, Copy)]
struct ObjectRootBudget {
    max_file_bytes: u64,
    max_files: usize,
    max_total_bytes: u64,
}

impl Default for ObjectRootBudget {
    fn default() -> Self {
        Self {
            max_file_bytes: MAX_OBJECT_ROOT_FILE_BYTES,
            max_files: MAX_OBJECT_ROOT_FILES,
            max_total_bytes: MAX_OBJECT_ROOT_TOTAL_BYTES,
        }
    }
}

fn read_object_root_file(
    path: &Path,
    max_file_bytes: u64,
    total_bytes: u64,
    max_total_bytes: u64,
) -> Result<Vec<u8>, CliError> {
    let file = fs::File::open(path).map_err(|source| CliError::Io {
        path: path.to_path_buf(),
        source,
    })?;
    let file_len = file
        .metadata()
        .map_err(|source| CliError::Io {
            path: path.to_path_buf(),
            source,
        })?
        .len();
    if file_len > max_file_bytes {
        return Err(CliError::Io {
            path: path.to_path_buf(),
            source: std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                format!("object root file exceeds per-file limit of {max_file_bytes} bytes"),
            ),
        });
    }
    if total_bytes
        .checked_add(file_len)
        .is_none_or(|sum| sum > max_total_bytes)
    {
        return Err(CliError::Io {
            path: path.to_path_buf(),
            source: std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                format!("object root total bytes exceed budget of {max_total_bytes} bytes"),
            ),
        });
    }
    let remaining = max_total_bytes.saturating_sub(total_bytes);
    let max_read = max_file_bytes.min(remaining);
    let mut bytes = Vec::new();
    file.take(max_read.saturating_add(1))
        .read_to_end(&mut bytes)
        .map_err(|source| CliError::Io {
            path: path.to_path_buf(),
            source,
        })?;
    let actual_len = u64::try_from(bytes.len()).map_err(|_| CliError::Io {
        path: path.to_path_buf(),
        source: std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            format!("object root file exceeds per-file limit of {max_file_bytes} bytes"),
        ),
    })?;
    if actual_len > max_file_bytes {
        return Err(CliError::Io {
            path: path.to_path_buf(),
            source: std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                format!("object root file exceeds per-file limit of {max_file_bytes} bytes"),
            ),
        });
    }
    if total_bytes
        .checked_add(actual_len)
        .is_none_or(|sum| sum > max_total_bytes)
    {
        return Err(CliError::Io {
            path: path.to_path_buf(),
            source: std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                format!("object root total bytes exceed budget of {max_total_bytes} bytes"),
            ),
        });
    }
    Ok(bytes)
}

fn objects_from_roots_with_budget(
    roots: &[PathBuf],
    budget: ObjectRootBudget,
) -> Result<BTreeMap<Vec<u8>, Vec<u8>>, CliError> {
    let mut objects = BTreeMap::new();
    let mut pending = roots.to_vec();
    let mut files_seen = 0usize;
    let mut total_bytes = 0u64;
    while let Some(path) = pending.pop() {
        for entry in fs::read_dir(&path).map_err(|source| CliError::Io {
            path: path.clone(),
            source,
        })? {
            let entry = entry.map_err(|source| CliError::Io {
                path: path.clone(),
                source,
            })?;
            let child = entry.path();
            let metadata = entry.metadata().map_err(|source| CliError::Io {
                path: child.clone(),
                source,
            })?;
            if metadata.is_dir() {
                pending.push(child);
            } else if metadata.is_file() {
                files_seen = files_seen.checked_add(1).ok_or_else(|| CliError::Io {
                    path: child.clone(),
                    source: std::io::Error::new(
                        std::io::ErrorKind::InvalidData,
                        format!(
                            "object root file count exceeds budget of {} files",
                            budget.max_files
                        ),
                    ),
                })?;
                if files_seen > budget.max_files {
                    return Err(CliError::Io {
                        path: child,
                        source: std::io::Error::new(
                            std::io::ErrorKind::InvalidData,
                            format!(
                                "object root file count exceeds budget of {} files",
                                budget.max_files
                            ),
                        ),
                    });
                }
                let name = entry.file_name();
                let name = name.to_string_lossy();
                if name.len() == 96 && name.bytes().all(|byte| byte.is_ascii_hexdigit()) {
                    let mut object_id = Vec::with_capacity(48);
                    let (pairs, _) = name.as_bytes().as_chunks::<2>();
                    for &[high_byte, low_byte] in pairs {
                        let high = (high_byte as char).to_digit(16).unwrap_or(0);
                        let low = (low_byte as char).to_digit(16).unwrap_or(0);
                        object_id.push(((high << 4) | low) as u8);
                    }
                    let object_bytes = read_object_root_file(
                        &child,
                        budget.max_file_bytes,
                        total_bytes,
                        budget.max_total_bytes,
                    )?;
                    total_bytes = total_bytes
                        .saturating_add(u64::try_from(object_bytes.len()).unwrap_or(u64::MAX));
                    if sha384(&object_bytes).as_slice() == object_id.as_slice() {
                        objects.insert(object_id, object_bytes);
                    }
                }
            }
        }
    }
    Ok(objects)
}

fn objects_from_roots(roots: &[PathBuf]) -> Result<BTreeMap<Vec<u8>, Vec<u8>>, CliError> {
    objects_from_roots_with_budget(roots, ObjectRootBudget::default())
}

fn object_ids(objects: &BTreeMap<Vec<u8>, Vec<u8>>) -> BTreeSet<Vec<u8>> {
    objects.keys().cloned().collect()
}

/// Verify a proof bundle without repository, store, network, clock, or writes.
pub fn verify(args: &ProofVerifyArgs, ctx: &RunContext) -> Result<(), CliError> {
    if let Some(repo) = &args.repo {
        let resolved = ctx.resolve_external(repo);
        validate_read_only(&resolved)?;
    }
    let object_roots: Vec<PathBuf> = args
        .object_roots
        .iter()
        .map(|root| ctx.resolve_external(root))
        .collect();
    for root in &object_roots {
        validate_read_only(root)?;
    }
    let bundle_path = ctx.resolve_external(&args.path);
    let bytes = fs::read(&bundle_path).map_err(|source| CliError::Io {
        path: bundle_path,
        source,
    })?;
    let mut source = SliceBundleBytes::new(&bytes);
    let bundle =
        read_change_proof_bundle(&mut source, &OfflineBundleBudget::default()).map_err(|_| {
            CliError::ProofVerify {
                output: refusal_output(
                    &pqvcs_server_core::change_proof::PccRefusal::new(
                        RefusalCode::PccCapsuleMismatch,
                        "envelope.bytes",
                    ),
                    args.evaluation_time,
                ),
                exit_code: 1,
            }
        })?;
    let objects = objects_from_roots(&object_roots)?;
    let mut verdict = evaluate_at_with_objects(&bytes, args.evaluation_time, &objects);
    if matches!(verdict, ProofVerdict::Accepted(_)) && !object_roots.is_empty() {
        let available = object_ids(&objects);
        let missing = missing_dependencies(&bundle.envelope, &available);
        if !missing.is_empty() {
            verdict = ProofVerdict::Incomplete(IncompleteProof { missing });
        }
    }
    let (output, exit_code, human) = match verdict {
        ProofVerdict::Accepted(proof) => (
            accepted_output(&proof.digests, args.evaluation_time),
            0,
            "proof accepted\n".to_owned(),
        ),
        ProofVerdict::Refused(refusal) => {
            let human = format!(
                "proof refused: {} at {}\n",
                refusal.code_str(),
                refusal.field
            );
            (refusal_output(&refusal, args.evaluation_time), 1, human)
        }
        ProofVerdict::Incomplete(incomplete) => (
            incomplete_output(&incomplete, args.evaluation_time),
            2,
            "proof incomplete: supply the missing evidence\n".to_owned(),
        ),
    };
    if args.json {
        if exit_code == 0 {
            print!("{output}");
            Ok(())
        } else {
            Err(CliError::ProofVerify { output, exit_code })
        }
    } else if exit_code == 0 {
        print!("{human}");
        Ok(())
    } else {
        Err(CliError::ProofVerify {
            output: human,
            exit_code,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    struct TempDir(PathBuf);

    impl TempDir {
        fn new(name: &str) -> Self {
            let path = std::env::temp_dir()
                .join(format!("pqvcs-proof-verify-{}-{name}", std::process::id()));
            let _ = fs::remove_dir_all(&path);
            fs::create_dir_all(&path).unwrap();
            Self(path)
        }
    }

    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    fn write_object(dir: &Path, body: &[u8]) -> Vec<u8> {
        let id = sha384(body);
        fs::write(dir.join(hex(&id)), body).unwrap();
        id.to_vec()
    }

    #[test]
    fn proof_verify_output_shape_is_stable() {
        let refusal = pqvcs_server_core::change_proof::PccRefusal::new(
            RefusalCode::PccSchemaUnsupported,
            "header.schema",
        );
        let output = refusal_output(&refusal, None);
        assert!(output.contains("pqvcs/proof-refusal/v1"));
        assert!(output.contains("ERR_PCC_SCHEMA_UNSUPPORTED"));
        assert!(output.ends_with('\n'));
    }

    #[test]
    fn object_ids_from_roots_rejects_when_file_count_budget_exceeded() {
        let dir = TempDir::new("file-count");
        write_object(&dir.0, b"alpha");
        write_object(&dir.0, b"beta");
        write_object(&dir.0, b"gamma");
        let err = objects_from_roots_with_budget(
            std::slice::from_ref(&dir.0),
            ObjectRootBudget {
                max_file_bytes: 1024,
                max_files: 2,
                max_total_bytes: 1024,
            },
        )
        .unwrap_err();
        assert!(
            err.to_string().contains("file count exceeds budget"),
            "unexpected error: {err}"
        );
    }

    #[test]
    fn object_ids_from_roots_rejects_when_total_byte_budget_exceeded() {
        let dir = TempDir::new("total-bytes");
        write_object(&dir.0, &[1u8; 20]);
        write_object(&dir.0, &[2u8; 20]);
        let err = objects_from_roots_with_budget(
            std::slice::from_ref(&dir.0),
            ObjectRootBudget {
                max_file_bytes: 32,
                max_files: 10,
                max_total_bytes: 32,
            },
        )
        .unwrap_err();
        assert!(
            err.to_string().contains("total bytes exceed budget"),
            "unexpected error: {err}"
        );
    }

    #[test]
    fn object_ids_from_roots_accepts_within_budget_and_counts_all_files() {
        let dir = TempDir::new("within-and-nonhex");
        let id1 = write_object(&dir.0, b"one");
        let id2 = write_object(&dir.0, b"two");
        let found = objects_from_roots_with_budget(
            std::slice::from_ref(&dir.0),
            ObjectRootBudget {
                max_file_bytes: 16,
                max_files: 2,
                max_total_bytes: 6,
            },
        )
        .unwrap();
        assert_eq!(object_ids(&found), BTreeSet::from([id1, id2]));

        fs::write(dir.0.join("notes.txt"), b"x").unwrap();
        let err = objects_from_roots_with_budget(
            std::slice::from_ref(&dir.0),
            ObjectRootBudget {
                max_file_bytes: 16,
                max_files: 2,
                max_total_bytes: 64,
            },
        )
        .unwrap_err();
        assert!(
            err.to_string().contains("file count exceeds budget"),
            "unexpected error: {err}"
        );
    }
}
