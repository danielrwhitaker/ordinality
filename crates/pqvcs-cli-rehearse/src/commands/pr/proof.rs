//! Offline `.ocp` change proof discovery, verification, and receipt formatting for `ord pr`.

use std::collections::{BTreeMap, BTreeSet};
use std::ffi::OsStr;
use std::fmt::Write as _;
use std::fs;
use std::path::{Path, PathBuf};

use pqvcs_kernel::hash::ObjectId;
use pqvcs_kernel::regular_file::{self, BoundedFile};
use pqvcs_wire_proofs::change_proof::{
    self, evaluate_at_with_objects_and_witness, missing_dependencies, MissingDependency,
    ProofEnvelope, ProofVerdict, RecordKind, PCC_MAX_BYTES,
};
use pqvcs_wire_proofs::offline_bundle::{
    read_change_proof_bundle, OfflineBundleBudget, SliceBundleBytes,
};

use crate::error::CliError;

#[derive(Debug, Clone)]
pub(super) struct ProofReceiptSummary {
    pub(super) schema: String,
    pub(super) proof_digest: String,
    pub(super) bundle_id: String,
    pub(super) change_id: String,
    pub(super) proposal_digest: String,
    pub(super) capsule_digest: String,
    pub(super) display_path: String,
}

pub(super) fn append_proof_summary(body: &mut String, summary: &ProofReceiptSummary) {
    if !body.trim().is_empty() {
        body.push_str("\n\n");
    }
    let _ = writeln!(body, "---");
    let _ = writeln!(body, "Ordinality Proof Receipt (.ocp)");
    let _ = writeln!(body, "Status: verified offline");
    let _ = writeln!(body, "Schema: {}", summary.schema);
    let _ = writeln!(body, "Proof Digest: {}", summary.proof_digest);
    if !summary.bundle_id.is_empty() {
        let _ = writeln!(body, "Bundle ID: {}", summary.bundle_id);
    }
    if !summary.change_id.is_empty() {
        let _ = writeln!(body, "Change ID: {}", summary.change_id);
    }
    if !summary.proposal_digest.is_empty() {
        let _ = writeln!(body, "Proposal Digest: {}", summary.proposal_digest);
    }
    if !summary.capsule_digest.is_empty() {
        let _ = writeln!(body, "Capsule Digest: {}", summary.capsule_digest);
    }
    let _ = write!(body, "Artifact: {}", summary.display_path);
}

pub(super) fn load_and_verify_proof_for_branch(
    repo_root: &Path,
    branch: &str,
    head_rev: Option<&ObjectId>,
    git_head: Option<&str>,
    explicit_path: Option<&Path>,
) -> Result<ProofReceiptSummary, CliError> {
    if let Some(path) = explicit_path {
        let display = path
            .strip_prefix(repo_root)
            .unwrap_or(path)
            .to_string_lossy()
            .into_owned();
        return verify_proof_file(repo_root, path, display);
    }

    let proofs_dir = repo_root.join(".ord").join("proofs");
    let entries = match fs::read_dir(&proofs_dir) {
        Ok(entries) => entries,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
            return Err(CliError::Forge(
                "no `.ocp` proof bundles found in `.ord/proofs/`; run `ord proof create` first or pass `--proof <PATH>`"
                    .to_owned(),
            ));
        }
        Err(source) => {
            return Err(CliError::Io {
                path: proofs_dir,
                source,
            });
        }
    };

    let mut paths: Vec<PathBuf> = entries
        .filter_map(Result::ok)
        .map(|entry| entry.path())
        .filter(|path| path.extension().and_then(OsStr::to_str) == Some("ocp"))
        .collect();
    paths.sort();

    let expected_ref = format!("refs/heads/{branch}");
    let mut best_match: Option<(u8, u64, PathBuf)> = None;

    for path in paths {
        let Ok(BoundedFile::Bytes(bytes)) = regular_file::read_bounded(&path, PCC_MAX_BYTES as u64)
        else {
            continue;
        };
        let Ok(envelope) = change_proof::decode(&bytes) else {
            continue;
        };
        let timestamp = envelope
            .record(RecordKind::Header)
            .and_then(|r| r.uint(7))
            .unwrap_or(0);
        let pub_rec = envelope.record(RecordKind::Publication);
        let matches_rev = head_rev.is_some_and(|rev| {
            pub_rec
                .and_then(|r| r.bytes(6))
                .is_some_and(|b| b == rev.digest())
        });
        let matches_git = git_head.is_some_and(|hex_oid| {
            pub_rec
                .and_then(|r| r.bytes(4))
                .is_some_and(|b| hex::encode(b).eq_ignore_ascii_case(hex_oid))
        });
        let matches_branch = pub_rec
            .and_then(|r| r.bytes(2))
            .is_some_and(|b| b == expected_ref.as_bytes());
        let score = if matches_rev || matches_git {
            3
        } else if matches_branch {
            2
        } else {
            1
        };
        let replace = match &best_match {
            None => true,
            Some((best_score, best_ts, _)) => {
                score > *best_score || (score == *best_score && timestamp >= *best_ts)
            }
        };
        if replace {
            best_match = Some((score, timestamp, path));
        }
    }

    let (_, _, chosen) = best_match.ok_or_else(|| {
        CliError::Forge(
            "no valid `.ocp` proof bundles found in `.ord/proofs/`; run `ord proof create` first or pass `--proof <PATH>`"
                .to_owned(),
        )
    })?;
    let display = chosen
        .strip_prefix(repo_root)
        .unwrap_or(&chosen)
        .to_string_lossy()
        .into_owned();
    verify_proof_file(repo_root, &chosen, display)
}

fn verify_proof_file(
    repo_root: &Path,
    path: &Path,
    display_path: String,
) -> Result<ProofReceiptSummary, CliError> {
    let bytes = match regular_file::read_bounded(path, PCC_MAX_BYTES as u64) {
        Ok(BoundedFile::Bytes(bytes)) => bytes,
        Ok(BoundedFile::TooLarge) => {
            return Err(CliError::Forge(
                "proof bundle exceeds canonical byte limit".to_owned(),
            ));
        }
        Ok(BoundedFile::NotFound) => {
            return Err(CliError::Io {
                path: path.to_path_buf(),
                source: std::io::Error::from(std::io::ErrorKind::NotFound),
            });
        }
        Ok(BoundedFile::NotRegular) => {
            return Err(CliError::Forge(
                "proof bundle path is not a regular file".to_owned(),
            ));
        }
        Err(source) => {
            return Err(CliError::Io {
                path: path.to_path_buf(),
                source,
            });
        }
    };

    let mut source = SliceBundleBytes::new(&bytes);
    let bundle = read_change_proof_bundle(&mut source, &OfflineBundleBudget::default())
        .map_err(|err| CliError::Forge(format!("invalid `.ocp` proof bundle: {err:?}")))?;

    // Resolve any required objects from the local `.ord/objects` directory.
    let mut objects = BTreeMap::new();
    let initial_missing = missing_dependencies(&bundle.envelope, &BTreeSet::new());
    let objects_dir = repo_root.join(".ord").join("objects");
    if !initial_missing.is_empty() && objects_dir.is_dir() {
        for dep in initial_missing {
            if let MissingDependency::Object { object_id, .. } = dep {
                let hex_id = hex::encode(&object_id);
                if hex_id.len() == 96 {
                    let shard = hex_id.get(..2).unwrap_or_default();
                    let rest = hex_id.get(2..).unwrap_or_default();
                    let candidate = objects_dir.join("sha384").join(shard).join(rest);
                    if let Ok(BoundedFile::Bytes(obj_bytes)) =
                        regular_file::read_bounded(&candidate, PCC_MAX_BYTES as u64)
                    {
                        objects.insert(object_id, obj_bytes);
                    }
                }
            }
        }
    }

    let verdict = evaluate_at_with_objects_and_witness(&bytes, None, &objects, None);
    match verdict {
        ProofVerdict::Accepted(_) => Ok(extract_proof_summary(&bundle.envelope, display_path)),
        ProofVerdict::Refused(refusal) => Err(CliError::Forge(format!(
            "refusing to attach unverified proof bundle: {} at {}",
            refusal.code_str(),
            refusal.field
        ))),
        ProofVerdict::Incomplete(_) => Err(CliError::Forge(
            "refusing to attach incomplete proof bundle (missing local objects)".to_owned(),
        )),
    }
}

fn extract_proof_summary(envelope: &ProofEnvelope, display_path: String) -> ProofReceiptSummary {
    let header = envelope.record(RecordKind::Header);
    let proposal = envelope.record(RecordKind::Proposal);
    let capsule = envelope.record(RecordKind::Capsule);
    let hex_field = |rec: Option<&change_proof::ProofRecord>, id: u64| -> String {
        rec.and_then(|r| r.bytes(id))
            .map(hex::encode)
            .unwrap_or_default()
    };
    let schema = header
        .and_then(|r| r.bytes(1))
        .map(|b| String::from_utf8_lossy(b).into_owned())
        .unwrap_or_else(|| "pqvcs/change-proof/v1".to_owned());
    ProofReceiptSummary {
        schema,
        proof_digest: format!("sha384:{}", hex::encode(envelope.transport_digest)),
        bundle_id: hex_field(header, 2),
        change_id: hex_field(proposal, 1),
        proposal_digest: hex_field(proposal, 9),
        capsule_digest: hex_field(capsule, 5),
        display_path,
    }
}
