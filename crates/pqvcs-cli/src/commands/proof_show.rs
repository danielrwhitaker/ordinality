//! `ord proof show PATH`: print an explicitly diagnostic view of a proof.

use std::fs::{self, File};
use std::io::Read;
use std::path::PathBuf;

use clap::{Args, Subcommand};
use pqvcs_server_core::change_proof::{
    self, ProofEnvelope, ProofRecord, RecordKind, PCC_MAX_BYTES,
};

use crate::json::{self, Json};
use crate::CliError;

/// Commands for inspecting a proof bundle.
#[derive(Debug, Subcommand)]
pub enum ProofCommand {
    /// Create a proof-carrying change from the working copy.
    Create(super::proof_create::ProofCreateArgs),
    /// Issue a device-signed agent change warrant for an active agent run.
    Warrant(super::proof_create::ProofWarrantArgs),
    /// Verify one portable proof bundle without repository or network access.
    Verify(super::proof_verify::ProofVerifyArgs),
    /// Show IDs and producer-reported evidence without verifying acceptance.
    Show(ShowArgs),
}

/// Arguments of `ord proof show`.
#[derive(Debug, Args)]
pub struct ShowArgs {
    /// Canonical `.ocp` proof bundle to inspect.
    pub path: PathBuf,
    /// Emit the stable JSON diagnostic projection.
    #[arg(long)]
    pub json: bool,
}

/// Runs a proof inspection command.
pub fn proof(command: &ProofCommand) -> Result<(), CliError> {
    match command {
        ProofCommand::Create(args) => super::proof_create::create(args),
        ProofCommand::Warrant(args) => super::proof_create::warrant(args),
        ProofCommand::Verify(args) => super::proof_verify::verify(args),
        ProofCommand::Show(args) => show(args),
    }
}

fn show(args: &ShowArgs) -> Result<(), CliError> {
    let metadata = fs::metadata(&args.path).map_err(|source| CliError::Io {
        path: args.path.clone(),
        source,
    })?;
    if metadata.len() > PCC_MAX_BYTES as u64 {
        return Err(CliError::ProofShowInvalid(
            "proof bundle exceeds the canonical byte limit".to_owned(),
        ));
    }
    let file = File::open(&args.path).map_err(|source| CliError::Io {
        path: args.path.clone(),
        source,
    })?;
    let mut bytes = Vec::new();
    file.take(PCC_MAX_BYTES.saturating_add(1) as u64)
        .read_to_end(&mut bytes)
        .map_err(|source| CliError::Io {
            path: args.path.clone(),
            source,
        })?;
    if bytes.len() > PCC_MAX_BYTES {
        return Err(CliError::ProofShowInvalid(
            "proof bundle exceeds the canonical byte limit".to_owned(),
        ));
    }
    let envelope = change_proof::decode(&bytes).map_err(|error| {
        CliError::ProofShowInvalid(format!("{} at {}", error.code_str(), error.field))
    })?;
    let projection = projection_json(&envelope);
    if args.json {
        super::log::print(&json::success("proof show", projection))
    } else {
        super::log::print(&render(&envelope))
    }
}

fn hex_field(record: Option<&ProofRecord>, id: u64) -> Json {
    record
        .and_then(|record| record.bytes(id))
        .map(|bytes| Json::text(hex::encode(bytes)))
        .unwrap_or(Json::Null)
}

fn text_field(record: Option<&ProofRecord>, id: u64) -> Json {
    record
        .and_then(|record| record.bytes(id))
        .map(|bytes| Json::text(String::from_utf8_lossy(bytes).into_owned()))
        .unwrap_or(Json::Null)
}

fn list_text_field(record: Option<&ProofRecord>, id: u64) -> Json {
    record
        .and_then(|record| record.bytes_list(id))
        .map(|items| {
            Json::Array(
                items
                    .iter()
                    .map(|bytes| Json::text(String::from_utf8_lossy(bytes).into_owned()))
                    .collect(),
            )
        })
        .unwrap_or(Json::Null)
}

fn bool_field(record: Option<&ProofRecord>, id: u64) -> Json {
    record
        .and_then(|record| record.bool(id))
        .map(Json::Bool)
        .unwrap_or(Json::Null)
}

fn projection_json(envelope: &ProofEnvelope) -> Json {
    let record = |kind| envelope.record(kind);
    let header = record(RecordKind::Header);
    let repository = record(RecordKind::Repository);
    let proposal = record(RecordKind::Proposal);
    let warrant = record(RecordKind::Warrant);
    let publication = record(RecordKind::Publication);
    let result = record(RecordKind::Result);
    let result_code = result.and_then(|r| r.bytes(2)).unwrap_or_default();
    let result_field = result.and_then(|r| r.bytes(3)).unwrap_or_default();
    let first_refusal =
        if (result_code.is_empty() || result_code == b"OK") && result_field.is_empty() {
            Json::Null
        } else {
            Json::Object(vec![
                ("source", Json::text("producer_result_record")),
                (
                    "code",
                    Json::text(String::from_utf8_lossy(result_code).into_owned()),
                ),
                (
                    "field",
                    Json::text(String::from_utf8_lossy(result_field).into_owned()),
                ),
            ])
        };
    let status = result
        .and_then(|r| r.bytes(5))
        .map(|bytes| Json::text(String::from_utf8_lossy(bytes).into_owned()))
        .unwrap_or(Json::Null);
    Json::Object(vec![
        ("diagnosticOnly", Json::Bool(true)),
        ("schema", text_field(header, 1)),
        (
            "ids",
            Json::Object(vec![
                ("bundleId", hex_field(header, 2)),
                (
                    "proofDigest",
                    Json::text(hex::encode(envelope.transport_digest)),
                ),
                ("repositoryId", hex_field(repository, 2)),
                ("changeId", hex_field(proposal, 1)),
                ("proposalDigest", hex_field(proposal, 9)),
                ("warrantId", hex_field(warrant, 3)),
            ]),
        ),
        (
            "evidenceStatuses",
            Json::Object(vec![
                ("repository", Json::text("present_unverified")),
                ("proposal", Json::text("present_unverified")),
                ("policy", Json::text("present_unverified")),
                ("warrant", Json::text("present_unverified")),
                ("authorization", Json::text("present_unverified")),
                ("integration", Json::text("present_unverified")),
                ("durability", Json::text("present_unverified")),
                ("publication", Json::text("present_unverified")),
            ]),
        ),
        ("producerStatusClaim", status),
        (
            "warrantScope",
            Json::Object(vec![
                ("present", bool_field(warrant, 1)),
                ("paths", list_text_field(warrant, 13)),
            ]),
        ),
        (
            "publication",
            Json::Object(vec![
                ("kind", text_field(publication, 1)),
                ("targetRef", text_field(publication, 2)),
                ("beforeGitHead", hex_field(publication, 3)),
                ("afterGitCommit", hex_field(publication, 4)),
                ("gitTree", hex_field(publication, 5)),
                ("ordinalHead", hex_field(publication, 6)),
                ("mappingRecord", hex_field(publication, 7)),
                ("receipt", hex_field(publication, 8)),
                ("reread", bool_field(publication, 9)),
                ("producerStatus", text_field(publication, 10)),
            ]),
        ),
        ("firstRefusal", first_refusal),
    ])
}

fn render(envelope: &ProofEnvelope) -> String {
    let data = projection_json(envelope);
    format!(
        "diagnostic proof projection (not a verification result)\n{}\n",
        data.render()
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use pqvcs_server_core::change_proof::{PccField, PccValue};

    fn record(kind: RecordKind, fields: &[(u64, PccValue)]) -> ProofRecord {
        ProofRecord {
            kind,
            fields: fields
                .iter()
                .map(|(id, value)| PccField {
                    id: *id,
                    value: value.clone(),
                })
                .collect(),
        }
    }

    fn sample() -> ProofEnvelope {
        ProofEnvelope {
            records: vec![
                record(
                    RecordKind::Header,
                    &[
                        (1, PccValue::Bytes(b"pqvcs/change-proof/v1".to_vec())),
                        (2, PccValue::Bytes(vec![0x11; 48])),
                    ],
                ),
                record(
                    RecordKind::Repository,
                    &[(2, PccValue::Bytes(vec![0x22; 16]))],
                ),
                record(
                    RecordKind::Proposal,
                    &[
                        (1, PccValue::Bytes(vec![0x33; 48])),
                        (3, PccValue::BytesList(vec![b"src/lib.rs".to_vec()])),
                        (9, PccValue::Bytes(vec![0x44; 48])),
                    ],
                ),
                record(
                    RecordKind::Warrant,
                    &[
                        (1, PccValue::Bool(true)),
                        (3, PccValue::Bytes(vec![0x55; 48])),
                        (13, PccValue::BytesList(vec![b"src/lib.rs".to_vec()])),
                    ],
                ),
                record(
                    RecordKind::Publication,
                    &[
                        (1, PccValue::Bytes(b"git-colocation".to_vec())),
                        (2, PccValue::Bytes(b"refs/heads/main".to_vec())),
                        (9, PccValue::Bool(true)),
                        (10, PccValue::Bytes(b"published".to_vec())),
                    ],
                ),
                record(
                    RecordKind::Result,
                    &[
                        (2, PccValue::Bytes(b"ERR_ACW_SCOPE".to_vec())),
                        (3, PccValue::Bytes(b"warrant.paths".to_vec())),
                        (5, PccValue::Bytes(b"producer-status-bytes".to_vec())),
                    ],
                ),
            ],
            transport_digest: [0; 48],
        }
    }

    #[test]
    fn proof_show_human_snapshot_is_diagnostic_and_includes_first_refusal() {
        let rendered = render(&sample());
        let id = |byte: u8, count: usize| hex::encode(vec![byte; count]);
        let statuses = [
            "repository",
            "proposal",
            "policy",
            "warrant",
            "authorization",
            "integration",
            "durability",
            "publication",
        ]
        .iter()
        .map(|name| format!("\"{name}\":\"present_unverified\""))
        .collect::<Vec<_>>()
        .join(",");
        let proof_digest = hex::encode([0; 48]);
        assert_eq!(
            rendered,
            format!("diagnostic proof projection (not a verification result)\n{{\"diagnosticOnly\":true,\"schema\":\"pqvcs/change-proof/v1\",\"ids\":{{\"bundleId\":\"{bundle}\",\"proofDigest\":\"{proof_digest}\",\"repositoryId\":\"{repository}\",\"changeId\":\"{change}\",\"proposalDigest\":\"{proposal}\",\"warrantId\":\"{warrant}\"}},\"evidenceStatuses\":{{{statuses}}},\"producerStatusClaim\":\"producer-status-bytes\",\"warrantScope\":{{\"present\":true,\"paths\":[\"src/lib.rs\"]}},\"publication\":{{\"kind\":\"git-colocation\",\"targetRef\":\"refs/heads/main\",\"beforeGitHead\":null,\"afterGitCommit\":null,\"gitTree\":null,\"ordinalHead\":null,\"mappingRecord\":null,\"receipt\":null,\"reread\":true,\"producerStatus\":\"published\"}},\"firstRefusal\":{{\"source\":\"producer_result_record\",\"code\":\"ERR_ACW_SCOPE\",\"field\":\"warrant.paths\"}}}}\n", bundle=id(0x11,48), repository=id(0x22,16), change=id(0x33,48), proposal=id(0x44,48), warrant=id(0x55,48))
        );
        assert!(rendered.contains("ERR_ACW_SCOPE"));
        assert!(rendered.contains("src/lib.rs"));
        assert!(!rendered.contains("\"accepted\""));
    }

    #[test]
    fn proof_show_json_shape_never_exposes_acceptance_as_verified() {
        let json = projection_json(&sample()).render();
        assert!(json.starts_with("{\"diagnosticOnly\":true,"));
        for key in [
            "ids",
            "evidenceStatuses",
            "producerStatusClaim",
            "warrantScope",
            "publication",
            "firstRefusal",
        ] {
            assert!(json.contains(&format!("\"{key}\":")));
        }
        assert!(json.contains("producer_result_record"));
        assert!(!json.contains("\"accepted\""));
    }

    #[test]
    fn proof_show_omits_an_ok_result_from_first_refusal() {
        let mut envelope = sample();
        let result = envelope
            .records
            .iter_mut()
            .find(|record| record.kind == RecordKind::Result)
            .unwrap();
        result.fields.retain(|field| field.id != 2 && field.id != 3);
        result.fields.push(PccField {
            id: 2,
            value: PccValue::Bytes(b"OK".to_vec()),
        });
        result.fields.push(PccField {
            id: 3,
            value: PccValue::Bytes(Vec::new()),
        });
        assert!(projection_json(&envelope)
            .render()
            .ends_with("\"firstRefusal\":null}"));
    }
}
