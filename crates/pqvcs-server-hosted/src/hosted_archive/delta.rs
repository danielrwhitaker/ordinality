//! Deterministic lifecycle deltas, replay, and checkpoint codecs for [`HostedArchiveService`].

use super::{
    put_b, put_n, put_u64, snapshot_count, snapshot_decode_receipt, snapshot_encode_receipt,
    snapshot_request_id, ArchiveEntry, ArchiveReceipt, CancellationState, DeletionMarker,
    EntryState, ExportReceipt, ExportRecord, HostedArchiveError, HostedArchiveService, HostedScope,
    IntakeRecord, Reader, MAX_EXPORT_AGGREGATE_BYTES, MAX_EXPORT_OBJECTS,
    MAX_SELECTED_PROOFS_PER_EXPORT,
};

/// Canonical append-only archive lifecycle delta record tag.
pub const LIFECYCLE_DELTA_TAG: &[u8] = b"pqvcs/hosted-archive-delta/v1\0";
/// Canonical compacted archive lifecycle checkpoint record tag.
pub const LIFECYCLE_CHECKPOINT_TAG: &[u8] = b"pqvcs/hosted-archive-checkpoint/v1\0";
/// Maximum number of deltas permitted in one encoded lifecycle journal record.
/// Maximum number of recent audit operation names retained in-memory and in
/// serialized snapshots, strictly within the 65,536-entry decode ceiling.
pub const MAX_AUDIT_OPERATIONS: usize = 4_096;
const MAX_DELTAS_PER_RECORD: usize = 64;

/// Deterministic, self-contained state delta produced by a single accepted
/// (or post-publish pending) mutation on [`HostedArchiveService`].
///
/// Replaying a sequence of deltas in commit order reproduces bit-for-bit
/// identical reducer state, `mutation_counts`, receipts, and deletion markers.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HostedArchiveDelta {
    /// Completed `retain_proof_set` storing a published proof set.
    RetainStored {
        /// Exact hosted scope of the retained proof set.
        scope: HostedScope,
        /// Request identifier for idempotent intake deduplication.
        request_id: Vec<u8>,
        /// Canonical SHA-384 digest of the intake input.
        input_digest: [u8; 48],
        /// Canonical SHA-384 digest of the published archive package.
        package_digest: [u8; 48],
        /// Byte length of the published archive package.
        package_len: u64,
        /// Logical service intake timestamp in milliseconds.
        intake_time_ms: u64,
        /// Inclusive retention expiry timestamp in milliseconds.
        expires_at_ms: u64,
        /// Issued archive receipt.
        receipt: ArchiveReceipt,
    },
    /// Post-publication indeterminate `retain_proof_set` awaiting reconciliation.
    RetainPending {
        /// Exact hosted scope of the pending proof set.
        scope: HostedScope,
        /// Request identifier for idempotent intake deduplication.
        request_id: Vec<u8>,
        /// Canonical SHA-384 digest of the intake input.
        input_digest: [u8; 48],
        /// Canonical SHA-384 digest of the published archive package.
        package_digest: [u8; 48],
        /// Byte length of the published archive package.
        package_len: u64,
        /// Logical service intake timestamp in milliseconds.
        intake_time_ms: u64,
        /// Inclusive retention expiry timestamp in milliseconds.
        expires_at_ms: u64,
        /// Pending archive receipt.
        receipt: ArchiveReceipt,
    },
    /// Completed `reconcile_archive` promoting a pending proof set to stored.
    ReconcileArchive {
        /// Exact hosted scope of the reconciled proof set.
        scope: HostedScope,
        /// Proof identifier promoted from pending to stored.
        proof_id: [u8; 48],
    },
    /// Completed `create_export` recording a frozen export inventory.
    CreateExport {
        /// Exact hosted scope of the export.
        scope: HostedScope,
        /// Request identifier for idempotent export deduplication.
        request_id: Vec<u8>,
        /// Canonical SHA-384 digest of the export input.
        input_digest: [u8; 48],
        /// Issued export receipt.
        receipt: ExportReceipt,
    },
    /// Completed `cancel_service` recording a scope cancellation cutoff.
    CancelService {
        /// Exact hosted scope being cancelled.
        scope: HostedScope,
        /// Logical service cancellation timestamp in milliseconds.
        cancelled_at_ms: u64,
        /// Inclusive post-cancellation export cutoff timestamp in milliseconds.
        export_cutoff_ms: u64,
    },
    /// Completed `run_deletion_job` purging expired proof sets and exports.
    DeletionJob {
        /// Exact hosted scope purged.
        scope: HostedScope,
        /// Logical service deletion timestamp in milliseconds.
        deleted_at_ms: u64,
        /// `(proof_id, expires_at_ms)` pairs purged and tombstoned.
        purged_proofs: Vec<([u8; 48], u64)>,
        /// Export request IDs invalidated and removed from `exports`.
        purged_export_requests: Vec<Vec<u8>>,
    },
}

impl HostedArchiveService {
    /// Enables recording deterministic [`HostedArchiveDelta`] entries for
    /// subsequent state mutations on this reducer.
    pub fn enable_delta_capture(&mut self) {
        self.capture_deltas = true;
    }

    /// Drains and returns all [`HostedArchiveDelta`] entries recorded since the
    /// previous call.
    pub fn take_deltas(&mut self) -> Vec<HostedArchiveDelta> {
        std::mem::take(&mut self.pending_deltas)
    }

    /// Clears any buffered unconsumed deltas.
    pub fn clear_pending_deltas(&mut self) {
        self.pending_deltas.clear();
    }

    #[doc(hidden)]
    pub fn record_mutation(&mut self, scope: &HostedScope, operation: &'static str) {
        self.mutation_counts
            .entry(scope.clone())
            .and_modify(|count| *count = count.saturating_add(1))
            .or_insert(1);
        if self.audit.len() >= MAX_AUDIT_OPERATIONS {
            let excess = self
                .audit
                .len()
                .saturating_add(1)
                .saturating_sub(MAX_AUDIT_OPERATIONS);
            self.audit.drain(..excess);
        }
        self.audit.push(operation.to_owned());
    }

    pub(super) fn record_delta(&mut self, delta: HostedArchiveDelta) {
        if self.capture_deltas {
            self.pending_deltas.push(delta);
        }
    }

    /// Applies one deterministic [`HostedArchiveDelta`] to reproduce the exact
    /// reducer state transition without re-running storage I/O.
    pub fn apply_delta(&mut self, delta: &HostedArchiveDelta) -> Result<(), HostedArchiveError> {
        match delta {
            HostedArchiveDelta::RetainStored {
                scope,
                request_id,
                input_digest,
                package_digest,
                package_len,
                intake_time_ms,
                expires_at_ms,
                receipt,
            } => {
                if *expires_at_ms < *intake_time_ms {
                    return Err(HostedArchiveError::MalformedInput(
                        "archive retention ordering",
                    ));
                }
                if receipt.inventory_revision == 0
                    || receipt.package_digest != *package_digest
                    || receipt.expires_at_ms != *expires_at_ms
                {
                    return Err(HostedArchiveError::MalformedInput(
                        "archive receipt binding",
                    ));
                }
                if self
                    .deletion_markers
                    .contains_key(&(scope.clone(), receipt.proof_id))
                {
                    return Err(HostedArchiveError::MalformedInput(
                        "deletion marker resurrection",
                    ));
                }
                let next_rev = self
                    .inventory_revisions
                    .get(scope)
                    .copied()
                    .unwrap_or(0)
                    .max(receipt.inventory_revision);
                self.inventory_revisions.insert(scope.clone(), next_rev);
                let entry = ArchiveEntry {
                    input_digest: *input_digest,
                    package_digest: *package_digest,
                    package_len: *package_len,
                    intake_time_ms: *intake_time_ms,
                    expires_at_ms: *expires_at_ms,
                    receipt: receipt.clone(),
                    state: EntryState::Stored,
                };
                self.entries
                    .entry(scope.clone())
                    .or_default()
                    .insert(receipt.proof_id, entry);
                self.intakes.entry(scope.clone()).or_default().insert(
                    request_id.clone(),
                    IntakeRecord::Completed {
                        input_digest: *input_digest,
                        receipt: receipt.clone(),
                    },
                );
                self.record_mutation(scope, "archive-retain");
            }
            HostedArchiveDelta::RetainPending {
                scope,
                request_id,
                input_digest,
                package_digest,
                package_len,
                intake_time_ms,
                expires_at_ms,
                receipt,
            } => {
                if *expires_at_ms < *intake_time_ms {
                    return Err(HostedArchiveError::MalformedInput(
                        "archive retention ordering",
                    ));
                }
                if receipt.inventory_revision == 0
                    || receipt.package_digest != *package_digest
                    || receipt.expires_at_ms != *expires_at_ms
                {
                    return Err(HostedArchiveError::MalformedInput(
                        "archive receipt binding",
                    ));
                }
                if self
                    .deletion_markers
                    .contains_key(&(scope.clone(), receipt.proof_id))
                {
                    return Err(HostedArchiveError::MalformedInput(
                        "deletion marker resurrection",
                    ));
                }
                let next_rev = self
                    .inventory_revisions
                    .get(scope)
                    .copied()
                    .unwrap_or(0)
                    .max(receipt.inventory_revision);
                self.inventory_revisions.insert(scope.clone(), next_rev);
                let proof_id = receipt.proof_id;
                let entry = ArchiveEntry {
                    input_digest: *input_digest,
                    package_digest: *package_digest,
                    package_len: *package_len,
                    intake_time_ms: *intake_time_ms,
                    expires_at_ms: *expires_at_ms,
                    receipt: receipt.clone(),
                    state: EntryState::Pending,
                };
                self.entries
                    .entry(scope.clone())
                    .or_default()
                    .insert(proof_id, entry);
                self.intakes.entry(scope.clone()).or_default().insert(
                    request_id.clone(),
                    IntakeRecord::Pending {
                        input_digest: *input_digest,
                        proof_id,
                    },
                );
                self.pending_entries
                    .entry(scope.clone())
                    .or_default()
                    .insert(proof_id);
                self.pending_intakes
                    .entry((scope.clone(), proof_id))
                    .or_default()
                    .insert(request_id.clone());
            }
            HostedArchiveDelta::ReconcileArchive { scope, proof_id } => {
                let receipt = {
                    let Some(entry) = self
                        .entries
                        .get_mut(scope)
                        .and_then(|entries| entries.get_mut(proof_id))
                    else {
                        return Err(HostedArchiveError::MalformedInput(
                            "reconcile missing entry",
                        ));
                    };
                    entry.state = EntryState::Stored;
                    entry.receipt.clone()
                };
                self.remove_pending_entry(scope, *proof_id);
                if let Some(intake_keys) = self.pending_intakes.remove(&(scope.clone(), *proof_id))
                    && let Some(scope_intakes) = self.intakes.get_mut(scope)
                {
                    for intake_key in intake_keys {
                        if let Some(record) = scope_intakes.get_mut(&intake_key)
                            && let IntakeRecord::Pending {
                                input_digest,
                                proof_id: pending_proof,
                            } = record
                            && *pending_proof == *proof_id
                        {
                            *record = IntakeRecord::Completed {
                                input_digest: *input_digest,
                                receipt: receipt.clone(),
                            };
                        }
                    }
                }
                self.record_mutation(scope, "archive-reconcile");
            }
            HostedArchiveDelta::CreateExport {
                scope,
                request_id,
                input_digest,
                receipt,
            } => {
                if receipt.proof_ids.is_empty()
                    || receipt.proof_ids.len() > MAX_SELECTED_PROOFS_PER_EXPORT
                {
                    return Err(HostedArchiveError::ResourceLimit(
                        "selected proofs per export",
                    ));
                }
                if receipt.aggregate_bytes > MAX_EXPORT_AGGREGATE_BYTES {
                    return Err(HostedArchiveError::ResourceLimit("export aggregate bytes"));
                }
                if receipt.object_count > MAX_EXPORT_OBJECTS {
                    return Err(HostedArchiveError::ResourceLimit("export object count"));
                }
                if receipt.export_revision == 0 {
                    return Err(HostedArchiveError::MalformedInput(
                        "export inventory revision",
                    ));
                }
                let next_rev = self
                    .inventory_revisions
                    .get(scope)
                    .copied()
                    .unwrap_or(0)
                    .max(receipt.export_revision);
                self.inventory_revisions.insert(scope.clone(), next_rev);
                self.exports.entry(scope.clone()).or_default().insert(
                    request_id.clone(),
                    ExportRecord {
                        input_digest: *input_digest,
                        receipt: receipt.clone(),
                    },
                );
                self.record_mutation(scope, "archive-export");
            }
            HostedArchiveDelta::CancelService {
                scope,
                cancelled_at_ms,
                export_cutoff_ms,
            } => {
                if *export_cutoff_ms < *cancelled_at_ms {
                    return Err(HostedArchiveError::MalformedInput("cancellation ordering"));
                }
                self.cancellations.insert(
                    scope.clone(),
                    CancellationState {
                        cancelled_at_ms: *cancelled_at_ms,
                        export_cutoff_ms: *export_cutoff_ms,
                    },
                );
                self.record_mutation(scope, "archive-cancel");
            }
            HostedArchiveDelta::DeletionJob {
                scope,
                deleted_at_ms,
                purged_proofs,
                purged_export_requests,
            } => {
                for (proof_id, expires_at_ms) in purged_proofs {
                    if *deleted_at_ms <= *expires_at_ms {
                        return Err(HostedArchiveError::MalformedInput(
                            "deletion marker ordering",
                        ));
                    }
                    let remove_entry_scope =
                        if let Some(scope_entries) = self.entries.get_mut(scope) {
                            scope_entries.remove(proof_id);
                            scope_entries.is_empty()
                        } else {
                            false
                        };
                    if remove_entry_scope {
                        self.entries.remove(scope);
                    }
                    self.remove_pending_entry(scope, *proof_id);
                    self.pending_intakes.remove(&(scope.clone(), *proof_id));
                    self.deletion_markers.insert(
                        (scope.clone(), *proof_id),
                        DeletionMarker {
                            expires_at_ms: *expires_at_ms,
                            deleted_at_ms: *deleted_at_ms,
                        },
                    );
                }
                if !purged_proofs.is_empty() {
                    let remove_export_scope =
                        if let Some(scope_exports) = self.exports.get_mut(scope) {
                            for req_id in purged_export_requests {
                                scope_exports.remove(req_id);
                            }
                            scope_exports.is_empty()
                        } else {
                            false
                        };
                    if remove_export_scope {
                        self.exports.remove(scope);
                    }
                    self.record_mutation(scope, "archive-expiry-delete");
                }
            }
        }
        Ok(())
    }

    /// Encodes a batch of lifecycle deltas (possibly empty for a no-op purge)
    /// into a deterministic, non-empty journal payload.
    pub fn encode_deltas(deltas: &[HostedArchiveDelta]) -> Result<Vec<u8>, HostedArchiveError> {
        encode_lifecycle_deltas(deltas)
    }

    /// Decodes a batch of lifecycle deltas from a journal payload.
    pub fn decode_deltas(bytes: &[u8]) -> Result<Vec<HostedArchiveDelta>, HostedArchiveError> {
        decode_lifecycle_deltas(bytes)
    }

    /// Encodes the current reducer state as a compacted journal checkpoint record.
    pub fn encode_checkpoint(&self) -> Result<Vec<u8>, HostedArchiveError> {
        let snapshot = self.encode_state_snapshot()?;
        let mut out = Vec::with_capacity(
            LIFECYCLE_CHECKPOINT_TAG
                .len()
                .saturating_add(snapshot.len()),
        );
        out.extend_from_slice(LIFECYCLE_CHECKPOINT_TAG);
        out.extend_from_slice(&snapshot);
        Ok(out)
    }

    /// Decodes a compacted journal checkpoint record into a [`HostedArchiveService`].
    pub fn decode_checkpoint(bytes: &[u8]) -> Result<Self, HostedArchiveError> {
        let Some(snapshot) = bytes.strip_prefix(LIFECYCLE_CHECKPOINT_TAG) else {
            return Err(HostedArchiveError::MalformedInput(
                "lifecycle checkpoint tag",
            ));
        };
        Self::decode_state_snapshot(snapshot)
    }
}

fn encode_lifecycle_deltas(deltas: &[HostedArchiveDelta]) -> Result<Vec<u8>, HostedArchiveError> {
    if deltas.len() > MAX_DELTAS_PER_RECORD {
        return Err(HostedArchiveError::ResourceLimit("lifecycle delta batch"));
    }
    let mut out = Vec::new();
    out.extend_from_slice(LIFECYCLE_DELTA_TAG);
    put_n(&mut out, deltas.len())?;
    for delta in deltas {
        match delta {
            HostedArchiveDelta::RetainStored {
                scope,
                request_id,
                input_digest,
                package_digest,
                package_len,
                intake_time_ms,
                expires_at_ms,
                receipt,
            } => {
                put_u64(&mut out, 1);
                scope.encode(&mut out)?;
                put_b(&mut out, request_id)?;
                put_b(&mut out, input_digest)?;
                put_b(&mut out, package_digest)?;
                put_u64(&mut out, *package_len);
                put_u64(&mut out, *intake_time_ms);
                put_u64(&mut out, *expires_at_ms);
                snapshot_encode_receipt(&mut out, receipt)?;
            }
            HostedArchiveDelta::RetainPending {
                scope,
                request_id,
                input_digest,
                package_digest,
                package_len,
                intake_time_ms,
                expires_at_ms,
                receipt,
            } => {
                put_u64(&mut out, 2);
                scope.encode(&mut out)?;
                put_b(&mut out, request_id)?;
                put_b(&mut out, input_digest)?;
                put_b(&mut out, package_digest)?;
                put_u64(&mut out, *package_len);
                put_u64(&mut out, *intake_time_ms);
                put_u64(&mut out, *expires_at_ms);
                snapshot_encode_receipt(&mut out, receipt)?;
            }
            HostedArchiveDelta::ReconcileArchive { scope, proof_id } => {
                put_u64(&mut out, 3);
                scope.encode(&mut out)?;
                put_b(&mut out, proof_id)?;
            }
            HostedArchiveDelta::CreateExport {
                scope,
                request_id,
                input_digest,
                receipt,
            } => {
                put_u64(&mut out, 4);
                scope.encode(&mut out)?;
                put_b(&mut out, request_id)?;
                put_b(&mut out, input_digest)?;
                put_u64(&mut out, receipt.export_revision);
                put_n(&mut out, receipt.proof_ids.len())?;
                for proof_id in &receipt.proof_ids {
                    put_b(&mut out, proof_id)?;
                }
                put_u64(&mut out, receipt.aggregate_bytes);
                put_u64(
                    &mut out,
                    u64::try_from(receipt.object_count)
                        .map_err(|_| HostedArchiveError::ResourceLimit("export object count"))?,
                );
                put_b(&mut out, &receipt.export_digest)?;
            }
            HostedArchiveDelta::CancelService {
                scope,
                cancelled_at_ms,
                export_cutoff_ms,
            } => {
                put_u64(&mut out, 5);
                scope.encode(&mut out)?;
                put_u64(&mut out, *cancelled_at_ms);
                put_u64(&mut out, *export_cutoff_ms);
            }
            HostedArchiveDelta::DeletionJob {
                scope,
                deleted_at_ms,
                purged_proofs,
                purged_export_requests,
            } => {
                put_u64(&mut out, 6);
                scope.encode(&mut out)?;
                put_u64(&mut out, *deleted_at_ms);
                put_n(&mut out, purged_proofs.len())?;
                for (proof_id, expires_at_ms) in purged_proofs {
                    put_b(&mut out, proof_id)?;
                    put_u64(&mut out, *expires_at_ms);
                }
                put_n(&mut out, purged_export_requests.len())?;
                for req_id in purged_export_requests {
                    put_b(&mut out, req_id)?;
                }
            }
        }
    }
    Ok(out)
}

fn decode_lifecycle_deltas(bytes: &[u8]) -> Result<Vec<HostedArchiveDelta>, HostedArchiveError> {
    let mut reader = Reader::new(bytes);
    reader.tag(LIFECYCLE_DELTA_TAG)?;
    let count = snapshot_count(&mut reader, MAX_DELTAS_PER_RECORD, "lifecycle delta batch")?;
    let mut deltas = Vec::with_capacity(count);
    for _ in 0..count {
        let kind = reader.u64()?;
        let delta = match kind {
            1 => {
                let scope = HostedScope::decode(&mut reader)?;
                let request_id = snapshot_request_id(&mut reader)?;
                let input_digest = reader.k()?;
                let package_digest = reader.k()?;
                let package_len = reader.u64()?;
                let intake_time_ms = reader.u64()?;
                let expires_at_ms = reader.u64()?;
                let receipt = snapshot_decode_receipt(&mut reader)?;
                HostedArchiveDelta::RetainStored {
                    scope,
                    request_id,
                    input_digest,
                    package_digest,
                    package_len,
                    intake_time_ms,
                    expires_at_ms,
                    receipt,
                }
            }
            2 => {
                let scope = HostedScope::decode(&mut reader)?;
                let request_id = snapshot_request_id(&mut reader)?;
                let input_digest = reader.k()?;
                let package_digest = reader.k()?;
                let package_len = reader.u64()?;
                let intake_time_ms = reader.u64()?;
                let expires_at_ms = reader.u64()?;
                let receipt = snapshot_decode_receipt(&mut reader)?;
                HostedArchiveDelta::RetainPending {
                    scope,
                    request_id,
                    input_digest,
                    package_digest,
                    package_len,
                    intake_time_ms,
                    expires_at_ms,
                    receipt,
                }
            }
            3 => {
                let scope = HostedScope::decode(&mut reader)?;
                let proof_id = reader.k()?;
                HostedArchiveDelta::ReconcileArchive { scope, proof_id }
            }
            4 => {
                let scope = HostedScope::decode(&mut reader)?;
                let request_id = snapshot_request_id(&mut reader)?;
                let input_digest = reader.k()?;
                let export_revision = reader.u64()?;
                let proof_count = snapshot_count(
                    &mut reader,
                    MAX_SELECTED_PROOFS_PER_EXPORT,
                    "selected proofs per export",
                )?;
                if proof_count == 0 {
                    return Err(HostedArchiveError::ResourceLimit(
                        "selected proofs per export",
                    ));
                }
                let mut proof_ids = Vec::with_capacity(proof_count);
                for _ in 0..proof_count {
                    proof_ids.push(reader.k()?);
                }
                let aggregate_bytes = reader.u64()?;
                let object_count = usize::try_from(reader.u64()?)
                    .map_err(|_| HostedArchiveError::ResourceLimit("export object count"))?;
                let export_digest = reader.k()?;
                HostedArchiveDelta::CreateExport {
                    scope,
                    request_id,
                    input_digest,
                    receipt: ExportReceipt {
                        export_revision,
                        proof_ids,
                        aggregate_bytes,
                        object_count,
                        export_digest,
                    },
                }
            }
            5 => {
                let scope = HostedScope::decode(&mut reader)?;
                let cancelled_at_ms = reader.u64()?;
                let export_cutoff_ms = reader.u64()?;
                HostedArchiveDelta::CancelService {
                    scope,
                    cancelled_at_ms,
                    export_cutoff_ms,
                }
            }
            6 => {
                let scope = HostedScope::decode(&mut reader)?;
                let deleted_at_ms = reader.u64()?;
                let proof_count = snapshot_count(&mut reader, 65_536, "purged proofs")?;
                let mut purged_proofs = Vec::with_capacity(proof_count);
                for _ in 0..proof_count {
                    let proof_id = reader.k()?;
                    let expires_at_ms = reader.u64()?;
                    purged_proofs.push((proof_id, expires_at_ms));
                }
                let export_count = snapshot_count(&mut reader, 65_536, "purged exports")?;
                let mut purged_export_requests = Vec::with_capacity(export_count);
                for _ in 0..export_count {
                    purged_export_requests.push(snapshot_request_id(&mut reader)?);
                }
                HostedArchiveDelta::DeletionJob {
                    scope,
                    deleted_at_ms,
                    purged_proofs,
                    purged_export_requests,
                }
            }
            _ => return Err(HostedArchiveError::MalformedInput("lifecycle delta kind")),
        };
        deltas.push(delta);
    }
    reader.finish()?;
    Ok(deltas)
}
