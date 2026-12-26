//! Multi-signer batch verification APIs for [`Verifier`].

use std::collections::HashMap;
use std::sync::Arc;

use crate::crypto::sign::{verify_signatures_parallel, ParsedVerifyKey, SigTask};
use crate::crypto::{KeyId, PublicKey, Signature};
use crate::error::{DelegationError, KernelError, SigError};
use crate::identity::MAX_DELEGATION_MS;
use crate::record::{DelegationRecord, LocalOperationRecord, SignedHeader, SignedRecord};

use super::{check_header_binding, previous_operation_hash, verify_batch_size, Verifier};

/// A borrowed signed local operation paired with its already-decoded header
/// and record, allowing [`Verifier::verify_local_ops_batches_decoded`] and
/// [`Verifier::verify_local_ops_decoded`] to verify signer chains without
/// cloning [`SignedRecord`]s or decoding payloads a second time.
#[derive(Debug, Clone, Copy)]
pub struct BorrowedLocalOp<'a> {
    /// The signed operation bytes and signature.
    pub signed: &'a SignedRecord<LocalOperationRecord>,
    /// The already-decoded signed header of [`signed`](Self::signed).
    pub header: &'a SignedHeader,
    /// The already-decoded local operation record of [`signed`](Self::signed).
    pub record: &'a LocalOperationRecord,
}

/// A per-signer slice of borrowed local operations paired with its signer
/// [`PublicKey`] and an optional checkpoint-anchored initial `Op_Log_Head_Hash`.
type SeededLocalOpBatch<'a, 'b> = (&'a [BorrowedLocalOp<'b>], &'a PublicKey, Option<&'a [u8]>);

struct PendingLocalOp<'a> {
    batch_idx: usize,
    position: u64,
    key: Arc<ParsedVerifyKey>,
    payload: &'a [u8],
    signature: &'a Signature,
}

fn flush_pending_local_ops(
    pending: &mut Vec<PendingLocalOp<'_>>,
    results: &mut [Result<(), (u64, KernelError)>],
) {
    if pending.is_empty() {
        return;
    }
    let sig_tasks: Vec<SigTask<'_>> = pending
        .iter()
        .map(|item| SigTask {
            key: &item.key,
            payload: item.payload,
            signature: item.signature,
        })
        .collect();
    let sig_results = verify_signatures_parallel(&sig_tasks);
    for (item, sig_res) in pending.drain(..).zip(sig_results) {
        if let Err(sig_err) = sig_res
            && let Some(slot) = results.get_mut(item.batch_idx)
            && slot.is_ok()
        {
            *slot = Err((item.position, sig_err.into()));
        }
    }
}

impl Verifier {
    /// Checks a batch of signed delegations (Requirements 11.6, 11.8) in
    /// parallel, reusing parsed delegator verification keys across entries and
    /// preserving exact [`verify_delegation`](crate::identity::verify_delegation)
    /// semantics and input order.
    ///
    /// For each `(signed, delegator)` pair: decodes the delegation payload,
    /// verifies that the record names `delegator`, checks the verifier's
    /// profile and signed-header binding, verifies all queued signatures in a
    /// single parallel batch, and enforces [`MAX_DELEGATION_MS`].
    pub fn verify_delegations_batch(
        &self,
        items: &[(&SignedRecord<DelegationRecord>, &PublicKey)],
    ) -> Vec<Result<DelegationRecord, KernelError>> {
        if items.is_empty() {
            return Vec::new();
        }
        struct PendingDelegation<'a> {
            index: usize,
            record: DelegationRecord,
            key: Arc<ParsedVerifyKey>,
            payload: &'a [u8],
            signature: &'a Signature,
        }

        let mut results: Vec<Option<Result<DelegationRecord, KernelError>>> =
            Vec::with_capacity(items.len());
        results.resize_with(items.len(), || None);
        let mut key_cache: HashMap<KeyId, Arc<ParsedVerifyKey>> = HashMap::new();
        let mut pending: Vec<PendingDelegation<'_>> = Vec::with_capacity(items.len());

        for (index, &(signed, delegator)) in items.iter().enumerate() {
            let decoded = match signed.decode_payload() {
                Ok(p) => p,
                Err(e) => {
                    if let Some(slot) = results.get_mut(index) {
                        *slot = Some(Err(e.into()));
                    }
                    continue;
                }
            };
            let parsed_key = key_cache
                .entry(delegator.key_id())
                .or_insert_with(|| Arc::new(ParsedVerifyKey::from_public_key(delegator)));
            if decoded.record.delegator != parsed_key.key_id() {
                if let Some(slot) = results.get_mut(index) {
                    *slot = Some(Err(DelegationError::BadSignature.into()));
                }
                continue;
            }
            if decoded.header.profile != self.profile {
                if let Some(slot) = results.get_mut(index) {
                    *slot = Some(Err(KernelError::ProfileMismatch {
                        expected: self.profile,
                        found: decoded.header.profile.id().to_vec(),
                    }));
                }
                continue;
            }
            if let Err(err) = check_header_binding(&decoded.header, parsed_key, &signed.signature) {
                let mapped = match err {
                    KernelError::Signature(_) => DelegationError::BadSignature.into(),
                    other => other,
                };
                if let Some(slot) = results.get_mut(index) {
                    *slot = Some(Err(mapped));
                }
                continue;
            }
            pending.push(PendingDelegation {
                index,
                record: decoded.record,
                key: Arc::clone(parsed_key),
                payload: &signed.payload,
                signature: &signed.signature,
            });
        }

        let sig_tasks: Vec<SigTask<'_>> = pending
            .iter()
            .map(|item| SigTask {
                key: &item.key,
                payload: item.payload,
                signature: item.signature,
            })
            .collect();
        let sig_results = verify_signatures_parallel(&sig_tasks);

        for (item, sig_res) in pending.into_iter().zip(sig_results) {
            let outcome = match sig_res {
                Err(_) => Err(DelegationError::BadSignature.into()),
                Ok(()) => {
                    if item.record.expiry.saturating_sub(item.record.not_before) > MAX_DELEGATION_MS
                    {
                        Err(DelegationError::TooLong.into())
                    } else {
                        Ok(item.record)
                    }
                }
            };
            if let Some(slot) = results.get_mut(item.index) {
                *slot = Some(outcome);
            }
        }

        results
            .into_iter()
            .map(|slot| slot.unwrap_or_else(|| Err(DelegationError::BadSignature.into())))
            .collect()
    }

    fn check_local_op_phase1_with_expected_prev(
        &self,
        signed: &SignedRecord<LocalOperationRecord>,
        header: &SignedHeader,
        record: &LocalOperationRecord,
        expected_prev: &[u8],
        position: u64,
        parsed_key: &ParsedVerifyKey,
    ) -> Result<(), KernelError> {
        if record.previous != expected_prev {
            return Err(KernelError::BrokenChain { position });
        }
        if record.signer != parsed_key.key_id() {
            return Err(SigError::KeyIdMismatch.into());
        }
        if header.profile != self.profile {
            return Err(KernelError::ProfileMismatch {
                expected: self.profile,
                found: header.profile.id().to_vec(),
            });
        }
        check_header_binding(header, parsed_key, &signed.signature)
    }

    fn check_local_op_phase1(
        &self,
        signed: &SignedRecord<LocalOperationRecord>,
        header: &SignedHeader,
        record: &LocalOperationRecord,
        previous: Option<&SignedRecord<LocalOperationRecord>>,
        position: u64,
        parsed_key: &ParsedVerifyKey,
    ) -> Result<(), KernelError> {
        let expected_prev = previous_operation_hash(previous, self.alg);
        self.check_local_op_phase1_with_expected_prev(
            signed,
            header,
            record,
            &expected_prev,
            position,
            parsed_key,
        )
    }

    /// Checks multiple signers' local operation chains in parallel, pooling
    /// signature verifications across signers in bounded chunks and caching
    /// each distinct signer's parsed verification key.
    ///
    /// Returns one result per input batch in input order. A failing batch
    /// reports `(position, error)` for its earliest failing record, preserving
    /// exact [`verify_local_ops`](Self::verify_local_ops) error precedence.
    pub fn verify_local_ops_batches(
        &self,
        batches: &[(&[SignedRecord<LocalOperationRecord>], &PublicKey)],
    ) -> Vec<Result<(), (u64, KernelError)>> {
        if batches.is_empty() {
            return Vec::new();
        }
        let batch_size = verify_batch_size();
        let mut results: Vec<Result<(), (u64, KernelError)>> = Vec::with_capacity(batches.len());
        results.resize_with(batches.len(), || Ok(()));
        let mut key_cache: HashMap<KeyId, Arc<ParsedVerifyKey>> = HashMap::new();
        let mut pending: Vec<PendingLocalOp<'_>> = Vec::with_capacity(batch_size);
        let mut phase1_errs: Vec<(usize, u64, KernelError)> = Vec::new();

        for (batch_idx, &(ops, signer_key)) in batches.iter().enumerate() {
            if ops.is_empty() {
                continue;
            }
            let parsed_key = Arc::clone(
                key_cache
                    .entry(signer_key.key_id())
                    .or_insert_with(|| Arc::new(ParsedVerifyKey::from_public_key(signer_key))),
            );
            let mut previous: Option<&SignedRecord<LocalOperationRecord>> = None;
            let mut position: u64 = 0;

            for op in ops {
                let decoded = match op.decode_payload() {
                    Ok(p) => p,
                    Err(e) => {
                        phase1_errs.push((batch_idx, position, e.into()));
                        break;
                    }
                };
                if let Err(err) = self.check_local_op_phase1(
                    op,
                    &decoded.header,
                    &decoded.record,
                    previous,
                    position,
                    &parsed_key,
                ) {
                    phase1_errs.push((batch_idx, position, err));
                    break;
                }
                pending.push(PendingLocalOp {
                    batch_idx,
                    position,
                    key: Arc::clone(&parsed_key),
                    payload: &op.payload,
                    signature: &op.signature,
                });
                previous = Some(op);
                position = position.saturating_add(1);

                if pending.len() >= batch_size {
                    flush_pending_local_ops(&mut pending, &mut results);
                    if results.get(batch_idx).is_some_and(Result::is_err) {
                        break;
                    }
                }
            }
        }

        flush_pending_local_ops(&mut pending, &mut results);

        for (batch_idx, position, err) in phase1_errs {
            if let Some(slot) = results.get_mut(batch_idx)
                && slot.is_ok()
            {
                *slot = Err((position, err));
            }
        }

        results
    }

    /// [`verify_local_ops_batches`](Self::verify_local_ops_batches) over
    /// borrowed records with already-decoded headers and payloads, avoiding
    /// cloning [`SignedRecord`] vectors and avoiding redundant payload decoding.
    ///
    /// Preserves exact [`verify_local_ops`](Self::verify_local_ops) error
    /// precedence and input batch ordering.
    pub fn verify_local_ops_batches_decoded(
        &self,
        batches: &[(&[BorrowedLocalOp<'_>], &PublicKey)],
    ) -> Vec<Result<(), (u64, KernelError)>> {
        let seeded: Vec<SeededLocalOpBatch<'_, '_>> =
            batches.iter().map(|&(ops, key)| (ops, key, None)).collect();
        self.verify_local_ops_batches_decoded_with_heads(&seeded)
    }

    /// Like [`verify_local_ops_batches_decoded`](Self::verify_local_ops_batches_decoded),
    /// but allows each signer batch to start from an optional prior
    /// `Op_Log_Head_Hash` anchored by a verified `CHECKPOINT` (defaulting to
    /// the all-zero hash when `None`).
    #[allow(clippy::type_complexity)]
    pub fn verify_local_ops_batches_decoded_with_heads(
        &self,
        batches: &[(&[BorrowedLocalOp<'_>], &PublicKey, Option<&[u8]>)],
    ) -> Vec<Result<(), (u64, KernelError)>> {
        if batches.is_empty() {
            return Vec::new();
        }
        let batch_size = verify_batch_size();
        let mut results: Vec<Result<(), (u64, KernelError)>> = Vec::with_capacity(batches.len());
        results.resize_with(batches.len(), || Ok(()));
        let mut key_cache: HashMap<KeyId, Arc<ParsedVerifyKey>> = HashMap::new();
        let mut pending: Vec<PendingLocalOp<'_>> = Vec::with_capacity(batch_size);
        let mut phase1_errs: Vec<(usize, u64, KernelError)> = Vec::new();
        let zero_head = self.alg.zero();

        for (batch_idx, &(ops, signer_key, initial_head)) in batches.iter().enumerate() {
            if ops.is_empty() {
                continue;
            }
            let parsed_key = Arc::clone(
                key_cache
                    .entry(signer_key.key_id())
                    .or_insert_with(|| Arc::new(ParsedVerifyKey::from_public_key(signer_key))),
            );
            let mut previous: Option<&SignedRecord<LocalOperationRecord>> = None;
            let mut position: u64 = 0;

            for op in ops {
                let expected_prev_owned;
                let expected_prev: &[u8] = match previous {
                    Some(prev) => {
                        expected_prev_owned = self.alg.digest(&prev.payload);
                        &expected_prev_owned
                    }
                    None => initial_head.unwrap_or(&zero_head),
                };
                if let Err(err) = self.check_local_op_phase1_with_expected_prev(
                    op.signed,
                    op.header,
                    op.record,
                    expected_prev,
                    position,
                    &parsed_key,
                ) {
                    phase1_errs.push((batch_idx, position, err));
                    break;
                }
                pending.push(PendingLocalOp {
                    batch_idx,
                    position,
                    key: Arc::clone(&parsed_key),
                    payload: &op.signed.payload,
                    signature: &op.signed.signature,
                });
                previous = Some(op.signed);
                position = position.saturating_add(1);

                if pending.len() >= batch_size {
                    flush_pending_local_ops(&mut pending, &mut results);
                    if results.get(batch_idx).is_some_and(Result::is_err) {
                        break;
                    }
                }
            }
        }

        flush_pending_local_ops(&mut pending, &mut results);

        for (batch_idx, position, err) in phase1_errs {
            if let Some(slot) = results.get_mut(batch_idx)
                && slot.is_ok()
            {
                *slot = Err((position, err));
            }
        }

        results
    }
}
