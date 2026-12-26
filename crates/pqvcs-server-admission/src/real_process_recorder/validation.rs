use pqvcs_server_foundation::rec_codec::TypedId;
use pqvcs_server_hosted_types::prepare::HeadPosition;
use pqvcs_server_ops::envelope_v2::NativeHash;

use super::{
    InvocationOperation, OperationClass, RealProcessRecorderError, RealProcessRecorderErrorKind,
    RealProcessRecorderLimits, RealProcessRunMetadata, ResponseObservation, ResponseOutcomeClass,
    MAX_RECORD_BYTES,
};

pub(super) fn malformed(field: &'static str, position: usize) -> RealProcessRecorderError {
    RealProcessRecorderError::new(
        RealProcessRecorderErrorKind::MalformedInput,
        field,
        position,
    )
}

pub(super) fn bound_error(field: &'static str, position: usize) -> RealProcessRecorderError {
    RealProcessRecorderError::new(
        RealProcessRecorderErrorKind::BoundsExceeded,
        field,
        position,
    )
}

pub(super) fn validate_label(
    bytes: &[u8],
    field: &'static str,
    limits: RealProcessRecorderLimits,
) -> Result<(), RealProcessRecorderError> {
    if bytes.is_empty() {
        return Err(malformed(field, 0));
    }
    if bytes.len() > limits.max_label_bytes {
        return Err(bound_error(field, 0));
    }
    Ok(())
}

pub(super) fn validate_typed_id(
    id: &TypedId,
    native: NativeHash,
    field: &'static str,
    position: usize,
) -> Result<(), RealProcessRecorderError> {
    if id.alg != native.hash_alg() || id.digest.len() != id.alg.width() {
        return Err(malformed(field, position));
    }
    Ok(())
}

pub(super) fn validate_head(
    head: &HeadPosition,
    native: NativeHash,
    position: usize,
) -> Result<(), RealProcessRecorderError> {
    let width = native.hash_alg().width();
    if head.index == 0 {
        if !head.entry_id.is_empty() {
            return Err(malformed("head", position));
        }
    } else if head.entry_id.len() != width {
        return Err(malformed("head.entry_id", position));
    }
    Ok(())
}

#[doc(hidden)]
pub fn validate_limits(limits: RealProcessRecorderLimits) -> Result<(), RealProcessRecorderError> {
    if limits.max_events == 0
        || limits.max_payload_bytes == 0
        || limits.max_pin_bytes == 0
        || limits.max_label_bytes == 0
    {
        return Err(bound_error("limits", 0));
    }
    if limits.max_history_bytes == 0 || limits.max_history_bytes > MAX_RECORD_BYTES {
        return Err(bound_error("max_history_bytes", 0));
    }
    Ok(())
}

#[doc(hidden)]
pub fn validate_metadata(
    metadata: &RealProcessRunMetadata,
    limits: RealProcessRecorderLimits,
) -> Result<(), RealProcessRecorderError> {
    if metadata.run_id.iter().all(|byte| *byte == 0) {
        return Err(malformed("run_id", 0));
    }
    validate_label(&metadata.profile, "profile", limits)?;
    validate_label(&metadata.run_seed, "run_seed", limits)?;
    validate_label(&metadata.server_version, "server_version", limits)?;
    validate_label(&metadata.client_version, "client_version", limits)?;
    validate_label(&metadata.recorder_version, "recorder_version", limits)?;
    validate_label(&metadata.platform, "platform", limits)?;
    validate_typed_id(
        &metadata.fixture_digest,
        metadata.native_hash,
        "fixture_digest",
        0,
    )
}

#[doc(hidden)]
pub fn validate_operation(
    operation: &InvocationOperation,
    native: NativeHash,
    limits: RealProcessRecorderLimits,
    position: usize,
) -> Result<(), RealProcessRecorderError> {
    if let Some(head) = &operation.conditional_head {
        validate_head(&head.expected_head, native, position)?;
    }
    if let Some(id) = &operation.hold {
        validate_typed_id(id, native, "operation.hold", position)?;
    }
    if !operation.operation_label.is_empty() {
        validate_label(&operation.operation_label, "operation_label", limits)?;
    }
    let has_token = operation.idempotency.is_some();
    let has_if_match = operation.conditional_head.is_some();
    let has_hold = operation.hold.is_some();
    let has_generation = operation.expected_generation.is_some();
    let has_label = !operation.operation_label.is_empty();
    let valid_shape = match operation.class {
        OperationClass::LandSubmit | OperationClass::IdentityUpdate | OperationClass::KeyUpdate => {
            has_token && !has_hold && !has_generation && !has_label
        }
        OperationClass::StatusLookup => {
            has_token && !has_if_match && !has_hold && !has_generation && !has_label
        }
        OperationClass::PolicyUpdate => !has_token && !has_if_match && !has_hold && !has_label,
        OperationClass::HoldTransition => has_token && has_hold && !has_if_match && !has_label,
        OperationClass::SyncFetch | OperationClass::MonitorRead => {
            !has_token && !has_if_match && !has_hold && !has_generation && !has_label
        }
        OperationClass::OtherAuthenticated => {
            has_label && !has_if_match && !has_hold && !has_generation
        }
    };
    if !valid_shape {
        return Err(malformed("operation.binding", position));
    }
    Ok(())
}

#[doc(hidden)]
pub fn validate_response(
    outcome: &ResponseObservation,
    native: NativeHash,
    limits: RealProcessRecorderLimits,
    position: usize,
) -> Result<(), RealProcessRecorderError> {
    if outcome.status != 0 && !(100..=599).contains(&outcome.status) {
        return Err(malformed("outcome.status", position));
    }
    if outcome.reason_code.len() > limits.max_label_bytes {
        return Err(bound_error("outcome.reason_code", position));
    }
    if let Some(head) = &outcome.head {
        validate_head(head, native, position)?;
    }
    if let Some(id) = &outcome.receipt {
        validate_typed_id(id, native, "outcome.receipt", position)?;
    }
    if let Some(id) = &outcome.hold {
        validate_typed_id(id, native, "outcome.hold", position)?;
    }
    match outcome.class {
        ResponseOutcomeClass::Timeout
        | ResponseOutcomeClass::TransportUncertain
        | ResponseOutcomeClass::Malformed => {
            if outcome.status != 0
                || outcome.head.is_some()
                || outcome.receipt.is_some()
                || outcome.hold.is_some()
            {
                return Err(malformed("outcome", position));
            }
        }
        ResponseOutcomeClass::Accepted => {
            if !outcome.reason_code.is_empty() || outcome.hold.is_some() {
                return Err(malformed("outcome.binding", position));
            }
        }
        ResponseOutcomeClass::Held => {
            if outcome.hold.is_none() || outcome.head.is_some() || outcome.receipt.is_some() {
                return Err(malformed("outcome.hold", position));
            }
        }
        ResponseOutcomeClass::Rejected
        | ResponseOutcomeClass::Conflict
        | ResponseOutcomeClass::Pending
        | ResponseOutcomeClass::UnauthorizedOrNotFound => {
            if outcome.head.is_some() || outcome.receipt.is_some() || outcome.hold.is_some() {
                return Err(malformed("outcome.binding", position));
            }
        }
    }
    Ok(())
}
