use std::sync::OnceLock;

use pqvcs_server_foundation::rec_codec::TypedId;

use super::{DisposalRecord, PhysicalDisposalError, FRAME_CRC_LEN, MAX_COPY_ACK_BYTES};

const U64_ENCODED_LEN: usize = 8;
const LENGTH_PREFIX_LEN: usize = 4;
const COPY_ID_LEN: usize = 16;
const ACK_KEY_LEN: usize = 48;
const MAX_HOLD_DIGEST_LEN: usize = 64;
const FIXED_U64_FIELD_COUNT: usize = 9;

fn max_outcome_fixed_frame_overhead() -> usize {
    static FIXED_OVERHEAD: OnceLock<usize> = OnceLock::new();
    *FIXED_OVERHEAD.get_or_init(|| {
        const FIXED_BODY_BYTES: usize = FIXED_U64_FIELD_COUNT * U64_ENCODED_LEN
            + (LENGTH_PREFIX_LEN + COPY_ID_LEN)
            + (LENGTH_PREFIX_LEN + ACK_KEY_LEN)
            + (LENGTH_PREFIX_LEN + MAX_HOLD_DIGEST_LEN)
            + (LENGTH_PREFIX_LEN + MAX_COPY_ACK_BYTES);
        const FRAME_ENVELOPE_BYTES: usize = LENGTH_PREFIX_LEN + FRAME_CRC_LEN;
        const TOTAL_FIXED_OVERHEAD: usize = FIXED_BODY_BYTES + FRAME_ENVELOPE_BYTES;
        TOTAL_FIXED_OVERHEAD
    })
}

fn encoded_bytes_len(len: usize) -> Result<usize, PhysicalDisposalError> {
    u32::try_from(len).map_err(|_| PhysicalDisposalError::InvalidInput("frame bound"))?;
    LENGTH_PREFIX_LEN
        .checked_add(len)
        .ok_or(PhysicalDisposalError::InvalidInput(
            "journal length overflow",
        ))
}

fn encoded_id_len(id: &TypedId) -> Result<usize, PhysicalDisposalError> {
    let alg_len = encoded_bytes_len(id.alg.name().len())?;
    let digest_len = encoded_bytes_len(id.digest.len())?;
    alg_len
        .checked_add(digest_len)
        .ok_or(PhysicalDisposalError::InvalidInput(
            "journal length overflow",
        ))
}

pub(super) fn max_outcome_frame_len(
    intent: &DisposalRecord,
) -> Result<usize, PhysicalDisposalError> {
    let fixed = max_outcome_fixed_frame_overhead();
    let original_len = encoded_id_len(&intent.original)?;
    let intent_payload_len = encoded_id_len(&intent.intent_payload)?;
    let copy_path_len = encoded_bytes_len(intent.copy_path.len())?;
    let total = fixed
        .checked_add(original_len)
        .and_then(|len| len.checked_add(intent_payload_len))
        .and_then(|len| len.checked_add(copy_path_len))
        .ok_or(PhysicalDisposalError::InvalidInput(
            "journal length overflow",
        ))?;
    let body_len = total
        .checked_sub(LENGTH_PREFIX_LEN)
        .and_then(|len| len.checked_sub(FRAME_CRC_LEN))
        .ok_or(PhysicalDisposalError::InvalidInput("frame bound"))?;
    u32::try_from(body_len).map_err(|_| PhysicalDisposalError::InvalidInput("frame bound"))?;
    Ok(total)
}
