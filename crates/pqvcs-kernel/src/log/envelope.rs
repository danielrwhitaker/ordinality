//! The server envelope (Requirements 9.1, 9.2).
//!
//! **ServerEnvelope** (`pqvcs/envelope/v1`, not signed by the client):
//!
//! | # | Field | Type |
//! | --- | --- | --- |
//! | 1 | log index | u64 |
//! | 2 | previous entry hash | bytes: the log hash of the previous encoded envelope, or the all-zero hash for index 0 |
//! | 3 | Entry_ID | bytes: the log hash of the signed payload |
//! | 4 | signature hash | bytes: the log hash of the signature bytes |
//! | 5 | server time | u64, milliseconds since the Unix epoch |
//! | 6 | Identity_Position | u64 |
//! | 7 | merge record | bytes, absent in M1 |
//!
//! The signature hash is the only kernel value that commits to signature
//! bytes (Requirement 8.6). The encoded envelope is the Merkle leaf.
use crate::encoding::{Canonical, Decoder, DomainTag, Encoder};
use crate::error::{DecodeError, PrimitiveError};

/// What the log owner adds to an entry when it accepts it.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct ServerEnvelope {
    /// The entry's log index, from 0.
    pub index: u64,
    /// The hash of the previous encoded envelope, or the all-zero hash of the
    /// log's hash length for the first entry.
    pub prev_entry_hash: Vec<u8>,
    /// The entry's Entry_ID: the hash of its signed payload.
    pub entry_id: Vec<u8>,
    /// The hash of the entry's signature bytes.
    pub sig_hash: Vec<u8>,
    /// The server time the entry was accepted at.
    pub server_time: u64,
    /// The Identity_Log size when the entry was accepted. Key state for the
    /// entry is evaluated at this position.
    pub identity_position: u64,
    /// The merge record. Always absent in M1; present values must be non-empty.
    pub merge_record: Option<Vec<u8>>,
}

impl Canonical for ServerEnvelope {
    const TAG: DomainTag = DomainTag::ENVELOPE;

    fn encode(&self) -> Result<Vec<u8>, PrimitiveError> {
        let mut e = Encoder::new(Self::TAG);
        e.u64(self.index);
        e.bytes(&self.prev_entry_hash);
        e.bytes(&self.entry_id);
        e.bytes(&self.sig_hash);
        e.u64(self.server_time);
        e.u64(self.identity_position);
        if self.merge_record.as_deref().is_some_and(<[u8]>::is_empty) {
            e.refuse("merge record is empty");
        }
        e.optional(self.merge_record.as_deref());
        e.finish()
    }

    fn decode(bytes: &[u8]) -> Result<Self, DecodeError> {
        let mut d = Decoder::new(bytes, Self::TAG)?;
        let index = d.u64()?;
        let prev_entry_hash = d.bytes()?.to_vec();
        let entry_id = d.bytes()?.to_vec();
        let sig_hash = d.bytes()?.to_vec();
        let server_time = d.u64()?;
        let identity_position = d.u64()?;
        let merge_record = d.optional()?.map(<[u8]>::to_vec);
        d.finish()?;
        Ok(Self {
            index,
            prev_entry_hash,
            entry_id,
            sig_hash,
            server_time,
            identity_position,
            merge_record,
        })
    }
}
