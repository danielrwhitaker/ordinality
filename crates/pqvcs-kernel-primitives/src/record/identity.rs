//! Identity and approval records (Requirements 11.1, 11.3).
//!
//! **IdentityRecord** (`pqvcs/identity/v1`), after the signed header:
//!
//! | # | Field | Encoding |
//! | --- | --- | --- |
//! | 1 | kind | u64: 1 first-device enrollment, 2 device addition, 3 rotation, 4 expiry, 5 revocation |
//! | 2 | account ID | bytes |
//! | 3 | subject Key_ID | bytes (48) |
//! | 4 | subject public key | Typed_Public_Key: algorithm ID (bytes), then key (bytes); both absent for expiry and revocation |
//! | 5 | retired Key_ID | bytes (48), rotation only; absent otherwise |
//! | 6 | suspected-compromise time | u64 present flag (0 or 1), then u64 time (0 when the flag is 0); revocation only |
//! | 7 | client time | u64 |
//!
//! **ApprovalRecord** (`pqvcs/approval/v1`), after the signed header: approved
//! Entry_ID (bytes), approver role (u64: 1 account device, 2 org admin),
//! client time (u64).
//!
//! The decoder enforces which fields each kind carries, so every record has
//! exactly one encoding. A carried key is rebuilt with the binding it names,
//! must hash to the subject Key_ID, and must belong to the signed header's
//! profile (Requirements 5.9, 5.10). No other binding is ever tried.

use crate::crypto::{KeyId, PublicKey};
use crate::encoding::{Decoder, DomainTag, Encoder};
use crate::error::DecodeError;
use crate::record::action::decode_key_id;
use crate::record::{Signable, SignedHeader};

/// What an identity record does, with the fields that kind carries.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum IdentityChange {
    /// 1: an account's first device key, self-signed by that key.
    FirstDeviceEnrollment {
        /// The new key, with the algorithm it is bound to. Its Key_ID is the subject Key_ID.
        public_key: PublicKey,
    },
    /// 2: another device key for an existing account.
    DeviceAddition {
        /// The new key, with the algorithm it is bound to. Its Key_ID is the subject Key_ID.
        public_key: PublicKey,
    },
    /// 3: replaces a key; the new key is added and the old one retired at one index.
    Rotation {
        /// The new key, with the algorithm it is bound to. Its Key_ID is the subject Key_ID.
        public_key: PublicKey,
        /// The Key_ID of the key being retired.
        retired: KeyId,
    },
    /// 4: the subject key expires.
    Expiry,
    /// 5: the subject key is revoked.
    Revocation {
        /// When the key may first have been compromised, in milliseconds since
        /// the Unix epoch (Requirement 11.3).
        suspected_compromise: Option<u64>,
    },
}

impl IdentityChange {
    /// The key this change adds, if any.
    pub fn public_key(&self) -> Option<&PublicKey> {
        match self {
            Self::FirstDeviceEnrollment { public_key }
            | Self::DeviceAddition { public_key }
            | Self::Rotation { public_key, .. } => Some(public_key),
            Self::Expiry | Self::Revocation { .. } => None,
        }
    }

    /// The encoded kind code.
    pub fn kind_code(&self) -> u64 {
        match self {
            Self::FirstDeviceEnrollment { .. } => 1,
            Self::DeviceAddition { .. } => 2,
            Self::Rotation { .. } => 3,
            Self::Expiry => 4,
            Self::Revocation { .. } => 5,
        }
    }
}

/// An identity record (Requirement 11.1).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IdentityRecord {
    /// The account the subject key belongs to.
    pub account: Vec<u8>,
    /// The Key_ID of the key the record is about.
    pub subject: KeyId,
    /// The kind and its fields.
    pub change: IdentityChange,
    /// Client time in milliseconds since the Unix epoch. Informational only.
    pub client_time: u64,
}

impl Signable for IdentityRecord {
    const TAG: DomainTag = DomainTag::IDENTITY;

    fn encode_fields(&self, e: &mut Encoder) {
        let (public_key, retired, compromise) = match &self.change {
            IdentityChange::FirstDeviceEnrollment { public_key }
            | IdentityChange::DeviceAddition { public_key } => (Some(public_key), None, None),
            IdentityChange::Rotation {
                public_key,
                retired,
            } => (Some(public_key), Some(retired), None),
            IdentityChange::Expiry => (None, None, None),
            IdentityChange::Revocation {
                suspected_compromise,
            } => (None, None, *suspected_compromise),
        };
        e.u64(self.change.kind_code());
        e.bytes(&self.account);
        e.bytes(self.subject.as_bytes());
        PublicKey::encode_optional_typed_into(public_key, e);
        e.optional(retired.map(|k| k.as_bytes().as_slice()));
        match compromise {
            Some(t) => {
                e.u64(1);
                e.u64(t);
            }
            None => {
                e.u64(0);
                e.u64(0);
            }
        }
        e.u64(self.client_time);
    }

    fn decode_fields(d: &mut Decoder<'_>) -> Result<Self, DecodeError> {
        let invalid = |field| DecodeError::InvalidValue { field };
        let kind = d.u64()?;
        let account = d.bytes()?.to_vec();
        let subject = decode_key_id(d, "subject key id")?;
        let public_key = PublicKey::decode_optional_typed_from(d)?;
        let retired = match d.optional()? {
            Some(b) => Some(KeyId::from_slice(b).ok_or(invalid("retired key id"))?),
            None => None,
        };
        let flag = d.u64()?;
        let time = d.u64()?;
        let compromise = match (flag, time) {
            (0, 0) => None,
            (1, t) => Some(t),
            _ => return Err(invalid("suspected-compromise time")),
        };
        let client_time = d.u64()?;
        let change = match (kind, public_key, retired, compromise) {
            (1, Some(public_key), None, None) => {
                IdentityChange::FirstDeviceEnrollment { public_key }
            }
            (2, Some(public_key), None, None) => IdentityChange::DeviceAddition { public_key },
            (3, Some(public_key), Some(retired), None) => IdentityChange::Rotation {
                public_key,
                retired,
            },
            (4, None, None, None) => IdentityChange::Expiry,
            (5, None, None, suspected_compromise) => IdentityChange::Revocation {
                suspected_compromise,
            },
            (1..=5, ..) => return Err(invalid("identity fields for kind")),
            _ => return Err(invalid("identity kind")),
        };
        if let Some(pk) = change.public_key()
            && pk.key_id() != subject
        {
            return Err(invalid("subject public key"));
        }
        Ok(Self {
            account,
            subject,
            change,
            client_time,
        })
    }

    fn check_header(&self, header: &SignedHeader) -> Result<(), DecodeError> {
        match self.change.public_key() {
            Some(pk) if pk.profile() != header.profile => Err(DecodeError::InvalidValue {
                field: "public key profile",
            }),
            _ => Ok(()),
        }
    }
}

/// Who approves (Requirement 11.2).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ApproverRole {
    /// 1: a device key of the same account.
    AccountDevice,
    /// 2: an admin key from the organization recovery policy.
    OrgAdmin,
}

impl ApproverRole {
    /// The encoded code.
    pub fn code(&self) -> u64 {
        match self {
            Self::AccountDevice => 1,
            Self::OrgAdmin => 2,
        }
    }

    /// The role with this code.
    pub fn from_code(code: u64) -> Option<Self> {
        [Self::AccountDevice, Self::OrgAdmin]
            .into_iter()
            .find(|r| r.code() == code)
    }
}

/// An approval of another record, named by its Entry_ID.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ApprovalRecord {
    /// The Entry_ID of the approved record (a payload hash, never a signature hash).
    pub approved: Vec<u8>,
    /// The approver's role.
    pub role: ApproverRole,
    /// Client time in milliseconds since the Unix epoch. Informational only.
    pub client_time: u64,
}

impl Signable for ApprovalRecord {
    const TAG: DomainTag = DomainTag::APPROVAL;

    fn encode_fields(&self, e: &mut Encoder) {
        e.bytes(&self.approved);
        e.u64(self.role.code());
        e.u64(self.client_time);
    }

    fn decode_fields(d: &mut Decoder<'_>) -> Result<Self, DecodeError> {
        let approved = d.bytes()?.to_vec();
        let role = ApproverRole::from_code(d.u64()?).ok_or(DecodeError::InvalidValue {
            field: "approver role",
        })?;
        let client_time = d.u64()?;
        Ok(Self {
            approved,
            role,
            client_time,
        })
    }
}
