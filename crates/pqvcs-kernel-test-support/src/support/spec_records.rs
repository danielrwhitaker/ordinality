//! Maps generated signed records into the reference encoder's vocabulary,
//! following design.md "Data Models" field by field.
//!
//! This reads struct fields and matches enum variants only. Every code, ID
//! string and field order is written out here from the spec; nothing calls a
//! kernel encoding, ID or code function. Mounted from `integration/support/mod.rs`.

#![allow(dead_code)]

use pqvcs_kernel::crypto::{Profile, PublicKey, SigAlgorithm};
use pqvcs_kernel::hash::{HashAlgorithm, ObjectId};
use pqvcs_kernel::record::{
    ActionRecord, ActionType, ApprovalRecord, ApproverRole, DelegationRecord, IdentityChange,
    IdentityRecord, LocalOperationRecord, SignedHeader,
};

use crate::reference::encoding::Field;
use crate::reference::keys as spec;

/// The spec name of a hash algorithm.
pub fn alg_name(alg: HashAlgorithm) -> &'static str {
    match alg {
        HashAlgorithm::Sha384 => "sha384",
        HashAlgorithm::Sha512 => "sha512",
    }
}

/// A domain tag followed by its NUL terminator byte.
pub fn tag_prefix(tag: &str) -> Vec<u8> {
    let mut prefix = tag.as_bytes().to_vec();
    prefix.push(0);
    prefix
}

/// An Object_ID inside an encoding: algorithm name, then raw digest.
pub fn object_id(id: &ObjectId) -> Vec<Field> {
    vec![
        Field::Bytes(alg_name(id.alg()).as_bytes().to_vec()),
        Field::Bytes(id.digest().to_vec()),
    ]
}

/// A list of Object_IDs.
pub fn object_ids(ids: &[ObjectId]) -> Field {
    Field::List(ids.iter().map(object_id).collect())
}

/// A list of byte strings.
pub(crate) fn byte_list(items: &[Vec<u8>]) -> Field {
    Field::List(
        items
            .iter()
            .map(|b| vec![Field::Bytes(b.clone())])
            .collect(),
    )
}

/// A list of integers.
pub(crate) fn u64_list(items: &[u64]) -> Field {
    Field::List(items.iter().map(|v| vec![Field::U64(*v)]).collect())
}

/// An optional byte string: absent is a zero-length byte string.
pub(crate) fn optional(b: &Option<Vec<u8>>) -> Field {
    match b {
        Some(b) => Field::Bytes(b.clone()),
        None => Field::Absent,
    }
}

/// The spec's profile ID.
pub(crate) fn profile_id(p: Profile) -> &'static str {
    match p {
        Profile::Default => spec::PROFILE_DEFAULT,
        Profile::Strict => spec::PROFILE_STRICT,
    }
}

/// The spec's algorithm ID.
pub fn sig_alg_id(a: SigAlgorithm) -> &'static str {
    match a {
        SigAlgorithm::CompositeMlDsa87EcdsaP384 => spec::ALG_RFC,
        SigAlgorithm::InterimMlDsa87EcdsaP384 => spec::ALG_INTERIM,
        SigAlgorithm::MlDsa87 => spec::ALG_STRICT,
    }
}

/// A Typed_Public_Key: the spec's algorithm ID, then the ML-DSA key followed by
/// the ECDSA point for composite keys (Requirements 5.5, 5.9).
pub fn typed_key(pk: &PublicKey) -> Vec<Field> {
    let mut key = pk.mldsa().to_vec();
    if let Some(e) = pk.ecdsa() {
        key.extend_from_slice(e);
    }
    vec![
        Field::Bytes(sig_alg_id(pk.alg()).as_bytes().to_vec()),
        Field::Bytes(key),
    ]
}

/// Signed header fields H2 to H4.
pub fn header(h: &SignedHeader) -> Vec<Field> {
    vec![
        Field::Bytes(profile_id(h.profile).as_bytes().to_vec()),
        Field::Bytes(sig_alg_id(h.alg).as_bytes().to_vec()),
        Field::List(
            h.component_key_ids
                .iter()
                .map(|id| vec![Field::Bytes(id.0.to_vec())])
                .collect(),
        ),
    ]
}

/// Action type codes from design.md (Requirement 8.5).
pub(crate) fn action_type_code(t: ActionType) -> u64 {
    match t {
        ActionType::Land => 1,
        ActionType::Review => 2,
        ActionType::Approval => 3,
        ActionType::PermissionChange => 4,
        ActionType::AgentRunStart => 5,
        ActionType::Redaction => 6,
        ActionType::Undo => 7,
        ActionType::QuarantineDecision => 8,
        ActionType::Attestation => 9,
        ActionType::KeyChange => 10,
    }
}

/// ActionRecord fields after the header, in the Requirement 8.1 order.
pub fn action(r: &ActionRecord) -> Vec<Field> {
    let mut f = vec![
        Field::U64(action_type_code(r.action_type)),
        Field::Bytes(r.actor.0.to_vec()),
        Field::Bytes(r.device.clone()),
        optional(&r.delegation),
        optional(&r.agent_run),
        Field::Bytes(r.scope.repository.clone()),
        byte_list(&r.scope.paths),
    ];
    match &r.base {
        Some(b) => f.extend([Field::U64(b.index), Field::Bytes(b.entry_id.clone())]),
        None => f.extend([Field::U64(0), Field::Absent]),
    }
    f.push(object_ids(&r.inputs));
    f.push(object_ids(&r.outputs));
    match &r.intent {
        Some(id) => f.extend(object_id(id)),
        None => f.push(Field::Absent),
    }
    f.push(Field::U64(r.client_time));
    f
}

/// IdentityRecord fields after the header: kind, account, subject, public key
/// (absent for expiry and revocation), retired Key_ID (rotation only),
/// suspected-compromise flag and time (revocation only), client time.
pub fn identity(r: &IdentityRecord) -> Vec<Field> {
    let (kind, pk, retired, compromise) = match &r.change {
        IdentityChange::FirstDeviceEnrollment { public_key } => (1, Some(public_key), None, None),
        IdentityChange::DeviceAddition { public_key } => (2, Some(public_key), None, None),
        IdentityChange::Rotation {
            public_key,
            retired,
        } => (3, Some(public_key), Some(retired), None),
        IdentityChange::Expiry => (4, None, None, None),
        IdentityChange::Revocation {
            suspected_compromise,
        } => (5, None, None, *suspected_compromise),
    };
    let (flag, time) = match compromise {
        Some(t) => (1, t),
        None => (0, 0),
    };
    let mut f = vec![
        Field::U64(kind),
        Field::Bytes(r.account.clone()),
        Field::Bytes(r.subject.0.to_vec()),
        // Typed_Public_Key: two byte strings, both empty when absent.
    ];
    match pk {
        Some(pk) => f.extend(typed_key(pk)),
        None => f.extend([Field::Absent, Field::Absent]),
    }
    f.extend([
        retired.map_or(Field::Absent, |k| Field::Bytes(k.0.to_vec())),
        Field::U64(flag),
        Field::U64(time),
        Field::U64(r.client_time),
    ]);
    f
}

/// ApprovalRecord fields after the header: approved Entry_ID, role (1 account
/// device, 2 org admin), client time.
pub fn approval(r: &ApprovalRecord) -> Vec<Field> {
    let role = match r.role {
        ApproverRole::AccountDevice => 1,
        ApproverRole::OrgAdmin => 2,
    };
    vec![
        Field::Bytes(r.approved.clone()),
        Field::U64(role),
        Field::U64(r.client_time),
    ]
}

/// DelegationRecord fields after the header, in the Requirement 11.4 order.
pub fn delegation(r: &DelegationRecord) -> Vec<Field> {
    let mut f = vec![Field::Bytes(r.delegator.0.to_vec())];
    f.extend(typed_key(&r.agent_public_key));
    f.extend([
        Field::Bytes(r.workload.clone()),
        Field::Bytes(r.agent_run.clone()),
        Field::List(
            r.scopes
                .iter()
                .map(|s| {
                    let codes: Vec<u64> = s.actions.iter().map(|a| action_type_code(*a)).collect();
                    vec![
                        Field::Bytes(s.repository.clone()),
                        byte_list(&s.patterns),
                        u64_list(&codes),
                    ]
                })
                .collect(),
        ),
        Field::U64(r.not_before),
        Field::U64(r.expiry),
    ]);
    f
}

/// LocalOperationRecord fields after the header, in the Requirement 12.1 order.
pub fn local_operation(r: &LocalOperationRecord) -> Vec<Field> {
    vec![
        Field::U64(r.operation_type),
        Field::Bytes(r.repository.clone()),
        Field::Bytes(r.signer.0.to_vec()),
        optional(&r.delegation),
        optional(&r.agent_run),
        Field::Bytes(r.previous.clone()),
        object_ids(&r.inputs),
        object_ids(&r.outputs),
        Field::U64(r.client_time),
    ]
}
