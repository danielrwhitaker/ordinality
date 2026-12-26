//! Shared unit-test builders for `pqvcs-kernel`.

#![allow(dead_code)]

use pqvcs_kernel_primitives::crypto::{KeyId, KeyPair, Profile, SigAlgorithm};
use pqvcs_kernel_primitives::record::{
    ApprovalRecord, ApproverRole, IdentityChange, IdentityRecord, SignedHeader,
};

pub(crate) fn identity_rec(
    account: &[u8],
    subject: &KeyPair,
    change: IdentityChange,
) -> IdentityRecord {
    IdentityRecord {
        account: account.to_vec(),
        subject: subject.key_id(),
        change,
        client_time: 0,
    }
}

pub(crate) fn approval(entry_id: &[u8], role: ApproverRole) -> ApprovalRecord {
    ApprovalRecord {
        approved: entry_id.to_vec(),
        role,
        client_time: 0,
    }
}

pub(crate) fn strict_header() -> SignedHeader {
    SignedHeader {
        profile: Profile::Strict,
        alg: SigAlgorithm::MlDsa87,
        component_key_ids: vec![KeyId([2; 48])],
    }
}
