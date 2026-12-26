//! Key state, recovery policy and delegation checks (Requirement 11).
//!
//! - [`RecoveryPolicy`]: the organization's admin keys and approval threshold.
//! - [`KeyStateModel`]: key state built by replaying an Identity_Log in order,
//!   with the authorization rules for each identity record.
//!
//! **Authorization** (Requirement 11.2; engineering design "Identity,
//! enrollment and delegation"). A record at Identity_Log index `i` is
//! authorized by either path:
//! - *account path*: its signer key is `Valid` at `i` and belongs to the
//!   record's account;
//! - *admin path*: at least `threshold` distinct policy admin keys approved the
//!   record's Entry_ID with the org-admin role.
//!
//! A first-device enrollment is instead self-signed by its new key, for an
//! account with no keys yet, plus the admin path when the policy requires it.
//! Device additions, rotations, expiries and revocations all use the two
//! paths above, so outside first enrollment nobody can change an account's
//! keys without one of its valid devices or the admins.
//!
//! **One key, one binding** (Requirement 11.19). A key added by an
//! enrollment, addition or rotation must not reuse a component key (its
//! ML-DSA-87 or ECDSA P-384 half) of any key added before, so the same key
//! bytes can't be registered under both composite bindings, nor a composite's
//! ML-DSA half as a strict key.
//!
//! **Key state** (Requirement 11.9): `state(key, p)` is `Valid` if the key was
//! added at an index `< p` and not revoked or expired at an index `< p`. A
//! rotation adds the new key and retires the old key at the same index; a
//! retired key reports [`KeyState::Expired`].

use std::collections::{BTreeMap, BTreeSet};

use crate::crypto::{KeyId, PublicKey};
use crate::error::KernelError;
use crate::record::{ApprovalRecord, ApproverRole, IdentityChange, IdentityRecord};

#[doc(hidden)]
pub use pqvcs_kernel_primitives::delegation::verify_decoded_delegation;
pub use pqvcs_kernel_primitives::delegation::{
    delegation_covers, path_matches, scope_covers_path, split_scope_patterns, verify_delegation,
    KeyState, VerifiedDelegation, DENY_PATTERN_PREFIX, MAX_DELEGATION_MS,
};

/// An organization recovery policy (Requirements 11.2, 11.11, 11.15).
///
/// Admin keys are held as typed public keys, so an approval's signature can
/// be verified from the policy alone. Their Key_IDs are derived from the keys.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RecoveryPolicy {
    admin_keys: BTreeMap<KeyId, PublicKey>,
    threshold: u32,
    require_admin_for_enrollment: bool,
}

impl RecoveryPolicy {
    /// A policy with these admin keys and threshold.
    ///
    /// A key listed twice counts once. [`KernelError::Policy`] if the
    /// threshold is zero or larger than the number of distinct admin keys
    /// (Requirement 11.11).
    pub fn new(
        admin_keys: &[PublicKey],
        threshold: u32,
        require_admin_for_enrollment: bool,
    ) -> Result<Self, KernelError> {
        let admin_keys: BTreeMap<KeyId, PublicKey> = admin_keys
            .iter()
            .map(|pk| (pk.key_id(), pk.clone()))
            .collect();
        if threshold == 0 {
            return Err(KernelError::Policy("recovery threshold is zero"));
        }
        if usize::try_from(threshold).map_or(true, |t| t > admin_keys.len()) {
            return Err(KernelError::Policy(
                "recovery threshold exceeds the number of admin keys",
            ));
        }
        Ok(Self {
            admin_keys,
            threshold,
            require_admin_for_enrollment,
        })
    }

    /// The distinct admin Key_IDs, in order.
    pub fn admin_key_ids(&self) -> impl Iterator<Item = &KeyId> {
        self.admin_keys.keys()
    }

    /// The admin public key with this Key_ID, if it is one of the policy's.
    pub fn admin_key(&self, id: &KeyId) -> Option<&PublicKey> {
        self.admin_keys.get(id)
    }

    /// The distinct admin public keys, in Key_ID order.
    pub fn admin_keys(&self) -> impl Iterator<Item = &PublicKey> {
        self.admin_keys.values()
    }

    /// The number of distinct admin approvals needed.
    pub fn threshold(&self) -> u32 {
        self.threshold
    }

    /// Whether a first-device enrollment also needs admin approvals.
    pub fn require_admin_for_enrollment(&self) -> bool {
        self.require_admin_for_enrollment
    }

    /// Whether `approvals` hold at least `threshold` distinct admin approvals of `entry_id`.
    ///
    /// An approval counts if its approver is a policy admin key, its role is
    /// org admin, and it approves exactly `entry_id`.
    pub fn admins_approve(&self, entry_id: &[u8], approvals: &[Approval]) -> bool {
        let approvers: BTreeSet<&KeyId> = approvals
            .iter()
            .filter(|a| {
                a.record.role == ApproverRole::OrgAdmin
                    && a.record.approved == entry_id
                    && self.admin_keys.contains_key(&a.approver)
            })
            .map(|a| &a.approver)
            .collect();
        usize::try_from(self.threshold).is_ok_and(|t| approvers.len() >= t)
    }
}

/// An approval whose signature the caller has verified: the record and the
/// Key_ID of the key that signed it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Approval {
    /// The Key_ID of the approval's signer.
    pub approver: KeyId,
    /// The approval record.
    pub record: ApprovalRecord,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct KeyEntry {
    /// The key as the record that added it carried it.
    public_key: PublicKey,
    account: Vec<u8>,
    added: u64,
    expired: Option<u64>,
    revoked: Option<u64>,
    /// Suspected-compromise time from the revocation.
    compromise: Option<u64>,
}

/// Key state built by replaying an Identity_Log's identity records in order.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct KeyStateModel {
    keys: BTreeMap<KeyId, KeyEntry>,
    /// The component Key_IDs of every added key (Requirement 11.19).
    components: BTreeSet<KeyId>,
    accounts: BTreeSet<Vec<u8>>,
    last_index: Option<u64>,
}

impl KeyStateModel {
    /// An empty model: no keys, no accounts.
    pub fn new() -> Self {
        Self::default()
    }

    /// Authorizes and applies the identity record `rec` at Identity_Log index
    /// `index`, whose Entry_ID is `entry_id`, signed by `signer`.
    /// `approvals` are verified approvals logged before it.
    ///
    /// [`KernelError::Policy`] if the record is not authorized or doesn't fit
    /// the current key state; the model is then unchanged. Indexes must
    /// increase strictly. See [`authorize`](Self::authorize).
    pub fn apply(
        &mut self,
        index: u64,
        entry_id: &[u8],
        rec: &IdentityRecord,
        signer: &KeyId,
        approvals: &[Approval],
        policy: &RecoveryPolicy,
    ) -> Result<(), KernelError> {
        self.authorize(index, entry_id, rec, signer, approvals, policy)?;
        self.commit(index, rec);
        Ok(())
    }

    /// The checks [`apply`](Self::apply) makes, without changing the model:
    /// `Ok` exactly when `apply` with the same arguments would succeed.
    pub fn authorize(
        &self,
        index: u64,
        entry_id: &[u8],
        rec: &IdentityRecord,
        signer: &KeyId,
        approvals: &[Approval],
        policy: &RecoveryPolicy,
    ) -> Result<(), KernelError> {
        if self.last_index.is_some_and(|last| index <= last) {
            return Err(KernelError::Policy("identity records out of order"));
        }
        let admins = || policy.admins_approve(entry_id, approvals);
        let signer_in_account = self.state(signer, index) == KeyState::Valid
            && self.account(signer) == Some(rec.account.as_slice());
        let authorized = || signer_in_account || admins();
        let subject_state = self.state(&rec.subject, index);
        let subject_in_account = self.account(&rec.subject) == Some(rec.account.as_slice());
        // A new key: neither the key nor any of its component keys was added
        // before, under any binding (Requirement 11.19, RFC 10073 section 3.1).
        let new_subject = || {
            if self.keys.contains_key(&rec.subject) {
                return Err(KernelError::Policy("key already added"));
            }
            let reused = rec.change.public_key().is_some_and(|pk| {
                pk.component_key_ids()
                    .iter()
                    .any(|(_, id)| self.components.contains(id))
            });
            if reused {
                Err(KernelError::Policy("component key already in use"))
            } else {
                Ok(())
            }
        };

        match &rec.change {
            IdentityChange::FirstDeviceEnrollment { .. } => {
                new_subject()?;
                if self.accounts.contains(&rec.account) {
                    return Err(KernelError::Policy("account already enrolled"));
                }
                if *signer != rec.subject {
                    return Err(KernelError::Policy("enrollment must be self-signed"));
                }
                if policy.require_admin_for_enrollment && !admins() {
                    return Err(KernelError::Policy("enrollment needs admin approvals"));
                }
            }
            IdentityChange::DeviceAddition { .. } => {
                new_subject()?;
                if !authorized() {
                    return Err(KernelError::Policy("device addition not authorized"));
                }
            }
            IdentityChange::Rotation { retired, .. } => {
                new_subject()?;
                if self.state(retired, index) != KeyState::Valid
                    || self.account(retired) != Some(rec.account.as_slice())
                {
                    return Err(KernelError::Policy(
                        "rotated key is not a valid key of the account",
                    ));
                }
                if !authorized() {
                    return Err(KernelError::Policy("rotation not authorized"));
                }
            }
            IdentityChange::Expiry => {
                if subject_state != KeyState::Valid || !subject_in_account {
                    return Err(KernelError::Policy(
                        "expired key is not a valid key of the account",
                    ));
                }
                if !authorized() {
                    return Err(KernelError::Policy("expiry not authorized"));
                }
            }
            IdentityChange::Revocation { .. } => {
                let revocable = matches!(subject_state, KeyState::Valid | KeyState::Expired);
                if !revocable || !subject_in_account {
                    return Err(KernelError::Policy(
                        "revoked key is not an unrevoked key of the account",
                    ));
                }
                if !authorized() {
                    return Err(KernelError::Policy("revocation not authorized"));
                }
            }
        }

        Ok(())
    }
}

/// O(1) rollback record for a single [`KeyStateModel::commit_with_undo`] call.
#[derive(Debug)]
pub(crate) struct KeyStateUndo {
    prev_last_index: Option<u64>,
    kind: KeyStateUndoKind,
}

#[derive(Debug)]
enum KeyStateUndoKind {
    AddedKey {
        subject: KeyId,
        added_account: Option<Vec<u8>>,
        added_components: [Option<KeyId>; 2],
        retired: Option<(KeyId, Option<u64>)>,
    },
    Expiry {
        subject: KeyId,
        prev_expired: Option<u64>,
    },
    Revocation {
        subject: KeyId,
        prev_revoked: Option<u64>,
        prev_compromise: Option<u64>,
    },
}

impl KeyStateModel {
    /// Applies a record that [`authorize`](Self::authorize) accepted with the
    /// same `index` and `rec`, against the model as it is now. The action log
    /// uses this to change the model only after the entry is persisted.
    pub(crate) fn commit(&mut self, index: u64, rec: &IdentityRecord) {
        let _ = self.commit_with_undo(index, rec);
    }

    /// Applies `rec` at `index` and returns an O(1) [`KeyStateUndo`] record
    /// that restores the exact prior state if passed to [`rollback`](Self::rollback).
    pub(crate) fn commit_with_undo(&mut self, index: u64, rec: &IdentityRecord) -> KeyStateUndo {
        let prev_last_index = self.last_index;
        let add = |keys: &mut BTreeMap<KeyId, KeyEntry>, public_key: &PublicKey| {
            keys.insert(
                rec.subject,
                KeyEntry {
                    public_key: public_key.clone(),
                    account: rec.account.clone(),
                    added: index,
                    expired: None,
                    revoked: None,
                    compromise: None,
                },
            );
        };
        let mut added_components = [None; 2];
        if let Some(pk) = rec.change.public_key() {
            for (slot, (_, id)) in added_components.iter_mut().zip(pk.component_key_ids()) {
                if self.components.insert(id) {
                    *slot = Some(id);
                }
            }
        }
        let kind = match &rec.change {
            IdentityChange::FirstDeviceEnrollment { public_key }
            | IdentityChange::DeviceAddition { public_key } => {
                add(&mut self.keys, public_key);
                let added_account = if self.accounts.insert(rec.account.clone()) {
                    Some(rec.account.clone())
                } else {
                    None
                };
                KeyStateUndoKind::AddedKey {
                    subject: rec.subject,
                    added_account,
                    added_components,
                    retired: None,
                }
            }
            IdentityChange::Rotation {
                public_key,
                retired,
            } => {
                add(&mut self.keys, public_key);
                let retired_undo = self.keys.get_mut(retired).map(|old| {
                    let prev = old.expired;
                    old.expired = Some(index);
                    (*retired, prev)
                });
                KeyStateUndoKind::AddedKey {
                    subject: rec.subject,
                    added_account: None,
                    added_components,
                    retired: retired_undo,
                }
            }
            IdentityChange::Expiry => {
                let prev_expired = self.keys.get_mut(&rec.subject).and_then(|k| {
                    let prev = k.expired;
                    k.expired = Some(index);
                    prev
                });
                KeyStateUndoKind::Expiry {
                    subject: rec.subject,
                    prev_expired,
                }
            }
            IdentityChange::Revocation {
                suspected_compromise,
            } => {
                let (prev_revoked, prev_compromise) = self
                    .keys
                    .get_mut(&rec.subject)
                    .map(|k| {
                        let prev = (k.revoked, k.compromise);
                        k.revoked = Some(index);
                        k.compromise = *suspected_compromise;
                        prev
                    })
                    .unwrap_or((None, None));
                KeyStateUndoKind::Revocation {
                    subject: rec.subject,
                    prev_revoked,
                    prev_compromise,
                }
            }
        };
        self.last_index = Some(index);
        KeyStateUndo {
            prev_last_index,
            kind,
        }
    }

    /// Reverts a tentative [`commit_with_undo`](Self::commit_with_undo) in O(1).
    pub(crate) fn rollback(&mut self, undo: KeyStateUndo) {
        match undo.kind {
            KeyStateUndoKind::AddedKey {
                subject,
                added_account,
                added_components,
                retired,
            } => {
                self.keys.remove(&subject);
                if let Some(account) = added_account {
                    self.accounts.remove(&account);
                }
                for id in added_components.into_iter().flatten() {
                    self.components.remove(&id);
                }
                if let Some((retired_id, prev_expired)) = retired
                    && let Some(old) = self.keys.get_mut(&retired_id)
                {
                    old.expired = prev_expired;
                }
            }
            KeyStateUndoKind::Expiry {
                subject,
                prev_expired,
            } => {
                if let Some(k) = self.keys.get_mut(&subject) {
                    k.expired = prev_expired;
                }
            }
            KeyStateUndoKind::Revocation {
                subject,
                prev_revoked,
                prev_compromise,
            } => {
                if let Some(k) = self.keys.get_mut(&subject) {
                    k.revoked = prev_revoked;
                    k.compromise = prev_compromise;
                }
            }
        }
        self.last_index = undo.prev_last_index;
    }
}

impl KeyStateModel {
    /// The key's state at Identity_Position `position` (Requirement 11.9).
    /// A key both expired and revoked before `position` reports `Revoked`.
    pub fn state(&self, key: &KeyId, position: u64) -> KeyState {
        match self.keys.get(key) {
            Some(k) if k.added < position => {
                if k.revoked.is_some_and(|r| r < position) {
                    KeyState::Revoked
                } else if k.expired.is_some_and(|e| e < position) {
                    KeyState::Expired
                } else {
                    KeyState::Valid
                }
            }
            _ => KeyState::NotYetAdded,
        }
    }

    /// The public key a key was added with, if it was added. The record that
    /// added it carried it as a typed key whose Key_ID is the subject Key_ID.
    pub fn public_key(&self, key: &KeyId) -> Option<&PublicKey> {
        self.keys.get(key).map(|k| &k.public_key)
    }

    /// The account a key was added to, if it was added.
    pub fn account(&self, key: &KeyId) -> Option<&[u8]> {
        self.keys.get(key).map(|k| k.account.as_slice())
    }

    /// The revocation index and suspected-compromise time, if the key was
    /// revoked with a suspected-compromise time.
    pub fn compromise_since(&self, key: &KeyId) -> Option<(u64, u64)> {
        let k = self.keys.get(key)?;
        Some((k.revoked?, k.compromise?))
    }

    /// Whether an entry signed by `key`, logged at `server_time` and accepted
    /// at `identity_position`, is flagged for suspected compromise
    /// (Requirement 11.10): its server time is after the suspected-compromise
    /// time and its Identity_Position is not after the revocation's index.
    pub fn is_flagged(&self, key: &KeyId, server_time: u64, identity_position: u64) -> bool {
        self.compromise_since(key)
            .is_some_and(|(revoked, since)| server_time > since && identity_position <= revoked)
    }
}
