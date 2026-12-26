//! Sealed-group storage recovery (M4 task 3.17).
//!
//! Recovery is deliberately separate from installation. An unprotected old
//! mark is resolved only by isolating the unpublished tail and reopening at the
//! verified old generation; the candidate must be reprepared under current
//! authority. A protected old mark may be restored only when the caller proves
//! a known-receipt floor for the exact group and supplies the original complete
//! frame bytes. A new mark is replayed by validating the whole installed group
//! byte-for-byte. This interface has no signer parameter and never mints or
//! replaces a receipt while reopening.
//!
//! Independent floor custody, stop authorization, receipt signature checks and
//! remote retrieval remain upstream tasks. Their verified outputs enter here as
//! the compact facts in [`DenyRecoveryFacts`] and [`KnownReceiptFloor`]. Any
//! same-HWM rollback of an acknowledged deny is FailStop. A deny that won the
//! same prestate fence closes recovery rather than letting ordinary storage
//! outrun it.

use std::error::Error;
use std::fmt;

use crate::group_install::{
    GroupInstallError, GroupInstallInput, GroupInstallOutcome, GroupInstaller, GroupStorageFs,
    JournalRootVerifier,
};
use pqvcs_server_ops::group_boundary::Tuple;

/// Exact land prefix floor lifted from a verified known land receipt and its
/// original preseal/checkpoint evidence.
///
/// A land receipt signs only the prefix through the land event. The complete
/// sealed group must therefore continue beyond this tuple at least through the
/// adjacent `IssuanceSealed` frame. The tuple is not user input in the network
/// sense: the caller constructs it only after matching the signed receipt's
/// sequence and prefix root with independently retained exact checkpoint bytes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KnownReceiptFloor {
    land_prefix: Tuple,
}

impl KnownReceiptFloor {
    /// Constructs a floor for the exact journal prefix through the land event.
    pub const fn new(land_prefix: Tuple) -> Self {
        Self { land_prefix }
    }

    /// Exact journal prefix through the land event.
    pub const fn land_prefix(&self) -> &Tuple {
        &self.land_prefix
    }
}

/// Verified deny-floor facts needed to linearize recovery.
///
/// `local_generation` is the exact durable local deny chain replayed before
/// recovery. `acknowledged_generation` is the greatest independently verified
/// floor. `greatest_anchor` is the HWM tuple recorded in that greatest
/// acknowledged deny entry. The upstream floor recovery must first retrieve
/// and complete any valid partly advanced entries it can prove; if the local
/// chain is still behind the acknowledged floor, this storage recovery treats
/// that as rollback evidence rather than silently continuing.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DenyRecoveryFacts {
    /// Exact durable local deny-entry count.
    pub local_generation: u64,
    /// Greatest independently acknowledged deny-entry count.
    pub acknowledged_generation: u64,
    /// HWM anchor of the greatest acknowledged entry, when one exists.
    pub greatest_anchor: Option<Tuple>,
}

impl DenyRecoveryFacts {
    /// No acknowledged deny evidence constrains this recovery.
    pub const fn empty() -> Self {
        Self {
            local_generation: 0,
            acknowledged_generation: 0,
            greatest_anchor: None,
        }
    }

    /// Constructs facts for a floor whose local and acknowledged generations agree.
    pub const fn reconciled(generation: u64, greatest_anchor: Option<Tuple>) -> Self {
        Self {
            local_generation: generation,
            acknowledged_generation: generation,
            greatest_anchor,
        }
    }
}

/// Input to one exclusive sealed-group recovery pass.
#[derive(Debug)]
pub struct SealedRecoveryInput<'a> {
    /// Exact complete group material retained from the fenced install attempt.
    pub group: &'a GroupInstallInput,
    /// Verified local/independent deny-floor facts.
    pub deny: DenyRecoveryFacts,
    /// Highest verified known land-receipt floor, when one exists.
    pub known_receipt: Option<KnownReceiptFloor>,
}

/// Facts reported when recovery reopens the verified old committed mark.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OldAbortReport {
    /// Whether an unpublished tail was quarantined and truncated.
    pub tail_quarantined: bool,
    /// Whether ordinary reopening still owes deny-floor reconciliation.
    pub deny_reconciliation_required: bool,
}

/// Facts reported when recovery proves the whole installed group.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct InstalledReplayReport {
    /// Whether the exact group had to be restored from original stored bytes
    /// because the surviving HWM was still old while a protected floor covered it.
    pub restored_from_old_mark: bool,
    /// Whether such a restore first quarantined an unpublished partial tail.
    pub tail_quarantined: bool,
    /// Whether ordinary reopening still owes deny-floor reconciliation.
    pub deny_reconciliation_required: bool,
}

/// Recovery outcome.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SealedRecoveryOutcome {
    /// The old committed generation was proven and every unprotected trailing
    /// byte was isolated. No part of the candidate group was promoted.
    OldMarkAborted(OldAbortReport),
    /// The whole exact sealed generation was validated from stored bytes. No
    /// signer was invoked and no replacement receipt was produced.
    InstalledReplayed(InstalledReplayReport),
}

/// Exact sealed-recovery failure.
#[derive(Debug)]
pub enum SealedRecoveryError {
    /// Structurally valid types were inconsistent before storage recovery.
    MalformedInput(&'static str),
    /// Complete-group storage validation or mutation failed.
    Group(GroupInstallError),
    /// The local durable deny chain no longer contains an acknowledged deny.
    /// This is the same-HWM rollback case and is always FailStop.
    AcknowledgedDenyRollback {
        /// Generation present in independently acknowledged evidence.
        acknowledged: u64,
        /// Generation still present in local durable storage.
        local: u64,
    },
    /// A newer acknowledged deny won the same prestate fence as this group.
    /// Recovery remains closed; this is reconciliation evidence, not permission
    /// to destroy or bypass the deny.
    DenyFloorConflict {
        /// Acknowledged generation that conflicts with the group.
        generation: u64,
    },
    /// A verified receipt floor names a journal position not installed or
    /// exactly restored by the surviving committed chain.
    ProtectedReceiptRegression,
    /// The claimed known receipt does not match the exact checkpoint evidence
    /// of the candidate group.
    ReceiptCheckpointMismatch,
}

impl SealedRecoveryError {
    /// Stable machine-readable refusal code.
    pub fn code(&self) -> &'static str {
        match self {
            Self::MalformedInput(_) => "ERR_SEALED_RECOVERY_MALFORMED_INPUT",
            Self::Group(error) => error.code(),
            Self::AcknowledgedDenyRollback { .. } => "ERR_SEALED_RECOVERY_DENY_ROLLBACK",
            Self::DenyFloorConflict { .. } => "ERR_SEALED_RECOVERY_DENY_CONFLICT",
            Self::ProtectedReceiptRegression => "ERR_SEALED_RECOVERY_RECEIPT_REGRESSION",
            Self::ReceiptCheckpointMismatch => "ERR_SEALED_RECOVERY_RECEIPT_CHECKPOINT",
        }
    }

    /// Whether this failure is FailStop for writes and authority reopening.
    pub fn is_fail_stop(&self) -> bool {
        match self {
            Self::MalformedInput(_)
            | Self::DenyFloorConflict { .. }
            | Self::ReceiptCheckpointMismatch => false,
            Self::AcknowledgedDenyRollback { .. } | Self::ProtectedReceiptRegression => true,
            Self::Group(error) => {
                error.is_fail_stop()
                    || matches!(
                        error,
                        GroupInstallError::Storage(_) | GroupInstallError::PublicationConflict(_)
                    )
            }
        }
    }
}

impl fmt::Display for SealedRecoveryError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::MalformedInput(field) => write!(f, "{}:{field}", self.code()),
            Self::Group(error) => write!(f, "{error}"),
            Self::AcknowledgedDenyRollback {
                acknowledged,
                local,
            } => write!(
                f,
                "acknowledged deny generation {acknowledged} missing from local generation {local}"
            ),
            Self::DenyFloorConflict { generation } => {
                write!(
                    f,
                    "acknowledged deny generation {generation} won this prestate"
                )
            }
            Self::ProtectedReceiptRegression => {
                f.write_str("known receipt floor is not covered by the committed chain")
            }
            Self::ReceiptCheckpointMismatch => {
                f.write_str("known receipt floor does not match exact group checkpoint evidence")
            }
        }
    }
}
impl Error for SealedRecoveryError {}

impl From<GroupInstallError> for SealedRecoveryError {
    fn from(value: GroupInstallError) -> Self {
        Self::Group(value)
    }
}

fn malformed(field: &'static str) -> SealedRecoveryError {
    SealedRecoveryError::MalformedInput(field)
}

#[doc(hidden)]
pub fn tuple_strictly_past(current: &Tuple, mark: &Tuple) -> bool {
    current != mark && current.count >= mark.count && current.end >= mark.end
}

#[doc(hidden)]
pub fn tuple_at_or_past(current: &Tuple, mark: &Tuple) -> bool {
    current == mark || tuple_strictly_past(current, mark)
}

#[doc(hidden)]
pub fn same_position_different_root(first: &Tuple, second: &Tuple) -> bool {
    first.count == second.count && first.end == second.end && first.root != second.root
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ReceiptProtection {
    None,
    AlreadyCommitted,
    ProtectsGroup,
}

/// Exclusive recovery driver over the task-3.3 complete-group primitive.
#[derive(Debug)]
pub struct SealedGroupRecovery<S, V> {
    installer: GroupInstaller<S, V>,
}

impl<S: GroupStorageFs, V: JournalRootVerifier> SealedGroupRecovery<S, V> {
    /// Wraps one complete-group installer. The two objects share exactly the
    /// same storage, paths, role, hash and root verifier.
    pub const fn new(installer: GroupInstaller<S, V>) -> Self {
        Self { installer }
    }

    /// Borrows the underlying installer for adapter inspection.
    pub const fn installer(&self) -> &GroupInstaller<S, V> {
        &self.installer
    }

    /// Consumes recovery and returns the installer.
    pub fn into_installer(self) -> GroupInstaller<S, V> {
        self.installer
    }

    /// Recovers one domain journal under the caller's exclusive lease.
    ///
    /// The method never serves a mixed generation. It compares the surviving
    /// HWM, group descriptor chain, deny floor and known receipt floor before
    /// the first mutation. An unprotected old mark is only aborted; a protected
    /// old mark may restore the exact original group; a new mark is replayed
    /// without re-signing.
    pub fn recover(
        &mut self,
        input: &SealedRecoveryInput<'_>,
    ) -> Result<SealedRecoveryOutcome, SealedRecoveryError> {
        self.installer.validate_input(input.group)?;
        validate_deny_facts(input)?;
        let current = self.installer.read_valid_hwm()?.tuple;
        let descriptor = input.group.descriptor();
        let at_old = current == descriptor.old;
        let at_new = current == descriptor.new;
        let covers_new = tuple_strictly_past(&current, &descriptor.new);
        if !at_old && !at_new && !covers_new {
            return Err(GroupInstallError::MixedGeneration {
                old: descriptor.old.clone(),
                new: descriptor.new.clone(),
                actual: current,
            }
            .into());
        }

        let reconciliation = deny_reconciliation_required(input, descriptor);
        if input.deny.acknowledged_generation > input.deny.local_generation {
            return Err(SealedRecoveryError::AcknowledgedDenyRollback {
                acknowledged: input.deny.acknowledged_generation,
                local: input.deny.local_generation,
            });
        }
        if input.deny.acknowledged_generation > descriptor.deny_generation {
            let anchor = input
                .deny
                .greatest_anchor
                .as_ref()
                .ok_or(malformed("deny.anchor"))?;
            if !(*anchor == descriptor.new || tuple_strictly_past(anchor, &descriptor.new)) {
                return Err(SealedRecoveryError::DenyFloorConflict {
                    generation: input.deny.acknowledged_generation,
                });
            }
        }

        let protection = receipt_protection(input)?;
        if at_new || covers_new {
            let mut tail_quarantined = false;
            if at_new {
                // A tail beyond an exact new mark is uncommitted work from a later
                // attempt. Validate the committed group first, then isolate that
                // tail; bytes inside the mark itself remain FailStop corruption.
                self.installer
                    .validate_installed_group(input.group, false)?;
                let supplied = self.installer.read_group_range(descriptor)?;
                if supplied != input.group.frame_bytes() {
                    return Err(GroupInstallError::InvalidInput("frameBytes.retryMismatch").into());
                }
                tail_quarantined = self
                    .installer
                    .abort_legacy_tail_at(&descriptor.new, descriptor)?;
            } else {
                let installed = self.installer.exact_group_is_installed(input.group)?;
                if !installed {
                    return Err(GroupInstallError::MissingDescriptor.into());
                }
            }
            return Ok(SealedRecoveryOutcome::InstalledReplayed(
                InstalledReplayReport {
                    restored_from_old_mark: false,
                    tail_quarantined,
                    deny_reconciliation_required: reconciliation,
                },
            ));
        }

        if protection == ReceiptProtection::ProtectsGroup {
            let outcome = self.installer.install(input.group)?;
            let tail_quarantined = match outcome {
                GroupInstallOutcome::Installed(report) => report.tail_aborted,
                GroupInstallOutcome::AlreadyInstalled => false,
            };
            return Ok(SealedRecoveryOutcome::InstalledReplayed(
                InstalledReplayReport {
                    restored_from_old_mark: true,
                    tail_quarantined,
                    deny_reconciliation_required: reconciliation,
                },
            ));
        }

        self.installer.validate_committed_mark(&descriptor.old)?;
        let tail_quarantined = self
            .installer
            .abort_uncommitted_work(&descriptor.old, descriptor)?;
        Ok(SealedRecoveryOutcome::OldMarkAborted(OldAbortReport {
            tail_quarantined,
            deny_reconciliation_required: reconciliation,
        }))
    }
}

fn validate_deny_facts(input: &SealedRecoveryInput<'_>) -> Result<(), SealedRecoveryError> {
    if input.deny.acknowledged_generation == 0 && input.deny.greatest_anchor.is_some() {
        return Err(malformed("deny.anchor"));
    }
    if input.deny.acknowledged_generation != 0 && input.deny.greatest_anchor.is_none() {
        return Err(malformed("deny.anchor"));
    }
    if input.group.lease_deny_generation() != input.group.descriptor().deny_generation {
        return Err(malformed("deny.lease"));
    }
    Ok(())
}

fn deny_reconciliation_required(
    input: &SealedRecoveryInput<'_>,
    descriptor: &pqvcs_server_ops::group_boundary::Descriptor,
) -> bool {
    input.deny.local_generation != input.deny.acknowledged_generation
        || input.deny.acknowledged_generation != descriptor.deny_generation
}

fn receipt_protection(
    input: &SealedRecoveryInput<'_>,
) -> Result<ReceiptProtection, SealedRecoveryError> {
    let Some(floor) = input.known_receipt.as_ref() else {
        return Ok(ReceiptProtection::None);
    };
    let floor = floor.land_prefix();
    let descriptor = input.group.descriptor();
    if same_position_different_root(floor, &descriptor.old)
        || same_position_different_root(floor, &descriptor.new)
    {
        return Err(SealedRecoveryError::ProtectedReceiptRegression);
    }
    if tuple_at_or_past(&descriptor.old, floor) {
        return Ok(ReceiptProtection::AlreadyCommitted);
    }
    let inside_group = floor.count > descriptor.old.count
        && floor.end > descriptor.old.end
        && floor.count < descriptor.new.count
        && floor.end < descriptor.new.end;
    if !inside_group {
        return Err(SealedRecoveryError::ProtectedReceiptRegression);
    }
    let exact_checkpoint = input
        .group
        .additional_checkpoints()
        .iter()
        .any(|checkpoint| checkpoint == floor);
    if !exact_checkpoint {
        return Err(SealedRecoveryError::ReceiptCheckpointMismatch);
    }
    Ok(ReceiptProtection::ProtectsGroup)
}
