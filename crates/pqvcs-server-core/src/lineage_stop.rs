//! Sans-I/O lineage stop transition rules.
//!
//! A stop is an immediate power reduction, never a replacement of the stopped
//! lineage. This module owns the live directed stop-edge accounting and the
//! account freeze latch used by [`crate::identity_replay`]. It does not issue,
//! sign, grant, recover or restore anything: every installation plan is pure,
//! and the caller applies the plan together with its journal transition.
//!
//! The signed identity transition names the target's generation before the
//! stop. A successful non-duplicate install uses `installed = expected + 1` as
//! both the target's next lineage generation and the generation of the edge.
//! Byte-identical redelivery of that same stop payload is a no-op at the
//! installed generation. A different payload at an old generation is stale;
//! it is never silently rebased.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

/// Lifecycle state of an enrolled lineage relevant to stop authority.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum LineageStatus {
    /// Proposed but not independently activated; it has no rights at all.
    Pending,
    /// Ordinary power is live.
    Active,
    /// Landing and other ordinary power are stopped, but stop-only rights remain
    /// while the key is unexpired and the lineage has not been retired.
    Suspended,
    /// Its signed lifetime has ended.
    Expired,
    /// Permanently retired.
    Revoked,
}

/// Replayed facts for one lineage at the exact request pre-state.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StopLineage {
    /// Immutable lineage identifier.
    pub lineage: [u8; 16],
    /// Account owning the lineage.
    pub account: [u8; 16],
    /// Current Key_ID. A retired predecessor Key_ID is not accepted here.
    pub key: [u8; 48],
    /// Current lineage generation at the request pre-state.
    pub generation: u64,
    /// Lifecycle state.
    pub status: LineageStatus,
    /// Exclusive end of the key's signed validity interval.
    pub not_after_ms: u64,
}

/// Directed edge identifier `(issuer lineage, target lineage)`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct StopEdgeId {
    /// Lineage that authenticated the stop.
    pub issuer: [u8; 16],
    /// Lineage whose ordinary power is stopped.
    pub target: [u8; 16],
}

/// One live installed stop edge.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InstalledStop {
    /// Directed edge.
    pub edge: StopEdgeId,
    /// Account owning both endpoint lineages.
    pub account: [u8; 16],
    /// Installed stop generation (`expected + 1` on first install).
    pub generation: u64,
    /// Native payload ID of the exact stop transition that installed the edge.
    pub payload_id: Vec<u8>,
}

/// Facts and exact payload identity for one requested stop installation.
#[derive(Debug, Clone, Copy)]
pub struct StopRequest<'a> {
    /// Issuer resolved from the signed header at the pre-state.
    pub issuer: StopLineage,
    /// Target resolved by immutable lineage at the pre-state.
    pub target: StopLineage,
    /// Target generation signed in the request.
    pub expected_generation: u64,
    /// Target Key_ID signed in the request.
    pub target_key: [u8; 48],
    /// Native payload ID of the complete stop transition.
    pub payload_id: &'a [u8],
    /// Serialized acceptance time used only for the unexpired-stop-rights check.
    pub at_ms: u64,
}

/// Pure installation decision for one stop.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StopPlan {
    /// Directed edge to install or the existing edge for an exact duplicate.
    pub edge: StopEdgeId,
    /// Account whose freeze latch was evaluated.
    pub account: [u8; 16],
    /// Signed pre-stop target generation.
    pub expected_generation: u64,
    /// Installed stop generation.
    pub installed_generation: u64,
    /// Whether this is byte-identical redelivery of the already installed stop.
    pub duplicate: bool,
    /// Whether installing this edge completes a reciprocal pair.
    pub reciprocal_freeze: bool,
    /// Whether the account is frozen after this transition.
    pub account_frozen: bool,
    /// Exact payload ID retained for idempotent redelivery.
    pub payload_id: Vec<u8>,
}

/// Exact stop-transition refusal.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StopError {
    /// The signer lineage is pending and therefore has no rights, including stop.
    PendingSigner {
        /// Pending issuer lineage.
        lineage: [u8; 16],
    },
    /// The signer is expired or revoked and cannot exercise even stop-only power.
    RetiredSigner {
        /// Retired issuer lineage.
        lineage: [u8; 16],
        /// Exact lifecycle state.
        status: LineageStatus,
    },
    /// The acceptance time is outside the signer key's half-open validity.
    ExpiredSigner {
        /// Issuer lineage.
        lineage: [u8; 16],
        /// Exclusive expiry.
        not_after_ms: u64,
        /// Serialized acceptance time.
        at_ms: u64,
    },
    /// Issuer and target are not owned by one account.
    CrossAccount {
        /// Issuer account.
        issuer_account: [u8; 16],
        /// Target account.
        target_account: [u8; 16],
    },
    /// The request names a key other than the target's current successor key.
    StaleKey {
        /// Target lineage.
        lineage: [u8; 16],
    },
    /// The request names a generation other than the target's current generation.
    StaleGeneration {
        /// Target lineage.
        lineage: [u8; 16],
        /// Signed expected generation.
        expected: u64,
        /// Replayed current generation.
        actual: u64,
    },
    /// A distinct stop cannot be installed while the target remains stopped.
    AlreadyStopped {
        /// Existing live edge.
        edge: StopEdgeId,
        /// Existing installed generation.
        generation: u64,
    },
    /// `expected + 1` does not fit in the wire generation type.
    GenerationOverflow,
    /// A pending, expired or revoked target has no active power to stop.
    TargetNotActive {
        /// Target lineage.
        lineage: [u8; 16],
        /// Exact lifecycle state.
        status: LineageStatus,
    },
}

impl StopError {
    /// Stable machine-readable refusal code.
    pub fn code(&self) -> &'static str {
        match self {
            Self::PendingSigner { .. } => "ERR_LINEAGE_STOP_PENDING_SIGNER",
            Self::RetiredSigner { .. } => "ERR_LINEAGE_STOP_RETIRED_SIGNER",
            Self::ExpiredSigner { .. } => "ERR_LINEAGE_STOP_EXPIRED_SIGNER",
            Self::CrossAccount { .. } => "ERR_LINEAGE_STOP_CROSS_ACCOUNT",
            Self::StaleKey { .. } => "ERR_LINEAGE_STOP_STALE_KEY",
            Self::StaleGeneration { .. } => "ERR_LINEAGE_STOP_STALE_GENERATION",
            Self::AlreadyStopped { .. } => "ERR_LINEAGE_STOP_ALREADY_STOPPED",
            Self::GenerationOverflow => "ERR_LINEAGE_STOP_GENERATION_OVERFLOW",
            Self::TargetNotActive { .. } => "ERR_LINEAGE_STOP_TARGET_NOT_ACTIVE",
        }
    }
}

impl fmt::Display for StopError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.code())
    }
}

impl std::error::Error for StopError {}

/// Live stop edges and latched account freezes.
///
/// Edge order is deterministic. The type deliberately exposes read-only query
/// methods rather than mutable access to its maps, so replay cannot drop or
/// rewrite stop history except through a named transition.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct LineageStops {
    edges: BTreeMap<StopEdgeId, InstalledStop>,
    frozen_accounts: BTreeSet<[u8; 16]>,
}

impl LineageStops {
    /// Returns the live edge exactly identified by issuer and target.
    pub fn edge(&self, issuer: &[u8; 16], target: &[u8; 16]) -> Option<&InstalledStop> {
        self.edges.get(&StopEdgeId {
            issuer: *issuer,
            target: *target,
        })
    }

    /// Returns the live inbound edge for `target`, if one is installed.
    pub fn inbound(&self, target: &[u8; 16]) -> Option<&InstalledStop> {
        self.edges.values().find(|edge| edge.edge.target == *target)
    }

    /// Returns whether the account freeze latch is set.
    pub fn is_frozen(&self, account: &[u8; 16]) -> bool {
        self.frozen_accounts.contains(account)
    }

    /// Returns all live edges for one account in deterministic edge order.
    pub fn account_edges(&self, account: &[u8; 16]) -> Vec<InstalledStop> {
        self.edges
            .values()
            .filter(|edge| edge.account == *account)
            .cloned()
            .collect()
    }

    /// Purely validates and plans one stop installation.
    ///
    /// `active_lineages` is the count of active lineages in the target account
    /// immediately before the transition. The target is active for every new
    /// install, so the post-transition count is that value minus one. The
    /// method itself never mutates `self` or the lineage facts.
    pub fn plan_install(
        &self,
        request: &StopRequest<'_>,
        active_lineages: usize,
    ) -> Result<StopPlan, StopError> {
        match request.issuer.status {
            LineageStatus::Pending => {
                return Err(StopError::PendingSigner {
                    lineage: request.issuer.lineage,
                });
            }
            LineageStatus::Expired | LineageStatus::Revoked => {
                return Err(StopError::RetiredSigner {
                    lineage: request.issuer.lineage,
                    status: request.issuer.status,
                });
            }
            LineageStatus::Active | LineageStatus::Suspended => {}
        }
        if request.at_ms >= request.issuer.not_after_ms {
            return Err(StopError::ExpiredSigner {
                lineage: request.issuer.lineage,
                not_after_ms: request.issuer.not_after_ms,
                at_ms: request.at_ms,
            });
        }
        if request.issuer.account != request.target.account {
            return Err(StopError::CrossAccount {
                issuer_account: request.issuer.account,
                target_account: request.target.account,
            });
        }

        let edge = StopEdgeId {
            issuer: request.issuer.lineage,
            target: request.target.lineage,
        };
        let installed_generation = request
            .expected_generation
            .checked_add(1)
            .ok_or(StopError::GenerationOverflow)?;

        if let Some(inbound) = self.inbound(&request.target.lineage) {
            let exact_redelivery = inbound.edge == edge
                && inbound.generation == installed_generation
                && inbound.payload_id == request.payload_id
                && request.target.status == LineageStatus::Suspended
                && request.target.generation == installed_generation;
            if exact_redelivery {
                let reciprocal_freeze = self.has_reverse_edge(&edge);
                let account_frozen = self.is_frozen(&request.target.account)
                    || reciprocal_freeze
                    || active_lineages == 0;
                return Ok(StopPlan {
                    edge,
                    account: request.target.account,
                    expected_generation: request.expected_generation,
                    installed_generation,
                    duplicate: true,
                    reciprocal_freeze,
                    account_frozen,
                    payload_id: request.payload_id.to_vec(),
                });
            }
            return Err(StopError::AlreadyStopped {
                edge: inbound.edge,
                generation: inbound.generation,
            });
        }

        if request.target.status != LineageStatus::Active {
            return Err(StopError::TargetNotActive {
                lineage: request.target.lineage,
                status: request.target.status,
            });
        }
        if request.target_key != request.target.key {
            return Err(StopError::StaleKey {
                lineage: request.target.lineage,
            });
        }
        if request.expected_generation != request.target.generation {
            return Err(StopError::StaleGeneration {
                lineage: request.target.lineage,
                expected: request.expected_generation,
                actual: request.target.generation,
            });
        }

        let reciprocal_freeze = self.has_reverse_edge(&edge);
        let remaining_active = active_lineages.saturating_sub(1);
        let account_frozen =
            self.is_frozen(&request.target.account) || reciprocal_freeze || remaining_active == 0;
        Ok(StopPlan {
            edge,
            account: request.target.account,
            expected_generation: request.expected_generation,
            installed_generation,
            duplicate: false,
            reciprocal_freeze,
            account_frozen,
            payload_id: request.payload_id.to_vec(),
        })
    }

    /// Applies a previously returned plan. Duplicate plans only reinforce the
    /// already latched freeze state; they never advance a generation again.
    pub fn apply(&mut self, plan: &StopPlan) {
        if !plan.duplicate {
            self.edges.insert(
                plan.edge,
                InstalledStop {
                    edge: plan.edge,
                    account: plan.account,
                    generation: plan.installed_generation,
                    payload_id: plan.payload_id.clone(),
                },
            );
        }
        if plan.account_frozen {
            self.frozen_accounts.insert(plan.account);
        }
    }

    /// Restores an edge from an immutable, already-authorized durable stop
    /// record. Callers must validate the record's chain and domain first.
    pub(crate) fn restore_durable_edge(
        &mut self,
        edge: StopEdgeId,
        account: [u8; 16],
        generation: u64,
        payload_id: Vec<u8>,
    ) {
        self.edges.entry(edge).or_insert(InstalledStop {
            edge,
            account,
            generation,
            payload_id,
        });
    }

    /// Removes inbound claims through `through_generation` for an independently
    /// approved restoration. Outbound claims are retained by construction.
    /// The freeze latch itself is deliberately not cleared here; only a kind-8
    /// recovery transition may clear it.
    pub fn consume_inbound_through(
        &mut self,
        target: &[u8; 16],
        through_generation: u64,
    ) -> Vec<InstalledStop> {
        let remove: Vec<StopEdgeId> = self
            .edges
            .values()
            .filter(|edge| edge.edge.target == *target && edge.generation <= through_generation)
            .map(|edge| edge.edge)
            .collect();
        let mut removed = Vec::with_capacity(remove.len());
        for edge in remove {
            if let Some(installed) = self.edges.remove(&edge) {
                removed.push(installed);
            }
        }
        removed
    }

    /// Removes one exactly identified edge as part of a validated kind-8
    /// recovery transition. The exact generation is checked again here so the
    /// caller cannot accidentally burn a newer claim while applying an older
    /// validated plan.
    pub fn remove_for_recovery(
        &mut self,
        edge: &StopEdgeId,
        exact_generation: u64,
    ) -> Option<InstalledStop> {
        if self
            .edges
            .get(edge)
            .is_some_and(|installed| installed.generation == exact_generation)
        {
            self.edges.remove(edge)
        } else {
            None
        }
    }

    /// Recomputes the account freeze latch after a kind-8 recovery transition.
    ///
    /// The latch is released only when at least one safe active lineage remains
    /// and no live reciprocal stop pair exists. Otherwise it is retained or
    /// installed. Returns the recomputed latch state.
    pub fn recompute_after_recovery(&mut self, account: [u8; 16], safe_active: bool) -> bool {
        let reciprocal_pair = self
            .edges
            .values()
            .any(|edge| edge.account == account && self.has_reverse_edge(&edge.edge));
        let frozen = reciprocal_pair || !safe_active;
        if frozen {
            self.frozen_accounts.insert(account);
        } else {
            self.frozen_accounts.remove(&account);
        }
        frozen
    }

    fn has_reverse_edge(&self, edge: &StopEdgeId) -> bool {
        self.edges.contains_key(&StopEdgeId {
            issuer: edge.target,
            target: edge.issuer,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const ACCOUNT: [u8; 16] = [0xac; 16];
    const A: [u8; 16] = [0x0a; 16];
    const B: [u8; 16] = [0x0b; 16];
    const KEY_A: [u8; 48] = [0x1a; 48];
    const KEY_B: [u8; 48] = [0x1b; 48];

    fn lineage(
        lineage: [u8; 16],
        key: [u8; 48],
        generation: u64,
        status: LineageStatus,
    ) -> StopLineage {
        StopLineage {
            lineage,
            account: ACCOUNT,
            key,
            generation,
            status,
            not_after_ms: 1_000,
        }
    }

    fn request(
        issuer: StopLineage,
        target: StopLineage,
        expected: u64,
        payload: &'static [u8],
    ) -> StopRequest<'static> {
        StopRequest {
            issuer,
            target,
            expected_generation: expected,
            target_key: target.key,
            payload_id: payload,
            at_ms: 10,
        }
    }

    #[test]
    fn pure_positive_install_and_exact_duplicate() {
        let mut stops = LineageStops::default();
        let issuer = lineage(A, KEY_A, 1, LineageStatus::Active);
        let target = lineage(B, KEY_B, 1, LineageStatus::Active);
        let plan = stops
            .plan_install(&request(issuer, target, 1, b"stop"), 2)
            .expect("valid stop");
        assert_eq!(plan.installed_generation, 2);
        assert!(!plan.account_frozen);
        stops.apply(&plan);

        let duplicate_target = lineage(B, KEY_B, 2, LineageStatus::Suspended);
        let duplicate = stops
            .plan_install(&request(issuer, duplicate_target, 1, b"stop"), 1)
            .expect("exact redelivery");
        assert!(duplicate.duplicate);
    }

    #[test]
    fn pure_reciprocal_freeze_and_stale_distinct_replay() {
        let mut stops = LineageStops::default();
        let a = lineage(A, KEY_A, 1, LineageStatus::Active);
        let b = lineage(B, KEY_B, 1, LineageStatus::Active);
        let first = stops
            .plan_install(&request(a, b, 1, b"a-stops-b"), 2)
            .expect("first");
        stops.apply(&first);

        let suspended_b = lineage(B, KEY_B, 2, LineageStatus::Suspended);
        let second = stops
            .plan_install(&request(suspended_b, a, 1, b"b-stops-a"), 1)
            .expect("stop-only reciprocal");
        assert!(second.reciprocal_freeze);
        assert!(second.account_frozen);
        stops.apply(&second);
        assert!(stops.is_frozen(&ACCOUNT));

        let stale = stops.plan_install(&request(suspended_b, a, 0, b"distinct"), 0);
        assert!(matches!(stale, Err(StopError::AlreadyStopped { .. })));
    }

    #[test]
    fn pure_pending_signer_and_stale_generation_are_exact() {
        let stops = LineageStops::default();
        let pending = lineage(A, KEY_A, 0, LineageStatus::Pending);
        let target = lineage(B, KEY_B, 7, LineageStatus::Active);
        let err = stops
            .plan_install(&request(pending, target, 7, b"stop"), 1)
            .expect_err("pending signer");
        assert_eq!(err, StopError::PendingSigner { lineage: A });

        let active = lineage(A, KEY_A, 1, LineageStatus::Active);
        let err = stops
            .plan_install(&request(active, target, 6, b"stop"), 1)
            .expect_err("stale generation");
        assert_eq!(
            err,
            StopError::StaleGeneration {
                lineage: B,
                expected: 6,
                actual: 7,
            }
        );
    }
}
