use std::collections::BTreeMap;
use std::sync::{Arc, Mutex, RwLock};

use pqvcs_hosted_net::{
    current_peer_identity, HostedRequest, HostedResponse, HostedScope as WireScope, PeerRole,
    ServiceHandler, TransportError,
};
use pqvcs_hosted_store::transaction::{
    FencedTransactionStore, TransactionCoordinator, TransactionCoverage,
};
use pqvcs_hosted_store::{HostedAuditReplay, HostedStateStore};
use pqvcs_kernel_primitives::crypto::keys::Profile;
use pqvcs_kernel_primitives::encoding::Canonical;
use pqvcs_kernel_primitives::record::{HostedPolicyRelease, PublicKeyFile, StoredRecord};
use pqvcs_server_foundation::rec_codec::{put_b, put_n, put_u64, Reader};
use pqvcs_server_hosted::hosted_review::{
    FailureProjection, IngestOutcome, QueueItem, RefusalReportSubmission, ReviewPolicyPin,
    ServiceProjection,
};
use pqvcs_server_hosted::hosted_scope::{HostedScopeService, ScopedPolicyRelease};
use pqvcs_server_ops::hosted_operations::{verify_audit_checkpoint, AuditChain, AuditCheckpoint};
use pqvcs_server_proofs::change_proof::{self, RecordKind};
use pqvcs_wire::hosted_enrollment::{EnrollmentPreview, HostedScope as CoreScope};

use crate::control_plane::plane::Plane;
use crate::control_plane::{
    bad, done, fixed, key, rb, rej, ru, store_err, wire_scope, ControlPlaneReadState,
    ReadStateDelta, SUBJECT,
};
use crate::control_plane_audit::{
    replay_control_plane_audit_chains, ControlPlaneAuditState, ControlPlaneOperationsAudit,
};
use crate::payload;

/// Durable hosted control-plane service handler.
///
/// Read and admission paths borrow an `Arc` clone of the latest immutable
/// [`ControlPlaneReadSnapshot`] under a brief `RwLock` read guard and never
/// wait on in-flight storage or custody I/O. Mutating operations serialize
/// through `writer`, build the next snapshot in memory after durable commit,
/// and atomically swap the published snapshot before returning.
pub struct ControlPlaneService<S> {
    read_state: RwLock<ControlPlaneReadState>,
    writer: Mutex<Plane<S>>,
}

impl<S: HostedStateStore + Send + 'static> ControlPlaneService<S> {
    /// Opens and replays the durable control-plane journal.
    pub fn open(store: S) -> Result<Self, TransportError> {
        let plane = Plane::open(store)?;
        let read_state = plane.build_read_state();
        Ok(Self {
            read_state: RwLock::new(read_state),
            writer: Mutex::new(plane),
        })
    }

    /// Opens and replays the durable control-plane journal with an explicit
    /// server clock source for deterministic testing.
    pub fn open_with_clock(
        store: S,
        clock: impl Fn() -> Result<u64, TransportError> + Send + Sync + 'static,
    ) -> Result<Self, TransportError> {
        let plane = Plane::open_with_clock(store, Arc::new(clock))?;
        let read_state = plane.build_read_state();
        Ok(Self {
            read_state: RwLock::new(read_state),
            writer: Mutex::new(plane),
        })
    }

    fn sync_read_state(&self, plane: &mut Plane<S>) -> Result<(), TransportError> {
        ControlPlaneReadState::sync_from_plane(&self.read_state, plane)
    }

    /// Installs the fenced transaction executor before the service starts
    /// handling requests. The transaction store must be another handle to the
    /// same authoritative scoped store; the executor owns reservation, atomic
    /// state/result/audit commit, authoritative reread and custody coverage.
    /// Installing a second executor fails closed rather than replacing a live
    /// durability boundary.
    pub fn install_transaction_coordinator<St, C>(
        &self,
        mut transaction_store: St,
        coverage: C,
        operations_audit: ControlPlaneOperationsAudit,
    ) -> Result<(), TransportError>
    where
        St: FencedTransactionStore + HostedAuditReplay + Send + 'static,
        C: TransactionCoverage + Send + 'static,
    {
        let mut plane = self
            .writer
            .lock()
            .map_err(|_| rej("control-plane lock poisoned"))?;
        if plane.transaction_executor.is_some() {
            return Err(rej("control-plane transaction executor already installed"));
        }
        let audit_payloads = transaction_store
            .read_audit_payloads(SUBJECT)
            .map_err(store_err)?;
        let chains =
            replay_control_plane_audit_chains(operations_audit, &audit_payloads, plane.revision)?;
        plane.transaction_executor = Some(Box::new(TransactionCoordinator::new(
            transaction_store,
            coverage,
        )));
        plane.operations_audit = Some(ControlPlaneAuditState {
            binding: operations_audit,
            chains,
        });
        plane.pending_read_delta = ReadStateDelta::ScopesOnly;
        self.sync_read_state(&mut plane)?;
        Ok(())
    }

    /// Returns a snapshot of all replayed and live scoped operations-audit chains.
    pub fn audit_chains(&self) -> Result<BTreeMap<[u8; 48], AuditChain>, TransportError> {
        let rs = self
            .read_state
            .read()
            .map_err(|_| rej("control-plane snapshot lock poisoned"))?;
        Ok(rs.audit_chains.clone().unwrap_or_default())
    }

    /// Returns an independently transportable audit checkpoint for one scope.
    pub fn audit_checkpoint(
        &self,
        scope_digest: [u8; 48],
        checkpoint_time_ms: u64,
    ) -> Result<AuditCheckpoint, TransportError> {
        let rs = self
            .read_state
            .read()
            .map_err(|_| rej("control-plane snapshot lock poisoned"))?;
        let Some(chains) = rs.audit_chains.as_ref() else {
            return Err(rej("control-plane operations audit chain absent"));
        };
        let chain = chains
            .get(&scope_digest)
            .ok_or_else(|| rej("control-plane audit scope absent"))?;
        chain
            .checkpoint(checkpoint_time_ms)
            .map_err(|error| rej(format!("control-plane audit checkpoint: {error}")))
    }

    /// Verifies an independently transported checkpoint against the replayed
    /// control-plane chain for that scope.
    pub fn verify_audit_checkpoint(
        &self,
        checkpoint: &AuditCheckpoint,
    ) -> Result<(), TransportError> {
        let rs = self
            .read_state
            .read()
            .map_err(|_| rej("control-plane snapshot lock poisoned"))?;
        let Some(chains) = rs.audit_chains.as_ref() else {
            return Err(rej("control-plane operations audit chain absent"));
        };
        let chain = chains
            .get(checkpoint.scope_digest())
            .ok_or_else(|| rej("control-plane audit scope absent"))?;
        verify_audit_checkpoint(chain, checkpoint).map_err(|error| {
            rej(format!(
                "control-plane audit checkpoint verification: {error}"
            ))
        })
    }

    /// Returns a consistency snapshot of the replayed hosted-scope state for
    /// admission evaluation. The clone is immutable input to one immediate
    /// admission boundary; it is never used as an unauthenticated response.
    pub fn admission_state(
        &self,
    ) -> Result<(HostedScopeService, BTreeMap<WireScope, CoreScope>), TransportError> {
        let rs = self
            .read_state
            .read()
            .map_err(|_| rej("control-plane snapshot lock poisoned"))?;
        let mut enrolled = BTreeMap::new();
        for scope in rs.core_scopes.values() {
            enrolled.insert(wire_scope(scope)?, scope.clone());
        }
        Ok(((*rs.scopes).clone(), enrolled))
    }

    /// Borrows the replayed hosted-scope service and the single requested core
    /// scope (if replayed) from the published immutable snapshot without
    /// cloning `HostedScopeService` or waiting on in-flight mutations.
    pub fn with_admission_scope<R>(
        &self,
        wire_scope: &WireScope,
        f: impl FnOnce(&HostedScopeService, Option<&CoreScope>) -> R,
    ) -> Result<R, TransportError> {
        let (scopes, core_scopes) = {
            let rs = self
                .read_state
                .read()
                .map_err(|_| rej("control-plane snapshot lock poisoned"))?;
            (Arc::clone(&rs.scopes), Arc::clone(&rs.core_scopes))
        };
        let core_scope = core_scopes.get(&key(wire_scope));
        Ok(f(&scopes, core_scope))
    }

    /// Applies one explicitly configured local bootstrap enrollment through
    /// the normal durable control-plane journal and pending-intent pipeline.
    ///
    /// This is not a network operation and does not admit external tenant
    /// data. Production service startup may use it only for operator-pinned
    /// initial enrollment material; exact retries remain inert and conflicting
    /// bytes remain conflicts.
    pub fn enroll_bootstrap(
        &self,
        actor: &str,
        request_id: Vec<u8>,
        preview_bytes: &[u8],
        identities: &[&str],
    ) -> Result<HostedResponse, TransportError> {
        let preview = EnrollmentPreview::decode(preview_bytes).map_err(|_| bad())?;
        let scope = wire_scope(&preview.scope)?;
        let request = HostedRequest {
            scope,
            operation: "enroll".to_owned(),
            request_id,
            expected_revision: 0,
            payload: payload::enroll(preview_bytes, identities),
        };
        let mut plane = self
            .writer
            .lock()
            .map_err(|_| rej("control-plane lock poisoned"))?;
        let result = plane.enroll_bootstrap(actor, request);
        self.sync_read_state(&mut plane)?;
        result
    }

    fn dispatch_authenticated(
        &self,
        identity: &str,
        request: HostedRequest,
    ) -> Result<HostedResponse, TransportError> {
        if Plane::<S>::durable_kind_for(&request, false)?.is_none() {
            let rs = self
                .read_state
                .read()
                .map_err(|_| rej("control-plane snapshot lock poisoned"))?;
            if rs.durable_failure {
                return HostedResponse::new(request.request_id, "host-unavailable", Vec::new());
            }
            if !rs.state_dirty {
                return rs.handle_read_only(identity, request);
            }
        }
        let mut plane = self
            .writer
            .lock()
            .map_err(|_| rej("control-plane lock poisoned"))?;
        let result = plane.handle(identity, request);
        self.sync_read_state(&mut plane)?;
        result
    }
}

impl<S: HostedStateStore + Send + 'static> ServiceHandler for ControlPlaneService<S> {
    fn handle(
        &self,
        role: PeerRole,
        request: HostedRequest,
    ) -> Result<HostedResponse, TransportError> {
        if role != PeerRole::Client {
            return Err(TransportError::ScopeDenied);
        }
        let identity =
            current_peer_identity().ok_or_else(|| rej("missing authenticated peer identity"))?;
        self.dispatch_authenticated(&identity, request)
    }

    fn handle_authenticated(
        &self,
        role: PeerRole,
        identity: &str,
        request: HostedRequest,
    ) -> Result<HostedResponse, TransportError> {
        if role != PeerRole::Client {
            return Err(TransportError::ScopeDenied);
        }
        self.dispatch_authenticated(identity, request)
    }
}

pub(crate) fn decode_wire_key(bytes: &[u8]) -> Result<WireScope, TransportError> {
    let mut r = Reader::new(bytes);
    let team = fixed::<16>(&rb(&mut r)?)?;
    let repository = fixed::<16>(&rb(&mut r)?)?;
    let authority_journal = fixed::<16>(&rb(&mut r)?)?;
    let target_log = fixed::<16>(&rb(&mut r)?)?;
    let target = String::from_utf8(rb(&mut r)?).map_err(|_| bad())?;
    done(&r, bytes.len())?;
    WireScope::new(team, repository, authority_journal, target_log, target)
}

pub(crate) fn proof_matches_active_release(
    proof_bytes: &[u8],
    release: &ScopedPolicyRelease,
) -> bool {
    let Ok(envelope) = change_proof::decode(proof_bytes) else {
        return false;
    };
    let Some(policy) = envelope.record(RecordKind::Policy) else {
        return false;
    };
    policy.bytes(1) == Some(&release.policy_id[..])
        && policy.uint(2) == Some(release.epoch)
        && policy.uint(3) == Some(release.version)
        && policy.bytes(7) == Some(&release.digest[..])
}

pub(crate) fn verify_release(
    scope: &CoreScope,
    key_bytes: &[u8],
    release_bytes: &[u8],
) -> Result<ScopedPolicyRelease, &'static str> {
    let deny = "host-deny-scope";
    let key_file = PublicKeyFile::decode(key_bytes).map_err(|_| deny)?;
    let profile = Profile::from_id(&scope.repository.signature_profile).ok_or(deny)?;
    let stored = StoredRecord::decode(release_bytes).map_err(|_| deny)?;
    let signed = stored
        .to_signed::<HostedPolicyRelease>()
        .map_err(|_| deny)?;
    let payload = signed.decode_payload().map_err(|_| deny)?;
    let expected = key_file
        .key
        .component_key_ids()
        .into_iter()
        .map(|(_, id)| id)
        .collect::<Vec<_>>();
    if payload.header.component_key_ids != expected {
        return Err(deny);
    }
    signed.verify(profile, &key_file.key).map_err(|_| deny)?;
    let record = payload.record;
    let team_id: [u8; 16] = record.team_id.try_into().map_err(|_| deny)?;
    let repository: [u8; 16] = record.repository.try_into().map_err(|_| deny)?;
    let policy_id: [u8; 48] = record.policy_id.try_into().map_err(|_| deny)?;
    let digest: [u8; 48] = record.policy_digest.try_into().map_err(|_| deny)?;
    let predecessor = if record.predecessor_policy_digest.is_empty() {
        None
    } else {
        Some(
            record
                .predecessor_policy_digest
                .try_into()
                .map_err(|_| deny)?,
        )
    };
    let mut signer = [0u8; 48];
    signer.copy_from_slice(key_file.key.key_id().as_bytes());
    Ok(ScopedPolicyRelease {
        scope: scope.clone(),
        team_id,
        repository,
        branch_or_target: record.branch_or_target,
        policy_id,
        epoch: record.epoch,
        version: record.version,
        digest,
        predecessor_policy_digest: predecessor,
        policy_bytes: record.policy_bytes,
        signer_key_id: signer,
        bytes: release_bytes.to_vec(),
    })
}

pub(crate) fn read_opt(r: &mut Reader<'_>) -> Result<Option<Vec<u8>>, TransportError> {
    match ru(r)? {
        0 => Ok(None),
        1 => Ok(Some(rb(r)?)),
        _ => Err(bad()),
    }
}

pub(crate) fn read_u64_opt(r: &mut Reader<'_>) -> Result<Option<u64>, TransportError> {
    match ru(r)? {
        0 => Ok(None),
        1 => Ok(Some(ru(r)?)),
        _ => Err(bad()),
    }
}

pub(crate) fn service_projection(r: &mut Reader<'_>) -> Result<ServiceProjection, TransportError> {
    ServiceProjection::new(rb(r)?, rb(r)?, rb(r)?).map_err(|_| bad())
}

pub(crate) fn report_input(
    r: &mut Reader<'_>,
    evaluation_time_ms: u64,
) -> Result<RefusalReportSubmission, TransportError> {
    let attempt = rb(r)?;
    let report = rb(r)?;
    let run = rb(r)?;
    let delegation = rb(r)?;
    let target = rb(r)?;
    let policy = ReviewPolicyPin::new(fixed::<48>(&rb(r)?)?, ru(r)?, ru(r)?, fixed::<48>(&rb(r)?)?)
        .map_err(|_| bad())?;
    let code = rb(r)?;
    let field = rb(r)?;
    let next_action = rb(r)?;
    let failure = FailureProjection::new(
        code,
        field.clone(),
        Vec::new(),
        Vec::new(),
        next_action,
        b"shared refusal report".to_vec(),
    )
    .map_err(|_| bad())?;
    let service = service_projection(r)?;
    let _client_time = ru(r)?;
    let paths = if field.is_empty() {
        Vec::new()
    } else {
        vec![field]
    };
    RefusalReportSubmission::new(
        attempt,
        report,
        run,
        delegation,
        target,
        policy,
        failure,
        paths,
        service,
        evaluation_time_ms,
    )
    .map_err(|_| bad())
}

pub(crate) fn encode_ingest(value: &IngestOutcome) -> Vec<u8> {
    let mut out = Vec::new();
    match value {
        IngestOutcome::NewSubject {
            subject_id,
            superseded,
        } => {
            put_u64(&mut out, 1);
            let _ = put_b(&mut out, subject_id);
            let _ = put_n(&mut out, superseded.len());
            for old in superseded {
                let _ = put_b(&mut out, old);
            }
        }
        IngestOutcome::Duplicate {
            subject_id,
            duplicate_count,
        } => {
            put_u64(&mut out, 2);
            let _ = put_b(&mut out, subject_id);
            put_u64(&mut out, *duplicate_count);
        }
    }
    out
}

pub(crate) fn opt(out: &mut Vec<u8>, value: Option<&[u8]>) {
    if let Some(value) = value {
        put_u64(out, 1);
        let _ = put_b(out, value);
    } else {
        put_u64(out, 0);
    }
}

pub(crate) fn encode_item(item: &QueueItem) -> Vec<u8> {
    let s = &item.summary;
    let mut out = Vec::new();
    let _ = put_b(&mut out, &s.subject_id);
    let _ = put_b(&mut out, s.kind.token().as_bytes());
    let _ = put_b(&mut out, s.outcome.token().as_bytes());
    let _ = put_b(&mut out, s.verification_basis.token().as_bytes());
    let _ = put_b(&mut out, s.review_state.token().as_bytes());
    let _ = put_b(&mut out, &s.run_id);
    let _ = put_b(&mut out, &s.target_ref);
    let _ = put_b(&mut out, &s.policy.digest);
    opt(&mut out, s.assignee.as_deref());
    put_u64(&mut out, s.revision);
    put_u64(&mut out, s.duplicate_count);
    put_u64(&mut out, s.first_received_ms);
    opt(&mut out, s.superseded_by.as_ref().map(|x| &x[..]));
    let _ = put_n(&mut out, item.audit.len());
    for event in &item.audit {
        put_u64(&mut out, event.revision);
        let _ = put_b(&mut out, &event.actor);
        opt(&mut out, event.assignee.as_deref());
        let _ = put_b(&mut out, event.operation.token().as_bytes());
        let _ = put_b(&mut out, event.result.token().as_bytes());
        put_u64(&mut out, event.logical_time_ms);
    }
    let _ = put_b(&mut out, &s.policy.policy_id);
    put_u64(&mut out, s.policy.epoch);
    put_u64(&mut out, s.policy.version);
    opt(&mut out, s.proof_digest.as_ref().map(|x| &x[..]));
    opt(&mut out, s.report_digest.as_ref().map(|x| &x[..]));
    let _ = put_b(&mut out, &s.next_action);
    if let Some(exception) = &s.first_exception {
        put_u64(&mut out, 1);
        let _ = put_b(&mut out, &exception.code);
        let _ = put_b(&mut out, &exception.field);
        let _ = put_b(&mut out, &exception.next_action);
    } else {
        put_u64(&mut out, 0);
    }
    let _ = put_b(&mut out, &item.intake_attempt_id);
    let _ = put_b(&mut out, &item.delegation_id);
    let _ = put_n(&mut out, item.supersedes.len());
    for old in &item.supersedes {
        let _ = put_b(&mut out, old);
    }
    out
}
