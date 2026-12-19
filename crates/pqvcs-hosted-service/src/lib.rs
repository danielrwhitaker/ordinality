//! M7 scoped control-plane dispatch, archive/export lifecycle workers, and
//! canonical transport payload helpers.
//!
//! The control-plane adapter binds `HostedScopeService` and `SharedExceptionQueue`
//! to the real M7 transport and the `HostedStateStore` port. Admitted reducer
//! inputs are canonically journaled in the state object and replayed in order
//! after restart.
//!
//! The lifecycle worker is deliberately small and deterministic: authoritative
//! reducer state is loaded by scoped revision, mutated in memory, encoded as a
//! complete canonical snapshot, and committed with compare-and-swap plus a
//! writer fence. Request reservations are scoped and store the exact
//! logical-input digest, so a lost acknowledgement resolves without repeating
//! effects while a rebound request remains a conflict.

#![forbid(unsafe_code)]

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::sync::Arc;
use std::sync::Mutex;

use aws_lc_rs::digest::{digest, SHA384};
use pqvcs_hosted_net::{
    current_peer_identity, HostedRequest, HostedResponse, HostedScope as WireScope, PeerRole,
    ServiceHandler, TransportError,
};
use pqvcs_hosted_store::{HostedStateStore, PendingResolution};
use pqvcs_kernel::crypto::keys::{Profile, PublicKey, SigAlgorithm};
use pqvcs_kernel::crypto::{verify_signature, Signature};
use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::record::{HostedPolicyRelease, PublicKeyFile, StoredRecord};
use pqvcs_server_core::change_proof::{
    self, ProofRecord, ProofSignatureVerifier, ProofTrustAnchors, RecordKind,
    SignatureVerificationRefusal, TrustedProofKey,
};
use pqvcs_server_core::error::StorageFailure;
use pqvcs_server_core::hosted_archive::{
    preview_proof_set, ArchivePreviewItem, ArchiveReceipt, CancellationReceipt, DeletionReport,
    ExportArtifact, HostedArchiveService, ProofSetInput,
};
use pqvcs_server_core::hosted_enrollment::{
    EnrollmentPreview, HostedGrant, HostedScope, HostedScope as CoreScope,
};
use pqvcs_server_core::hosted_review::{
    FailureProjection, IngestOutcome, ProofIngest, QueueFilter, QueueItem, QueueItemKind,
    QueueOutcome, RefusalReportSubmission, ReviewPolicyPin, ServiceProjection,
    SharedExceptionQueue,
};
use pqvcs_server_core::hosted_scope::{
    HostOutcome, HostedCaller, HostedRequestId, HostedScopeService, ScopedPolicyRelease,
};
use pqvcs_server_core::rec_codec::{put_b, put_n, put_u64, Reader};
use pqvcs_server_core::storage::FenceToken;

const SUBJECT: &[u8] = b"hosted-control-plane";
const TAG: &[u8] = b"pqvcs/hosted-control-plane/v1\0";
const MAX_EVENTS: usize = 65_536;
const EV_ENROLL: u64 = 1;
const EV_POLICY: u64 = 2;
const EV_REVIEW: u64 = 3;

#[derive(Debug)]
struct KernelProofSignatureVerifier;

impl ProofSignatureVerifier for KernelProofSignatureVerifier {
    fn verify_signature(
        &self,
        algorithm: &[u8],
        public_key_bytes: &[u8],
        payload: &[u8],
        signature: &[u8],
    ) -> Result<(), SignatureVerificationRefusal> {
        let alg = SigAlgorithm::from_id(algorithm)
            .ok_or(SignatureVerificationRefusal::UnsupportedAlgorithm)?;
        let pk = PublicKey::from_encoded(alg, public_key_bytes)
            .map_err(|_| SignatureVerificationRefusal::Malformed)?;
        let sig = Signature::new(alg, signature.to_vec());
        verify_signature(&pk, payload, &sig).map_err(|_| SignatureVerificationRefusal::Invalid)
    }
}

/// Returns a kernel-backed proof signature verifier supporting strict, interim,
/// and RFC composite algorithms.
pub fn kernel_proof_verifier() -> Arc<dyn ProofSignatureVerifier> {
    Arc::new(KernelProofSignatureVerifier)
}
const R_PROOF: u64 = 1;
const R_REPORT: u64 = 2;
const R_CLAIM: u64 = 3;
const R_HANDOFF: u64 = 4;
const R_REVIEWED: u64 = 5;
const R_TRUST_ANCHORS: u64 = 6;
const R_GET: u64 = 20;
const R_LIST: u64 = 21;

fn sha384(bytes: &[u8]) -> [u8; 48] {
    let d = digest(&SHA384, bytes);
    let mut out = [0u8; 48];
    out.copy_from_slice(d.as_ref());
    out
}
fn principal(identity: &str) -> [u8; 16] {
    let mut x = b"pqvcs/hosted-principal/v1\0".to_vec();
    x.extend_from_slice(identity.as_bytes());
    let d = sha384(&x);
    let mut out = [0u8; 16];
    out.copy_from_slice(&d[..16]);
    out
}
fn bad() -> TransportError {
    TransportError::MalformedFrame("control-plane payload")
}
fn rej(text: impl Into<String>) -> TransportError {
    TransportError::Rejected(text.into())
}
fn store_err(error: impl std::fmt::Display) -> TransportError {
    rej(format!("hosted state store: {error}"))
}
fn fixed<const N: usize>(bytes: &[u8]) -> Result<[u8; N], TransportError> {
    bytes.try_into().map_err(|_| bad())
}
fn rb<'a>(r: &mut Reader<'a>) -> Result<Vec<u8>, TransportError> {
    Ok(r.b().map_err(|_| bad())?.bytes.to_vec())
}
fn ru(r: &mut Reader<'_>) -> Result<u64, TransportError> {
    r.u64().map_err(|_| bad())
}
fn done(r: &Reader<'_>, len: usize) -> Result<(), TransportError> {
    if r.pos() == len {
        Ok(())
    } else {
        Err(bad())
    }
}
fn outcome<T>(value: &HostOutcome<T>) -> &'static str {
    match value {
        HostOutcome::Accepted(_) => "host-accepted",
        HostOutcome::InertRetry(_) => "host-inert-retry",
        HostOutcome::Conflict => "host-conflict",
        HostOutcome::DenyScope => "host-deny-scope",
        HostOutcome::Incomplete => "host-incomplete",
        HostOutcome::Indeterminate => "host-indeterminate",
        HostOutcome::Unavailable => "host-unavailable",
        HostOutcome::RetentionExpired => "host-retention-expired",
    }
}
fn key(scope: &WireScope) -> Vec<u8> {
    let mut out = Vec::new();
    for x in [
        &scope.team[..],
        &scope.repository[..],
        &scope.authority_journal[..],
        &scope.target_log[..],
        scope.target.as_bytes(),
    ] {
        let _ = put_b(&mut out, x);
    }
    out
}
fn matches_wire(wire: &WireScope, core: &CoreScope) -> bool {
    wire.team == core.team_id
        && wire.repository == core.repository.repository_id
        && wire.authority_journal == core.authority_journal_id
        && wire.target_log == core.target_log_id
        && wire.target.as_bytes() == core.target.as_slice()
}
fn wire_scope(scope: &CoreScope) -> Result<WireScope, TransportError> {
    WireScope::new(
        scope.team_id,
        scope.repository.repository_id,
        scope.authority_journal_id,
        scope.target_log_id,
        String::from_utf8(scope.target.clone()).map_err(|_| bad())?,
    )
}
fn event(
    kind: u64,
    actor: &str,
    request_id: &[u8],
    payload: &[u8],
    outcome: &str,
    result: &[u8],
) -> Vec<u8> {
    let mut out = Vec::new();
    put_u64(&mut out, kind);
    let _ = put_b(&mut out, actor.as_bytes());
    let _ = put_b(&mut out, request_id);
    let _ = put_b(&mut out, payload);
    let _ = put_b(&mut out, outcome.as_bytes());
    let _ = put_b(&mut out, result);
    out
}
type EventFields = (u64, String, Vec<u8>, Vec<u8>, String, Vec<u8>);

fn parse_event(bytes: &[u8]) -> Result<EventFields, TransportError> {
    let mut r = Reader::new(bytes);
    let kind = ru(&mut r)?;
    let actor = String::from_utf8(rb(&mut r)?).map_err(|_| bad())?;
    let request = rb(&mut r)?;
    let payload = rb(&mut r)?;
    let outcome = String::from_utf8(rb(&mut r)?).map_err(|_| bad())?;
    let result = rb(&mut r)?;
    done(&r, bytes.len())?;
    Ok((kind, actor, request, payload, outcome, result))
}
fn snap(events: &[Vec<u8>]) -> Vec<u8> {
    let mut out = TAG.to_vec();
    let _ = put_n(&mut out, events.len());
    for event in events {
        let _ = put_b(&mut out, event);
    }
    out
}
fn parse_snap(bytes: &[u8]) -> Result<Vec<Vec<u8>>, TransportError> {
    let mut r = Reader::new(bytes);
    r.tag(TAG).map_err(|_| bad())?;
    let count = usize::try_from(r.n().map_err(|_| bad())?).map_err(|_| bad())?;
    if count > MAX_EVENTS {
        return Err(TransportError::FrameTooLarge);
    }
    let mut events = Vec::with_capacity(count);
    for _ in 0..count {
        events.push(rb(&mut r)?);
    }
    done(&r, bytes.len())?;
    Ok(events)
}
fn encode_stored_result(outcome: &str, result: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    let _ = put_b(&mut out, outcome.as_bytes());
    let _ = put_b(&mut out, result);
    out
}

fn decode_stored_result(bytes: &[u8]) -> Result<(String, Vec<u8>), TransportError> {
    let mut r = Reader::new(bytes);
    let outcome = String::from_utf8(rb(&mut r)?).map_err(|_| bad())?;
    let result = rb(&mut r)?;
    done(&r, bytes.len())?;
    Ok((outcome, result))
}

fn retry_outcome(outcome: String) -> String {
    if outcome == "host-accepted" {
        "host-inert-retry".to_owned()
    } else {
        outcome
    }
}

struct Applied {
    outcome: &'static str,
    result: Vec<u8>,
    journal: bool,
}
impl Applied {
    fn new(outcome: &'static str, result: Vec<u8>, journal: bool) -> Self {
        Self {
            outcome,
            result,
            journal,
        }
    }
}
struct Plane<S> {
    store: S,
    scopes: HostedScopeService,
    queue: SharedExceptionQueue,
    core_scopes: BTreeMap<Vec<u8>, CoreScope>,
    events: Vec<Vec<u8>>,
    revision: u64,
    fence: u64,
    durable_failure: bool,
}
impl<S: HostedStateStore> Plane<S> {
    fn open(mut store: S) -> Result<Self, TransportError> {
        let loaded = store.load(SUBJECT).map_err(store_err)?;
        let (events, revision, fence) = match loaded {
            None => (Vec::new(), 0, 0),
            Some(s) => (parse_snap(&s.bytes)?, s.revision, s.fence.get()),
        };
        let mut plane = Self {
            store,
            scopes: HostedScopeService::new(),
            queue: SharedExceptionQueue::new(),
            core_scopes: BTreeMap::new(),
            events,
            revision,
            fence,
            durable_failure: false,
        };
        for event in plane.events.clone() {
            let (kind, actor, request, payload, _, _) = parse_event(&event)?;
            plane.apply(kind, &actor, &request, &payload)?;
        }
        Ok(plane)
    }
    fn scope(&self, wire: &WireScope) -> Option<CoreScope> {
        self.core_scopes.get(&key(wire)).cloned()
    }
    fn caller(identity: &str, scope: &CoreScope) -> HostedCaller {
        HostedCaller::enrolled(scope.team_id, principal(identity))
    }
    fn apply(
        &mut self,
        kind: u64,
        actor: &str,
        request_id: &[u8],
        payload: &[u8],
    ) -> Result<Applied, TransportError> {
        match kind {
            EV_ENROLL => self.apply_enroll(actor, request_id, payload),
            EV_POLICY => self.apply_policy(actor, request_id, payload),
            EV_REVIEW => self.apply_review(actor, payload),
            _ => Err(bad()),
        }
    }
    fn apply_enroll(
        &mut self,
        actor: &str,
        request_id: &[u8],
        payload: &[u8],
    ) -> Result<Applied, TransportError> {
        let mut r = Reader::new(payload);
        let preview_bytes = rb(&mut r)?;
        let count = usize::try_from(r.n().map_err(|_| bad())?).map_err(|_| bad())?;
        if count > 32 {
            return Err(bad());
        }
        let mut identities = BTreeSet::from([actor.to_owned()]);
        for _ in 0..count {
            let identity = String::from_utf8(rb(&mut r)?).map_err(|_| bad())?;
            if identity.is_empty() || identity.len() > 128 {
                return Err(bad());
            }
            identities.insert(identity);
        }
        done(&r, payload.len())?;
        let preview = EnrollmentPreview::decode(&preview_bytes).map_err(|_| bad())?;
        let grants = preview.requested_grants.clone();
        let initial = identities
            .iter()
            .map(|x| (principal(x), grants.clone()))
            .collect();
        let rid = HostedRequestId::new(request_id.to_vec()).map_err(|_| bad())?;
        let result = self
            .scopes
            .enroll(&rid, preview.clone(), initial)
            .map_err(|e| rej(e.to_string()))?;
        if matches!(
            result,
            HostOutcome::Accepted(_) | HostOutcome::InertRetry(_)
        ) {
            let wire = wire_scope(&preview.scope)?;
            self.core_scopes.insert(key(&wire), preview.scope.clone());
        }
        Ok(Applied::new(
            outcome(&result),
            Vec::new(),
            matches!(result, HostOutcome::Accepted(_)),
        ))
    }

    fn apply_policy(
        &mut self,
        actor: &str,
        request_id: &[u8],
        payload: &[u8],
    ) -> Result<Applied, TransportError> {
        let mut r = Reader::new(payload);
        let scope_key = rb(&mut r)?;
        let key_bytes = rb(&mut r)?;
        let release_bytes = rb(&mut r)?;
        done(&r, payload.len())?;
        let wire = decode_wire_key(&scope_key)?;
        let Some(scope) = self.scope(&wire) else {
            return Ok(Applied::new("host-incomplete", Vec::new(), false));
        };
        let release = match verify_release(&scope, &key_bytes, &release_bytes) {
            Ok(x) => x,
            Err(code) => return Ok(Applied::new(code, Vec::new(), false)),
        };
        let rid = HostedRequestId::new(request_id.to_vec()).map_err(|_| bad())?;
        let result = self
            .scopes
            .publish_policy(Self::caller(actor, &scope), &scope, &rid, release)
            .map_err(|e| rej(e.to_string()))?;
        Ok(Applied::new(
            outcome(&result),
            Vec::new(),
            matches!(result, HostOutcome::Accepted(_)),
        ))
    }

    fn apply_review(&mut self, actor: &str, payload: &[u8]) -> Result<Applied, TransportError> {
        let mut head = Reader::new(payload);
        let op = ru(&mut head)?;
        let wire = decode_wire_key(&rb(&mut head)?)?;
        let body = &payload[head.pos()..];
        let Some(scope) = self.scope(&wire) else {
            return Ok(Applied::new("host-incomplete", Vec::new(), false));
        };
        if !self
            .scopes
            .has_grant(&scope, principal(actor), HostedGrant::Reviewer)
        {
            return Ok(Applied::new("host-deny-scope", Vec::new(), false));
        }
        let mut r = Reader::new(body);
        match op {
            R_TRUST_ANCHORS => {
                let count = usize::try_from(r.n().map_err(|_| bad())?).map_err(|_| bad())?;
                if count == 0 || count > 32 {
                    return Err(bad());
                }
                let mut keys = Vec::with_capacity(count);
                for _ in 0..count {
                    let alg = rb(&mut r)?;
                    let pk = rb(&mut r)?;
                    let key = TrustedProofKey::new(alg, pk).map_err(|_| bad())?;
                    keys.push(key);
                }
                done(&r, body.len())?;
                let caller = principal(actor);
                if !self
                    .scopes
                    .has_grant(&scope, caller, HostedGrant::PolicyPublisher)
                    && !self
                        .scopes
                        .has_grant(&scope, caller, HostedGrant::RetentionAdministrator)
                {
                    return Ok(Applied::new("host-deny-scope", Vec::new(), false));
                }
                let anchors = ProofTrustAnchors::new(keys)
                    .map_err(|_| bad())?
                    .with_verifier(kernel_proof_verifier());
                self.scopes
                    .set_proof_trust_anchors(&scope, anchors.clone())
                    .map_err(|e| rej(e.to_string()))?;
                self.queue
                    .set_trust_anchors(scope, anchors)
                    .map_err(|e| rej(e.to_string()))?;
                Ok(Applied::new("host-accepted", Vec::new(), true))
            }
            R_PROOF => {
                let input = ProofIngest::new(
                    rb(&mut r)?,
                    rb(&mut r)?,
                    service_projection(&mut r)?,
                    ru(&mut r)?,
                )
                .map_err(|_| bad())?;
                done(&r, body.len())?;
                let ingested = match self.queue.ingest_proof(&scope, &input) {
                    Ok(x) => x,
                    Err(pqvcs_server_core::hosted_review::HostedReviewError::ProofRefused(_)) => {
                        return Ok(Applied::new("host-conflict", Vec::new(), false));
                    }
                    Err(e) => return Err(rej(e.to_string())),
                };
                Ok(Applied::new(
                    "host-accepted",
                    encode_ingest(&ingested),
                    true,
                ))
            }
            R_REPORT => {
                let input = report_input(&mut r)?;
                done(&r, body.len())?;
                let ingested = self
                    .queue
                    .ingest_refusal_report(&scope, &input)
                    .map_err(|e| rej(e.to_string()))?;
                Ok(Applied::new(
                    "host-accepted",
                    encode_ingest(&ingested),
                    true,
                ))
            }
            R_CLAIM | R_HANDOFF | R_REVIEWED => {
                let subject = fixed::<16>(&rb(&mut r)?)?;
                let expected = ru(&mut r)?;
                let time = ru(&mut r)?;
                let result = match op {
                    R_CLAIM => {
                        done(&r, body.len())?;
                        self.queue
                            .claim(&scope, subject, actor.as_bytes(), expected, time)
                    }
                    R_HANDOFF => {
                        let next = rb(&mut r)?;
                        let note = rb(&mut r)?;
                        done(&r, body.len())?;
                        self.queue.hand_off(
                            &scope,
                            subject,
                            actor.as_bytes(),
                            expected,
                            time,
                            &next,
                            &note,
                        )
                    }
                    _ => {
                        let note = rb(&mut r)?;
                        done(&r, body.len())?;
                        self.queue.mark_reviewed(
                            &scope,
                            subject,
                            actor.as_bytes(),
                            expected,
                            time,
                            &note,
                        )
                    }
                };
                match result {
                    Ok(revision) => {
                        let mut out = Vec::new();
                        put_u64(&mut out, revision);
                        Ok(Applied::new("host-accepted", out, true))
                    }
                    Err(
                        pqvcs_server_core::hosted_review::HostedReviewError::RevisionConflict {
                            ..
                        },
                    ) => Ok(Applied::new("host-conflict", Vec::new(), true)),
                    Err(_) => Ok(Applied::new("host-conflict", Vec::new(), false)),
                }
            }
            R_GET => {
                let subject = fixed::<16>(&rb(&mut r)?)?;
                done(&r, body.len())?;
                match self.queue.get(&scope, subject) {
                    Ok(item) => Ok(Applied::new("host-accepted", encode_item(&item), false)),
                    Err(_) => Ok(Applied::new("host-incomplete", Vec::new(), false)),
                }
            }
            R_LIST => {
                let run_id = read_opt(&mut r)?;
                let target_ref = read_opt(&mut r)?;
                let policy_digest = read_opt(&mut r)?.map(|x| fixed::<48>(&x)).transpose()?;
                let policy_epoch = read_u64_opt(&mut r)?;
                let policy_version = read_u64_opt(&mut r)?;
                let outcome = match ru(&mut r)? {
                    0 => None,
                    1 => Some(QueueOutcome::Accepted),
                    2 => Some(QueueOutcome::Refused),
                    3 => Some(QueueOutcome::Incomplete),
                    _ => return Err(bad()),
                };
                let kind = match ru(&mut r)? {
                    0 => None,
                    1 => Some(QueueItemKind::AcceptedProof),
                    2 => Some(QueueItemKind::RefusalReport),
                    3 => Some(QueueItemKind::IncompleteEvidence),
                    _ => return Err(bad()),
                };
                let include_superseded = match ru(&mut r)? {
                    0 => false,
                    1 => true,
                    _ => return Err(bad()),
                };
                let offset = usize::try_from(ru(&mut r)?).map_err(|_| bad())?;
                let limit = usize::try_from(ru(&mut r)?).map_err(|_| bad())?;
                done(&r, body.len())?;
                let filter = QueueFilter {
                    run_id,
                    target_ref,
                    policy_digest,
                    policy_epoch,
                    policy_version,
                    outcome,
                    kind,
                    include_superseded,
                    offset,
                    limit,
                };
                let summaries = self.queue.list(&scope, &filter);
                let mut items = Vec::new();
                for summary in summaries {
                    if let Ok(item) = self.queue.get(&scope, summary.subject_id) {
                        items.push(item);
                    }
                }
                let mut out = Vec::new();
                let _ = put_n(&mut out, items.len());
                for item in items {
                    let _ = put_b(&mut out, &encode_item(&item));
                }
                Ok(Applied::new("host-accepted", out, false))
            }
            _ => Err(bad()),
        }
    }

    fn cached(
        &self,
        kind: u64,
        request: &HostedRequest,
    ) -> Result<Option<(String, Vec<u8>)>, TransportError> {
        for event in &self.events {
            let (event_kind, _, request_id, payload, outcome, result) = parse_event(event)?;
            if event_kind == kind && request_id == request.request_id {
                if payload == request.payload {
                    return Ok(Some((retry_outcome(outcome), result)));
                }
                return Ok(Some(("host-conflict".to_owned(), Vec::new())));
            }
        }
        Ok(None)
    }

    fn persist(
        &mut self,
        kind: u64,
        actor: &str,
        request: &HostedRequest,
        applied: Applied,
    ) -> Result<(String, Vec<u8>), TransportError> {
        if applied.journal {
            if self.events.len() >= MAX_EVENTS {
                return Ok(("host-unavailable".to_owned(), Vec::new()));
            }
            self.events.push(event(
                kind,
                actor,
                &request.request_id,
                &request.payload,
                applied.outcome,
                &applied.result,
            ));
            let bytes = snap(&self.events);
            let next_fence = self
                .fence
                .checked_add(1)
                .ok_or(TransportError::FrameTooLarge)?;
            let mut audit = Vec::new();
            let _ = put_b(&mut audit, request.operation.as_bytes());
            let _ = put_b(&mut audit, &request.request_id);
            let committed = self.store.commit(
                SUBJECT,
                self.revision,
                FenceToken::new(self.fence),
                FenceToken::new(next_fence),
                &bytes,
                &audit,
                &[],
            );
            match committed {
                Ok(commit) => {
                    self.revision = commit.revision;
                    self.fence = commit.fence.get();
                }
                Err(error) => {
                    self.events.pop();
                    self.durable_failure = true;
                    return Err(store_err(error));
                }
            }
        }
        Ok((applied.outcome.to_owned(), applied.result))
    }

    fn handle_inner(
        &mut self,
        actor: &str,
        request: HostedRequest,
    ) -> Result<HostedResponse, TransportError> {
        let (kind, applied) = match request.operation.as_str() {
            "enroll" => {
                let mut r = Reader::new(&request.payload);
                let preview_bytes = rb(&mut r)?;
                let preview = EnrollmentPreview::decode(&preview_bytes).map_err(|_| bad())?;
                if !matches_wire(&request.scope, &preview.scope) {
                    return HostedResponse::new(request.request_id, "host-deny-scope", Vec::new());
                }
                if let Some((outcome, result)) = self.cached(EV_ENROLL, &request)? {
                    return HostedResponse::new(request.request_id, outcome, result);
                }
                let applied = self.apply_enroll(actor, &request.request_id, &request.payload)?;
                (EV_ENROLL, applied)
            }
            "policy-publish" => {
                let mut r = Reader::new(&request.payload);
                let payload_key = rb(&mut r)?;
                if payload_key != key(&request.scope) {
                    return HostedResponse::new(request.request_id, "host-deny-scope", Vec::new());
                }
                if let Some((outcome, result)) = self.cached(EV_POLICY, &request)? {
                    return HostedResponse::new(request.request_id, outcome, result);
                }
                let applied = self.apply_policy(actor, &request.request_id, &request.payload)?;
                (EV_POLICY, applied)
            }
            "policy-fetch" | "policy-sync" => {
                let Some(scope) = self.scope(&request.scope) else {
                    return HostedResponse::new(request.request_id, "host-incomplete", Vec::new());
                };
                let result = self.scopes.read_policy(Self::caller(actor, &scope), &scope);
                let bytes = match &result {
                    HostOutcome::Accepted(release) | HostOutcome::InertRetry(release) => {
                        release.bytes.clone()
                    }
                    _ => Vec::new(),
                };
                return HostedResponse::new(request.request_id, outcome(&result), bytes);
            }
            "review" => {
                let mut r = Reader::new(&request.payload);
                let op = ru(&mut r)?;
                let payload_key = rb(&mut r)?;
                if payload_key != key(&request.scope) {
                    return HostedResponse::new(request.request_id, "host-deny-scope", Vec::new());
                }
                if !matches!(op, R_GET | R_LIST) {
                    if let Some((outcome, result)) = self.cached(EV_REVIEW, &request)? {
                        return HostedResponse::new(request.request_id, outcome, result);
                    }
                }
                let applied = self.apply_review(actor, &request.payload)?;
                if matches!(op, R_GET | R_LIST) {
                    return HostedResponse::new(
                        request.request_id,
                        applied.outcome,
                        applied.result,
                    );
                }
                (EV_REVIEW, applied)
            }
            _ => return Err(TransportError::UnknownFrame),
        };
        let (outcome, result) = self.persist(kind, actor, &request, applied)?;
        HostedResponse::new(request.request_id, outcome, result)
    }

    fn durable_kind(&self, request: &HostedRequest) -> Result<Option<u64>, TransportError> {
        match request.operation.as_str() {
            "enroll" => Ok(Some(EV_ENROLL)),
            "policy-publish" => Ok(Some(EV_POLICY)),
            "review" => {
                let mut r = Reader::new(&request.payload);
                let op = ru(&mut r)?;
                Ok((!matches!(op, R_GET | R_LIST)).then_some(EV_REVIEW))
            }
            _ => Ok(None),
        }
    }

    fn journal_entry(
        &self,
        kind: u64,
        request: &HostedRequest,
    ) -> Result<Option<(String, Vec<u8>)>, TransportError> {
        for event in &self.events {
            let (event_kind, _, request_id, payload, outcome, result) = parse_event(event)?;
            if event_kind == kind && request_id == request.request_id {
                return (payload == request.payload)
                    .then_some((outcome, result))
                    .map_or_else(
                        || Ok(Some(("host-conflict".to_owned(), Vec::new()))),
                        |value| Ok(Some(value)),
                    );
            }
        }
        Ok(None)
    }

    fn request_digest(request: &HostedRequest) -> [u8; 48] {
        let mut preimage = b"pqvcs/hosted-control-plane-request/v1 ".to_vec();
        for bytes in [
            request.operation.as_bytes(),
            request.request_id.as_slice(),
            request.payload.as_slice(),
        ] {
            put_u64(&mut preimage, bytes.len() as u64);
            preimage.extend_from_slice(bytes);
        }
        sha384(&preimage)
    }

    fn handle(
        &mut self,
        actor: &str,
        request: HostedRequest,
    ) -> Result<HostedResponse, TransportError> {
        if self.durable_failure {
            return HostedResponse::new(request.request_id, "host-unavailable", Vec::new());
        }
        let Some(kind) = self.durable_kind(&request)? else {
            return self.handle_inner(actor, request);
        };
        let digest = Self::request_digest(&request);
        match self
            .store
            .resolve(request.operation.as_bytes(), &request.request_id)
            .map_err(store_err)?
        {
            PendingResolution::Completed {
                request_digest,
                result,
            } => {
                if request_digest != digest {
                    return HostedResponse::new(request.request_id, "host-conflict", Vec::new());
                }
                let (outcome, result) = decode_stored_result(&result)?;
                return HostedResponse::new(request.request_id, retry_outcome(outcome), result);
            }
            PendingResolution::Pending { request_digest } => {
                if request_digest != digest {
                    return HostedResponse::new(request.request_id, "host-conflict", Vec::new());
                }
                let Some((outcome, result)) = self.journal_entry(kind, &request)? else {
                    return HostedResponse::new(
                        request.request_id,
                        "host-indeterminate",
                        Vec::new(),
                    );
                };
                let stored = encode_stored_result(&outcome, &result);
                let mut audit = Vec::new();
                let _ = put_b(&mut audit, b"recover-pending");
                self.store
                    .complete_pending(
                        request.operation.as_bytes(),
                        &request.request_id,
                        digest,
                        &stored,
                        &audit,
                        &[],
                    )
                    .map_err(store_err)?;
                return HostedResponse::new(request.request_id, retry_outcome(outcome), result);
            }
            PendingResolution::Absent => {}
        }
        self.store
            .reserve_pending(
                request.operation.as_bytes(),
                &request.request_id,
                SUBJECT,
                digest,
            )
            .map_err(store_err)?;
        let operation = request.operation.clone().into_bytes();
        let request_id = request.request_id.clone();
        let response = self.handle_inner(actor, request)?;
        let stored = encode_stored_result(&response.outcome, &response.result);
        let mut audit = Vec::new();
        let _ = put_b(&mut audit, &operation);
        let _ = put_b(&mut audit, &request_id);
        self.store
            .complete_pending(&operation, &request_id, digest, &stored, &audit, &[])
            .map_err(store_err)?;
        Ok(response)
    }
}

/// Durable hosted control-plane service handler.
pub struct ControlPlaneService<S> {
    inner: Mutex<Plane<S>>,
}

impl<S: HostedStateStore + Send + 'static> ControlPlaneService<S> {
    /// Opens and replays the durable control-plane journal.
    pub fn open(store: S) -> Result<Self, TransportError> {
        Ok(Self {
            inner: Mutex::new(Plane::open(store)?),
        })
    }
}

impl<S: HostedStateStore + Send + 'static> ServiceHandler for ControlPlaneService<S> {
    fn handle(
        &self,
        _role: PeerRole,
        request: HostedRequest,
    ) -> Result<HostedResponse, TransportError> {
        let identity =
            current_peer_identity().ok_or_else(|| rej("missing authenticated peer identity"))?;
        self.inner
            .lock()
            .map_err(|_| rej("control-plane lock poisoned"))?
            .handle(&identity, request)
    }
}

fn decode_wire_key(bytes: &[u8]) -> Result<WireScope, TransportError> {
    let mut r = Reader::new(bytes);
    let team = fixed::<16>(&rb(&mut r)?)?;
    let repository = fixed::<16>(&rb(&mut r)?)?;
    let authority_journal = fixed::<16>(&rb(&mut r)?)?;
    let target_log = fixed::<16>(&rb(&mut r)?)?;
    let target = String::from_utf8(rb(&mut r)?).map_err(|_| bad())?;
    done(&r, bytes.len())?;
    WireScope::new(team, repository, authority_journal, target_log, target)
}

fn verify_release(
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

fn read_opt(r: &mut Reader<'_>) -> Result<Option<Vec<u8>>, TransportError> {
    match ru(r)? {
        0 => Ok(None),
        1 => Ok(Some(rb(r)?)),
        _ => Err(bad()),
    }
}

fn read_u64_opt(r: &mut Reader<'_>) -> Result<Option<u64>, TransportError> {
    match ru(r)? {
        0 => Ok(None),
        1 => Ok(Some(ru(r)?)),
        _ => Err(bad()),
    }
}

fn service_projection(r: &mut Reader<'_>) -> Result<ServiceProjection, TransportError> {
    ServiceProjection::new(rb(r)?, rb(r)?, rb(r)?).map_err(|_| bad())
}

fn report_input(r: &mut Reader<'_>) -> Result<RefusalReportSubmission, TransportError> {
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
    let time = ru(r)?;
    let paths = if field.is_empty() {
        Vec::new()
    } else {
        vec![field]
    };
    RefusalReportSubmission::new(
        attempt, report, run, delegation, target, policy, failure, paths, service, time,
    )
    .map_err(|_| bad())
}

fn encode_ingest(value: &IngestOutcome) -> Vec<u8> {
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

fn opt(out: &mut Vec<u8>, value: Option<&[u8]>) {
    if let Some(value) = value {
        put_u64(out, 1);
        let _ = put_b(out, value);
    } else {
        put_u64(out, 0);
    }
}

fn encode_item(item: &QueueItem) -> Vec<u8> {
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
    out
}

/// Canonical client payload builders for the hosted control-plane operations.
pub mod payload {
    use super::*;

    /// Encodes enrollment input from the canonical local preview and bootstrap identities.
    pub fn enroll(preview: &[u8], identities: &[&str]) -> Vec<u8> {
        let mut out = Vec::new();
        let _ = put_b(&mut out, preview);
        let _ = put_n(&mut out, identities.len());
        for identity in identities {
            let _ = put_b(&mut out, identity.as_bytes());
        }
        out
    }

    /// Encodes scope proof trust anchors as `(algorithm, public_key)` pairs.
    pub fn trust_anchors(scope: &WireScope, keys: &[(&[u8], &[u8])]) -> Vec<u8> {
        let mut body = Vec::new();
        let _ = put_n(&mut body, keys.len());
        for (alg, pk) in keys {
            let _ = put_b(&mut body, alg);
            let _ = put_b(&mut body, pk);
        }
        scoped(scope, R_TRUST_ANCHORS, body)
    }

    /// Encodes a signed policy release and its publisher public-key file.
    pub fn policy(scope: &WireScope, key_file: &[u8], release: &[u8]) -> Vec<u8> {
        let mut out = Vec::new();
        let _ = put_b(&mut out, &key(scope));
        let _ = put_b(&mut out, key_file);
        let _ = put_b(&mut out, release);
        out
    }

    fn scoped(scope: &WireScope, op: u64, body: Vec<u8>) -> Vec<u8> {
        let mut out = Vec::new();
        put_u64(&mut out, op);
        let _ = put_b(&mut out, &key(scope));
        out.extend_from_slice(&body);
        out
    }

    /// Encodes proof ingestion.
    pub fn proof(scope: &WireScope, attempt: &[u8], proof: &[u8], time: u64) -> Vec<u8> {
        let mut body = Vec::new();
        let _ = put_b(&mut body, attempt);
        let _ = put_b(&mut body, proof);
        for x in [
            b"archived".as_slice(),
            b"witness-input-retained".as_slice(),
            b"policy-current".as_slice(),
        ] {
            let _ = put_b(&mut body, x);
        }
        put_u64(&mut body, time);
        scoped(scope, R_PROOF, body)
    }

    /// Encodes a bounded refusal report.
    #[allow(clippy::too_many_arguments)]
    pub fn report(
        scope: &WireScope,
        attempt: &[u8],
        report: &[u8],
        run: &[u8],
        target: &[u8],
        policy: ([u8; 48], u64, u64, [u8; 48]),
        code: &[u8],
        field: &[u8],
        next_action: &[u8],
        time: u64,
    ) -> Vec<u8> {
        let mut body = Vec::new();
        for x in [attempt, report, run, b"".as_slice(), target] {
            let _ = put_b(&mut body, x);
        }
        let _ = put_b(&mut body, &policy.0);
        put_u64(&mut body, policy.1);
        put_u64(&mut body, policy.2);
        let _ = put_b(&mut body, &policy.3);
        for x in [code, field, next_action] {
            let _ = put_b(&mut body, x);
        }
        for x in [
            b"archived".as_slice(),
            b"witness-input-retained".as_slice(),
            b"policy-current".as_slice(),
        ] {
            let _ = put_b(&mut body, x);
        }
        put_u64(&mut body, time);
        scoped(scope, R_REPORT, body)
    }

    /// Encodes claim.
    pub fn claim(scope: &WireScope, subject: [u8; 16], expected: u64, time: u64) -> Vec<u8> {
        review_mutation(scope, R_CLAIM, subject, expected, time, &[], &[])
    }

    /// Encodes handoff.
    pub fn handoff(
        scope: &WireScope,
        subject: [u8; 16],
        expected: u64,
        time: u64,
        next: &[u8],
        note: &[u8],
    ) -> Vec<u8> {
        review_mutation(scope, R_HANDOFF, subject, expected, time, next, note)
    }

    /// Encodes mark-reviewed.
    pub fn reviewed(
        scope: &WireScope,
        subject: [u8; 16],
        expected: u64,
        time: u64,
        note: &[u8],
    ) -> Vec<u8> {
        review_mutation(scope, R_REVIEWED, subject, expected, time, &[], note)
    }

    fn review_mutation(
        scope: &WireScope,
        op: u64,
        subject: [u8; 16],
        expected: u64,
        time: u64,
        next: &[u8],
        note: &[u8],
    ) -> Vec<u8> {
        let mut body = Vec::new();
        let _ = put_b(&mut body, &subject);
        put_u64(&mut body, expected);
        put_u64(&mut body, time);
        if op == R_HANDOFF {
            let _ = put_b(&mut body, next);
        }
        if op != R_CLAIM {
            let _ = put_b(&mut body, note);
        }
        scoped(scope, op, body)
    }

    /// Encodes a subject detail read.
    pub fn get(scope: &WireScope, subject: [u8; 16]) -> Vec<u8> {
        let mut body = Vec::new();
        let _ = put_b(&mut body, &subject);
        scoped(scope, R_GET, body)
    }

    /// Encodes a kind-filtered inventory read.
    pub fn list(
        scope: &WireScope,
        kind: u64,
        include_superseded: bool,
        offset: u64,
        limit: u64,
    ) -> Vec<u8> {
        list_filtered(
            scope,
            None,
            None,
            None,
            None,
            None,
            0,
            kind,
            include_superseded,
            offset,
            limit,
        )
    }

    /// Encodes an inventory read with exact run, target, policy, outcome and kind filters.
    #[allow(clippy::too_many_arguments)]
    pub fn list_filtered(
        scope: &WireScope,
        run_id: Option<&[u8]>,
        target_ref: Option<&[u8]>,
        policy_digest: Option<&[u8; 48]>,
        policy_epoch: Option<u64>,
        policy_version: Option<u64>,
        outcome: u64,
        kind: u64,
        include_superseded: bool,
        offset: u64,
        limit: u64,
    ) -> Vec<u8> {
        let mut body = Vec::new();
        for value in [run_id, target_ref, policy_digest.map(|x| &x[..])] {
            match value {
                Some(bytes) => {
                    put_u64(&mut body, 1);
                    let _ = put_b(&mut body, bytes);
                }
                None => put_u64(&mut body, 0),
            }
        }
        for value in [policy_epoch, policy_version] {
            match value {
                Some(number) => {
                    put_u64(&mut body, 1);
                    put_u64(&mut body, number);
                }
                None => put_u64(&mut body, 0),
            }
        }
        put_u64(&mut body, outcome);
        put_u64(&mut body, kind);
        put_u64(&mut body, u64::from(include_superseded));
        put_u64(&mut body, offset);
        put_u64(&mut body, limit);
        scoped(scope, R_LIST, body)
    }

    /// Decoded ingestion response fields.
    pub type IngestResult = (bool, [u8; 16], u64, Vec<[u8; 16]>);

    /// Decodes an ingestion response.
    pub fn ingest_result(bytes: &[u8]) -> Result<IngestResult, TransportError> {
        let mut r = Reader::new(bytes);
        let new = match ru(&mut r)? {
            1 => true,
            2 => false,
            _ => return Err(bad()),
        };
        let subject = fixed::<16>(&rb(&mut r)?)?;
        if new {
            let count = usize::try_from(r.n().map_err(|_| bad())?).map_err(|_| bad())?;
            let mut superseded = Vec::new();
            for _ in 0..count {
                superseded.push(fixed::<16>(&rb(&mut r)?)?);
            }
            Ok((true, subject, 0, superseded))
        } else {
            Ok((false, subject, ru(&mut r)?, Vec::new()))
        }
    }

    /// Reads one bounded field from an item projection.
    pub fn item_field(bytes: &[u8], index: usize) -> Result<Vec<u8>, TransportError> {
        let mut r = Reader::new(bytes);
        for _ in 0..index {
            let _ = rb(&mut r)?;
        }
        rb(&mut r)
    }
}

const MAX_COMMIT_ROUNDS: usize = 8;
/// Canonical stored-result record tag.
const RESULT_TAG: &[u8] = b"pqvcs/hosted-lifecycle-result/v1\0";
/// State subject inside the already tenant/repository-scoped state store.
pub const ARCHIVE_STATE_SUBJECT: &[u8] = b"archive-service";

/// Exact archive inventory supplied by the caller before acceptance.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExpectedArchiveInventory {
    /// Sorted unique object inventory rows.
    pub objects: Vec<ArchivePreviewItem>,
    /// Exact aggregate object-byte total.
    pub aggregate_bytes: u64,
}

/// Lifecycle worker error. Reducer authorization and lifecycle facts are
/// represented as [`HostOutcome`] values rather than errors.
#[derive(Debug)]
pub enum LifecycleError {
    /// Scoped state or archive-object storage failed.
    Store(StorageFailure),
    /// Canonical input, state or result bytes were malformed.
    MalformedInput(&'static str),
    /// Reducer input or persisted state was malformed.
    Archive(pqvcs_server_core::hosted_archive::HostedArchiveError),
}

impl fmt::Display for LifecycleError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Store(error) => write!(f, "object storage failed: {error:?}"),
            Self::MalformedInput(what) => write!(f, "malformed input: {what}"),
            Self::Archive(error) => write!(f, "archive reducer failed: {error}"),
        }
    }
}

impl std::error::Error for LifecycleError {}

impl From<StorageFailure> for LifecycleError {
    fn from(error: StorageFailure) -> Self {
        Self::Store(error)
    }
}

impl From<pqvcs_server_core::hosted_archive::HostedArchiveError> for LifecycleError {
    fn from(error: pqvcs_server_core::hosted_archive::HostedArchiveError) -> Self {
        Self::Archive(error)
    }
}

fn malformed(what: &'static str) -> LifecycleError {
    LifecycleError::MalformedInput(what)
}

fn logical_digest(operation: &[u8], input: &[u8]) -> [u8; 48] {
    let mut bytes = Vec::with_capacity(operation.len().saturating_add(input.len()));
    bytes.extend_from_slice(operation);
    bytes.push(0);
    bytes.extend_from_slice(input);
    change_proof::sha384(&bytes)
}

fn encode_archive_receipt(receipt: &ArchiveReceipt) -> Result<Vec<u8>, LifecycleError> {
    let mut out = Vec::new();
    out.extend_from_slice(b"pqvcs/archive-receipt/v1\0");
    put_b(&mut out, &receipt.proof_id).map_err(|_| malformed("archive receipt"))?;
    put_b(&mut out, &receipt.proof_digest).map_err(|_| malformed("archive receipt"))?;
    put_u64(&mut out, receipt.inventory_revision);
    put_b(&mut out, &receipt.package_digest).map_err(|_| malformed("archive receipt"))?;
    put_u64(&mut out, receipt.expires_at_ms);
    Ok(out)
}

fn decode_archive_receipt(bytes: &[u8]) -> Result<ArchiveReceipt, LifecycleError> {
    let mut reader = Reader::new(bytes);
    reader
        .tag(b"pqvcs/archive-receipt/v1\0")
        .map_err(|_| malformed("archive receipt tag"))?;
    let receipt = ArchiveReceipt {
        proof_id: reader.k().map_err(|_| malformed("archive receipt proof"))?,
        proof_digest: reader
            .k()
            .map_err(|_| malformed("archive receipt proof digest"))?,
        inventory_revision: reader
            .u64()
            .map_err(|_| malformed("archive receipt revision"))?,
        package_digest: reader
            .k()
            .map_err(|_| malformed("archive receipt package"))?,
        expires_at_ms: reader
            .u64()
            .map_err(|_| malformed("archive receipt expiry"))?,
    };
    reader
        .finish()
        .map_err(|_| malformed("archive receipt trailing bytes"))?;
    Ok(receipt)
}

fn encode_export_artifact(artifact: &ExportArtifact) -> Result<Vec<u8>, LifecycleError> {
    let mut out = Vec::new();
    out.extend_from_slice(b"pqvcs/export-artifact-result/v1\0");
    let receipt = &artifact.receipt;
    put_u64(&mut out, receipt.export_revision);
    put_n(&mut out, receipt.proof_ids.len()).map_err(|_| malformed("export receipt"))?;
    for proof_id in &receipt.proof_ids {
        put_b(&mut out, proof_id).map_err(|_| malformed("export receipt"))?;
    }
    put_u64(&mut out, receipt.aggregate_bytes);
    put_u64(
        &mut out,
        u64::try_from(receipt.object_count).map_err(|_| malformed("export receipt"))?,
    );
    put_b(&mut out, &receipt.export_digest).map_err(|_| malformed("export receipt"))?;
    put_b(&mut out, &artifact.bytes).map_err(|_| malformed("export artifact"))?;
    Ok(out)
}

fn decode_export_artifact(bytes: &[u8]) -> Result<ExportArtifact, LifecycleError> {
    let mut reader = Reader::new(bytes);
    reader
        .tag(b"pqvcs/export-artifact-result/v1\0")
        .map_err(|_| malformed("export result tag"))?;
    let export_revision = reader.u64().map_err(|_| malformed("export revision"))?;
    let proof_count = usize::try_from(reader.n().map_err(|_| malformed("export proof count"))?)
        .map_err(|_| malformed("export proof count"))?;
    let mut proof_ids = Vec::new();
    for _ in 0..proof_count {
        proof_ids.push(reader.k().map_err(|_| malformed("export proof id"))?);
    }
    let aggregate_bytes = reader
        .u64()
        .map_err(|_| malformed("export aggregate bytes"))?;
    let object_count = usize::try_from(reader.u64().map_err(|_| malformed("export object count"))?)
        .map_err(|_| malformed("export object count"))?;
    let export_digest = reader.k().map_err(|_| malformed("export digest"))?;
    let package = reader
        .b()
        .map_err(|_| malformed("export package"))?
        .bytes
        .to_vec();
    reader
        .finish()
        .map_err(|_| malformed("export trailing bytes"))?;
    Ok(ExportArtifact {
        receipt: pqvcs_server_core::hosted_archive::ExportReceipt {
            export_revision,
            proof_ids,
            aggregate_bytes,
            object_count,
            export_digest,
        },
        bytes: package,
    })
}

fn encode_cancel_receipt(receipt: &CancellationReceipt) -> Result<Vec<u8>, LifecycleError> {
    let mut out = Vec::new();
    out.extend_from_slice(b"pqvcs/cancel-receipt/v1\0");
    put_u64(&mut out, receipt.cancelled_at_ms);
    put_u64(&mut out, receipt.export_cutoff_ms);
    Ok(out)
}

fn decode_cancel_receipt(bytes: &[u8]) -> Result<CancellationReceipt, LifecycleError> {
    let mut reader = Reader::new(bytes);
    reader
        .tag(b"pqvcs/cancel-receipt/v1\0")
        .map_err(|_| malformed("cancellation tag"))?;
    let receipt = CancellationReceipt {
        cancelled_at_ms: reader.u64().map_err(|_| malformed("cancellation time"))?,
        export_cutoff_ms: reader.u64().map_err(|_| malformed("cancellation cutoff"))?,
    };
    reader
        .finish()
        .map_err(|_| malformed("cancellation trailing bytes"))?;
    Ok(receipt)
}

fn encode_deletion_report(report: &DeletionReport) -> Result<Vec<u8>, LifecycleError> {
    let mut out = Vec::new();
    out.extend_from_slice(b"pqvcs/deletion-report/v1\0");
    put_u64(
        &mut out,
        u64::try_from(report.purged_exports).map_err(|_| malformed("deletion export count"))?,
    );
    put_n(&mut out, report.purged_proof_ids.len())
        .map_err(|_| malformed("deletion proof count"))?;
    for proof_id in &report.purged_proof_ids {
        put_b(&mut out, proof_id).map_err(|_| malformed("deletion proof id"))?;
    }
    Ok(out)
}

fn decode_deletion_report(bytes: &[u8]) -> Result<DeletionReport, LifecycleError> {
    let mut reader = Reader::new(bytes);
    reader
        .tag(b"pqvcs/deletion-report/v1\0")
        .map_err(|_| malformed("deletion tag"))?;
    let purged_exports = usize::try_from(
        reader
            .u64()
            .map_err(|_| malformed("deletion export count"))?,
    )
    .map_err(|_| malformed("deletion export count"))?;
    let proof_count = usize::try_from(reader.n().map_err(|_| malformed("deletion proof count"))?)
        .map_err(|_| malformed("deletion proof count"))?;
    let mut proof_ids = Vec::new();
    for _ in 0..proof_count {
        proof_ids.push(reader.k().map_err(|_| malformed("deletion proof id"))?);
    }
    reader
        .finish()
        .map_err(|_| malformed("deletion trailing bytes"))?;
    Ok(DeletionReport {
        purged_proof_ids: proof_ids,
        purged_exports,
    })
}

fn encode_stored_outcome<T>(
    outcome: &HostOutcome<T>,
    encode: &dyn Fn(&T) -> Result<Vec<u8>, LifecycleError>,
) -> Result<Vec<u8>, LifecycleError> {
    let (code, payload) = match outcome {
        HostOutcome::Accepted(value) | HostOutcome::InertRetry(value) => (
            if matches!(outcome, HostOutcome::Accepted(_)) {
                1
            } else {
                2
            },
            encode(value)?,
        ),
        HostOutcome::Conflict => (3, Vec::new()),
        HostOutcome::DenyScope => (4, Vec::new()),
        HostOutcome::Incomplete => (5, Vec::new()),
        HostOutcome::Indeterminate => (6, Vec::new()),
        HostOutcome::Unavailable => (7, Vec::new()),
        HostOutcome::RetentionExpired => (8, Vec::new()),
    };
    let mut out = Vec::new();
    out.extend_from_slice(RESULT_TAG);
    put_u64(&mut out, code);
    put_b(&mut out, &payload).map_err(|_| malformed("stored outcome"))?;
    Ok(out)
}

fn decode_stored_outcome<T>(
    bytes: &[u8],
    decode: &dyn Fn(&[u8]) -> Result<T, LifecycleError>,
) -> Result<HostOutcome<T>, LifecycleError> {
    let mut reader = Reader::new(bytes);
    reader
        .tag(RESULT_TAG)
        .map_err(|_| malformed("stored outcome tag"))?;
    let code = reader.u64().map_err(|_| malformed("stored outcome code"))?;
    let payload = reader
        .b()
        .map_err(|_| malformed("stored outcome payload"))?
        .bytes
        .to_vec();
    reader
        .finish()
        .map_err(|_| malformed("stored outcome trailing bytes"))?;
    Ok(match code {
        // A completed first effect is resolved as an inert retry on redelivery.
        1 | 2 => HostOutcome::InertRetry(decode(&payload)?),
        3 => HostOutcome::Conflict,
        4 => HostOutcome::DenyScope,
        5 => HostOutcome::Incomplete,
        6 => HostOutcome::Indeterminate,
        7 => HostOutcome::Unavailable,
        8 => HostOutcome::RetentionExpired,
        _ => return Err(malformed("stored outcome code")),
    })
}

fn outcome_is_definitive<T>(outcome: &HostOutcome<T>) -> bool {
    !matches!(
        outcome,
        HostOutcome::Indeterminate | HostOutcome::Unavailable
    )
}

fn proof_field(
    envelope: &change_proof::ProofEnvelope,
    kind: RecordKind,
) -> Result<&ProofRecord, LifecycleError> {
    envelope
        .record(kind)
        .ok_or(malformed("canonical proof record"))
}

fn proof_bytes(record: &ProofRecord, field: u64) -> Result<&[u8], LifecycleError> {
    record
        .bytes(field)
        .ok_or(malformed("canonical proof byte field"))
}

fn proof_id16(record: &ProofRecord, field: u64) -> Result<[u8; 16], LifecycleError> {
    let bytes = proof_bytes(record, field)?;
    bytes
        .try_into()
        .map_err(|_| malformed("canonical proof repository id"))
}

/// Validates every repository pin binding a decoded proof to the selected
/// hosted scope. This runs before staging, reservation or any other effect.
pub fn proof_matches_scope(
    envelope: &change_proof::ProofEnvelope,
    scope: &HostedScope,
) -> Result<bool, LifecycleError> {
    let header = proof_field(envelope, RecordKind::Header)?;
    let repository = proof_field(envelope, RecordKind::Repository)?;
    let publication = proof_field(envelope, RecordKind::Publication)?;
    let format = header
        .uint(4)
        .ok_or(malformed("canonical proof header format"))?;
    Ok(proof_id16(repository, 2)? == scope.repository.repository_id
        && format == scope.repository.format
        && proof_bytes(header, 5)? == scope.repository.hash_algorithm
        && proof_bytes(header, 6)? == scope.repository.signature_profile
        && proof_id16(repository, 3)? == scope.authority_journal_id
        && proof_id16(repository, 4)? == scope.target_log_id
        && proof_bytes(publication, 2)? == scope.target)
}

/// Compares the exact customer-requested inventory with the independently
/// decoded closure preview. Ordering and aggregate bytes are significant.
pub fn inventory_matches(
    input: &ProofSetInput,
    expected: &ExpectedArchiveInventory,
) -> Result<bool, LifecycleError> {
    let preview = preview_proof_set(input)?;
    Ok(preview.items == expected.objects && preview.aggregate_bytes == expected.aggregate_bytes)
}

type LifecycleWork<'a, S, T> =
    dyn Fn(&mut HostedArchiveService, &mut S) -> Result<HostOutcome<T>, LifecycleError> + 'a;

/// Durable archive/export lifecycle worker over a scoped state and object store.
pub struct LifecycleWorker<S> {
    store: S,
    subject: Vec<u8>,
}

impl<S> LifecycleWorker<S>
where
    S: HostedStateStore + pqvcs_server_core::hosted_archive::HostedArchiveStore + Send + 'static,
{
    /// Creates a worker using the scoped archive reducer state subject.
    pub fn new(store: S) -> Self {
        Self {
            store,
            subject: ARCHIVE_STATE_SUBJECT.to_vec(),
        }
    }

    /// Borrows the backing store for test fault injection and inspection.
    pub fn store_mut(&mut self) -> &mut S {
        &mut self.store
    }

    fn load_service(
        &mut self,
    ) -> Result<
        (
            HostedArchiveService,
            Option<pqvcs_hosted_store::StateSnapshot>,
        ),
        LifecycleError,
    > {
        match self.store.load(&self.subject)? {
            Some(snapshot) => Ok((
                HostedArchiveService::decode_state_snapshot(&snapshot.bytes)?,
                Some(snapshot),
            )),
            None => Ok((HostedArchiveService::new(), None)),
        }
    }

    fn mutation<T>(
        &mut self,
        operation: &[u8],
        request_id: &HostedRequestId,
        logical_input: &[u8],
        work: &LifecycleWork<'_, S, T>,
        encode: &dyn Fn(&T) -> Result<Vec<u8>, LifecycleError>,
        decode: &dyn Fn(&[u8]) -> Result<T, LifecycleError>,
    ) -> Result<HostOutcome<T>, LifecycleError> {
        let input_digest = logical_digest(operation, logical_input);
        let key_input = logical_input.to_vec();
        let mut reserved = false;
        match self.store.resolve(operation, request_id.as_bytes())? {
            PendingResolution::Absent => {
                match self.store.reserve_pending(
                    operation,
                    request_id.as_bytes(),
                    &key_input,
                    input_digest,
                ) {
                    Ok(()) => reserved = true,
                    Err(StorageFailure::AlreadyExists) => return Ok(HostOutcome::Conflict),
                    Err(error) => return Err(LifecycleError::Store(error)),
                }
            }
            PendingResolution::Completed {
                request_digest,
                result,
            } => {
                return if request_digest == input_digest {
                    decode_stored_outcome(&result, decode)
                } else {
                    Ok(HostOutcome::Conflict)
                };
            }
            PendingResolution::Pending {
                request_digest: pending_digest,
            } => {
                if pending_digest != input_digest {
                    return Ok(HostOutcome::Conflict);
                }
                // The service listener is serial. A pending row therefore denotes
                // interrupted work, and the same logical intent is resumed below.
            }
        }

        for _ in 0..MAX_COMMIT_ROUNDS {
            let (mut service, snapshot) = self.load_service()?;
            let before = service.encode_state_snapshot()?;
            let outcome = work(&mut service, &mut self.store)?;
            let after = service.encode_state_snapshot()?;
            let changed = after != before;
            if changed {
                let (revision, fence) =
                    snapshot.as_ref().map_or((0, FenceToken::new(0)), |state| {
                        (state.revision, state.fence)
                    });
                let next_fence = FenceToken::new(fence.get().saturating_add(1));
                let audit = logical_digest(b"lifecycle-audit", &after);
                match self.store.commit(
                    &self.subject,
                    revision,
                    fence,
                    next_fence,
                    &after,
                    &audit,
                    &[],
                ) {
                    Ok(_) => {}
                    Err(
                        StorageFailure::GenerationMismatch { .. }
                        | StorageFailure::FenceMismatch { .. },
                    ) => continue,
                    Err(error) => return Err(LifecycleError::Store(error)),
                }
            }
            let encoded = encode_stored_outcome(&outcome, encode)?;
            if outcome_is_definitive(&outcome)
                && (reserved
                    || matches!(
                        self.store.resolve(operation, request_id.as_bytes())?,
                        PendingResolution::Pending { .. }
                    ))
            {
                self.store.complete_pending(
                    operation,
                    request_id.as_bytes(),
                    input_digest,
                    &encoded,
                    &input_digest,
                    &[],
                )?;
            }
            return Ok(outcome);
        }
        Ok(HostOutcome::Unavailable)
    }

    /// Retains a verified proof-set closure after exact inventory and scope checks.
    pub fn retain_proof_set(
        &mut self,
        caller: HostedCaller,
        request_id: &HostedRequestId,
        input: &ProofSetInput,
        now_ms: u64,
        scope_service: &HostedScopeService,
        expected: &ExpectedArchiveInventory,
    ) -> Result<HostOutcome<ArchiveReceipt>, LifecycleError> {
        if !scope_service.authorized(
            caller,
            &input.scope,
            pqvcs_server_core::hosted_scope::HostedOperation::WriteEvidence,
        ) {
            return Ok(HostOutcome::DenyScope);
        }
        if !inventory_matches(input, expected)? {
            return Err(malformed("archive inventory mismatch"));
        }
        let mut source =
            pqvcs_server_core::offline_bundle::SliceBundleBytes::new(&input.proof_bytes);
        let bundle = pqvcs_server_core::offline_bundle::read_change_proof_bundle(
            &mut source,
            &pqvcs_server_core::offline_bundle::OfflineBundleBudget::default(),
        )
        .map_err(|_| malformed("canonical change proof"))?;
        if !proof_matches_scope(&bundle.envelope, &input.scope)? {
            // Validate before reservation or staging; encode the input only for
            // comparison with any prior reservation of the same request id.
            let logical = canonical_input_bytes(input)?;
            return self.mutation(
                b"archive",
                request_id,
                &logical,
                &|_, _| Ok(HostOutcome::DenyScope),
                &encode_archive_receipt,
                &decode_archive_receipt,
            );
        }
        let logical = canonical_input_bytes(input)?;
        let outcome = self.mutation(
            b"archive",
            request_id,
            &logical,
            &|service, store| {
                let first = service.retain_proof_set(
                    caller,
                    request_id,
                    input,
                    now_ms,
                    scope_service,
                    store,
                )?;
                if matches!(first, HostOutcome::Indeterminate) {
                    let recovered = service.reconcile_archive(
                        caller,
                        &input.scope,
                        change_proof::sha384(&input.proof_bytes),
                        now_ms,
                        scope_service,
                        store,
                    )?;
                    if !matches!(recovered, HostOutcome::Incomplete) {
                        return Ok(recovered);
                    }
                }
                Ok(first)
            },
            &encode_archive_receipt,
            &decode_archive_receipt,
        )?;
        Ok(match outcome {
            HostOutcome::Accepted(receipt) | HostOutcome::InertRetry(receipt)
                if now_ms > receipt.expires_at_ms =>
            {
                HostOutcome::RetentionExpired
            }
            other => other,
        })
    }

    /// Creates and persists a frozen export artifact.
    pub fn create_export(
        &mut self,
        caller: HostedCaller,
        request_id: &HostedRequestId,
        scope: &HostedScope,
        proof_ids: &[[u8; 48]],
        now_ms: u64,
        scope_service: &HostedScopeService,
    ) -> Result<HostOutcome<ExportArtifact>, LifecycleError> {
        if !scope_service.authorized(
            caller,
            scope,
            pqvcs_server_core::hosted_scope::HostedOperation::ExportEvidence,
        ) {
            return Ok(HostOutcome::DenyScope);
        }
        let logical = canonical_export_input(scope, proof_ids)?;
        self.mutation(
            b"export",
            request_id,
            &logical,
            &|service, _store| {
                let selected = proof_ids
                    .iter()
                    .copied()
                    .collect::<std::collections::BTreeSet<_>>();
                service
                    .create_export(caller, request_id, scope, &selected, now_ms, scope_service)
                    .map_err(LifecycleError::from)
            },
            &encode_export_artifact,
            &decode_export_artifact,
        )
    }

    /// Downloads a frozen export after re-checking the current exporter grant.
    pub fn download_export(
        &mut self,
        caller: HostedCaller,
        scope: &HostedScope,
        export_request_id: &HostedRequestId,
        now_ms: u64,
        scope_service: &HostedScopeService,
    ) -> Result<HostOutcome<ExportArtifact>, LifecycleError> {
        let (service, _) = self.load_service()?;
        Ok(service.download_export(caller, scope, export_request_id, now_ms, scope_service))
    }

    /// Cancels future archive/export access in the exact scope.
    pub fn cancel_exports(
        &mut self,
        caller: HostedCaller,
        request_id: &HostedRequestId,
        scope: &HostedScope,
        now_ms: u64,
        scope_service: &HostedScopeService,
    ) -> Result<HostOutcome<CancellationReceipt>, LifecycleError> {
        if !scope_service.authorized(
            caller,
            scope,
            pqvcs_server_core::hosted_scope::HostedOperation::ChangeRetention,
        ) {
            return Ok(HostOutcome::DenyScope);
        }
        let logical = canonical_scope_input(scope)?;
        self.mutation(
            b"cancel",
            request_id,
            &logical,
            &|service, _store| {
                service
                    .cancel_service(caller, scope, now_ms, scope_service)
                    .map_err(LifecycleError::from)
            },
            &encode_cancel_receipt,
            &decode_cancel_receipt,
        )
    }

    /// Runs the scoped deletion job and persists only non-resurrecting markers.
    pub fn run_purge(
        &mut self,
        request_id: &HostedRequestId,
        scope: &HostedScope,
        now_ms: u64,
    ) -> Result<HostOutcome<DeletionReport>, LifecycleError> {
        let logical = canonical_scope_input(scope)?;
        self.mutation(
            b"purge",
            request_id,
            &logical,
            &|service, store| {
                service
                    .run_deletion_job(scope, now_ms, store)
                    .map(HostOutcome::Accepted)
                    .map_err(LifecycleError::from)
            },
            &encode_deletion_report,
            &decode_deletion_report,
        )
    }
}

/// Canonical bytes of archive intake input used as the scoped logical intent.
pub fn canonical_input_bytes(input: &ProofSetInput) -> Result<Vec<u8>, LifecycleError> {
    let mut out = Vec::new();
    out.extend_from_slice(b"pqvcs/lifecycle-archive-input/v1\0");
    input
        .scope
        .encode(&mut out)
        .map_err(|_| malformed("archive scope"))?;
    put_b(&mut out, &input.target).map_err(|_| malformed("archive target"))?;
    put_b(&mut out, input.proof_name.as_bytes()).map_err(|_| malformed("proof name"))?;
    put_b(&mut out, &input.proof_bytes).map_err(|_| malformed("proof bytes"))?;
    put_n(&mut out, input.objects.len()).map_err(|_| malformed("object count"))?;
    for object in &input.objects {
        put_b(&mut out, object.name.as_bytes()).map_err(|_| malformed("object name"))?;
        put_u64(&mut out, object.kind.code());
        put_u64(&mut out, object.class.code());
        put_b(&mut out, &object.object_id).map_err(|_| malformed("object id"))?;
        put_b(&mut out, &object.bytes).map_err(|_| malformed("object bytes"))?;
        put_u64(&mut out, u64::from(object.in_declared_closure));
    }
    put_u64(&mut out, u64::from(input.evaluation_time_ms.is_some()));
    put_u64(&mut out, input.evaluation_time_ms.unwrap_or(0));
    put_n(&mut out, input.object_roots.len()).map_err(|_| malformed("object roots"))?;
    for root in &input.object_roots {
        put_b(&mut out, root.as_bytes()).map_err(|_| malformed("object root"))?;
    }
    Ok(out)
}

fn canonical_export_input(
    scope: &HostedScope,
    proof_ids: &[[u8; 48]],
) -> Result<Vec<u8>, LifecycleError> {
    let mut out = canonical_scope_input(scope)?;
    put_n(&mut out, proof_ids.len()).map_err(|_| malformed("selected proof count"))?;
    for proof_id in proof_ids {
        put_b(&mut out, proof_id).map_err(|_| malformed("selected proof id"))?;
    }
    Ok(out)
}

fn canonical_scope_input(scope: &HostedScope) -> Result<Vec<u8>, LifecycleError> {
    let mut out = Vec::new();
    out.extend_from_slice(b"pqvcs/lifecycle-scope-input/v1\0");
    scope.encode(&mut out).map_err(|_| malformed("scope"))?;
    Ok(out)
}

/// Encodes an archive transport payload including the exact expected inventory.
pub fn encode_archive_payload(
    input: &ProofSetInput,
    expected: &ExpectedArchiveInventory,
) -> Result<Vec<u8>, LifecycleError> {
    let mut out = canonical_input_bytes(input)?;
    put_n(&mut out, expected.objects.len()).map_err(|_| malformed("inventory object count"))?;
    for object in &expected.objects {
        put_b(&mut out, object.name.as_bytes()).map_err(|_| malformed("inventory name"))?;
        put_u64(&mut out, object.kind.code());
        put_u64(&mut out, object.class.code());
        put_b(&mut out, &object.object_id).map_err(|_| malformed("inventory id"))?;
        put_u64(&mut out, u64::from(object.in_declared_closure));
        put_u64(&mut out, object.byte_len);
    }
    put_u64(&mut out, expected.aggregate_bytes);
    Ok(out)
}

fn reader_u64(reader: &mut Reader<'_>, what: &'static str) -> Result<u64, LifecycleError> {
    reader.u64().map_err(|_| malformed(what))
}

fn reader_count(
    reader: &mut Reader<'_>,
    maximum: usize,
    what: &'static str,
) -> Result<usize, LifecycleError> {
    let count =
        usize::try_from(reader.n().map_err(|_| malformed(what))?).map_err(|_| malformed(what))?;
    if count > maximum {
        return Err(malformed(what));
    }
    Ok(count)
}

fn reader_bytes<'a>(
    reader: &mut Reader<'a>,
    maximum: usize,
    what: &'static str,
) -> Result<&'a [u8], LifecycleError> {
    reader
        .b_max(maximum)
        .map_err(|_| malformed(what))
        .map(|span| span.bytes)
}

fn utf8(bytes: &[u8], what: &'static str) -> Result<String, LifecycleError> {
    std::str::from_utf8(bytes)
        .map_err(|_| malformed(what))
        .map(str::to_owned)
}

/// Decodes the canonical archive transport payload emitted by [`encode_archive_payload`].
pub fn decode_archive_payload(
    bytes: &[u8],
) -> Result<(ProofSetInput, ExpectedArchiveInventory), LifecycleError> {
    let mut reader = Reader::new(bytes);
    reader
        .tag(b"pqvcs/lifecycle-archive-input/v1\0")
        .map_err(|_| malformed("archive payload tag"))?;
    let scope = HostedScope::decode(&mut reader).map_err(|_| malformed("archive scope"))?;
    let target = reader_bytes(&mut reader, 4096, "archive target")?.to_vec();
    let proof_name = utf8(reader_bytes(&mut reader, 1024, "proof name")?, "proof name")?;
    let proof_bytes = reader_bytes(&mut reader, 16_777_216, "proof bytes")?.to_vec();
    let object_count = reader_count(&mut reader, 2048, "archive object count")?;
    let mut objects = Vec::new();
    for _ in 0..object_count {
        let name = utf8(
            reader_bytes(&mut reader, 1024, "object name")?,
            "object name",
        )?;
        let kind_code = reader_u64(&mut reader, "object kind")?;
        let kind = pqvcs_server_core::hosted_archive::ArchiveObjectKind::from_code(kind_code)
            .ok_or(malformed("object kind"))?;
        let class_at = reader.pos();
        let class = pqvcs_server_core::hosted_enrollment::EvidenceClass::from_code(
            reader_u64(&mut reader, "object class")?,
            class_at,
        )
        .map_err(|_| malformed("object class"))?;
        let object_id: [u8; 48] = reader_bytes(&mut reader, 48, "object id")?
            .try_into()
            .map_err(|_| malformed("object id"))?;
        let bytes = reader_bytes(&mut reader, 16_777_216, "object bytes")?.to_vec();
        let closure = match reader_u64(&mut reader, "object closure flag")? {
            0 => false,
            1 => true,
            _ => return Err(malformed("object closure flag")),
        };
        objects.push(pqvcs_server_core::hosted_archive::ArchiveObjectInput {
            name,
            kind,
            class,
            object_id,
            bytes,
            in_declared_closure: closure,
        });
    }
    let evaluation_time_ms = match reader_u64(&mut reader, "evaluation time flag")? {
        0 => None,
        1 => Some(reader_u64(&mut reader, "evaluation time")?),
        _ => return Err(malformed("evaluation time flag")),
    };
    if evaluation_time_ms.is_none() {
        let zero = reader_u64(&mut reader, "evaluation time")?;
        if zero != 0 {
            return Err(malformed("evaluation time"));
        }
    }
    let root_count = reader_count(&mut reader, 512, "object roots")?;
    let mut object_roots = Vec::new();
    for _ in 0..root_count {
        object_roots.push(utf8(
            reader_bytes(&mut reader, 1024, "object root")?,
            "object root",
        )?);
    }
    let inventory_count = reader_count(&mut reader, 2048, "inventory count")?;
    let mut inventory = Vec::new();
    for _ in 0..inventory_count {
        let name = utf8(
            reader_bytes(&mut reader, 1024, "inventory name")?,
            "inventory name",
        )?;
        let kind = pqvcs_server_core::hosted_archive::ArchiveObjectKind::from_code(reader_u64(
            &mut reader,
            "inventory kind",
        )?)
        .ok_or(malformed("inventory kind"))?;
        let class_at = reader.pos();
        let class = pqvcs_server_core::hosted_enrollment::EvidenceClass::from_code(
            reader_u64(&mut reader, "inventory class")?,
            class_at,
        )
        .map_err(|_| malformed("inventory class"))?;
        let object_id: [u8; 48] = reader_bytes(&mut reader, 48, "inventory object id")?
            .try_into()
            .map_err(|_| malformed("inventory object id"))?;
        let closure = match reader_u64(&mut reader, "inventory closure flag")? {
            0 => false,
            1 => true,
            _ => return Err(malformed("inventory closure flag")),
        };
        let byte_len = reader_u64(&mut reader, "inventory byte length")?;
        inventory.push(ArchivePreviewItem {
            name,
            kind,
            class,
            object_id,
            byte_len,
            in_declared_closure: closure,
        });
    }
    let aggregate_bytes = reader_u64(&mut reader, "inventory aggregate")?;
    reader
        .finish()
        .map_err(|_| malformed("archive payload trailing bytes"))?;
    Ok((
        ProofSetInput {
            scope,
            target,
            proof_name,
            proof_bytes,
            objects,
            evaluation_time_ms,
            object_roots,
        },
        ExpectedArchiveInventory {
            objects: inventory,
            aggregate_bytes,
        },
    ))
}

fn encode_id_list(ids: &[[u8; 48]]) -> Result<Vec<u8>, LifecycleError> {
    let mut out = Vec::new();
    put_n(&mut out, ids.len()).map_err(|_| malformed("proof id count"))?;
    for id in ids {
        put_b(&mut out, id).map_err(|_| malformed("proof id"))?;
    }
    Ok(out)
}

/// Encodes an export transport payload.
pub fn encode_export_payload(proof_ids: &[[u8; 48]]) -> Result<Vec<u8>, LifecycleError> {
    encode_id_list(proof_ids)
}

/// Decodes an export transport payload.
pub fn decode_export_payload(bytes: &[u8]) -> Result<Vec<[u8; 48]>, LifecycleError> {
    let mut reader = Reader::new(bytes);
    let count = reader_count(&mut reader, 32, "proof id count")?;
    let mut ids = Vec::new();
    for _ in 0..count {
        ids.push(reader.k().map_err(|_| malformed("proof id"))?);
    }
    reader
        .finish()
        .map_err(|_| malformed("export payload trailing bytes"))?;
    Ok(ids)
}

fn outcome_response<T>(
    request_id: Vec<u8>,
    outcome: HostOutcome<T>,
    encode: &dyn Fn(&T) -> Result<Vec<u8>, LifecycleError>,
) -> Result<pqvcs_hosted_net::HostedResponse, pqvcs_hosted_net::TransportError> {
    let token = outcome.token().to_owned();
    let result = match outcome {
        HostOutcome::Accepted(ref value) | HostOutcome::InertRetry(ref value) => encode(value)
            .map_err(|error| pqvcs_hosted_net::TransportError::Rejected(error.to_string()))?,
        _ => Vec::new(),
    };
    pqvcs_hosted_net::HostedResponse::new(request_id, token, result)
}

/// Authenticated transport adapter for the durable lifecycle worker.
pub struct LifecycleTransportHandler<S> {
    worker: std::sync::Mutex<LifecycleWorker<S>>,
    scopes: std::sync::Mutex<HostedScopeService>,
    scope_map: std::collections::BTreeMap<pqvcs_hosted_net::HostedScope, HostedScope>,
    callers: std::collections::BTreeMap<String, HostedCaller>,
}

impl<S> LifecycleTransportHandler<S> {
    /// Creates an adapter with authenticated transport-identity to caller bindings.
    pub fn new(
        worker: LifecycleWorker<S>,
        scopes: HostedScopeService,
        callers: std::collections::BTreeMap<String, HostedCaller>,
    ) -> Self {
        Self {
            worker: std::sync::Mutex::new(worker),
            scopes: std::sync::Mutex::new(scopes),
            scope_map: std::collections::BTreeMap::new(),
            callers,
        }
    }

    /// Registers an exact enrolled scope for transport lookup.
    pub fn register_scope(&mut self, scope: HostedScope) -> Result<(), LifecycleError> {
        let target = String::from_utf8(scope.target.clone())
            .map_err(|_| malformed("transport target utf8"))?;
        let net = pqvcs_hosted_net::HostedScope::new(
            scope.team_id,
            scope.repository.repository_id,
            scope.authority_journal_id,
            scope.target_log_id,
            target,
        )
        .map_err(|_| malformed("transport scope"))?;
        self.scope_map.insert(net, scope);
        Ok(())
    }

    fn now_ms() -> Result<u64, pqvcs_hosted_net::TransportError> {
        let duration = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_err(|_| {
                pqvcs_hosted_net::TransportError::Rejected("system clock before epoch".into())
            })?;
        u64::try_from(duration.as_millis())
            .map_err(|_| pqvcs_hosted_net::TransportError::Rejected("system clock overflow".into()))
    }
}

impl<S> pqvcs_hosted_net::ServiceHandler for LifecycleTransportHandler<S>
where
    S: HostedStateStore + pqvcs_server_core::hosted_archive::HostedArchiveStore + Send + 'static,
{
    fn handle(
        &self,
        _role: pqvcs_hosted_net::PeerRole,
        _request: pqvcs_hosted_net::HostedRequest,
    ) -> Result<pqvcs_hosted_net::HostedResponse, pqvcs_hosted_net::TransportError> {
        Err(pqvcs_hosted_net::TransportError::Rejected(
            "authenticated identity required".into(),
        ))
    }

    fn handle_authenticated(
        &self,
        role: pqvcs_hosted_net::PeerRole,
        identity: &str,
        request: pqvcs_hosted_net::HostedRequest,
    ) -> Result<pqvcs_hosted_net::HostedResponse, pqvcs_hosted_net::TransportError> {
        let caller = *self
            .callers
            .get(identity)
            .ok_or(pqvcs_hosted_net::TransportError::ScopeDenied)?;
        let scope = self
            .scope_map
            .get(&request.scope)
            .cloned()
            .ok_or(pqvcs_hosted_net::TransportError::ScopeDenied)?;
        let request_id = HostedRequestId::new(request.request_id.clone())
            .map_err(|_| pqvcs_hosted_net::TransportError::MalformedFrame("requestID"))?;
        let now = Self::now_ms()?;
        let mut worker = self.worker.lock().map_err(|_| {
            pqvcs_hosted_net::TransportError::Rejected("worker lock poisoned".into())
        })?;
        let scopes = self.scopes.lock().map_err(|_| {
            pqvcs_hosted_net::TransportError::Rejected("scope lock poisoned".into())
        })?;
        match request.operation.as_str() {
            "archive" => {
                let (input, expected) =
                    decode_archive_payload(&request.payload).map_err(|error| {
                        pqvcs_hosted_net::TransportError::Rejected(error.to_string())
                    })?;
                if input.scope != scope {
                    return pqvcs_hosted_net::HostedResponse::new(
                        request.request_id,
                        "host-deny-scope",
                        Vec::new(),
                    );
                }
                let outcome = worker
                    .retain_proof_set(caller, &request_id, &input, now, &scopes, &expected)
                    .map_err(|error| {
                        pqvcs_hosted_net::TransportError::Rejected(error.to_string())
                    })?;
                outcome_response(request.request_id, outcome, &encode_archive_receipt)
            }
            "export" => {
                let ids = decode_export_payload(&request.payload).map_err(|error| {
                    pqvcs_hosted_net::TransportError::Rejected(error.to_string())
                })?;
                let outcome = worker
                    .create_export(caller, &request_id, &scope, &ids, now, &scopes)
                    .map_err(|error| {
                        pqvcs_hosted_net::TransportError::Rejected(error.to_string())
                    })?;
                outcome_response(request.request_id, outcome, &encode_export_artifact)
            }
            "download" => {
                let export_id = HostedRequestId::new(request.payload.clone()).map_err(|_| {
                    pqvcs_hosted_net::TransportError::MalformedFrame("export requestID")
                })?;
                let outcome = worker
                    .download_export(caller, &scope, &export_id, now, &scopes)
                    .map_err(|error| {
                        pqvcs_hosted_net::TransportError::Rejected(error.to_string())
                    })?;
                outcome_response(request.request_id, outcome, &encode_export_artifact)
            }
            "cancel" => {
                let outcome = worker
                    .cancel_exports(caller, &request_id, &scope, now, &scopes)
                    .map_err(|error| {
                        pqvcs_hosted_net::TransportError::Rejected(error.to_string())
                    })?;
                outcome_response(request.request_id, outcome, &encode_cancel_receipt)
            }
            "purge" => {
                if role != pqvcs_hosted_net::PeerRole::Operator {
                    return Err(pqvcs_hosted_net::TransportError::ScopeDenied);
                }
                let outcome = worker
                    .run_purge(&request_id, &scope, now)
                    .map_err(|error| {
                        pqvcs_hosted_net::TransportError::Rejected(error.to_string())
                    })?;
                outcome_response(request.request_id, outcome, &encode_deletion_report)
            }
            _ => Err(pqvcs_hosted_net::TransportError::UnknownFrame),
        }
    }
}
