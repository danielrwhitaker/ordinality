//! M8 scoped service admission binding.
//!
//! This module consumes canonical signed revision bytes, requires an isolated
//! fixture-control trust domain for any positive control decision, re-checks
//! the current scoped grant, and only then invokes the payload closure.
//! External production intake remains closed: there is no external production
//! permit variant and a fixture credential presented on that path is denied
//! before the inner service can parse or access payload bytes.
//!
//! The caller must supply pins from trusted service configuration, never from
//! the payload being admitted. A positive result is bound to one immediate
//! operation boundary; dispatch, commit, retry and worker code must call
//! [`ScopedServiceAdmission::admit_scoped_operation`] again rather than carry
//! a capability across a later revocation or clock change.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::sync::Arc;

use pqvcs_kernel_primitives::crypto::{ParsedVerifyKey, PublicKey, VerifyTask, VerifyWorkerPool};
use pqvcs_server_foundation::time::TimeIntervalMs;
use pqvcs_server_hosted::hosted_scope::{HostedCaller, HostedOperation, HostedScopeService};
use pqvcs_server_ops::hosted_terms::{
    evaluate_external_admission, ExternalAdmission, ExternalAdmissionContext,
    ExternalAdmissionError, ExternalApprovalV1, ExternalTermsV1, TenantConsent,
};
use pqvcs_server_proofs::change_proof::sha384;
use pqvcs_wire::hosted_enrollment::HostedScope;

/// Domain separation tag for G1 approver signatures (`founder`, `operations`, `legal`).
pub const G1_SIGNATURE_DOMAIN_TAG: &[u8] = b"pqvcs/hosted-terms/g1-signature/v1\0";
/// Domain separation tag for tenant consent signatures.
pub const TENANT_CONSENT_SIGNATURE_DOMAIN_TAG: &[u8] = b"pqvcs/hosted-terms/tenant-consent/v1\0";
const SCOPE_RECEIPT_TAG: &[u8] = b"pqvcs/hosted-service-admission/scope/v1\0";

/// Exact failure of service admission. Variants are diagnostic adapter facts;
/// foreign transport callers still receive the uniform scoped denial where
/// required by the hosted service contract.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ServiceAdmissionError {
    /// The signed terms revision bytes are malformed, non-canonical or fail
    /// their own completeness validation.
    MalformedTermsInput,
    /// The signed approval revision bytes are malformed or non-canonical.
    MalformedApprovalInput,
    /// Terms and approval bytes do not bind the same tenant, revision and
    /// terms digest.
    RevisionInputMismatch,
    /// A signer key ID in the approval is not present in the pinned key
    /// registry.
    UnknownSignerKey(&'static str),
    /// Cryptographic signature verification failed for a signer or tenant
    /// consent, even if the decoded `signature_valid` boolean was `true`.
    InvalidSignature(&'static str),
    /// The operation is on the external production path, which remains closed.
    ExternalAdmissionClosed,
    /// A credential belongs to another trust domain. In particular, a fixture
    /// credential is never valid on the external production path.
    WrongTrustDomain,
    /// No checked trusted service-time interval was supplied.
    UnknownTime,
    /// The authenticated caller does not currently hold the scoped operation
    /// grant, including because that grant was revoked after an earlier check.
    ScopedGrantDenied,
    /// The scope could not be canonically encoded for receipt binding.
    ScopeInputInvalid,
    /// The underlying external terms decision refused admission.
    External(ExternalAdmissionError),
}

impl ServiceAdmissionError {
    /// Stable machine-readable diagnostic code.
    pub const fn code(&self) -> &'static str {
        match self {
            Self::MalformedTermsInput => "ERR_EXTERNAL_TERMS_INPUT",
            Self::MalformedApprovalInput => "ERR_EXTERNAL_APPROVAL_INPUT",
            Self::RevisionInputMismatch => "ERR_EXTERNAL_REVISION_INPUT",
            Self::UnknownSignerKey(_) => "ERR_EXTERNAL_SIGNER_UNKNOWN",
            Self::InvalidSignature(_) => "ERR_EXTERNAL_SIGNATURE_INVALID",
            Self::ExternalAdmissionClosed => "ERR_EXTERNAL_ADMISSION_CLOSED",
            Self::WrongTrustDomain => "ERR_EXTERNAL_TRUST_DOMAIN",
            Self::UnknownTime => "ERR_EXTERNAL_TIME_UNKNOWN",
            Self::ScopedGrantDenied => "ERR_EXTERNAL_GRANT_DENIED",
            Self::ScopeInputInvalid => "ERR_EXTERNAL_SCOPE_INPUT",
            Self::External(error) => error.code(),
        }
    }

    /// Outcome token safe to return to a foreign caller before payload access.
    /// Grant, credential-domain and closed-external failures intentionally do
    /// not disclose which scoped object or approval fact failed.
    pub const fn public_outcome(&self) -> &'static str {
        match self {
            Self::ExternalAdmissionClosed | Self::WrongTrustDomain | Self::ScopedGrantDenied => {
                "host-deny-scope"
            }
            _ => self.code(),
        }
    }
}

impl fmt::Display for ServiceAdmissionError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::UnknownSignerKey(role) | Self::InvalidSignature(role) => {
                write!(f, "{}: {role}", self.code())
            }
            Self::External(error) => write!(f, "{}: {error}", self.code()),
            _ => f.write_str(self.code()),
        }
    }
}
impl std::error::Error for ServiceAdmissionError {}

/// Canonical domain-separated message signed by a G1 approver (`founder`,
/// `operations`, or `legal`) for a given terms digest.
pub fn g1_signature_message(
    role: &str,
    signer_key_id: &[u8; 48],
    terms_digest: &[u8; 48],
) -> Vec<u8> {
    let mut msg = Vec::with_capacity(G1_SIGNATURE_DOMAIN_TAG.len() + role.len() + 1 + 48 + 48);
    msg.extend_from_slice(G1_SIGNATURE_DOMAIN_TAG);
    msg.extend_from_slice(role.as_bytes());
    msg.push(0);
    msg.extend_from_slice(signer_key_id);
    msg.extend_from_slice(terms_digest);
    msg
}

/// Canonical domain-separated message signed for tenant consent.
pub fn tenant_consent_message(consent: &TenantConsent, terms_digest: &[u8; 48]) -> Vec<u8> {
    let mut msg = Vec::with_capacity(TENANT_CONSENT_SIGNATURE_DOMAIN_TAG.len() + 16 + 8 + 8 + 48);
    msg.extend_from_slice(TENANT_CONSENT_SIGNATURE_DOMAIN_TAG);
    msg.extend_from_slice(&consent.tenant_id);
    msg.extend_from_slice(&consent.revision.to_be_bytes());
    msg.extend_from_slice(&consent.accepted_at_ms.to_be_bytes());
    msg.extend_from_slice(terms_digest);
    msg
}

/// Trusted, out-of-band pinned public keys for verifying signed revision
/// approvals and tenant consent.
///
/// Keys must come from trusted service configuration, never from the
/// approval payload being verified.
#[derive(Debug, Clone)]
pub struct PinnedApprovalKeys {
    signer_keys: BTreeMap<[u8; 48], PublicKey>,
    parsed_signer_keys: BTreeMap<[u8; 48], Arc<ParsedVerifyKey>>,
    tenant_consent_key: PublicKey,
    parsed_tenant_consent_key: Arc<ParsedVerifyKey>,
}

impl PinnedApprovalKeys {
    /// Creates a pinned key registry from trusted approver public keys
    /// (indexed by each key's own `KeyId`) and the pinned tenant consent
    /// public key.
    pub fn new(
        signer_keys: impl IntoIterator<Item = PublicKey>,
        tenant_consent_key: PublicKey,
    ) -> Self {
        let mut raw_map = BTreeMap::new();
        let mut parsed_map = BTreeMap::new();
        for pk in signer_keys {
            let key_id = *pk.key_id().as_bytes();
            let parsed = Arc::new(ParsedVerifyKey::from_public_key(&pk));
            raw_map.insert(key_id, pk);
            parsed_map.insert(key_id, parsed);
        }
        let parsed_tenant_consent_key =
            Arc::new(ParsedVerifyKey::from_public_key(&tenant_consent_key));
        Self {
            signer_keys: raw_map,
            parsed_signer_keys: parsed_map,
            tenant_consent_key,
            parsed_tenant_consent_key,
        }
    }

    /// Looks up a pinned approver public key by its 48-byte `KeyId`.
    pub fn signer_key(&self, key_id: &[u8; 48]) -> Option<&PublicKey> {
        self.signer_keys.get(key_id)
    }

    fn parsed_signer_key(&self, key_id: &[u8; 48]) -> Option<&ParsedVerifyKey> {
        self.parsed_signer_keys.get(key_id).map(Arc::as_ref)
    }

    /// Pinned tenant consent public key.
    pub const fn tenant_consent_key(&self) -> &PublicKey {
        &self.tenant_consent_key
    }

    fn parsed_tenant_consent_key(&self) -> &ParsedVerifyKey {
        self.parsed_tenant_consent_key.as_ref()
    }
}

/// Canonical signed terms and approval inputs for one exact terms revision.
/// The byte strings are retained so adapters can prove precisely which inputs
/// were loaded. Invalid or incomplete terms never reach an operation
/// dispatcher.
#[derive(Debug, Clone)]
pub struct SignedRevisionInputs {
    terms: ExternalTermsV1,
    approval: ExternalApprovalV1,
    terms_bytes: Vec<u8>,
    approval_bytes: Vec<u8>,
    terms_digest: [u8; 48],
}

impl SignedRevisionInputs {
    /// Strictly decodes and binds canonical signed revision inputs.
    pub fn decode(
        terms_bytes: &[u8],
        approval_bytes: &[u8],
    ) -> Result<Self, ServiceAdmissionError> {
        let terms = ExternalTermsV1::decode(terms_bytes)
            .map_err(|_| ServiceAdmissionError::MalformedTermsInput)?;
        let canonical_terms = terms
            .encode_vec()
            .map_err(|_| ServiceAdmissionError::MalformedTermsInput)?;
        if canonical_terms.as_slice() != terms_bytes {
            return Err(ServiceAdmissionError::MalformedTermsInput);
        }
        let terms_digest = terms
            .digest()
            .map_err(|_| ServiceAdmissionError::MalformedTermsInput)?;
        let approval = ExternalApprovalV1::decode(approval_bytes)
            .map_err(|_| ServiceAdmissionError::MalformedApprovalInput)?;
        let canonical_approval = approval
            .encode_vec()
            .map_err(|_| ServiceAdmissionError::MalformedApprovalInput)?;
        if canonical_approval.as_slice() != approval_bytes {
            return Err(ServiceAdmissionError::MalformedApprovalInput);
        }
        if approval.tenant_id != terms.tenant_id
            || approval.revision != terms.revision
            || approval.terms_digest != terms_digest
        {
            return Err(ServiceAdmissionError::RevisionInputMismatch);
        }
        Ok(Self {
            terms,
            approval,
            terms_bytes: terms_bytes.to_vec(),
            approval_bytes: approval_bytes.to_vec(),
            terms_digest,
        })
    }

    /// Strictly decodes canonical signed revision inputs and cryptographically
    /// verifies the founder, operations, legal, and tenant-consent signatures
    /// against `pinned_keys`.
    ///
    /// Decoded `signature_valid` booleans are ignored: every signature is
    /// verified from its raw bytes using `pqvcs_kernel_primitives::crypto::verify_signature`
    /// and the pinned public key's bound algorithm.
    pub fn decode_and_verify(
        terms_bytes: &[u8],
        approval_bytes: &[u8],
        pinned_keys: &PinnedApprovalKeys,
    ) -> Result<Self, ServiceAdmissionError> {
        let mut inputs = Self::decode(terms_bytes, approval_bytes)?;
        inputs.verify_signatures(pinned_keys)?;
        Ok(inputs)
    }

    /// Cryptographically verifies founder, operations, legal, and
    /// tenant-consent signatures against `pinned_keys`, ignoring and
    /// overwriting decoded `signature_valid` booleans.
    ///
    /// On failure, all in-memory `signature_valid` flags are cleared to
    /// `false` before returning an error.
    pub fn verify_signatures(
        &mut self,
        pinned_keys: &PinnedApprovalKeys,
    ) -> Result<(), ServiceAdmissionError> {
        // Never trust decoded booleans from the wire payload.
        self.approval.founder.signature_valid = false;
        self.approval.operations.signature_valid = false;
        self.approval.legal.signature_valid = false;
        self.approval.tenant_consent.signature_valid = false;

        let terms_digest = self.terms_digest;
        let mut prepared: Vec<(&'static str, &ParsedVerifyKey, Vec<u8>, &[u8])> =
            Vec::with_capacity(4);
        let mut structural_err: Option<ServiceAdmissionError> = None;

        for (role, sig) in [
            ("founder", &self.approval.founder),
            ("operations", &self.approval.operations),
            ("legal", &self.approval.legal),
        ] {
            if sig.signed_terms_digest != terms_digest {
                structural_err = Some(ServiceAdmissionError::RevisionInputMismatch);
                break;
            }
            let Some(parsed_pk) = pinned_keys.parsed_signer_key(&sig.signer_key_id) else {
                structural_err = Some(ServiceAdmissionError::UnknownSignerKey(role));
                break;
            };
            let message = g1_signature_message(role, &sig.signer_key_id, &terms_digest);
            prepared.push((role, parsed_pk, message, sig.signature.as_slice()));
        }

        if structural_err.is_none() {
            let consent = &self.approval.tenant_consent;
            if consent.tenant_id != self.terms.tenant_id
                || consent.revision != self.terms.revision
                || consent.accepted_terms_digest != terms_digest
            {
                structural_err = Some(ServiceAdmissionError::RevisionInputMismatch);
            } else {
                let consent_pk = pinned_keys.parsed_tenant_consent_key();
                let consent_message = tenant_consent_message(consent, &terms_digest);
                prepared.push((
                    "tenant_consent",
                    consent_pk,
                    consent_message,
                    consent.signature.as_slice(),
                ));
            }
        }

        if !prepared.is_empty() {
            let tasks: Vec<VerifyTask<'_>> = prepared
                .iter()
                .map(|(_, parsed_pk, message, sig_bytes)| {
                    VerifyTask::new(parsed_pk, message, parsed_pk.alg(), sig_bytes)
                })
                .collect();
            let outcomes = VerifyWorkerPool::global().verify_batch(&tasks);
            for ((role, _, _, _), outcome) in prepared.iter().zip(outcomes) {
                if outcome.is_err() {
                    return Err(ServiceAdmissionError::InvalidSignature(role));
                }
            }
        }

        if let Some(err) = structural_err {
            return Err(err);
        }

        // Mark all flags true only after every signature verifies.
        self.approval.founder.signature_valid = true;
        self.approval.operations.signature_valid = true;
        self.approval.legal.signature_valid = true;
        self.approval.tenant_consent.signature_valid = true;

        Ok(())
    }

    /// Decoded terms facts.
    pub const fn terms(&self) -> &ExternalTermsV1 {
        &self.terms
    }

    /// Decoded approval facts.
    pub const fn approval(&self) -> &ExternalApprovalV1 {
        &self.approval
    }

    /// Canonical signed terms bytes supplied to the service.
    pub fn terms_bytes(&self) -> &[u8] {
        &self.terms_bytes
    }

    /// Canonical signed approval bytes supplied to the service.
    pub fn approval_bytes(&self) -> &[u8] {
        &self.approval_bytes
    }

    /// SHA-384 digest of the canonical terms bytes.
    pub const fn terms_digest(&self) -> [u8; 48] {
        self.terms_digest
    }

    /// Exact admitted terms revision.
    pub const fn revision(&self) -> u64 {
        self.terms.revision
    }
}

/// Nonzero identifier of an isolated fixture-control trust domain.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct FixtureControlDomain([u8; 16]);

impl FixtureControlDomain {
    /// Creates a fixture-control domain. Zero is reserved and invalid.
    pub fn new(bytes: [u8; 16]) -> Result<Self, ServiceAdmissionError> {
        if bytes.iter().any(|byte| *byte != 0) {
            Ok(Self(bytes))
        } else {
            Err(ServiceAdmissionError::WrongTrustDomain)
        }
    }

    /// Borrows the domain identifier bytes.
    pub const fn as_bytes(&self) -> &[u8; 16] {
        &self.0
    }
}

/// Trust-domain credential presented by service configuration for an operation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ControlCredential {
    /// External production credential domain. It is always closed in this
    /// implementation boundary.
    ExternalProduction,
    /// Isolated fixture-control credential domain used by generated local
    /// controls. It never authorizes external tenant data.
    IsolatedFixture(FixtureControlDomain),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum AdmissionMode {
    ExternalClosed,
    IsolatedFixture(FixtureControlDomain),
}

/// Service admission layer for one signed terms revision.
#[derive(Debug, Clone)]
pub struct ScopedServiceAdmission {
    inputs: SignedRevisionInputs,
    mode: AdmissionMode,
}

impl ScopedServiceAdmission {
    /// Constructs the external production path. This path is deliberately
    /// fail-closed while external G1 remains closed.
    pub const fn external_closed(inputs: SignedRevisionInputs) -> Self {
        Self {
            inputs,
            mode: AdmissionMode::ExternalClosed,
        }
    }

    /// Constructs an isolated fixture-control path for generated local
    /// controls. The domain pin must be distinct from production credentials.
    pub const fn isolated_fixture_control(
        inputs: SignedRevisionInputs,
        domain: FixtureControlDomain,
    ) -> Self {
        Self {
            inputs,
            mode: AdmissionMode::IsolatedFixture(domain),
        }
    }

    /// Signed revision inputs loaded by this service boundary.
    pub const fn inputs(&self) -> &SignedRevisionInputs {
        &self.inputs
    }

    /// Admits one immediate scoped operation boundary before payload access.
    /// The payload closure is invoked only after the fixture trust domain,
    /// scoped grant, exact pins, trusted time, revocation facts, independent
    /// approvals, tenant consent, G2 Continue and exact rollout authority pass.
    /// Every operation admitted at this boundary must be currently authorized
    /// by an active scoped grant.
    pub fn admit_scoped_operation<T>(
        &self,
        service: &HostedScopeService,
        request: ScopedAdmissionRequest<'_>,
        load_payload: impl FnOnce() -> T,
    ) -> Result<ScopedAdmittedPayload<T>, ServiceAdmissionError> {
        let receipt = self.authorize(service, &request)?;
        Ok(ScopedAdmittedPayload {
            receipt,
            payload: load_payload(),
        })
    }

    fn authorize(
        &self,
        service: &HostedScopeService,
        request: &ScopedAdmissionRequest<'_>,
    ) -> Result<ScopedAdmissionReceipt, ServiceAdmissionError> {
        let AdmissionMode::IsolatedFixture(expected_domain) = self.mode else {
            return Err(ServiceAdmissionError::ExternalAdmissionClosed);
        };
        if request.credential != ControlCredential::IsolatedFixture(expected_domain) {
            return Err(ServiceAdmissionError::WrongTrustDomain);
        }
        if !service.authorized(request.caller, request.scope, request.operation) {
            return Err(ServiceAdmissionError::ScopedGrantDenied);
        }
        let trusted_time = request
            .trusted_time
            .ok_or(ServiceAdmissionError::UnknownTime)?;
        let context = ExternalAdmissionContext {
            tenant_id: request.tenant_id,
            scope: request.scope,
            revision: request.terms_revision,
            terms_digest: request.terms_digest,
            build_digest: request.build_digest,
            trusted_time,
            revoked_signer_keys: request.revoked_signer_keys,
        };
        let admission =
            evaluate_external_admission(self.inputs.terms(), self.inputs.approval(), context)
                .map_err(ServiceAdmissionError::External)?;
        let scope_bytes = request
            .scope
            .encode_vec()
            .map_err(|_| ServiceAdmissionError::ScopeInputInvalid)?;
        let mut preimage = SCOPE_RECEIPT_TAG.to_vec();
        preimage.extend_from_slice(&scope_bytes);
        Ok(ScopedAdmissionReceipt {
            terms_admission: admission,
            operation: request.operation,
            scope_digest: sha384(&preimage),
            fixture_domain: expected_domain,
        })
    }
}

/// Trusted pins and current scoped decision facts for one operation boundary.
#[derive(Debug, Clone, Copy)]
pub struct ScopedAdmissionRequest<'a> {
    /// Trust-domain credential selected by service configuration.
    pub credential: ControlCredential,
    /// Authenticated caller supplied by transport enrollment, not the payload.
    pub caller: HostedCaller,
    /// Exact hosted scope being accessed.
    pub scope: &'a HostedScope,
    /// Scoped operation being dispatched, committed, retried or dequeued.
    pub operation: HostedOperation,
    /// Exact tenant pin.
    pub tenant_id: [u8; 16],
    /// Exact terms revision pin.
    pub terms_revision: u64,
    /// Exact terms digest pin.
    pub terms_digest: Option<[u8; 48]>,
    /// Exact build digest pin.
    pub build_digest: Option<[u8; 48]>,
    /// Checked trusted service-time interval. `None` means unknown time and
    /// denies before payload access.
    pub trusted_time: Option<TimeIntervalMs>,
    /// Currently revoked signer keys.
    pub revoked_signer_keys: &'a BTreeSet<[u8; 48]>,
}

/// Receipt for one isolated fixture-control admission decision. This is not
/// an external tenant admission, production credential, or reusable token.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ScopedAdmissionReceipt {
    terms_admission: ExternalAdmission,
    operation: HostedOperation,
    scope_digest: [u8; 48],
    fixture_domain: FixtureControlDomain,
}

impl ScopedAdmissionReceipt {
    /// Core signed-terms admission facts for the fixture control.
    pub const fn terms_admission(&self) -> &ExternalAdmission {
        &self.terms_admission
    }

    /// Operation admitted at this boundary.
    pub const fn operation(&self) -> HostedOperation {
        self.operation
    }

    /// Domain-separated digest of the exact admitted scope encoding.
    pub const fn scope_digest(&self) -> &[u8; 48] {
        &self.scope_digest
    }

    /// Isolated fixture-control domain used for the positive decision.
    pub const fn fixture_domain(&self) -> FixtureControlDomain {
        self.fixture_domain
    }
}

/// Payload produced only after scoped admission succeeded.
#[derive(Debug, PartialEq, Eq)]
pub struct ScopedAdmittedPayload<T> {
    receipt: ScopedAdmissionReceipt,
    payload: T,
}

impl<T> ScopedAdmittedPayload<T> {
    /// Admission receipt for this exact boundary.
    pub const fn receipt(&self) -> &ScopedAdmissionReceipt {
        &self.receipt
    }

    /// Payload produced after admission.
    pub fn payload(&self) -> &T {
        &self.payload
    }

    /// Consumes the result and returns its payload.
    pub fn into_payload(self) -> T {
        self.payload
    }
}
