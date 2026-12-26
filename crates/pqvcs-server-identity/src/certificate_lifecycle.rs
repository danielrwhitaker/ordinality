//! Certificate lifecycle verification for scoped log keys (task 2.3).
//!
//! This module is the sans-I/O state transition layer between the pure wire
//! codecs and the checkpoint/receipt verifier. It composes:
//!
//! - `logkeycert/v2` certificate grammar and detached package shape;
//! - strict HSS root verification and the independently generated q vectors;
//! - the type-7 authority-journal lifecycle operations;
//! - canonical detached role packages and their scoped `ord/auth/1` input;
//! - type-8 repository bindings remembered at their occurrence.
//!
//! Certificate issuance never activates a certificate. Activation is either
//! bootstrap installation of a certificate explicitly named by genesis, or an
//! authorized ordered type-7 operation. Exact-log operations 1/2 use a nonzero
//! log. Domain-Repo cohort operations 3/4 use the zero-log sentinel and the
//! `(domain, Repo, profile, hash)` partition named by the certificate. A
//! rotation retires its predecessor in the same atomic transition, so every
//! partition has at most one active epoch at any journal position.
//!
//! The verifier is deliberately explicit about trust boundaries. Strict HSS
//! certificate packages are verified inside this crate. Composite root
//! signature verification remains outside the kernel and is injected through
//! [`CompositeCertificateVerifier`]. Strict ML-DSA endorsement signatures are
//! verified here by [`StrictMlDsaVerifier`]; other signing algorithms are
//! injected through the same trait boundary. A q conflict is evidence, not an
//! ordinary invalid input: it is retained in [`RootQLedger`] and halts the
//! lifecycle.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

use aws_lc_rs::signature::{UnparsedPublicKey, ML_DSA_87};

use crate::authority_event::{AuthorityEvent, Body, EventType, LogKeyLifecycle, TAG as EVENT_TAG};
use crate::checkpoint_v2::CheckpointV2;
use crate::endorsement::{self, KeyClass, Role};
use crate::logkeycert_v2::{self, CertPackage, CertScope, LogKeyCertV2, KIND_REPO, ROOT_ALG_HSS};
use crate::repo_binding::RepoBinding;
use crate::rootdigest_v2::{self, RootPurpose};
use crate::strict_cert_fixtures::{verify_strict_certificate_package, StrictCertFixtureError};
use crate::strict_hss_l1::{HSS_L1_LEAVES, HSS_L1_PUBLIC_KEY_LEN};
use pqvcs_server_foundation::config::{Profile, ProfileSet};
use pqvcs_server_foundation::wire::{
    WireError, ALG_COMPOSITE_INTERIM, ALG_COMPOSITE_RFC, ALG_STRICT, PROFILE_DEFAULT_ID,
    PROFILE_STRICT_ID,
};
use pqvcs_wire::sha384;

#[doc(hidden)]
pub const AUTH_INPUT_PREFIX: &[u8] = b"ord/auth/1\0";
#[doc(hidden)]
pub const ML_DSA87_PUBLIC_KEY_LEN: usize = 2_592;
#[doc(hidden)]
pub const COMPOSITE_PUBLIC_KEY_LEN: usize = 2_689;
const MAX_PUBLIC_KEY_BYTES: usize = 4_096;

fn push_b(out: &mut Vec<u8>, bytes: &[u8]) -> Result<(), LifecycleError> {
    let len = u32::try_from(bytes.len()).map_err(|_| LifecycleError::MalformedInput)?;
    out.extend_from_slice(&len.to_be_bytes());
    out.extend_from_slice(bytes);
    Ok(())
}

fn push_u64(out: &mut Vec<u8>, value: u64) {
    out.extend_from_slice(&value.to_be_bytes());
}

fn profile_id(profile: Profile) -> &'static [u8] {
    match profile {
        Profile::Default => PROFILE_DEFAULT_ID,
        Profile::Strict => PROFILE_STRICT_ID,
    }
}

fn encode_component_key_id(
    component_alg: &[u8],
    public: &[u8],
) -> Result<[u8; 48], LifecycleError> {
    let mut input = Vec::new();
    push_b(&mut input, component_alg)?;
    push_b(&mut input, public)?;
    Ok(sha384(&input))
}

/// Computes the strict or composite Key_ID and component Key_IDs of a typed public key.
///
/// Strict ML-DSA-87 keys have one component whose component Key_ID is also the
/// key's Key_ID. Composite keys are the concatenated ML-DSA-87 key and ECDSA
/// P-384 point; their Key_ID binds the composite algorithm ID and both halves.
pub fn typed_key_ids(
    algorithm: &[u8],
    public: &[u8],
) -> Result<([u8; 48], Vec<[u8; 48]>), LifecycleError> {
    if public.len() > MAX_PUBLIC_KEY_BYTES {
        return Err(LifecycleError::MalformedInput);
    }
    if algorithm == ALG_STRICT {
        if public.len() != ML_DSA87_PUBLIC_KEY_LEN {
            return Err(LifecycleError::MalformedInput);
        }
        let component = encode_component_key_id(ALG_STRICT, public)?;
        Ok((component, vec![component]))
    } else if algorithm == ALG_COMPOSITE_RFC || algorithm == ALG_COMPOSITE_INTERIM {
        if public.len() != COMPOSITE_PUBLIC_KEY_LEN {
            return Err(LifecycleError::MalformedInput);
        }
        let (mldsa, ecdsa) = public.split_at(ML_DSA87_PUBLIC_KEY_LEN);
        if ecdsa.first() != Some(&4) {
            return Err(LifecycleError::MalformedInput);
        }
        let mut input = Vec::new();
        push_b(&mut input, algorithm)?;
        push_b(&mut input, mldsa)?;
        push_b(&mut input, ecdsa)?;
        let key_id = sha384(&input);
        let mldsa_id = encode_component_key_id(ALG_STRICT, mldsa)?;
        let ecdsa_id = encode_component_key_id(b"ECDSA-P384", ecdsa)?;
        Ok((key_id, vec![mldsa_id, ecdsa_id]))
    } else {
        Err(LifecycleError::MalformedInput)
    }
}

fn strict_root_key_id(algorithm: &[u8], public: &[u8]) -> Result<[u8; 48], LifecycleError> {
    let mut input = Vec::new();
    push_b(&mut input, algorithm)?;
    push_b(&mut input, public)?;
    Ok(sha384(&input))
}

/// Computes the canonical root Key_ID under its pinned profile.
#[doc(hidden)]
pub fn root_key_id_for_profile(
    profile: Profile,
    algorithm: &[u8],
    public: &[u8],
) -> Result<[u8; 48], LifecycleError> {
    validate_root_material(profile, algorithm, public)?;
    if profile == Profile::Strict {
        strict_root_key_id(algorithm, public)
    } else {
        Ok(typed_key_ids(algorithm, public)?.0)
    }
}

/// A certificate or lifecycle refusal.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LifecycleError {
    /// A nested wire codec refused.
    Wire(Box<WireError>),
    /// Strict certificate verification refused.
    StrictCertificate(Box<StrictCertFixtureError>),
    /// A detached package list was malformed.
    Endorsement(Box<endorsement::EndorsementError>),
    /// A public key, identifier or length is malformed.
    MalformedInput,
    /// The root pin does not match its independently computed Key_ID or profile.
    RootPinMismatch,
    /// The certificate names a root other than the pinned root.
    RootMismatch,
    /// No composite-root verifier was supplied for a composite package.
    CompositeCryptoUnavailable,
    /// Injected composite-root verification failed.
    ExternalRootVerificationFailed,
    /// The event or certificate is for another authority domain.
    DomainMismatch,
    /// The event is for another authority journal.
    JournalMismatch,
    /// Events were supplied out of journal order.
    EventOrder,
    /// The event is not type 7.
    WrongEventType,
    /// The certificate payload ID does not match SHA-384 of its payload.
    CertificateIdMismatch,
    /// A certificate payload conflicts with the certificate already known under its ID.
    CertificateConflict,
    /// The lifecycle operation targets a different exact log, kind or cohort partition.
    PartitionMismatch,
    /// A domain-scope certificate is not exactly the single Repo-kind cohort permitted by policy.
    MixedKindMask,
    /// The certificate is unknown and no verifiable package was supplied.
    UnknownCertificate,
    /// The certificate is not active at the requested position.
    CertificateNotActive,
    /// Activation would create a second active epoch or repeat an already-used activation.
    ActivationConflict,
    /// The certificate epoch is not the contiguous successor epoch.
    EpochConflict,
    /// The previous-certificate ID does not name the active predecessor.
    PreviousCertificateMismatch,
    /// A replacement lacks a verified predecessor-log role-8 authorization.
    MissingPredecessor,
    /// Authorization does not meet the old-policy admin threshold.
    MissingGovernance,
    /// A package has a role outside the closed type-7 authorization set.
    UnexpectedAuthorizationRole,
    /// A package signer is not enrolled in the supplied signer directory.
    UnknownSigner,
    /// A signer or certificate signer was revoked before use.
    RevokedSigner,
    /// A signature does not verify over the exact scoped input.
    InvalidSignature,
    /// The event's authDigest does not commit to the supplied canonical package list.
    AuthDigestMismatch,
    /// A leaf index is outside the single H15 tree.
    QOutOfRange,
    /// A leaf index was previously used for a different digest.
    QConflict(Box<QConflict>),
    /// The root q ledger has already halted.
    RootLedgerHalted,
    /// The certificate lifecycle has already halted.
    LifecycleHalted,
    /// The certificate is not yet valid at the supplied time.
    NotYetValid,
    /// The certificate is expired at the supplied time.
    CertificateExpired,
    /// The explicit profile expectation differs from the certificate profile.
    ProfileMismatch,
    /// The explicit hash expectation differs from the certificate hash.
    HashMismatch,
    /// The explicit kind or exact-log expectation differs from the certificate scope.
    ScopeMismatch,
    /// The explicit usage bit is not granted by the certificate.
    UsageMismatch,
    /// A domain-scope Repo certificate is used for a log with no prior binding.
    RepoBindingMissing,
    /// A repository binding does not match the explicit repository or target-log pin.
    RepoBindingMismatch,
    /// The binding does not name the active certificate for its cohort partition.
    RepoBindingCertificateMismatch,
    /// The repository or target log was already bound.
    DuplicateRepoBinding,
}

impl fmt::Display for LifecycleError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Wire(e) => write!(f, "wire decode failed: {e}"),
            Self::StrictCertificate(e) => write!(f, "strict certificate verification failed: {e}"),
            Self::Endorsement(e) => write!(f, "endorsement package decode failed: {e}"),
            Self::QConflict(conflict) => {
                write!(f, "HSS leaf {} reused for a different digest", conflict.q)
            }
            other => write!(f, "{}", other.static_name()),
        }
    }
}

impl LifecycleError {
    fn static_name(&self) -> &'static str {
        match self {
            Self::Wire(_) => "wire error",
            Self::StrictCertificate(_) => "strict certificate error",
            Self::Endorsement(_) => "endorsement error",
            Self::MalformedInput => "malformed input",
            Self::RootPinMismatch => "root pin mismatch",
            Self::RootMismatch => "root mismatch",
            Self::CompositeCryptoUnavailable => "composite root verifier unavailable",
            Self::ExternalRootVerificationFailed => "external root verification failed",
            Self::DomainMismatch => "authority domain mismatch",
            Self::JournalMismatch => "authority journal mismatch",
            Self::EventOrder => "authority event order violation",
            Self::WrongEventType => "wrong authority event type",
            Self::CertificateIdMismatch => "certificate ID mismatch",
            Self::CertificateConflict => "certificate conflict",
            Self::PartitionMismatch => "certificate partition mismatch",
            Self::MixedKindMask => "mixed or non-Repo domain certificate kind mask",
            Self::UnknownCertificate => "unknown certificate",
            Self::CertificateNotActive => "certificate is not active",
            Self::ActivationConflict => "certificate activation conflict",
            Self::EpochConflict => "certificate epoch conflict",
            Self::PreviousCertificateMismatch => "previous certificate mismatch",
            Self::MissingPredecessor => "missing predecessor authorization",
            Self::MissingGovernance => "missing governance threshold",
            Self::UnexpectedAuthorizationRole => "unexpected authorization role",
            Self::UnknownSigner => "unknown signer",
            Self::RevokedSigner => "revoked signer",
            Self::InvalidSignature => "invalid signature",
            Self::AuthDigestMismatch => "authorization digest mismatch",
            Self::QOutOfRange => "HSS q out of range",
            Self::QConflict(_) => "HSS q conflict",
            Self::RootLedgerHalted => "root q ledger halted",
            Self::LifecycleHalted => "certificate lifecycle halted",
            Self::NotYetValid => "certificate not yet valid",
            Self::CertificateExpired => "certificate expired",
            Self::ProfileMismatch => "profile mismatch",
            Self::HashMismatch => "hash mismatch",
            Self::ScopeMismatch => "scope mismatch",
            Self::UsageMismatch => "usage mismatch",
            Self::RepoBindingMissing => "repository binding missing",
            Self::RepoBindingMismatch => "repository binding mismatch",
            Self::RepoBindingCertificateMismatch => "repository binding certificate mismatch",
            Self::DuplicateRepoBinding => "duplicate repository binding",
        }
    }
}

impl std::error::Error for LifecycleError {}

impl From<WireError> for LifecycleError {
    fn from(value: WireError) -> Self {
        Self::Wire(Box::new(value))
    }
}

impl From<StrictCertFixtureError> for LifecycleError {
    fn from(value: StrictCertFixtureError) -> Self {
        Self::StrictCertificate(Box::new(value))
    }
}

impl From<endorsement::EndorsementError> for LifecycleError {
    fn from(value: endorsement::EndorsementError) -> Self {
        Self::Endorsement(Box::new(value))
    }
}

/// Evidence of one conflicting strict-HSS leaf reuse.
///
/// The exact package bytes on both sides are retained because the signatures
/// are the evidence of signer misuse; a digest alone is only their commitment.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct QConflict {
    /// Root Key_ID whose leaf was reused.
    pub root: [u8; 48],
    /// One-time leaf index.
    pub q: u32,
    /// First digest recorded at this leaf.
    pub first_digest: [u8; 48],
    /// Distinct conflicting digest.
    pub conflicting_digest: [u8; 48],
    /// Complete first certificate package evidence.
    pub first_package: Vec<u8>,
    /// Complete conflicting certificate package evidence.
    pub conflicting_package: Vec<u8>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct LeafUseEvidence {
    digest: [u8; 48],
    package: Vec<u8>,
}

/// Durable evidence view of strict-HSS leaf use.
///
/// The ledger namespace is `(rootKeyID, q)`, independent of domain, tenant,
/// partition or purpose. Re-delivery of the identical digest is idempotent;
/// a distinct digest at the same leaf records a conflict and halts future
/// admission. This is verification evidence, not a signer reservation oracle:
/// it does not prove that an offline unseen leaf was unused.
#[derive(Debug, Clone, Default)]
pub struct RootQLedger {
    uses: BTreeMap<([u8; 48], u32), LeafUseEvidence>,
    conflict: Option<QConflict>,
}

impl RootQLedger {
    /// Records one verified digest use.
    pub fn record_use(
        &mut self,
        root: [u8; 48],
        q: u32,
        digest48: [u8; 48],
        package: &[u8],
    ) -> Result<(), LifecycleError> {
        if self.conflict.is_some() {
            return Err(LifecycleError::RootLedgerHalted);
        }
        if q >= HSS_L1_LEAVES {
            return Err(LifecycleError::QOutOfRange);
        }
        match self.uses.get(&(root, q)) {
            Some(existing) if existing.digest == digest48 => Ok(()),
            Some(existing) => {
                let conflict = QConflict {
                    root,
                    q,
                    first_digest: existing.digest,
                    conflicting_digest: digest48,
                    first_package: existing.package.clone(),
                    conflicting_package: package.to_vec(),
                };
                self.conflict = Some(conflict.clone());
                Err(LifecycleError::QConflict(Box::new(conflict)))
            }
            None => {
                self.uses.insert(
                    (root, q),
                    LeafUseEvidence {
                        digest: digest48,
                        package: package.to_vec(),
                    },
                );
                Ok(())
            }
        }
    }

    /// The retained conflict, including both complete evidence packages, if any.
    pub fn conflict(&self) -> Option<&QConflict> {
        self.conflict.as_ref()
    }

    /// Number of distinct `(root, q)` evidence entries.
    pub fn len(&self) -> usize {
        self.uses.len()
    }

    /// Whether no leaf evidence is recorded.
    pub fn is_empty(&self) -> bool {
        self.uses.is_empty()
    }
}

/// The externally pinned log-certificate root for one authority domain.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RootPin {
    /// Authority domain whose genesis pins this root.
    pub domain: [u8; 16],
    /// Root Key_ID.
    pub root_key_id: [u8; 48],
    /// Root algorithm ID.
    pub algorithm: Vec<u8>,
    /// Root public key bytes.
    pub public_key: Vec<u8>,
    /// Root profile.
    pub profile: Profile,
}

fn validate_root_material(
    profile: Profile,
    algorithm: &[u8],
    public_key: &[u8],
) -> Result<(), LifecycleError> {
    if public_key.is_empty() || public_key.len() > MAX_PUBLIC_KEY_BYTES {
        return Err(LifecycleError::MalformedInput);
    }
    match profile {
        Profile::Strict
            if algorithm == ROOT_ALG_HSS && public_key.len() == HSS_L1_PUBLIC_KEY_LEN =>
        {
            Ok(())
        }
        Profile::Default
            if algorithm == ALG_COMPOSITE_RFC || algorithm == ALG_COMPOSITE_INTERIM =>
        {
            typed_key_ids(algorithm, public_key).map(|_| ())
        }
        _ => Err(LifecycleError::RootPinMismatch),
    }
}

impl RootPin {
    /// Builds and validates a root pin for `domain`.
    pub fn new(
        domain: [u8; 16],
        profile: Profile,
        algorithm: Vec<u8>,
        public_key: Vec<u8>,
    ) -> Result<Self, LifecycleError> {
        validate_root_material(profile, &algorithm, &public_key)?;
        let root_key_id = if profile == Profile::Strict {
            strict_root_key_id(&algorithm, &public_key)?
        } else {
            typed_key_ids(&algorithm, &public_key)?.0
        };
        let pin = Self {
            domain,
            root_key_id,
            algorithm,
            public_key,
            profile,
        };
        Ok(pin)
    }
}

/// Injected verification of a composite root certificate signature.
///
/// Composite KMS/on-prem root signing is outside the pure kernel. The input is
/// the already decoded package, the exact SHA-384 of its purpose-1
/// `rootdigest/v2` record, and the pinned root. Implementations must be pure
/// verification: no network, HSM dispatch, clock access or state mutation.
pub trait CompositeCertificateVerifier: fmt::Debug {
    /// Verifies the detached composite root signature.
    fn verify_certificate(
        &self,
        package: &CertPackage,
        digest48: &[u8; 48],
        root: &RootPin,
    ) -> Result<(), ExternalVerificationRefusal>;
}

/// Injected verification of one detached endorsement signature.
pub trait LifecycleSignatureVerifier: fmt::Debug {
    /// Verifies `signature` over `input` for the typed public key.
    fn verify_signature(
        &self,
        algorithm: &[u8],
        public_key: &[u8],
        input: &[u8],
        signature: &[u8],
    ) -> Result<(), SignatureVerificationRefusal>;
}

/// Featureless external-verification refusal. Details belong to adapter logs,
/// never to the durable verifier result.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ExternalVerificationRefusal;

pub use pqvcs_wire::SignatureVerificationRefusal;

/// Strict ML-DSA-87 verifier for detached authorization packages.
#[derive(Debug, Clone, Copy, Default)]
pub struct StrictMlDsaVerifier;

impl LifecycleSignatureVerifier for StrictMlDsaVerifier {
    fn verify_signature(
        &self,
        algorithm: &[u8],
        public_key: &[u8],
        input: &[u8],
        signature: &[u8],
    ) -> Result<(), SignatureVerificationRefusal> {
        if algorithm != ALG_STRICT {
            return Err(SignatureVerificationRefusal::UnsupportedAlgorithm);
        }
        if public_key.len() != ML_DSA87_PUBLIC_KEY_LEN {
            return Err(SignatureVerificationRefusal::Malformed);
        }
        UnparsedPublicKey::new(&ML_DSA_87, public_key)
            .verify(input, signature)
            .map_err(|_| SignatureVerificationRefusal::Invalid)
    }
}

/// One enrolled signer known to the verifier at the lifecycle event's pre-state.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignerRecord {
    /// Signer Key_ID.
    pub key_id: [u8; 48],
    /// Signed-header component Key_IDs.
    pub component_key_ids: Vec<[u8; 48]>,
    /// Key class required by its role.
    pub key_class: KeyClass,
    /// Signature profile.
    pub profile: Profile,
    /// Signature algorithm.
    pub algorithm: Vec<u8>,
    /// Typed public-key bytes.
    pub public_key: Vec<u8>,
    /// Whether identity replay revoked this signer before the event.
    pub revoked: bool,
}

impl SignerRecord {
    /// Builds an enrolled signer, recomputing its Key_ID rather than trusting the caller.
    pub fn new(
        key_class: KeyClass,
        profile: Profile,
        algorithm: Vec<u8>,
        public_key: Vec<u8>,
        revoked: bool,
    ) -> Result<Self, LifecycleError> {
        let profile_ok = match profile {
            Profile::Strict => algorithm == ALG_STRICT,
            Profile::Default => {
                algorithm == ALG_COMPOSITE_RFC || algorithm == ALG_COMPOSITE_INTERIM
            }
        };
        if !profile_ok {
            return Err(LifecycleError::ProfileMismatch);
        }
        let (key_id, component_key_ids) = typed_key_ids(&algorithm, &public_key)?;
        let expected_components = if algorithm == ALG_STRICT { 1 } else { 2 };
        if component_key_ids.len() != expected_components {
            return Err(LifecycleError::MalformedInput);
        }
        Ok(Self {
            key_id,
            component_key_ids,
            key_class,
            profile,
            algorithm,
            public_key,
            revoked,
        })
    }
}

/// Closed signer directory supplied from already-replayed identity state.
#[derive(Debug, Clone, Default)]
pub struct SignerDirectory {
    signers: BTreeMap<[u8; 48], SignerRecord>,
}

impl SignerDirectory {
    /// Builds a directory, refusing duplicate or conflicting keys.
    pub fn new(records: Vec<SignerRecord>) -> Result<Self, LifecycleError> {
        let mut signers = BTreeMap::new();
        for record in records {
            if signers.insert(record.key_id, record).is_some() {
                return Err(LifecycleError::CertificateConflict);
            }
        }
        Ok(Self { signers })
    }

    fn get(&self, key_id: &[u8; 48]) -> Option<&SignerRecord> {
        self.signers.get(key_id)
    }
}

/// Evidence needed to validate one type-7 lifecycle event.
///
/// `certificate_package` is mandatory for activation and optional for
/// revocation of an already known certificate. `package_list` is the exact
/// canonical sidecar whose SHA-384 is committed by `authDigest`.
pub struct LifecycleEvidence<'a> {
    /// Detached `logkeycert/v2` package bytes.
    pub certificate_package: Option<&'a [u8]>,
    /// Exact canonical `L(package)` bytes.
    pub package_list: &'a [u8],
    /// Policy epoch in the authorization CTX.
    pub policy_epoch: u64,
    /// Prior policy digest in the authorization input.
    pub prior_policy: [u8; 48],
    /// Enrolled signers at this event's pre-state.
    pub signers: &'a SignerDirectory,
    /// Required number of distinct valid role-3 admin signatures.
    pub admin_threshold: usize,
    /// Detached-signature verifier.
    pub signature_verifier: &'a dyn LifecycleSignatureVerifier,
    /// Composite root verifier, required only for a composite root package.
    pub composite_root_verifier: Option<&'a dyn CompositeCertificateVerifier>,
    /// Time at which the lifecycle event is evaluated.
    pub at_ms: u64,
}

impl fmt::Debug for LifecycleEvidence<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("LifecycleEvidence")
            .field(
                "certificate_package",
                &self.certificate_package.map(<[u8]>::len),
            )
            .field("package_list_len", &self.package_list.len())
            .field("policy_epoch", &self.policy_epoch)
            .field("prior_policy", &self.prior_policy)
            .field("admin_threshold", &self.admin_threshold)
            .field("at_ms", &self.at_ms)
            .finish_non_exhaustive()
    }
}

/// The exact partition whose certificate epoch is controlled as one lifecycle.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub enum CertPartition {
    /// One exact log and one kind.
    Exact {
        /// Exact 16-byte log identifier.
        log: [u8; 16],
        /// Wire kind 1..4.
        kind: u64,
    },
    /// The domain-wide Repo cohort for one profile/hash partition.
    RepoCohort {
        /// Log profile.
        profile: Profile,
        /// Hash algorithm ASCII bytes.
        hash_alg: Vec<u8>,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum TransitionKind {
    Activate,
    Revoke,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct Transition {
    seq: u64,
    cert: [u8; 48],
    kind: TransitionKind,
}

#[derive(Debug, Clone, Default)]
struct PartitionState {
    history: Vec<Transition>,
}

impl PartitionState {
    fn active_at(&self, position: u64) -> Option<[u8; 48]> {
        let mut active = None;
        for transition in self
            .history
            .iter()
            .filter(|transition| transition.seq <= position)
        {
            match transition.kind {
                TransitionKind::Activate => active = Some(transition.cert),
                TransitionKind::Revoke if active == Some(transition.cert) => active = None,
                TransitionKind::Revoke => {}
            }
        }
        active
    }

    fn has_history(&self) -> bool {
        !self.history.is_empty()
    }
}

#[derive(Debug, Clone)]
struct CertificateRecord {
    payload: Vec<u8>,
    cert: LogKeyCertV2,
    cert_id: [u8; 48],
    component_key_ids: Vec<[u8; 48]>,
    package_bytes: Vec<u8>,
    q: Option<u32>,
    revoked_at: Option<u64>,
}

#[derive(Debug, Clone)]
struct PendingCertificate {
    payload: Vec<u8>,
    cert: LogKeyCertV2,
    cert_id: [u8; 48],
    root_digest48: [u8; 48],
    q: Option<u32>,
    package_bytes: Vec<u8>,
    component_key_ids: Vec<[u8; 48]>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct RepoBindingState {
    repo: [u8; 16],
    target_log: [u8; 16],
    cert_at_creation: [u8; 48],
    position: u64,
}

/// Result of admitting or activating one certificate package.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CertificateAdmission {
    /// Certificate payload ID (`SHA-384(C)`).
    pub certificate_id: [u8; 48],
    /// Certificate epoch.
    pub epoch: u64,
    /// Strict HSS leaf index, when the root is strict.
    pub q: Option<u32>,
}

/// Result of applying one lifecycle event.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LifecycleTransitionResult {
    /// Certificate named by the event.
    pub certificate_id: [u8; 48],
    /// Controlled partition.
    pub partition_epoch: u64,
    /// Wire operation 1..4.
    pub op: u64,
}

/// A usage authorization result.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedUsage {
    /// Certificate payload ID active for this use.
    pub certificate_id: [u8; 48],
    /// Certificate epoch.
    pub epoch: u64,
    /// Partition authorizing the use.
    pub partition: CertPartition,
}

/// Explicit expectations for one checkpoint, receipt or marker use.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UsageExpectation {
    /// Exact externally expected log.
    pub log: [u8; 16],
    /// Exact externally expected wire kind 1..4.
    pub kind: u64,
    /// Exact externally expected profile.
    pub profile: Profile,
    /// Required certificate usage bit.
    pub usage: u64,
    /// Exact externally expected hash algorithm bytes.
    pub hash_alg: Vec<u8>,
    /// Certificate payload ID named by the signed artifact.
    pub cert: [u8; 48],
    /// Epoch named by the signed artifact.
    pub epoch: u64,
    /// Signed-header component Key_IDs.
    pub signer_key_ids: Vec<[u8; 48]>,
    /// Raw repository bytes for a domain-Repo use; required there, meaningless for exact scope.
    pub repo: Option<[u8; 16]>,
    /// Authority-journal position after whose events the use is evaluated.
    pub position: u64,
    /// Time of the signed artifact or admission recheck.
    pub at_ms: u64,
}

/// Complete atomic cohort switch produced by a verified activation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RootActivation {
    /// Authority domain named by the verified event.
    pub domain: [u8; 16],
    /// Authority journal named by the verified event.
    pub journal: [u8; 16],
    /// Event sequence that activated the new root.
    pub event_seq: u64,
    /// Previous root.
    pub old_root: [u8; 48],
    /// Activated root.
    pub new_root: [u8; 48],
    /// Activated root algorithm.
    pub new_alg: Vec<u8>,
    /// Activated root public key bytes.
    pub new_key: Vec<u8>,
    /// Verified old-root package.
    pub old_root_package: crate::authority_event::RootPackage,
    /// Verified new-root package.
    pub new_root_package: crate::authority_event::RootPackage,
    /// Canonical root-transition digest signed by both roots.
    pub transition_digest: Vec<u8>,
    /// New epoch.
    pub epoch: u64,
    /// Every bound repository, all switched to `new_root`.
    pub repositories: BTreeMap<[u8; 16], [u8; 48]>,
}

/// Certificate lifecycle state for one authority domain and journal.
#[derive(Debug, Clone)]
pub struct CertificateLifecycle {
    domain: [u8; 16],
    journal: [u8; 16],
    enabled: ProfileSet,
    root: RootPin,
    certificates: BTreeMap<[u8; 48], CertificateRecord>,
    partitions: BTreeMap<CertPartition, PartitionState>,
    bindings_by_repo: BTreeMap<[u8; 16], RepoBindingState>,
    bindings_by_log: BTreeMap<[u8; 16], RepoBindingState>,
    last_position: u64,
    saw_event: bool,
    halted: bool,
}

impl CertificateLifecycle {
    /// Installs the one pinned log-certificate root for this authority domain.
    pub fn new(
        domain: [u8; 16],
        journal: [u8; 16],
        enabled: ProfileSet,
        root: RootPin,
    ) -> Result<Self, LifecycleError> {
        if root.domain != domain || !enabled.contains(root.profile) {
            return Err(LifecycleError::RootPinMismatch);
        }
        validate_root_material(root.profile, &root.algorithm, &root.public_key)?;
        let recomputed = if root.profile == Profile::Strict {
            strict_root_key_id(&root.algorithm, &root.public_key)?
        } else {
            typed_key_ids(&root.algorithm, &root.public_key)?.0
        };
        if recomputed != root.root_key_id {
            return Err(LifecycleError::RootPinMismatch);
        }
        Ok(Self {
            domain,
            journal,
            enabled,
            root,
            certificates: BTreeMap::new(),
            partitions: BTreeMap::new(),
            bindings_by_repo: BTreeMap::new(),
            bindings_by_log: BTreeMap::new(),
            last_position: 0,
            saw_event: false,
            halted: false,
        })
    }

    /// Whether trust updates halted after q-reuse evidence.
    pub const fn halted(&self) -> bool {
        self.halted
    }

    /// The pinned root.
    pub const fn root(&self) -> &RootPin {
        &self.root
    }

    /// Applies a verified authority root activation while preserving certificate,
    /// partition and repository binding history in this lifecycle.
    pub fn apply_root_activation(
        &mut self,
        activation: &RootActivation,
        position: u64,
        ledger: &mut RootQLedger,
    ) -> Result<(), LifecycleError> {
        self.check_live()?;
        self.check_position(position)?;
        if activation.domain != self.domain {
            return Err(LifecycleError::DomainMismatch);
        }
        if activation.journal != self.journal {
            return Err(LifecycleError::JournalMismatch);
        }
        if activation.event_seq != position {
            return Err(LifecycleError::EventOrder);
        }
        if activation.old_root != self.root.root_key_id {
            return Err(LifecycleError::RootMismatch);
        }
        let next = RootPin::new(
            self.domain,
            self.root.profile,
            activation.new_alg.clone(),
            activation.new_key.clone(),
        )?;
        if next.root_key_id != activation.new_root {
            return Err(LifecycleError::RootPinMismatch);
        }
        if self.root.profile == Profile::Strict {
            let old_q = u32::from_be_bytes(
                activation
                    .old_root_package
                    .index
                    .as_slice()
                    .try_into()
                    .map_err(|_| LifecycleError::MalformedInput)?,
            );
            let new_q = u32::from_be_bytes(
                activation
                    .new_root_package
                    .index
                    .as_slice()
                    .try_into()
                    .map_err(|_| LifecycleError::MalformedInput)?,
            );
            let digest48: [u8; 48] = activation
                .transition_digest
                .as_slice()
                .try_into()
                .map_err(|_| LifecycleError::MalformedInput)?;
            let old_package =
                crate::root_transition::root_package_bytes(&activation.old_root_package)?;
            let new_package =
                crate::root_transition::root_package_bytes(&activation.new_root_package)?;
            ledger.record_use(activation.old_root, old_q, digest48, &old_package)?;
            ledger.record_use(activation.new_root, new_q, digest48, &new_package)?;
        }
        self.root = next;
        self.note_position(position);
        Ok(())
    }

    fn check_live(&self) -> Result<(), LifecycleError> {
        if self.halted {
            Err(LifecycleError::LifecycleHalted)
        } else {
            Ok(())
        }
    }

    fn check_position(&mut self, position: u64) -> Result<(), LifecycleError> {
        if position == 0 || (self.saw_event && position <= self.last_position) {
            return Err(LifecycleError::EventOrder);
        }
        Ok(())
    }

    fn note_position(&mut self, position: u64) {
        self.last_position = position;
        self.saw_event = true;
    }

    fn verify_package(
        &self,
        package_bytes: &[u8],
        composite_verifier: Option<&dyn CompositeCertificateVerifier>,
    ) -> Result<PendingCertificate, LifecycleError> {
        let package = logkeycert_v2::decode_package(package_bytes, &self.enabled)?;
        let cert = &package.cert;
        if cert.domain != self.domain {
            return Err(LifecycleError::DomainMismatch);
        }
        if cert.root != self.root.root_key_id
            || cert.root_profile != self.root.profile
            || package.root_algorithm != self.root.algorithm
        {
            return Err(LifecycleError::RootMismatch);
        }
        let (log_key_id, component_key_ids) = typed_key_ids(&cert.log_key_alg, &cert.log_key)?;
        if log_key_id != cert.log_key_id {
            return Err(LifecycleError::CertificateIdMismatch);
        }
        if matches!(cert.scope, CertScope::Domain) && cert.kind_mask != KIND_REPO {
            return Err(LifecycleError::MixedKindMask);
        }
        let cert_id = sha384(&package.payload);
        let rootdigest_record =
            rootdigest_v2::encode(RootPurpose::LogCertificate, &package.payload)?;
        let digest48 = sha384(&rootdigest_record);
        let q = if self.root.profile == Profile::Strict {
            let verified = verify_strict_certificate_package(
                package_bytes,
                &self.root.public_key,
                &self.enabled,
            )?;
            if verified.digest48.to_array() != digest48 {
                return Err(LifecycleError::CertificateIdMismatch);
            }
            Some(verified.q)
        } else {
            let verifier = composite_verifier.ok_or(LifecycleError::CompositeCryptoUnavailable)?;
            verifier
                .verify_certificate(&package, &digest48, &self.root)
                .map_err(|_| LifecycleError::ExternalRootVerificationFailed)?;
            package.q
        };
        Ok(PendingCertificate {
            payload: package.payload.clone(),
            cert: package.cert,
            cert_id,
            root_digest48: digest48,
            q,
            package_bytes: package_bytes.to_vec(),
            component_key_ids,
        })
    }

    fn partition_of(cert: &LogKeyCertV2) -> Result<CertPartition, LifecycleError> {
        match &cert.scope {
            CertScope::ExactLog(log) => {
                let kind = exact_kind(cert.kind_mask).ok_or(LifecycleError::MixedKindMask)?;
                Ok(CertPartition::Exact { log: *log, kind })
            }
            CertScope::Domain => {
                if cert.kind_mask != KIND_REPO {
                    return Err(LifecycleError::MixedKindMask);
                }
                Ok(CertPartition::RepoCohort {
                    profile: cert.log_profile,
                    hash_alg: cert.hash_alg.clone(),
                })
            }
        }
    }

    fn record_q_or_halt(
        &mut self,
        pending: &PendingCertificate,
        ledger: &mut RootQLedger,
    ) -> Result<(), LifecycleError> {
        let Some(q) = pending.q else {
            return Ok(());
        };
        match ledger.record_use(
            self.root.root_key_id,
            q,
            pending.root_digest48,
            &pending.package_bytes,
        ) {
            Ok(()) => Ok(()),
            Err(error) => {
                if matches!(
                    error,
                    LifecycleError::QConflict(_) | LifecycleError::RootLedgerHalted
                ) {
                    self.halted = true;
                }
                Err(error)
            }
        }
    }

    /// Admits a verified certificate as issued, without activating it.
    ///
    /// Repeated delivery of the same certificate package is idempotent. No
    /// repository use is authorized until bootstrap or a type-7 activation.
    pub fn admit_certificate(
        &mut self,
        package_bytes: &[u8],
        ledger: &mut RootQLedger,
        composite_verifier: Option<&dyn CompositeCertificateVerifier>,
    ) -> Result<CertificateAdmission, LifecycleError> {
        self.check_live()?;
        let decoded = logkeycert_v2::decode_package(package_bytes, &self.enabled)?;
        let decoded_id = sha384(&decoded.payload);
        if let Some(existing) = self.certificates.get(&decoded_id)
            && existing.package_bytes == package_bytes
        {
            return Ok(CertificateAdmission {
                certificate_id: existing.cert_id,
                epoch: existing.cert.epoch,
                q: existing.q,
            });
        }
        let pending = self.verify_package(package_bytes, composite_verifier)?;
        self.record_q_or_halt(&pending, ledger)?;
        if let Some(existing) = self.certificates.get(&pending.cert_id) {
            if existing.payload != pending.payload {
                return Err(LifecycleError::CertificateConflict);
            }
        } else {
            self.certificates.insert(
                pending.cert_id,
                CertificateRecord {
                    payload: pending.payload,
                    cert: pending.cert,
                    cert_id: pending.cert_id,
                    component_key_ids: pending.component_key_ids,
                    package_bytes: package_bytes.to_vec(),
                    q: pending.q,
                    revoked_at: None,
                },
            );
        }
        Ok(CertificateAdmission {
            certificate_id: pending.cert_id,
            epoch: self
                .certificates
                .get(&pending.cert_id)
                .map(|record| record.cert.epoch)
                .ok_or(LifecycleError::UnknownCertificate)?,
            q: pending.q,
        })
    }

    /// Activates a bootstrap certificate explicitly named by genesis at position zero.
    pub fn activate_bootstrap(
        &mut self,
        expected_certificate_id: [u8; 48],
        package_bytes: &[u8],
        ledger: &mut RootQLedger,
        composite_verifier: Option<&dyn CompositeCertificateVerifier>,
        at_ms: u64,
    ) -> Result<CertificateAdmission, LifecycleError> {
        self.check_live()?;
        if self.last_position != 0 {
            return Err(LifecycleError::EventOrder);
        }
        let pending = self.verify_package(package_bytes, composite_verifier)?;
        if pending.cert_id != expected_certificate_id {
            return Err(LifecycleError::CertificateIdMismatch);
        }
        check_time(&pending.cert, at_ms)?;
        if pending.cert.epoch != 0 || !pending.cert.previous_certificate_id.is_empty() {
            return Err(LifecycleError::EpochConflict);
        }
        let partition = Self::partition_of(&pending.cert)?;
        if self
            .partitions
            .get(&partition)
            .is_some_and(PartitionState::has_history)
        {
            return Err(LifecycleError::ActivationConflict);
        }
        self.record_q_or_halt(&pending, ledger)?;
        self.certificates.insert(
            pending.cert_id,
            CertificateRecord {
                payload: pending.payload,
                cert: pending.cert,
                cert_id: pending.cert_id,
                component_key_ids: pending.component_key_ids,
                package_bytes: package_bytes.to_vec(),
                q: pending.q,
                revoked_at: None,
            },
        );
        self.partitions
            .entry(partition)
            .or_default()
            .history
            .push(Transition {
                seq: 0,
                cert: pending.cert_id,
                kind: TransitionKind::Activate,
            });
        self.note_position(0);
        Ok(CertificateAdmission {
            certificate_id: pending.cert_id,
            epoch: 0,
            q: pending.q,
        })
    }

    /// Applies one ordered type-7 authority-journal event.
    pub fn apply_lifecycle_event(
        &mut self,
        event: &AuthorityEvent,
        evidence: &LifecycleEvidence<'_>,
        ledger: &mut RootQLedger,
    ) -> Result<LifecycleTransitionResult, LifecycleError> {
        self.check_live()?;
        if event.event_type != EventType::LogKeyLifecycle {
            return Err(LifecycleError::WrongEventType);
        }
        if event.domain != self.domain {
            return Err(LifecycleError::DomainMismatch);
        }
        self.check_position(event.seq)?;
        let Body::LogKeyLifecycle(lifecycle) = &event.body else {
            return Err(LifecycleError::WrongEventType);
        };
        if lifecycle.journal != self.journal {
            return Err(LifecycleError::JournalMismatch);
        }

        let activation = matches!(lifecycle.op, 1 | 3);
        let pending = if let Some(package_bytes) = evidence.certificate_package {
            Some(self.verify_package(package_bytes, evidence.composite_root_verifier)?)
        } else {
            None
        };
        if activation && pending.is_none() {
            return Err(LifecycleError::UnknownCertificate);
        }
        let (cert, cert_id) = if let Some(pending) = &pending {
            if pending.cert_id != lifecycle.cert {
                return Err(LifecycleError::CertificateIdMismatch);
            }
            (pending.cert.clone(), pending.cert_id)
        } else {
            let record = self
                .certificates
                .get(&lifecycle.cert)
                .ok_or(LifecycleError::UnknownCertificate)?;
            (record.cert.clone(), record.cert_id)
        };
        if cert.epoch != lifecycle.epoch || cert.previous_certificate_id != lifecycle.prev_cert {
            return Err(LifecycleError::PreviousCertificateMismatch);
        }
        let partition = Self::partition_of(&cert)?;
        check_event_partition(lifecycle, &partition)?;
        if activation {
            check_time(&cert, evidence.at_ms)?;
        }

        let before_position = event.seq.saturating_sub(1);
        let state = self.partitions.get(&partition).cloned().unwrap_or_default();
        let active_before = state.active_at(before_position);
        let mut predecessor_signer = None;
        match lifecycle.op {
            1 | 3 => {
                if cert.epoch == 0 {
                    if active_before.is_some() || state.has_history() {
                        return Err(LifecycleError::ActivationConflict);
                    }
                } else {
                    let predecessor_id = active_before.ok_or(LifecycleError::ActivationConflict)?;
                    let predecessor = self
                        .certificates
                        .get(&predecessor_id)
                        .ok_or(LifecycleError::UnknownCertificate)?;
                    if cert.epoch != predecessor.cert.epoch.saturating_add(1) {
                        return Err(LifecycleError::EpochConflict);
                    }
                    if cert.previous_certificate_id != predecessor_id {
                        return Err(LifecycleError::PreviousCertificateMismatch);
                    }
                    check_time(&predecessor.cert, evidence.at_ms)?;
                    predecessor_signer = Some(predecessor.cert.log_key_id);
                }
            }
            2 | 4 => {
                if active_before != Some(cert_id) {
                    return Err(LifecycleError::CertificateNotActive);
                }
            }
            _ => return Err(LifecycleError::PartitionMismatch),
        }

        verify_event_authorization(
            event,
            lifecycle,
            evidence,
            self.domain,
            self.journal,
            lifecycle_target_log(&partition, self.journal),
            predecessor_signer,
        )?;

        if let Some(pending) = &pending {
            self.record_q_or_halt(pending, ledger)?;
            if let Some(existing) = self.certificates.get(&pending.cert_id) {
                if existing.payload != pending.payload {
                    return Err(LifecycleError::CertificateConflict);
                }
            } else {
                self.certificates.insert(
                    pending.cert_id,
                    CertificateRecord {
                        payload: pending.payload.clone(),
                        cert: pending.cert.clone(),
                        cert_id: pending.cert_id,
                        component_key_ids: pending.component_key_ids.clone(),
                        package_bytes: pending.package_bytes.clone(),
                        q: pending.q,
                        revoked_at: None,
                    },
                );
            }
        }

        let transition_kind = if activation {
            TransitionKind::Activate
        } else {
            TransitionKind::Revoke
        };
        self.partitions
            .entry(partition)
            .or_default()
            .history
            .push(Transition {
                seq: event.seq,
                cert: cert_id,
                kind: transition_kind,
            });
        if !activation && let Some(record) = self.certificates.get_mut(&cert_id) {
            record.revoked_at = Some(event.seq);
        }
        self.note_position(event.seq);
        Ok(LifecycleTransitionResult {
            certificate_id: cert_id,
            partition_epoch: cert.epoch,
            op: lifecycle.op,
        })
    }

    /// Applies an already wire-verified repository binding at its journal position.
    ///
    /// The binding must name the cohort certificate active at creation. A later
    /// rotation does not rewrite this historical fact; usage verification
    /// resolves the active cohort certificate at the usage position instead.
    pub fn apply_repo_binding(
        &mut self,
        binding: &RepoBinding,
        position: u64,
    ) -> Result<(), LifecycleError> {
        self.check_live()?;
        self.check_position(position)?;
        if binding.ctx.domain != self.domain {
            return Err(LifecycleError::DomainMismatch);
        }
        if binding.ctx.journal != self.journal {
            return Err(LifecycleError::JournalMismatch);
        }
        if self.bindings_by_repo.contains_key(&binding.ctx.repo)
            || self.bindings_by_log.contains_key(&binding.ctx.target_log)
        {
            return Err(LifecycleError::DuplicateRepoBinding);
        }
        let record = self
            .certificates
            .get(&binding.cert)
            .ok_or(LifecycleError::UnknownCertificate)?;
        let partition = Self::partition_of(&record.cert)?;
        if !matches!(partition, CertPartition::RepoCohort { .. }) {
            return Err(LifecycleError::PartitionMismatch);
        }
        let active = self
            .partitions
            .get(&partition)
            .and_then(|state| state.active_at(position))
            .ok_or(LifecycleError::CertificateNotActive)?;
        if active != binding.cert {
            return Err(LifecycleError::RepoBindingCertificateMismatch);
        }
        let state = RepoBindingState {
            repo: binding.ctx.repo,
            target_log: binding.ctx.target_log,
            cert_at_creation: binding.cert,
            position,
        };
        self.bindings_by_repo
            .insert(binding.ctx.repo, state.clone());
        self.bindings_by_log.insert(binding.ctx.target_log, state);
        self.note_position(position);
        Ok(())
    }

    /// Verifies that an explicitly pinned use is authorized by an active certificate.
    pub fn verify_usage(
        &self,
        expected: &UsageExpectation,
    ) -> Result<VerifiedUsage, LifecycleError> {
        self.check_live()?;
        let record = self
            .certificates
            .get(&expected.cert)
            .ok_or(LifecycleError::UnknownCertificate)?;
        let cert = &record.cert;
        if cert.domain != self.domain {
            return Err(LifecycleError::DomainMismatch);
        }
        if cert.epoch != expected.epoch {
            return Err(LifecycleError::EpochConflict);
        }
        if cert.log_profile != expected.profile {
            return Err(LifecycleError::ProfileMismatch);
        }
        if cert.hash_alg != expected.hash_alg {
            return Err(LifecycleError::HashMismatch);
        }
        if cert.usage & expected.usage == 0 || expected.usage.count_ones() != 1 {
            return Err(LifecycleError::UsageMismatch);
        }
        if record.component_key_ids != expected.signer_key_ids {
            return Err(LifecycleError::InvalidSignature);
        }
        check_time(cert, expected.at_ms)?;
        let partition = Self::partition_of(cert)?;
        match (&cert.scope, &partition) {
            (CertScope::ExactLog(log), CertPartition::Exact { kind, .. }) => {
                if *log != expected.log || *kind != expected.kind {
                    return Err(LifecycleError::ScopeMismatch);
                }
            }
            (CertScope::Domain, CertPartition::RepoCohort { .. }) => {
                if expected.kind != 1 {
                    return Err(LifecycleError::ScopeMismatch);
                }
                let binding = self
                    .bindings_by_log
                    .get(&expected.log)
                    .ok_or(LifecycleError::RepoBindingMissing)?;
                if binding.position > expected.position {
                    return Err(LifecycleError::RepoBindingMissing);
                }
                let repo = expected.repo.ok_or(LifecycleError::RepoBindingMissing)?;
                if repo != binding.repo || binding.target_log != expected.log {
                    return Err(LifecycleError::RepoBindingMismatch);
                }
            }
            _ => return Err(LifecycleError::PartitionMismatch),
        }
        if record
            .revoked_at
            .is_some_and(|seq| seq <= expected.position)
        {
            return Err(LifecycleError::RevokedSigner);
        }
        let active = self
            .partitions
            .get(&partition)
            .and_then(|state| state.active_at(expected.position))
            .ok_or(LifecycleError::CertificateNotActive)?;
        if active != expected.cert {
            return Err(LifecycleError::CertificateNotActive);
        }
        Ok(VerifiedUsage {
            certificate_id: expected.cert,
            epoch: expected.epoch,
            partition,
        })
    }

    /// Verifies the certificate lifecycle dimensions of a decoded checkpoint.
    ///
    /// This does not verify the checkpoint signature bytes or Merkle claims;
    /// those remain with the checkpoint verifier. It does bind the checkpoint's
    /// log, kind, profile, hash, certificate, epoch, signer components, time
    /// and (for a domain-Repo cohort) repository binding.
    pub fn verify_checkpoint_usage(
        &self,
        checkpoint: &CheckpointV2,
        repo: Option<[u8; 16]>,
        position: u64,
    ) -> Result<VerifiedUsage, LifecycleError> {
        if checkpoint.domain != self.domain {
            return Err(LifecycleError::DomainMismatch);
        }
        let expectation = UsageExpectation {
            log: checkpoint.log,
            kind: match checkpoint.kind {
                crate::checkpoint_v2::CheckpointKind::Repo => 1,
                crate::checkpoint_v2::CheckpointKind::Identity => 2,
                crate::checkpoint_v2::CheckpointKind::AuthorityJournal => 3,
                crate::checkpoint_v2::CheckpointKind::Artifact => 4,
            },
            profile: checkpoint.profile,
            usage: 1,
            hash_alg: checkpoint.native_hash.clone(),
            cert: checkpoint.cert,
            epoch: checkpoint.epoch,
            signer_key_ids: checkpoint.header.key_ids.clone(),
            repo,
            position,
            at_ms: checkpoint.checkpoint_ms,
        };
        self.verify_usage(&expectation)
    }
}

fn exact_kind(mask: u64) -> Option<u64> {
    match mask {
        1 => Some(1),
        2 => Some(2),
        4 => Some(3),
        8 => Some(4),
        _ => None,
    }
}

fn check_time(cert: &LogKeyCertV2, at_ms: u64) -> Result<(), LifecycleError> {
    if at_ms < cert.not_before_ms {
        return Err(LifecycleError::NotYetValid);
    }
    if at_ms >= cert.not_after_ms {
        return Err(LifecycleError::CertificateExpired);
    }
    Ok(())
}

fn lifecycle_target_log(partition: &CertPartition, journal: [u8; 16]) -> [u8; 16] {
    match partition {
        CertPartition::Exact { log, .. } => *log,
        CertPartition::RepoCohort { .. } => journal,
    }
}

fn check_event_partition(
    lifecycle: &LogKeyLifecycle,
    partition: &CertPartition,
) -> Result<(), LifecycleError> {
    match (lifecycle.op, partition) {
        (1 | 2, CertPartition::Exact { log, kind }) => {
            if lifecycle.log == *log && lifecycle.kind == *kind && lifecycle.log != [0u8; 16] {
                Ok(())
            } else {
                Err(LifecycleError::PartitionMismatch)
            }
        }
        (3 | 4, CertPartition::RepoCohort { .. }) => {
            if lifecycle.log == [0u8; 16] && lifecycle.kind == 1 {
                Ok(())
            } else {
                Err(LifecycleError::PartitionMismatch)
            }
        }
        _ => Err(LifecycleError::PartitionMismatch),
    }
}

fn canonical_subject(
    event: &AuthorityEvent,
    lifecycle: &LogKeyLifecycle,
) -> Result<Vec<u8>, LifecycleError> {
    let mut out = Vec::new();
    out.extend_from_slice(EVENT_TAG);
    push_u64(&mut out, 7);
    push_b(&mut out, &event.domain)?;
    push_u64(&mut out, event.seq);
    push_b(&mut out, &event.prev_header_hash)?;
    push_b(&mut out, &lifecycle.journal)?;
    push_u64(&mut out, lifecycle.op);
    push_b(&mut out, &lifecycle.log)?;
    push_u64(&mut out, lifecycle.kind);
    push_b(&mut out, &lifecycle.cert)?;
    push_u64(&mut out, lifecycle.epoch);
    push_b(&mut out, &lifecycle.prev_cert)?;
    Ok(out)
}

fn lifecycle_ctx(
    domain: [u8; 16],
    journal: [u8; 16],
    target_log: [u8; 16],
    policy_epoch: u64,
) -> Result<Vec<u8>, LifecycleError> {
    let mut out = Vec::new();
    push_b(&mut out, &domain)?;
    push_b(&mut out, &journal)?;
    push_b(&mut out, &[])?;
    push_b(&mut out, &target_log)?;
    push_u64(&mut out, policy_epoch);
    Ok(out)
}

#[doc(hidden)]
pub fn signed_header_bytes(record: &SignerRecord) -> Result<Vec<u8>, LifecycleError> {
    let mut out = Vec::new();
    push_b(&mut out, profile_id(record.profile))?;
    push_b(&mut out, &record.algorithm)?;
    let count = u32::try_from(record.component_key_ids.len())
        .map_err(|_| LifecycleError::MalformedInput)?;
    out.extend_from_slice(&count.to_be_bytes());
    for key_id in &record.component_key_ids {
        push_b(&mut out, key_id)?;
    }
    Ok(out)
}

#[derive(Debug, Clone, Copy)]
#[doc(hidden)]
pub struct SigningPins {
    #[doc(hidden)]
    pub domain: [u8; 16],
    #[doc(hidden)]
    pub journal: [u8; 16],
    #[doc(hidden)]
    pub target_log: [u8; 16],
    #[doc(hidden)]
    pub policy_epoch: u64,
    #[doc(hidden)]
    pub prior_policy: [u8; 48],
}

#[doc(hidden)]
pub fn signing_input(
    pins: &SigningPins,
    role: Role,
    record: &SignerRecord,
    subject: &[u8],
) -> Result<Vec<u8>, LifecycleError> {
    let mut out = AUTH_INPUT_PREFIX.to_vec();
    out.extend_from_slice(&signed_header_bytes(record)?);
    out.extend_from_slice(&lifecycle_ctx(
        pins.domain,
        pins.journal,
        pins.target_log,
        pins.policy_epoch,
    )?);
    push_u64(&mut out, 7);
    push_b(&mut out, EVENT_TAG)?;
    push_u64(&mut out, role.code());
    push_b(&mut out, &record.key_id)?;
    push_b(&mut out, subject)?;
    push_b(&mut out, &pins.prior_policy)?;
    Ok(out)
}

fn verify_event_authorization(
    event: &AuthorityEvent,
    lifecycle: &LogKeyLifecycle,
    evidence: &LifecycleEvidence<'_>,
    domain: [u8; 16],
    journal: [u8; 16],
    target_log: [u8; 16],
    predecessor_signer: Option<[u8; 48]>,
) -> Result<(), LifecycleError> {
    if evidence.admin_threshold == 0 {
        return Err(LifecycleError::MissingGovernance);
    }
    if sha384(evidence.package_list) != lifecycle.auth_digest {
        return Err(LifecycleError::AuthDigestMismatch);
    }
    let packages = endorsement::decode_packages(evidence.package_list)?;
    let subject = canonical_subject(event, lifecycle)?;
    let mut admins = BTreeSet::new();
    let mut predecessor_seen = false;
    for package in packages {
        if package.role != Role::AdminApprove && package.role != Role::PredecessorLog {
            return Err(LifecycleError::UnexpectedAuthorizationRole);
        }
        let signer = package.signer.to_array();
        let record = evidence
            .signers
            .get(&signer)
            .ok_or(LifecycleError::UnknownSigner)?;
        if record.revoked {
            return Err(LifecycleError::RevokedSigner);
        }
        if record.key_class != package.role.key_class() {
            return Err(LifecycleError::UnknownSigner);
        }
        let pins = SigningPins {
            domain,
            journal,
            target_log,
            policy_epoch: evidence.policy_epoch,
            prior_policy: evidence.prior_policy,
        };
        let input = signing_input(&pins, package.role, record, &subject)?;
        evidence
            .signature_verifier
            .verify_signature(&record.algorithm, &record.public_key, &input, &package.sig)
            .map_err(|_| LifecycleError::InvalidSignature)?;
        match package.role {
            Role::AdminApprove => {
                admins.insert(signer);
            }
            Role::PredecessorLog => {
                if Some(signer) == predecessor_signer {
                    predecessor_seen = true;
                }
            }
            _ => return Err(LifecycleError::UnexpectedAuthorizationRole),
        }
    }
    if admins.len() < evidence.admin_threshold {
        return Err(LifecycleError::MissingGovernance);
    }
    if predecessor_signer.is_some() && !predecessor_seen {
        return Err(LifecycleError::MissingPredecessor);
    }
    if predecessor_signer.is_none() && packages_contain_predecessor(evidence.package_list)? {
        return Err(LifecycleError::UnexpectedAuthorizationRole);
    }
    Ok(())
}

fn packages_contain_predecessor(package_list: &[u8]) -> Result<bool, LifecycleError> {
    Ok(endorsement::decode_packages(package_list)?
        .iter()
        .any(|package| package.role == Role::PredecessorLog))
}
