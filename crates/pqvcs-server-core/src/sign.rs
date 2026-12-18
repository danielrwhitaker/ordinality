//! Root-signing and log-signing typed interfaces.
//!
//! The v2 root interface is shaped around stateful hash-based keys as well as
//! composite keys: signing is fallible, request-ID idempotent, bounded to one
//! in-flight operation per root, and explicit about uncertain outcomes. In
//! particular [`SignFailure::UnknownOutcome`] means the one-time index may have
//! been consumed. It is terminal evidence for that purpose/digest pair, not a
//! prompt to retry blindly.
//!
//! [`LogSigner`] intentionally has no sign-arbitrary method. It can sign only
//! the typed checkpoint and land-receipt statements defined here.

use std::collections::{BTreeMap, BTreeSet};

use zeroize::Zeroizing;

use crate::config::AuthorityEra;
use crate::encoding::{canonical_bytes, push_len_prefixed, push_u64};
pub use crate::error::SignFailure;
use crate::error::{BackendError, BackendErrorKind, DomainError, RefusalReason};
use crate::id::{Digest48, LogId, RepoLogId, SignRequestId};
use crate::seams::{AdapterKind, SeamAdapter};
use crate::time::TimeIntervalMs;
use crate::wire::{ALG_COMPOSITE_INTERIM, ALG_COMPOSITE_RFC};

/// Length of the composite root secret encoding: a 32-byte ML-DSA seed plus
/// the exact 64-byte RFC 5915 P-384 private-key form used by the M1 kernel.
pub const COMPOSITE_ROOT_SECRET_LEN: usize = 96;
/// Minimum bytes accepted for a stateful HSS-L1 private key object.
pub const MIN_HSS_L1_SECRET_LEN: usize = 32;
/// Maximum bytes accepted for a stateful HSS-L1 private key object.
pub const MAX_HSS_L1_SECRET_LEN: usize = 1_048_576;
/// Maximum signature bytes carried in a verified package.
pub const MAX_SIGNATURE_BYTES: usize = 65_536;
/// Maximum public/verification key bytes carried in a verified package.
pub const MAX_VERIFICATION_KEY_BYTES: usize = 65_536;
/// Default maximum idempotency journal entries per signer wrapper.
pub const DEFAULT_SIGN_JOURNAL_CAPACITY: usize = 1024;

/// The kind of root key, without carrying secret material.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum RootKeyType {
    /// Composite ML-DSA-87 + ECDSA P-384.
    Composite,
    /// One-level HSS/LMS stateful hash-based root key.
    HssL1,
}

/// Zeroized composite root secret bytes.
///
/// This type intentionally does not implement `Debug`, `Display` or `Clone`.
/// Its bytes are zeroized on drop. The constructor takes no caller-supplied
/// validity flag: validity is established by key reconstruction and signer
/// state, never by a boolean supplied with the bytes.
#[allow(missing_debug_implementations)]
pub struct CompositeRootSecret(Zeroizing<[u8; COMPOSITE_ROOT_SECRET_LEN]>);

impl CompositeRootSecret {
    /// Copies exactly 96 secret bytes into zeroizing storage.
    pub fn from_slice(bytes: &[u8]) -> Result<Self, DomainError> {
        if bytes.len() != COMPOSITE_ROOT_SECRET_LEN {
            return Err(DomainError::refused(RefusalReason::MalformedSecret));
        }
        let mut secret = Zeroizing::new([0u8; COMPOSITE_ROOT_SECRET_LEN]);
        secret.copy_from_slice(bytes);
        Ok(Self(secret))
    }

    /// Borrows the secret bytes for a backend boundary. Callers must not copy
    /// them into non-zeroizing storage.
    pub fn expose_secret(&self) -> &[u8] {
        self.0.as_slice()
    }
}

/// Composite secret material with the algorithm and Key_ID binding recorded by
/// trusted provisioning.
///
/// The binding is explicit input rather than something a signer infers from a
/// public-key pin. It is not self-authenticating: a production importer must
/// rebuild the public key and Key_ID from the zeroized secret and reject any
/// mismatch before signing. This type intentionally does not implement
/// `Debug`, `Display` or `Clone`.
#[allow(missing_debug_implementations)]
pub struct ProvisionedCompositeRootSecret {
    secret: CompositeRootSecret,
    algorithm: Vec<u8>,
    key_id: [u8; 48],
}

impl ProvisionedCompositeRootSecret {
    /// Binds zeroized composite secret bytes to the exact composite algorithm
    /// and Key_ID under which provisioning generated them.
    pub fn new(
        secret: CompositeRootSecret,
        algorithm: &[u8],
        key_id: [u8; 48],
    ) -> Result<Self, DomainError> {
        if algorithm != ALG_COMPOSITE_INTERIM && algorithm != ALG_COMPOSITE_RFC {
            return Err(DomainError::refused(RefusalReason::MalformedInput));
        }
        Ok(Self {
            secret,
            algorithm: algorithm.to_vec(),
            key_id,
        })
    }

    /// The algorithm binding recorded by provisioning.
    pub fn algorithm(&self) -> &[u8] {
        &self.algorithm
    }

    /// The Key_ID recorded by provisioning.
    pub const fn key_id(&self) -> &[u8; 48] {
        &self.key_id
    }

    pub(crate) fn secret(&self) -> &CompositeRootSecret {
        &self.secret
    }
}

/// Zeroized HSS-L1 root secret bytes.
///
/// This type intentionally does not implement `Debug`, `Display` or `Clone`.
/// The wrapper validates only bounded size; interpretation and stateful
/// validation belong to the strict hardware or software backend selected by
/// policy.
#[allow(missing_debug_implementations)]
pub struct HssL1RootSecret(Zeroizing<Vec<u8>>);

impl HssL1RootSecret {
    /// Copies bounded HSS-L1 private-key bytes into zeroizing storage.
    pub fn from_slice(bytes: &[u8]) -> Result<Self, DomainError> {
        if bytes.len() < MIN_HSS_L1_SECRET_LEN || bytes.len() > MAX_HSS_L1_SECRET_LEN {
            return Err(DomainError::refused(RefusalReason::MalformedSecret));
        }
        let mut secret = Zeroizing::new(Vec::with_capacity(bytes.len()));
        secret.extend_from_slice(bytes);
        Ok(Self(secret))
    }

    /// Borrows the secret bytes for a backend boundary. Callers must not copy
    /// them into non-zeroizing storage.
    pub fn expose_secret(&self) -> &[u8] {
        self.0.as_slice()
    }
}

/// Typed root key material. Variants distinguish algorithms at compile time.
///
/// There is intentionally no caller-visible validity boolean and no cloning or
/// formatting implementation for secret material.
#[allow(missing_debug_implementations)]
pub enum TypedRootKey {
    /// Composite ML-DSA-87 + ECDSA P-384 secret material.
    Composite(CompositeRootSecret),
    /// One-level HSS/LMS stateful secret material.
    HssL1(HssL1RootSecret),
}

impl TypedRootKey {
    /// The key's public algorithm class.
    pub const fn key_type(&self) -> RootKeyType {
        match self {
            Self::Composite(_) => RootKeyType::Composite,
            Self::HssL1(_) => RootKeyType::HssL1,
        }
    }
}

/// Domain-separated signing purposes. Root-signing purposes and log-signing
/// purposes are distinct even though a [`VerifiedPackage`] can carry either.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum SignPurpose {
    /// Root signature over a log-key certificate digest.
    LogKeyCertificate,
    /// Root signature over an authority-era transition digest.
    AuthorityEraTransition,
    /// Root signature over a root-key revocation digest.
    RootRevocation,
    /// Root signature over a witness-configuration digest.
    WitnessConfiguration,
    /// Root signature over the purpose-separated release-manifest digest.
    ReleaseManifest,
    /// Log-key signature over a typed checkpoint statement.
    Checkpoint,
    /// Log-key signature over a typed land receipt.
    LandReceipt,
}

impl SignPurpose {
    /// Stable machine-readable identifier used inside boundary encodings.
    pub fn id(self) -> &'static [u8] {
        match self {
            Self::LogKeyCertificate => b"pqvcs-sign-purpose-log-key-cert-v1",
            Self::AuthorityEraTransition => b"pqvcs-sign-purpose-era-transition-v1",
            Self::RootRevocation => b"pqvcs-sign-purpose-root-revocation-v1",
            Self::WitnessConfiguration => b"pqvcs-sign-purpose-witness-config-v1",
            Self::ReleaseManifest => b"pqvcs-sign-purpose-release-manifest-v1",
            Self::Checkpoint => b"pqvcs-sign-purpose-checkpoint-v1",
            Self::LandReceipt => b"pqvcs-sign-purpose-land-receipt-v1",
        }
    }

    /// Whether this purpose may be dispatched to a root signer.
    pub const fn is_root_purpose(self) -> bool {
        matches!(
            self,
            Self::LogKeyCertificate
                | Self::AuthorityEraTransition
                | Self::RootRevocation
                | Self::WitnessConfiguration
                | Self::ReleaseManifest
        )
    }

    /// Whether this purpose belongs to a log signer.
    pub const fn is_log_purpose(self) -> bool {
        matches!(self, Self::Checkpoint | Self::LandReceipt)
    }
}

/// How many signatures remain.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Remaining {
    /// The scheme has no usage-count limit relevant to this interface.
    Unlimited,
    /// Exactly this many signatures remain.
    Count(u64),
    /// The backend cannot currently know the count; this is not permission to
    /// treat the key as unlimited.
    Unknown,
}

/// Inputs needed to construct a [`VerifiedPackage`].
///
/// Grouping these values keeps the request metadata explicit at adapter
/// boundaries and avoids positional argument mistakes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedPackageParts {
    /// Idempotency request ID.
    pub request_id: SignRequestId,
    /// Domain-separated purpose.
    pub purpose: SignPurpose,
    /// Digest that was signed.
    pub digest48: Digest48,
    /// Root-key type.
    pub key_type: RootKeyType,
    /// Signature bytes.
    pub signature: Vec<u8>,
    /// Public verification-key bytes needed with the signature.
    pub verification_key: Vec<u8>,
    /// Stateful one-time index for HSS-L1 signatures.
    pub one_time_index: Option<u64>,
    /// Backend-reported signatures remaining after this operation.
    pub remaining: Remaining,
}

/// A signature package accepted at the typed boundary.
///
/// Construction validates shape and internal request metadata. Cryptographic
/// verification is the producing adapter's obligation: the type name records
/// that the adapter must verify the backend signature before returning it.
/// This type does not attempt that proof generically because it covers both
/// composite and HSS keys; the narrow `strict_hss_l1` primitive is available
/// for raw strict-HSS byte verification.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedPackage {
    request_id: SignRequestId,
    purpose: SignPurpose,
    digest48: Digest48,
    key_type: RootKeyType,
    signature: Vec<u8>,
    verification_key: Vec<u8>,
    one_time_index: Option<u64>,
    remaining: Remaining,
}

impl VerifiedPackage {
    /// Constructs and shape-validates a package. HSS-L1 packages must carry a
    /// one-time index; composite packages must not.
    pub fn new(parts: VerifiedPackageParts) -> Result<Self, DomainError> {
        if parts.signature.is_empty()
            || parts.signature.len() > MAX_SIGNATURE_BYTES
            || parts.verification_key.is_empty()
            || parts.verification_key.len() > MAX_VERIFICATION_KEY_BYTES
        {
            return Err(DomainError::refused(RefusalReason::InvalidSignaturePackage));
        }
        let index_shape_valid = match parts.key_type {
            RootKeyType::Composite => parts.one_time_index.is_none(),
            RootKeyType::HssL1 => parts.one_time_index.is_some(),
        };
        if !index_shape_valid
            || (parts.purpose.is_log_purpose() && parts.key_type == RootKeyType::HssL1)
        {
            return Err(DomainError::refused(RefusalReason::InvalidSignaturePackage));
        }
        Ok(Self {
            request_id: parts.request_id,
            purpose: parts.purpose,
            digest48: parts.digest48,
            key_type: parts.key_type,
            signature: parts.signature,
            verification_key: parts.verification_key,
            one_time_index: parts.one_time_index,
            remaining: parts.remaining,
        })
    }

    /// Idempotency request ID.
    pub const fn request_id(&self) -> SignRequestId {
        self.request_id
    }

    /// Domain-separated purpose.
    pub const fn purpose(&self) -> SignPurpose {
        self.purpose
    }

    /// Digest that was signed.
    pub const fn digest48(&self) -> Digest48 {
        self.digest48
    }

    /// Root-key type.
    pub const fn key_type(&self) -> RootKeyType {
        self.key_type
    }

    /// Signature bytes.
    pub fn signature(&self) -> &[u8] {
        &self.signature
    }

    /// Public verification-key bytes needed with the signature.
    pub fn verification_key(&self) -> &[u8] {
        &self.verification_key
    }

    /// Stateful one-time index for HSS-L1 signatures.
    pub const fn one_time_index(&self) -> Option<u64> {
        self.one_time_index
    }

    /// Backend-reported signatures remaining after this operation.
    pub const fn remaining(&self) -> Remaining {
        self.remaining
    }

    /// Whether the package exactly matches the request metadata.
    pub fn matches_request(
        &self,
        request_id: SignRequestId,
        purpose: SignPurpose,
        digest48: Digest48,
    ) -> bool {
        self.request_id == request_id && self.purpose == purpose && self.digest48 == digest48
    }

    /// Deterministic boundary encoding used by simulations and adapter tests.
    pub fn canonical_bytes(&self) -> Result<Vec<u8>, DomainError> {
        let mut out = Vec::new();
        out.extend_from_slice(b"pqvcs-server-core/verified-package/v1");
        out.push(0);
        push_len_prefixed(&mut out, self.request_id.as_bytes())?;
        push_len_prefixed(&mut out, self.purpose().id())?;
        push_len_prefixed(&mut out, self.digest48.as_bytes())?;
        let key_type = match self.key_type {
            RootKeyType::Composite => b"composite".as_slice(),
            RootKeyType::HssL1 => b"hss-l1".as_slice(),
        };
        push_len_prefixed(&mut out, key_type)?;
        push_len_prefixed(&mut out, &self.signature)?;
        push_len_prefixed(&mut out, &self.verification_key)?;
        push_u64(&mut out, u64::from(self.one_time_index.is_some()));
        if let Some(index) = self.one_time_index {
            push_u64(&mut out, index);
        }
        let remaining = match self.remaining {
            Remaining::Unlimited => b"unlimited".as_slice(),
            Remaining::Count(_) => b"count".as_slice(),
            Remaining::Unknown => b"unknown".as_slice(),
        };
        push_len_prefixed(&mut out, remaining)?;
        if let Remaining::Count(count) = self.remaining {
            push_u64(&mut out, count);
        }
        Ok(out)
    }
}

/// The typed root-signer interface.
///
/// Implementations must preserve four behavioral rules:
///
/// 1. `(request_id, purpose, digest48)` is the idempotency key. Repeating it
///    returns the recorded outcome without backend dispatch.
/// 2. Reusing `request_id` with different purpose or digest bytes is refused
///    before dispatch.
/// 3. At most one operation per root is in flight. Taking `&mut self` is part
///    of that contract; implementations with interior concurrency must still
///    serialize dispatch.
/// 4. [`SignFailure::UnknownOutcome`] is never retried blindly. A new request
///    ID for the same purpose and digest after uncertainty is a policy denial
///    unless an external, explicit recovery procedure has established what
///    happened.
pub trait RootSignerV2 {
    /// The root-key type.
    fn key_type(&self) -> RootKeyType;

    /// Current best account of remaining signatures.
    fn remaining(&self) -> Remaining;

    /// Signs `digest48` for `purpose` under the idempotency rules above.
    fn sign(
        &mut self,
        request_id: SignRequestId,
        purpose: SignPurpose,
        digest48: Digest48,
    ) -> Result<VerifiedPackage, SignFailure>;
}

/// Canonical typed root-signer interface name.
///
/// `RootSignerV2` remains available as the wire-versioned name used by the
/// initial contract; both names denote exactly the same trait.
pub use self::RootSignerV2 as RootSigner;

/// Backend dispatch interface used by [`IdempotentRootSigner`].
///
/// The backend sees a request only after idempotency and policy checks. It
/// must not be invoked again merely because it reports [`SignFailure::UnknownOutcome`].
pub trait RootSignerBackend {
    /// The root-key type.
    fn key_type(&self) -> RootKeyType;

    /// Current best account of remaining signatures.
    fn remaining(&self) -> Remaining;

    /// Performs one backend signing dispatch.
    fn dispatch_sign(
        &mut self,
        request_id: SignRequestId,
        purpose: SignPurpose,
        digest48: Digest48,
    ) -> Result<VerifiedPackage, SignFailure>;
}

trait SignOperation: Copy + Ord {
    fn purpose(self) -> SignPurpose;
    fn digest48(self) -> Digest48;
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
struct RootSignOperation {
    purpose: SignPurpose,
    digest48: Digest48,
}

impl SignOperation for RootSignOperation {
    fn purpose(self) -> SignPurpose {
        self.purpose
    }

    fn digest48(self) -> Digest48 {
        self.digest48
    }
}

#[derive(Debug, Clone)]
struct RequestRecord<Op> {
    operation: Op,
    outcome: Result<VerifiedPackage, SignFailure>,
}

#[derive(Debug)]
struct IdempotentSignJournal<Op> {
    capacity: usize,
    requests: BTreeMap<SignRequestId, RequestRecord<Op>>,
    uncertain_operations: BTreeSet<Op>,
    in_flight: bool,
}

impl<Op> IdempotentSignJournal<Op> {
    fn new(capacity: usize) -> Result<Self, DomainError> {
        if capacity == 0 {
            return Err(DomainError::refused(RefusalReason::BoundExceeded));
        }
        Ok(Self {
            capacity,
            requests: BTreeMap::new(),
            uncertain_operations: BTreeSet::new(),
            in_flight: false,
        })
    }

    fn with_default_capacity() -> Self {
        Self {
            capacity: DEFAULT_SIGN_JOURNAL_CAPACITY,
            requests: BTreeMap::new(),
            uncertain_operations: BTreeSet::new(),
            in_flight: false,
        }
    }

    fn len(&self) -> usize {
        self.requests.len()
    }

    fn request_ids(&self) -> Vec<SignRequestId> {
        self.requests.keys().copied().collect()
    }
}

impl<Op: SignOperation> IdempotentSignJournal<Op> {
    fn entry(
        &self,
        request_id: SignRequestId,
    ) -> Option<(Op, Result<VerifiedPackage, SignFailure>)> {
        self.requests
            .get(&request_id)
            .map(|record| (record.operation, record.outcome.clone()))
    }

    fn retire_entry(&mut self, request_id: SignRequestId, operation: Op) -> bool {
        let matches = self
            .requests
            .get(&request_id)
            .is_some_and(|record| record.operation == operation);
        if matches {
            self.requests.remove(&request_id);
        }
        matches
    }

    fn execute<B>(
        &mut self,
        backend: &mut B,
        request_id: SignRequestId,
        operation: Op,
        key_type: impl FnOnce(&B) -> RootKeyType,
        dispatch: impl FnOnce(&mut B, SignRequestId) -> Result<VerifiedPackage, SignFailure>,
    ) -> Result<VerifiedPackage, SignFailure> {
        if let Some(record) = self.requests.get(&request_id) {
            if record.operation != operation {
                return Err(SignFailure::PolicyDenied(
                    RefusalReason::ConflictingRequestId,
                ));
            }
            return record.outcome.clone();
        }
        if self.uncertain_operations.contains(&operation) {
            return Err(SignFailure::PolicyDenied(
                RefusalReason::UnknownOutcomeRetry,
            ));
        }
        if self.in_flight {
            return Err(SignFailure::PolicyDenied(RefusalReason::InFlightConflict));
        }
        if self.requests.len() >= self.capacity {
            return Err(SignFailure::PolicyDenied(RefusalReason::BoundExceeded));
        }

        self.in_flight = true;
        let backend_result = dispatch(backend, request_id);
        self.in_flight = false;

        let outcome = match backend_result {
            Ok(package)
                if !package.matches_request(
                    request_id,
                    operation.purpose(),
                    operation.digest48(),
                ) || package.key_type() != key_type(backend) =>
            {
                Err(SignFailure::BackendError(BackendError::new(
                    BackendErrorKind::ProtocolViolation,
                )))
            }
            Ok(package) => Ok(package),
            Err(failure) => Err(failure),
        };
        if outcome == Err(SignFailure::UnknownOutcome) {
            self.uncertain_operations.insert(operation);
        }
        self.requests.insert(
            request_id,
            RequestRecord {
                operation,
                outcome: outcome.clone(),
            },
        );
        outcome
    }
}

/// Idempotency and uncertainty wrapper implementing [`RootSignerV2`] over one
/// backend. The journal is bounded and ordered with `BTreeMap`/`BTreeSet`.
#[derive(Debug)]
pub struct IdempotentRootSigner<B> {
    backend: B,
    journal: IdempotentSignJournal<RootSignOperation>,
}

impl<B> IdempotentRootSigner<B> {
    /// Wraps a backend with a bounded idempotency journal.
    pub fn new(backend: B, journal_capacity: usize) -> Result<Self, DomainError> {
        Ok(Self {
            backend,
            journal: IdempotentSignJournal::new(journal_capacity)?,
        })
    }

    /// Uses the default journal capacity.
    pub fn with_default_capacity(backend: B) -> Self {
        Self {
            backend,
            journal: IdempotentSignJournal::with_default_capacity(),
        }
    }

    /// Number of remembered request outcomes.
    pub fn journal_len(&self) -> usize {
        self.journal.len()
    }

    /// Borrows the backend.
    pub const fn backend(&self) -> &B {
        &self.backend
    }

    /// Mutably borrows the backend for adapter-specific configuration.
    pub fn backend_mut(&mut self) -> &mut B {
        &mut self.backend
    }

    pub(crate) fn journal_request_ids(&self) -> Vec<SignRequestId> {
        self.journal.request_ids()
    }

    pub(crate) fn journal_entry(
        &self,
        request_id: SignRequestId,
    ) -> Option<(SignPurpose, Digest48, Result<VerifiedPackage, SignFailure>)> {
        self.journal
            .entry(request_id)
            .map(|(operation, outcome)| (operation.purpose, operation.digest48, outcome))
    }

    pub(crate) fn retire_journal_entry(
        &mut self,
        request_id: SignRequestId,
        purpose: SignPurpose,
        digest48: Digest48,
    ) -> bool {
        self.journal
            .retire_entry(request_id, RootSignOperation { purpose, digest48 })
    }
}

impl<B: SeamAdapter> SeamAdapter for IdempotentRootSigner<B> {
    const ADAPTER_KIND: AdapterKind = B::ADAPTER_KIND;
}

impl<B: RootSignerBackend> RootSignerV2 for IdempotentRootSigner<B> {
    fn key_type(&self) -> RootKeyType {
        self.backend.key_type()
    }

    fn remaining(&self) -> Remaining {
        self.backend.remaining()
    }

    fn sign(
        &mut self,
        request_id: SignRequestId,
        purpose: SignPurpose,
        digest48: Digest48,
    ) -> Result<VerifiedPackage, SignFailure> {
        if !purpose.is_root_purpose() {
            return Err(SignFailure::PolicyDenied(
                RefusalReason::SignArbitraryPayload,
            ));
        }
        self.journal.execute(
            &mut self.backend,
            request_id,
            RootSignOperation { purpose, digest48 },
            RootSignerBackend::key_type,
            |backend, request_id| backend.dispatch_sign(request_id, purpose, digest48),
        )
    }
}

/// Typed checkpoint statement that a log signer may sign.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct CheckpointStatement {
    log_id: LogId,
    tree_size: u64,
    root_hash: Digest48,
    authority_era: AuthorityEra,
    time_interval_ms: Option<TimeIntervalMs>,
}

impl CheckpointStatement {
    /// Constructs a checkpoint statement from typed fields.
    pub const fn new(
        log_id: LogId,
        tree_size: u64,
        root_hash: Digest48,
        authority_era: AuthorityEra,
        time_interval_ms: Option<TimeIntervalMs>,
    ) -> Self {
        Self {
            log_id,
            tree_size,
            root_hash,
            authority_era,
            time_interval_ms,
        }
    }

    /// Concrete log ID.
    pub const fn log_id(&self) -> LogId {
        self.log_id
    }

    /// Merkle tree size.
    pub const fn tree_size(&self) -> u64 {
        self.tree_size
    }

    /// Root hash of that tree.
    pub const fn root_hash(&self) -> Digest48 {
        self.root_hash
    }

    /// Authority era.
    pub const fn authority_era(&self) -> AuthorityEra {
        self.authority_era
    }

    /// Signed time interval evidence, when present.
    pub const fn time_interval_ms(&self) -> Option<TimeIntervalMs> {
        self.time_interval_ms
    }

    /// Deterministic domain-separated bytes for adapter tests.
    pub fn canonical_bytes(&self) -> Result<Vec<u8>, DomainError> {
        let mut out = Vec::new();
        out.extend_from_slice(b"pqvcs-server-core/checkpoint/v1");
        out.push(0);
        push_len_prefixed(&mut out, self.log_id.as_bytes())?;
        push_u64(&mut out, self.tree_size);
        push_len_prefixed(&mut out, self.root_hash.as_bytes())?;
        push_u64(&mut out, self.authority_era.get());
        push_u64(&mut out, u64::from(self.time_interval_ms.is_some()));
        if let Some(interval) = self.time_interval_ms {
            push_u64(&mut out, interval.start_ms());
            push_u64(&mut out, interval.end_ms());
        }
        Ok(out)
    }
}

/// Typed land receipt that a log signer may sign.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct LandReceipt {
    repo_log_id: RepoLogId,
    log_id: LogId,
    entry_index: u64,
    entry_id: Digest48,
    envelope_hash: Digest48,
    authority_era: AuthorityEra,
}

impl LandReceipt {
    /// Constructs a typed land receipt.
    pub const fn new(
        repo_log_id: RepoLogId,
        log_id: LogId,
        entry_index: u64,
        entry_id: Digest48,
        envelope_hash: Digest48,
        authority_era: AuthorityEra,
    ) -> Self {
        Self {
            repo_log_id,
            log_id,
            entry_index,
            entry_id,
            envelope_hash,
            authority_era,
        }
    }

    /// Repository-log identifier.
    pub const fn repo_log_id(&self) -> RepoLogId {
        self.repo_log_id
    }

    /// Concrete log-instance identifier.
    pub const fn log_id(&self) -> LogId {
        self.log_id
    }

    /// Entry index being landed.
    pub const fn entry_index(&self) -> u64 {
        self.entry_index
    }

    /// Entry identifier.
    pub const fn entry_id(&self) -> Digest48 {
        self.entry_id
    }

    /// Envelope hash binding the landed entry into the log chain.
    pub const fn envelope_hash(&self) -> Digest48 {
        self.envelope_hash
    }

    /// Authority era.
    pub const fn authority_era(&self) -> AuthorityEra {
        self.authority_era
    }

    /// Deterministic domain-separated bytes for adapter tests.
    pub fn canonical_bytes(&self) -> Result<Vec<u8>, DomainError> {
        canonical_bytes(
            b"pqvcs-server-core/land-receipt/v1",
            &[
                self.repo_log_id.as_bytes(),
                self.log_id.as_bytes(),
                &self.entry_index.to_be_bytes(),
                self.entry_id.as_bytes(),
                self.envelope_hash.as_bytes(),
                &self.authority_era.get().to_be_bytes(),
            ],
        )
    }
}

/// The log-key signing interface. There is deliberately no method accepting
/// caller-selected arbitrary bytes.
pub trait LogSigner {
    /// Signs one typed checkpoint statement idempotently.
    fn sign_checkpoint(
        &mut self,
        request_id: SignRequestId,
        checkpoint: CheckpointStatement,
    ) -> Result<VerifiedPackage, SignFailure>;

    /// Signs one typed land receipt idempotently.
    fn sign_land_receipt(
        &mut self,
        request_id: SignRequestId,
        receipt: LandReceipt,
    ) -> Result<VerifiedPackage, SignFailure>;
}

/// Backend dispatch interface used by [`IdempotentLogSigner`].
pub trait LogSignerBackend {
    /// Dispatches one checkpoint signature.
    fn dispatch_checkpoint(
        &mut self,
        request_id: SignRequestId,
        checkpoint: CheckpointStatement,
    ) -> Result<VerifiedPackage, SignFailure>;

    /// Dispatches one land-receipt signature.
    fn dispatch_land_receipt(
        &mut self,
        request_id: SignRequestId,
        receipt: LandReceipt,
    ) -> Result<VerifiedPackage, SignFailure>;

    /// Current best account of remaining signatures.
    fn remaining(&self) -> Remaining;

    /// Key type used in packages produced by this backend.
    fn key_type(&self) -> RootKeyType;
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum LogSignOperation {
    Checkpoint(CheckpointStatement),
    LandReceipt(LandReceipt),
}

impl SignOperation for LogSignOperation {
    fn purpose(self) -> SignPurpose {
        match self {
            Self::Checkpoint(_) => SignPurpose::Checkpoint,
            Self::LandReceipt(_) => SignPurpose::LandReceipt,
        }
    }

    fn digest48(self) -> Digest48 {
        match self {
            Self::Checkpoint(checkpoint) => checkpoint.root_hash(),
            Self::LandReceipt(receipt) => receipt.envelope_hash(),
        }
    }
}

/// Idempotency and uncertainty wrapper implementing [`LogSigner`].
#[derive(Debug)]
pub struct IdempotentLogSigner<B> {
    backend: B,
    journal: IdempotentSignJournal<LogSignOperation>,
}

impl<B: LogSignerBackend> IdempotentLogSigner<B> {
    /// Wraps a backend with a bounded idempotency journal.
    pub fn new(backend: B, journal_capacity: usize) -> Result<Self, DomainError> {
        Ok(Self {
            backend,
            journal: IdempotentSignJournal::new(journal_capacity)?,
        })
    }

    /// Uses the default journal capacity.
    pub fn with_default_capacity(backend: B) -> Self {
        Self {
            backend,
            journal: IdempotentSignJournal::with_default_capacity(),
        }
    }

    /// Number of remembered request outcomes.
    pub fn journal_len(&self) -> usize {
        self.journal.len()
    }

    /// Borrows the backend.
    pub const fn backend(&self) -> &B {
        &self.backend
    }

    /// Mutably borrows the backend.
    pub fn backend_mut(&mut self) -> &mut B {
        &mut self.backend
    }

    fn sign_operation(
        &mut self,
        request_id: SignRequestId,
        operation: LogSignOperation,
        dispatch: impl FnOnce(&mut B, SignRequestId) -> Result<VerifiedPackage, SignFailure>,
    ) -> Result<VerifiedPackage, SignFailure> {
        self.journal.execute(
            &mut self.backend,
            request_id,
            operation,
            LogSignerBackend::key_type,
            dispatch,
        )
    }
}

impl<B: SeamAdapter> SeamAdapter for IdempotentLogSigner<B> {
    const ADAPTER_KIND: AdapterKind = B::ADAPTER_KIND;
}

impl<B: LogSignerBackend> LogSigner for IdempotentLogSigner<B> {
    fn sign_checkpoint(
        &mut self,
        request_id: SignRequestId,
        checkpoint: CheckpointStatement,
    ) -> Result<VerifiedPackage, SignFailure> {
        self.sign_operation(
            request_id,
            LogSignOperation::Checkpoint(checkpoint),
            |backend, request_id| backend.dispatch_checkpoint(request_id, checkpoint),
        )
    }

    fn sign_land_receipt(
        &mut self,
        request_id: SignRequestId,
        receipt: LandReceipt,
    ) -> Result<VerifiedPackage, SignFailure> {
        self.sign_operation(
            request_id,
            LogSignOperation::LandReceipt(receipt),
            |backend, request_id| backend.dispatch_land_receipt(request_id, receipt),
        )
    }
}

#[cfg(test)]
mod tests {
    use std::collections::VecDeque;

    use super::*;

    fn req(id: u8) -> SignRequestId {
        SignRequestId::from_array([id; SignRequestId::LEN])
    }

    fn digest(byte: u8) -> Digest48 {
        Digest48::from_array([byte; Digest48::LEN])
    }

    fn checkpoint(root_byte: u8, tree_size: u64) -> CheckpointStatement {
        CheckpointStatement::new(
            LogId::from_array([1u8; LogId::LEN]),
            tree_size,
            digest(root_byte),
            AuthorityEra::GENESIS,
            None,
        )
    }

    fn land_receipt(env_byte: u8, entry_index: u64) -> LandReceipt {
        LandReceipt::new(
            RepoLogId::from_array([2u8; RepoLogId::LEN]),
            LogId::from_array([1u8; LogId::LEN]),
            entry_index,
            digest(0xaa),
            digest(env_byte),
            AuthorityEra::GENESIS,
        )
    }

    fn package(
        request_id: SignRequestId,
        purpose: SignPurpose,
        digest48: Digest48,
        key_type: RootKeyType,
    ) -> VerifiedPackage {
        let one_time_index = match key_type {
            RootKeyType::Composite => None,
            RootKeyType::HssL1 => Some(7),
        };
        VerifiedPackage::new(VerifiedPackageParts {
            request_id,
            purpose,
            digest48,
            key_type,
            signature: vec![0x11; 32],
            verification_key: vec![0x22; 32],
            one_time_index,
            remaining: Remaining::Unlimited,
        })
        .expect("valid test package")
    }

    #[derive(Debug)]
    struct MockRootBackend {
        key_type: RootKeyType,
        dispatches: usize,
        scripted: VecDeque<Result<VerifiedPackage, SignFailure>>,
    }

    impl MockRootBackend {
        fn new(key_type: RootKeyType) -> Self {
            Self {
                key_type,
                dispatches: 0,
                scripted: VecDeque::new(),
            }
        }

        fn push_outcome(&mut self, outcome: Result<VerifiedPackage, SignFailure>) {
            self.scripted.push_back(outcome);
        }
    }

    impl RootSignerBackend for MockRootBackend {
        fn key_type(&self) -> RootKeyType {
            self.key_type
        }

        fn remaining(&self) -> Remaining {
            Remaining::Unlimited
        }

        fn dispatch_sign(
            &mut self,
            request_id: SignRequestId,
            purpose: SignPurpose,
            digest48: Digest48,
        ) -> Result<VerifiedPackage, SignFailure> {
            self.dispatches += 1;
            self.scripted
                .pop_front()
                .unwrap_or_else(|| Ok(package(request_id, purpose, digest48, self.key_type)))
        }
    }

    #[derive(Debug)]
    struct MockLogBackend {
        key_type: RootKeyType,
        dispatches: usize,
        scripted: VecDeque<Result<VerifiedPackage, SignFailure>>,
    }

    impl MockLogBackend {
        fn new(key_type: RootKeyType) -> Self {
            Self {
                key_type,
                dispatches: 0,
                scripted: VecDeque::new(),
            }
        }

        fn push_outcome(&mut self, outcome: Result<VerifiedPackage, SignFailure>) {
            self.scripted.push_back(outcome);
        }
    }

    impl LogSignerBackend for MockLogBackend {
        fn dispatch_checkpoint(
            &mut self,
            request_id: SignRequestId,
            checkpoint: CheckpointStatement,
        ) -> Result<VerifiedPackage, SignFailure> {
            self.dispatches += 1;
            self.scripted.pop_front().unwrap_or_else(|| {
                Ok(package(
                    request_id,
                    SignPurpose::Checkpoint,
                    checkpoint.root_hash(),
                    self.key_type,
                ))
            })
        }

        fn dispatch_land_receipt(
            &mut self,
            request_id: SignRequestId,
            receipt: LandReceipt,
        ) -> Result<VerifiedPackage, SignFailure> {
            self.dispatches += 1;
            self.scripted.pop_front().unwrap_or_else(|| {
                Ok(package(
                    request_id,
                    SignPurpose::LandReceipt,
                    receipt.envelope_hash(),
                    self.key_type,
                ))
            })
        }

        fn remaining(&self) -> Remaining {
            Remaining::Unlimited
        }

        fn key_type(&self) -> RootKeyType {
            self.key_type
        }
    }

    #[test]
    fn zero_capacity_is_refused_for_both_signers() {
        let root_err = IdempotentRootSigner::new(MockRootBackend::new(RootKeyType::Composite), 0)
            .expect_err("zero capacity must be refused");
        assert_eq!(root_err, DomainError::refused(RefusalReason::BoundExceeded));

        let log_err = IdempotentLogSigner::new(MockLogBackend::new(RootKeyType::Composite), 0)
            .expect_err("zero capacity must be refused");
        assert_eq!(log_err, DomainError::refused(RefusalReason::BoundExceeded));
    }

    #[test]
    fn root_signer_replays_and_rejects_conflicting_request_id() {
        let mut signer = IdempotentRootSigner::with_default_capacity(MockRootBackend::new(
            RootKeyType::Composite,
        ));
        let first = signer
            .sign(req(1), SignPurpose::LogKeyCertificate, digest(0x10))
            .expect("first sign succeeds");
        let replay = signer
            .sign(req(1), SignPurpose::LogKeyCertificate, digest(0x10))
            .expect("replay succeeds");
        assert_eq!(first, replay);
        assert_eq!(signer.backend().dispatches, 1);
        assert_eq!(signer.journal_len(), 1);

        let conflict_digest = signer.sign(req(1), SignPurpose::LogKeyCertificate, digest(0x11));
        assert_eq!(
            conflict_digest,
            Err(SignFailure::PolicyDenied(
                RefusalReason::ConflictingRequestId
            ))
        );
        let conflict_purpose = signer.sign(req(1), SignPurpose::ReleaseManifest, digest(0x10));
        assert_eq!(
            conflict_purpose,
            Err(SignFailure::PolicyDenied(
                RefusalReason::ConflictingRequestId
            ))
        );
        assert_eq!(signer.backend().dispatches, 1);
    }

    #[test]
    fn root_signer_enforces_purpose_policy_before_journal_checks() {
        let mut signer = IdempotentRootSigner::new(MockRootBackend::new(RootKeyType::Composite), 1)
            .expect("capacity 1");
        signer
            .sign(req(1), SignPurpose::LogKeyCertificate, digest(0x10))
            .expect("fills journal");

        // Even with a conflicting request ID and full journal, non-root purpose fails first.
        let err = signer.sign(req(1), SignPurpose::Checkpoint, digest(0x99));
        assert_eq!(
            err,
            Err(SignFailure::PolicyDenied(
                RefusalReason::SignArbitraryPayload
            ))
        );
        assert_eq!(signer.backend().dispatches, 1);
    }

    #[test]
    fn log_signer_replays_and_rejects_conflicting_request_id() {
        let mut signer =
            IdempotentLogSigner::with_default_capacity(MockLogBackend::new(RootKeyType::Composite));
        let cp = checkpoint(0x20, 1);
        let first = signer
            .sign_checkpoint(req(1), cp)
            .expect("checkpoint succeeds");
        let replay = signer
            .sign_checkpoint(req(1), cp)
            .expect("checkpoint replay succeeds");
        assert_eq!(first, replay);
        assert_eq!(signer.backend().dispatches, 1);
        assert_eq!(signer.journal_len(), 1);

        // Same request ID with different checkpoint statement or land receipt is rejected.
        assert_eq!(
            signer.sign_checkpoint(req(1), checkpoint(0x21, 1)),
            Err(SignFailure::PolicyDenied(
                RefusalReason::ConflictingRequestId
            ))
        );
        assert_eq!(
            signer.sign_land_receipt(req(1), land_receipt(0x20, 0)),
            Err(SignFailure::PolicyDenied(
                RefusalReason::ConflictingRequestId
            ))
        );
        assert_eq!(signer.backend().dispatches, 1);
    }

    #[test]
    fn unknown_outcome_latches_and_refuses_new_request_id_for_both_signers() {
        let mut root_backend = MockRootBackend::new(RootKeyType::HssL1);
        root_backend.push_outcome(Err(SignFailure::UnknownOutcome));
        let mut root_signer = IdempotentRootSigner::with_default_capacity(root_backend);

        assert_eq!(
            root_signer.sign(req(1), SignPurpose::RootRevocation, digest(0x30)),
            Err(SignFailure::UnknownOutcome)
        );
        // Replaying the same request ID returns the recorded UnknownOutcome.
        assert_eq!(
            root_signer.sign(req(1), SignPurpose::RootRevocation, digest(0x30)),
            Err(SignFailure::UnknownOutcome)
        );
        // A new request ID for the same operation is refused without dispatch.
        assert_eq!(
            root_signer.sign(req(2), SignPurpose::RootRevocation, digest(0x30)),
            Err(SignFailure::PolicyDenied(
                RefusalReason::UnknownOutcomeRetry
            ))
        );
        assert_eq!(root_signer.backend().dispatches, 1);

        let mut log_backend = MockLogBackend::new(RootKeyType::Composite);
        log_backend.push_outcome(Err(SignFailure::UnknownOutcome));
        let mut log_signer = IdempotentLogSigner::with_default_capacity(log_backend);
        let receipt = land_receipt(0x40, 5);

        assert_eq!(
            log_signer.sign_land_receipt(req(1), receipt),
            Err(SignFailure::UnknownOutcome)
        );
        assert_eq!(
            log_signer.sign_land_receipt(req(1), receipt),
            Err(SignFailure::UnknownOutcome)
        );
        assert_eq!(
            log_signer.sign_land_receipt(req(2), receipt),
            Err(SignFailure::PolicyDenied(
                RefusalReason::UnknownOutcomeRetry
            ))
        );
        assert_eq!(log_signer.backend().dispatches, 1);
    }

    #[test]
    fn bound_exceeded_refuses_new_requests_but_allows_replay() {
        let mut root_signer =
            IdempotentRootSigner::new(MockRootBackend::new(RootKeyType::Composite), 1)
                .expect("capacity 1");
        let first = root_signer
            .sign(req(1), SignPurpose::LogKeyCertificate, digest(0x50))
            .expect("first entry fits");
        assert_eq!(
            root_signer.sign(req(2), SignPurpose::LogKeyCertificate, digest(0x51)),
            Err(SignFailure::PolicyDenied(RefusalReason::BoundExceeded))
        );
        assert_eq!(
            root_signer.sign(req(1), SignPurpose::LogKeyCertificate, digest(0x50)),
            Ok(first)
        );
        assert_eq!(root_signer.backend().dispatches, 1);

        let mut log_signer =
            IdempotentLogSigner::new(MockLogBackend::new(RootKeyType::Composite), 1)
                .expect("capacity 1");
        let cp1 = checkpoint(0x50, 1);
        let first_cp = log_signer
            .sign_checkpoint(req(1), cp1)
            .expect("first entry fits");
        assert_eq!(
            log_signer.sign_checkpoint(req(2), checkpoint(0x51, 2)),
            Err(SignFailure::PolicyDenied(RefusalReason::BoundExceeded))
        );
        assert_eq!(log_signer.sign_checkpoint(req(1), cp1), Ok(first_cp));
        assert_eq!(log_signer.backend().dispatches, 1);
    }

    #[test]
    fn protocol_violation_on_mismatched_bindings_is_recorded() {
        let protocol_violation = Err(SignFailure::BackendError(BackendError::new(
            BackendErrorKind::ProtocolViolation,
        )));

        // Mismatched request_id, purpose, digest48, and key_type on IdempotentRootSigner.
        let mut root_backend = MockRootBackend::new(RootKeyType::Composite);
        root_backend.push_outcome(Ok(package(
            req(99),
            SignPurpose::LogKeyCertificate,
            digest(0x60),
            RootKeyType::Composite,
        )));
        root_backend.push_outcome(Ok(package(
            req(2),
            SignPurpose::ReleaseManifest,
            digest(0x61),
            RootKeyType::Composite,
        )));
        root_backend.push_outcome(Ok(package(
            req(3),
            SignPurpose::LogKeyCertificate,
            digest(0xff),
            RootKeyType::Composite,
        )));
        root_backend.push_outcome(Ok(package(
            req(4),
            SignPurpose::LogKeyCertificate,
            digest(0x63),
            RootKeyType::HssL1,
        )));
        let mut root_signer = IdempotentRootSigner::with_default_capacity(root_backend);

        assert_eq!(
            root_signer.sign(req(1), SignPurpose::LogKeyCertificate, digest(0x60)),
            protocol_violation
        );
        assert_eq!(
            root_signer.sign(req(2), SignPurpose::LogKeyCertificate, digest(0x61)),
            protocol_violation
        );
        assert_eq!(
            root_signer.sign(req(3), SignPurpose::LogKeyCertificate, digest(0x62)),
            protocol_violation
        );
        assert_eq!(
            root_signer.sign(req(4), SignPurpose::LogKeyCertificate, digest(0x63)),
            protocol_violation
        );
        assert_eq!(root_signer.backend().dispatches, 4);
        // Replay returns the recorded ProtocolViolation without re-dispatching.
        assert_eq!(
            root_signer.sign(req(4), SignPurpose::LogKeyCertificate, digest(0x63)),
            protocol_violation
        );
        assert_eq!(root_signer.backend().dispatches, 4);

        // Mismatched purpose on IdempotentLogSigner (backend returned LandReceipt for Checkpoint).
        let mut log_backend = MockLogBackend::new(RootKeyType::Composite);
        let cp = checkpoint(0x70, 3);
        log_backend.push_outcome(Ok(package(
            req(1),
            SignPurpose::LandReceipt,
            cp.root_hash(),
            RootKeyType::Composite,
        )));
        let mut log_signer = IdempotentLogSigner::with_default_capacity(log_backend);
        assert_eq!(log_signer.sign_checkpoint(req(1), cp), protocol_violation);
        assert_eq!(log_signer.sign_checkpoint(req(1), cp), protocol_violation);
        assert_eq!(log_signer.backend().dispatches, 1);
    }

    #[test]
    fn retire_entry_removes_only_matching_requests_and_preserves_uncertain_operations() {
        let mut backend = MockRootBackend::new(RootKeyType::Composite);
        backend.push_outcome(Err(SignFailure::UnknownOutcome));
        let mut signer = IdempotentRootSigner::new(backend, 2).expect("capacity 2");

        // Entry 1: UnknownOutcome latches the operation.
        assert_eq!(
            signer.sign(req(1), SignPurpose::RootRevocation, digest(0x80)),
            Err(SignFailure::UnknownOutcome)
        );
        // Entry 2: normal success.
        let ok_pkg = signer
            .sign(req(2), SignPurpose::LogKeyCertificate, digest(0x81))
            .expect("second sign succeeds");
        assert_eq!(signer.journal_request_ids(), vec![req(1), req(2)]);
        assert_eq!(
            signer.journal_entry(req(2)),
            Some((SignPurpose::LogKeyCertificate, digest(0x81), Ok(ok_pkg)))
        );

        // Mismatched purpose or digest does not retire the entry.
        assert!(!signer.retire_journal_entry(req(2), SignPurpose::ReleaseManifest, digest(0x81)));
        assert!(!signer.retire_journal_entry(req(2), SignPurpose::LogKeyCertificate, digest(0x82)));
        assert!(!signer.retire_journal_entry(req(9), SignPurpose::LogKeyCertificate, digest(0x81)));
        assert_eq!(signer.journal_len(), 2);

        // Retiring matching entry 2 frees capacity.
        assert!(signer.retire_journal_entry(req(2), SignPurpose::LogKeyCertificate, digest(0x81)));
        assert_eq!(signer.journal_len(), 1);
        assert!(signer.journal_entry(req(2)).is_none());

        // Even if entry 1 is retired from `requests`, `uncertain_operations` remains latched.
        assert!(signer.retire_journal_entry(req(1), SignPurpose::RootRevocation, digest(0x80)));
        assert_eq!(signer.journal_len(), 0);
        assert_eq!(
            signer.sign(req(3), SignPurpose::RootRevocation, digest(0x80)),
            Err(SignFailure::PolicyDenied(
                RefusalReason::UnknownOutcomeRetry
            ))
        );
        assert_eq!(signer.backend().dispatches, 2);
    }

    #[test]
    fn in_flight_conflict_precedes_bound_exceeded() {
        let mut journal = IdempotentSignJournal::<RootSignOperation>::new(1).expect("capacity 1");
        let mut backend = MockRootBackend::new(RootKeyType::Composite);
        let op1 = RootSignOperation {
            purpose: SignPurpose::LogKeyCertificate,
            digest48: digest(0x90),
        };
        let op2 = RootSignOperation {
            purpose: SignPurpose::LogKeyCertificate,
            digest48: digest(0x91),
        };

        journal
            .execute(
                &mut backend,
                req(1),
                op1,
                RootSignerBackend::key_type,
                |b, id| b.dispatch_sign(id, op1.purpose, op1.digest48),
            )
            .expect("fills journal");

        journal.in_flight = true;
        let err = journal.execute(
            &mut backend,
            req(2),
            op2,
            RootSignerBackend::key_type,
            |b, id| b.dispatch_sign(id, op2.purpose, op2.digest48),
        );
        assert_eq!(
            err,
            Err(SignFailure::PolicyDenied(RefusalReason::InFlightConflict))
        );
        assert_eq!(backend.dispatches, 1);
    }
}
