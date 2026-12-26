//! Composite and strict signatures (Requirement 6), following RFC 10073
//! sections 3.2 and 3.3 for the composite algorithm.
//!
//! ```text
//! PREFIX = "CompositeAlgorithmSignatures2025"          (32 ASCII bytes)
//! LABEL  = "COMPSIG-MLDSA87-ECDSA-P384-SHA512"
//! M'     = PREFIX || LABEL || 0x00 || SHA-512(payload)  (empty application context)
//! mldsa  = ML-DSA-87.Sign(sk, M', ctx = LABEL)          RFC algorithm
//!        | ML-DSA-87.Sign(sk, M', ctx = empty)          interim algorithm
//! ecdsa  = ECDSA-P384-SHA384.Sign(sk, M')               DER
//! sig    = mldsa (4,627 bytes) || ecdsa (DER, at most 104 bytes)
//! ```
//!
//! Strict signatures are `ML-DSA-87.Sign(sk, payload, ctx = empty)`.
//!
//! Verification fails closed: a composite signature passes only if both halves
//! verify over the same `M'`. Errors name the failing half for debugging only.
//!
//! **Strict DER (Requirement 6.9).** AWS-LC's `ECDSA_P384_SHA384_ASN1`
//! verifier rejects every non-DER encoding (long-form lengths, extra or
//! missing leading zeros, trailing bytes), so no re-encoding is needed here.
//! `tests/integration/backend_malleability.rs` checks this directly against AWS-LC and fails if an
//! upgrade relaxes it. High-S values are accepted on purpose (design.md,
//! "Signature-bytes rule"): the RFC 10073 vectors themselves are high-S.

use std::fmt;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::OnceLock;

use aws_lc_rs::digest;
use aws_lc_rs::rand::SystemRandom;
use aws_lc_rs::signature::{ParsedPublicKey, UnparsedPublicKey, ECDSA_P384_SHA384_ASN1};

#[cfg(not(feature = "mldsa-context"))]
use aws_lc_rs::signature::ML_DSA_87;

use super::backend::{backend_of, default_backend, MlDsaBackend, MLDSA87_SIGNATURE_LEN};
use super::keys::{KeyId, KeyPair, PublicKey, SigAlgorithm};
#[cfg(feature = "mldsa-context")]
use super::mldsa_ctx::{MlDsa87PublicKey, MlDsa87VerifyCtx};
use crate::error::{PrimitiveError, SigError};
use crate::hash::HashAlgorithm;

/// RFC 10073 section 3.2 prefix.
pub const COMPOSITE_PREFIX: &[u8; 32] = b"CompositeAlgorithmSignatures2025";
/// RFC 10073 label for `id-MLDSA87-ECDSA-P384-SHA512`, also the ML-DSA context.
pub const COMPOSITE_LABEL: &[u8] = b"COMPSIG-MLDSA87-ECDSA-P384-SHA512";
/// Largest DER ECDSA P-384 signature: `30 66 02 31 <49> 02 31 <49>`.
pub const MAX_ECDSA_P384_DER_LEN: usize = 104;

/// A signature and the algorithm it was made under.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Signature {
    alg: SigAlgorithm,
    bytes: Vec<u8>,
}

impl Signature {
    /// A signature read from storage or the network. Not checked until verified.
    pub fn new(alg: SigAlgorithm, bytes: Vec<u8>) -> Self {
        Self { alg, bytes }
    }

    /// The algorithm the signature claims.
    pub fn alg(&self) -> SigAlgorithm {
        self.alg
    }

    /// The allocated capacity of the signature byte buffer (debug/test inspection only).
    #[cfg(debug_assertions)]
    #[doc(hidden)]
    pub fn bytes_capacity(&self) -> usize {
        self.bytes.capacity()
    }

    /// The signature bytes.
    pub fn bytes(&self) -> &[u8] {
        &self.bytes
    }
}

/// The RFC 10073 composite message `M'` for `payload`, with an empty application context.
pub fn composite_message(payload: &[u8]) -> Vec<u8> {
    let hash = digest::digest(&digest::SHA512, payload);
    let mut m = Vec::with_capacity(
        COMPOSITE_PREFIX
            .len()
            .saturating_add(COMPOSITE_LABEL.len())
            .saturating_add(1)
            .saturating_add(hash.as_ref().len()),
    );
    m.extend_from_slice(COMPOSITE_PREFIX);
    m.extend_from_slice(COMPOSITE_LABEL);
    m.push(0); // length of the empty application context
    m.extend_from_slice(hash.as_ref());
    m
}

/// The ML-DSA context string for a composite algorithm: the label for the
/// RFC algorithm, empty for the interim one.
fn mldsa_context(alg: SigAlgorithm) -> &'static [u8] {
    match alg {
        SigAlgorithm::CompositeMlDsa87EcdsaP384 => COMPOSITE_LABEL,
        SigAlgorithm::InterimMlDsa87EcdsaP384 | SigAlgorithm::MlDsa87 => b"",
    }
}

impl KeyPair {
    /// Signs `payload` under the algorithm this key is bound to.
    pub fn sign(&self, payload: &[u8]) -> Result<Signature, PrimitiveError> {
        self.sign_as(self.alg(), payload)
    }

    /// Signs `payload` under `alg`, which must be the algorithm this key is
    /// bound to; otherwise [`SigError::AlgorithmMismatch`] (Requirement 5.8).
    pub fn sign_as(&self, alg: SigAlgorithm, payload: &[u8]) -> Result<Signature, PrimitiveError> {
        self.check_algorithm(alg)?;
        let mldsa_sk = self.mldsa_private();
        let backend = backend_of(mldsa_sk);
        let bytes = if alg.is_composite() {
            let ecdsa_sk = self.ecdsa_private().ok_or(PrimitiveError::InvalidParams(
                "composite key has no ECDSA half",
            ))?;
            let m = composite_message(payload);
            let mut sig =
                Vec::with_capacity(MLDSA87_SIGNATURE_LEN.saturating_add(MAX_ECDSA_P384_DER_LEN));
            sig.resize(MLDSA87_SIGNATURE_LEN, 0);
            // A backend without context support refuses the RFC label, so an
            // interim signature is never produced under the RFC ID (Requirement 6.6).
            backend.sign_into(mldsa_sk, &m, mldsa_context(alg), &mut sig)?;
            let ecdsa = ecdsa_sk
                .key()
                .sign(&SystemRandom::new(), &m)
                .map_err(|_| PrimitiveError::InvalidParams("ECDSA P-384 signing failed"))?;
            sig.extend_from_slice(ecdsa.as_ref());
            sig
        } else {
            backend.sign(mldsa_sk, payload, b"")?
        };
        Ok(Signature { alg, bytes })
    }
}

/// Verifies `sig` over `payload` with `pk`, using this build's ML-DSA backend.
///
/// - [`SigError::AlgorithmMismatch`] if the signature's algorithm is not the
///   one the key is bound to.
/// - [`SigError::Malformed`] if the signature can't be split into a 4,627-byte
///   ML-DSA-87 half and a 1 to 104-byte DER ECDSA half (composite), or is not
///   4,627 bytes (strict).
/// - [`SigError::MlDsaFailed`], [`SigError::EcdsaFailed`] or
///   [`SigError::StrictFailed`] if a check fails.
pub fn verify_signature(pk: &PublicKey, payload: &[u8], sig: &Signature) -> Result<(), SigError> {
    verify_with(default_backend(), pk, payload, sig)
}

/// [`verify_signature`] with an explicit ML-DSA backend.
pub fn verify_with(
    backend: &dyn MlDsaBackend,
    pk: &PublicKey,
    payload: &[u8],
    sig: &Signature,
) -> Result<(), SigError> {
    verify_with_bytes(backend, pk, payload, sig.alg, &sig.bytes)
}

/// [`verify_signature`] over borrowed signature bytes with an explicit backend.
#[doc(hidden)]
pub fn verify_with_bytes(
    backend: &dyn MlDsaBackend,
    pk: &PublicKey,
    payload: &[u8],
    alg: SigAlgorithm,
    sig_bytes: &[u8],
) -> Result<(), SigError> {
    if alg != pk.alg() {
        return Err(SigError::AlgorithmMismatch);
    }
    if alg.is_composite() {
        let ecdsa_pk = pk.ecdsa().ok_or(SigError::Malformed)?;
        let (mldsa_sig, ecdsa_sig) = sig_bytes
            .split_at_checked(MLDSA87_SIGNATURE_LEN)
            .ok_or(SigError::Malformed)?;
        if ecdsa_sig.is_empty() || ecdsa_sig.len() > MAX_ECDSA_P384_DER_LEN {
            return Err(SigError::Malformed);
        }
        let m = composite_message(payload);
        backend.verify(pk.mldsa(), &m, mldsa_sig, mldsa_context(alg))?;
        UnparsedPublicKey::new(&ECDSA_P384_SHA384_ASN1, ecdsa_pk)
            .verify(&m, ecdsa_sig)
            .map_err(|_| SigError::EcdsaFailed)
    } else {
        match backend.verify(pk.mldsa(), payload, sig_bytes, b"") {
            Ok(()) => Ok(()),
            Err(SigError::MlDsaFailed) => Err(SigError::StrictFailed),
            Err(e) => Err(e),
        }
    }
}

/// Minimum number of queued signatures before spawning scoped worker threads.
const PARALLEL_THRESHOLD: usize = 4;

/// Per-worker reusable verification scratch state.
///
/// Under `mldsa-context`, holds one `EVP_MD_CTX` reused across all ML-DSA-87
/// verifications on a worker thread.
pub struct VerifyScratch {
    #[cfg(feature = "mldsa-context")]
    mldsa_ctx: MlDsa87VerifyCtx,
}

impl fmt::Debug for VerifyScratch {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("VerifyScratch").finish_non_exhaustive()
    }
}

impl VerifyScratch {
    /// Allocates reusable verification scratch state for one thread.
    pub fn new() -> Result<Self, SigError> {
        #[cfg(feature = "mldsa-context")]
        {
            Ok(Self {
                mldsa_ctx: MlDsa87VerifyCtx::new()?,
            })
        }
        #[cfg(not(feature = "mldsa-context"))]
        {
            Ok(Self {})
        }
    }
}

/// Parsed ML-DSA-87 public key handle, backend-specific.
enum ParsedMlDsaKey {
    #[cfg(feature = "mldsa-context")]
    Context(Option<MlDsa87PublicKey>),
    #[cfg(not(feature = "mldsa-context"))]
    AwsLcRs(Option<ParsedPublicKey>),
}

/// A public key with precomputed Key_IDs and parsed cryptographic verification
/// handles (`Send + Sync`), avoiding per-entry SHA-384 hashing and FFI key
/// parsing during offline verification.
pub struct ParsedVerifyKey {
    alg: SigAlgorithm,
    key_id: KeyId,
    mldsa_key_id: KeyId,
    ecdsa_key_id: Option<KeyId>,
    mldsa: ParsedMlDsaKey,
    ecdsa: Option<ParsedPublicKey>,
}

impl fmt::Debug for ParsedVerifyKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ParsedVerifyKey")
            .field("alg", &self.alg)
            .field("key_id", &self.key_id)
            .finish_non_exhaustive()
    }
}

impl ParsedVerifyKey {
    /// Parses `pk` once into reusable cryptographic verification handles.
    pub fn from_public_key(pk: &PublicKey) -> Self {
        let (mldsa_key_id, ecdsa_key_id) = pk.component_key_id_pair();
        #[cfg(feature = "mldsa-context")]
        let mldsa = ParsedMlDsaKey::Context(MlDsa87PublicKey::from_raw(pk.mldsa()).ok());
        #[cfg(not(feature = "mldsa-context"))]
        let mldsa = ParsedMlDsaKey::AwsLcRs(ParsedPublicKey::new(&ML_DSA_87, pk.mldsa()).ok());
        let ecdsa = pk
            .ecdsa()
            .and_then(|bytes| ParsedPublicKey::new(&ECDSA_P384_SHA384_ASN1, bytes).ok());
        Self {
            alg: pk.alg(),
            key_id: pk.key_id(),
            mldsa_key_id,
            ecdsa_key_id,
            mldsa,
            ecdsa,
        }
    }

    /// The algorithm this key is bound to.
    pub const fn alg(&self) -> SigAlgorithm {
        self.alg
    }

    /// The precomputed Key_ID of this key.
    pub fn key_id(&self) -> KeyId {
        self.key_id
    }

    /// Whether `declared` matches this key's component Key_IDs in order.
    #[doc(hidden)]
    pub fn matches_component_key_ids(&self, declared: &[KeyId]) -> bool {
        match (declared, self.ecdsa_key_id) {
            ([m, e], Some(ecdsa)) => *m == self.mldsa_key_id && *e == ecdsa,
            ([m], None) => *m == self.mldsa_key_id,
            _ => false,
        }
    }

    /// Whether raw component Key_ID slices match this key's component Key_IDs in order.
    pub(crate) fn matches_component_key_id_slices(&self, declared: &[&[u8]]) -> bool {
        match (declared, self.ecdsa_key_id) {
            ([m, e], Some(ecdsa)) => {
                *m == self.mldsa_key_id.as_bytes().as_slice() && *e == ecdsa.as_bytes().as_slice()
            }
            ([m], None) => *m == self.mldsa_key_id.as_bytes().as_slice(),
            _ => false,
        }
    }

    fn verify_mldsa(
        &self,
        scratch: &mut VerifyScratch,
        msg: &[u8],
        sig: &[u8],
        ctx: &[u8],
    ) -> Result<(), SigError> {
        match &self.mldsa {
            #[cfg(feature = "mldsa-context")]
            ParsedMlDsaKey::Context(Some(pkey)) => {
                pkey.verify_with_ctx(&mut scratch.mldsa_ctx, msg, sig, ctx)
            }
            #[cfg(feature = "mldsa-context")]
            ParsedMlDsaKey::Context(None) => {
                let _ = scratch;
                Err(SigError::Malformed)
            }
            #[cfg(not(feature = "mldsa-context"))]
            ParsedMlDsaKey::AwsLcRs(parsed) => {
                let _ = scratch;
                if sig.len() != MLDSA87_SIGNATURE_LEN || ctx.len() > 255 {
                    return Err(SigError::Malformed);
                }
                if !ctx.is_empty() {
                    return Err(SigError::MlDsaFailed);
                }
                let pkey = parsed.as_ref().ok_or(SigError::Malformed)?;
                pkey.verify_sig(msg, sig).map_err(|_| SigError::MlDsaFailed)
            }
        }
    }

    /// Verifies `sig` over `payload` using the cached parsed key handles and
    /// `scratch`, preserving exact `verify_signature` semantics.
    pub fn verify_signature(
        &self,
        scratch: &mut VerifyScratch,
        payload: &[u8],
        sig: &Signature,
    ) -> Result<(), SigError> {
        self.verify_signature_bytes(scratch, payload, sig.alg, &sig.bytes)
    }

    /// Verifies borrowed signature bytes over `payload` using the cached parsed
    /// key handles and `scratch`, preserving exact `verify_signature` semantics.
    pub fn verify_signature_bytes(
        &self,
        scratch: &mut VerifyScratch,
        payload: &[u8],
        alg: SigAlgorithm,
        sig_bytes: &[u8],
    ) -> Result<(), SigError> {
        if alg != self.alg {
            return Err(SigError::AlgorithmMismatch);
        }
        if alg.is_composite() {
            let ecdsa_pk = self.ecdsa.as_ref().ok_or(SigError::Malformed)?;
            let (mldsa_sig, ecdsa_sig) = sig_bytes
                .split_at_checked(MLDSA87_SIGNATURE_LEN)
                .ok_or(SigError::Malformed)?;
            if ecdsa_sig.is_empty() || ecdsa_sig.len() > MAX_ECDSA_P384_DER_LEN {
                return Err(SigError::Malformed);
            }
            let m = composite_message(payload);
            self.verify_mldsa(scratch, &m, mldsa_sig, mldsa_context(alg))?;
            ecdsa_pk
                .verify_sig(&m, ecdsa_sig)
                .map_err(|_| SigError::EcdsaFailed)
        } else {
            match self.verify_mldsa(scratch, payload, sig_bytes, b"") {
                Ok(()) => Ok(()),
                Err(SigError::MlDsaFailed) => Err(SigError::StrictFailed),
                Err(e) => Err(e),
            }
        }
    }
}

/// One queued signature verification task for batch execution.
#[derive(Clone, Copy)]
#[allow(missing_debug_implementations)]
#[doc(hidden)]
pub struct SigTask<'a> {
    pub key: &'a ParsedVerifyKey,
    pub payload: &'a [u8],
    pub signature: &'a Signature,
}

/// One queued log-entry verification task for Phase 2 parallel execution:
/// `Entry_ID` digest, signature hash digest, and signature verification.
#[allow(missing_debug_implementations)]
#[doc(hidden)]
#[derive(Clone, Copy)]
pub struct EntryVerifyTask<'a> {
    pub key: &'a ParsedVerifyKey,
    pub payload: &'a [u8],
    pub signature: &'a Signature,
    pub expected_entry_id: &'a [u8],
    pub expected_sig_hash: &'a [u8],
}

/// Phase 2 verification failure for a single log entry, ordered by check
/// precedence: `EntryId` > `SigHash` > `Signature`.
#[doc(hidden)]
#[derive(Debug, Clone)]
pub enum EntryVerifyError {
    EntryId,
    SigHash,
    Signature(SigError),
}

fn digest_matches(alg: HashAlgorithm, data: &[u8], expected: &[u8]) -> bool {
    let aws_alg = match alg {
        HashAlgorithm::Sha384 => &digest::SHA384,
        HashAlgorithm::Sha512 => &digest::SHA512,
    };
    digest::digest(aws_alg, data).as_ref() == expected
}

fn parallel_worker_count(task_count: usize) -> usize {
    if task_count < PARALLEL_THRESHOLD {
        1
    } else {
        std::thread::available_parallelism()
            .map(std::num::NonZeroUsize::get)
            .unwrap_or(1)
            .min(task_count)
    }
}

/// Runs `f` across `tasks` using dynamic `AtomicUsize` work-stealing over
/// `std::thread::scope` workers, with one reusable [`VerifyScratch`] per worker.
/// Falls back to inline execution for small batches or single-core hosts.
fn verify_parallel_work_stealing<T, R, F>(tasks: &[T], f: F) -> Vec<R>
where
    T: Sync,
    R: Send + Sync,
    F: Fn(&T, &mut Result<VerifyScratch, SigError>) -> R + Sync,
{
    if tasks.is_empty() {
        return Vec::new();
    }
    let workers = parallel_worker_count(tasks.len());
    if workers <= 1 {
        let mut scratch = VerifyScratch::new();
        return tasks.iter().map(|task| f(task, &mut scratch)).collect();
    }
    let next = AtomicUsize::new(0);
    let slots: Vec<OnceLock<R>> = (0..tasks.len()).map(|_| OnceLock::new()).collect();
    let run_worker = || {
        let mut scratch = VerifyScratch::new();
        loop {
            let idx = next.fetch_add(1, Ordering::Relaxed);
            let (Some(task), Some(slot)) = (tasks.get(idx), slots.get(idx)) else {
                break;
            };
            let _ = slot.set(f(task, &mut scratch));
        }
    };
    std::thread::scope(|scope| {
        for _ in 1..workers {
            scope.spawn(run_worker);
        }
        run_worker();
    });
    slots.into_iter().filter_map(OnceLock::into_inner).collect()
}

/// Verifies `tasks` in parallel using `std::thread::scope` work-stealing when
/// beneficial, falling back to inline execution for small batches or single-core hosts.
#[doc(hidden)]
pub fn verify_signatures_parallel(tasks: &[SigTask<'_>]) -> Vec<Result<(), SigError>> {
    verify_parallel_work_stealing(tasks, |task, scratch_res| match scratch_res {
        Ok(scratch) => task
            .key
            .verify_signature(scratch, task.payload, task.signature),
        Err(err) => Err(err.clone()),
    })
}

/// Verifies `Entry_ID` digest, signature hash digest, and signature in that
/// exact order for each entry in `tasks`, short-circuiting before signature
/// verification when a digest fails.
#[doc(hidden)]
pub fn verify_entries_parallel(
    alg: HashAlgorithm,
    tasks: &[EntryVerifyTask<'_>],
) -> Vec<Result<(), EntryVerifyError>> {
    verify_parallel_work_stealing(tasks, |task, scratch_res| {
        if !digest_matches(alg, task.payload, task.expected_entry_id) {
            return Err(EntryVerifyError::EntryId);
        }
        if !digest_matches(alg, task.signature.bytes(), task.expected_sig_hash) {
            return Err(EntryVerifyError::SigHash);
        }
        match scratch_res {
            Ok(scratch) => task
                .key
                .verify_signature(scratch, task.payload, task.signature)
                .map_err(EntryVerifyError::Signature),
            Err(err) => Err(EntryVerifyError::Signature(err.clone())),
        }
    })
}
