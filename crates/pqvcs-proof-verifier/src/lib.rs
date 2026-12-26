//! Shared kernel-backed [`ProofSignatureVerifier`] with a bounded
//! [`ParsedVerifyKey`] cache and persistent worker pool.
//!
//! Consolidates the proof-signature verification adapter shared by
//! `pqvcs-hosted-service` and `pqvcs-cli` without introducing a dependency from
//! `pqvcs-wire` onto `pqvcs-kernel`.

#![cfg_attr(
    not(test),
    deny(
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::indexing_slicing,
        clippy::arithmetic_side_effects,
        clippy::panic,
        clippy::todo,
        clippy::unimplemented,
        clippy::wildcard_imports
    )
)]
#![forbid(unsafe_code)]
#![warn(missing_docs, missing_debug_implementations)]

use std::borrow::Borrow;
use std::collections::{HashMap, VecDeque};
use std::fmt;
use std::hash::{Hash, Hasher};
use std::sync::{Arc, OnceLock, RwLock};

use pqvcs_kernel_primitives::crypto::{
    ParsedVerifyKey, PublicKey, SigAlgorithm, VerifyTask, VerifyWorkerPool,
};
use pqvcs_wire_proofs::change_proof::{
    ProofSignatureVerifier, SignatureVerificationRefusal, SignatureVerificationRequest,
};

/// Default maximum number of cached [`ParsedVerifyKey`] entries per verifier.
///
/// Caps memory usage so untrusted per-proof ephemeral agent keys cannot cause
/// unbounded cache growth while keeping pinned delegator and witness keys warm.
pub(crate) const DEFAULT_KEY_CACHE_CAPACITY: usize = 256;

/// Trait object key for zero-allocation exact lookup in [`HashMap`].
trait KeyLookup {
    fn parts(&self) -> (SigAlgorithm, &[u8]);
}

impl PartialEq for dyn KeyLookup + '_ {
    fn eq(&self, other: &Self) -> bool {
        self.parts() == other.parts()
    }
}

impl Eq for dyn KeyLookup + '_ {}

impl Hash for dyn KeyLookup + '_ {
    fn hash<H: Hasher>(&self, state: &mut H) {
        let (alg, bytes) = self.parts();
        alg.hash(state);
        bytes.hash(state);
    }
}

#[derive(Clone, PartialEq, Eq)]
struct OwnedCacheKey {
    alg: SigAlgorithm,
    public_key: Arc<[u8]>,
}

impl KeyLookup for OwnedCacheKey {
    fn parts(&self) -> (SigAlgorithm, &[u8]) {
        (self.alg, &self.public_key)
    }
}

impl Hash for OwnedCacheKey {
    fn hash<H: Hasher>(&self, state: &mut H) {
        self.parts().0.hash(state);
        self.parts().1.hash(state);
    }
}

impl<'a> Borrow<dyn KeyLookup + 'a> for OwnedCacheKey {
    fn borrow(&self) -> &(dyn KeyLookup + 'a) {
        self
    }
}

struct BorrowedCacheKey<'a> {
    alg: SigAlgorithm,
    public_key: &'a [u8],
}

impl KeyLookup for BorrowedCacheKey<'_> {
    fn parts(&self) -> (SigAlgorithm, &[u8]) {
        (self.alg, self.public_key)
    }
}

struct BoundedKeyCache {
    capacity: usize,
    entries: HashMap<OwnedCacheKey, Arc<ParsedVerifyKey>>,
    order: VecDeque<OwnedCacheKey>,
}

impl BoundedKeyCache {
    fn new(capacity: usize) -> Self {
        Self {
            capacity,
            entries: HashMap::with_capacity(capacity.min(64)),
            order: VecDeque::with_capacity(capacity.min(64)),
        }
    }

    fn get(&self, alg: SigAlgorithm, public_key: &[u8]) -> Option<Arc<ParsedVerifyKey>> {
        let lookup = BorrowedCacheKey { alg, public_key };
        self.entries.get(&lookup as &dyn KeyLookup).cloned()
    }

    fn insert(&mut self, alg: SigAlgorithm, public_key: &[u8], parsed: Arc<ParsedVerifyKey>) {
        if self.capacity == 0 {
            return;
        }
        let lookup = BorrowedCacheKey { alg, public_key };
        if self.entries.contains_key(&lookup as &dyn KeyLookup) {
            return;
        }
        while self.entries.len() >= self.capacity {
            if let Some(oldest) = self.order.pop_front() {
                self.entries.remove(&oldest);
            } else {
                break;
            }
        }
        let key = OwnedCacheKey {
            alg,
            public_key: Arc::from(public_key),
        };
        self.order.push_back(key.clone());
        self.entries.insert(key, parsed);
    }

    fn len(&self) -> usize {
        self.entries.len()
    }
}

/// Kernel-backed [`ProofSignatureVerifier`] supporting strict, interim, and RFC
/// composite algorithms with a bounded [`ParsedVerifyKey`] cache and persistent
/// worker pool.
pub(crate) struct KernelProofSignatureVerifier {
    cache: RwLock<BoundedKeyCache>,
    pool: &'static VerifyWorkerPool,
}

impl fmt::Debug for KernelProofSignatureVerifier {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("KernelProofSignatureVerifier")
            .field("cache_len", &self.cache_len())
            .field("worker_count", &self.pool.worker_count())
            .finish()
    }
}

impl Default for KernelProofSignatureVerifier {
    fn default() -> Self {
        Self::new()
    }
}

impl KernelProofSignatureVerifier {
    /// Creates a new verifier with [`DEFAULT_KEY_CACHE_CAPACITY`] and the
    /// process-global bounded persistent worker pool.
    pub(crate) fn new() -> Self {
        Self::with_cache_capacity(DEFAULT_KEY_CACHE_CAPACITY)
    }

    /// Creates a new verifier with an explicit maximum [`ParsedVerifyKey`]
    /// cache capacity. Passing `0` disables caching.
    pub(crate) fn with_cache_capacity(capacity: usize) -> Self {
        Self {
            cache: RwLock::new(BoundedKeyCache::new(capacity)),
            pool: VerifyWorkerPool::global(),
        }
    }

    /// Current number of cached [`ParsedVerifyKey`] entries.
    pub(crate) fn cache_len(&self) -> usize {
        match self.cache.read() {
            Ok(guard) => guard.len(),
            Err(poisoned) => poisoned.into_inner().len(),
        }
    }

    fn resolve_key(
        &self,
        algorithm: &[u8],
        public_key_bytes: &[u8],
    ) -> Result<(SigAlgorithm, Arc<ParsedVerifyKey>), SignatureVerificationRefusal> {
        let alg = SigAlgorithm::from_id(algorithm)
            .ok_or(SignatureVerificationRefusal::UnsupportedAlgorithm)?;

        {
            let guard = match self.cache.read() {
                Ok(g) => g,
                Err(poisoned) => poisoned.into_inner(),
            };
            if let Some(parsed) = guard.get(alg, public_key_bytes) {
                return Ok((alg, parsed));
            }
        }

        // Parse outside the cache lock so concurrent readers are never blocked.
        let pk = PublicKey::from_encoded(alg, public_key_bytes)
            .map_err(|_| SignatureVerificationRefusal::Malformed)?;
        let parsed = Arc::new(ParsedVerifyKey::from_public_key(&pk));

        {
            let mut guard = match self.cache.write() {
                Ok(g) => g,
                Err(poisoned) => poisoned.into_inner(),
            };
            guard.insert(alg, public_key_bytes, Arc::clone(&parsed));
        }

        Ok((alg, parsed))
    }
}

impl ProofSignatureVerifier for KernelProofSignatureVerifier {
    fn verify_signature(
        &self,
        algorithm: &[u8],
        public_key_bytes: &[u8],
        payload: &[u8],
        signature: &[u8],
    ) -> Result<(), SignatureVerificationRefusal> {
        let (alg, parsed) = self.resolve_key(algorithm, public_key_bytes)?;
        VerifyWorkerPool::verify_one(&parsed, payload, alg, signature)
            .map_err(|_| SignatureVerificationRefusal::Invalid)
    }

    fn verify_signatures_batch(
        &self,
        requests: &[SignatureVerificationRequest<'_>],
    ) -> Vec<Result<(), SignatureVerificationRefusal>> {
        if requests.is_empty() {
            return Vec::new();
        }
        if requests.len() == 1
            && let Some(req) = requests.first()
        {
            return vec![self.verify_signature(
                req.algorithm,
                req.public_key,
                req.payload,
                req.signature,
            )];
        }

        struct PreparedRequest<'a> {
            orig_index: usize,
            alg: SigAlgorithm,
            parsed: Arc<ParsedVerifyKey>,
            payload: &'a [u8],
            signature: &'a [u8],
        }

        let mut results: Vec<Result<(), SignatureVerificationRefusal>> =
            vec![Err(SignatureVerificationRefusal::Invalid); requests.len()];
        let mut prepared: Vec<PreparedRequest<'_>> = Vec::with_capacity(requests.len());

        for (index, req) in requests.iter().enumerate() {
            match self.resolve_key(req.algorithm, req.public_key) {
                Ok((alg, parsed)) => {
                    prepared.push(PreparedRequest {
                        orig_index: index,
                        alg,
                        parsed,
                        payload: req.payload,
                        signature: req.signature,
                    });
                }
                Err(refusal) => {
                    if let Some(slot) = results.get_mut(index) {
                        *slot = Err(refusal);
                    }
                }
            }
        }

        if prepared.is_empty() {
            return results;
        }

        let tasks: Vec<VerifyTask<'_>> = prepared
            .iter()
            .map(|entry| VerifyTask::new(&entry.parsed, entry.payload, entry.alg, entry.signature))
            .collect();
        let outcomes = self.pool.verify_batch(&tasks);

        for (entry, outcome) in prepared.iter().zip(outcomes) {
            if let Some(slot) = results.get_mut(entry.orig_index) {
                *slot = outcome.map_err(|_| SignatureVerificationRefusal::Invalid);
            }
        }

        results
    }
}

/// Returns the process-global shared kernel-backed [`ProofSignatureVerifier`]
/// backed by a bounded [`ParsedVerifyKey`] cache and the persistent worker pool.
pub fn shared_kernel_proof_verifier() -> Arc<dyn ProofSignatureVerifier> {
    static SHARED: OnceLock<Arc<dyn ProofSignatureVerifier>> = OnceLock::new();
    Arc::clone(SHARED.get_or_init(|| Arc::new(KernelProofSignatureVerifier::new())))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::thread;

    use pqvcs_kernel_primitives::crypto::{KeyPair, Profile};

    #[test]
    fn verifies_single_and_batch_and_maps_refusals() {
        let kp = KeyPair::generate(Profile::Default).unwrap();
        let pk_bytes = kp.public().encode();
        let alg_id = kp.alg().id();

        let m1 = b"payload-one";
        let m2 = b"payload-two";
        let s1 = kp.sign(m1).unwrap();
        let mut bad_s2 = kp.sign(m2).unwrap().bytes().to_vec();
        bad_s2[5] ^= 0xaa;

        let verifier = KernelProofSignatureVerifier::with_cache_capacity(8);

        assert_eq!(
            verifier.verify_signature(alg_id, &pk_bytes, m1, s1.bytes()),
            Ok(())
        );
        assert_eq!(verifier.cache_len(), 1);
        assert_eq!(
            verifier.verify_signature(b"unknown-alg", &pk_bytes, m1, s1.bytes()),
            Err(SignatureVerificationRefusal::UnsupportedAlgorithm)
        );
        assert_eq!(
            verifier.verify_signature(alg_id, b"short-pk", m1, s1.bytes()),
            Err(SignatureVerificationRefusal::Malformed)
        );
        assert_eq!(
            verifier.verify_signature(alg_id, &pk_bytes, m2, &bad_s2),
            Err(SignatureVerificationRefusal::Invalid)
        );

        let batch = [
            SignatureVerificationRequest {
                algorithm: alg_id,
                public_key: &pk_bytes,
                payload: m1,
                signature: s1.bytes(),
            },
            SignatureVerificationRequest {
                algorithm: b"unknown-alg",
                public_key: &pk_bytes,
                payload: m1,
                signature: s1.bytes(),
            },
            SignatureVerificationRequest {
                algorithm: alg_id,
                public_key: b"bad-pk",
                payload: m1,
                signature: s1.bytes(),
            },
            SignatureVerificationRequest {
                algorithm: alg_id,
                public_key: &pk_bytes,
                payload: m2,
                signature: &bad_s2,
            },
        ];
        let outcomes = verifier.verify_signatures_batch(&batch);
        assert_eq!(
            outcomes,
            vec![
                Ok(()),
                Err(SignatureVerificationRefusal::UnsupportedAlgorithm),
                Err(SignatureVerificationRefusal::Malformed),
                Err(SignatureVerificationRefusal::Invalid),
            ]
        );
    }

    #[test]
    fn bounded_cache_evicts_and_survives_concurrent_stress() {
        struct Sample {
            alg: Vec<u8>,
            pk: Vec<u8>,
            payload: Vec<u8>,
            sig: Vec<u8>,
        }
        let cap = 4;
        let verifier = Arc::new(KernelProofSignatureVerifier::with_cache_capacity(cap));
        let keys: Vec<Sample> = (0..10)
            .map(|i| {
                let kp = KeyPair::generate(Profile::Default).unwrap();
                let payload = format!("stress-msg-{i}").into_bytes();
                let sig = kp.sign(&payload).unwrap().bytes().to_vec();
                Sample {
                    alg: kp.alg().id().to_vec(),
                    pk: kp.public().encode(),
                    payload,
                    sig,
                }
            })
            .collect();
        let keys = Arc::new(keys);

        let mut threads = Vec::new();
        for tid in 0..8 {
            let verifier = Arc::clone(&verifier);
            let keys = Arc::clone(&keys);
            threads.push(thread::spawn(move || {
                for iter in 0..12 {
                    let i0 = (tid + iter) % keys.len();
                    let i1 = (tid + iter + 1) % keys.len();
                    let i2 = (tid + iter + 2) % keys.len();
                    let batch = [
                        SignatureVerificationRequest {
                            algorithm: &keys[i0].alg,
                            public_key: &keys[i0].pk,
                            payload: &keys[i0].payload,
                            signature: &keys[i0].sig,
                        },
                        SignatureVerificationRequest {
                            algorithm: &keys[i1].alg,
                            public_key: &keys[i1].pk,
                            payload: &keys[i1].payload,
                            signature: &keys[i1].sig,
                        },
                        SignatureVerificationRequest {
                            algorithm: &keys[i2].alg,
                            public_key: &keys[i2].pk,
                            payload: &keys[i2].payload,
                            signature: &keys[i2].sig,
                        },
                    ];
                    let res = verifier.verify_signatures_batch(&batch);
                    assert_eq!(res, vec![Ok(()), Ok(()), Ok(())]);
                    assert!(verifier.cache_len() <= cap);
                }
            }));
        }
        for handle in threads {
            handle.join().unwrap();
        }
        assert!(verifier.cache_len() <= cap);
    }
}
