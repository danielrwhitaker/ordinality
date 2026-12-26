//! Signing on-ramp records: the Artifact_Statement a maintainer signs and the
//! Signature_File (`.pqsig`) that carries it (on-ramp Requirements 5, 6, 7).
//!
//! **ArtifactStatement** (`pqvcs/artifactsig/v1`, signed): the M1 signed
//! header, then
//!
//! | # | Field | Type |
//! | --- | --- | --- |
//! | 1 | signer public key | Typed_Public_Key |
//! | 2 | artifact digest | hash name (bytes), digest (bytes) |
//! | 3 | artifact length | u64 |
//! | 4 | artifact name | bytes, absent allowed, at most 4,096 |
//! | 5 | source repository | bytes, absent allowed, at most 4,096 |
//! | 6 | source revision | bytes, absent allowed, at most 4,096 |
//! | 7 | release tag | bytes, absent allowed, at most 4,096 |
//! | 8 | CI run | bytes, absent allowed, at most 4,096 |
//! | 9 | signing time | u64, ms since the Unix epoch, UTC |
//!
//! **SignatureFile** (`pqvcs/artifactsigfile/v1`, neither hashed nor signed):
//! the statement bytes exactly as signed, the signature algorithm ID, the
//! signature bytes.
//!
//! **Statement_ID**: the statement's digest algorithm applied to the
//! statement bytes only, which is M1's Entry_ID of the same payload. A
//! Signature_File or its signature bytes are never an identifier (E1,
//! Requirement 7.5): anyone can make another valid `.pqsig` for one statement.

use std::collections::HashMap;
use std::fmt;
use std::io::Read;
use std::sync::{Arc, PoisonError, RwLock};

use crate::crypto::sign::verify_with_bytes;
pub use crate::crypto::sign::{ParsedVerifyKey, VerifyScratch};
use crate::crypto::{default_backend, KeyId, KeyPair, Profile, PublicKey, SigAlgorithm, Signature};
use crate::encoding::{Canonical, Decoder, DomainTag, Encoder};
use crate::error::{ArtifactError, DecodeError, PrimitiveError, SigError};
use crate::hash::{digests_reader, HashAlgorithm, ObjectId};
use crate::record::{Payload, Signable, SignedHeader, SignedRecord};

/// Longest artifact name or other claim, in bytes (Requirement 6.6).
pub const MAX_CLAIM_LEN: usize = 4096;
/// Largest Signature_File, in bytes (Requirement 7.4).
pub const MAX_SIGNATURE_FILE_LEN: usize = 64 * 1024;

/// The plain SHA-384 or SHA-512 of an artifact's bytes, with no domain tag
/// or length prefix (Requirement 5.1). Rendered as `sha384:<lowercase hex>`.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct ArtifactDigest {
    alg: HashAlgorithm,
    digest: Vec<u8>,
}

impl ArtifactDigest {
    /// A digest from raw bytes, which must have the algorithm's length.
    pub fn new(alg: HashAlgorithm, digest: &[u8]) -> Result<Self, PrimitiveError> {
        if digest.len() != alg.len() {
            return Err(PrimitiveError::InvalidParams(
                "digest length does not match the hash algorithm",
            ));
        }
        Ok(Self {
            alg,
            digest: digest.to_vec(),
        })
    }

    /// The digest of everything `r` yields, read in bounded chunks, and the
    /// number of bytes read (Requirements 5.1, 5.4, 5.5).
    pub fn of_reader(alg: HashAlgorithm, r: &mut dyn Read) -> std::io::Result<(Self, u64)> {
        let (digest, len) = alg.digest_reader(r)?;
        Ok((Self { alg, digest }, len))
    }

    /// The hash algorithm.
    pub fn alg(&self) -> HashAlgorithm {
        self.alg
    }

    /// The raw digest.
    pub fn digest(&self) -> &[u8] {
        &self.digest
    }

    /// `<hash name>:<lowercase hex>` (Requirement 5.3).
    pub fn render(&self) -> String {
        self.to_string()
    }

    /// Parses exactly the [`render`](Self::render) form, with the same rules
    /// as [`ObjectId::parse`]: `sha384` or `sha512`, a colon, and lowercase hex
    /// of the algorithm's length.
    pub fn parse(s: &str) -> Result<Self, PrimitiveError> {
        let id = ObjectId::parse(s)?;
        Ok(Self {
            alg: id.alg(),
            digest: id.digest().to_vec(),
        })
    }

    /// Writes the hash name (bytes), then the raw digest (bytes).
    #[doc(hidden)]
    pub fn encode_into(&self, e: &mut Encoder) {
        e.bytes(self.alg.name().as_bytes());
        e.bytes(&self.digest);
    }

    /// Reads the form [`encode_into`](Self::encode_into) writes (Requirement 6.5).
    fn decode_from(d: &mut Decoder<'_>) -> Result<Self, DecodeError> {
        let alg = HashAlgorithm::from_name(d.bytes()?).ok_or(DecodeError::InvalidValue {
            field: "artifact digest algorithm",
        })?;
        let digest = d.bytes()?;
        if digest.len() != alg.len() {
            return Err(DecodeError::InvalidValue {
                field: "artifact digest",
            });
        }
        Ok(Self {
            alg,
            digest: digest.to_vec(),
        })
    }
}

impl fmt::Display for ArtifactDigest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}:{}", self.alg.name(), hex::encode(&self.digest))
    }
}

/// What the signer says about an artifact. None of it is checked by anyone
/// but the signer. `None` is absent; an empty value is never stored, because
/// it would encode exactly like an absent one (Requirement 6.10).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Claims {
    /// The artifact's file name, without directories.
    pub name: Option<Vec<u8>>,
    /// For example `https://github.com/owner/name`.
    pub source_repository: Option<Vec<u8>>,
    /// For example a Git commit ID as hex text.
    pub source_revision: Option<Vec<u8>>,
    /// The release tag.
    pub release_tag: Option<Vec<u8>>,
    /// For example `https://github.com/owner/name/actions/runs/<id>/attempts/<n>`.
    pub ci_run: Option<Vec<u8>>,
    /// Milliseconds since the Unix epoch, UTC.
    pub signing_time: u64,
}

/// `None` for an empty value.
fn non_empty(v: impl Into<Vec<u8>>) -> Option<Vec<u8>> {
    Some(v.into()).filter(|v| !v.is_empty())
}

impl Claims {
    /// Claims with only a signing time.
    pub fn new(signing_time: u64) -> Self {
        Self {
            signing_time,
            ..Self::default()
        }
    }

    /// Sets the artifact name; an empty value makes it absent.
    pub fn with_name(mut self, v: impl Into<Vec<u8>>) -> Self {
        self.name = non_empty(v);
        self
    }

    /// Sets the source repository; an empty value makes it absent.
    pub fn with_source_repository(mut self, v: impl Into<Vec<u8>>) -> Self {
        self.source_repository = non_empty(v);
        self
    }

    /// Sets the source revision; an empty value makes it absent.
    pub fn with_source_revision(mut self, v: impl Into<Vec<u8>>) -> Self {
        self.source_revision = non_empty(v);
        self
    }

    /// Sets the release tag; an empty value makes it absent.
    pub fn with_release_tag(mut self, v: impl Into<Vec<u8>>) -> Self {
        self.release_tag = non_empty(v);
        self
    }

    /// Sets the CI run; an empty value makes it absent.
    pub fn with_ci_run(mut self, v: impl Into<Vec<u8>>) -> Self {
        self.ci_run = non_empty(v);
        self
    }

    /// The five byte-string claims in encoding order.
    #[doc(hidden)]
    pub fn byte_claims(&self) -> [&Option<Vec<u8>>; 5] {
        [
            &self.name,
            &self.source_repository,
            &self.source_revision,
            &self.release_tag,
            &self.ci_run,
        ]
    }
}

/// Field names for decode errors, in encoding order.
#[doc(hidden)]
pub const CLAIM_FIELDS: [&str; 5] = [
    "artifact name",
    "source repository",
    "source revision",
    "release tag",
    "CI run",
];

/// What is signed: who signed, which bytes, and the signer's claims
/// (Requirement 6). Encoded after the M1 signed header.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ArtifactStatement {
    /// The signer's public key. It must match the signed header.
    pub signer: PublicKey,
    /// The artifact's digest.
    pub digest: ArtifactDigest,
    /// The artifact's length in bytes.
    pub length: u64,
    /// The signer's claims.
    pub claims: Claims,
}

impl Signable for ArtifactStatement {
    const TAG: DomainTag = DomainTag::ARTIFACT_SIG;

    /// Refuses (through [`Encoder::refuse`]) a claim that is present but
    /// empty, or longer than [`MAX_CLAIM_LEN`] (Requirements 6.6, 6.10).
    fn encode_fields(&self, e: &mut Encoder) {
        self.signer.encode_typed_into(e);
        self.digest.encode_into(e);
        e.u64(self.length);
        for claim in self.claims.byte_claims() {
            match claim {
                Some(v) if v.is_empty() => e.refuse("a present claim is empty"),
                Some(v) if v.len() > MAX_CLAIM_LEN => {
                    e.refuse("a claim is longer than 4,096 bytes")
                }
                _ => {}
            }
            e.optional(claim.as_deref());
        }
        e.u64(self.claims.signing_time);
    }

    fn decode_fields(d: &mut Decoder<'_>) -> Result<Self, DecodeError> {
        let signer = PublicKey::decode_typed_from(d)?;
        let (digest, length, claims) = decode_statement_body(d)?;
        Ok(Self {
            signer,
            digest,
            length,
            claims,
        })
    }

    /// The signer key must have the header's profile, algorithm and
    /// component Key_IDs (Requirement 6.4).
    fn check_header(&self, header: &SignedHeader) -> Result<(), DecodeError> {
        if SignedHeader::for_key(&self.signer) != *header {
            return Err(DecodeError::InvalidValue {
                field: "signer public key",
            });
        }
        Ok(())
    }
}

/// A `.pqsig` file: a signed Artifact_Statement (Requirement 7).
///
/// Decoding checks that it is internally consistent; it is not trusted until
/// verified against a pinned Key_ID.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignatureFile {
    /// The statement bytes and the signature over them.
    pub signed: SignedRecord<ArtifactStatement>,
}

impl SignatureFile {
    /// Signs a statement about an artifact with `key`, under the key's own
    /// profile. The statement's signer is `key`'s public key.
    ///
    /// [`PrimitiveError::InvalidParams`] for an empty or over-long claim.
    pub fn sign(
        key: &KeyPair,
        digest: ArtifactDigest,
        length: u64,
        claims: Claims,
    ) -> Result<Self, PrimitiveError> {
        Self::sign_with(key.public(), digest, length, claims, |payload| {
            key.sign(payload)
        })
    }

    /// Signs a statement about an artifact using a pluggable signing closure
    /// for `public`, without requiring raw private key material in memory.
    ///
    /// [`PrimitiveError::InvalidParams`] for an empty or over-long claim.
    pub fn sign_with<F>(
        public: &PublicKey,
        digest: ArtifactDigest,
        length: u64,
        claims: Claims,
        sign_fn: F,
    ) -> Result<Self, PrimitiveError>
    where
        F: FnOnce(&[u8]) -> Result<Signature, PrimitiveError>,
    {
        let statement = ArtifactStatement {
            signer: public.clone(),
            digest,
            length,
            claims,
        };
        Ok(Self {
            signed: SignedRecord::sign_with(&statement, public, public.profile(), sign_fn)?,
        })
    }

    /// The decoded statement and its header.
    pub fn statement(&self) -> Result<Payload<ArtifactStatement>, DecodeError> {
        self.signed.decode_payload()
    }

    /// The Statement_ID: the statement's digest algorithm applied to the
    /// statement bytes only (Requirements 6.7, 6.8). It equals
    /// [`SignedRecord::entry_id`] under that algorithm.
    pub fn statement_id(&self) -> Result<ObjectId, PrimitiveError> {
        let alg = self.statement()?.record.digest.alg();
        Ok(ObjectId::of_encoded(alg, &self.signed.payload))
    }
}

fn decode_statement_body(
    d: &mut Decoder<'_>,
) -> Result<(ArtifactDigest, u64, Claims), DecodeError> {
    let digest = ArtifactDigest::decode_from(d)?;
    let length = d.u64()?;
    let mut claims: [Option<Vec<u8>>; 5] = Default::default();
    for (claim, field) in claims.iter_mut().zip(CLAIM_FIELDS) {
        let v = d.optional()?;
        if v.is_some_and(|v| v.len() > MAX_CLAIM_LEN) {
            return Err(DecodeError::InvalidValue { field });
        }
        *claim = v.map(<[u8]>::to_vec);
    }
    let signing_time = d.u64()?;
    let [name, source_repository, source_revision, release_tag, ci_run] = claims;
    Ok((
        digest,
        length,
        Claims {
            name,
            source_repository,
            source_revision,
            release_tag,
            ci_run,
            signing_time,
        },
    ))
}

#[doc(hidden)]
#[allow(missing_debug_implementations)]
pub enum DecodedSigner {
    Cached {
        key_id: KeyId,
        profile: Profile,
        parsed: Arc<ParsedVerifyKey>,
    },
    Decoded(PublicKey),
}

impl DecodedSigner {
    fn key_id(&self) -> KeyId {
        match self {
            Self::Cached { key_id, .. } => *key_id,
            Self::Decoded(pk) => pk.key_id(),
        }
    }

    fn profile(&self) -> Profile {
        match self {
            Self::Cached { profile, .. } => *profile,
            Self::Decoded(pk) => pk.profile(),
        }
    }
}

#[doc(hidden)]
#[allow(missing_debug_implementations)]
pub struct DecodedVerifySignatureFile<'a> {
    payload: &'a [u8],
    alg: SigAlgorithm,
    signature: &'a [u8],
    header: SignedHeader,
    #[doc(hidden)]
    pub signer: DecodedSigner,
    digest: ArtifactDigest,
    length: u64,
    claims: Claims,
}

/// Decodes a `.pqsig` container and its `Payload<ArtifactStatement>` in a
/// single pass, checking that the container's algorithm ID equals the header's
/// (Requirement 7.2). When `verifier` is `Some`, probes its raw-key cache using
/// the borrowed `Typed_Public_Key` slices before calling
/// [`PublicKey::from_encoded`] and `check_header`.
#[doc(hidden)]
pub fn decode_signature_file_for_verify<'a>(
    bytes: &'a [u8],
    verifier: Option<&ArtifactVerifier>,
) -> Result<DecodedVerifySignatureFile<'a>, DecodeError> {
    let mut d = Decoder::new(bytes, SignatureFile::TAG)?;
    let payload = d.bytes()?;
    let alg_id = d.bytes()?;
    let signature = d.bytes()?;
    d.finish()?;
    let bad_alg = DecodeError::InvalidValue {
        field: "signature algorithm id",
    };
    let alg = SigAlgorithm::from_id(alg_id).ok_or(bad_alg.clone())?;

    let mut pd = Decoder::new(payload, ArtifactStatement::TAG)?;
    let header = SignedHeader::decode_from(&mut pd)?;
    let pk_alg = SigAlgorithm::from_id(pd.bytes()?).ok_or(DecodeError::InvalidValue {
        field: "public key algorithm",
    })?;
    let raw_key = pd.bytes()?;
    let signer = if let Some((key_id, profile, parsed)) =
        verifier.and_then(|v| v.lookup_by_header(&header, pk_alg, raw_key))
    {
        DecodedSigner::Cached {
            key_id,
            profile,
            parsed,
        }
    } else {
        let pk =
            PublicKey::from_encoded(pk_alg, raw_key).map_err(|_| DecodeError::InvalidValue {
                field: "public key",
            })?;
        DecodedSigner::Decoded(pk)
    };
    let (digest, length, claims) = decode_statement_body(&mut pd)?;
    pd.finish()?;
    if let DecodedSigner::Decoded(ref pk) = signer
        && SignedHeader::for_key(pk) != header
    {
        return Err(DecodeError::InvalidValue {
            field: "signer public key",
        });
    }
    if header.alg != alg {
        return Err(bad_alg);
    }
    Ok(DecodedVerifySignatureFile {
        payload,
        alg,
        signature,
        header,
        signer,
        digest,
        length,
        claims,
    })
}

impl Canonical for SignatureFile {
    const TAG: DomainTag = DomainTag::ARTIFACT_SIG_FILE;

    fn encode(&self) -> Result<Vec<u8>, PrimitiveError> {
        let mut e = Encoder::new(Self::TAG);
        e.bytes(&self.signed.payload);
        e.bytes(self.signed.signature.alg().id());
        e.bytes(self.signed.signature.bytes());
        e.finish()
    }

    /// Decodes the container, then the statement (including its header
    /// checks), and requires the container's algorithm ID to equal the
    /// header's (Requirement 7.2).
    fn decode(bytes: &[u8]) -> Result<Self, DecodeError> {
        let decoded = decode_signature_file_for_verify(bytes, None)?;
        Ok(Self {
            signed: SignedRecord::from_parts(
                decoded.payload.to_vec(),
                Signature::new(decoded.alg, decoded.signature.to_vec()),
            ),
        })
    }
}

/// What a Verifier requires of a Signature_File and its artifact.
#[derive(Debug, Clone, Copy)]
pub struct VerifyOptions<'a> {
    /// The Key_IDs the project publishes. Must not be empty (Requirement 9.10).
    pub pins: &'a [KeyId],
    /// The profile to require; `None` uses the signer key's (Requirement 9.6).
    pub profile: Option<Profile>,
    /// A digest the artifact must also have, under its own algorithm (Requirement 9.4).
    pub digest_pin: Option<&'a ArtifactDigest>,
    /// The name the statement must carry: the artifact's file name without
    /// directories, or the name the user gave (Requirement 9.11).
    pub expected_name: &'a [u8],
    /// The source repository the statement must carry, if given.
    pub expected_repo: Option<&'a [u8]>,
    /// The source revision the statement must carry, if given.
    pub expected_revision: Option<&'a [u8]>,
    /// The release tag the statement must carry, if given (Requirement 9.12).
    pub expected_tag: Option<&'a [u8]>,
    /// The CI run the statement must carry, if given.
    pub expected_run: Option<&'a [u8]>,
}

/// A verified artifact: what the pinned key signed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedArtifact {
    /// The signer's Key_ID, one of the pins.
    pub key_id: KeyId,
    /// The statement's profile.
    pub profile: Profile,
    /// The signature algorithm.
    pub alg: SigAlgorithm,
    /// The artifact's digest, which the statement names.
    pub digest: ArtifactDigest,
    /// The artifact's length in bytes.
    pub length: u64,
    /// The Statement_ID.
    pub statement_id: ObjectId,
    /// The signer's claims, checked against any expected values in [`VerifyOptions`].
    pub claims: Claims,
}

/// The read cap: one byte more than [`MAX_SIGNATURE_FILE_LEN`].
const SIGNATURE_FILE_READ_CAP: u64 = 65_537;
/// Initial buffer capacity for [`read_signature_file`] (8 KiB).
///
/// Typical `.pqsig` files are ~7.8 KiB, so preallocating 8 KiB avoids the
/// 32-byte doubling cascade for non-file [`Read`] callers while staying bounded.
const SIGNATURE_FILE_INITIAL_CAPACITY: usize = 8 * 1024;

/// Reads a Signature_File, reading at most 64 KiB and one byte
/// ([`ArtifactError::TooLarge`] if there is more, Requirement 7.4).
pub fn read_signature_file(r: &mut dyn Read) -> Result<Vec<u8>, ArtifactError> {
    let mut bytes = Vec::new();
    bytes
        .try_reserve_exact(SIGNATURE_FILE_INITIAL_CAPACITY)
        .map_err(|e| std::io::Error::new(std::io::ErrorKind::OutOfMemory, e))?;
    Read::take(r, SIGNATURE_FILE_READ_CAP).read_to_end(&mut bytes)?;
    if bytes.len() > MAX_SIGNATURE_FILE_LEN {
        return Err(ArtifactError::TooLarge);
    }
    Ok(bytes)
}

/// Per-worker reusable verification scratch state for [`ArtifactVerifier`].
///
/// Under `mldsa-context`, this holds one `EVP_MD_CTX` reused across all
/// ML-DSA-87 verifications performed on a single worker thread.
#[derive(Debug)]
pub struct ArtifactVerifyScratch {
    inner: VerifyScratch,
}

impl ArtifactVerifyScratch {
    /// Allocates reusable verification scratch state for one worker thread.
    pub fn new() -> Result<Self, SigError> {
        Ok(Self {
            inner: VerifyScratch::new()?,
        })
    }
}

#[doc(hidden)]
pub type HeaderKey = (SigAlgorithm, KeyId, Option<KeyId>);

fn header_cache_key(header: &SignedHeader) -> Option<HeaderKey> {
    match header.component_key_ids.as_slice() {
        [mldsa] if !header.alg.is_composite() => Some((header.alg, *mldsa, None)),
        [mldsa, ecdsa] if header.alg.is_composite() => Some((header.alg, *mldsa, Some(*ecdsa))),
        _ => None,
    }
}

fn public_key_header_key(pk: &PublicKey) -> HeaderKey {
    let (mldsa, ecdsa) = pk.component_key_id_pair();
    (pk.alg(), mldsa, ecdsa)
}

fn matches_raw_key(pk: &PublicKey, alg: SigAlgorithm, raw_key: &[u8]) -> bool {
    if pk.alg() != alg {
        return false;
    }
    if alg.is_composite() {
        let Some(ecdsa) = pk.ecdsa() else {
            return false;
        };
        let Some((raw_mldsa, raw_ecdsa)) = raw_key.split_at_checked(pk.mldsa().len()) else {
            return false;
        };
        raw_mldsa == pk.mldsa() && raw_ecdsa == ecdsa
    } else {
        raw_key == pk.mldsa()
    }
}

#[derive(Debug)]
#[doc(hidden)]
pub struct CachedVerifyKey {
    #[doc(hidden)]
    pub public_key: PublicKey,
    #[doc(hidden)]
    pub parsed: Arc<ParsedVerifyKey>,
}

#[derive(Debug)]
#[doc(hidden)]
pub struct CachedHeaderKey {
    header: SignedHeader,
    public_key: PublicKey,
    parsed: Arc<ParsedVerifyKey>,
}

/// Reusable, thread-safe (`Send + Sync`) artifact verifier that caches parsed
/// cryptographic verification handles for verified pinned signer keys.
///
/// Share one [`ArtifactVerifier`] across worker threads and allocate one
/// [`ArtifactVerifyScratch`] per worker thread to avoid repeated key parsing
/// and `EVP_MD_CTX` allocation during multi-file verification.
#[derive(Debug, Default)]
pub struct ArtifactVerifier {
    #[doc(hidden)]
    pub keys: RwLock<HashMap<KeyId, CachedVerifyKey>>,
    #[doc(hidden)]
    pub by_header: RwLock<HashMap<HeaderKey, CachedHeaderKey>>,
}

impl ArtifactVerifier {
    /// Creates an empty verifier with no cached signer keys.
    pub fn new() -> Self {
        Self::default()
    }

    /// Number of verified pinned signer keys currently cached.
    pub fn cached_key_count(&self) -> usize {
        self.keys
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .len()
    }

    /// Verifies a Signature_File against `artifact`, allocating a temporary
    /// [`ArtifactVerifyScratch`] for this call while reusing cached parsed keys.
    ///
    /// Preserves the exact nine ordered checks of [`verify_artifact`].
    pub fn verify(
        &self,
        sig_file: &[u8],
        artifact: &mut dyn Read,
        opts: &VerifyOptions<'_>,
    ) -> Result<VerifiedArtifact, ArtifactError> {
        let mut scratch = ArtifactVerifyScratch::new().map_err(ArtifactError::BadSignature)?;
        self.verify_with_scratch(&mut scratch, sig_file, artifact, opts)
    }

    /// Verifies a Signature_File against `artifact` using the caller's
    /// per-worker `scratch` and this verifier's parsed-key cache.
    ///
    /// Preserves the exact nine ordered checks of [`verify_artifact`].
    pub fn verify_with_scratch(
        &self,
        scratch: &mut ArtifactVerifyScratch,
        sig_file: &[u8],
        artifact: &mut dyn Read,
        opts: &VerifyOptions<'_>,
    ) -> Result<VerifiedArtifact, ArtifactError> {
        verify_artifact_core(
            sig_file,
            artifact,
            opts,
            VerifyStrategy::Cached(self, scratch),
        )
    }

    /// Looks up a previously verified signer key by its [`SignedHeader`],
    /// returning the cached [`KeyId`], [`Profile`], and [`ParsedVerifyKey`]
    /// only when both the full header and exact raw key bytes match.
    #[doc(hidden)]
    pub fn lookup_by_header(
        &self,
        header: &SignedHeader,
        alg: SigAlgorithm,
        raw_key: &[u8],
    ) -> Option<(KeyId, Profile, Arc<ParsedVerifyKey>)> {
        let header_key = header_cache_key(header)?;
        let guard = self
            .by_header
            .read()
            .unwrap_or_else(PoisonError::into_inner);
        let entry = guard.get(&header_key)?;
        if entry.header == *header && matches_raw_key(&entry.public_key, alg, raw_key) {
            Some((
                entry.public_key.key_id(),
                entry.public_key.profile(),
                Arc::clone(&entry.parsed),
            ))
        } else {
            None
        }
    }

    /// Verifies signature bytes for a pinned signer key, reusing a cached
    /// [`ParsedVerifyKey`] only when the full [`PublicKey`] matches identically.
    ///
    /// Newly parsed keys are cached only after signature verification succeeds.
    fn verify_pinned_signature(
        &self,
        scratch: &mut ArtifactVerifyScratch,
        signer: &PublicKey,
        key_id: KeyId,
        payload: &[u8],
        alg: SigAlgorithm,
        sig_bytes: &[u8],
    ) -> Result<(), ArtifactError> {
        let cached = {
            let guard = self.keys.read().unwrap_or_else(PoisonError::into_inner);
            guard
                .get(&key_id)
                .filter(|entry| entry.public_key == *signer)
                .map(|entry| Arc::clone(&entry.parsed))
        };
        if let Some(parsed) = cached {
            return parsed
                .verify_signature_bytes(&mut scratch.inner, payload, alg, sig_bytes)
                .map_err(ArtifactError::BadSignature);
        }
        let parsed = Arc::new(ParsedVerifyKey::from_public_key(signer));
        parsed
            .verify_signature_bytes(&mut scratch.inner, payload, alg, sig_bytes)
            .map_err(ArtifactError::BadSignature)?;
        {
            let mut guard = self.keys.write().unwrap_or_else(PoisonError::into_inner);
            guard.entry(key_id).or_insert_with(|| CachedVerifyKey {
                public_key: signer.clone(),
                parsed: Arc::clone(&parsed),
            });
        }
        {
            let header = SignedHeader::for_key(signer);
            let header_key = public_key_header_key(signer);
            let mut guard = self
                .by_header
                .write()
                .unwrap_or_else(PoisonError::into_inner);
            guard.entry(header_key).or_insert_with(|| CachedHeaderKey {
                header,
                public_key: signer.clone(),
                parsed,
            });
        }
        Ok(())
    }
}

/// Verifies a Signature_File against the artifact read from `artifact`.
///
/// Checks, in this order, stopping at the first failure:
///
/// 1. at least one Key_ID is pinned ([`ArtifactError::NoPins`]);
/// 2. the bytes are at most 64 KiB ([`ArtifactError::TooLarge`]) and decode as
///    a Signature_File, statement and header checks included
///    ([`ArtifactError::Malformed`]);
/// 3. the signer's Key_ID is pinned ([`ArtifactError::KeyNotPinned`]);
/// 4. the configured profile, or the signer's, is the statement's
///    ([`ArtifactError::ProfileMismatch`]);
/// 5. an RFC 10073 signature needs this build's context-string capability
///    ([`ArtifactError::UnsupportedInThisBuild`], Requirement 11.4);
/// 6. the signature verifies under the signer's key, with strict DER rules for
///    the ECDSA half ([`ArtifactError::BadSignature`]);
/// 7. one read of the artifact gives the statement's length
///    ([`ArtifactError::LengthMismatch`]) and digest
///    ([`ArtifactError::DigestMismatch`]);
/// 8. the statement names `expected_name` ([`ArtifactError::NameMismatch`]; an
///    absent name never matches) and, when given, `expected_repo`
///    ([`ArtifactError::RepoMismatch`]), `expected_revision`
///    ([`ArtifactError::RevisionMismatch`]), `expected_tag`
///    ([`ArtifactError::TagMismatch`]), and `expected_run`
///    ([`ArtifactError::RunMismatch`]) (an absent claim never matches);
/// 9. the digest pin, if any, equals the artifact's digest under the pin's own
///    algorithm, computed in the same read ([`ArtifactError::DigestNotPinned`]).
///
/// The public key inside the file is trusted only once step 3 ties it to a pin.
pub fn verify_artifact(
    sig_file: &[u8],
    artifact: &mut dyn Read,
    opts: &VerifyOptions<'_>,
) -> Result<VerifiedArtifact, ArtifactError> {
    verify_artifact_core(sig_file, artifact, opts, VerifyStrategy::Direct)
}

/// Like [`verify_artifact`], executing all nine checks in the same order
/// (including a fresh read of `artifact` for Requirement 8.6), but reusing a
/// pre-parsed [`ParsedVerifyKey`] and per-worker [`VerifyScratch`] when the
/// statement's pinned signer matches `parsed_key`.
pub fn verify_artifact_with_parsed_key(
    sig_file: &[u8],
    artifact: &mut dyn Read,
    opts: &VerifyOptions<'_>,
    parsed_key: &ParsedVerifyKey,
    scratch: &mut VerifyScratch,
) -> Result<VerifiedArtifact, ArtifactError> {
    verify_artifact_core(
        sig_file,
        artifact,
        opts,
        VerifyStrategy::Parsed(parsed_key, scratch),
    )
}

enum VerifyStrategy<'a> {
    Direct,
    Cached(&'a ArtifactVerifier, &'a mut ArtifactVerifyScratch),
    Parsed(&'a ParsedVerifyKey, &'a mut VerifyScratch),
}

fn verify_artifact_core(
    sig_file: &[u8],
    artifact: &mut dyn Read,
    opts: &VerifyOptions<'_>,
    strategy: VerifyStrategy<'_>,
) -> Result<VerifiedArtifact, ArtifactError> {
    // 1.
    if opts.pins.is_empty() {
        return Err(ArtifactError::NoPins);
    }
    // 2.
    if sig_file.len() > MAX_SIGNATURE_FILE_LEN {
        return Err(ArtifactError::TooLarge);
    }
    let verifier = match &strategy {
        VerifyStrategy::Cached(verifier, _) => Some(*verifier),
        VerifyStrategy::Direct | VerifyStrategy::Parsed(_, _) => None,
    };
    let DecodedVerifySignatureFile {
        payload,
        alg,
        signature: signature_bytes,
        header,
        signer,
        digest,
        length: statement_length,
        claims,
    } = decode_signature_file_for_verify(sig_file, verifier).map_err(ArtifactError::Malformed)?;
    // 3.
    let key_id = signer.key_id();
    if !opts.pins.contains(&key_id) {
        return Err(ArtifactError::KeyNotPinned { signer: key_id });
    }
    // 4.
    let profile = opts.profile.unwrap_or(signer.profile());
    if header.profile != profile {
        return Err(ArtifactError::ProfileMismatch {
            expected: profile,
            found: header.profile,
        });
    }
    // 5.
    if alg == SigAlgorithm::CompositeMlDsa87EcdsaP384 && !default_backend().supports_context() {
        return Err(ArtifactError::UnsupportedInThisBuild { alg });
    }
    // 6. Step 2 already checked the domain tag, header algorithm/profile
    // consistency, container algorithm match, and signer-key header binding;
    // step 4 checked the configured profile.
    match (strategy, signer) {
        (VerifyStrategy::Cached(_, scratch), DecodedSigner::Cached { parsed, .. }) => {
            parsed
                .verify_signature_bytes(&mut scratch.inner, payload, alg, signature_bytes)
                .map_err(ArtifactError::BadSignature)?;
        }
        (VerifyStrategy::Cached(verifier, scratch), DecodedSigner::Decoded(pk)) => {
            verifier.verify_pinned_signature(
                scratch,
                &pk,
                key_id,
                payload,
                alg,
                signature_bytes,
            )?;
        }
        (VerifyStrategy::Parsed(parsed_key, scratch), _) if key_id == parsed_key.key_id() => {
            parsed_key
                .verify_signature_bytes(scratch, payload, alg, signature_bytes)
                .map_err(ArtifactError::BadSignature)?;
        }
        (VerifyStrategy::Direct | VerifyStrategy::Parsed(_, _), DecodedSigner::Decoded(pk)) => {
            verify_with_bytes(default_backend(), &pk, payload, alg, signature_bytes)
                .map_err(ArtifactError::BadSignature)?;
        }
        (VerifyStrategy::Direct | VerifyStrategy::Parsed(_, _), DecodedSigner::Cached { .. }) => {
            unreachable!("raw-key cache is only probed for VerifyStrategy::Cached");
        }
    }
    // 7.
    let statement_alg = digest.alg();
    let pin_alg = opts
        .digest_pin
        .map(ArtifactDigest::alg)
        .filter(|a| *a != statement_alg);
    let algs: Vec<HashAlgorithm> = std::iter::once(statement_alg).chain(pin_alg).collect();
    let (digests, length) = digests_reader(&algs, artifact)?;
    if length != statement_length {
        return Err(ArtifactError::LengthMismatch {
            statement: statement_length,
            artifact: length,
        });
    }
    if digests.first().map(Vec::as_slice) != Some(digest.digest()) {
        return Err(ArtifactError::DigestMismatch);
    }
    // 8.
    if claims.name.as_deref() != Some(opts.expected_name) {
        return Err(ArtifactError::NameMismatch);
    }
    if let Some(repo) = opts.expected_repo
        && claims.source_repository.as_deref() != Some(repo)
    {
        return Err(ArtifactError::RepoMismatch);
    }
    if let Some(revision) = opts.expected_revision
        && claims.source_revision.as_deref() != Some(revision)
    {
        return Err(ArtifactError::RevisionMismatch);
    }
    if let Some(tag) = opts.expected_tag
        && claims.release_tag.as_deref() != Some(tag)
    {
        return Err(ArtifactError::TagMismatch);
    }
    if let Some(run) = opts.expected_run
        && claims.ci_run.as_deref() != Some(run)
    {
        return Err(ArtifactError::RunMismatch);
    }
    // 9.
    if let Some(pin) = opts.digest_pin {
        let actual = if pin.alg() == statement_alg {
            digests.first()
        } else {
            digests.get(1)
        };
        if actual.map(Vec::as_slice) != Some(pin.digest()) {
            return Err(ArtifactError::DigestNotPinned);
        }
    }
    let statement_id = ObjectId::of_encoded(statement_alg, payload);
    Ok(VerifiedArtifact {
        key_id,
        profile,
        alg,
        digest,
        length,
        statement_id,
        claims,
    })
}
