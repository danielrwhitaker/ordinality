//! Trust-anchored cryptographic signature verification for Proof-Carrying Change
//! envelopes.
//!
//! This module is pure sans-I/O and shared between `pqvcs-server-core` and
//! `pqvcs-cli` through `pqvcs-wire`. It verifies warrant, delegation, and
//! signed-action signatures against explicit [`ProofTrustAnchors`] without
//! performing network I/O or reading wall-clock time.

use std::collections::BTreeMap;
use std::fmt;
use std::sync::Arc;

use aws_lc_rs::digest;
use aws_lc_rs::signature::{ParsedPublicKey, UnparsedPublicKey, ECDSA_P384_SHA384_ASN1, ML_DSA_87};

use crate::change_proof::{
    bool_field, bytes_field, decode, evaluate_decoded_with_witness, explicit_human_warrant_absence,
    list_field, refusal, sha384, uint_field, Digest384, PccRefusal, ProofEnvelope, ProofVerdict,
    ProofVersion, RecordKind, RefusalCode, A_DELEGATION_BYTES, A_DELEGATION_ID, H_REPOSITORY_ID,
    P_AGENT_RUN_ID, W_DELEGATION_ID, W_EXPIRY, W_ID, W_NOT_BEFORE, W_PATHS, W_POLICY_DIGEST,
    W_POLICY_EPOCH, W_PRESENT, W_PREVIOUS_REVISION, W_PREVIOUS_TREE, W_PROPOSAL_DIGEST,
    W_REPOSITORY_ID, W_RUN_ID, W_USE_KEY,
};
use crate::change_proof_decode::{
    copy_key_id48, decode_action_v1_payload, decode_delegation_v1_payload, decode_stored_record,
    decode_warrant_payload,
};
use pqvcs_wire::config::Profile;
use pqvcs_wire::rec_codec::SignedHeader;
use pqvcs_wire::wire::{ALG_COMPOSITE_INTERIM, ALG_COMPOSITE_RFC, ALG_STRICT};

const ML_DSA87_PUBLIC_KEY_LEN: usize = 2_592;
const ECDSA_P384_PUBLIC_KEY_LEN: usize = 97;
const COMPOSITE_PUBLIC_KEY_LEN: usize = ML_DSA87_PUBLIC_KEY_LEN + ECDSA_P384_PUBLIC_KEY_LEN;
const ML_DSA87_SIGNATURE_LEN: usize = 4_627;
const MAX_COMPOSITE_ECDSA_DER_LEN: usize = 104;
const MAX_PUBLIC_KEY_BYTES: usize = 65_536;
const COMPOSITE_PREFIX: &[u8; 32] = b"CompositeAlgorithmSignatures2025";
const COMPOSITE_LABEL: &[u8] = b"COMPSIG-MLDSA87-ECDSA-P384-SHA512";

pub use pqvcs_wire::SignatureVerificationRefusal;

fn push_len_prefixed(out: &mut Vec<u8>, bytes: &[u8]) -> Result<(), ()> {
    let len = u32::try_from(bytes.len()).map_err(|_| ())?;
    out.extend_from_slice(&len.to_be_bytes());
    out.extend_from_slice(bytes);
    Ok(())
}

fn encode_component_key_id(component_alg: &[u8], public: &[u8]) -> Result<[u8; 48], ()> {
    let mut input = Vec::new();
    push_len_prefixed(&mut input, component_alg)?;
    push_len_prefixed(&mut input, public)?;
    Ok(sha384(&input))
}

fn typed_key_ids(algorithm: &[u8], public: &[u8]) -> Result<([u8; 48], Vec<[u8; 48]>), ()> {
    if public.len() > MAX_PUBLIC_KEY_BYTES {
        return Err(());
    }
    if algorithm == ALG_STRICT {
        if public.len() != ML_DSA87_PUBLIC_KEY_LEN {
            return Err(());
        }
        let component = encode_component_key_id(ALG_STRICT, public)?;
        Ok((component, vec![component]))
    } else if algorithm == ALG_COMPOSITE_RFC || algorithm == ALG_COMPOSITE_INTERIM {
        if public.len() != COMPOSITE_PUBLIC_KEY_LEN {
            return Err(());
        }
        let Some((mldsa, ecdsa)) = public.split_at_checked(ML_DSA87_PUBLIC_KEY_LEN) else {
            return Err(());
        };
        if ecdsa.first() != Some(&4) {
            return Err(());
        }
        let mut input = Vec::new();
        push_len_prefixed(&mut input, algorithm)?;
        push_len_prefixed(&mut input, mldsa)?;
        push_len_prefixed(&mut input, ecdsa)?;
        let key_id = sha384(&input);
        let mldsa_id = encode_component_key_id(ALG_STRICT, mldsa)?;
        let ecdsa_id = encode_component_key_id(b"ECDSA-P384", ecdsa)?;
        Ok((key_id, vec![mldsa_id, ecdsa_id]))
    } else {
        Err(())
    }
}

fn composite_message(payload: &[u8]) -> Vec<u8> {
    let hash = digest::digest(&digest::SHA512, payload);
    let mut out = Vec::with_capacity(
        COMPOSITE_PREFIX
            .len()
            .saturating_add(COMPOSITE_LABEL.len())
            .saturating_add(1)
            .saturating_add(hash.as_ref().len()),
    );
    out.extend_from_slice(COMPOSITE_PREFIX);
    out.extend_from_slice(COMPOSITE_LABEL);
    out.push(0);
    out.extend_from_slice(hash.as_ref());
    out
}

fn verify_interim_composite_signature(
    public_key: &[u8],
    payload: &[u8],
    signature: &[u8],
) -> Result<(), SignatureVerificationRefusal> {
    if public_key.len() != COMPOSITE_PUBLIC_KEY_LEN || signature.len() <= ML_DSA87_SIGNATURE_LEN {
        return Err(SignatureVerificationRefusal::Malformed);
    }
    let Some((mldsa_public, ecdsa_public)) = public_key.split_at_checked(ML_DSA87_PUBLIC_KEY_LEN)
    else {
        return Err(SignatureVerificationRefusal::Malformed);
    };
    let Some((mldsa_signature, ecdsa_signature)) =
        signature.split_at_checked(ML_DSA87_SIGNATURE_LEN)
    else {
        return Err(SignatureVerificationRefusal::Malformed);
    };
    if ecdsa_signature.is_empty() || ecdsa_signature.len() > MAX_COMPOSITE_ECDSA_DER_LEN {
        return Err(SignatureVerificationRefusal::Malformed);
    }
    let message = composite_message(payload);
    UnparsedPublicKey::new(&ML_DSA_87, mldsa_public)
        .verify(&message, mldsa_signature)
        .map_err(|_| SignatureVerificationRefusal::Invalid)?;
    UnparsedPublicKey::new(&ECDSA_P384_SHA384_ASN1, ecdsa_public)
        .verify(&message, ecdsa_signature)
        .map_err(|_| SignatureVerificationRefusal::Invalid)
}

/// A trusted signer public key enrolled as a proof verification trust anchor.
///
/// The canonical 48-byte `key_id` and component Key_IDs are always derived from
/// `algorithm` and `public_key` rather than accepted from caller metadata.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct TrustedProofKey {
    /// Derived canonical 48-byte Key_ID.
    pub key_id: Digest384,
    /// Derived signed-header component Key_IDs (ML-DSA-87 first, then ECDSA-P384 for composite).
    pub component_key_ids: Vec<Digest384>,
    /// Signature algorithm identifier (`ML-DSA-87`, interim composite, or RFC composite).
    pub algorithm: Vec<u8>,
    /// Encoded public key bytes.
    pub public_key: Vec<u8>,
}

impl TrustedProofKey {
    /// Constructs a validated trusted key, deriving its canonical Key_ID and
    /// verifying key shape and ECDSA curve point validity when composite.
    pub fn new(algorithm: Vec<u8>, public_key: Vec<u8>) -> Result<Self, PccRefusal> {
        let (key_id, component_key_ids) = typed_key_ids(&algorithm, &public_key)
            .map_err(|()| refusal(RefusalCode::PccNoncanonical, "trustAnchors.publicKey"))?;
        if algorithm == ALG_COMPOSITE_INTERIM || algorithm == ALG_COMPOSITE_RFC {
            let Some((_, ecdsa)) = public_key.split_at_checked(ML_DSA87_PUBLIC_KEY_LEN) else {
                return Err(refusal(
                    RefusalCode::PccNoncanonical,
                    "trustAnchors.publicKey",
                ));
            };
            ParsedPublicKey::new(&ECDSA_P384_SHA384_ASN1, ecdsa)
                .map_err(|_| refusal(RefusalCode::PccNoncanonical, "trustAnchors.publicKey"))?;
        }
        Ok(Self {
            key_id,
            component_key_ids,
            algorithm,
            public_key,
        })
    }

    /// Signature profile required by this key's algorithm.
    pub fn profile(&self) -> Profile {
        if self.algorithm == ALG_STRICT {
            Profile::Strict
        } else {
            Profile::Default
        }
    }
}

/// One borrowed signature verification request for batch execution.
#[derive(Debug, Clone, Copy)]
pub struct SignatureVerificationRequest<'a> {
    /// Signature algorithm identifier bytes.
    pub algorithm: &'a [u8],
    /// Encoded public key bytes.
    pub public_key: &'a [u8],
    /// Exact signed payload bytes.
    pub payload: &'a [u8],
    /// Signature bytes to verify.
    pub signature: &'a [u8],
}

/// Pure sans-I/O signature verifier used during cryptographic proof verification.
pub trait ProofSignatureVerifier: fmt::Debug + Send + Sync {
    /// Verifies `signature` over `payload` using the typed `algorithm` and `public_key`.
    fn verify_signature(
        &self,
        algorithm: &[u8],
        public_key: &[u8],
        payload: &[u8],
        signature: &[u8],
    ) -> Result<(), SignatureVerificationRefusal>;

    /// Verifies a batch of independent signature requests, returning one result
    /// per request in identical index order.
    fn verify_signatures_batch(
        &self,
        requests: &[SignatureVerificationRequest<'_>],
    ) -> Vec<Result<(), SignatureVerificationRefusal>> {
        requests
            .iter()
            .map(|req| {
                self.verify_signature(req.algorithm, req.public_key, req.payload, req.signature)
            })
            .collect()
    }
}

/// Built-in `aws-lc-rs` verifier supporting strict `ML-DSA-87` and interim composite
/// (`pqvcs-interim-MLDSA87-ECDSA-P384-SHA512`) signatures. Unsupported algorithms fail closed.
#[derive(Debug, Clone, Copy, Default)]
pub struct DefaultProofSignatureVerifier;

impl ProofSignatureVerifier for DefaultProofSignatureVerifier {
    fn verify_signature(
        &self,
        algorithm: &[u8],
        public_key: &[u8],
        payload: &[u8],
        signature: &[u8],
    ) -> Result<(), SignatureVerificationRefusal> {
        if algorithm == ALG_STRICT {
            if public_key.len() != ML_DSA87_PUBLIC_KEY_LEN
                || signature.len() != ML_DSA87_SIGNATURE_LEN
            {
                return Err(SignatureVerificationRefusal::Malformed);
            }
            UnparsedPublicKey::new(&ML_DSA_87, public_key)
                .verify(payload, signature)
                .map_err(|_| SignatureVerificationRefusal::Invalid)
        } else if algorithm == ALG_COMPOSITE_INTERIM {
            verify_interim_composite_signature(public_key, payload, signature)
        } else {
            Err(SignatureVerificationRefusal::UnsupportedAlgorithm)
        }
    }
}

/// Enrolled scope trust anchors for cryptographic change-proof verification.
///
/// An empty anchor set always fails closed.
#[derive(Debug, Clone, Default)]
pub struct ProofTrustAnchors {
    device_keys: BTreeMap<Digest384, TrustedProofKey>,
    verifier: Option<Arc<dyn ProofSignatureVerifier>>,
    witness_anchors: Option<crate::protected_proof::WitnessTrustAnchors>,
}

impl ProofTrustAnchors {
    /// Creates an empty trust-anchor set (fails closed until trusted keys are added).
    pub fn empty() -> Self {
        Self::default()
    }

    /// Creates a trust-anchor set from one or more trusted device keys.
    pub fn new(keys: impl IntoIterator<Item = TrustedProofKey>) -> Result<Self, PccRefusal> {
        let mut device_keys = BTreeMap::new();
        for key in keys {
            device_keys.insert(key.key_id, key);
        }
        if device_keys.is_empty() {
            return Err(refusal(RefusalCode::PccNoncanonical, "trustAnchors"));
        }
        Ok(Self {
            device_keys,
            verifier: None,
            witness_anchors: None,
        })
    }

    /// Attaches a custom pure signature verifier (for example, an adapter with
    /// RFC 10073 ML-DSA context-string support).
    pub fn with_verifier(mut self, verifier: Arc<dyn ProofSignatureVerifier>) -> Self {
        self.verifier = Some(verifier);
        self
    }

    /// Attaches pinned witness trust anchors required for protected v2 witness replay.
    pub fn with_witness_anchors(
        mut self,
        anchors: crate::protected_proof::WitnessTrustAnchors,
    ) -> Self {
        self.witness_anchors = Some(anchors);
        self
    }

    /// Returns the pinned witness trust anchors, if configured.
    pub fn witness_anchors(&self) -> Option<&crate::protected_proof::WitnessTrustAnchors> {
        self.witness_anchors.as_ref()
    }

    /// Returns whether no trusted device keys are enrolled.
    pub fn is_empty(&self) -> bool {
        self.device_keys.is_empty()
    }

    /// Looks up a trusted device key by its canonical 48-byte Key_ID.
    pub fn get(&self, key_id: &Digest384) -> Option<&TrustedProofKey> {
        self.device_keys.get(key_id)
    }

    /// Verifies `signature` over `payload` using either the configured verifier
    /// or the built-in [`DefaultProofSignatureVerifier`].
    pub fn verify_signature(
        &self,
        algorithm: &[u8],
        public_key: &[u8],
        payload: &[u8],
        signature: &[u8],
    ) -> Result<(), SignatureVerificationRefusal> {
        match &self.verifier {
            Some(verifier) => verifier.verify_signature(algorithm, public_key, payload, signature),
            None => DefaultProofSignatureVerifier
                .verify_signature(algorithm, public_key, payload, signature),
        }
    }

    /// Verifies a batch of independent signature requests using either the
    /// configured verifier or the built-in [`DefaultProofSignatureVerifier`].
    pub fn verify_signatures_batch(
        &self,
        requests: &[SignatureVerificationRequest<'_>],
    ) -> Vec<Result<(), SignatureVerificationRefusal>> {
        match &self.verifier {
            Some(verifier) => verifier.verify_signatures_batch(requests),
            None => DefaultProofSignatureVerifier.verify_signatures_batch(requests),
        }
    }
}

fn signed_header_matches_key(header: &SignedHeader, key: &TrustedProofKey) -> bool {
    header.profile == key.profile()
        && header.algorithm == key.algorithm
        && header.key_ids == key.component_key_ids
}

struct PreparedActionSignature<'a> {
    signed_action_bytes: &'a [u8],
    sig_bytes: &'a [u8],
}

fn prepare_action_signature_and_bindings<'a>(
    envelope: &'a ProofEnvelope,
    header_repo: &[u8],
    signer_key: &TrustedProofKey,
    expected_delegation: Option<&[u8]>,
    expected_run: Option<&[u8]>,
) -> Result<PreparedActionSignature<'a>, PccRefusal> {
    let signed_action_bytes = bytes_field(
        envelope,
        RecordKind::Authorization,
        1,
        "authorization.signedActionBytes",
    )?;
    let sig_alg = bytes_field(
        envelope,
        RecordKind::Authorization,
        11,
        "authorization.signature.algorithm",
    )?;
    let sig_bytes = bytes_field(
        envelope,
        RecordKind::Authorization,
        12,
        "authorization.signature.bytes",
    )?;
    if signed_action_bytes.is_empty() || sig_bytes.is_empty() {
        return Err(refusal(
            RefusalCode::PccActionSignatureInvalid,
            "authorization.signature",
        ));
    }
    let action = decode_action_v1_payload(signed_action_bytes).map_err(|_| {
        refusal(
            RefusalCode::PccActionSignatureInvalid,
            "authorization.signedActionBytes",
        )
    })?;
    if !signed_header_matches_key(&action.header, signer_key) || sig_alg != signer_key.algorithm {
        return Err(refusal(
            RefusalCode::PccActionSignatureInvalid,
            "authorization.signature",
        ));
    }

    let action_code = uint_field(
        envelope,
        RecordKind::Authorization,
        3,
        "authorization.action.actionCode",
    )?;
    let actor_key_id = bytes_field(
        envelope,
        RecordKind::Authorization,
        4,
        "authorization.action.actorKeyId",
    )?;
    let auth_paths = list_field(
        envelope,
        RecordKind::Authorization,
        7,
        "authorization.action.paths",
    )?;
    let auth_inputs = list_field(
        envelope,
        RecordKind::Authorization,
        8,
        "authorization.action.inputObjectIds",
    )?;
    let auth_outputs = list_field(
        envelope,
        RecordKind::Authorization,
        9,
        "authorization.action.outputObjectIds",
    )?;
    let signer_key_id = bytes_field(
        envelope,
        RecordKind::Authorization,
        10,
        "authorization.signerKeyId",
    )?;
    if action.action_type != action_code
        || action.actor.as_slice() != actor_key_id
        || action.actor != signer_key.key_id
        || signer_key_id != signer_key.key_id.as_slice()
        || action.delegation.as_deref() != expected_delegation
        || action.agent_run.as_deref() != expected_run
        || action.repository.as_slice() != header_repo
        || action.paths != auth_paths
        || action.inputs != auth_inputs
        || action.outputs != auth_outputs
    {
        return Err(refusal(
            RefusalCode::PccAuthorizationMismatch,
            "authorization.signedActionBytes",
        ));
    }
    Ok(PreparedActionSignature {
        signed_action_bytes,
        sig_bytes,
    })
}

enum PreparedEnvelopeSignatures<'a> {
    Warranted {
        delegator_key: &'a TrustedProofKey,
        warrant_payload: &'a [u8],
        warrant_sig: &'a [u8],
        delegation_payload: &'a [u8],
        delegation_sig: &'a [u8],
        agent_key: TrustedProofKey,
        action_payload: &'a [u8],
        action_sig: &'a [u8],
    },
    HumanDevice {
        device_key: &'a TrustedProofKey,
        action_payload: &'a [u8],
        action_sig: &'a [u8],
    },
}

impl<'a> PreparedEnvelopeSignatures<'a> {
    fn push_requests_and_refusals<'b>(
        &'b self,
        requests: &mut Vec<SignatureVerificationRequest<'b>>,
        refusals: &mut Vec<PccRefusal>,
    ) where
        'a: 'b,
    {
        match self {
            Self::Warranted {
                delegator_key,
                warrant_payload,
                warrant_sig,
                delegation_payload,
                delegation_sig,
                agent_key,
                action_payload,
                action_sig,
            } => {
                // Deterministic order: warrant, delegation, action.
                requests.push(SignatureVerificationRequest {
                    algorithm: &delegator_key.algorithm,
                    public_key: &delegator_key.public_key,
                    payload: warrant_payload,
                    signature: warrant_sig,
                });
                refusals.push(refusal(
                    RefusalCode::AcwSignatureInvalid,
                    "warrant.deviceSignatureBytes",
                ));

                requests.push(SignatureVerificationRequest {
                    algorithm: &delegator_key.algorithm,
                    public_key: &delegator_key.public_key,
                    payload: delegation_payload,
                    signature: delegation_sig,
                });
                refusals.push(refusal(
                    RefusalCode::AcwDelegationRejected,
                    "authorization.delegationBytes",
                ));

                requests.push(SignatureVerificationRequest {
                    algorithm: &agent_key.algorithm,
                    public_key: &agent_key.public_key,
                    payload: action_payload,
                    signature: action_sig,
                });
                refusals.push(refusal(
                    RefusalCode::PccActionSignatureInvalid,
                    "authorization.signature",
                ));
            }
            Self::HumanDevice {
                device_key,
                action_payload,
                action_sig,
            } => {
                requests.push(SignatureVerificationRequest {
                    algorithm: &device_key.algorithm,
                    public_key: &device_key.public_key,
                    payload: action_payload,
                    signature: action_sig,
                });
                refusals.push(refusal(
                    RefusalCode::PccActionSignatureInvalid,
                    "authorization.signature",
                ));
            }
        }
    }
}

fn prepare_envelope_cryptography<'a>(
    envelope: &'a ProofEnvelope,
    evaluation_time: u64,
    trust_anchors: &'a ProofTrustAnchors,
) -> Result<PreparedEnvelopeSignatures<'a>, PccRefusal> {
    let header_repo = bytes_field(
        envelope,
        RecordKind::Header,
        H_REPOSITORY_ID,
        "header.repositoryId",
    )?;
    let warrant_present = bool_field(envelope, RecordKind::Warrant, W_PRESENT, "warrant.present")?;

    if trust_anchors.is_empty() {
        return Err(if warrant_present {
            refusal(RefusalCode::AcwSignatureInvalid, "warrant.delegatorKeyId")
        } else {
            refusal(
                RefusalCode::PccActionSignatureInvalid,
                "authorization.signerKeyId",
            )
        });
    }

    if warrant_present {
        let delegator_key_id = copy_key_id48(
            bytes_field(envelope, RecordKind::Warrant, 10, "warrant.delegatorKeyId")?,
            RefusalCode::AcwSignatureInvalid,
            "warrant.delegatorKeyId",
        )?;
        let Some(delegator_key) = trust_anchors.get(&delegator_key_id) else {
            return Err(refusal(
                RefusalCode::AcwSignatureInvalid,
                "warrant.delegatorKeyId",
            ));
        };

        // 1. Decode warrant payload and verify exact field bindings.
        let signed_acw_bytes =
            bytes_field(envelope, RecordKind::Warrant, 23, "warrant.signedAcwBytes")?;
        let device_signature_bytes = bytes_field(
            envelope,
            RecordKind::Warrant,
            24,
            "warrant.deviceSignatureBytes",
        )?;
        if signed_acw_bytes.is_empty() || device_signature_bytes.is_empty() {
            return Err(refusal(
                RefusalCode::AcwSignatureInvalid,
                "warrant.deviceSignatureBytes",
            ));
        }
        let decoded_warrant = decode_warrant_payload(signed_acw_bytes)
            .map_err(|_| refusal(RefusalCode::AcwMalformed, "warrant.signedAcwBytes"))?;
        if !signed_header_matches_key(&decoded_warrant.header, delegator_key) {
            return Err(refusal(
                RefusalCode::AcwSignatureInvalid,
                "warrant.deviceSignatureBytes",
            ));
        }

        let warrant_agent_key_id = copy_key_id48(
            bytes_field(envelope, RecordKind::Warrant, 9, "warrant.agentKeyId")?,
            RefusalCode::AcwKeyMismatch,
            "warrant.agentKeyId",
        )?;
        if decoded_warrant.warrant_id
            != bytes_field(envelope, RecordKind::Warrant, W_ID, "warrant.warrantId")?
            || decoded_warrant.nonce
                != bytes_field(envelope, RecordKind::Warrant, 4, "warrant.nonce")?
            || decoded_warrant.repository
                != bytes_field(
                    envelope,
                    RecordKind::Warrant,
                    W_REPOSITORY_ID,
                    "warrant.repositoryId",
                )?
            || decoded_warrant.branch_or_target
                != bytes_field(envelope, RecordKind::Warrant, 6, "warrant.branchOrTarget")?
            || decoded_warrant.run
                != bytes_field(envelope, RecordKind::Warrant, W_RUN_ID, "warrant.runId")?
            || decoded_warrant.delegation
                != bytes_field(
                    envelope,
                    RecordKind::Warrant,
                    W_DELEGATION_ID,
                    "warrant.delegationId",
                )?
            || decoded_warrant.agent_key != warrant_agent_key_id
            || decoded_warrant.delegator_key != delegator_key_id
            || decoded_warrant.action_code
                != uint_field(envelope, RecordKind::Warrant, 12, "warrant.actionCode")?
            || decoded_warrant.paths
                != list_field(envelope, RecordKind::Warrant, W_PATHS, "warrant.paths")?
            || decoded_warrant.previous_revision.digest
                != bytes_field(
                    envelope,
                    RecordKind::Warrant,
                    W_PREVIOUS_REVISION,
                    "warrant.previousRevision",
                )?
            || decoded_warrant.previous_tree.digest
                != bytes_field(
                    envelope,
                    RecordKind::Warrant,
                    W_PREVIOUS_TREE,
                    "warrant.previousTree",
                )?
            || decoded_warrant.proposal.digest
                != bytes_field(
                    envelope,
                    RecordKind::Warrant,
                    W_PROPOSAL_DIGEST,
                    "warrant.proposalDigest",
                )?
            || decoded_warrant.policy_digest.digest
                != bytes_field(
                    envelope,
                    RecordKind::Warrant,
                    W_POLICY_DIGEST,
                    "warrant.policyDigest",
                )?
            || decoded_warrant.policy_epoch
                != uint_field(
                    envelope,
                    RecordKind::Warrant,
                    W_POLICY_EPOCH,
                    "warrant.policyEpoch",
                )?
            || decoded_warrant.not_before
                != uint_field(
                    envelope,
                    RecordKind::Warrant,
                    W_NOT_BEFORE,
                    "warrant.notBefore",
                )?
            || decoded_warrant.expiry
                != uint_field(envelope, RecordKind::Warrant, W_EXPIRY, "warrant.expiry")?
            || decoded_warrant.maximum_one_use_window
                != uint_field(
                    envelope,
                    RecordKind::Warrant,
                    21,
                    "warrant.maximumOneUseWindow",
                )?
            || decoded_warrant.use_key.digest
                != bytes_field(envelope, RecordKind::Warrant, W_USE_KEY, "warrant.useKeyId")?
        {
            return Err(refusal(RefusalCode::AcwMalformed, "warrant.signedAcwBytes"));
        }

        // 2. Decode delegation StoredRecord and verify window, scope, and agent key binding.
        let delegation_bytes = bytes_field(
            envelope,
            RecordKind::Authorization,
            A_DELEGATION_BYTES,
            "authorization.delegationBytes",
        )?;
        let delegation_id = bytes_field(
            envelope,
            RecordKind::Authorization,
            A_DELEGATION_ID,
            "authorization.delegationId",
        )?;
        let proposal_run = bytes_field(
            envelope,
            RecordKind::Proposal,
            P_AGENT_RUN_ID,
            "proposal.agentRunId",
        )?;
        if delegation_bytes.is_empty() {
            return Err(refusal(
                RefusalCode::PccAuthorizationIncomplete,
                "authorization.delegationBytes",
            ));
        }
        let stored = decode_stored_record(delegation_bytes).map_err(|_| {
            refusal(
                RefusalCode::AcwDelegationRejected,
                "authorization.delegationBytes",
            )
        })?;
        if sha384(stored.payload).as_slice() != delegation_id {
            return Err(refusal(
                RefusalCode::AcwDelegationMismatch,
                "authorization.delegationBytes",
            ));
        }
        let delegation = decode_delegation_v1_payload(stored.payload).map_err(|_| {
            refusal(
                RefusalCode::AcwDelegationRejected,
                "authorization.delegationBytes",
            )
        })?;
        if !signed_header_matches_key(&delegation.header, delegator_key)
            || stored.sig_alg != delegator_key.algorithm
        {
            return Err(refusal(
                RefusalCode::AcwDelegationRejected,
                "authorization.delegationBytes",
            ));
        }
        if delegation.delegator != delegator_key_id || delegation.agent_run != proposal_run {
            return Err(refusal(
                RefusalCode::AcwDelegationMismatch,
                "authorization.delegationBytes",
            ));
        }
        if delegation.not_before > delegation.expiry
            || evaluation_time < delegation.not_before
            || evaluation_time > delegation.expiry
        {
            return Err(refusal(
                RefusalCode::AcwDelegationRejected,
                "authorization.delegationBytes",
            ));
        }
        let scope_permits_land = delegation
            .scopes
            .iter()
            .any(|scope| scope.repository == header_repo && scope.actions.contains(&1));
        if !scope_permits_land {
            return Err(refusal(
                RefusalCode::AcwDelegationRejected,
                "authorization.delegationBytes",
            ));
        }
        let agent_key = TrustedProofKey::new(delegation.agent_alg, delegation.agent_public_key)
            .map_err(|_| {
                refusal(
                    RefusalCode::AcwDelegationRejected,
                    "authorization.delegationBytes",
                )
            })?;
        if agent_key.key_id != warrant_agent_key_id {
            return Err(refusal(RefusalCode::AcwKeyMismatch, "warrant.agentKeyId"));
        }

        // 3. Decode signed action and verify bindings against the delegated agent public key.
        let action = prepare_action_signature_and_bindings(
            envelope,
            header_repo,
            &agent_key,
            Some(delegation_id),
            Some(proposal_run),
        )?;

        Ok(PreparedEnvelopeSignatures::Warranted {
            delegator_key,
            warrant_payload: signed_acw_bytes,
            warrant_sig: device_signature_bytes,
            delegation_payload: stored.payload,
            delegation_sig: stored.sig_bytes,
            agent_key,
            action_payload: action.signed_action_bytes,
            action_sig: action.sig_bytes,
        })
    } else {
        if !explicit_human_warrant_absence(envelope) {
            return Err(refusal(RefusalCode::AcwRequired, "warrant"));
        }
        let signer_key_id = copy_key_id48(
            bytes_field(
                envelope,
                RecordKind::Authorization,
                10,
                "authorization.signerKeyId",
            )?,
            RefusalCode::PccActionSignatureInvalid,
            "authorization.signerKeyId",
        )?;
        let Some(device_key) = trust_anchors.get(&signer_key_id) else {
            return Err(refusal(
                RefusalCode::PccActionSignatureInvalid,
                "authorization.signerKeyId",
            ));
        };
        let action =
            prepare_action_signature_and_bindings(envelope, header_repo, device_key, None, None)?;
        Ok(PreparedEnvelopeSignatures::HumanDevice {
            device_key,
            action_payload: action.signed_action_bytes,
            action_sig: action.sig_bytes,
        })
    }
}

/// Cryptographically verifies the warrant, delegation, and signed-action
/// signatures in `envelope` against `trust_anchors` at `evaluation_time`.
///
/// Always fails closed when `trust_anchors` is empty, when any signer key is
/// untrusted, when any signature is missing or invalid, or when signed payload
/// fields contradict the envelope records.
pub fn verify_envelope_cryptography(
    envelope: &ProofEnvelope,
    evaluation_time: u64,
    trust_anchors: &ProofTrustAnchors,
) -> Result<(), PccRefusal> {
    let prepared = prepare_envelope_cryptography(envelope, evaluation_time, trust_anchors)?;
    let mut requests = Vec::with_capacity(3);
    let mut refusals = Vec::with_capacity(3);
    prepared.push_requests_and_refusals(&mut requests, &mut refusals);
    let outcomes = trust_anchors.verify_signatures_batch(&requests);
    for (index, refusal_err) in refusals.into_iter().enumerate() {
        if !matches!(outcomes.get(index), Some(Ok(()))) {
            return Err(refusal_err);
        }
    }
    Ok(())
}

struct DeferredWitnessSignature {
    error: crate::protected_proof::ProtectedEvidenceError,
    algorithm: Vec<u8>,
    public_key: Vec<u8>,
    payload: Vec<u8>,
    signature: Vec<u8>,
}

fn verify_deferred_witness_only(
    deferred: &[DeferredWitnessSignature],
    trust_anchors: &ProofTrustAnchors,
) -> Result<(), PccRefusal> {
    if deferred.is_empty() {
        return Ok(());
    }
    let requests: Vec<SignatureVerificationRequest<'_>> = deferred
        .iter()
        .map(|entry| SignatureVerificationRequest {
            algorithm: &entry.algorithm,
            public_key: &entry.public_key,
            payload: &entry.payload,
            signature: &entry.signature,
        })
        .collect();
    let outcomes = trust_anchors.verify_signatures_batch(&requests);
    for (index, entry) in deferred.iter().enumerate() {
        if !matches!(outcomes.get(index), Some(Ok(()))) {
            return Err(refusal(
                RefusalCode::PccWitnessMismatch,
                entry.error.field(),
            ));
        }
    }
    Ok(())
}

/// Evaluates a canonical envelope with mandatory logical evaluation time and
/// trust-anchored cryptographic signature verification.
///
/// Cryptographic verification failures, untrusted signers, and expired warrants
/// always return [`ProofVerdict::Refused`] and are never downgraded to
/// [`ProofVerdict::Incomplete`].
pub fn evaluate_verified(
    bytes: &[u8],
    evaluation_time: u64,
    trust_anchors: &ProofTrustAnchors,
) -> ProofVerdict {
    evaluate_verified_with_objects(bytes, evaluation_time, &BTreeMap::new(), trust_anchors)
}

/// Evaluates a canonical envelope with mandatory logical evaluation time,
/// exact content-addressed object closure, and trust-anchored cryptographic
/// signature verification.
///
/// Cryptographic verification failures, untrusted signers, and expired warrants
/// always return [`ProofVerdict::Refused`] and are never downgraded to
/// [`ProofVerdict::Incomplete`].
pub fn evaluate_verified_with_objects(
    bytes: &[u8],
    evaluation_time: u64,
    objects: &BTreeMap<Vec<u8>, Vec<u8>>,
    trust_anchors: &ProofTrustAnchors,
) -> ProofVerdict {
    let envelope = match decode(bytes) {
        Ok(envelope) => envelope,
        Err(error) => return ProofVerdict::Refused(error),
    };
    let deferred_witness_cell = std::sync::Mutex::new(Vec::<DeferredWitnessSignature>::new());
    let verdict = match envelope.version {
        ProofVersion::V1 => {
            evaluate_decoded_with_witness(&envelope, Some(evaluation_time), Some(objects), None)
        }
        ProofVersion::V2 => {
            let Some(witness_anchors) = trust_anchors.witness_anchors() else {
                return ProofVerdict::Refused(refusal(
                    RefusalCode::PccWitnessMismatch,
                    "publication.evidenceDescriptor.trustAnchors",
                ));
            };
            let collect_cb = |error: crate::protected_proof::ProtectedEvidenceError,
                              alg: &[u8],
                              pk: &[u8],
                              payload: &[u8],
                              sig: &[u8]| {
                let mut guard = match deferred_witness_cell.lock() {
                    Ok(g) => g,
                    Err(poisoned) => poisoned.into_inner(),
                };
                guard.push(DeferredWitnessSignature {
                    error,
                    algorithm: alg.to_vec(),
                    public_key: pk.to_vec(),
                    payload: payload.to_vec(),
                    signature: sig.to_vec(),
                });
            };
            let witness_verifiers =
                crate::protected_proof::AwsLcWitnessVerifiers::new(witness_anchors)
                    .with_deferred_signature_collector(&collect_cb);
            let witness_context = witness_verifiers.context();
            evaluate_decoded_with_witness(
                &envelope,
                Some(evaluation_time),
                Some(objects),
                Some(&witness_context),
            )
        }
    };
    let deferred_witness = match deferred_witness_cell.into_inner() {
        Ok(vec) => vec,
        Err(poisoned) => poisoned.into_inner(),
    };

    match verdict {
        ProofVerdict::Refused(error) => {
            // Preserve exact precedence: any deferred witness signature collected
            // before `error` was reached would have failed first sequentially.
            if let Err(sig_error) = verify_deferred_witness_only(&deferred_witness, trust_anchors) {
                return ProofVerdict::Refused(sig_error);
            }
            ProofVerdict::Refused(error)
        }
        ProofVerdict::Accepted(accepted) => {
            let prepared =
                match prepare_envelope_cryptography(&envelope, evaluation_time, trust_anchors) {
                    Ok(prepared) => prepared,
                    Err(env_error) => {
                        if let Err(sig_error) =
                            verify_deferred_witness_only(&deferred_witness, trust_anchors)
                        {
                            return ProofVerdict::Refused(sig_error);
                        }
                        return ProofVerdict::Refused(env_error);
                    }
                };
            let mut requests = Vec::with_capacity(deferred_witness.len().saturating_add(3));
            let mut refusals = Vec::with_capacity(deferred_witness.len().saturating_add(3));
            // Witness signatures precede envelope signatures in refusal order.
            for entry in &deferred_witness {
                requests.push(SignatureVerificationRequest {
                    algorithm: &entry.algorithm,
                    public_key: &entry.public_key,
                    payload: &entry.payload,
                    signature: &entry.signature,
                });
                refusals.push(refusal(
                    RefusalCode::PccWitnessMismatch,
                    entry.error.field(),
                ));
            }
            prepared.push_requests_and_refusals(&mut requests, &mut refusals);
            let outcomes = trust_anchors.verify_signatures_batch(&requests);
            for (index, refusal_err) in refusals.into_iter().enumerate() {
                if !matches!(outcomes.get(index), Some(Ok(()))) {
                    return ProofVerdict::Refused(refusal_err);
                }
            }
            ProofVerdict::Accepted(accepted)
        }
        ProofVerdict::Incomplete(incomplete) => {
            let prepared =
                match prepare_envelope_cryptography(&envelope, evaluation_time, trust_anchors) {
                    Ok(prepared) => prepared,
                    Err(env_error) => {
                        if let Err(sig_error) =
                            verify_deferred_witness_only(&deferred_witness, trust_anchors)
                        {
                            return ProofVerdict::Refused(sig_error);
                        }
                        return ProofVerdict::Refused(env_error);
                    }
                };
            let mut requests = Vec::with_capacity(deferred_witness.len().saturating_add(3));
            let mut refusals = Vec::with_capacity(deferred_witness.len().saturating_add(3));
            for entry in &deferred_witness {
                requests.push(SignatureVerificationRequest {
                    algorithm: &entry.algorithm,
                    public_key: &entry.public_key,
                    payload: &entry.payload,
                    signature: &entry.signature,
                });
                refusals.push(refusal(
                    RefusalCode::PccWitnessMismatch,
                    entry.error.field(),
                ));
            }
            prepared.push_requests_and_refusals(&mut requests, &mut refusals);
            let outcomes = trust_anchors.verify_signatures_batch(&requests);
            for (index, refusal_err) in refusals.into_iter().enumerate() {
                if !matches!(outcomes.get(index), Some(Ok(()))) {
                    return ProofVerdict::Refused(refusal_err);
                }
            }
            ProofVerdict::Incomplete(incomplete)
        }
    }
}
