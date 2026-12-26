//! Independently configured witness-operator daemon implementation.
//!
//! This is a real signer service: it loads exportable kernel secret keys from
//! separately permissioned local files, answers canonical witness challenges
//! inside mutually authenticated TLS, durably records exact request outcomes,
//! and refuses epoch regressions, roster-digest mismatches, forked rotation
//! cuts and conflicting retries. It contains no witness verifier mock; note
//! and strict signatures are produced by `pqvcs-kernel`.

use std::collections::BTreeMap;
use std::fmt;
use std::path::{Path, PathBuf};

use pqvcs_hosted_net::{HostedRequest, HostedResponse, PeerRole, ServiceHandler, TransportError};
use pqvcs_kernel_primitives::crypto::{KeyPair, SecretKey, SigAlgorithm};
use pqvcs_server_foundation::rec_codec::{put_b, put_n, put_u64, Reader};
use pqvcs_wire::sha384;

use crate::daemon_config::{
    create_private_dir_all, hex_array, hex_encode, load_text_config, read_bounded, write_immutable,
    write_private_atomic, DaemonError, TextConfig,
};
use crate::operators::{
    OperatorNoteComponent, OperatorNoteSignature, OperatorWitnessChallenge,
    MAX_SIGNATURES_PER_OPERATOR, MAX_STRICT_ITEMS_PER_OPERATOR,
};

/// Daemon discriminator accepted in `daemon`.
pub const WITNESS_DAEMON_KIND: &str = "witness-operator";
/// Extended strict-input request tag. A bare canonical operator challenge is
/// also accepted for interoperability with `exchange_operator_component`.
pub const WITNESS_STRICT_REQUEST_TAG: &[u8] = b"pqvcs/m8/witness-operator-strict-request/v1\0";
/// Rotation-control request tag.
pub const WITNESS_ROTATION_TAG: &[u8] = b"pqvcs/m8/witness-operator-rotation/v1\0";
/// Status response tag.
pub const WITNESS_STATUS_TAG: &[u8] = b"pqvcs/m8/witness-operator-status/v1\0";
const STATE_FILE: &str = "operator-state.bin";
const MAX_STATE_BYTES: u64 = 16 * 1024;

fn malformed(field: &'static str) -> TransportError {
    TransportError::MalformedFrame(field)
}

fn rejected(code: &'static str) -> TransportError {
    TransportError::Rejected(code.to_owned())
}

fn pb(out: &mut Vec<u8>, bytes: &[u8]) -> Result<(), TransportError> {
    put_b(out, bytes).map_err(|_| malformed("bytes"))
}
fn pn(out: &mut Vec<u8>, count: usize) -> Result<(), TransportError> {
    put_n(out, count).map_err(|_| malformed("count"))
}
fn rb(reader: &mut Reader<'_>, field: &'static str) -> Result<Vec<u8>, TransportError> {
    Ok(reader.b().map_err(|_| malformed(field))?.bytes.to_vec())
}
fn ru(reader: &mut Reader<'_>, field: &'static str) -> Result<u64, TransportError> {
    reader.u64().map_err(|_| malformed(field))
}
fn rd16(reader: &mut Reader<'_>, field: &'static str) -> Result<[u8; 16], TransportError> {
    reader.d().map_err(|_| malformed(field))
}
fn rd48(reader: &mut Reader<'_>, field: &'static str) -> Result<[u8; 48], TransportError> {
    reader.k().map_err(|_| malformed(field))
}
fn finish(reader: &Reader<'_>, len: usize) -> Result<(), TransportError> {
    if reader.pos() == len {
        Ok(())
    } else {
        Err(malformed("trailing"))
    }
}

/// One strict native-head statement input supplied by the hosted publisher.
/// The daemon signs the exact redacted statement fields; it does not invent a
/// checkpoint or substitute composite evidence for strict evidence.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StrictHeadInput {
    /// Log-domain binding.
    pub domain: [u8; 16],
    /// Log identifier.
    pub log: [u8; 16],
    /// Head kind numeric label as fixed by the publisher.
    pub kind: u64,
    /// Native tree size.
    pub size: u64,
    /// Native hash algorithm bytes.
    pub native_hash_algorithm: Vec<u8>,
    /// Native root digest bytes.
    pub native_root: Vec<u8>,
    /// Rotation cut size.
    pub cut_size: u64,
    /// Cut hash algorithm bytes.
    pub cut_hash_algorithm: Vec<u8>,
    /// Cut root digest bytes.
    pub cut_root: Vec<u8>,
    /// Published checkpoint payload hash algorithm bytes.
    pub head_payload_algorithm: Vec<u8>,
    /// Published checkpoint payload digest bytes.
    pub head_payload: Vec<u8>,
    /// Origin identity bytes.
    pub origin: Vec<u8>,
    /// Publication position.
    pub publication_position: u64,
}

impl StrictHeadInput {
    fn validate(&self) -> Result<(), TransportError> {
        let id_valid = |algorithm: &[u8], digest: &[u8]| {
            (algorithm == b"sha384" && digest.len() == 48)
                || (algorithm == b"sha512" && digest.len() == 64)
        };
        if self.domain == [0; 16]
            || self.log == [0; 16]
            || !(1..=4).contains(&self.kind)
            || self.size == 0
            || self.cut_size == 0
            || !id_valid(&self.native_hash_algorithm, &self.native_root)
            || !id_valid(&self.cut_hash_algorithm, &self.cut_root)
            || !id_valid(&self.head_payload_algorithm, &self.head_payload)
            || self.origin.is_empty()
        {
            return Err(malformed("strictInput"));
        }
        Ok(())
    }
    fn encode(&self, out: &mut Vec<u8>) -> Result<(), TransportError> {
        self.validate()?;
        pb(out, &self.domain)?;
        pb(out, &self.log)?;
        put_u64(out, self.kind);
        put_u64(out, self.size);
        pb(out, &self.native_hash_algorithm)?;
        pb(out, &self.native_root)?;
        put_u64(out, self.cut_size);
        pb(out, &self.cut_hash_algorithm)?;
        pb(out, &self.cut_root)?;
        pb(out, &self.head_payload_algorithm)?;
        pb(out, &self.head_payload)?;
        pb(out, &self.origin)?;
        put_u64(out, self.publication_position);
        Ok(())
    }
    fn decode(reader: &mut Reader<'_>) -> Result<Self, TransportError> {
        let input = Self {
            domain: rd16(reader, "domain")?,
            log: rd16(reader, "log")?,
            kind: ru(reader, "kind")?,
            size: ru(reader, "size")?,
            native_hash_algorithm: rb(reader, "nativeHashAlgorithm")?,
            native_root: rb(reader, "nativeRoot")?,
            cut_size: ru(reader, "cutSize")?,
            cut_hash_algorithm: rb(reader, "cutHashAlgorithm")?,
            cut_root: rb(reader, "cutRoot")?,
            head_payload_algorithm: rb(reader, "headPayloadAlgorithm")?,
            head_payload: rb(reader, "headPayload")?,
            origin: rb(reader, "origin")?,
            publication_position: ru(reader, "publicationPosition")?,
        };
        input.validate()?;
        Ok(input)
    }
}

/// Encodes one extended witness request.
pub fn encode_strict_request(
    challenge: &OperatorWitnessChallenge,
    strict_inputs: &[StrictHeadInput],
) -> Result<Vec<u8>, TransportError> {
    let challenge_bytes = challenge.encode_vec().map_err(|_| malformed("challenge"))?;
    if strict_inputs.len() > MAX_STRICT_ITEMS_PER_OPERATOR {
        return Err(malformed("strictInputs"));
    }
    let mut out = Vec::from(WITNESS_STRICT_REQUEST_TAG);
    pb(&mut out, &challenge_bytes)?;
    pn(&mut out, strict_inputs.len())?;
    for input in strict_inputs {
        input.encode(&mut out)?;
    }
    Ok(out)
}

fn decode_request_payload(
    payload: &[u8],
) -> Result<(OperatorWitnessChallenge, Vec<StrictHeadInput>), TransportError> {
    if payload.starts_with(WITNESS_STRICT_REQUEST_TAG) {
        let mut reader = Reader::new(payload);
        reader
            .tag(WITNESS_STRICT_REQUEST_TAG)
            .map_err(|_| malformed("tag"))?;
        let challenge_bytes = rb(&mut reader, "challenge")?;
        let count = usize::try_from(reader.n().map_err(|_| malformed("strictInputs"))?)
            .map_err(|_| malformed("strictInputs"))?;
        if count > MAX_STRICT_ITEMS_PER_OPERATOR {
            return Err(malformed("strictInputs"));
        }
        let mut inputs = Vec::with_capacity(count);
        for _ in 0..count {
            inputs.push(StrictHeadInput::decode(&mut reader)?);
        }
        finish(&reader, payload.len())?;
        let challenge = OperatorWitnessChallenge::decode_vec(&challenge_bytes)
            .map_err(|_| malformed("challenge"))?;
        Ok((challenge, inputs))
    } else {
        let challenge =
            OperatorWitnessChallenge::decode_vec(payload).map_err(|_| malformed("challenge"))?;
        Ok((challenge, Vec::new()))
    }
}

fn native_note_digest(algorithm: &[u8], note: &[u8]) -> Result<Vec<u8>, TransportError> {
    use aws_lc_rs::digest::{digest, SHA384, SHA512};
    if algorithm == b"sha384" {
        Ok(digest(&SHA384, note).as_ref().to_vec())
    } else if algorithm == b"sha512" {
        Ok(digest(&SHA512, note).as_ref().to_vec())
    } else {
        Err(malformed("nativeHashAlgorithm"))
    }
}

fn encode_typed_id(
    out: &mut Vec<u8>,
    algorithm: &[u8],
    digest_bytes: &[u8],
) -> Result<(), TransportError> {
    pb(out, algorithm)?;
    pb(out, digest_bytes)?;
    Ok(())
}

#[doc(hidden)]
pub fn encode_strict_statement(
    input: &StrictHeadInput,
    challenge: &OperatorWitnessChallenge,
    operator: [u8; 16],
    strict_key: &KeyPair,
) -> Result<Vec<u8>, TransportError> {
    if strict_key.alg() != SigAlgorithm::MlDsa87 {
        return Err(rejected("ERR_M8_WITNESS_STRICT_KEY_ABSENT"));
    }
    let key_id = strict_key.key_id();
    let mut out = Vec::from(b"pqvcs/strict-witness/v1\0".as_slice());
    // Signed header: strict profile, ML-DSA-87, exactly one component Key_ID.
    pb(&mut out, b"pqvcs-profile-strict-v1")?;
    pb(&mut out, b"ML-DSA-87")?;
    pn(&mut out, 1)?;
    pb(&mut out, key_id.as_bytes())?;
    pb(&mut out, &operator)?;
    put_u64(&mut out, challenge.roster_epoch);
    pb(&mut out, &input.domain)?;
    pb(&mut out, &input.log)?;
    put_u64(&mut out, input.kind);
    put_u64(&mut out, input.size);
    encode_typed_id(&mut out, &input.native_hash_algorithm, &input.native_root)?;
    put_u64(&mut out, input.cut_size);
    encode_typed_id(&mut out, &input.cut_hash_algorithm, &input.cut_root)?;
    encode_typed_id(&mut out, &input.head_payload_algorithm, &input.head_payload)?;
    pb(&mut out, &input.origin)?;
    put_u64(&mut out, input.publication_position);
    let note_digest = native_note_digest(&input.native_hash_algorithm, &challenge.note_text)?;
    pb(&mut out, &note_digest)?;
    Ok(out)
}

fn encode_strict_item(
    payload: &[u8],
    signature: &pqvcs_kernel_primitives::crypto::Signature,
) -> Result<Vec<u8>, TransportError> {
    let mut out = Vec::new();
    pb(&mut out, payload)?;
    pb(&mut out, signature.alg().id())?;
    pb(&mut out, signature.bytes())?;
    Ok(out)
}

struct EpochKeys {
    roster_digest: [u8; 48],
    note_signers: Vec<(Vec<u8>, KeyPair)>,
    strict_signer: Option<KeyPair>,
}

impl fmt::Debug for EpochKeys {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("EpochKeys")
            .field("note_signer_count", &self.note_signers.len())
            .field("strict_signer", &self.strict_signer.is_some())
            .finish_non_exhaustive()
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct DurableState {
    active_epoch: u64,
    rotation_floor_digest: [u8; 48],
    response_count: u64,
}

impl DurableState {
    fn encode(&self) -> Vec<u8> {
        let mut out = Vec::from(b"pqvcs/m8/witness-state/v1\0".as_slice());
        put_u64(&mut out, self.active_epoch);
        let _ = put_b(&mut out, &self.rotation_floor_digest);
        put_u64(&mut out, self.response_count);
        out
    }
    fn decode(bytes: &[u8]) -> Result<Self, TransportError> {
        let mut reader = Reader::new(bytes);
        reader
            .tag(b"pqvcs/m8/witness-state/v1\0")
            .map_err(|_| malformed("state"))?;
        let active_epoch = ru(&mut reader, "activeEpoch")?;
        let rotation_floor_digest = rd48(&mut reader, "rotationFloor")?;
        let response_count = ru(&mut reader, "responseCount")?;
        finish(&reader, bytes.len())?;
        Ok(Self {
            active_epoch,
            rotation_floor_digest,
            response_count,
        })
    }
}

/// Parsed production witness-operator configuration. Secret keys are loaded
/// but never printed or persisted in any additional representation.
pub struct WitnessOperatorDaemon {
    operator: [u8; 16],
    logical_id: String,
    key_custody: String,
    failure_domain: String,
    storage_dir: PathBuf,
    epochs: BTreeMap<u64, EpochKeys>,
    state: DurableState,
}

impl fmt::Debug for WitnessOperatorDaemon {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("WitnessOperatorDaemon")
            .field("operator", &hex_encode(&self.operator))
            .field("logical_id", &self.logical_id)
            .field("key_custody", &self.key_custody)
            .field("failure_domain", &self.failure_domain)
            .field("active_epoch", &self.state.active_epoch)
            .finish_non_exhaustive()
    }
}

fn resolve(root: &Path, text: &str) -> PathBuf {
    let path = Path::new(text);
    if path.is_absolute() {
        path.to_path_buf()
    } else {
        root.join(path)
    }
}

#[doc(hidden)]
pub fn load_keypair(path: &Path) -> Result<KeyPair, DaemonError> {
    let bytes = read_bounded(path, 32 * 1024).map_err(|error| {
        DaemonError::new(
            error.code(),
            format!("witness secret key: {}", error.detail),
        )
    })?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let metadata = std::fs::metadata(path).map_err(|error| {
            DaemonError::new(
                "ERR_M8_DAEMON_IO",
                format!("{}: {}", path.display(), error.kind()),
            )
        })?;
        if metadata.permissions().mode() & 0o077 != 0 {
            return Err(DaemonError::new(
                "ERR_M8_DAEMON_PERMISSION",
                format!(
                    "{}: witness key is readable by group or others",
                    path.display()
                ),
            ));
        }
    }
    let text = String::from_utf8(bytes)
        .map_err(|_| DaemonError::new("ERR_M8_WITNESS_KEY", "secret key is not UTF-8"))?;
    let (secret, pair) = SecretKey::from_text_with_key_pair(&text)
        .map_err(|_| DaemonError::new("ERR_M8_WITNESS_KEY", "invalid exportable secret key"))?;
    drop(secret);
    Ok(pair)
}

fn parse_epoch_keys(
    config: &TextConfig,
    root: &Path,
    epoch: u64,
) -> Result<EpochKeys, DaemonError> {
    let prefix = format!("witness.epoch.{epoch}.");
    let digest_text = config
        .one(&format!("{prefix}roster_digest"))
        .map_err(|_| DaemonError::new("ERR_M8_WITNESS_CONFIG", "epoch roster digest absent"))?;
    let roster_digest = hex_array::<48>(digest_text, "epoch roster digest")?;
    let mut note_signers = Vec::new();
    for index in 1..=MAX_SIGNATURES_PER_OPERATOR {
        let label_key = format!("{prefix}key.{index}.label");
        if !config.contains(&label_key) {
            break;
        }
        let label = config
            .one(&label_key)
            .map_err(|_| DaemonError::new("ERR_M8_WITNESS_CONFIG", "note key label"))?;
        if label.is_empty()
            || label.len() > 128
            || label.bytes().any(|byte| byte.is_ascii_whitespace())
        {
            return Err(DaemonError::new(
                "ERR_M8_WITNESS_CONFIG",
                "note key label shape",
            ));
        }
        let key_path = resolve(
            root,
            config
                .one(&format!("{prefix}key.{index}.secret_file"))
                .map_err(|_| DaemonError::new("ERR_M8_WITNESS_CONFIG", "note key path"))?,
        );
        note_signers.push((label.as_bytes().to_vec(), load_keypair(&key_path)?));
    }
    if note_signers.is_empty() {
        return Err(DaemonError::new(
            "ERR_M8_WITNESS_CONFIG",
            "epoch has no note key",
        ));
    }
    let strict_signer = if let Some(path_text) = config
        .optional_one(&format!("{prefix}strict_secret_file"))
        .map_err(|_| DaemonError::new("ERR_M8_WITNESS_CONFIG", "strict key path"))?
    {
        let key = load_keypair(&resolve(root, path_text))?;
        if key.alg() != SigAlgorithm::MlDsa87 {
            return Err(DaemonError::new(
                "ERR_M8_WITNESS_CONFIG",
                "strict signer is not ML-DSA-87",
            ));
        }
        Some(key)
    } else {
        None
    };
    Ok(EpochKeys {
        roster_digest,
        note_signers,
        strict_signer,
    })
}

impl WitnessOperatorDaemon {
    /// Loads a witness operator and reconciles its durable epoch state.
    pub fn load(
        config_path: &Path,
        logical_id: String,
        key_custody: String,
        failure_domain: String,
        storage_dir: PathBuf,
    ) -> Result<Self, DaemonError> {
        let (config, root) = load_text_config(config_path)?;
        let operator = hex_array::<16>(
            config
                .one("witness.operator_id")
                .map_err(|_| DaemonError::new("ERR_M8_WITNESS_CONFIG", "operator id absent"))?,
            "witness.operator_id",
        )?;
        if operator == [0; 16] {
            return Err(DaemonError::new(
                "ERR_M8_WITNESS_CONFIG",
                "operator id is zero",
            ));
        }
        let mut epochs = BTreeMap::new();
        for epoch in 0..=2u64 {
            epochs.insert(epoch, parse_epoch_keys(&config, &root, epoch)?);
        }
        create_private_dir_all(&storage_dir)?;
        let state_path = storage_dir.join(STATE_FILE);
        let state = match read_bounded(&state_path, MAX_STATE_BYTES) {
            Ok(bytes) => {
                let state = DurableState::decode(&bytes)
                    .map_err(|_| DaemonError::new("ERR_M8_WITNESS_STATE", "state malformed"))?;
                if !epochs.contains_key(&state.active_epoch) {
                    return Err(DaemonError::new(
                        "ERR_M8_WITNESS_STATE",
                        "active epoch is not configured",
                    ));
                }
                state
            }
            Err(_) => {
                let state = DurableState {
                    active_epoch: 0,
                    rotation_floor_digest: [0; 48],
                    response_count: 0,
                };
                write_private_atomic(&state_path, &state.encode())?;
                state
            }
        };
        Ok(Self {
            operator,
            logical_id,
            key_custody,
            failure_domain,
            storage_dir,
            epochs,
            state,
        })
    }

    /// Stable operator identifier.
    pub const fn operator(&self) -> &[u8; 16] {
        &self.operator
    }
    /// Active epoch from durable state.
    pub const fn active_epoch(&self) -> u64 {
        self.state.active_epoch
    }

    fn state_path(&self) -> PathBuf {
        self.storage_dir.join(STATE_FILE)
    }

    fn response_path(&self, request_id: &[u8]) -> PathBuf {
        self.storage_dir
            .join("responses")
            .join(hex_encode(&sha384(request_id)))
    }

    fn persist_state(&self) -> Result<(), TransportError> {
        write_private_atomic(&self.state_path(), &self.state.encode())
            .map_err(|_| rejected("ERR_M8_WITNESS_STATE_UNAVAILABLE"))
    }

    fn lookup_exact_response(
        &self,
        request_id: &[u8],
        payload: &[u8],
    ) -> Result<Option<Vec<u8>>, TransportError> {
        let path = self.response_path(request_id);
        let bytes = match read_bounded(&path, 1_048_576) {
            Ok(bytes) => bytes,
            Err(_) => return Ok(None),
        };
        let mut reader = Reader::new(&bytes);
        reader
            .tag(b"pqvcs/m8/witness-response/v1\0")
            .map_err(|_| rejected("ERR_M8_WITNESS_RESPONSE_STORE_CORRUPT"))?;
        let stored_payload_hash = rd48(&mut reader, "payloadHash")?;
        let response = rb(&mut reader, "response")?;
        finish(&reader, bytes.len())?;
        if stored_payload_hash != sha384(payload) {
            return Err(rejected("ERR_M8_WITNESS_REQUEST_CONFLICT"));
        }
        Ok(Some(response))
    }

    fn store_response(
        &self,
        request_id: &[u8],
        payload: &[u8],
        response: &[u8],
    ) -> Result<(), TransportError> {
        let mut record = Vec::from(b"pqvcs/m8/witness-response/v1\0".as_slice());
        pb(&mut record, &sha384(payload))?;
        pb(&mut record, response)?;
        let created = write_immutable(&self.response_path(request_id), &record, true)
            .map_err(|_| rejected("ERR_M8_WITNESS_RESPONSE_STORE_UNAVAILABLE"))?;
        if !created && self.lookup_exact_response(request_id, payload)?.as_deref() != Some(response)
        {
            return Err(rejected("ERR_M8_WITNESS_REQUEST_CONFLICT"));
        }
        Ok(())
    }

    fn sign_challenge(
        &self,
        challenge: &OperatorWitnessChallenge,
        strict_inputs: &[StrictHeadInput],
    ) -> Result<Vec<u8>, TransportError> {
        let active = self.state.active_epoch;
        if challenge.roster_epoch != active {
            return Err(rejected("ERR_M8_WITNESS_EPOCH_MISMATCH"));
        }
        let epoch = self
            .epochs
            .get(&active)
            .ok_or_else(|| rejected("ERR_M8_WITNESS_CONFIG"))?;
        if challenge.roster_digest != epoch.roster_digest {
            return Err(rejected("ERR_M8_WITNESS_ROSTER_MISMATCH"));
        }
        if challenge.strict_head_count as usize != strict_inputs.len() {
            return Err(rejected("ERR_M8_WITNESS_STRICT_COUNT"));
        }
        if challenge.service_time.start_ms() == 0 || challenge.service_time.end_ms() == 0 {
            return Err(rejected("ERR_M8_WITNESS_TIME_UNKNOWN"));
        }

        let mut signatures = Vec::new();
        for (label, key) in &epoch.note_signers {
            let signature = key
                .sign(&challenge.note_text)
                .map_err(|_| rejected("ERR_M8_WITNESS_SIGNING_UNAVAILABLE"))?;
            signatures.push(OperatorNoteSignature {
                signer_label: label.clone(),
                signature: signature.bytes().to_vec(),
            });
        }
        signatures.sort();
        if signatures.len() > MAX_SIGNATURES_PER_OPERATOR {
            return Err(rejected("ERR_M8_WITNESS_SIGNATURE_COUNT"));
        }

        let strict_key = epoch
            .strict_signer
            .as_ref()
            .or_else(|| {
                epoch
                    .note_signers
                    .iter()
                    .find_map(|(_label, key)| (key.alg() == SigAlgorithm::MlDsa87).then_some(key))
            })
            .ok_or_else(|| rejected("ERR_M8_WITNESS_STRICT_KEY_ABSENT"))?;
        let mut strict_items = Vec::new();
        for input in strict_inputs {
            let payload = encode_strict_statement(input, challenge, self.operator, strict_key)?;
            let signature = strict_key
                .sign(&payload)
                .map_err(|_| rejected("ERR_M8_WITNESS_STRICT_SIGNING_UNAVAILABLE"))?;
            strict_items.push(encode_strict_item(&payload, &signature)?);
        }

        let component = OperatorNoteComponent {
            operator: self.operator,
            roster_epoch: challenge.roster_epoch,
            roster_digest: challenge.roster_digest,
            observed: challenge.service_time,
            signatures,
            strict_items,
        };
        component
            .encode_vec()
            .map_err(|_| rejected("ERR_M8_WITNESS_COMPONENT_ENCODE"))
    }

    fn handle_submit(&self, request: &HostedRequest) -> Result<HostedResponse, TransportError> {
        if let Some(response) = self.lookup_exact_response(&request.request_id, &request.payload)? {
            return HostedResponse::new(request.request_id.clone(), "host-inert-retry", response);
        }
        let (challenge, strict_inputs) = decode_request_payload(&request.payload)?;
        let response = self.sign_challenge(&challenge, &strict_inputs)?;
        self.store_response(&request.request_id, &request.payload, &response)?;
        HostedResponse::accepted(request.request_id.clone(), response)
    }

    fn decode_rotation(payload: &[u8]) -> Result<(u64, u64, [u8; 48], [u8; 48]), TransportError> {
        let mut reader = Reader::new(payload);
        reader
            .tag(WITNESS_ROTATION_TAG)
            .map_err(|_| malformed("rotation tag"))?;
        let target_epoch = ru(&mut reader, "targetEpoch")?;
        let cut_size = ru(&mut reader, "cutSize")?;
        let cut_root = rd48(&mut reader, "cutRoot")?;
        let predecessor_floor = rd48(&mut reader, "predecessorFloor")?;
        finish(&reader, payload.len())?;
        Ok((target_epoch, cut_size, cut_root, predecessor_floor))
    }

    /// Encodes a rotation-control request for tests and local operators.
    pub fn encode_rotation_request(
        target_epoch: u64,
        cut_size: u64,
        cut_root: [u8; 48],
        predecessor_floor: [u8; 48],
    ) -> Vec<u8> {
        let mut out = Vec::from(WITNESS_ROTATION_TAG);
        put_u64(&mut out, target_epoch);
        put_u64(&mut out, cut_size);
        let _ = put_b(&mut out, &cut_root);
        let _ = put_b(&mut out, &predecessor_floor);
        out
    }

    fn handle_status_or_rotation(
        &mut self,
        request: &HostedRequest,
    ) -> Result<HostedResponse, TransportError> {
        if request.payload.is_empty() {
            let mut out = Vec::from(WITNESS_STATUS_TAG);
            pb(&mut out, &self.operator)?;
            put_u64(&mut out, self.state.active_epoch);
            pb(&mut out, self.logical_id.as_bytes())?;
            pb(&mut out, self.key_custody.as_bytes())?;
            pb(&mut out, self.failure_domain.as_bytes())?;
            pb(&mut out, &self.state.rotation_floor_digest)?;
            return HostedResponse::accepted(request.request_id.clone(), out);
        }
        if let Some(response) = self.lookup_exact_response(&request.request_id, &request.payload)? {
            return HostedResponse::new(request.request_id.clone(), "host-inert-retry", response);
        }
        let (target_epoch, cut_size, cut_root, predecessor_floor) =
            Self::decode_rotation(&request.payload)?;
        if target_epoch <= self.state.active_epoch {
            return Err(rejected("ERR_M8_WITNESS_EPOCH_REGRESSION"));
        }
        if target_epoch != self.state.active_epoch.saturating_add(1) || target_epoch > 2 {
            return Err(rejected("ERR_M8_WITNESS_EPOCH_SKIP"));
        }
        if cut_size == 0 || cut_root == [0; 48] {
            return Err(rejected("ERR_M8_WITNESS_ROTATION_CUT_INVALID"));
        }
        if predecessor_floor != self.state.rotation_floor_digest {
            return Err(rejected("ERR_M8_WITNESS_ROTATION_FORK"));
        }
        let floor_statement = {
            let mut bytes = Vec::from(b"pqvcs/m8/witness-rotation-floor/v1\0".as_slice());
            put_u64(&mut bytes, target_epoch);
            put_u64(&mut bytes, cut_size);
            let _ = put_b(&mut bytes, &cut_root);
            bytes
        };
        self.state.rotation_floor_digest = sha384(&floor_statement);
        self.state.active_epoch = target_epoch;
        self.state.response_count = self.state.response_count.saturating_add(1);
        self.persist_state()?;
        let mut response = Vec::from(WITNESS_ROTATION_TAG);
        put_u64(&mut response, target_epoch);
        pb(&mut response, &self.state.rotation_floor_digest)?;
        self.store_response(&request.request_id, &request.payload, &response)?;
        HostedResponse::accepted(request.request_id.clone(), response)
    }
}

/// Mutex-serialized witness service used by the binary. Transport challenge
/// and request authentication happen before this point.
pub struct WitnessOperatorService(std::sync::Mutex<WitnessOperatorDaemon>);

impl WitnessOperatorService {
    /// Creates a serialized service.
    pub fn new(daemon: WitnessOperatorDaemon) -> Self {
        Self(std::sync::Mutex::new(daemon))
    }
    /// Returns the active epoch without exposing key material.
    pub fn active_epoch(&self) -> u64 {
        self.0
            .lock()
            .map(|daemon| daemon.active_epoch())
            .unwrap_or(u64::MAX)
    }
}

impl ServiceHandler for WitnessOperatorService {
    fn handle(
        &self,
        role: PeerRole,
        request: HostedRequest,
    ) -> Result<HostedResponse, TransportError> {
        self.handle_authenticated(role, "", request)
    }

    fn handle_authenticated(
        &self,
        _role: PeerRole,
        _identity: &str,
        request: HostedRequest,
    ) -> Result<HostedResponse, TransportError> {
        if _role != PeerRole::Operator {
            return Err(TransportError::ScopeDenied);
        }
        let mut daemon = self
            .0
            .lock()
            .map_err(|_| rejected("ERR_M8_WITNESS_STATE_UNAVAILABLE"))?;
        match request.operation.as_str() {
            "witness-submit" => daemon.handle_submit(&request),
            "witness-status" => daemon.handle_status_or_rotation(&request),
            _ => Err(TransportError::UnknownFrame),
        }
    }
}
