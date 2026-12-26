//! Strict, verification-only HSS with exactly one LMS level.
//!
//! This module implements the fixed SHA-256 parameter combination selected for
//! strict M4 roots: HSS `L = 1`, `LMS_SHA256_M32_H15` (type 7) and
//! `LMOTS_SHA256_N32_W8` (type 4), as defined by RFC 8554 and approved by
//! NIST SP 800-208.  It deliberately has no key-generation or signing API, no
//! XMSS support and no algorithm negotiation or fallback.  The only primitive
//! provider used is `aws-lc-rs`, and the only primitive requested from it is
//! SHA-256.
//!
//! Both XDR inputs are fixed-size for this parameter pair: the public key is
//! exactly 60 bytes and the signature is exactly 1,616 bytes.  Parsing refuses
//! trailing bytes, truncation, wrong type codes and leaf indices outside
//! `0..32768`.  Verification itself is allocation-free in this crate: copies
//! are bounded to those fixed byte widths, and message bytes are streamed into
//! the provider's incremental SHA-256 context.

use aws_lc_rs::digest;
use pqvcs_server_error::impl_positioned_error;

/// HSS level count admitted by this strict verifier.
pub const HSS_L1_LEVELS: u32 = 1;
/// HSS signed-public-key count admitted for `L = 1`.
pub const HSS_L1_NSPK: u32 = 0;
/// RFC 8554 / SP 800-208 type code for `LMS_SHA256_M32_H15`.
pub const LMS_SHA256_M32_H15_TYPE: u32 = 7;
/// RFC 8554 / SP 800-208 type code for `LMOTS_SHA256_N32_W8`.
pub const LMOTS_SHA256_N32_W8_TYPE: u32 = 4;
/// Exact byte length of the strict HSS L=1 public key.
pub const HSS_L1_PUBLIC_KEY_LEN: usize = 60;
/// Exact byte length of the strict HSS L=1 signature.
pub const HSS_L1_SIGNATURE_LEN: usize = 1_616;
/// Number of leaves in the H15 LMS tree.  Valid `q` values are below this.
pub const HSS_L1_LEAVES: u32 = 32_768;
/// Offset of the LMS type code in the strict HSS signature.
pub const HSS_L1_SIGNATURE_LMS_TYPE_OFFSET: usize = 1_132;
/// Offset of the LMS type code in the strict HSS public key.
pub const HSS_L1_PUBLIC_KEY_LMS_TYPE_OFFSET: usize = 4;
/// Offset of the LM-OTS type code in both strict XDR objects after their
/// respective first type/level field.
pub const HSS_L1_LMOTS_TYPE_OFFSET: usize = 8;

const N32: usize = 32;
const LMOTS_P: usize = 34;
const TREE_HEIGHT: usize = 15;
const TREE_LEAF_BASE: u32 = 32_768;
const W8_CHAIN_END: u8 = u8::MAX;

#[doc(hidden)]
pub const SIG_Q_OFFSET: usize = 4;
const SIG_RANDOMIZER_START: usize = 12;
const SIG_RANDOMIZER_END: usize = 44;
const SIG_CHAINS_START: usize = 44;
const SIG_CHAINS_END: usize = 1_132;
const SIG_PATH_START: usize = 1_136;

const PK_I_START: usize = 12;
const PK_I_END: usize = 28;
const PK_ROOT_START: usize = 28;
const PK_ROOT_END: usize = 60;

const D_MESG: u16 = 0x8181;
const D_PBLC: u16 = 0x8080;
const D_LEAF: u16 = 0x8282;
const D_INTR: u16 = 0x8383;

/// The classification of a strict HSS L=1 verification failure.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum HssL1ErrorKind {
    /// Input ended before the fixed-width XDR object was complete.
    Truncated,
    /// Bytes remained after the fixed-width XDR object.
    TrailingBytes,
    /// A level, LMS type or LM-OTS type was not the single admitted value.
    InvalidType,
    /// The signature's leaf index `q` was not below [`HSS_L1_LEAVES`].
    LeafIndexOutOfRange,
    /// The input was well formed but the cryptographic root did not match.
    SignatureMismatch,
}

impl HssL1ErrorKind {
    /// Stable machine-readable refusal code.
    pub const fn code(self) -> &'static str {
        match self {
            Self::Truncated => "ERR_HSS_L1_TRUNCATED",
            Self::TrailingBytes => "ERR_HSS_L1_TRAILING_BYTES",
            Self::InvalidType => "ERR_HSS_L1_INVALID_TYPE",
            Self::LeafIndexOutOfRange => "ERR_HSS_L1_LEAF_INDEX_OUT_OF_RANGE",
            Self::SignatureMismatch => "ERR_HSS_L1_SIGNATURE_MISMATCH",
        }
    }
}

/// A deterministic strict HSS L=1 parse or verification failure.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HssL1Error {
    /// Failure classification.
    pub kind: HssL1ErrorKind,
    /// Zero-based byte offset decisive for the failure, when meaningful.
    pub offset: usize,
    /// Stable field name in the HSS/LMS/LM-OTS XDR structure.
    pub field: &'static str,
}

impl_positioned_error!(HssL1Error, offset, "{} in {} at byte {}");

impl HssL1Error {
    /// Stable machine-readable refusal code.
    pub const fn code(&self) -> &'static str {
        self.kind.code()
    }

    #[doc(hidden)]
    pub const fn new(kind: HssL1ErrorKind, field: &'static str, offset: usize) -> Self {
        Self {
            kind,
            offset,
            field,
        }
    }
}

fn exact_len(bytes: &[u8], exact: usize, field: &'static str) -> Result<(), HssL1Error> {
    if bytes.len() < exact {
        return Err(HssL1Error::new(
            HssL1ErrorKind::Truncated,
            field,
            bytes.len(),
        ));
    }
    if bytes.len() > exact {
        return Err(HssL1Error::new(
            HssL1ErrorKind::TrailingBytes,
            "trailing",
            exact,
        ));
    }
    Ok(())
}

fn truncated(field: &'static str, len: usize) -> HssL1Error {
    HssL1Error::new(HssL1ErrorKind::Truncated, field, len)
}

fn fixed<const N: usize>(
    bytes: &[u8],
    start: usize,
    end: usize,
    field: &'static str,
) -> Result<[u8; N], HssL1Error> {
    bytes
        .get(start..end)
        .and_then(|slice| <&[u8] as TryInto<[u8; N]>>::try_into(slice).ok())
        .ok_or_else(|| truncated(field, bytes.len()))
}

fn u32_at(bytes: &[u8], start: usize, end: usize, field: &'static str) -> Result<u32, HssL1Error> {
    Ok(u32::from_be_bytes(fixed(bytes, start, end, field)?))
}

fn require_type(
    actual: u32,
    expected: u32,
    field: &'static str,
    offset: usize,
) -> Result<(), HssL1Error> {
    if actual == expected {
        Ok(())
    } else {
        Err(HssL1Error::new(HssL1ErrorKind::InvalidType, field, offset))
    }
}

/// A parsed strict HSS L=1 public key.
///
/// The type codes are not stored because decoding admits only
/// `N(1) || N(7) || N(4)`: one HSS level, `LMS_SHA256_M32_H15` and
/// `LMOTS_SHA256_N32_W8`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HssL1PublicKey {
    identifier: [u8; 16],
    root: [u8; N32],
}

impl HssL1PublicKey {
    /// Strictly decodes the exact 60-byte HSS L=1 public-key XDR form.
    pub fn decode(bytes: &[u8]) -> Result<Self, HssL1Error> {
        exact_len(bytes, HSS_L1_PUBLIC_KEY_LEN, "hss.publicKey")?;
        let levels = u32_at(bytes, 0, 4, "hss.levels")?;
        require_type(levels, HSS_L1_LEVELS, "hss.levels", 0)?;
        let lms_type = u32_at(bytes, 4, 8, "lms.type")?;
        require_type(
            lms_type,
            LMS_SHA256_M32_H15_TYPE,
            "lms.type",
            HSS_L1_PUBLIC_KEY_LMS_TYPE_OFFSET,
        )?;
        let lmots_type = u32_at(bytes, 8, 12, "lmots.type")?;
        require_type(
            lmots_type,
            LMOTS_SHA256_N32_W8_TYPE,
            "lmots.type",
            HSS_L1_LMOTS_TYPE_OFFSET,
        )?;
        Ok(Self {
            identifier: fixed(bytes, PK_I_START, PK_I_END, "lms.I")?,
            root: fixed(bytes, PK_ROOT_START, PK_ROOT_END, "lms.T1")?,
        })
    }

    /// The 16-byte LMS tree identifier `I`.
    pub const fn identifier(&self) -> &[u8; 16] {
        &self.identifier
    }

    /// The 32-byte LMS root value `T[1]`.
    pub const fn root(&self) -> &[u8; N32] {
        &self.root
    }

    /// Reconstructs the exact strict XDR public-key bytes.
    pub fn encode(&self) -> [u8; HSS_L1_PUBLIC_KEY_LEN] {
        let mut out = [0u8; HSS_L1_PUBLIC_KEY_LEN];
        out[0..4].copy_from_slice(&HSS_L1_LEVELS.to_be_bytes());
        out[4..8].copy_from_slice(&LMS_SHA256_M32_H15_TYPE.to_be_bytes());
        out[8..12].copy_from_slice(&LMOTS_SHA256_N32_W8_TYPE.to_be_bytes());
        out[12..28].copy_from_slice(&self.identifier);
        out[28..60].copy_from_slice(&self.root);
        out
    }
}

/// A parsed strict HSS L=1 signature.
///
/// Storage is fixed and bounded.  The admitted encoding is
/// `N(0) || N(q) || lmots_signature || N(7) || path[0..14]`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HssL1Signature {
    q: u32,
    randomizer: [u8; N32],
    chains: [[u8; N32]; LMOTS_P],
    path: [[u8; N32]; TREE_HEIGHT],
}

impl HssL1Signature {
    /// Strictly decodes the exact 1,616-byte HSS L=1 signature XDR form.
    pub fn decode(bytes: &[u8]) -> Result<Self, HssL1Error> {
        exact_len(bytes, HSS_L1_SIGNATURE_LEN, "hss.signature")?;
        let nspk = u32_at(bytes, 0, 4, "hss.nspk")?;
        require_type(nspk, HSS_L1_NSPK, "hss.nspk", 0)?;
        let q = u32_at(bytes, SIG_Q_OFFSET, 8, "hss.q")?;
        if q >= HSS_L1_LEAVES {
            return Err(HssL1Error::new(
                HssL1ErrorKind::LeafIndexOutOfRange,
                "hss.q",
                SIG_Q_OFFSET,
            ));
        }
        let lmots_type = u32_at(bytes, 8, 12, "lmots.type")?;
        require_type(
            lmots_type,
            LMOTS_SHA256_N32_W8_TYPE,
            "lmots.type",
            HSS_L1_LMOTS_TYPE_OFFSET,
        )?;
        let lms_type = u32_at(
            bytes,
            HSS_L1_SIGNATURE_LMS_TYPE_OFFSET,
            SIG_PATH_START,
            "lms.type",
        )?;
        require_type(
            lms_type,
            LMS_SHA256_M32_H15_TYPE,
            "lms.type",
            HSS_L1_SIGNATURE_LMS_TYPE_OFFSET,
        )?;

        let randomizer = fixed(bytes, SIG_RANDOMIZER_START, SIG_RANDOMIZER_END, "lmots.C")?;
        let chain_bytes = bytes
            .get(SIG_CHAINS_START..SIG_CHAINS_END)
            .ok_or_else(|| truncated("lmots.y", bytes.len()))?;
        let mut chains = [[0u8; N32]; LMOTS_P];
        for (chain, source) in chains.iter_mut().zip(chain_bytes.as_chunks::<N32>().0) {
            *chain = *source;
        }
        let path_bytes = bytes
            .get(SIG_PATH_START..HSS_L1_SIGNATURE_LEN)
            .ok_or_else(|| truncated("lms.path", bytes.len()))?;
        let mut path = [[0u8; N32]; TREE_HEIGHT];
        for (node, source) in path.iter_mut().zip(path_bytes.as_chunks::<N32>().0) {
            *node = *source;
        }
        Ok(Self {
            q,
            randomizer,
            chains,
            path,
        })
    }

    /// The LMS leaf index, guaranteed to be below [`HSS_L1_LEAVES`].
    pub const fn q(&self) -> u32 {
        self.q
    }

    /// The 32-byte LM-OTS randomizer `C`.
    pub const fn randomizer(&self) -> &[u8; N32] {
        &self.randomizer
    }

    /// Verifies this parsed signature against a parsed public key.
    pub fn verify(&self, public_key: &HssL1PublicKey, message: &[u8]) -> Result<(), HssL1Error> {
        verify_hss_l1_decoded(public_key, message, self)
    }
}

fn finish32(ctx: digest::Context) -> [u8; N32] {
    let digest = ctx.finish();
    let mut out = [0u8; N32];
    out.copy_from_slice(digest.as_ref());
    out
}

fn sha256_parts(parts: &[&[u8]]) -> [u8; N32] {
    let mut ctx = digest::Context::new(&digest::SHA256);
    for part in parts {
        ctx.update(part);
    }
    finish32(ctx)
}

fn chain_step(identifier: &[u8; 16], q: u32, chain: u16, step: u8, value: &[u8; N32]) -> [u8; N32] {
    let q_bytes = q.to_be_bytes();
    let chain_bytes = chain.to_be_bytes();
    let step_byte = [step];
    sha256_parts(&[identifier, &q_bytes, &chain_bytes, &step_byte, value])
}

fn checksum(q: &[u8; N32]) -> u16 {
    q.iter().fold(0u16, |sum, digit| {
        sum.saturating_add(u16::from(u8::MAX).saturating_sub(u16::from(*digit)))
    })
}

fn lmots_public_candidate(
    public_key: &HssL1PublicKey,
    message: &[u8],
    signature: &HssL1Signature,
) -> [u8; N32] {
    let q_bytes = signature.q.to_be_bytes();
    let domain = D_MESG.to_be_bytes();
    let mut ctx = digest::Context::new(&digest::SHA256);
    ctx.update(public_key.identifier());
    ctx.update(&q_bytes);
    ctx.update(&domain);
    ctx.update(&signature.randomizer);
    ctx.update(message);
    let message_digest = finish32(ctx);

    let mut digits = [0u8; LMOTS_P];
    for (slot, byte) in digits.iter_mut().zip(message_digest.iter()) {
        *slot = *byte;
    }
    let [checksum_hi, checksum_lo] = checksum(&message_digest).to_be_bytes();
    if let Some(slot) = digits.get_mut(32) {
        *slot = checksum_hi;
    }
    if let Some(slot) = digits.get_mut(33) {
        *slot = checksum_lo;
    }

    let mut completed = [[0u8; N32]; LMOTS_P];
    for (chain_index, ((out, chain_start), digit)) in completed
        .iter_mut()
        .zip(signature.chains.iter())
        .zip(digits.iter())
        .enumerate()
    {
        let mut value = *chain_start;
        let mut step = *digit;
        while step < W8_CHAIN_END {
            value = chain_step(
                public_key.identifier(),
                signature.q,
                chain_index as u16,
                step,
                &value,
            );
            step = step.saturating_add(1);
        }
        *out = value;
    }

    let public_domain = D_PBLC.to_be_bytes();
    let mut ctx = digest::Context::new(&digest::SHA256);
    ctx.update(public_key.identifier());
    ctx.update(&q_bytes);
    ctx.update(&public_domain);
    for value in &completed {
        ctx.update(value);
    }
    finish32(ctx)
}

fn merkle_node(
    identifier: &[u8; 16],
    node: u32,
    domain: u16,
    left: &[u8; N32],
    right: Option<&[u8; N32]>,
) -> [u8; N32] {
    let node_bytes = node.to_be_bytes();
    let domain_bytes = domain.to_be_bytes();
    match right {
        Some(right) => sha256_parts(&[identifier, &node_bytes, &domain_bytes, left, right]),
        None => sha256_parts(&[identifier, &node_bytes, &domain_bytes, left]),
    }
}

fn lms_root_candidate(
    public_key: &HssL1PublicKey,
    message: &[u8],
    signature: &HssL1Signature,
) -> [u8; N32] {
    let ots_candidate = lmots_public_candidate(public_key, message, signature);
    let mut node_num = TREE_LEAF_BASE.saturating_add(signature.q);
    let mut value = merkle_node(
        public_key.identifier(),
        node_num,
        D_LEAF,
        &ots_candidate,
        None,
    );
    for sibling in &signature.path {
        let parent = node_num / 2;
        value = if node_num.is_multiple_of(2) {
            merkle_node(
                public_key.identifier(),
                parent,
                D_INTR,
                &value,
                Some(sibling),
            )
        } else {
            merkle_node(
                public_key.identifier(),
                parent,
                D_INTR,
                sibling,
                Some(&value),
            )
        };
        node_num = parent;
    }
    value
}

fn same32(left: &[u8; N32], right: &[u8; N32]) -> bool {
    let mut diff = 0u8;
    for (a, b) in left.iter().zip(right.iter()) {
        diff |= *a ^ *b;
    }
    diff == 0
}

/// Verifies a parsed strict HSS L=1 signature.
///
/// This function performs every XDR, type-code, `q`-bound and cryptographic
/// check.  It never mutates signer state because no signer exists in this
/// crate; verification of the same bytes is deterministic and repeatable.
pub fn verify_hss_l1_decoded(
    public_key: &HssL1PublicKey,
    message: &[u8],
    signature: &HssL1Signature,
) -> Result<(), HssL1Error> {
    let candidate = lms_root_candidate(public_key, message, signature);
    if same32(&candidate, public_key.root()) {
        Ok(())
    } else {
        Err(HssL1Error::new(
            HssL1ErrorKind::SignatureMismatch,
            "lms.T1",
            PK_ROOT_START,
        ))
    }
}

/// Strictly decodes both XDR objects and verifies an HSS L=1 signature.
///
/// `public_key` must be exactly [`HSS_L1_PUBLIC_KEY_LEN`] bytes and
/// `signature` exactly [`HSS_L1_SIGNATURE_LEN`] bytes.  Additional input bytes
/// are never ignored: they are [`HssL1ErrorKind::TrailingBytes`].
pub fn verify_hss_l1(
    public_key: &[u8],
    message: &[u8],
    signature: &[u8],
) -> Result<(), HssL1Error> {
    let public_key = HssL1PublicKey::decode(public_key)?;
    let signature = HssL1Signature::decode(signature)?;
    verify_hss_l1_decoded(&public_key, message, &signature)
}

/// Zero-sized verifier object for callers that prefer a typed boundary.
#[derive(Debug, Clone, Copy, Default)]
pub struct StrictHssL1Verifier;

impl StrictHssL1Verifier {
    /// Constructs the stateless strict verifier.
    pub const fn new() -> Self {
        Self
    }

    /// Verifies already decoded values.
    pub fn verify(
        &self,
        public_key: &HssL1PublicKey,
        message: &[u8],
        signature: &HssL1Signature,
    ) -> Result<(), HssL1Error> {
        verify_hss_l1_decoded(public_key, message, signature)
    }
}
