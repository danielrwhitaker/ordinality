//! Hash algorithms and Object_IDs (Requirement 2).
//!
//! All hashing goes through `aws_lc_rs::digest`. SHA-3 is not supported (decision E8).

use std::fmt;
use std::io::{self, Read};

use aws_lc_rs::digest;

use crate::encoding::{Canonical, Decoder, Encoder};
use crate::error::{DecodeError, PrimitiveError};

/// A supported hash algorithm. SHA-3 is deliberately absent (decision E8).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub enum HashAlgorithm {
    /// SHA-384, the default (Requirement 2.5).
    #[default]
    Sha384,
    /// SHA-512, selectable per repository (Requirement 2.6).
    Sha512,
}

impl HashAlgorithm {
    /// Every supported algorithm.
    pub const ALL: [Self; 2] = [Self::Sha384, Self::Sha512];

    /// The algorithm name used in rendered and encoded Object_IDs.
    pub fn name(&self) -> &'static str {
        match self {
            Self::Sha384 => "sha384",
            Self::Sha512 => "sha512",
        }
    }

    /// The algorithm with this exact name, if it is supported.
    pub fn from_name(name: &[u8]) -> Option<Self> {
        Self::ALL.into_iter().find(|a| a.name().as_bytes() == name)
    }

    fn aws_lc(&self) -> &'static digest::Algorithm {
        match self {
            Self::Sha384 => &digest::SHA384,
            Self::Sha512 => &digest::SHA512,
        }
    }

    /// The digest of `data`.
    pub fn digest(&self, data: &[u8]) -> Vec<u8> {
        digest::digest(self.aws_lc(), data).as_ref().to_vec()
    }

    /// The digest of `slices` concatenated in order, without allocating a combined buffer.
    pub fn digest_slices(&self, slices: &[&[u8]]) -> Vec<u8> {
        let mut ctx = digest::Context::new(self.aws_lc());
        for slice in slices {
            ctx.update(slice);
        }
        ctx.finish().as_ref().to_vec()
    }

    /// The digest length in bytes: 48 for SHA-384, 64 for SHA-512.
    #[allow(clippy::len_without_is_empty)] // a digest length is never zero
    pub fn len(&self) -> usize {
        self.aws_lc().output_len()
    }

    /// The all-zero hash of [`len`](Self::len) bytes (Requirements 9.2, 12.2).
    pub fn zero(&self) -> Vec<u8> {
        vec![0; self.len()]
    }

    /// The digest of everything `r` yields, and the number of bytes read
    /// (on-ramp Requirements 5.1, 5.4, 5.5).
    ///
    /// Reads in chunks of [`DIGEST_READ_CHUNK`] bytes, so memory use doesn't
    /// grow with the input. [`io::ErrorKind::Interrupted`] is retried; any other
    /// read error is returned. The digest is of the bytes alone, with no domain
    /// tag or length prefix.
    pub fn digest_reader(&self, r: &mut dyn Read) -> io::Result<(Vec<u8>, u64)> {
        let (mut digests, total) = digests_reader(&[*self], r)?;
        let digest = digests
            .pop()
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "no digest computed"))?;
        Ok((digest, total))
    }
}

/// The digests of everything `r` yields under each of `algs`, in one read of
/// the input, and the number of bytes read. Same reading rules as
/// [`HashAlgorithm::digest_reader`].
#[doc(hidden)]
pub fn digests_reader(algs: &[HashAlgorithm], r: &mut dyn Read) -> io::Result<(Vec<Vec<u8>>, u64)> {
    let mut ctxs: Vec<digest::Context> = algs
        .iter()
        .map(|a| digest::Context::new(a.aws_lc()))
        .collect();
    let mut buf = vec![0u8; DIGEST_READ_CHUNK];
    let mut total: u64 = 0;
    loop {
        let n = match r.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => n,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        };
        // A reader that claims more bytes than the buffer holds is broken.
        let chunk = buf.get(..n).ok_or_else(|| {
            io::Error::new(io::ErrorKind::InvalidData, "reader returned too many bytes")
        })?;
        for ctx in &mut ctxs {
            ctx.update(chunk);
        }
        total = u64::try_from(n)
            .ok()
            .and_then(|n| total.checked_add(n))
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "input too long"))?;
    }
    let digests = ctxs
        .into_iter()
        .map(|ctx| ctx.finish().as_ref().to_vec())
        .collect();
    Ok((digests, total))
}

/// The read size of [`HashAlgorithm::digest_reader`]: 64 KiB.
pub const DIGEST_READ_CHUNK: usize = 64 * 1024;

/// An algorithm-tagged object identifier, rendered as `algorithm:hexdigest`.
///
/// The digest always has the algorithm's length.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct ObjectId {
    pub(crate) alg: HashAlgorithm,
    pub(crate) digest: Vec<u8>,
}

impl ObjectId {
    /// Smallest encoded size of an Object_ID: two empty byte strings.
    /// Used as the minimum item size when decoding lists of Object_IDs.
    pub const MIN_ENCODED_LEN: usize = 2 * Decoder::MIN_BYTES_LEN;

    /// The Object_ID of `obj`: `alg` applied to its canonical encoding, which
    /// starts with its domain tag (Requirement 2.3).
    pub fn of<T: Canonical>(alg: HashAlgorithm, obj: &T) -> Result<Self, PrimitiveError> {
        Ok(Self::of_encoded(alg, &obj.encode()?))
    }

    /// The Object_ID of already-encoded canonical bytes.
    pub fn of_encoded(alg: HashAlgorithm, encoded: &[u8]) -> Self {
        Self {
            alg,
            digest: alg.digest(encoded),
        }
    }

    /// The Object_ID of already-encoded canonical bytes split across `slices`,
    /// hashed in order without allocating a contiguous buffer.
    pub fn of_encoded_slices(alg: HashAlgorithm, slices: &[&[u8]]) -> Self {
        Self {
            alg,
            digest: alg.digest_slices(slices),
        }
    }

    /// An Object_ID from a raw digest, which must have the algorithm's length.
    pub fn from_digest(alg: HashAlgorithm, digest: &[u8]) -> Result<Self, PrimitiveError> {
        if digest.len() == alg.len() {
            Ok(Self {
                alg,
                digest: digest.to_vec(),
            })
        } else {
            Err(PrimitiveError::InvalidParams(
                "digest length does not match the hash algorithm",
            ))
        }
    }

    /// The hash algorithm.
    pub fn alg(&self) -> HashAlgorithm {
        self.alg
    }

    /// The raw digest.
    pub fn digest(&self) -> &[u8] {
        &self.digest
    }

    /// The text form: algorithm name, a colon and the lowercase hex digest (Requirement 2.4).
    pub fn render(&self) -> String {
        self.to_string()
    }

    /// Parses the text form produced by [`render`](Self::render).
    ///
    /// - [`PrimitiveError::UnsupportedAlgorithm`] if the name before the first
    ///   colon is not `sha384` or `sha512` (Requirement 2.7).
    /// - [`DecodeError::InvalidValue`] if there is no colon, or the digest is
    ///   not lowercase hex of the algorithm's length.
    pub fn parse(s: &str) -> Result<Self, PrimitiveError> {
        let (name, hex_digest) = s.split_once(':').ok_or(DecodeError::InvalidValue {
            field: "object id separator",
        })?;
        let alg = HashAlgorithm::from_name(name.as_bytes())
            .ok_or_else(|| PrimitiveError::UnsupportedAlgorithm(name.to_owned()))?;
        let bad_digest = DecodeError::InvalidValue {
            field: "object id digest",
        };
        // Only the rendered form is accepted, so every ID has one spelling.
        if hex_digest.len() != alg.len().saturating_mul(2)
            || !hex_digest
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        {
            return Err(bad_digest.into());
        }
        let digest = hex::decode(hex_digest).map_err(|_| bad_digest)?;
        Ok(Self { alg, digest })
    }

    /// Writes the canonical form: algorithm name (bytes), then raw digest (bytes).
    pub fn encode_into(&self, e: &mut Encoder) {
        e.bytes(self.alg.name().as_bytes());
        e.bytes(&self.digest);
    }

    /// Reads the canonical form written by [`encode_into`](Self::encode_into).
    ///
    /// An unsupported algorithm name or a digest of the wrong length is
    /// [`DecodeError::InvalidValue`].
    pub fn decode_from(d: &mut Decoder<'_>) -> Result<Self, DecodeError> {
        let alg = HashAlgorithm::from_name(d.bytes()?).ok_or(DecodeError::InvalidValue {
            field: "object id algorithm",
        })?;
        let digest = d.bytes()?;
        if digest.len() != alg.len() {
            return Err(DecodeError::InvalidValue {
                field: "object id digest",
            });
        }
        Ok(Self {
            alg,
            digest: digest.to_vec(),
        })
    }
}

impl fmt::Display for ObjectId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}:{}", self.alg.name(), hex::encode(&self.digest))
    }
}
