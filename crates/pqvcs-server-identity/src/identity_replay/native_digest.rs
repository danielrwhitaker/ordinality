//! Caller-supplied native digest trait for identity replay and floor custody.

/// Caller-supplied native hash implementation (`sha384` or `sha512`).
pub trait NativeDigest {
    /// Returns the digest of `bytes`, or `None` if the algorithm is unavailable.
    fn digest(&self, algorithm: &[u8], bytes: &[u8]) -> Option<Vec<u8>>;

    /// Writes the digest of `bytes` into `out` and returns the number of bytes written,
    /// or `None` if the algorithm is unavailable or `out` is too small.
    fn digest_into(&self, algorithm: &[u8], bytes: &[u8], out: &mut [u8]) -> Option<usize> {
        let digest = self.digest(algorithm, bytes)?;
        let dest = out.get_mut(..digest.len())?;
        dest.copy_from_slice(&digest);
        Some(digest.len())
    }
}

impl<F: Fn(&[u8], &[u8]) -> Option<Vec<u8>>> NativeDigest for F {
    fn digest(&self, algorithm: &[u8], bytes: &[u8]) -> Option<Vec<u8>> {
        self(algorithm, bytes)
    }
}
