//! ML-DSA-87 with FIPS 204 context strings, called through `aws-lc-sys`
//! (decision E2, Cargo feature `mldsa-context`).
//!
//! `aws-lc-rs` 1.19.0 signs ML-DSA with an empty context only. AWS-LC itself
//! (5.12.0, bundled by `aws-lc-sys` 0.47.0) accepts a context string through
//! `EVP_PKEY_CTX_set1_signature_context_string` on the `EVP_DigestSign` /
//! `EVP_DigestVerify` path. This module wraps exactly those calls.
//!
//! Private keys are generated inside AWS-LC and stay there: this module never
//! reads private key bytes back out, and `Debug` shows only public data. Only
//! keys made by `KeyPair::generate_exportable` keep their seed, and only
//! inside a `SecretKey`; this module rebuilds them with [`MlDsa87CtxKey::from_seed`].
//!
//! This is the only module in the kernel allowed to use `unsafe`.

#![allow(unsafe_code)]

use std::cell::RefCell;
use std::fmt;
use std::ptr::{self, NonNull};
use std::sync::Once;

use aws_lc_sys as sys;

use crate::error::{PrimitiveError, SigError};

/// ML-DSA-87 public key length (FIPS 204, Table 2).
#[doc(hidden)]
pub const PUBLIC_KEY_LEN: usize = 2592;
/// ML-DSA-87 signature length (FIPS 204, Table 2).
#[doc(hidden)]
pub const SIGNATURE_LEN: usize = 4627;
/// ML-DSA seed length (FIPS 204, Algorithm 1).
#[doc(hidden)]
pub const SEED_LEN: usize = 32;
/// Maximum context string length (FIPS 204, Algorithm 2).
#[doc(hidden)]
pub const MAX_CONTEXT_LEN: usize = 255;

fn init() {
    static INIT: Once = Once::new();
    // SAFETY: CRYPTO_library_init takes no arguments, is idempotent, and is
    // what aws-lc-rs itself calls before using the library.
    INIT.call_once(|| unsafe { sys::CRYPTO_library_init() });
}

/// Clears AWS-LC's thread-local error queue after a failed call, so a stale
/// error can't be misattributed to a later, unrelated operation.
fn clear_errors() {
    // SAFETY: ERR_clear_error only touches the calling thread's error queue.
    unsafe { sys::ERR_clear_error() }
}

/// Owned `EVP_PKEY`, freed on drop.
struct Pkey(NonNull<sys::EVP_PKEY>);

impl Drop for Pkey {
    fn drop(&mut self) {
        // SAFETY: we own one reference to this EVP_PKEY.
        unsafe { sys::EVP_PKEY_free(self.0.as_ptr()) }
    }
}

// SAFETY: an EVP_PKEY is immutable after construction here; every sign or
// verify call uses its own thread-local or caller-owned EVP_MD_CTX, so
// concurrent use from several threads is safe. aws-lc-rs relies on the same
// property for PqdsaKeyPair.
unsafe impl Send for Pkey {}
// SAFETY: see the Send impl above.
unsafe impl Sync for Pkey {}

/// Owned `EVP_PKEY_CTX`, freed on drop.
struct PkeyCtx(NonNull<sys::EVP_PKEY_CTX>);

impl Drop for PkeyCtx {
    fn drop(&mut self) {
        // SAFETY: we own this EVP_PKEY_CTX.
        unsafe { sys::EVP_PKEY_CTX_free(self.0.as_ptr()) }
    }
}

/// Owned `EVP_MD_CTX`, freed on drop. It also owns the `EVP_PKEY_CTX` that
/// `EVP_DigestSignInit` / `EVP_DigestVerifyInit` attach to it.
struct MdCtx(NonNull<sys::EVP_MD_CTX>);

impl MdCtx {
    #[doc(hidden)]
    pub fn new() -> Option<Self> {
        // SAFETY: EVP_MD_CTX_new has no preconditions; NULL means failure.
        NonNull::new(unsafe { sys::EVP_MD_CTX_new() }).map(Self)
    }

    fn reset(&mut self) -> bool {
        // SAFETY: we own this live EVP_MD_CTX; EVP_MD_CTX_reset clears any
        // prior EVP_PKEY_CTX and context string so it can be reused cleanly.
        unsafe { sys::EVP_MD_CTX_reset(self.0.as_ptr()) == 1 }
    }
}

impl Drop for MdCtx {
    fn drop(&mut self) {
        // SAFETY: we own this EVP_MD_CTX.
        unsafe { sys::EVP_MD_CTX_free(self.0.as_ptr()) }
    }
}

thread_local! {
    /// Per-thread reusable `EVP_MD_CTX` for ML-DSA-87 signing.
    ///
    /// Reset before and after every sign call so no `EVP_PKEY` reference or
    /// context string lingers between calls.
    static SIGN_MD_CTX: RefCell<Option<MdCtx>> = const { RefCell::new(None) };
}

/// Reusable per-worker verification context wrapping an owned `EVP_MD_CTX`.
#[doc(hidden)]
pub struct MlDsa87VerifyCtx {
    md: MdCtx,
}

impl fmt::Debug for MlDsa87VerifyCtx {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MlDsa87VerifyCtx").finish_non_exhaustive()
    }
}

impl MlDsa87VerifyCtx {
    /// Allocates a new AWS-LC `EVP_MD_CTX` for repeated ML-DSA-87 verifications.
    #[doc(hidden)]
    pub fn new() -> Result<Self, SigError> {
        init();
        let md = MdCtx::new().ok_or(SigError::Malformed)?;
        Ok(Self { md })
    }
}

/// A parsed, immutable ML-DSA-87 public key held inside AWS-LC (`Send + Sync`).
#[doc(hidden)]
pub struct MlDsa87PublicKey {
    pkey: Pkey,
}

impl fmt::Debug for MlDsa87PublicKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MlDsa87PublicKey").finish_non_exhaustive()
    }
}

impl MlDsa87PublicKey {
    /// Parses a raw 2,592-byte ML-DSA-87 public key into an immutable `EVP_PKEY`.
    #[doc(hidden)]
    pub fn from_raw(public_key: &[u8]) -> Result<Self, SigError> {
        if public_key.len() != PUBLIC_KEY_LEN {
            return Err(SigError::Malformed);
        }
        init();
        // SAFETY: `public_key` is readable for its length; AWS-LC copies it.
        let raw = unsafe {
            sys::EVP_PKEY_pqdsa_new_raw_public_key(
                sys::NID_MLDSA87,
                public_key.as_ptr(),
                public_key.len(),
            )
        };
        let Some(pkey) = NonNull::new(raw).map(Pkey) else {
            clear_errors();
            return Err(SigError::Malformed);
        };
        Ok(Self { pkey })
    }

    /// Verifies an ML-DSA-87 signature (pure, FIPS 204 Algorithm 3) under
    /// context `ctx`, reusing `verify_ctx`'s `EVP_MD_CTX`.
    #[doc(hidden)]
    pub fn verify_with_ctx(
        &self,
        verify_ctx: &mut MlDsa87VerifyCtx,
        msg: &[u8],
        sig: &[u8],
        ctx: &[u8],
    ) -> Result<(), SigError> {
        if sig.len() != SIGNATURE_LEN || ctx.len() > MAX_CONTEXT_LEN {
            return Err(SigError::Malformed);
        }
        if !verify_ctx.md.reset() {
            clear_errors();
            return Err(SigError::Malformed);
        }
        let mut pctx: *mut sys::EVP_PKEY_CTX = ptr::null_mut();
        // SAFETY: `verify_ctx.md` and `self.pkey` are live; a NULL digest
        // selects pure ML-DSA. `pctx` is owned by `verify_ctx.md`. `sig` and
        // `msg` are readable for their lengths.
        let ok = unsafe {
            sys::EVP_DigestVerifyInit(
                verify_ctx.md.0.as_ptr(),
                &mut pctx,
                ptr::null(),
                ptr::null_mut(),
                self.pkey.0.as_ptr(),
            ) == 1
                && !pctx.is_null()
                && set_context(pctx, ctx)
                && sys::EVP_DigestVerify(
                    verify_ctx.md.0.as_ptr(),
                    sig.as_ptr(),
                    sig.len(),
                    msg.as_ptr(),
                    msg.len(),
                ) == 1
        };
        if ok {
            Ok(())
        } else {
            clear_errors();
            Err(SigError::MlDsaFailed)
        }
    }
}

fn raw_public_key(pkey: &Pkey) -> Option<Vec<u8>> {
    let mut out = vec![0u8; PUBLIC_KEY_LEN];
    let mut len = out.len();
    // SAFETY: `out` is writable for `len` bytes; AWS-LC writes at most `len`
    // bytes and stores the written length in `len`.
    let ok =
        unsafe { sys::EVP_PKEY_get_raw_public_key(pkey.0.as_ptr(), out.as_mut_ptr(), &mut len) };
    if ok != 1 || len != PUBLIC_KEY_LEN {
        clear_errors();
        return None;
    }
    Some(out)
}

/// Attaches a context string to the operation configured on `pctx`.
/// An empty context is the FIPS 204 default and needs no call.
fn set_context(pctx: *mut sys::EVP_PKEY_CTX, ctx: &[u8]) -> bool {
    if ctx.is_empty() {
        return true;
    }
    // SAFETY: `pctx` is the non-null EVP_PKEY_CTX returned by Digest*Init and
    // `ctx` is readable for `ctx.len()` bytes. AWS-LC copies the bytes.
    unsafe { sys::EVP_PKEY_CTX_set1_signature_context_string(pctx, ctx.as_ptr(), ctx.len()) == 1 }
}

/// An ML-DSA-87 private key held inside AWS-LC.
#[doc(hidden)]
pub struct MlDsa87CtxKey {
    pkey: Pkey,
    public: Vec<u8>,
}

impl fmt::Debug for MlDsa87CtxKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // The public component Key_ID only (Requirement 14.3).
        let key_id = super::keys::component_key_id(
            super::keys::SigAlgorithmComponent::MlDsa87,
            &self.public,
        );
        f.debug_struct("MlDsa87CtxKey")
            .field("key_id", &key_id)
            .finish()
    }
}

impl MlDsa87CtxKey {
    /// Generates a fresh ML-DSA-87 key pair inside AWS-LC.
    #[doc(hidden)]
    pub fn generate() -> Result<Self, PrimitiveError> {
        init();
        // SAFETY: EVP_PKEY_CTX_new_id with a valid key type and a NULL engine.
        let ctx =
            NonNull::new(unsafe { sys::EVP_PKEY_CTX_new_id(sys::EVP_PKEY_PQDSA, ptr::null_mut()) })
                .map(PkeyCtx)
                .ok_or(PrimitiveError::InvalidParams(
                    "ML-DSA-87 key generation context",
                ))?;
        let mut out: *mut sys::EVP_PKEY = ptr::null_mut();
        // SAFETY: `ctx` is a live EVP_PKEY_CTX; `out` receives a new EVP_PKEY
        // that we take ownership of below.
        let ok = unsafe {
            sys::EVP_PKEY_keygen_init(ctx.0.as_ptr()) == 1
                && sys::EVP_PKEY_CTX_pqdsa_set_params(ctx.0.as_ptr(), sys::NID_MLDSA87) == 1
                && sys::EVP_PKEY_keygen(ctx.0.as_ptr(), &mut out) == 1
        };
        let pkey = NonNull::new(out).map(Pkey);
        match (ok, pkey) {
            (true, Some(pkey)) => Self::from_pkey(pkey),
            _ => {
                clear_errors();
                Err(PrimitiveError::InvalidParams(
                    "ML-DSA-87 key generation failed",
                ))
            }
        }
    }

    /// Rebuilds a key from its FIPS 204 seed (FIPS 204 KeyGen): exportable
    /// keys and known-answer tests.
    #[doc(hidden)]
    pub fn from_seed(seed: &[u8; SEED_LEN]) -> Result<Self, PrimitiveError> {
        init();
        // SAFETY: `seed` is readable for SEED_LEN bytes; AWS-LC copies it.
        let raw = unsafe {
            sys::EVP_PKEY_pqdsa_new_raw_private_key(sys::NID_MLDSA87, seed.as_ptr(), seed.len())
        };
        match NonNull::new(raw).map(Pkey) {
            Some(pkey) => Self::from_pkey(pkey),
            None => {
                clear_errors();
                Err(PrimitiveError::InvalidParams("ML-DSA-87 seed rejected"))
            }
        }
    }

    fn from_pkey(pkey: Pkey) -> Result<Self, PrimitiveError> {
        let public = raw_public_key(&pkey).ok_or(PrimitiveError::InvalidParams(
            "ML-DSA-87 public key export failed",
        ))?;
        Ok(Self { pkey, public })
    }

    /// The raw ML-DSA-87 public key (2,592 bytes).
    #[doc(hidden)]
    pub fn public_key(&self) -> &[u8] {
        &self.public
    }

    /// Signs `msg` with ML-DSA-87 (pure, FIPS 204 Algorithm 2) under context `ctx`.
    #[doc(hidden)]
    pub fn sign(&self, msg: &[u8], ctx: &[u8]) -> Result<Vec<u8>, PrimitiveError> {
        let mut sig = vec![0u8; SIGNATURE_LEN];
        self.sign_into(msg, ctx, &mut sig)?;
        Ok(sig)
    }

    /// Signs `msg` with ML-DSA-87 (pure, FIPS 204 Algorithm 2) under context
    /// `ctx`, writing the 4,627-byte signature directly into `out`.
    #[doc(hidden)]
    pub fn sign_into(&self, msg: &[u8], ctx: &[u8], out: &mut [u8]) -> Result<(), PrimitiveError> {
        if ctx.len() > MAX_CONTEXT_LEN {
            return Err(PrimitiveError::InvalidParams(
                "ML-DSA context longer than 255 bytes",
            ));
        }
        if out.len() != SIGNATURE_LEN {
            return Err(PrimitiveError::InvalidParams(
                "ML-DSA-87 signature buffer has the wrong length",
            ));
        }
        let cached = SIGN_MD_CTX.try_with(|cell| {
            let Ok(mut slot) = cell.try_borrow_mut() else {
                return None;
            };
            let mut md = match slot.take() {
                Some(md) => md,
                None => {
                    let Some(md) = MdCtx::new() else {
                        clear_errors();
                        return Some(Err(PrimitiveError::InvalidParams("ML-DSA signing context")));
                    };
                    md
                }
            };
            if !md.reset() {
                clear_errors();
                return Some(Err(PrimitiveError::InvalidParams("ML-DSA signing context")));
            }
            let res = self.sign_with_md(&mut md, msg, ctx, out);
            if !md.reset() {
                clear_errors();
                return Some(Err(PrimitiveError::InvalidParams("ML-DSA signing context")));
            }
            *slot = Some(md);
            Some(res)
        });
        match cached {
            Ok(Some(res)) => res,
            Ok(None) | Err(_) => {
                let mut md = MdCtx::new().ok_or_else(|| {
                    clear_errors();
                    PrimitiveError::InvalidParams("ML-DSA signing context")
                })?;
                self.sign_with_md(&mut md, msg, ctx, out)
            }
        }
    }

    fn sign_with_md(
        &self,
        md: &mut MdCtx,
        msg: &[u8],
        ctx: &[u8],
        out: &mut [u8],
    ) -> Result<(), PrimitiveError> {
        let mut pctx: *mut sys::EVP_PKEY_CTX = ptr::null_mut();
        let mut len = out.len();
        // SAFETY: `md` and `self.pkey` are live. A NULL digest selects pure
        // ML-DSA. `pctx` is owned by `md`. `out` is writable for `len` bytes.
        let ok = unsafe {
            sys::EVP_DigestSignInit(
                md.0.as_ptr(),
                &mut pctx,
                ptr::null(),
                ptr::null_mut(),
                self.pkey.0.as_ptr(),
            ) == 1
                && !pctx.is_null()
                && set_context(pctx, ctx)
                && sys::EVP_DigestSign(
                    md.0.as_ptr(),
                    out.as_mut_ptr(),
                    &mut len,
                    msg.as_ptr(),
                    msg.len(),
                ) == 1
        };
        if !ok || len != SIGNATURE_LEN {
            clear_errors();
            return Err(PrimitiveError::InvalidParams("ML-DSA-87 signing failed"));
        }
        Ok(())
    }
}

/// Verifies an ML-DSA-87 signature (pure, FIPS 204 Algorithm 3) under context `ctx`.
///
/// Returns `Malformed` for wrong-length or unparsable inputs and `MlDsaFailed`
/// when the signature does not verify.
#[doc(hidden)]
pub fn verify(public_key: &[u8], msg: &[u8], sig: &[u8], ctx: &[u8]) -> Result<(), SigError> {
    if sig.len() != SIGNATURE_LEN || ctx.len() > MAX_CONTEXT_LEN {
        return Err(SigError::Malformed);
    }
    let pkey = MlDsa87PublicKey::from_raw(public_key)?;
    let mut verify_ctx = MlDsa87VerifyCtx::new()?;
    pkey.verify_with_ctx(&mut verify_ctx, msg, sig, ctx)
}

/// Borrows the thread-local signing `EVP_MD_CTX` for testing the re-entrancy fallback.
#[cfg(debug_assertions)]
#[doc(hidden)]
pub fn with_sign_md_ctx_borrowed_for_test<R>(f: impl FnOnce() -> R) -> R {
    SIGN_MD_CTX.with(|cell| {
        let _borrow = cell.borrow_mut();
        f()
    })
}
