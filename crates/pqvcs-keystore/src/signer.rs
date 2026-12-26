//! Pluggable [`SignerBackend`] trait and hardware/KMS/keychain signer backends.
//!
//! Signing commands operate through [`SignerBackend`] so private key material
//! does not need to live in a raw [`KeyPair`] inside `pqvcs-sign`:
//! - [`SoftwareSigner`]: wraps an in-memory [`KeyPair`] (file, environment, or laptop key).
//! - [`OsKeychainSigner`]: resolves keys via `keychain://<service>/<account>` using
//!   OS keychain tools (`security` on macOS, `secret-tool` on Linux) or a configured
//!   private vault directory (`PQVCS_KEYCHAIN_STORE_DIR`) / helper (`PQVCS_KEYCHAIN_HELPER`).
//! - [`Pkcs11Signer`]: parses RFC 7512 `pkcs11:` URIs and delegates signing to an
//!   out-of-process PKCS#11 helper (`PQVCS_PKCS11_HELPER`) or local token store
//!   (`PQVCS_PKCS11_TOKEN_DIR`) without requiring `unsafe` FFI in the trust crate.
//! - [`CloudKmsSigner`]: parses `kms://`, `awskms://`, `gcpkms://`, and `azurekms://`
//!   URIs and delegates signing to an external KMS helper (`PQVCS_KMS_HELPER`) or
//!   local mock KMS directory (`PQVCS_KMS_MOCK_DIR`). HTTPS KMS endpoints are
//!   handled in `pqvcs-sign` so `pqvcs-keystore` remains network-free.

use std::ffi::OsString;
use std::fmt;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use pqvcs_kernel_primitives::crypto::{
    KeyId, KeyPair, Profile, PublicKey, SecretKey, SigAlgorithm, Signature,
};
use pqvcs_kernel_primitives::{PrimitiveError, SigError};
use zeroize::Zeroizing;

use crate::error::KeyStoreError;
use crate::file::read_private_key_file;

/// Environment variable for a local OS-keychain vault directory (headless/CI/testing).
const KEYCHAIN_STORE_DIR_VAR: &str = "PQVCS_KEYCHAIN_STORE_DIR";
/// Environment variable for an external OS-keychain signing helper executable.
const KEYCHAIN_HELPER_VAR: &str = "PQVCS_KEYCHAIN_HELPER";
/// Environment variable for an external PKCS#11 signing helper executable.
const PKCS11_HELPER_VAR: &str = "PQVCS_PKCS11_HELPER";
/// Environment variable for a local PKCS#11 token store directory (testing/mock HSM).
const PKCS11_TOKEN_DIR_VAR: &str = "PQVCS_PKCS11_TOKEN_DIR";
/// Environment variable for an external cloud KMS signing helper executable.
const KMS_HELPER_VAR: &str = "PQVCS_KMS_HELPER";
/// Environment variable for a local mock cloud KMS directory (testing).
const KMS_MOCK_DIR_VAR: &str = "PQVCS_KMS_MOCK_DIR";

/// Maximum helper stdout size in bytes (64 KiB).
const MAX_HELPER_OUTPUT_LEN: usize = 64 * 1024;

/// Which signer backend produced a signature or owns a key handle.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum SignerBackendKind {
    /// Local software key (`--key-file`, `PQVCS_SIGNING_KEY`, or laptop key).
    Software,
    /// Operating-system keychain (`keychain://...`).
    OsKeychain,
    /// PKCS#11 hardware security module or smart card (`pkcs11:...`).
    Pkcs11,
    /// Cloud KMS provider (`kms://`, `awskms://`, `gcpkms://`, `azurekms://`).
    CloudKms,
}

impl SignerBackendKind {
    /// Stable lowercase wire/CLI name.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Software => "software",
            Self::OsKeychain => "os-keychain",
            Self::Pkcs11 => "pkcs11",
            Self::CloudKms => "cloud-kms",
        }
    }
}

impl fmt::Display for SignerBackendKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Pluggable signing backend that signs canonical payloads without exposing
/// private key bytes to callers.
pub trait SignerBackend: fmt::Debug + Send + Sync {
    /// The backend category.
    fn kind(&self) -> SignerBackendKind;

    /// A safe human-readable description of the key handle or source.
    fn describe(&self) -> String;

    /// The signer's public key.
    fn public_key(&self) -> &PublicKey;

    /// The signer's Key_ID.
    fn key_id(&self) -> KeyId {
        self.public_key().key_id()
    }

    /// The signer's profile (`default` or `strict`).
    fn profile(&self) -> Profile {
        self.public_key().profile()
    }

    /// The signer's signature algorithm.
    fn alg(&self) -> SigAlgorithm {
        self.public_key().alg()
    }

    /// Signs `message` using this backend.
    fn sign(&self, message: &[u8]) -> Result<Signature, PrimitiveError>;
}

/// Parsed key URI targeting a pluggable signer backend.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum KeyUri {
    /// Local key file (`file://<path>`).
    File(PathBuf),
    /// OS keychain entry (`keychain://<service>/<account>`).
    OsKeychain {
        /// Keychain service name.
        service: String,
        /// Keychain account/label name.
        account: String,
        /// Canonical normalized URI string.
        raw: String,
    },
    /// RFC 7512 PKCS#11 URI (`pkcs11:token=...;object=...`).
    Pkcs11 {
        /// Token label (optional if slot-id is given).
        token: Option<String>,
        /// Key object label.
        object: String,
        /// Optional slot ID.
        slot_id: Option<String>,
        /// Optional PKCS#11 module path.
        module_path: Option<String>,
        /// Canonical URI string.
        raw: String,
    },
    /// Cloud KMS key URI (`kms://<provider>/<key-id>`, `awskms://...`,
    /// `gcpkms://...`, `azurekms://...`).
    CloudKms {
        /// Cloud provider identifier (`aws`, `gcp`, `azure`, `local`, etc.).
        provider: String,
        /// Provider-specific key identifier or resource path.
        key_id: String,
        /// Canonical URI string.
        raw: String,
    },
}

impl KeyUri {
    /// Parses a key URI string into a typed [`KeyUri`].
    pub fn parse(input: &str) -> Result<Self, KeyStoreError> {
        let trimmed = input.trim();
        if trimmed.is_empty() {
            return Err(KeyStoreError::Backend {
                backend: "key-uri",
                reason: "key URI must not be empty".to_owned(),
            });
        }
        if let Some(rest) = trimmed.strip_prefix("file://") {
            if rest.is_empty() {
                return Err(KeyStoreError::Backend {
                    backend: "software",
                    reason: "file:// URI is missing a path".to_owned(),
                });
            }
            return Ok(Self::File(PathBuf::from(rest)));
        }
        if let Some(rest) = trimmed.strip_prefix("keychain://") {
            let (service, account) = match rest.split_once('/') {
                Some((s, a)) if !s.is_empty() && !a.is_empty() => (s, a),
                None if !rest.is_empty() => ("pqvcs-sign", rest),
                _ => {
                    return Err(KeyStoreError::Backend {
                        backend: "os-keychain",
                        reason: "expected keychain://<service>/<account> or keychain://<account>"
                            .to_owned(),
                    });
                }
            };
            validate_uri_segment("os-keychain", service)?;
            validate_uri_segment("os-keychain", account)?;
            return Ok(Self::OsKeychain {
                service: service.to_owned(),
                account: account.to_owned(),
                raw: format!("keychain://{service}/{account}"),
            });
        }
        if let Some(rest) = trimmed.strip_prefix("pkcs11:") {
            return parse_pkcs11_uri(rest, trimmed);
        }
        if let Some(rest) = trimmed.strip_prefix("kms://") {
            let Some((provider, key_id)) = rest.split_once('/') else {
                return Err(KeyStoreError::Backend {
                    backend: "cloud-kms",
                    reason: "expected kms://<provider>/<key-id>".to_owned(),
                });
            };
            if provider.is_empty() || key_id.is_empty() {
                return Err(KeyStoreError::Backend {
                    backend: "cloud-kms",
                    reason: "expected kms://<provider>/<key-id>".to_owned(),
                });
            }
            validate_uri_segment("cloud-kms", provider)?;
            validate_kms_key_id(key_id)?;
            return Ok(Self::CloudKms {
                provider: provider.to_owned(),
                key_id: key_id.to_owned(),
                raw: trimmed.to_owned(),
            });
        }
        for (prefix, provider) in [
            ("awskms://", "aws"),
            ("gcpkms://", "gcp"),
            ("azurekms://", "azure"),
        ] {
            if let Some(rest) = trimmed.strip_prefix(prefix) {
                let key_id = rest.trim_start_matches('/');
                if key_id.is_empty() {
                    return Err(KeyStoreError::Backend {
                        backend: "cloud-kms",
                        reason: format!("expected {prefix}<key-id>"),
                    });
                }
                validate_kms_key_id(key_id)?;
                return Ok(Self::CloudKms {
                    provider: provider.to_owned(),
                    key_id: key_id.to_owned(),
                    raw: trimmed.to_owned(),
                });
            }
        }
        Err(KeyStoreError::Backend {
            backend: "key-uri",
            reason: format!(
                "unsupported key URI scheme in '{trimmed}'; expected keychain://, pkcs11:, kms://, awskms://, gcpkms://, azurekms://, or file://"
            ),
        })
    }

    /// The backend kind implied by this URI.
    pub fn backend_kind(&self) -> SignerBackendKind {
        match self {
            Self::File(_) => SignerBackendKind::Software,
            Self::OsKeychain { .. } => SignerBackendKind::OsKeychain,
            Self::Pkcs11 { .. } => SignerBackendKind::Pkcs11,
            Self::CloudKms { .. } => SignerBackendKind::CloudKms,
        }
    }
}

fn validate_uri_segment(backend: &'static str, s: &str) -> Result<(), KeyStoreError> {
    if s.is_empty()
        || s == "."
        || s == ".."
        || s.contains("..")
        || s.contains('/')
        || s.contains('\\')
        || s.bytes().any(|b| b.is_ascii_control())
    {
        return Err(KeyStoreError::Backend {
            backend,
            reason: format!("invalid URI segment '{s}'"),
        });
    }
    Ok(())
}

fn validate_kms_key_id(key_id: &str) -> Result<(), KeyStoreError> {
    if key_id.is_empty()
        || key_id.contains("..")
        || key_id.contains('\\')
        || key_id.bytes().any(|b| b.is_ascii_control())
    {
        return Err(KeyStoreError::Backend {
            backend: "cloud-kms",
            reason: format!("invalid KMS key identifier '{key_id}'"),
        });
    }
    Ok(())
}

fn parse_pkcs11_uri(body: &str, raw: &str) -> Result<KeyUri, KeyStoreError> {
    let mut token: Option<String> = None;
    let mut object: Option<String> = None;
    let mut slot_id: Option<String> = None;
    let mut module_path: Option<String> = None;

    let (path_part, query_part) = match body.split_once('?') {
        Some((p, q)) => (p, Some(q)),
        None => (body, None),
    };
    for pair in path_part.split(';').filter(|s| !s.is_empty()) {
        let Some((k, v)) = pair.split_once('=') else {
            return Err(KeyStoreError::Backend {
                backend: "pkcs11",
                reason: format!("malformed PKCS#11 attribute '{pair}'"),
            });
        };
        let v = v.trim();
        if v.is_empty() || v.bytes().any(|b| b.is_ascii_control()) {
            return Err(KeyStoreError::Backend {
                backend: "pkcs11",
                reason: format!("invalid PKCS#11 value for '{k}'"),
            });
        }
        match k.trim() {
            "token" => token = Some(v.to_owned()),
            "object" => object = Some(v.to_owned()),
            "slot-id" => slot_id = Some(v.to_owned()),
            "module-path" => module_path = Some(v.to_owned()),
            _ => {}
        }
    }
    if let Some(query) = query_part {
        for pair in query.split('&').filter(|s| !s.is_empty()) {
            if let Some((k, v)) = pair.split_once('=')
                && k.trim() == "module-path"
                && !v.trim().is_empty()
            {
                module_path = Some(v.trim().to_owned());
            }
        }
    }
    let Some(object) = object else {
        return Err(KeyStoreError::Backend {
            backend: "pkcs11",
            reason: "PKCS#11 URI must specify object=<label>".to_owned(),
        });
    };
    validate_uri_segment("pkcs11", &object)?;
    if let Some(ref t) = token {
        validate_uri_segment("pkcs11", t)?;
    }
    Ok(KeyUri::Pkcs11 {
        token,
        object,
        slot_id,
        module_path,
        raw: raw.to_owned(),
    })
}

/// Software-backed [`SignerBackend`] wrapping an in-memory [`KeyPair`].
#[derive(Debug)]
pub struct SoftwareSigner {
    pair: KeyPair,
    description: String,
}

impl SoftwareSigner {
    /// Creates a software signer from `pair` and a safe source description.
    pub fn new(pair: KeyPair, description: impl Into<String>) -> Self {
        Self {
            pair,
            description: description.into(),
        }
    }
}

impl SignerBackend for KeyPair {
    fn kind(&self) -> SignerBackendKind {
        SignerBackendKind::Software
    }

    fn describe(&self) -> String {
        "in-memory software key".to_owned()
    }

    fn public_key(&self) -> &PublicKey {
        self.public()
    }

    fn sign(&self, message: &[u8]) -> Result<Signature, PrimitiveError> {
        KeyPair::sign(self, message)
    }
}

impl SignerBackend for SoftwareSigner {
    fn kind(&self) -> SignerBackendKind {
        SignerBackendKind::Software
    }

    fn describe(&self) -> String {
        self.description.clone()
    }

    fn public_key(&self) -> &PublicKey {
        self.pair.public()
    }

    fn sign(&self, message: &[u8]) -> Result<Signature, PrimitiveError> {
        self.pair.sign(message)
    }
}

/// Internal strategy for a non-file signer backend.
enum BackendImpl {
    /// External executable helper protocol:
    /// - `<helper> public-key --uri <uri>` -> `<alg_id>\n<hex_public_key>\n`
    /// - `<helper> sign --uri <uri>` (raw message on stdin) -> `<hex_signature>\n`
    Helper {
        program: PathBuf,
        uri: String,
        public: PublicKey,
    },
    /// Local vault / token / mock-KMS key pair loaded from a private backend directory.
    LocalVault { pair: KeyPair },
}

impl fmt::Debug for BackendImpl {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Helper {
                program,
                uri,
                public,
            } => f
                .debug_struct("Helper")
                .field("program", program)
                .field("uri", uri)
                .field("key_id", &public.key_id())
                .finish(),
            Self::LocalVault { pair } => f
                .debug_struct("LocalVault")
                .field("key_id", &pair.key_id())
                .finish(),
        }
    }
}

impl BackendImpl {
    fn public_key(&self) -> &PublicKey {
        match self {
            Self::Helper { public, .. } => public,
            Self::LocalVault { pair } => pair.public(),
        }
    }

    fn sign(&self, message: &[u8]) -> Result<Signature, PrimitiveError> {
        match self {
            Self::LocalVault { pair } => pair.sign(message),
            Self::Helper {
                program,
                uri,
                public,
            } => {
                let mut child = Command::new(program)
                    .args(["sign", "--uri", uri])
                    .stdin(Stdio::piped())
                    .stdout(Stdio::piped())
                    .stderr(Stdio::piped())
                    .spawn()
                    .map_err(|_| {
                        PrimitiveError::InvalidParams("signer helper could not be started")
                    })?;
                if let Some(mut stdin) = child.stdin.take() {
                    stdin.write_all(message).map_err(|_| {
                        PrimitiveError::InvalidParams("signer helper stdin write failed")
                    })?;
                }
                let output = child
                    .wait_with_output()
                    .map_err(|_| PrimitiveError::InvalidParams("signer helper wait failed"))?;
                if !output.status.success() || output.stdout.len() > MAX_HELPER_OUTPUT_LEN {
                    return Err(SigError::Malformed.into());
                }
                let text = std::str::from_utf8(&output.stdout)
                    .map_err(|_| PrimitiveError::from(SigError::Malformed))?;
                let sig_bytes = decode_hex_strict(text.trim())
                    .ok_or_else(|| PrimitiveError::from(SigError::Malformed))?;
                Ok(Signature::new(public.alg(), sig_bytes))
            }
        }
    }
}

fn open_helper(
    backend: &'static str,
    program: PathBuf,
    uri: &str,
) -> Result<BackendImpl, KeyStoreError> {
    let output = Command::new(&program)
        .args(["public-key", "--uri", uri])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .output()
        .map_err(|e| KeyStoreError::Backend {
            backend,
            reason: format!("failed to run helper '{}': {e}", program.display()),
        })?;
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        return Err(KeyStoreError::Backend {
            backend,
            reason: format!("helper public-key failed: {}", stderr.trim()),
        });
    }
    if output.stdout.len() > MAX_HELPER_OUTPUT_LEN {
        return Err(KeyStoreError::Backend {
            backend,
            reason: "helper public-key output exceeded 64 KiB".to_owned(),
        });
    }
    let text = std::str::from_utf8(&output.stdout).map_err(|_| KeyStoreError::Backend {
        backend,
        reason: "helper public-key output is not UTF-8".to_owned(),
    })?;
    let mut lines = text.lines().map(str::trim).filter(|l| !l.is_empty());
    let alg_str = lines.next().ok_or_else(|| KeyStoreError::Backend {
        backend,
        reason: "helper public-key output missing algorithm line".to_owned(),
    })?;
    let pk_hex = lines.next().ok_or_else(|| KeyStoreError::Backend {
        backend,
        reason: "helper public-key output missing public key hex line".to_owned(),
    })?;
    let alg = SigAlgorithm::from_id(alg_str.as_bytes()).ok_or_else(|| KeyStoreError::Backend {
        backend,
        reason: format!("helper returned unsupported algorithm '{alg_str}'"),
    })?;
    let pk_bytes = decode_hex_strict(pk_hex).ok_or_else(|| KeyStoreError::Backend {
        backend,
        reason: "helper returned invalid hex for public key".to_owned(),
    })?;
    let public = PublicKey::from_encoded(alg, &pk_bytes).map_err(|_| KeyStoreError::Backend {
        backend,
        reason: "helper returned invalid encoded public key".to_owned(),
    })?;
    Ok(BackendImpl::Helper {
        program,
        uri: uri.to_owned(),
        public,
    })
}

fn load_vault_key_file(backend: &'static str, path: &Path) -> Result<KeyPair, KeyStoreError> {
    let bytes = read_private_key_file(path)?.ok_or_else(|| KeyStoreError::Backend {
        backend,
        reason: format!("vault entry {} is larger than 512 bytes", path.display()),
    })?;
    let text = std::str::from_utf8(&bytes).map_err(|_| KeyStoreError::Backend {
        backend,
        reason: format!("vault entry {} is not valid UTF-8", path.display()),
    })?;
    let (secret, pair) = SecretKey::from_text_with_key_pair(text)?;
    drop(secret);
    Ok(pair)
}

fn decode_hex_strict(s: &str) -> Option<Vec<u8>> {
    if !s.len().is_multiple_of(2) || s.is_empty() {
        return None;
    }
    let mut out = Vec::with_capacity(s.len() / 2);
    let bytes = s.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() {
        let hi = hex_nibble(*bytes.get(i)?)?;
        let lo = hex_nibble(*bytes.get(i.saturating_add(1))?)?;
        out.push((hi << 4) | lo);
        i = i.saturating_add(2);
    }
    Some(out)
}

fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b.saturating_sub(b'0')),
        b'a'..=b'f' => Some(b.saturating_sub(b'a').saturating_add(10)),
        b'A'..=b'F' => Some(b.saturating_sub(b'A').saturating_add(10)),
        _ => None,
    }
}

/// Operating-system keychain [`SignerBackend`].
#[derive(Debug)]
pub struct OsKeychainSigner {
    uri: String,
    inner: BackendImpl,
}

impl OsKeychainSigner {
    /// Opens an OS keychain signer for `keychain://<service>/<account>`.
    pub fn open(
        service: &str,
        account: &str,
        uri: &str,
        env: impl Fn(&str) -> Option<OsString>,
    ) -> Result<Self, KeyStoreError> {
        if let Some(helper) = env(KEYCHAIN_HELPER_VAR).filter(|v| !v.is_empty()) {
            let inner = open_helper("os-keychain", PathBuf::from(helper), uri)?;
            return Ok(Self {
                uri: uri.to_owned(),
                inner,
            });
        }
        if let Some(dir) = env(KEYCHAIN_STORE_DIR_VAR).filter(|v| !v.is_empty()) {
            let entry_path = PathBuf::from(dir).join(service).join(account);
            let pair = load_vault_key_file("os-keychain", &entry_path)?;
            return Ok(Self {
                uri: uri.to_owned(),
                inner: BackendImpl::LocalVault { pair },
            });
        }
        // Native OS keychain lookup via platform CLI tools (zero unsafe code).
        let secret_text = lookup_native_os_keychain(service, account)?;
        let (secret, pair) = SecretKey::from_text_with_key_pair(&secret_text)?;
        drop(secret);
        Ok(Self {
            uri: uri.to_owned(),
            inner: BackendImpl::LocalVault { pair },
        })
    }
}

impl SignerBackend for OsKeychainSigner {
    fn kind(&self) -> SignerBackendKind {
        SignerBackendKind::OsKeychain
    }

    fn describe(&self) -> String {
        format!("os-keychain {}", self.uri)
    }

    fn public_key(&self) -> &PublicKey {
        self.inner.public_key()
    }

    fn sign(&self, message: &[u8]) -> Result<Signature, PrimitiveError> {
        self.inner.sign(message)
    }
}

fn lookup_native_os_keychain(
    service: &str,
    account: &str,
) -> Result<Zeroizing<String>, KeyStoreError> {
    #[cfg(target_os = "macos")]
    let output = Command::new("security")
        .args(["find-generic-password", "-s", service, "-a", account, "-w"])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .output();

    #[cfg(all(unix, not(target_os = "macos")))]
    let output = Command::new("secret-tool")
        .args(["lookup", "service", service, "account", account])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .output();

    #[cfg(not(unix))]
    let output: Result<std::process::Output, std::io::Error> = Err(std::io::Error::new(
        std::io::ErrorKind::Unsupported,
        "set PQVCS_KEYCHAIN_HELPER or PQVCS_KEYCHAIN_STORE_DIR on this platform",
    ));

    let output = output.map_err(|e| KeyStoreError::Backend {
        backend: "os-keychain",
        reason: format!(
            "OS keychain lookup failed for '{service}/{account}' ({e}); configure OS keychain or set {KEYCHAIN_HELPER_VAR} / {KEYCHAIN_STORE_DIR_VAR}"
        ),
    })?;
    if !output.status.success() {
        return Err(KeyStoreError::Backend {
            backend: "os-keychain",
            reason: format!("keychain entry '{service}/{account}' not found"),
        });
    }
    let text =
        Zeroizing::new(
            String::from_utf8(output.stdout).map_err(|_| KeyStoreError::Backend {
                backend: "os-keychain",
                reason: "OS keychain entry is not valid UTF-8".to_owned(),
            })?,
        );
    Ok(Zeroizing::new(text.trim().to_owned()))
}

/// PKCS#11 HSM / smart-card [`SignerBackend`].
#[derive(Debug)]
pub struct Pkcs11Signer {
    uri: String,
    inner: BackendImpl,
}

impl Pkcs11Signer {
    /// Opens a PKCS#11 signer for an RFC 7512 `pkcs11:` URI.
    pub fn open(
        token: Option<&str>,
        object: &str,
        uri: &str,
        env: impl Fn(&str) -> Option<OsString>,
    ) -> Result<Self, KeyStoreError> {
        if let Some(helper) = env(PKCS11_HELPER_VAR).filter(|v| !v.is_empty()) {
            let inner = open_helper("pkcs11", PathBuf::from(helper), uri)?;
            return Ok(Self {
                uri: uri.to_owned(),
                inner,
            });
        }
        if let Some(dir) = env(PKCS11_TOKEN_DIR_VAR).filter(|v| !v.is_empty()) {
            let token_dir = token.unwrap_or("default");
            let entry_path = PathBuf::from(dir).join(token_dir).join(object);
            let pair = load_vault_key_file("pkcs11", &entry_path)?;
            return Ok(Self {
                uri: uri.to_owned(),
                inner: BackendImpl::LocalVault { pair },
            });
        }
        Err(KeyStoreError::Backend {
            backend: "pkcs11",
            reason: format!(
                "no PKCS#11 bridge configured for '{uri}'; set {PKCS11_HELPER_VAR} (or {PKCS11_TOKEN_DIR_VAR} for local testing)"
            ),
        })
    }
}

impl SignerBackend for Pkcs11Signer {
    fn kind(&self) -> SignerBackendKind {
        SignerBackendKind::Pkcs11
    }

    fn describe(&self) -> String {
        format!("pkcs11 {}", self.uri)
    }

    fn public_key(&self) -> &PublicKey {
        self.inner.public_key()
    }

    fn sign(&self, message: &[u8]) -> Result<Signature, PrimitiveError> {
        self.inner.sign(message)
    }
}

/// Cloud KMS [`SignerBackend`] (external helper or local mock KMS store;
/// HTTPS KMS endpoints are constructed in `pqvcs-sign`).
#[derive(Debug)]
pub struct CloudKmsSigner {
    uri: String,
    inner: BackendImpl,
}

impl CloudKmsSigner {
    /// Opens a cloud KMS signer for `kms://<provider>/<key-id>` (or `awskms://`,
    /// `gcpkms://`, `azurekms://`).
    pub fn open(
        provider: &str,
        key_id: &str,
        uri: &str,
        env: impl Fn(&str) -> Option<OsString>,
    ) -> Result<Self, KeyStoreError> {
        if let Some(helper) = env(KMS_HELPER_VAR).filter(|v| !v.is_empty()) {
            let inner = open_helper("cloud-kms", PathBuf::from(helper), uri)?;
            return Ok(Self {
                uri: uri.to_owned(),
                inner,
            });
        }
        if let Some(dir) = env(KMS_MOCK_DIR_VAR).filter(|v| !v.is_empty()) {
            let safe_id = key_id.replace('/', "_");
            let entry_path = PathBuf::from(dir).join(provider).join(safe_id);
            let pair = load_vault_key_file("cloud-kms", &entry_path)?;
            return Ok(Self {
                uri: uri.to_owned(),
                inner: BackendImpl::LocalVault { pair },
            });
        }
        Err(KeyStoreError::Backend {
            backend: "cloud-kms",
            reason: format!(
                "no cloud KMS provider configured for '{uri}'; set PQVCS_KMS_ENDPOINT, {KMS_HELPER_VAR}, or {KMS_MOCK_DIR_VAR}"
            ),
        })
    }
}

impl SignerBackend for CloudKmsSigner {
    fn kind(&self) -> SignerBackendKind {
        SignerBackendKind::CloudKms
    }

    fn describe(&self) -> String {
        format!("cloud-kms {}", self.uri)
    }

    fn public_key(&self) -> &PublicKey {
        self.inner.public_key()
    }

    fn sign(&self, message: &[u8]) -> Result<Signature, PrimitiveError> {
        self.inner.sign(message)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use pqvcs_kernel_primitives::crypto::verify_signature;

    #[test]
    fn key_uri_parses_all_supported_schemes() {
        assert_eq!(
            KeyUri::parse("keychain://corp-sign/release").unwrap(),
            KeyUri::OsKeychain {
                service: "corp-sign".to_owned(),
                account: "release".to_owned(),
                raw: "keychain://corp-sign/release".to_owned(),
            }
        );
        assert_eq!(
            KeyUri::parse("keychain://release").unwrap(),
            KeyUri::OsKeychain {
                service: "pqvcs-sign".to_owned(),
                account: "release".to_owned(),
                raw: "keychain://pqvcs-sign/release".to_owned(),
            }
        );
        assert_eq!(
            KeyUri::parse("pkcs11:token=yubihsm;object=release-key;slot-id=0").unwrap(),
            KeyUri::Pkcs11 {
                token: Some("yubihsm".to_owned()),
                object: "release-key".to_owned(),
                slot_id: Some("0".to_owned()),
                module_path: None,
                raw: "pkcs11:token=yubihsm;object=release-key;slot-id=0".to_owned(),
            }
        );
        assert_eq!(
            KeyUri::parse("kms://aws/alias/prod-release").unwrap(),
            KeyUri::CloudKms {
                provider: "aws".to_owned(),
                key_id: "alias/prod-release".to_owned(),
                raw: "kms://aws/alias/prod-release".to_owned(),
            }
        );
        assert_eq!(
            KeyUri::parse("gcpkms://projects/p/locations/global/keyRings/r/cryptoKeys/k").unwrap(),
            KeyUri::CloudKms {
                provider: "gcp".to_owned(),
                key_id: "projects/p/locations/global/keyRings/r/cryptoKeys/k".to_owned(),
                raw: "gcpkms://projects/p/locations/global/keyRings/r/cryptoKeys/k".to_owned(),
            }
        );
    }

    #[test]
    fn key_uri_rejects_traversal_and_unknown_schemes() {
        assert!(KeyUri::parse("http://example.com/key").is_err());
        assert!(KeyUri::parse("keychain://../escape").is_err());
        assert!(KeyUri::parse("pkcs11:token=hsm").is_err());
        assert!(KeyUri::parse("kms://aws/../../etc/passwd").is_err());
    }

    #[test]
    fn software_signer_signs_and_verifies() {
        let pair = KeyPair::generate(Profile::Default).unwrap();
        let signer = SoftwareSigner::new(pair, "test software key");
        assert_eq!(signer.kind(), SignerBackendKind::Software);
        let msg = b"canonical statement bytes";
        let sig = signer.sign(msg).unwrap();
        assert!(verify_signature(signer.public_key(), msg, &sig).is_ok());
    }
}
