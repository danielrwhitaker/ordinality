//! Key selection and the Key_Store (Requirements 3, 4.6, 4.7), and the
//! `key` command. Task 5.1.
//!
//! **Selection** (Requirement 4.6): `--key-file`, then `PQVCS_SIGNING_KEY`,
//! then the Laptop_Key. A source that is given but empty or invalid is an
//! error; the next source is never tried (Requirement 4.7). Only the
//! Laptop_Key path creates a key, and not when `CI` is set (Requirement 3.9).
//!
//! **Key_Store** (Requirement 3.2): `PQVCS_SIGN_KEY_DIR`; else
//! `%LOCALAPPDATA%\pqvcs-sign` on Windows; else `$XDG_DATA_HOME/pqvcs-sign`,
//! or `$HOME/.local/share/pqvcs-sign` when `XDG_DATA_HOME` is unset or empty.
//! The key is the file `signing-key` there, holding the Secret_Key_Text and a
//! newline. No command ever rewrites, renames or deletes it (Requirement 3.4,
//! Property 13). The key-file code (modes, owner check, creation without
//! replacing, the race rule, reading) is `pqvcs-keystore`'s, shared with the
//! `ord` CLI (M2 Requirement 17.1); this module keeps the tool's own
//! directory, variable, file name and messages.
//!
//! **Memory** (Requirement 2.11): the environment value is wrapped in
//! `Zeroizing` at once, and key files are read into a `Zeroizing` buffer of
//! fixed size, so no copy of the key text is left uncleared by this module.

use std::ffi::OsString;
use std::io;
use std::path::{Path, PathBuf};

use clap::{Args, Subcommand, ValueEnum};
use pqvcs_kernel::crypto::{
    KeyId, KeyPair, Profile, PublicKey, SecretKey, SigAlgorithm, Signature,
};
use pqvcs_kernel::{KernelError, SigError};
use pqvcs_keystore::error::{DAMAGED, NO_ATOMIC_CREATE, PERMISSIONS, WRONG_OWNER};
use pqvcs_keystore::file::read_private_key_file;
use pqvcs_keystore::{
    CloudKmsSigner, Created, KeyStore, KeyStoreError, KeyUri, OsKeychainSigner, Pkcs11Signer,
    SignerBackend, SignerBackendKind, SoftwareSigner,
};
use zeroize::Zeroizing;

use crate::base64::{decode_standard_whitespace, encode_standard};
use crate::display::escape;
use crate::error::ToolError;
use crate::https::{https_get_utf8, https_post_json_utf8};
use crate::json::{self, Json};
use crate::json_parse::{parse_json, JsonValue};
use crate::oidc::{self, AttestOidcArgs};
use crate::output::OutputMode;
use crate::revocation::{self, KeyRevokeArgs, KeyRotateArgs};
use crate::version::interim_key_note;

pub use pqvcs_keystore::file::MAX_KEY_FILE_LEN;
pub(crate) use pqvcs_keystore::file::{create_private, create_temp, sync_dir, write_key};

/// The environment variable that carries a CI_Key's Secret_Key_Text.
pub const SIGNING_KEY_VAR: &str = "PQVCS_SIGNING_KEY";
/// The environment variable that carries a pluggable signer key URI (`keychain://`, `pkcs11:`, `kms://`).
pub(crate) const SIGNING_KEY_URI_VAR: &str = "PQVCS_SIGNING_KEY_URI";
/// The environment variable that carries an HTTPS cloud KMS endpoint URL.
pub(crate) const KMS_ENDPOINT_VAR: &str = "PQVCS_KMS_ENDPOINT";
/// Optional bearer token for authenticating to `PQVCS_KMS_ENDPOINT`.
pub(crate) const KMS_BEARER_TOKEN_VAR: &str = "PQVCS_KMS_BEARER_TOKEN";
/// The environment variable that overrides the Key_Store directory.
pub const KEY_DIR_VAR: &str = "PQVCS_SIGN_KEY_DIR";
/// The Key_Store directory's name under the per-user data directory.
pub const KEY_DIR_NAME: &str = "pqvcs-sign";
/// The Laptop_Key file's name inside the Key_Store.
pub const KEY_FILE_NAME: &str = "signing-key";
/// Maximum response size from an HTTPS KMS endpoint (64 KiB).
const MAX_KMS_RESPONSE_BYTES: usize = 64 * 1024;

/// A `--signer-backend` value selecting which signing backend to use.
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum SignerBackendArg {
    /// Local software key (`--key-file`, `PQVCS_SIGNING_KEY`, or laptop key).
    Software,
    /// Operating-system keychain (`keychain://...`).
    #[value(name = "os-keychain")]
    OsKeychain,
    /// PKCS#11 HSM or smart card (`pkcs11:...`).
    Pkcs11,
    /// Cloud KMS provider (`kms://...`, `awskms://...`, `gcpkms://...`, `azurekms://...`).
    #[value(name = "cloud-kms")]
    CloudKms,
}

impl From<SignerBackendArg> for SignerBackendKind {
    fn from(arg: SignerBackendArg) -> Self {
        match arg {
            SignerBackendArg::Software => SignerBackendKind::Software,
            SignerBackendArg::OsKeychain => SignerBackendKind::OsKeychain,
            SignerBackendArg::Pkcs11 => SignerBackendKind::Pkcs11,
            SignerBackendArg::CloudKms => SignerBackendKind::CloudKms,
        }
    }
}

/// A `--profile` value.
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum ProfileArg {
    /// Composite ML-DSA-87 + ECDSA P-384.
    Default,
    /// ML-DSA-87 only.
    Strict,
}

impl From<ProfileArg> for Profile {
    fn from(p: ProfileArg) -> Self {
        match p {
            ProfileArg::Default => Profile::Default,
            ProfileArg::Strict => Profile::Strict,
        }
    }
}

/// The profile's name as `--profile` spells it.
pub fn profile_name(p: Profile) -> &'static str {
    match p {
        Profile::Default => "default",
        Profile::Strict => "strict",
    }
}

/// `default (id-MLDSA87-ECDSA-P384-SHA512)`: a key's profile and algorithm ID.
pub fn profile_label(pair: &KeyPair) -> String {
    profile_label_for(pair.profile(), pair.alg())
}

/// Formats `<profile> (<algorithm id>)` for any [`SignerBackend`] or [`PublicKey`].
pub fn profile_label_for(profile: Profile, alg: SigAlgorithm) -> String {
    format!("{} ({})", profile_name(profile), escape(alg.id()))
}

/// Flags for `pqvcs-sign key`.
#[derive(Debug, Args)]
pub struct KeyArgs {
    /// Use the key in this file instead of PQVCS_SIGNING_KEY or the laptop key.
    #[arg(long, value_name = "F")]
    pub key_file: Option<PathBuf>,
    /// Select a pluggable signer backend (`software`, `os-keychain`, `pkcs11`, `cloud-kms`).
    #[arg(long = "signer-backend", value_enum, value_name = "BACKEND")]
    pub signer_backend: Option<SignerBackendArg>,
    /// Key URI for a pluggable signer backend (`keychain://...`, `pkcs11:...`, `kms://...`).
    #[arg(long = "key-uri", value_name = "URI")]
    pub key_uri: Option<String>,
    /// Trusted PEM CA bundle for HTTPS cloud KMS endpoints.
    #[arg(long = "ca-bundle", value_name = "PATH")]
    pub ca_bundle: Option<PathBuf>,
    /// The profile the key must have.
    #[arg(long, value_enum, value_name = "P")]
    pub profile: Option<ProfileArg>,
    /// Optional key lifecycle subcommand (`rotate`, `revoke`, `attest-oidc`).
    #[command(subcommand)]
    pub(crate) action: Option<KeyCommand>,
}

impl KeyArgs {
    /// Constructs `KeyArgs` for a plain `pqvcs-sign key` invocation without a
    /// lifecycle subcommand or pluggable signer backend flags.
    pub fn plain(key_file: Option<PathBuf>, profile: Option<ProfileArg>) -> Self {
        Self {
            key_file,
            signer_backend: None,
            key_uri: None,
            ca_bundle: None,
            profile,
            action: None,
        }
    }
}

/// Lifecycle subcommands under `pqvcs-sign key`.
#[derive(Debug, Subcommand)]
pub(crate) enum KeyCommand {
    /// Rotate a signing key, generating a replacement key and signed rotation manifest.
    Rotate(KeyRotateArgs),
    /// Revoke a signing key, emitting or updating a signed revocation manifest.
    Revoke(KeyRevokeArgs),
    /// Bind an ephemeral signing key to a GitHub OIDC JWT and optional RFC 3161 timestamp.
    AttestOidc(AttestOidcArgs),
}

/// Where the signing key came from.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum KeySource {
    /// `--key-file`.
    KeyFile(PathBuf),
    /// `PQVCS_SIGNING_KEY`.
    Environment,
    /// The Laptop_Key file.
    LaptopKey {
        /// The key file.
        path: PathBuf,
        /// Whether this run created it.
        created: bool,
    },
    /// OS keychain URI (`keychain://...`).
    OsKeychain(String),
    /// PKCS#11 HSM URI (`pkcs11:...`).
    Pkcs11(String),
    /// Cloud KMS URI (`kms://...`, `awskms://...`, `gcpkms://...`, `azurekms://...`).
    CloudKms(String),
}

impl KeySource {
    /// A short description for output.
    pub fn describe(&self) -> String {
        match self {
            Self::KeyFile(p) => format!("key file {}", p.display()),
            Self::Environment => SIGNING_KEY_VAR.to_owned(),
            Self::LaptopKey { path, .. } => format!("laptop key {}", path.display()),
            Self::OsKeychain(uri) => format!("os-keychain {uri}"),
            Self::Pkcs11(uri) => format!("pkcs11 {uri}"),
            Self::CloudKms(uri) => format!("cloud-kms {uri}"),
        }
    }

    /// The backend kind for this source.
    pub fn backend_kind(&self) -> SignerBackendKind {
        match self {
            Self::KeyFile(_) | Self::Environment | Self::LaptopKey { .. } => {
                SignerBackendKind::Software
            }
            Self::OsKeychain(_) => SignerBackendKind::OsKeychain,
            Self::Pkcs11(_) => SignerBackendKind::Pkcs11,
            Self::CloudKms(_) => SignerBackendKind::CloudKms,
        }
    }
}

/// The key a command signs with (legacy software `KeyPair` handle).
#[derive(Debug)]
pub struct SelectedKey {
    /// The key pair.
    pub pair: KeyPair,
    /// Where it came from.
    pub source: KeySource,
}

/// A pluggable signer selected by a signing command without requiring raw
/// `KeyPair` bytes in memory.
#[derive(Debug)]
pub(crate) struct SelectedSigner {
    /// The active signer backend.
    pub signer: Box<dyn SignerBackend>,
    /// Where the key handle came from.
    pub source: KeySource,
}

/// HTTPS cloud KMS [`SignerBackend`] that signs payloads remotely over TLS
/// without ever holding private key material in `pqvcs-sign` memory.
#[derive(Debug)]
struct HttpsKmsSigner {
    uri: String,
    endpoint: String,
    provider: String,
    key_id_path: String,
    ca_bundle: Option<PathBuf>,
    bearer_token: Option<Zeroizing<String>>,
    public: PublicKey,
}

impl HttpsKmsSigner {
    fn open(
        endpoint: &str,
        provider: &str,
        key_id_path: &str,
        uri: &str,
        ca_bundle: Option<&Path>,
        bearer_token: Option<Zeroizing<String>>,
    ) -> Result<Self, ToolError> {
        let base = endpoint.trim_end_matches('/');
        let pk_url = format!("{base}/v1/keys/{provider}/{key_id_path}");
        let resp = https_get_utf8(
            &pk_url,
            MAX_KMS_RESPONSE_BYTES,
            ca_bundle,
            bearer_token.as_deref().map(String::as_str),
        )
        .map_err(|e| ToolError::SignerBackend(format!("cloud-kms public key fetch failed: {e}")))?;
        let root = parse_json(&resp).map_err(|e| {
            ToolError::SignerBackend(format!("cloud-kms public key response invalid JSON: {e}"))
        })?;
        let obj = root.as_object().ok_or_else(|| {
            ToolError::SignerBackend(
                "cloud-kms public key response must be a JSON object".to_owned(),
            )
        })?;
        let alg_str = obj
            .get("algorithm")
            .and_then(JsonValue::as_str)
            .ok_or_else(|| {
                ToolError::SignerBackend("cloud-kms response missing algorithm".to_owned())
            })?;
        let pk_hex = obj
            .get("public_key")
            .and_then(JsonValue::as_str)
            .ok_or_else(|| {
                ToolError::SignerBackend("cloud-kms response missing public_key".to_owned())
            })?;
        let alg = SigAlgorithm::from_id(alg_str.as_bytes()).ok_or_else(|| {
            ToolError::SignerBackend(format!(
                "cloud-kms returned unsupported algorithm '{alg_str}'"
            ))
        })?;
        let pk_bytes = hex::decode(pk_hex).map_err(|_| {
            ToolError::SignerBackend("cloud-kms returned invalid hex in public_key".to_owned())
        })?;
        let public = PublicKey::from_encoded(alg, &pk_bytes).map_err(|_| {
            ToolError::SignerBackend("cloud-kms returned invalid encoded public_key".to_owned())
        })?;
        Ok(Self {
            uri: uri.to_owned(),
            endpoint: base.to_owned(),
            provider: provider.to_owned(),
            key_id_path: key_id_path.to_owned(),
            ca_bundle: ca_bundle.map(Path::to_path_buf),
            bearer_token,
            public,
        })
    }
}

impl SignerBackend for HttpsKmsSigner {
    fn kind(&self) -> SignerBackendKind {
        SignerBackendKind::CloudKms
    }

    fn describe(&self) -> String {
        format!("cloud-kms {} ({})", self.uri, self.endpoint)
    }

    fn public_key(&self) -> &PublicKey {
        &self.public
    }

    fn sign(&self, message: &[u8]) -> Result<Signature, KernelError> {
        let sign_url = format!(
            "{}/v1/keys/{}/{}/sign",
            self.endpoint, self.provider, self.key_id_path
        );
        let req =
            Json::Object(vec![("message_b64", Json::text(encode_standard(message)))]).render();
        let resp = https_post_json_utf8(
            &sign_url,
            &req,
            MAX_KMS_RESPONSE_BYTES,
            self.ca_bundle.as_deref(),
            self.bearer_token.as_deref().map(String::as_str),
        )
        .map_err(|_| KernelError::from(SigError::Malformed))?;
        let root = parse_json(&resp).map_err(|_| KernelError::from(SigError::Malformed))?;
        let obj = root
            .as_object()
            .ok_or_else(|| KernelError::from(SigError::Malformed))?;
        let sig_bytes = if let Some(b64) = obj.get("signature_b64").and_then(JsonValue::as_str) {
            decode_standard_whitespace(b64).map_err(|_| KernelError::from(SigError::Malformed))?
        } else if let Some(hex_str) = obj.get("signature").and_then(JsonValue::as_str) {
            hex::decode(hex_str).map_err(|_| KernelError::from(SigError::Malformed))?
        } else {
            return Err(SigError::Malformed.into());
        };
        Ok(Signature::new(self.public.alg(), sig_bytes))
    }
}

/// Chooses a pluggable [`SelectedSigner`] using `--signer-backend`, `--key-uri`
/// (or `PQVCS_SIGNING_KEY_URI`), `--key-file`, `PQVCS_SIGNING_KEY`, or the
/// Laptop_Key.
pub(crate) fn select_signer_with_env_and_mode(
    signer_backend: Option<SignerBackendArg>,
    key_uri: Option<&str>,
    key_file: Option<&Path>,
    ca_bundle: Option<&Path>,
    profile: Option<Profile>,
    env: impl Fn(&str) -> Option<OsString>,
    mode: OutputMode,
) -> Result<SelectedSigner, ToolError> {
    let requested_kind = signer_backend.map(SignerBackendKind::from);
    let effective_uri: Option<String> = match key_uri {
        Some(u) => Some(u.to_owned()),
        None => env(SIGNING_KEY_URI_VAR)
            .filter(|v| !v.is_empty())
            .map(|v| {
                v.into_string().map_err(|_| {
                    ToolError::SignerBackend(format!("{SIGNING_KEY_URI_VAR} is not valid UTF-8"))
                })
            })
            .transpose()?,
    };

    let selected = if let Some(uri_str) = effective_uri {
        if key_file.is_some() {
            return Err(ToolError::SignerBackend(
                "--key-uri cannot be combined with --key-file".to_owned(),
            ));
        }
        let parsed =
            KeyUri::parse(&uri_str).map_err(|e| ToolError::SignerBackend(e.to_string()))?;
        if let Some(want) = requested_kind
            && parsed.backend_kind() != want
        {
            return Err(ToolError::SignerBackend(format!(
                "--signer-backend {want} does not match key URI '{uri_str}' (implies {})",
                parsed.backend_kind()
            )));
        }
        match parsed {
            KeyUri::File(path) => {
                let pair = load_key_file(&path, mode)?;
                let source = KeySource::KeyFile(path);
                let signer: Box<dyn SignerBackend> =
                    Box::new(SoftwareSigner::new(pair, source.describe()));
                SelectedSigner { signer, source }
            }
            KeyUri::OsKeychain {
                service,
                account,
                raw,
            } => {
                let signer = OsKeychainSigner::open(&service, &account, &raw, &env)
                    .map_err(|e| ToolError::SignerBackend(e.to_string()))?;
                SelectedSigner {
                    signer: Box::new(signer),
                    source: KeySource::OsKeychain(raw),
                }
            }
            KeyUri::Pkcs11 {
                token, object, raw, ..
            } => {
                let signer = Pkcs11Signer::open(token.as_deref(), &object, &raw, &env)
                    .map_err(|e| ToolError::SignerBackend(e.to_string()))?;
                SelectedSigner {
                    signer: Box::new(signer),
                    source: KeySource::Pkcs11(raw),
                }
            }
            KeyUri::CloudKms {
                provider,
                key_id,
                raw,
            } => {
                let signer: Box<dyn SignerBackend> = if let Some(ep) =
                    env(KMS_ENDPOINT_VAR).filter(|v| !v.is_empty())
                {
                    let ep_str = ep.into_string().map_err(|_| {
                        ToolError::SignerBackend(format!("{KMS_ENDPOINT_VAR} is not valid UTF-8"))
                    })?;
                    let bearer = env(KMS_BEARER_TOKEN_VAR)
                        .filter(|v| !v.is_empty())
                        .and_then(|v| v.into_string().ok())
                        .map(Zeroizing::new);
                    Box::new(HttpsKmsSigner::open(
                        &ep_str, &provider, &key_id, &raw, ca_bundle, bearer,
                    )?)
                } else {
                    let kms = CloudKmsSigner::open(&provider, &key_id, &raw, &env)
                        .map_err(|e| ToolError::SignerBackend(e.to_string()))?;
                    Box::new(kms)
                };
                SelectedSigner {
                    signer,
                    source: KeySource::CloudKms(raw),
                }
            }
        }
    } else {
        if let Some(want) = requested_kind
            && want != SignerBackendKind::Software
        {
            return Err(ToolError::SignerBackend(format!(
                "--signer-backend {want} requires --key-uri <URI> (or {SIGNING_KEY_URI_VAR})"
            )));
        }
        let sw = select_key_with_env_and_mode(key_file, profile, env, mode)?;
        let desc = sw.source.describe();
        SelectedSigner {
            signer: Box::new(SoftwareSigner::new(sw.pair, desc)),
            source: sw.source,
        }
    };

    if let Some(asked) = profile
        && selected.signer.profile() != asked
    {
        return Err(ToolError::ProfileFixed {
            key: selected.signer.profile(),
            asked,
        });
    }
    Ok(selected)
}

/// Chooses the signing key (Requirements 3.1, 3.6, 3.8, 3.9, 4.6, 4.7),
/// reading environment variables from `env` instead of the process environment
/// so tests can run in-process without mutating global state.
///
/// A Laptop_Key is created only when no other source is given, none exists
/// and `CI` is unset or empty; it gets `profile`, or the Default_Profile.
/// Whatever the source, a key whose profile differs from `profile` is refused
/// with [`ToolError::ProfileFixed`].
pub fn select_key_with_env(
    key_file: Option<&Path>,
    profile: Option<Profile>,
    env: impl Fn(&str) -> Option<OsString>,
) -> Result<SelectedKey, ToolError> {
    select_key_with_env_and_mode(key_file, profile, env, OutputMode::Human)
}

/// Like [`select_key_with_env`], controlling whether advisory and pre-error
/// notices are written to standard error according to `mode`.
pub fn select_key_with_env_and_mode(
    key_file: Option<&Path>,
    profile: Option<Profile>,
    env: impl Fn(&str) -> Option<OsString>,
    mode: OutputMode,
) -> Result<SelectedKey, ToolError> {
    let selected = if let Some(path) = key_file {
        SelectedKey {
            pair: load_key_file(path, mode)?,
            source: KeySource::KeyFile(path.to_path_buf()),
        }
    } else if let Some(text) = key_from_environment(&env)? {
        let pair = load_text(&text).inspect_err(|_| {
            if !mode.is_json() {
                errln!("pqvcs-sign: the key in {SIGNING_KEY_VAR} can't be used");
            }
        })?;
        SelectedKey {
            pair,
            source: KeySource::Environment,
        }
    } else {
        laptop_key(
            profile.unwrap_or(Profile::Default),
            ci_is_set(&env),
            &env,
            mode,
        )?
    };
    if let Some(asked) = profile
        && selected.pair.profile() != asked
    {
        return Err(ToolError::ProfileFixed {
            key: selected.pair.profile(),
            asked,
        });
    }
    Ok(selected)
}

/// Metadata of the selected key for read-only display (`pqvcs-sign key`)
/// without expanding cryptographic key pairs.
#[derive(Debug, Clone, PartialEq, Eq)]
struct SelectedKeyMetadata {
    key_id: KeyId,
    alg: SigAlgorithm,
    backend: SignerBackendKind,
    source: KeySource,
}

/// `pqvcs-sign key`: prints the Key_ID and Profile it would sign with
/// (Requirement 3.7), creating a Laptop_Key if needed.
pub fn key(args: &KeyArgs) -> Result<(), ToolError> {
    key_with_mode(args, OutputMode::Human)
}

/// Like [`key`], formatting output according to `mode`.
pub fn key_with_mode(args: &KeyArgs, mode: OutputMode) -> Result<(), ToolError> {
    key_with_env_and_mode(args, |name| std::env::var_os(name), mode)
}

fn key_with_env_and_mode(
    args: &KeyArgs,
    env: impl Fn(&str) -> Option<OsString>,
    mode: OutputMode,
) -> Result<(), ToolError> {
    if let Some(action) = &args.action {
        return match action {
            KeyCommand::Rotate(a) => revocation::key_rotate_with_mode(a, mode),
            KeyCommand::Revoke(a) => revocation::key_revoke_with_mode(a, mode),
            KeyCommand::AttestOidc(a) => oidc::attest_oidc_with_mode(a, mode),
        };
    }
    let selected = select_key_metadata_for_args_with_env_and_mode(args, env, mode)?;
    let profile = selected.alg.profile();
    match mode {
        OutputMode::Human => {
            outln!("key      {}", hex::encode(selected.key_id.as_bytes()));
            outln!("profile  {}", profile_label_for(profile, selected.alg));
            outln!("backend  {}", selected.backend);
            outln!("source   {}", selected.source.describe());
            Ok(())
        }
        OutputMode::Quiet => Ok(()),
        OutputMode::Json => {
            let (source_kind, source_path, created) = match &selected.source {
                KeySource::KeyFile(p) => ("key_file", Some(p.display().to_string()), false),
                KeySource::Environment => ("environment", None, false),
                KeySource::LaptopKey { path, created } => {
                    ("laptop_key", Some(path.display().to_string()), *created)
                }
                KeySource::OsKeychain(uri) => ("os_keychain", Some(uri.clone()), false),
                KeySource::Pkcs11(uri) => ("pkcs11", Some(uri.clone()), false),
                KeySource::CloudKms(uri) => ("cloud_kms", Some(uri.clone()), false),
            };
            let key_id_hex = hex::encode(selected.key_id.as_bytes());
            let algorithm = escape(selected.alg.id());
            let backend = selected.backend.as_str();
            json::write_success_stream("key", |w| {
                w.object(|obj| {
                    obj.field_str("key_id", &key_id_hex);
                    obj.field_str("profile", profile_name(profile));
                    obj.field_str("algorithm", &algorithm);
                    obj.field_str("backend", backend);
                    obj.field_str("source_kind", source_kind);
                    obj.field_opt_str("source_path", source_path.as_deref());
                    obj.field_bool("created", created);
                });
            })
        }
    }
}

fn select_key_metadata_for_args_with_env_and_mode(
    args: &KeyArgs,
    env: impl Fn(&str) -> Option<OsString>,
    mode: OutputMode,
) -> Result<SelectedKeyMetadata, ToolError> {
    let requested_kind = args.signer_backend.map(SignerBackendKind::from);
    let has_env_uri = env(SIGNING_KEY_URI_VAR).is_some_and(|v| !v.is_empty());
    if args.key_uri.is_some()
        || has_env_uri
        || requested_kind.is_some_and(|want| want != SignerBackendKind::Software)
    {
        let selected = select_signer_with_env_and_mode(
            args.signer_backend,
            args.key_uri.as_deref(),
            args.key_file.as_deref(),
            args.ca_bundle.as_deref(),
            args.profile.map(Profile::from),
            env,
            mode,
        )?;
        return Ok(SelectedKeyMetadata {
            key_id: selected.signer.key_id(),
            alg: selected.signer.alg(),
            backend: selected.signer.kind(),
            source: selected.source,
        });
    }
    select_key_metadata_with_env_and_mode(
        args.key_file.as_deref(),
        args.profile.map(Profile::from),
        env,
        mode,
    )
}

fn select_key_metadata_with_env_and_mode(
    key_file: Option<&Path>,
    profile: Option<Profile>,
    env: impl Fn(&str) -> Option<OsString>,
    mode: OutputMode,
) -> Result<SelectedKeyMetadata, ToolError> {
    let selected = if let Some(path) = key_file {
        let (key_id, alg) = load_key_file_metadata(path, mode)?;
        SelectedKeyMetadata {
            key_id,
            alg,
            backend: SignerBackendKind::Software,
            source: KeySource::KeyFile(path.to_path_buf()),
        }
    } else if let Some(text) = key_from_environment(&env)? {
        let (key_id, alg) = SecretKey::metadata_from_text(&text).inspect_err(|_| {
            if !mode.is_json() {
                errln!("pqvcs-sign: the key in {SIGNING_KEY_VAR} can't be used");
            }
        })?;
        SelectedKeyMetadata {
            key_id,
            alg,
            backend: SignerBackendKind::Software,
            source: KeySource::Environment,
        }
    } else {
        laptop_key_metadata(
            profile.unwrap_or(Profile::Default),
            ci_is_set(&env),
            &env,
            mode,
        )?
    };
    let key_profile = selected.alg.profile();
    if let Some(asked) = profile
        && key_profile != asked
    {
        return Err(ToolError::ProfileFixed {
            key: key_profile,
            asked,
        });
    }
    Ok(selected)
}

/// Whether `CI` is set and non-empty.
fn ci_is_set(env: impl Fn(&str) -> Option<OsString>) -> bool {
    env("CI").is_some_and(|v| !v.is_empty())
}

/// `PQVCS_SIGNING_KEY`, wrapped in `Zeroizing` at once. `None` when unset;
/// an error when set but empty or not Unicode (Requirement 4.7).
fn key_from_environment(
    env: impl Fn(&str) -> Option<OsString>,
) -> Result<Option<Zeroizing<String>>, ToolError> {
    let Some(value) = env(SIGNING_KEY_VAR) else {
        return Ok(None);
    };
    match value.into_string() {
        Ok(text) => {
            let text = Zeroizing::new(text);
            if text.is_empty() {
                Err(KernelError::SecretKey("PQVCS_SIGNING_KEY is set but empty").into())
            } else {
                Ok(Some(text))
            }
        }
        Err(raw) => {
            drop(Zeroizing::new(raw.into_encoded_bytes()));
            Err(KernelError::SecretKey("PQVCS_SIGNING_KEY is not a secret key text").into())
        }
    }
}

/// Loads a key pair from Secret_Key_Text.
fn load_text(text: &str) -> Result<KeyPair, KernelError> {
    let (secret, pair) = SecretKey::from_text_with_key_pair(text)?;
    drop(secret);
    Ok(pair)
}

/// Loads `--key-file` (Requirement 4.7). On Unix the file must be a regular
/// file private to the current user, as a Laptop_Key must.
fn load_key_file(path: &Path, mode: OutputMode) -> Result<KeyPair, ToolError> {
    load_key_file_with(path, mode, load_text)
}

/// Loads only `(KeyId, SigAlgorithm)` metadata from `--key-file`, enforcing
/// the exact same file-permission, ownership, `O_NOFOLLOW`, size, UTF-8,
/// framing, and `ContextUnavailable` checks as [`load_key_file`].
fn load_key_file_metadata(
    path: &Path,
    mode: OutputMode,
) -> Result<(KeyId, SigAlgorithm), ToolError> {
    load_key_file_with(path, mode, SecretKey::metadata_from_text)
}

fn load_key_file_with<T>(
    path: &Path,
    mode: OutputMode,
    decode: impl FnOnce(&str) -> Result<T, KernelError>,
) -> Result<T, ToolError> {
    let bytes = read_private_key_file(path)
        .map_err(|e| store_error(e, path, mode))?
        .ok_or_else(|| ToolError::KeyStore {
            path: path.to_path_buf(),
            reason: "is larger than 512 bytes, so it is not a key file",
        })?;
    std::str::from_utf8(&bytes)
        .map_err(|_| KernelError::SecretKey("not a secret key text"))
        .and_then(decode)
        .map_err(|e| {
            if !mode.is_json() {
                errln!("pqvcs-sign: the key in {} can't be used", path.display());
            }
            e.into()
        })
}

fn io_error(path: &Path, source: io::Error) -> ToolError {
    ToolError::Io {
        path: path.to_path_buf(),
        source,
    }
}

/// The Key_Store from the environment (Requirement 3.2), using
/// `pqvcs-keystore`'s lookup order with this tool's variable and directory.
fn locate_store(
    env: impl Fn(&str) -> Option<OsString>,
    mode: OutputMode,
) -> Result<KeyStore, ToolError> {
    KeyStore::locate(KEY_DIR_VAR, KEY_DIR_NAME, env)
        .ok_or_else(|| store_error(KeyStoreError::NoLocation, Path::new(KEY_DIR_VAR), mode))
}

/// Loads the Laptop_Key, or creates one with `profile` if none exists and
/// `ci` is false (Requirements 3.1, 3.4 to 3.6, 3.9, 3.10). The key file
/// rules are `pqvcs-keystore`'s.
fn laptop_key(
    profile: Profile,
    ci: bool,
    env: impl Fn(&str) -> Option<OsString>,
    mode: OutputMode,
) -> Result<SelectedKey, ToolError> {
    let store = locate_store(env, mode)?;
    let path = store.path(KEY_FILE_NAME);
    let (pair, created) = match store
        .load_key_pair(KEY_FILE_NAME)
        .map_err(|e| store_error(e, &path, mode))?
    {
        Some(pair) => {
            confirm_key_durability(&store, KEY_FILE_NAME, pair.key_id())
                .map_err(|e| store_error(e, &path, mode))?;
            (pair, Created::Existing)
        }
        None if ci => return Err(ToolError::CiNeedsKey),
        None => store
            .load_or_create_key_pair(KEY_FILE_NAME, profile)
            .map_err(|e| store_error(e, &path, mode))?,
    };
    let created = created == Created::New;
    if created && !mode.is_json() {
        errln!(
            "Created a laptop signing key {} ({})\n  in {}\n\
             Publish this Key_ID, for example in your README, so others can verify \
             your files.",
            hex::encode(pair.key_id().as_bytes()),
            profile_label(&pair),
            path.display()
        );
        if let Some(note) = interim_key_note(pair.alg()) {
            errln!("{note}");
        }
    }
    Ok(SelectedKey {
        pair,
        source: KeySource::LaptopKey { path, created },
    })
}

/// Loads the Laptop_Key's metadata and confirms its durability using a single
/// verified directory handle on Unix, or creates a new key with `profile` if
/// none exists and `ci` is false.
fn laptop_key_metadata(
    profile: Profile,
    ci: bool,
    env: impl Fn(&str) -> Option<OsString>,
    mode: OutputMode,
) -> Result<SelectedKeyMetadata, ToolError> {
    let store = locate_store(env, mode)?;
    let path = store.path(KEY_FILE_NAME);
    if let Some((key_id, alg)) = load_existing_laptop_key_metadata(&store, KEY_FILE_NAME)
        .map_err(|e| store_error(e, &path, mode))?
    {
        return Ok(SelectedKeyMetadata {
            key_id,
            alg,
            backend: SignerBackendKind::Software,
            source: KeySource::LaptopKey {
                path,
                created: false,
            },
        });
    }
    if ci {
        return Err(ToolError::CiNeedsKey);
    }
    let (pair, created) = store
        .load_or_create_key_pair(KEY_FILE_NAME, profile)
        .map_err(|e| store_error(e, &path, mode))?;
    let created = created == Created::New;
    if created && !mode.is_json() {
        errln!(
            "Created a laptop signing key {} ({})\n  in {}\n\
             Publish this Key_ID, for example in your README, so others can verify \
             your files.",
            hex::encode(pair.key_id().as_bytes()),
            profile_label(&pair),
            path.display()
        );
        if let Some(note) = interim_key_note(pair.alg()) {
            errln!("{note}");
        }
    }
    Ok(SelectedKeyMetadata {
        key_id: pair.key_id(),
        alg: pair.alg(),
        backend: SignerBackendKind::Software,
        source: KeySource::LaptopKey { path, created },
    })
}

/// The on-ramp's error for a key store failure. `key_path` is the key file
/// the failure is about.
fn store_error(e: KeyStoreError, key_path: &Path, mode: OutputMode) -> ToolError {
    match e {
        KeyStoreError::NoLocation => ToolError::KeyStore {
            path: PathBuf::from(KEY_DIR_VAR),
            reason: "no place for the laptop key was found; set this variable to a directory",
        },
        KeyStoreError::Unreadable { source, .. } => io_error(key_path, source),
        KeyStoreError::Damaged { .. } => ToolError::KeyStore {
            path: key_path.to_path_buf(),
            reason: DAMAGED,
        },
        KeyStoreError::Permissions { path } => ToolError::KeyStore {
            path,
            reason: PERMISSIONS,
        },
        KeyStoreError::WrongOwner { path } => ToolError::KeyStore {
            path,
            reason: WRONG_OWNER,
        },
        // An RFC-bound key in an Interim_Build is not damage.
        KeyStoreError::Kernel(KernelError::ContextUnavailable) => {
            if !mode.is_json() {
                errln!(
                    "pqvcs-sign: the laptop key {} uses the RFC 10073 algorithm, which this \
                     interim build can't sign with; use a default build",
                    key_path.display()
                );
            }
            KernelError::ContextUnavailable.into()
        }
        KeyStoreError::Kernel(e) => e.into(),
        KeyStoreError::Io { path, source } => ToolError::Io { path, source },
        KeyStoreError::PublicationUncertain { source, .. } => ToolError::PublicationUncertain {
            path: key_path.to_path_buf(),
            source,
        },
        KeyStoreError::NoAtomicCreate { .. } => ToolError::KeyStore {
            path: key_path.to_path_buf(),
            reason: NO_ATOMIC_CREATE,
        },
        KeyStoreError::Backend { backend, reason } => {
            ToolError::SignerBackend(format!("{backend}: {reason}"))
        }
    }
}

#[cfg(not(all(test, unix)))]
fn load_existing_laptop_key_metadata(
    store: &KeyStore,
    entry: &str,
) -> Result<Option<(KeyId, SigAlgorithm)>, KeyStoreError> {
    store.load_metadata_confirmed(entry)
}

#[cfg(all(test, unix))]
fn load_existing_laptop_key_metadata(
    store: &KeyStore,
    entry: &str,
) -> Result<Option<(KeyId, SigAlgorithm)>, KeyStoreError> {
    if tests::take_confirm_durability_fault(store.dir()) {
        if store.load_metadata(entry)?.is_some() {
            return Err(KeyStoreError::PublicationUncertain {
                entry: entry.to_owned(),
                dir: store.dir().to_path_buf(),
                source: io::Error::other("injected directory flush failure"),
            });
        }
        return Ok(None);
    }
    store.load_metadata_confirmed(entry)
}

#[cfg(not(all(test, unix)))]
fn confirm_key_durability(
    store: &KeyStore,
    entry: &str,
    key_id: KeyId,
) -> Result<(), KeyStoreError> {
    store.confirm_durability_for(entry, key_id)
}

#[cfg(all(test, unix))]
fn confirm_key_durability(
    store: &KeyStore,
    entry: &str,
    key_id: KeyId,
) -> Result<(), KeyStoreError> {
    if tests::take_confirm_durability_fault(store.dir()) {
        return Err(KeyStoreError::PublicationUncertain {
            entry: entry.to_owned(),
            dir: store.dir().to_path_buf(),
            source: io::Error::other("injected directory flush failure"),
        });
    }
    store.confirm_durability_for(entry, key_id)
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use std::cell::RefCell;
    use std::collections::VecDeque;
    use std::fs;

    thread_local! {
        static CONFIRM_FAULTS: RefCell<VecDeque<PathBuf>> = const { RefCell::new(VecDeque::new()) };
    }

    fn fail_next_confirm_durability(dir: impl Into<PathBuf>) {
        CONFIRM_FAULTS.with(|faults| faults.borrow_mut().push_back(dir.into()));
    }

    pub(super) fn take_confirm_durability_fault(dir: &Path) -> bool {
        CONFIRM_FAULTS.with(|faults| {
            let mut faults = faults.borrow_mut();
            let Some(index) = faults.iter().position(|target| target == dir) else {
                return false;
            };
            faults.remove(index);
            true
        })
    }

    /// Loading an unconfirmed existing Laptop_Key for signing repeats the
    /// durability barrier: a key left visible by an uncertain publication must
    /// not be used as if it were already durable. Once confirmed, the
    /// durability marker is written so subsequent loads skip repeated directory
    /// flushes.
    #[test]
    fn an_existing_laptop_key_is_confirmed_before_use() {
        let dir =
            std::env::temp_dir().join(format!("pqvcs-sign-key-confirm-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let store = KeyStore::file(&dir);
        let (created, _) = store
            .load_or_create(KEY_FILE_NAME, Profile::Strict)
            .unwrap();
        // Remove the confirmation marker to simulate an unconfirmed key left
        // visible by an uncertain publication.
        let marker_path = store.durability_marker_path(KEY_FILE_NAME);
        fs::remove_file(&marker_path).unwrap();
        let env = |name: &str| (name == KEY_DIR_VAR).then(|| dir.clone().into_os_string());
        fail_next_confirm_durability(&dir);

        let err = laptop_key(Profile::Strict, false, env, OutputMode::Human).unwrap_err();
        assert!(
            matches!(err, ToolError::PublicationUncertain { ref path, .. } if path == &store.path(KEY_FILE_NAME)),
            "{err:?}"
        );
        assert!(!marker_path.exists());

        let selected = laptop_key(Profile::Strict, false, env, OutputMode::Human).unwrap();
        assert_eq!(selected.pair.key_id(), created.key_id());
        assert!(marker_path.is_file());
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn an_existing_laptop_key_with_stale_marker_reconfirms_with_loaded_key_id() {
        use std::os::unix::fs::PermissionsExt;

        let dir = std::env::temp_dir().join(format!(
            "pqvcs-sign-key-confirm-stale-{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        let store = KeyStore::file(&dir);
        let (created, _) = store
            .load_or_create(KEY_FILE_NAME, Profile::Strict)
            .unwrap();
        let marker_path = store.durability_marker_path(KEY_FILE_NAME);
        let stale = "pqvcs-keystore-durable-v1\n\
            0000000000000000000000000000000000000000000000000000000000000000\n";
        fs::write(&marker_path, stale).unwrap();
        fs::set_permissions(&marker_path, fs::Permissions::from_mode(0o600)).unwrap();

        let env = |name: &str| (name == KEY_DIR_VAR).then(|| dir.clone().into_os_string());
        let selected = laptop_key(Profile::Strict, false, env, OutputMode::Human).unwrap();
        assert_eq!(selected.pair.key_id(), created.key_id());
        let updated = fs::read_to_string(&marker_path).unwrap();
        assert!(
            updated.contains(&hex::encode(created.key_id().as_bytes())),
            "expected updated marker for loaded KeyId, got: {updated:?}"
        );
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn key_with_mode_metadata_path_covers_laptop_key_file_env_ci_profile_and_markers() {
        use std::os::unix::fs::PermissionsExt;

        let base =
            std::env::temp_dir().join(format!("pqvcs-sign-key-meta-tests-{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        fs::create_dir_all(&base).unwrap();

        // 1. Missing laptop key with CI=1 fails with CiNeedsKey and creates nothing.
        let missing_dir = base.join("ci-missing");
        let ci_env = |name: &str| match name {
            KEY_DIR_VAR => Some(missing_dir.clone().into_os_string()),
            "CI" => Some(OsString::from("1")),
            _ => None,
        };
        let err = key_with_env_and_mode(&KeyArgs::plain(None, None), ci_env, OutputMode::Quiet)
            .unwrap_err();
        assert!(matches!(err, ToolError::CiNeedsKey), "{err:?}");
        assert!(!missing_dir.exists());

        // 2. Missing laptop key without CI creates a new laptop key and writes durability marker.
        let laptop_dir = base.join("laptop");
        let laptop_env =
            |name: &str| (name == KEY_DIR_VAR).then(|| laptop_dir.clone().into_os_string());
        let created_meta = select_key_metadata_for_args_with_env_and_mode(
            &KeyArgs::plain(None, Some(ProfileArg::Default)),
            laptop_env,
            OutputMode::Quiet,
        )
        .unwrap();
        assert_eq!(created_meta.alg.profile(), Profile::Default);
        assert!(matches!(
            created_meta.source,
            KeySource::LaptopKey { created: true, .. }
        ));
        let store = KeyStore::file(&laptop_dir);
        let marker_path = store.durability_marker_path(KEY_FILE_NAME);
        assert!(marker_path.is_file());

        // 3. Existing laptop key loads via metadata path with created=false.
        let existing_meta = select_key_metadata_for_args_with_env_and_mode(
            &KeyArgs::plain(None, None),
            laptop_env,
            OutputMode::Quiet,
        )
        .unwrap();
        assert_eq!(existing_meta.key_id, created_meta.key_id);
        assert_eq!(existing_meta.alg, created_meta.alg);
        assert!(matches!(
            existing_meta.source,
            KeySource::LaptopKey { created: false, .. }
        ));
        key_with_env_and_mode(&KeyArgs::plain(None, None), laptop_env, OutputMode::Quiet).unwrap();

        // 4. --profile mismatch on laptop key returns ProfileFixed.
        let err = key_with_env_and_mode(
            &KeyArgs::plain(None, Some(ProfileArg::Strict)),
            laptop_env,
            OutputMode::Quiet,
        )
        .unwrap_err();
        assert!(
            matches!(
                err,
                ToolError::ProfileFixed {
                    key: Profile::Default,
                    asked: Profile::Strict
                }
            ),
            "{err:?}"
        );

        // 5. Missing and stale .durable markers on existing laptop key.
        fs::remove_file(&marker_path).unwrap();
        fail_next_confirm_durability(&laptop_dir);
        let err = key_with_env_and_mode(&KeyArgs::plain(None, None), laptop_env, OutputMode::Quiet)
            .unwrap_err();
        assert!(
            matches!(err, ToolError::PublicationUncertain { ref path, .. } if path == &store.path(KEY_FILE_NAME)),
            "{err:?}"
        );
        assert!(!marker_path.exists());
        key_with_env_and_mode(&KeyArgs::plain(None, None), laptop_env, OutputMode::Quiet).unwrap();
        assert!(marker_path.is_file());

        let stale = "pqvcs-keystore-durable-v1\n\
            0000000000000000000000000000000000000000000000000000000000000000\n";
        fs::write(&marker_path, stale).unwrap();
        fs::set_permissions(&marker_path, fs::Permissions::from_mode(0o600)).unwrap();
        key_with_env_and_mode(&KeyArgs::plain(None, None), laptop_env, OutputMode::Quiet).unwrap();
        let updated = fs::read_to_string(&marker_path).unwrap();
        assert!(updated.contains(&hex::encode(created_meta.key_id.as_bytes())));

        // 6. --key-file metadata decoding and --profile validation.
        let (_, strict_secret) = KeyPair::generate_exportable(Profile::Strict).unwrap();
        let strict_text = strict_secret.to_text().unwrap();
        let key_file_path = base.join("strict.key");
        {
            let mut f = create_private(&key_file_path).unwrap();
            write_key(&mut f, &strict_text).unwrap();
        }
        let file_meta = select_key_metadata_for_args_with_env_and_mode(
            &KeyArgs::plain(Some(key_file_path.clone()), Some(ProfileArg::Strict)),
            |_| None,
            OutputMode::Quiet,
        )
        .unwrap();
        assert_eq!(file_meta.key_id, strict_secret.key_id());
        assert_eq!(file_meta.alg, strict_secret.alg());
        assert_eq!(file_meta.source, KeySource::KeyFile(key_file_path.clone()));
        let err = key_with_env_and_mode(
            &KeyArgs::plain(Some(key_file_path.clone()), Some(ProfileArg::Default)),
            |_| None,
            OutputMode::Quiet,
        )
        .unwrap_err();
        assert!(
            matches!(
                err,
                ToolError::ProfileFixed {
                    key: Profile::Strict,
                    asked: Profile::Default
                }
            ),
            "{err:?}"
        );

        // 7. PQVCS_SIGNING_KEY metadata decoding and --profile validation.
        let env_key_text = strict_text.as_str().to_owned();
        let env_with_key =
            |name: &str| (name == SIGNING_KEY_VAR).then(|| OsString::from(&env_key_text));
        let env_meta = select_key_metadata_for_args_with_env_and_mode(
            &KeyArgs::plain(None, Some(ProfileArg::Strict)),
            env_with_key,
            OutputMode::Quiet,
        )
        .unwrap();
        assert_eq!(env_meta.key_id, strict_secret.key_id());
        assert_eq!(env_meta.alg, strict_secret.alg());
        assert_eq!(env_meta.source, KeySource::Environment);
        let err = key_with_env_and_mode(
            &KeyArgs::plain(None, Some(ProfileArg::Default)),
            env_with_key,
            OutputMode::Quiet,
        )
        .unwrap_err();
        assert!(
            matches!(
                err,
                ToolError::ProfileFixed {
                    key: Profile::Strict,
                    asked: Profile::Default
                }
            ),
            "{err:?}"
        );

        fs::remove_dir_all(&base).unwrap();
    }
}
