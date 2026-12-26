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
use pqvcs_kernel::crypto::{KeyId, KeyPair, Profile, SecretKey, SigAlgorithm};
use pqvcs_kernel::KernelError;
use pqvcs_keystore::error::{DAMAGED, NO_ATOMIC_CREATE, PERMISSIONS, WRONG_OWNER};
use pqvcs_keystore::file::read_private_key_file;
use pqvcs_keystore::{
    CloudKmsSigner, Created, KeyStore, KeyStoreError, KeyUri, OsKeychainSigner, Pkcs11Signer,
    SignerBackend, SignerBackendKind, SoftwareSigner,
};
use zeroize::Zeroizing;

use crate::display::escape;
use crate::error::ToolError;
use crate::https_kms::HttpsKmsSigner;
use crate::json;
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
pub(crate) const KEY_DIR_NAME: &str = "pqvcs-sign";
/// The Laptop_Key file's name inside the Key_Store.
pub const KEY_FILE_NAME: &str = "signing-key";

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
pub(crate) fn profile_name(p: Profile) -> &'static str {
    match p {
        Profile::Default => "default",
        Profile::Strict => "strict",
    }
}

/// `default (id-MLDSA87-ECDSA-P384-SHA512)`: a key's profile and algorithm ID.
pub(crate) fn profile_label(pair: &KeyPair) -> String {
    profile_label_for(pair.profile(), pair.alg())
}

/// Formats `<profile> (<algorithm id>)` for any [`SignerBackend`] or [`PublicKey`].
pub(crate) fn profile_label_for(profile: Profile, alg: SigAlgorithm) -> String {
    format!("{} ({})", profile_name(profile), escape(alg.id()))
}

/// Flags for `pqvcs-sign key` without nested lifecycle subcommands, used by
/// two-stage lazy dispatch so `pqvcs-sign key` avoids constructing child
/// subcommand parsers when no child is requested.
#[derive(Debug, Args)]
#[doc(hidden)]
pub struct KeyBaseArgs {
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
}

impl KeyBaseArgs {
    pub(crate) fn into_key_args(self, action: Option<KeyCommand>) -> KeyArgs {
        KeyArgs {
            key_file: self.key_file,
            signer_backend: self.signer_backend,
            key_uri: self.key_uri,
            ca_bundle: self.ca_bundle,
            profile: self.profile,
            action,
        }
    }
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

fn check_profile(key: Profile, profile: Option<Profile>) -> Result<(), ToolError> {
    if let Some(asked) = profile
        && key != asked
    {
        return Err(ToolError::ProfileFixed { key, asked });
    }
    Ok(())
}

fn resolve_effective_key_uri(
    signer_backend: Option<SignerBackendArg>,
    key_uri: Option<&str>,
    key_file: Option<&Path>,
    env: impl Fn(&str) -> Option<OsString>,
) -> Result<Option<(String, KeyUri)>, ToolError> {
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
    let Some(uri_str) = effective_uri else {
        if let Some(want) = requested_kind
            && want != SignerBackendKind::Software
        {
            return Err(ToolError::SignerBackend(format!(
                "--signer-backend {want} requires --key-uri <URI> (or {SIGNING_KEY_URI_VAR})"
            )));
        }
        return Ok(None);
    };
    if key_file.is_some() {
        return Err(ToolError::SignerBackend(
            "--key-uri cannot be combined with --key-file".to_owned(),
        ));
    }
    let parsed = KeyUri::parse(&uri_str).map_err(|e| ToolError::SignerBackend(e.to_string()))?;
    if let Some(want) = requested_kind
        && parsed.backend_kind() != want
    {
        return Err(ToolError::SignerBackend(format!(
            "--signer-backend {want} does not match key URI '{uri_str}' (implies {})",
            parsed.backend_kind()
        )));
    }
    Ok(Some((uri_str, parsed)))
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
    let selected = if let Some((_uri_str, parsed)) =
        resolve_effective_key_uri(signer_backend, key_uri, key_file, &env)?
    {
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
        let sw = select_key_with_env_and_mode(key_file, profile, env, mode)?;
        let desc = sw.source.describe();
        SelectedSigner {
            signer: Box::new(SoftwareSigner::new(sw.pair, desc)),
            source: sw.source,
        }
    };

    check_profile(selected.signer.profile(), profile)?;
    Ok(selected)
}

/// Resolves the [`KeyId`] of an existing signing key for read-only verification
/// pin lookup. Software keys (`--key-file`, `file://` URI, `PQVCS_SIGNING_KEY`,
/// or an existing Laptop_Key) use metadata-only loading without keypair
/// expansion, durability barriers, or key creation; external signer backends
/// query their public key handle.
pub(crate) fn select_existing_signer_key_id_with_env_and_mode(
    signer_backend: Option<SignerBackendArg>,
    key_uri: Option<&str>,
    key_file: Option<&Path>,
    ca_bundle: Option<&Path>,
    profile: Option<Profile>,
    env: impl Fn(&str) -> Option<OsString>,
    mode: OutputMode,
) -> Result<KeyId, ToolError> {
    if let Some((uri_str, parsed)) =
        resolve_effective_key_uri(signer_backend, key_uri, key_file, &env)?
    {
        if let KeyUri::File(path) = parsed {
            let (key_id, alg) = load_key_file_metadata(&path, mode)?;
            check_profile(alg.profile(), profile)?;
            return Ok(key_id);
        }
        let selected = select_signer_with_env_and_mode(
            signer_backend,
            Some(&uri_str),
            None,
            ca_bundle,
            profile,
            env,
            mode,
        )?;
        return Ok(selected.signer.key_id());
    }
    let (key_id, _alg) =
        select_existing_key_metadata_with_env_and_mode(key_file, profile, env, mode)?;
    Ok(key_id)
}

/// Loads `(KeyId, SigAlgorithm)` metadata for an existing software key
/// (`--key-file`, `PQVCS_SIGNING_KEY`, or existing Laptop_Key) without
/// expanding the cryptographic keypair, running durability barriers, or
/// creating a new Laptop_Key.
#[doc(hidden)]
pub fn select_existing_key_metadata_with_env_and_mode(
    key_file: Option<&Path>,
    profile: Option<Profile>,
    env: impl Fn(&str) -> Option<OsString>,
    mode: OutputMode,
) -> Result<(KeyId, SigAlgorithm), ToolError> {
    let (key_id, alg) = if let Some(path) = key_file {
        load_key_file_metadata(path, mode)?
    } else if let Some(text) = key_from_environment(&env)? {
        SecretKey::metadata_from_text(&text).inspect_err(|_| {
            if !mode.is_json() {
                errln!("pqvcs-sign: the key in {SIGNING_KEY_VAR} can't be used");
            }
        })?
    } else {
        let store = locate_store(env, mode)?;
        let path = store.path(KEY_FILE_NAME);
        store
            .load_metadata(KEY_FILE_NAME)
            .map_err(|e| store_error(e, &path, mode))?
            .ok_or(ToolError::KeyStore {
                path,
                reason: "no laptop key exists",
            })?
    };
    check_profile(alg.profile(), profile)?;
    Ok((key_id, alg))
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
pub(crate) fn select_key_with_env_and_mode(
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
    check_profile(selected.pair.profile(), profile)?;
    Ok(selected)
}

/// Metadata of the selected key for read-only display (`pqvcs-sign key`)
/// without expanding cryptographic key pairs.
#[derive(Debug, Clone, PartialEq, Eq)]
#[doc(hidden)]
pub struct SelectedKeyMetadata {
    #[doc(hidden)]
    pub key_id: KeyId,
    #[doc(hidden)]
    pub alg: SigAlgorithm,
    backend: SignerBackendKind,
    #[doc(hidden)]
    pub source: KeySource,
}

/// `pqvcs-sign key`: prints the Key_ID and Profile it would sign with
/// (Requirement 3.7), creating a Laptop_Key if needed.
pub fn key(args: &KeyArgs) -> Result<(), ToolError> {
    key_with_mode(args, OutputMode::Human)
}

/// Like [`key`], formatting output according to `mode`.
pub(crate) fn key_with_mode(args: &KeyArgs, mode: OutputMode) -> Result<(), ToolError> {
    key_with_env_and_mode(args, |name| std::env::var_os(name), mode)
}

#[doc(hidden)]
pub fn key_with_env_and_mode(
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

#[doc(hidden)]
pub fn select_key_metadata_for_args_with_env_and_mode(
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
    check_profile(selected.alg.profile(), profile)?;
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
#[doc(hidden)]
pub fn laptop_key(
    profile: Profile,
    ci: bool,
    env: impl Fn(&str) -> Option<OsString>,
    mode: OutputMode,
) -> Result<SelectedKey, ToolError> {
    let store = locate_store(env, mode)?;
    let path = store.path(KEY_FILE_NAME);
    let (pair, created) = match load_confirmed_laptop_key(&store, KEY_FILE_NAME)
        .map_err(|e| store_error(e, &path, mode))?
    {
        Some(pair) => (pair, Created::Existing),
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

#[cfg(not(all(debug_assertions, unix)))]
fn load_existing_laptop_key_metadata(
    store: &KeyStore,
    entry: &str,
) -> Result<Option<(KeyId, SigAlgorithm)>, KeyStoreError> {
    store.load_metadata_confirmed(entry)
}

#[cfg(all(debug_assertions, unix))]
fn load_existing_laptop_key_metadata(
    store: &KeyStore,
    entry: &str,
) -> Result<Option<(KeyId, SigAlgorithm)>, KeyStoreError> {
    if take_confirm_durability_fault(store.dir()) {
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

#[cfg(not(all(debug_assertions, unix)))]
fn load_confirmed_laptop_key(
    store: &KeyStore,
    entry: &str,
) -> Result<Option<KeyPair>, KeyStoreError> {
    store.load_confirmed_key_pair(entry)
}

#[cfg(all(debug_assertions, unix))]
fn load_confirmed_laptop_key(
    store: &KeyStore,
    entry: &str,
) -> Result<Option<KeyPair>, KeyStoreError> {
    if take_confirm_durability_fault(store.dir()) {
        return Err(KeyStoreError::PublicationUncertain {
            entry: entry.to_owned(),
            dir: store.dir().to_path_buf(),
            source: io::Error::other("injected directory flush failure"),
        });
    }
    store.load_confirmed_key_pair(entry)
}

#[cfg(all(debug_assertions, unix))]
std::thread_local! {
    static CONFIRM_FAULTS: std::cell::RefCell<std::collections::VecDeque<PathBuf>> =
        const { std::cell::RefCell::new(std::collections::VecDeque::new()) };
}

#[cfg(all(debug_assertions, unix))]
#[doc(hidden)]
pub fn fail_next_confirm_durability(dir: impl Into<PathBuf>) {
    CONFIRM_FAULTS.with(|faults| faults.borrow_mut().push_back(dir.into()));
}

#[cfg(all(debug_assertions, unix))]
#[doc(hidden)]
pub fn take_confirm_durability_fault(dir: &Path) -> bool {
    CONFIRM_FAULTS.with(|faults| {
        let mut faults = faults.borrow_mut();
        let Some(index) = faults.iter().position(|target| target == dir) else {
            return false;
        };
        let _ = faults.remove(index);
        true
    })
}
