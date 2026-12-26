//! Shared configuration and mutually authenticated TLS wiring for the M8
//! standalone local-production daemons.
//!
//! The line-oriented configuration format deliberately carries no private key,
//! shared secret, password or tenant payload. Every secret is a separate file
//! reference resolved relative to the configuration file. The listener itself
//! is loopback-only in this M8 boundary; that is a verified configuration
//! invariant, not a claim of external production readiness.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::fs;
use std::net::{IpAddr, SocketAddr};
use std::path::{Path, PathBuf};
use std::time::Duration;

use pqvcs_hosted_net::tls::PeerPin;
use pqvcs_hosted_net::tls::{cert_digest, TlsIdentityMaterial, TlsServiceConfig, TlsTrust};
use pqvcs_hosted_net::{HostedScope, PeerCredential, PeerRole, ServiceConfig, TransportError};
use pqvcs_kernel_primitives::atomic_rename::{atomic_publish_file, AtomicPublishOptions};

/// Exact configuration schema accepted by the three daemon binaries.
pub const DAEMON_CONFIG_SCHEMA: &str = "pqvcs/m8-daemon-config/v1";
/// Maximum configuration file bytes.
pub const MAX_CONFIG_BYTES: u64 = 64 * 1024;
/// Maximum peer secret bytes. The minimum is enforced by the framed transport.
pub const MAX_SECRET_BYTES: u64 = 256;
/// Maximum one certificate/key file.
pub const MAX_TLS_FILE_BYTES: u64 = 64 * 1024;

/// Stable daemon configuration/startup error.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DaemonError {
    /// Stable machine-readable code.
    pub code: &'static str,
    /// Bounded non-secret detail.
    pub detail: String,
}

impl DaemonError {
    /// Constructs one error.
    pub fn new(code: &'static str, detail: impl Into<String>) -> Self {
        Self {
            code,
            detail: detail.into(),
        }
    }
    /// Stable machine-readable code.
    pub const fn code(&self) -> &'static str {
        self.code
    }
}

impl fmt::Display for DaemonError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.detail.is_empty() {
            f.write_str(self.code)
        } else {
            write!(f, "{}: {}", self.code, self.detail)
        }
    }
}
impl std::error::Error for DaemonError {}

impl From<TransportError> for DaemonError {
    fn from(error: TransportError) -> Self {
        Self::new(error.code(), error.to_string())
    }
}

fn config_error(field: &'static str) -> DaemonError {
    DaemonError::new("ERR_M8_DAEMON_CONFIG", field)
}

fn io_error(path: &Path, error: &std::io::Error) -> DaemonError {
    DaemonError::new(
        "ERR_M8_DAEMON_IO",
        format!("{}: {}", path.display(), error.kind()),
    )
}

/// Parsed line-oriented text configuration. Keys are case-sensitive and may
/// repeat only where the owning daemon defines a list.
#[derive(Debug, Clone, Default)]
pub struct TextConfig {
    values: BTreeMap<String, Vec<String>>,
}

impl TextConfig {
    /// Parses `key = value` lines. `#` starts a comment only at the beginning
    /// of a line or after whitespace; values are otherwise exact UTF-8 text.
    pub fn parse(input: &str) -> Result<Self, DaemonError> {
        let mut values: BTreeMap<String, Vec<String>> = BTreeMap::new();
        let mut count = 0usize;
        for original in input.lines() {
            let line = original.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            count = count.saturating_add(1);
            if count > 1_024 {
                return Err(config_error("configuration line capacity"));
            }
            let Some((key, value)) = line.split_once('=') else {
                return Err(config_error("configuration line lacks '='"));
            };
            let key = key.trim();
            let value = value.trim();
            if key.is_empty()
                || key.len() > 128
                || !key
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'-'))
                || value.len() > 4_096
            {
                return Err(config_error("configuration key or value shape"));
            }
            values
                .entry(key.to_owned())
                .or_default()
                .push(value.to_owned());
        }
        if values.is_empty() {
            return Err(config_error("empty configuration"));
        }
        Ok(Self { values })
    }

    /// Returns whether a key exists.
    pub fn contains(&self, key: &str) -> bool {
        self.values.contains_key(key)
    }

    /// Returns the only value for a key, refusing duplicates.
    pub fn one(&self, key: &str) -> Result<&str, DaemonError> {
        let values = self
            .values
            .get(key)
            .ok_or_else(|| config_error("required configuration key absent"))?;
        if values.len() != 1 {
            return Err(config_error("configuration key must occur exactly once"));
        }
        Ok(values[0].as_str())
    }

    /// Returns an optional singleton value.
    pub fn optional_one(&self, key: &str) -> Result<Option<&str>, DaemonError> {
        if !self.values.contains_key(key) {
            return Ok(None);
        }
        self.one(key).map(Some)
    }

    /// Returns all values for a repeatable key.
    pub fn repeated(&self, key: &str) -> Vec<&str> {
        self.values
            .get(key)
            .map(|values| values.iter().map(String::as_str).collect())
            .unwrap_or_default()
    }

    /// Iterates keys in deterministic order.
    pub fn keys(&self) -> impl Iterator<Item = &str> {
        self.values.keys().map(String::as_str)
    }
}

/// Encodes bytes as lowercase hex.
pub fn hex_encode(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len().saturating_mul(2));
    for byte in bytes {
        out.push(HEX[(byte >> 4) as usize] as char);
        out.push(HEX[(byte & 15) as usize] as char);
    }
    out
}

/// Decodes a fixed-size lowercase or uppercase hex value.
pub fn hex_array<const N: usize>(text: &str, field: &'static str) -> Result<[u8; N], DaemonError> {
    if text.len() != N.saturating_mul(2) || !text.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return Err(config_error(field));
    }
    let mut out = [0u8; N];
    for (index, pair) in text.as_bytes().as_chunks::<2>().0.iter().enumerate() {
        let hi = (pair[0] as char)
            .to_digit(16)
            .ok_or_else(|| config_error(field))? as u8;
        let lo = (pair[1] as char)
            .to_digit(16)
            .ok_or_else(|| config_error(field))? as u8;
        out[index] = (hi << 4) | lo;
    }
    Ok(out)
}

fn identity_text(text: &str, field: &'static str) -> Result<String, DaemonError> {
    if text.is_empty()
        || text.len() > 128
        || !text
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'-' | b'_'))
    {
        return Err(config_error(field));
    }
    Ok(text.to_owned())
}

fn dns_identity(text: &str) -> Result<String, DaemonError> {
    let value = identity_text(text, "tls_identity")?;
    if value != value.to_ascii_lowercase()
        || value
            .split('.')
            .any(|part| part.is_empty() || part.len() > 63)
    {
        return Err(config_error("tls_identity"));
    }
    Ok(value)
}

fn domain_text(text: &str, field: &'static str) -> Result<String, DaemonError> {
    let value = identity_text(text, field)?;
    let lowered = value.to_ascii_lowercase();
    if lowered.contains("production") || lowered.contains("external") {
        return Err(config_error(field));
    }
    Ok(value)
}

fn resolve(root: &Path, text: &str) -> Result<PathBuf, DaemonError> {
    if text.is_empty() || text.contains('\0') {
        return Err(config_error("path"));
    }
    let path = Path::new(text);
    let resolved = if path.is_absolute() {
        path.to_path_buf()
    } else {
        root.join(path)
    };
    Ok(resolved)
}

fn read_limited(path: &Path, maximum: u64, private: bool) -> Result<Vec<u8>, DaemonError> {
    let metadata = fs::metadata(path).map_err(|error| io_error(path, &error))?;
    if !metadata.is_file() || metadata.len() > maximum {
        return Err(DaemonError::new(
            "ERR_M8_DAEMON_IO",
            format!("{}: not a regular bounded file", path.display()),
        ));
    }
    #[cfg(unix)]
    if private {
        use std::os::unix::fs::PermissionsExt;
        if metadata.permissions().mode() & 0o077 != 0 {
            return Err(DaemonError::new(
                "ERR_M8_DAEMON_PERMISSION",
                format!(
                    "{}: private file is readable by group or others",
                    path.display()
                ),
            ));
        }
    }
    #[cfg(not(unix))]
    let _ = private;
    fs::read(path).map_err(|error| io_error(path, &error))
}

/// Creates a private directory (and any missing parent directories) with mode
/// `0700` on Unix, refuses symlinks at the target path, and tightens an
/// existing directory's permissions to `0700` if group or other bits are set.
pub fn create_private_dir_all(path: &Path) -> Result<(), DaemonError> {
    if path.as_os_str().is_empty() {
        return Ok(());
    }
    let mut builder = fs::DirBuilder::new();
    builder.recursive(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        builder.mode(0o700);
    }
    builder
        .create(path)
        .map_err(|error| io_error(path, &error))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let metadata = fs::symlink_metadata(path).map_err(|error| io_error(path, &error))?;
        if !metadata.is_dir() {
            return Err(DaemonError::new(
                "ERR_M8_DAEMON_IO",
                format!("{}: expected a directory", path.display()),
            ));
        }
        if metadata.permissions().mode() & 0o077 != 0 {
            fs::set_permissions(path, fs::Permissions::from_mode(0o700))
                .map_err(|error| io_error(path, &error))?;
        }
    }
    Ok(())
}

#[cfg(unix)]
fn apply_private_open_options(options: &mut fs::OpenOptions) {
    use std::os::unix::fs::OpenOptionsExt;
    options.mode(0o600);
    options.custom_flags(rustix::fs::OFlags::NOFOLLOW.bits() as i32);
}

#[cfg(not(unix))]
fn apply_private_open_options(_options: &mut fs::OpenOptions) {}

#[cfg(all(debug_assertions, unix))]
fn open_private_new(path: &Path) -> std::io::Result<fs::File> {
    let mut options = fs::OpenOptions::new();
    options.write(true).create_new(true);
    apply_private_open_options(&mut options);
    options.open(path)
}

fn write_and_sync_file(path: &Path, mut file: fs::File, bytes: &[u8]) -> Result<(), DaemonError> {
    use std::io::Write;
    let result = file.write_all(bytes).and_then(|()| file.sync_all());
    drop(file);
    if let Err(error) = result {
        let _ = fs::remove_file(path);
        return Err(io_error(path, &error));
    }
    Ok(())
}

#[cfg(all(debug_assertions, unix))]
#[doc(hidden)]
pub fn write_private(path: &Path, bytes: &[u8]) -> Result<(), DaemonError> {
    if let Some(parent) = path.parent() {
        create_private_dir_all(parent)?;
    }
    let file = open_private_new(path).map_err(|error| io_error(path, &error))?;
    write_and_sync_file(path, file, bytes)
}

/// Non-secret independence identity declared by one daemon instance.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DaemonIndependence {
    /// Frozen logical endpoint identity, for example `BACKUP-CUSTODY-01`.
    pub logical_id: String,
    /// Independent administration domain label.
    pub administration: String,
    /// Independent access-control domain label.
    pub access: String,
    /// Independent failure-domain label.
    pub failure_domain: String,
    /// Independent key-custody domain label.
    pub key_custody: String,
}

impl DaemonIndependence {
    #[doc(hidden)]
    pub fn parse(config: &TextConfig) -> Result<Self, DaemonError> {
        let out = Self {
            logical_id: identity_text(config.one("logical_id")?, "logical_id")?,
            administration: domain_text(config.one("administration")?, "administration")?,
            access: domain_text(config.one("access")?, "access")?,
            failure_domain: domain_text(config.one("failure_domain")?, "failure_domain")?,
            key_custody: domain_text(config.one("key_custody")?, "key_custody")?,
        };
        let mut distinct = BTreeSet::new();
        for value in [
            &out.administration,
            &out.access,
            &out.failure_domain,
            &out.key_custody,
        ] {
            if !distinct.insert(value) {
                return Err(config_error("independence labels must be distinct"));
            }
        }
        Ok(out)
    }

    /// Canonical bounded representation used in status responses.
    pub fn canonical_bytes(&self) -> Vec<u8> {
        let mut out = Vec::new();
        for value in [
            &self.logical_id,
            &self.administration,
            &self.access,
            &self.failure_domain,
            &self.key_custody,
        ] {
            out.extend_from_slice(&(value.len() as u32).to_be_bytes());
            out.extend_from_slice(value.as_bytes());
        }
        out
    }
}

/// One mutually authenticated peer enrollment.
#[derive(Clone)]
pub struct DaemonPeer {
    /// Framed-transport credential loaded from its separate secret file.
    pub credential: PeerCredential,
    /// Accepted certificate leaf SHA-384 digests for rotation overlap.
    pub leaf_digests: BTreeSet<[u8; 48]>,
}

/// Loaded loopback mTLS configuration.
#[derive(Clone)]
pub struct DaemonTls {
    /// Loopback bind address.
    pub bind: SocketAddr,
    /// DNS/TLS and framed service identity.
    pub tls_identity: String,
    /// Service certificate chain and private key.
    pub material: TlsIdentityMaterial,
    /// Roots, pins and revocations.
    pub trust: TlsTrust,
    /// Framed peer credentials in deterministic order.
    pub peers: Vec<DaemonPeer>,
    /// Challenge lifetime.
    pub challenge_lifetime: Duration,
}

impl fmt::Debug for DaemonTls {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DaemonTls")
            .field("bind", &self.bind)
            .field("tls_identity", &self.tls_identity)
            .field("peer_count", &self.peers.len())
            .finish_non_exhaustive()
    }
}

impl DaemonTls {
    /// Constructs the hosted-net TLS listener configuration.
    pub fn listener_config(&self) -> TlsServiceConfig {
        TlsServiceConfig {
            bind: self.bind,
            service_material: self.material.clone(),
            trust: self.trust.clone(),
            framed: ServiceConfig {
                bind: self.bind,
                challenge_lifetime: self.challenge_lifetime,
                service_identity: self.tls_identity.clone(),
                peers: self
                    .peers
                    .iter()
                    .map(|peer| peer.credential.clone())
                    .collect(),
            },
        }
    }
}

#[doc(hidden)]
pub fn parse_peer_scope(value: &str) -> Result<HostedScope, DaemonError> {
    let mut parts = value.splitn(5, ':');
    let team = hex_array::<16>(
        parts.next().ok_or_else(|| config_error("peer scope"))?,
        "peer scope",
    )?;
    let repository = hex_array::<16>(
        parts.next().ok_or_else(|| config_error("peer scope"))?,
        "peer scope",
    )?;
    let authority_journal = hex_array::<16>(
        parts.next().ok_or_else(|| config_error("peer scope"))?,
        "peer scope",
    )?;
    let target_log = hex_array::<16>(
        parts.next().ok_or_else(|| config_error("peer scope"))?,
        "peer scope",
    )?;
    let target = parts.next().ok_or_else(|| config_error("peer scope"))?;
    HostedScope::new(team, repository, authority_journal, target_log, target)
        .map_err(|_| config_error("peer scope"))
}

fn parse_leaf_digests(
    values: &[&str],
    field: &'static str,
) -> Result<BTreeSet<[u8; 48]>, DaemonError> {
    let mut out = BTreeSet::new();
    for value in values {
        if !out.insert(hex_array::<48>(value, field)?) {
            return Err(config_error(field));
        }
    }
    if out.is_empty() {
        return Err(config_error(field));
    }
    Ok(out)
}

fn load_tls(config: &TextConfig, root: &Path) -> Result<DaemonTls, DaemonError> {
    let self_hosted_appliance = match config.optional_one("deployment_mode")? {
        None | Some("m8-local") => false,
        Some("self-hosted-single-tenant") => true,
        Some(_) => return Err(config_error("deployment_mode")),
    };
    let bind = config
        .one("bind")?
        .parse::<SocketAddr>()
        .map_err(|_| config_error("bind"))?;
    if !self_hosted_appliance
        && !matches!(bind.ip(), IpAddr::V4(ip) if ip.is_loopback())
        && !matches!(bind.ip(), IpAddr::V6(ip) if ip.is_loopback())
    {
        return Err(DaemonError::new(
            "ERR_M8_DAEMON_EXTERNAL_ROUTE",
            "daemon bind is not loopback",
        ));
    }
    if bind.port() == 0 {
        return Err(config_error("bind"));
    }
    let tls_identity = dns_identity(config.one("tls_identity")?)?;

    let certificate_values = config.repeated("tls.certificate_chain_der");
    if certificate_values.is_empty() || certificate_values.len() > 8 {
        return Err(config_error("tls.certificate_chain_der"));
    }
    let mut chain = Vec::with_capacity(certificate_values.len());
    for value in certificate_values {
        chain.push(read_limited(
            &resolve(root, value)?,
            MAX_TLS_FILE_BYTES,
            false,
        )?);
    }
    if chain.is_empty() {
        return Err(config_error("tls.certificate_chain_der"));
    }
    let key_path = resolve(root, config.one("tls.private_key_pkcs8_der")?)?;
    let private_key = read_limited(&key_path, MAX_TLS_FILE_BYTES, true)?;
    let material = TlsIdentityMaterial::from_der(chain, private_key);
    if let Some(expected) = config.optional_one("tls.leaf_digest")? {
        let expected = hex_array::<48>(expected, "tls.leaf_digest")?;
        if cert_digest(&material.cert_chain_der[0]) != expected {
            return Err(config_error("tls.leaf_digest"));
        }
    }

    let root_values = config.repeated("tls.trust_root_der");
    if root_values.is_empty() || root_values.len() > 8 {
        return Err(config_error("tls.trust_root_der"));
    }
    let mut roots = Vec::with_capacity(root_values.len());
    for value in root_values {
        roots.push(read_limited(
            &resolve(root, value)?,
            MAX_TLS_FILE_BYTES,
            false,
        )?);
    }
    let mut revoked = BTreeSet::new();
    for value in config.repeated("tls.revoked_leaf_digest") {
        if !revoked.insert(hex_array::<48>(value, "tls.revoked_leaf_digest")?) {
            return Err(config_error("tls.revoked_leaf_digest"));
        }
    }

    let mut indices = BTreeSet::new();
    for key in config.keys() {
        let Some(rest) = key.strip_prefix("peer.") else {
            continue;
        };
        let Some((index, _field)) = rest.split_once('.') else {
            continue;
        };
        let index = index
            .parse::<u32>()
            .map_err(|_| config_error("peer index"))?;
        if index == 0 || index > 64 {
            return Err(config_error("peer index"));
        }
        indices.insert(index);
    }
    if indices.is_empty() {
        return Err(config_error("at least one peer is required"));
    }
    let mut peers = Vec::new();
    let mut pins = BTreeMap::new();
    let mut peer_identities = BTreeSet::new();
    for index in indices {
        let prefix = format!("peer.{index}.");
        let identity = identity_text(config.one(&format!("{prefix}identity"))?, "peer identity")?;
        if identity == tls_identity || !peer_identities.insert(identity.clone()) {
            return Err(config_error("peer identity"));
        }
        let role_text = config.one(&format!("{prefix}role"))?;
        let secret_path = resolve(root, config.one(&format!("{prefix}secret_file"))?)?;
        let secret = read_limited(&secret_path, MAX_SECRET_BYTES, true)?;
        if secret.len() < 32 {
            return Err(config_error("peer secret length"));
        }
        let mut credential = match role_text {
            "client" => PeerCredential::client(identity.clone(), secret),
            "operator" => PeerCredential::operator(identity.clone(), secret),
            _ => return Err(config_error("peer role")),
        };
        let scope_values = config.repeated(&format!("{prefix}scope"));
        if scope_values.len() > 64 {
            return Err(config_error("peer scope"));
        }
        let mut seen_scopes = BTreeSet::new();
        for scope_value in scope_values {
            let scope = parse_peer_scope(scope_value)?;
            if !seen_scopes.insert(scope.clone()) {
                return Err(config_error("peer scope"));
            }
            credential = credential.allow_scope(scope);
        }
        let leaf_values = config.repeated(&format!("{prefix}leaf_digest"));
        let leaf_digests = parse_leaf_digests(&leaf_values, "peer leaf digest")?;
        pins.insert(
            identity,
            PeerPin {
                role: credential.role,
                leaf_digests: leaf_digests.clone(),
            },
        );
        peers.push(DaemonPeer {
            credential,
            leaf_digests,
        });
    }

    let service_leaf = cert_digest(&material.cert_chain_der[0]);
    pins.insert(
        tls_identity.clone(),
        PeerPin {
            role: PeerRole::Client,
            leaf_digests: BTreeSet::from([service_leaf]),
        },
    );

    let challenge_ms = config
        .optional_one("challenge_lifetime_ms")?
        .unwrap_or("30000")
        .parse::<u64>()
        .map_err(|_| config_error("challenge_lifetime_ms"))?;
    if !(1..=60_000).contains(&challenge_ms) {
        return Err(config_error("challenge_lifetime_ms"));
    }

    Ok(DaemonTls {
        bind,
        tls_identity,
        material,
        trust: TlsTrust {
            root_certs_der: roots,
            pins,
            revoked_leaf_digests: revoked,
        },
        peers,
        challenge_lifetime: Duration::from_millis(challenge_ms),
    })
}

/// Fully loaded common daemon configuration.
#[derive(Debug)]
pub struct DaemonConfig {
    /// Daemon discriminator (`backup-custody`, `telemetry`, or `witness-operator`).
    pub daemon: String,
    /// Independent logical/administration/access/failure/key-custody identity.
    pub independence: DaemonIndependence,
    /// Local durable state root.
    pub storage_dir: PathBuf,
    /// Loopback mTLS configuration.
    pub tls: DaemonTls,
}

/// Loads a bounded text configuration and returns it with the directory used
/// for relative file references.
pub fn load_text_config(path: &Path) -> Result<(TextConfig, PathBuf), DaemonError> {
    let bytes = read_limited(path, MAX_CONFIG_BYTES, false)?;
    let text = String::from_utf8(bytes).map_err(|_| config_error("configuration utf8"))?;
    let parsed = TextConfig::parse(&text)?;
    let root = path
        .parent()
        .map(Path::to_path_buf)
        .unwrap_or_else(|| PathBuf::from("."));
    Ok((parsed, root))
}

impl DaemonConfig {
    /// Loads and validates one daemon configuration.
    pub fn load(path: &Path, expected_daemon: &str) -> Result<Self, DaemonError> {
        let (parsed, root) = load_text_config(path)?;
        if parsed.one("schema")? != DAEMON_CONFIG_SCHEMA {
            return Err(config_error("schema"));
        }
        let daemon = parsed.one("daemon")?;
        if daemon != expected_daemon {
            return Err(config_error("daemon"));
        }
        let independence = DaemonIndependence::parse(&parsed)?;
        let storage_dir = resolve(&root, parsed.one("storage_dir")?)?;
        let tls = load_tls(&parsed, &root)?;
        Ok(Self {
            daemon: daemon.to_owned(),
            independence,
            storage_dir,
            tls,
        })
    }
}

/// Writes bytes durably to a fresh immutable file using create-new semantics.
/// Existing files are never replaced; the caller decides whether exact bytes
/// are an inert retry or different bytes are a conflict.
pub fn write_immutable(path: &Path, bytes: &[u8], private: bool) -> Result<bool, DaemonError> {
    if let Some(parent) = path.parent() {
        create_private_dir_all(parent)?;
    }
    let mut options = fs::OpenOptions::new();
    options.write(true).create_new(true);
    if private {
        apply_private_open_options(&mut options);
    } else {
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.custom_flags(rustix::fs::OFlags::NOFOLLOW.bits() as i32);
        }
    }
    let file = match options.open(path) {
        Ok(file) => file,
        Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {
            if let Ok(metadata) = fs::symlink_metadata(path)
                && metadata.file_type().is_symlink()
            {
                return Err(DaemonError::new(
                    "ERR_M8_DAEMON_IO",
                    format!("{}: refuses symlink", path.display()),
                ));
            }
            return Ok(false);
        }
        Err(error) => return Err(io_error(path, &error)),
    };
    write_and_sync_file(path, file, bytes)?;
    Ok(true)
}

/// Reads a bounded durable file.
pub fn read_bounded(path: &Path, maximum: u64) -> Result<Vec<u8>, DaemonError> {
    read_limited(path, maximum, false)
}

/// Reads a bounded separately permissioned secret file.
pub fn read_private_bounded(path: &Path, maximum: u64) -> Result<Vec<u8>, DaemonError> {
    read_limited(path, maximum, true)
}

/// Resolves a configuration-relative path.
pub fn resolve_config_path(root: &Path, text: &str) -> Result<PathBuf, DaemonError> {
    resolve(root, text)
}

/// Writes a small private state file, replacing it only through a same-directory
/// temporary file and rename. This is for mutable daemon state, never immutable
/// evidence objects.
pub fn write_private_atomic(path: &Path, bytes: &[u8]) -> Result<(), DaemonError> {
    let parent = path.parent().ok_or_else(|| config_error("state path"))?;
    create_private_dir_all(parent)?;
    let name = path
        .file_name()
        .and_then(|name| name.to_str())
        .unwrap_or("state");
    let prefix = format!(".{name}.tmp");
    atomic_publish_file(
        path,
        bytes,
        AtomicPublishOptions::default()
            .with_temp_prefix(&prefix)
            .with_private_mode(true),
    )
    .map_err(|err| io_error(&err.path, &err.source))
}
