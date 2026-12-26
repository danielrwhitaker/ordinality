//! Git `gpg.program` signing and verification adapter (`pqvcs-sign git-signer`).
//!
//! Implements Git's `gpg.program` CLI contract (`-bsau`, `--verify`,
//! `--status-fd`, `--keyid-format`) so developers can sign and verify Git
//! commits and tags with post-quantum `pqvcs-sign` keys (both `default` and
//! `strict` profiles) and see GPG-compatible verification status in Git.

use std::fs::{self, File};
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};

use clap::Args;
use pqvcs_kernel_primitives::artifact::{
    verify_artifact, ArtifactDigest, Claims, SignatureFile, VerifyOptions,
};
use pqvcs_kernel_primitives::clock::{Clock, SystemClock};
use pqvcs_kernel_primitives::crypto::{KeyId, Profile};
use pqvcs_kernel_primitives::encoding::Canonical;
use pqvcs_kernel_primitives::hash::HashAlgorithm;

use crate::base64::{decode_standard_whitespace, encode_standard_wrapped};
use crate::display::{escape, utc_time};
use crate::error::ToolError;
use crate::keys::{
    profile_name, select_existing_signer_key_id_with_env_and_mode, select_signer_with_env_and_mode,
    ProfileArg, SignerBackendArg,
};
use crate::output::OutputMode;
use crate::revocation::{load_revocation_manifest, RevocationManifest};
use crate::verify::{load_key_file_public, parse_key_id};

const PGP_BEGIN: &str = "-----BEGIN PGP SIGNATURE-----";
const PGP_END: &str = "-----END PGP SIGNATURE-----";
const GIT_OBJECT_CLAIM_NAME: &[u8] = b"git-object";
const ALLOWED_KEYS_VAR: &str = "PQVCS_GIT_ALLOWED_KEYS";
const ALLOWED_KEYS_FILE_VAR: &str = "PQVCS_GIT_ALLOWED_KEYS_FILE";
const REVOCATION_FILE_VAR: &str = "PQVCS_REVOCATION_FILE";
const REVOCATION_AUTHORITIES_VAR: &str = "PQVCS_REVOCATION_AUTHORITIES";
const GIT_PROFILE_VAR: &str = "PQVCS_GIT_PROFILE";
/// Maximum Git commit/tag payload size accepted (4 MiB).
const MAX_GIT_PAYLOAD_LEN: u64 = 4 * 1024 * 1024;
/// Maximum armored signature size accepted (128 KiB).
const MAX_ARMORED_SIG_LEN: u64 = 128 * 1024;

/// Flags for `pqvcs-sign git-signer` (GPG-compatible `gpg.program` interface).
#[derive(Debug, Args)]
pub struct GitSignerArgs {
    /// Create a detached signature (Git passes `-b` / `-bsau`).
    #[arg(short = 'b', long = "detach-sign")]
    pub detach_sign: bool,
    /// Make a signature (Git passes `-s` / `-bsau`).
    #[arg(short = 's', long = "sign")]
    pub sign: bool,
    /// Create ASCII-armored output (Git passes `-a` / `-bsau`).
    #[arg(short = 'a', long = "armor")]
    pub armor: bool,
    /// Signer user ID or key identifier (Git passes `-u <user>`).
    #[arg(short = 'u', long = "local-user", value_name = "USER")]
    pub local_user: Option<String>,
    /// Verify a detached signature (`--verify <sig-file> [payload-file|-]`).
    #[arg(long = "verify")]
    pub verify: bool,
    /// File descriptor number for GPG `[GNUPG:]` status lines (e.g. `1` or `2`).
    #[arg(long = "status-fd", value_name = "FD")]
    pub status_fd: Option<u32>,
    /// Accepted for GPG compatibility (`--keyid-format=long`).
    #[arg(long = "keyid-format", value_name = "FMT")]
    pub keyid_format: Option<String>,
    /// Write signature output to this file instead of stdout.
    #[arg(short = 'o', long = "output", value_name = "FILE")]
    pub output: Option<PathBuf>,
    /// Accepted for GPG compatibility.
    #[arg(long = "batch")]
    pub batch: bool,
    /// Accepted for GPG compatibility.
    #[arg(long = "no-tty")]
    pub no_tty: bool,
    /// Accepted for GPG compatibility.
    #[arg(short = 'v', long = "verbose")]
    pub verbose: bool,
    /// Accepted for GPG compatibility.
    #[arg(long = "yes")]
    pub yes: bool,
    /// Use the key in this file instead of PQVCS_SIGNING_KEY or the laptop key.
    #[arg(long = "key-file", value_name = "F")]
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
    /// The profile the signing key must have (`default` or `strict`).
    #[arg(long = "profile", value_enum, value_name = "P")]
    pub profile: Option<ProfileArg>,
    /// Pinned Key_ID allowed when verifying (repeatable).
    #[arg(long = "pin", value_name = "KEY_ID", value_parser = parse_key_id)]
    pub pins: Vec<KeyId>,
    /// File containing allowed Key_IDs when verifying.
    #[arg(long = "pins-file", value_name = "PATH")]
    pub pins_file: Option<PathBuf>,
    /// Signed revocation manifest to check when verifying.
    #[arg(long = "revocation-file", value_name = "PATH")]
    pub revocation_file: Option<PathBuf>,
    /// Pinned revocation authority Key_ID allowed to sign revocations for other keys (repeatable).
    #[arg(long = "revocation-authority", value_name = "KEY_ID", value_parser = parse_key_id)]
    pub revocation_authorities: Vec<KeyId>,
    /// Positional files (`<sig_file> <payload_file>` for `--verify`, or `[payload_file]` for sign).
    #[arg(value_name = "FILES")]
    pub files: Vec<PathBuf>,
}

enum StatusSink {
    None,
    Stdout,
    Stderr,
    #[cfg(unix)]
    File(File),
}

impl StatusSink {
    fn open(fd: Option<u32>) -> Result<Self, ToolError> {
        match fd {
            None => Ok(Self::None),
            Some(1) => Ok(Self::Stdout),
            Some(2) => Ok(Self::Stderr),
            Some(n) => open_extra_fd(n),
        }
    }

    fn write_line(&mut self, line: &str) {
        match self {
            Self::None => {}
            Self::Stdout => {
                let mut out = io::stdout().lock();
                let _ = out.write_all(line.as_bytes());
                let _ = out.write_all(b"\n");
                let _ = out.flush();
            }
            Self::Stderr => {
                let mut err = io::stderr().lock();
                let _ = err.write_all(line.as_bytes());
                let _ = err.write_all(b"\n");
                let _ = err.flush();
            }
            #[cfg(unix)]
            Self::File(file) => {
                let _ = file.write_all(line.as_bytes());
                let _ = file.write_all(b"\n");
                let _ = file.flush();
            }
        }
    }
}

#[cfg(unix)]
fn open_extra_fd(fd: u32) -> Result<StatusSink, ToolError> {
    let path = PathBuf::from(format!("/dev/fd/{fd}"));
    let file = fs::OpenOptions::new()
        .write(true)
        .open(&path)
        .map_err(|source| ToolError::Io { path, source })?;
    Ok(StatusSink::File(file))
}

#[cfg(not(unix))]
fn open_extra_fd(fd: u32) -> Result<StatusSink, ToolError> {
    Err(ToolError::GitSigner(format!(
        "unsupported --status-fd={fd} on this platform (expected 1 or 2)"
    )))
}

/// Armors raw `.pqsig` bytes into a PGP signature block recognized by Git.
pub(crate) fn armor_signature(sig_bytes: &[u8]) -> String {
    let body = encode_standard_wrapped(sig_bytes, 64);
    format!("{PGP_BEGIN}\nVersion: pqvcs-sign\n\n{body}\n{PGP_END}\n")
}

/// Extracts raw `.pqsig` bytes from a PGP-armored signature block.
pub(crate) fn dearmor_signature(armored: &str) -> Result<Vec<u8>, String> {
    let mut in_block = false;
    let mut in_body = false;
    let mut b64 = String::new();
    for raw_line in armored.lines() {
        let line = raw_line.trim_end_matches('\r');
        if !in_block {
            if line == PGP_BEGIN {
                in_block = true;
            }
            continue;
        }
        if line == PGP_END {
            return decode_standard_whitespace(&b64)
                .map_err(|e| format!("invalid armor base64: {e}"));
        }
        if !in_body {
            if line.is_empty() {
                in_body = true;
            }
            continue;
        }
        // Skip optional OpenPGP CRC24 line starting with '=' if present.
        if line.starts_with('=') && line.len() == 5 {
            continue;
        }
        b64.push_str(line);
    }
    Err("missing PGP signature armor block".to_owned())
}

fn read_input_bytes(path: Option<&Path>, max_len: u64) -> Result<Vec<u8>, ToolError> {
    let mut out = Vec::new();
    match path {
        None => {
            let stdin = io::stdin();
            Read::take(stdin.lock(), max_len.saturating_add(1))
                .read_to_end(&mut out)
                .map_err(|source| ToolError::Io {
                    path: PathBuf::from("<stdin>"),
                    source,
                })?;
        }
        Some(p) if p == Path::new("-") => {
            let stdin = io::stdin();
            Read::take(stdin.lock(), max_len.saturating_add(1))
                .read_to_end(&mut out)
                .map_err(|source| ToolError::Io {
                    path: PathBuf::from("<stdin>"),
                    source,
                })?;
        }
        Some(p) => {
            let file = File::open(p).map_err(|source| ToolError::Io {
                path: p.to_path_buf(),
                source,
            })?;
            Read::take(file, max_len.saturating_add(1))
                .read_to_end(&mut out)
                .map_err(|source| ToolError::Io {
                    path: p.to_path_buf(),
                    source,
                })?;
        }
    }
    if u64::try_from(out.len()).unwrap_or(u64::MAX) > max_len {
        return Err(ToolError::GitSigner(format!(
            "input exceeds maximum size of {max_len} bytes"
        )));
    }
    Ok(out)
}

fn resolve_profile(arg: Option<ProfileArg>) -> Result<Option<Profile>, ToolError> {
    if let Some(p) = arg {
        return Ok(Some(Profile::from(p)));
    }
    let Some(val) = std::env::var_os(GIT_PROFILE_VAR).filter(|v| !v.is_empty()) else {
        return Ok(None);
    };
    let s = val.to_string_lossy();
    match s.as_ref() {
        "default" => Ok(Some(Profile::Default)),
        "strict" => Ok(Some(Profile::Strict)),
        other => Err(ToolError::GitSigner(format!(
            "invalid {GIT_PROFILE_VAR}='{other}' (expected 'default' or 'strict')"
        ))),
    }
}

fn short_key_id_upper(key_id_hex_upper: &str) -> &str {
    key_id_hex_upper.get(..16).unwrap_or(key_id_hex_upper)
}

fn run_sign(args: &GitSignerArgs, status: &mut StatusSink) -> Result<(), ToolError> {
    let profile = resolve_profile(args.profile)?;
    let selected = select_signer_with_env_and_mode(
        args.signer_backend,
        args.key_uri.as_deref(),
        args.key_file.as_deref(),
        args.ca_bundle.as_deref(),
        profile,
        |name| std::env::var_os(name),
        OutputMode::Quiet,
    )?;
    let payload_path = args.files.first().map(PathBuf::as_path);
    let payload = read_input_bytes(payload_path, MAX_GIT_PAYLOAD_LEN)?;

    let (digest, length) =
        ArtifactDigest::of_reader(HashAlgorithm::Sha384, &mut payload.as_slice()).map_err(
            |source| ToolError::Io {
                path: PathBuf::from("<git-payload>"),
                source,
            },
        )?;
    let now_ms = SystemClock.now();
    let mut claims = Claims::new(now_ms).with_name(GIT_OBJECT_CLAIM_NAME);
    if let Some(user) = &args.local_user
        && !user.is_empty()
    {
        claims = claims.with_source_repository(user.as_bytes());
    }
    let sig_bytes = SignatureFile::sign_with(
        selected.signer.public_key(),
        digest,
        length,
        claims,
        |msg| selected.signer.sign(msg),
    )?
    .encode()?;
    let armored = armor_signature(&sig_bytes);

    match &args.output {
        Some(path) => {
            fs::write(path, armored.as_bytes()).map_err(|source| ToolError::Io {
                path: path.clone(),
                source,
            })?;
        }
        None => {
            let mut out = io::stdout().lock();
            out.write_all(armored.as_bytes())
                .and_then(|()| out.flush())
                .map_err(|source| ToolError::Io {
                    path: PathBuf::from("<stdout>"),
                    source,
                })?;
        }
    }

    let unix_secs = now_ms / 1000;
    let key_id_upper = hex::encode(selected.signer.key_id().as_bytes()).to_ascii_uppercase();
    status.write_line(&format!(
        "[GNUPG:] SIG_CREATED D 22 10 00 {unix_secs} {key_id_upper}"
    ));
    Ok(())
}

fn resolve_verify_pins(args: &GitSignerArgs) -> Result<Vec<KeyId>, ToolError> {
    let mut pins = args.pins.clone();
    if let Some(path) = &args.pins_file {
        for id in load_key_file_public(path)? {
            if !pins.contains(&id) {
                pins.push(id);
            }
        }
    }
    if let Ok(env_keys) = std::env::var(ALLOWED_KEYS_VAR) {
        for token in env_keys.split(|c: char| c.is_whitespace() || c == ',') {
            let trimmed = token.trim();
            if trimmed.is_empty() {
                continue;
            }
            let id = parse_key_id(trimmed).map_err(ToolError::GitSigner)?;
            if !pins.contains(&id) {
                pins.push(id);
            }
        }
    }
    if let Some(env_file) = std::env::var_os(ALLOWED_KEYS_FILE_VAR).filter(|v| !v.is_empty()) {
        for id in load_key_file_public(Path::new(&env_file))? {
            if !pins.contains(&id) {
                pins.push(id);
            }
        }
    }
    if pins.is_empty() {
        let profile = resolve_profile(args.profile)?;
        let key_id = select_existing_signer_key_id_with_env_and_mode(
            args.signer_backend,
            args.key_uri.as_deref(),
            args.key_file.as_deref(),
            args.ca_bundle.as_deref(),
            profile,
            |name| std::env::var_os(name),
            OutputMode::Quiet,
        )?;
        pins.push(key_id);
    }
    Ok(pins)
}

fn resolve_revocation_authorities(args: &GitSignerArgs) -> Result<Vec<KeyId>, ToolError> {
    let mut authorities = args.revocation_authorities.clone();
    match std::env::var(REVOCATION_AUTHORITIES_VAR) {
        Ok(env_keys) => {
            for token in env_keys.split(|c: char| c.is_whitespace() || c == ',') {
                let trimmed = token.trim();
                if trimmed.is_empty() {
                    continue;
                }
                let id = parse_key_id(trimmed).map_err(ToolError::GitSigner)?;
                if !authorities.contains(&id) {
                    authorities.push(id);
                }
            }
        }
        Err(std::env::VarError::NotPresent) => {}
        Err(std::env::VarError::NotUnicode(_)) => {
            return Err(ToolError::GitSigner(format!(
                "{REVOCATION_AUTHORITIES_VAR} is not valid UTF-8"
            )));
        }
    }
    Ok(authorities)
}

fn load_optional_revocations(
    args: &GitSignerArgs,
) -> Result<Option<RevocationManifest>, ToolError> {
    let manifest_path = if let Some(path) = &args.revocation_file {
        Some(path.clone())
    } else {
        std::env::var_os(REVOCATION_FILE_VAR)
            .filter(|v| !v.is_empty())
            .map(PathBuf::from)
    };
    let Some(path) = manifest_path else {
        return Ok(None);
    };
    let authorities = resolve_revocation_authorities(args)?;
    load_revocation_manifest(&path, &authorities).map(Some)
}

fn run_verify(args: &GitSignerArgs, status: &mut StatusSink) -> Result<(), ToolError> {
    let sig_file_path = args.files.first().ok_or_else(|| {
        ToolError::GitSigner("--verify requires a signature file path".to_owned())
    })?;
    let payload_path = args.files.get(1).map(PathBuf::as_path);

    let sig_raw = read_input_bytes(Some(sig_file_path), MAX_ARMORED_SIG_LEN)?;
    let payload = read_input_bytes(payload_path, MAX_GIT_PAYLOAD_LEN)?;

    let sig_text = std::str::from_utf8(&sig_raw).map_err(|_| {
        status.write_line("[GNUPG:] NEWSIG");
        status.write_line("[GNUPG:] BADSIG 0000000000000000 invalid-utf8-signature");
        ToolError::GitSigner("signature file is not valid UTF-8".to_owned())
    })?;
    let sig_bytes = match dearmor_signature(sig_text) {
        Ok(b) => b,
        Err(reason) => {
            status.write_line("[GNUPG:] NEWSIG");
            status.write_line("[GNUPG:] BADSIG 0000000000000000 malformed-signature");
            return Err(ToolError::GitSigner(reason));
        }
    };

    let pins = match resolve_verify_pins(args) {
        Ok(p) => p,
        Err(e) => {
            status.write_line("[GNUPG:] NEWSIG");
            status.write_line("[GNUPG:] BADSIG 0000000000000000 no-allowed-keys");
            return Err(e);
        }
    };
    let revocations = match load_optional_revocations(args) {
        Ok(r) => r,
        Err(e) => {
            status.write_line("[GNUPG:] NEWSIG");
            status.write_line("[GNUPG:] BADSIG 0000000000000000 revocation-manifest-error");
            return Err(e);
        }
    };
    let profile = resolve_profile(args.profile)?;
    let opts = VerifyOptions {
        pins: &pins,
        profile,
        digest_pin: None,
        expected_name: GIT_OBJECT_CLAIM_NAME,
        expected_repo: None,
        expected_revision: None,
        expected_tag: None,
        expected_run: None,
    };

    status.write_line("[GNUPG:] NEWSIG");
    let verified = match verify_artifact(&sig_bytes, &mut payload.as_slice(), &opts) {
        Ok(v) => v,
        Err(e) => {
            let bad_key = match &e {
                pqvcs_kernel_primitives::ArtifactError::KeyNotPinned { signer } => {
                    let h = hex::encode(signer.as_bytes()).to_ascii_uppercase();
                    short_key_id_upper(&h).to_owned()
                }
                _ => "0000000000000000".to_owned(),
            };
            status.write_line(&format!("[GNUPG:] BADSIG {bad_key} pqvcs-sign"));
            return Err(ToolError::Verify(e));
        }
    };

    let key_id_upper = hex::encode(verified.key_id.as_bytes()).to_ascii_uppercase();
    let short_id = short_key_id_upper(&key_id_upper);
    let signer_label = verified
        .claims
        .source_repository
        .as_deref()
        .map(escape)
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| format!("pqvcs-sign key {short_id}"));

    if let Some(ref manifest) = revocations
        && let Err(e) = manifest.check_not_revoked(&verified.key_id)
    {
        status.write_line(&format!("[GNUPG:] BADSIG {short_id} {signer_label}"));
        return Err(e);
    }

    let utc = utc_time(verified.claims.signing_time);
    let date_part = utc.get(..10).unwrap_or("1970-01-01");
    let unix_secs = verified.claims.signing_time / 1000;

    status.write_line(&format!("[GNUPG:] GOODSIG {short_id} {signer_label}"));
    status.write_line(&format!(
        "[GNUPG:] VALIDSIG {key_id_upper} {date_part} {unix_secs} 0 4 0 22 10 00 {key_id_upper}"
    ));
    status.write_line("[GNUPG:] TRUST_ULTIMATE 0 pgp");

    crate::errln!(
        "pqvcs-sign: Good signature from {signer_label} [key {}] ({})",
        hex::encode(verified.key_id.as_bytes()),
        profile_name(verified.profile)
    );
    Ok(())
}

/// Runs `pqvcs-sign git-signer`.
pub fn git_signer_with_mode(args: &GitSignerArgs, _mode: OutputMode) -> Result<(), ToolError> {
    let mut status = StatusSink::open(args.status_fd)?;
    if args.verify {
        run_verify(args, &mut status)
    } else if args.sign || args.detach_sign || args.armor {
        run_sign(args, &mut status)
    } else {
        Err(ToolError::GitSigner(
            "expected signing flags (-bsau) or --verify".to_owned(),
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn armor_and_dearmor_round_trip() {
        let raw = vec![0x42u8; 256];
        let armored = armor_signature(&raw);
        assert!(armored.starts_with(PGP_BEGIN));
        assert!(armored.trim_end().ends_with(PGP_END));
        let decoded = dearmor_signature(&armored).unwrap();
        assert_eq!(decoded, raw);
    }

    #[test]
    fn dearmor_rejects_missing_block() {
        assert!(dearmor_signature("not a signature").is_err());
    }
}
