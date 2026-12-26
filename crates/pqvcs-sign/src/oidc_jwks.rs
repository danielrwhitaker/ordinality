//! OIDC JWKS discovery, per-issuer caching, and bounded file loaders for `oidc`.

use std::fs::{self, OpenOptions};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::sync::Mutex;

use pqvcs_kernel_primitives::crypto::jws::sha384_digest;
use pqvcs_keystore::KeyStore;

use crate::error::ToolError;
use crate::https::{https_get_utf8, HttpsUrl};
use crate::json_parse::{parse_json, JsonValue};
use crate::keys::{create_temp, sync_dir, KEY_DIR_NAME, KEY_DIR_VAR};
use crate::oidc::{
    JwtVerifyErr, OfflineJwks, ParsedJwt, MAX_OIDC_FILE_LEN, OIDC_CACHE_DIR, OIDC_FILE_READ_CAP,
    OIDC_JWKS_FILE_VAR, TSA_CERT_FILE_VAR,
};
use crate::regular_file::open_regular_file;

/// Computes the deterministic local cache path for a pinned OIDC issuer URL:
/// `<key_store>/oidc-cache/<sha384(issuer)>.jwks.json`.
pub(crate) fn issuer_jwks_cache_path(issuer: &str) -> Option<PathBuf> {
    let store = KeyStore::locate(KEY_DIR_VAR, KEY_DIR_NAME, |k| std::env::var_os(k))?;
    let digest = sha384_digest(issuer.trim_end_matches('/').as_bytes());
    let file_name = format!("{}.jwks.json", hex::encode(digest));
    Some(store.path(OIDC_CACHE_DIR).join(file_name))
}

/// Thread-safe OIDC JWKS resolver supporting explicit offline snapshots,
/// pinned local cache, and online HTTPS OIDC discovery with automatic refresh
/// on `kid` rotation.
#[derive(Debug)]
pub(crate) struct JwksResolver {
    issuer: String,
    offline: bool,
    explicit_only: bool,
    ca_bundle: Option<PathBuf>,
    cache_path: Option<PathBuf>,
    loaded: Mutex<Option<OfflineJwks>>,
}

impl JwksResolver {
    /// Wraps an already-loaded [`OfflineJwks`] in a strictly offline resolver.
    pub(crate) fn from_offline_jwks(issuer: &str, jwks: OfflineJwks) -> Self {
        Self {
            issuer: issuer.to_owned(),
            offline: true,
            explicit_only: true,
            ca_bundle: None,
            cache_path: None,
            loaded: Mutex::new(Some(jwks)),
        }
    }

    /// Initializes a JWKS resolver for `issuer`.
    ///
    /// Resolution order:
    /// 1. Explicit `--oidc-jwks` or `PQVCS_OIDC_JWKS_FILE` (always offline).
    /// 2. Pinned per-issuer cache `<key_store>/oidc-cache/<sha384(issuer)>.jwks.json`.
    /// 3. Legacy `<key_store>/oidc-jwks.json`.
    /// 4. If not `offline`: HTTPS OIDC discovery (`<issuer>/.well-known/openid-configuration`
    ///    -> `jwks_uri`) with atomic cache write.
    pub(crate) fn new(
        issuer: &str,
        explicit_jwks: Option<&Path>,
        offline: bool,
        ca_bundle: Option<&Path>,
    ) -> Result<Self, ToolError> {
        let explicit_path = explicit_jwks.map(Path::to_path_buf).or_else(|| {
            std::env::var_os(OIDC_JWKS_FILE_VAR)
                .filter(|v| !v.is_empty())
                .map(PathBuf::from)
        });
        if let Some(path) = explicit_path {
            let text = read_bounded_utf8(&path, "OIDC JWKS")?;
            let jwks = OfflineJwks::parse(&text).map_err(|reason| {
                ToolError::OidcVerification(format!("invalid JWKS {}: {reason}", path.display()))
            })?;
            return Ok(Self::from_offline_jwks(issuer, jwks));
        }

        let cache_path = issuer_jwks_cache_path(issuer);
        let legacy_path = KeyStore::locate(KEY_DIR_VAR, KEY_DIR_NAME, |k| std::env::var_os(k))
            .map(|store| store.path("oidc-jwks.json"));

        let cached_jwks = if let Some(ref cp) = cache_path {
            if cp.is_file() {
                let text = read_bounded_utf8(cp, "cached OIDC JWKS")?;
                Some(OfflineJwks::parse(&text).map_err(|reason| {
                    ToolError::OidcVerification(format!(
                        "invalid cached JWKS {}: {reason}",
                        cp.display()
                    ))
                })?)
            } else {
                None
            }
        } else {
            None
        };
        let cached_jwks = match cached_jwks {
            Some(j) => Some(j),
            None => match legacy_path {
                Some(ref lp) if lp.is_file() => {
                    let text = read_bounded_utf8(lp, "OIDC JWKS")?;
                    Some(OfflineJwks::parse(&text).map_err(|reason| {
                        ToolError::OidcVerification(format!(
                            "invalid JWKS {}: {reason}",
                            lp.display()
                        ))
                    })?)
                }
                _ => None,
            },
        };

        let resolver = Self {
            issuer: issuer.to_owned(),
            offline,
            explicit_only: false,
            ca_bundle: ca_bundle.map(Path::to_path_buf),
            cache_path,
            loaded: Mutex::new(cached_jwks),
        };

        // Ensure we have a usable JWKS up front (or fetch via HTTPS discovery when online).
        let has_loaded = resolver.loaded.lock().map(|g| g.is_some()).unwrap_or(false);
        if !has_loaded {
            if offline {
                return Err(ToolError::OidcVerification(format!(
                    "offline mode: no OIDC JWKS snapshot or cached JWKS found for issuer '{issuer}'; pass --oidc-jwks <path>, set {OIDC_JWKS_FILE_VAR}, or run without --offline"
                )));
            }
            let fresh = resolver.fetch_and_cache_jwks()?;
            if let Ok(mut guard) = resolver.loaded.lock() {
                *guard = Some(fresh);
            }
        }

        Ok(resolver)
    }

    fn fetch_and_cache_jwks(&self) -> Result<OfflineJwks, ToolError> {
        let issuer_trimmed = self.issuer.trim_end_matches('/');
        // Enforce HTTPS-only pinned issuer before any network call.
        HttpsUrl::parse(issuer_trimmed).map_err(|e| {
            ToolError::OidcVerification(format!(
                "refusing OIDC discovery for non-HTTPS issuer '{}': {e}",
                self.issuer
            ))
        })?;
        let discovery_url = format!("{issuer_trimmed}/.well-known/openid-configuration");
        let discovery_text = https_get_utf8(
            &discovery_url,
            MAX_OIDC_FILE_LEN,
            self.ca_bundle.as_deref(),
            None,
        )
        .map_err(|e| {
            ToolError::OidcVerification(format!(
                "OIDC discovery fetch failed for '{discovery_url}': {e}"
            ))
        })?;

        let root = parse_json(&discovery_text).map_err(|e| {
            ToolError::OidcVerification(format!("invalid OIDC discovery JSON: {e}"))
        })?;
        let obj = root.as_object().ok_or_else(|| {
            ToolError::OidcVerification("OIDC discovery document must be a JSON object".to_owned())
        })?;
        let doc_issuer = obj
            .get("issuer")
            .and_then(JsonValue::as_str)
            .ok_or_else(|| {
                ToolError::OidcVerification("OIDC discovery document missing 'issuer'".to_owned())
            })?;
        if doc_issuer.trim_end_matches('/') != issuer_trimmed {
            return Err(ToolError::OidcVerification(format!(
                "OIDC discovery issuer mismatch: expected '{}', got '{doc_issuer}'",
                self.issuer
            )));
        }
        let jwks_uri = obj
            .get("jwks_uri")
            .and_then(JsonValue::as_str)
            .ok_or_else(|| {
                ToolError::OidcVerification("OIDC discovery document missing 'jwks_uri'".to_owned())
            })?;
        HttpsUrl::parse(jwks_uri).map_err(|e| {
            ToolError::OidcVerification(format!(
                "OIDC discovery returned non-HTTPS jwks_uri '{jwks_uri}': {e}"
            ))
        })?;

        let jwks_text =
            https_get_utf8(jwks_uri, MAX_OIDC_FILE_LEN, self.ca_bundle.as_deref(), None).map_err(
                |e| {
                    ToolError::OidcVerification(format!(
                        "OIDC JWKS fetch failed for '{jwks_uri}': {e}"
                    ))
                },
            )?;
        let jwks = OfflineJwks::parse(&jwks_text).map_err(|reason| {
            ToolError::OidcVerification(format!(
                "invalid OIDC JWKS fetched from '{jwks_uri}': {reason}"
            ))
        })?;

        if let Some(ref cache_path) = self.cache_path {
            write_text_atomic(cache_path, &jwks_text)?;
        }
        Ok(jwks)
    }

    pub(crate) fn verify_jwt(&self, jwt: &ParsedJwt) -> Result<(), ToolError> {
        let mut guard = self
            .loaded
            .lock()
            .map_err(|_| ToolError::OidcVerification("JWKS resolver lock poisoned".to_owned()))?;
        if let Some(ref jwks) = *guard {
            match jwks.verify_jwt_classified(jwt) {
                Ok(()) => return Ok(()),
                Err(JwtVerifyErr::BadSignature(msg)) => {
                    return Err(ToolError::OidcVerification(msg));
                }
                Err(JwtVerifyErr::UnknownKid(msg)) => {
                    if self.offline || self.explicit_only {
                        return Err(ToolError::OidcVerification(msg));
                    }
                    // Automatic JWKS refresh on unknown `kid` rotation when online.
                    let fresh = self.fetch_and_cache_jwks()?;
                    fresh.verify_jwt(jwt).map_err(ToolError::OidcVerification)?;
                    *guard = Some(fresh);
                    return Ok(());
                }
            }
        }
        if self.offline || self.explicit_only {
            return Err(ToolError::OidcVerification(
                "missing offline OIDC JWKS snapshot".to_owned(),
            ));
        }
        let fresh = self.fetch_and_cache_jwks()?;
        fresh.verify_jwt(jwt).map_err(ToolError::OidcVerification)?;
        *guard = Some(fresh);
        Ok(())
    }
}

fn write_text_atomic(path: &Path, text: &str) -> Result<(), ToolError> {
    let dir = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    if !dir.exists() {
        fs::create_dir_all(dir).map_err(|source| ToolError::Io {
            path: dir.to_path_buf(),
            source,
        })?;
    }
    let mut prefix = std::ffi::OsString::from(".");
    prefix.push(path.file_name().unwrap_or_default());
    let (tmp, file) = create_temp(dir, &prefix, |p| {
        OpenOptions::new().write(true).create_new(true).open(p)
    });
    let mut file = file.map_err(|source| ToolError::Io {
        path: tmp.clone(),
        source,
    })?;
    if let Err(source) = file
        .write_all(text.as_bytes())
        .and_then(|()| file.sync_all())
    {
        drop(file);
        let _ = fs::remove_file(&tmp);
        return Err(ToolError::Io { path: tmp, source });
    }
    drop(file);
    if let Err(source) = pqvcs_kernel_primitives::atomic_rename::rename_with_retry(&tmp, path) {
        let _ = fs::remove_file(&tmp);
        return Err(ToolError::Io {
            path: path.to_path_buf(),
            source,
        });
    }
    if let Err(source) = sync_dir(dir) {
        return Err(ToolError::PublicationUncertain {
            path: path.to_path_buf(),
            source,
        });
    }
    Ok(())
}

/// Loads an optional trusted RFC 3161 TSA certificate (PEM or DER) from
/// `--tsa-cert` or `PQVCS_TSA_CERT_FILE`.
pub(crate) fn load_tsa_cert(explicit_path: Option<&Path>) -> Result<Option<Vec<u8>>, ToolError> {
    let path = if let Some(p) = explicit_path {
        Some(p.to_path_buf())
    } else {
        std::env::var_os(TSA_CERT_FILE_VAR)
            .filter(|v| !v.is_empty())
            .map(PathBuf::from)
    };
    match path {
        Some(p) => Ok(Some(read_bounded_bytes(&p, "RFC 3161 TSA certificate")?)),
        None => Ok(None),
    }
}

/// Loads an offline JWKS snapshot from `--oidc-jwks`, `PQVCS_OIDC_JWKS_FILE`,
/// or `<key_store>/oidc-jwks.json`.
#[allow(dead_code)]
pub(crate) fn load_offline_jwks(explicit_path: Option<&Path>) -> Result<OfflineJwks, ToolError> {
    let path = if let Some(p) = explicit_path {
        p.to_path_buf()
    } else if let Some(env_path) = std::env::var_os(OIDC_JWKS_FILE_VAR).filter(|v| !v.is_empty()) {
        PathBuf::from(env_path)
    } else if let Some(store) = KeyStore::locate(KEY_DIR_VAR, KEY_DIR_NAME, |k| std::env::var_os(k))
    {
        let candidate = store.path("oidc-jwks.json");
        if candidate.is_file() {
            candidate
        } else {
            return Err(ToolError::OidcVerification(format!(
                "no offline OIDC JWKS snapshot found; pass --oidc-jwks <path> or set {OIDC_JWKS_FILE_VAR}"
            )));
        }
    } else {
        return Err(ToolError::OidcVerification(format!(
            "no offline OIDC JWKS snapshot found; pass --oidc-jwks <path> or set {OIDC_JWKS_FILE_VAR}"
        )));
    };

    let text = read_bounded_utf8(&path, "OIDC JWKS")?;
    OfflineJwks::parse(&text).map_err(|reason| {
        ToolError::OidcVerification(format!("invalid JWKS {}: {reason}", path.display()))
    })
}

pub(crate) fn read_bounded_bytes(path: &Path, label: &str) -> Result<Vec<u8>, ToolError> {
    let mut file = open_regular_file(path).map_err(|e| match e {
        ToolError::NotRegularFile(p) => {
            ToolError::OidcVerification(format!("{label} {} is not a regular file", p.display()))
        }
        ToolError::Io { path, source } => {
            ToolError::OidcVerification(format!("{label} {}: {source}", path.display()))
        }
        other => other,
    })?;
    let mut bytes = Vec::new();
    Read::take(&mut file, OIDC_FILE_READ_CAP)
        .read_to_end(&mut bytes)
        .map_err(|source| {
            ToolError::OidcVerification(format!("{label} {}: {source}", path.display()))
        })?;
    if bytes.len() > MAX_OIDC_FILE_LEN {
        return Err(ToolError::OidcVerification(format!(
            "{label} {} is larger than 128 KiB",
            path.display()
        )));
    }
    Ok(bytes)
}

pub(crate) fn read_bounded_utf8(path: &Path, label: &str) -> Result<String, ToolError> {
    let bytes = read_bounded_bytes(path, label)?;
    String::from_utf8(bytes).map_err(|_| {
        ToolError::OidcVerification(format!("{label} {} is not valid UTF-8", path.display()))
    })
}
