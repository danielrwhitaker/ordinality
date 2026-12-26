//! Bounded, HTTPS-only HTTP/1.1 client over `rustls` (with `aws-lc-rs`).
//!
//! Used for opt-in OIDC discovery (`/.well-known/openid-configuration`), JWKS
//! fetching, transparency log submission, and HTTPS cloud KMS signing.
//!
//! Guardrails:
//! - Strictly rejects non-`https://` URLs.
//! - Always verifies TLS certificates via `rustls` + `aws-lc-rs` (never disables verification).
//! - Enforces connect, read, and write timeouts.
//! - Enforces strict response body byte limits (`Read::take(max_bytes + 1)`).

#[cfg(feature = "https-transport")]
use std::io::{Read, Write};
#[cfg(feature = "https-transport")]
use std::net::{TcpStream, ToSocketAddrs};
use std::path::Path;
#[cfg(feature = "https-transport")]
use std::path::PathBuf;
#[cfg(feature = "https-transport")]
use std::sync::Arc;
#[cfg(feature = "https-transport")]
use std::time::Duration;

#[cfg(feature = "https-transport")]
use rustls::crypto::aws_lc_rs::default_provider;
#[cfg(feature = "https-transport")]
use rustls::pki_types::{CertificateDer, ServerName};
#[cfg(feature = "https-transport")]
use rustls::{ClientConfig, ClientConnection, RootCertStore, StreamOwned};

use crate::base64::decode_standard_whitespace;
#[cfg(feature = "https-transport")]
use crate::regular_file::read_regular_file_bounded;

/// Environment variable overriding the trusted PEM CA bundle for HTTPS fetches.
#[cfg(feature = "https-transport")]
pub const CA_BUNDLE_VAR: &str = "PQVCS_CA_BUNDLE";

/// Default TCP connect timeout.
#[cfg(feature = "https-transport")]
const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
/// Default socket read/write timeout.
#[cfg(feature = "https-transport")]
const IO_TIMEOUT: Duration = Duration::from_secs(15);
/// Maximum size of a PEM CA bundle file (4 MiB).
#[cfg(feature = "https-transport")]
const MAX_CA_BUNDLE_BYTES: u64 = 4 * 1024 * 1024;
/// Maximum HTTP response header block size (16 KiB).
#[cfg(feature = "https-transport")]
const MAX_HEADER_BYTES: usize = 16 * 1024;

#[cfg(not(feature = "https-transport"))]
const HTTPS_TRANSPORT_DISABLED_MSG: &str = "online HTTPS transport requires building pqvcs-sign with --features https-transport (for offline verification, pass --oidc-jwks or --offline)";

/// Parsed HTTPS URL (`https://<host>[:<port>][<path>]`).
#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(not(feature = "https-transport"), allow(dead_code))]
pub struct HttpsUrl {
    /// Hostname or IP literal (without brackets for IPv6).
    pub host: String,
    /// TCP port (default 443).
    pub port: u16,
    /// Request target starting with `/` (includes query string if present).
    pub path_and_query: String,
    /// Value for the HTTP `Host` header.
    pub host_header: String,
}

impl HttpsUrl {
    /// Parses and validates an `https://` URL. Rejects `http://`, userinfo,
    /// control characters, fragments, and malformed hosts/ports.
    pub fn parse(raw: &str) -> Result<Self, String> {
        let trimmed = raw.trim();
        let Some(rest) = trimmed.strip_prefix("https://") else {
            return Err(format!(
                "URL must use https:// scheme (refused '{trimmed}')"
            ));
        };
        if rest.is_empty() || rest.bytes().any(|b| b.is_ascii_control() || b == b' ') {
            return Err("HTTPS URL contains invalid characters".to_owned());
        }
        let without_fragment = rest.split('#').next().unwrap_or(rest);
        let (authority, path_and_query) = match without_fragment.find('/') {
            Some(idx) => (
                without_fragment.get(..idx).unwrap_or(""),
                without_fragment.get(idx..).unwrap_or("/"),
            ),
            None => (without_fragment, "/"),
        };
        if authority.is_empty() || authority.contains('@') {
            return Err("HTTPS URL authority is empty or contains credentials".to_owned());
        }
        let (host, port, host_header) = if let Some(after_bracket) = authority.strip_prefix('[') {
            let Some((ipv6, tail)) = after_bracket.split_once(']') else {
                return Err("HTTPS URL has unterminated IPv6 literal".to_owned());
            };
            if ipv6.is_empty() {
                return Err("HTTPS URL has empty IPv6 host".to_owned());
            }
            let port = if tail.is_empty() {
                443
            } else if let Some(p_str) = tail.strip_prefix(':') {
                p_str
                    .parse::<u16>()
                    .map_err(|_| format!("invalid HTTPS port '{p_str}'"))?
            } else {
                return Err("HTTPS URL has unexpected characters after IPv6 host".to_owned());
            };
            let hdr = if port == 443 {
                format!("[{ipv6}]")
            } else {
                format!("[{ipv6}]:{port}")
            };
            (ipv6.to_owned(), port, hdr)
        } else if let Some((h, p_str)) = authority.rsplit_once(':') {
            if h.is_empty() || h.contains(':') {
                return Err("HTTPS URL has invalid host".to_owned());
            }
            let port = p_str
                .parse::<u16>()
                .map_err(|_| format!("invalid HTTPS port '{p_str}'"))?;
            let hdr = if port == 443 {
                h.to_owned()
            } else {
                format!("{h}:{port}")
            };
            (h.to_owned(), port, hdr)
        } else {
            (authority.to_owned(), 443, authority.to_owned())
        };
        if port == 0 {
            return Err("HTTPS URL port must not be 0".to_owned());
        }
        Ok(Self {
            host,
            port,
            path_and_query: path_and_query.to_owned(),
            host_header,
        })
    }
}

/// Decodes all `-----BEGIN CERTIFICATE-----` blocks from a PEM document into
/// DER certificates.
pub fn parse_pem_certificates(pem: &str) -> Result<Vec<Vec<u8>>, String> {
    let mut certs = Vec::new();
    let mut in_cert = false;
    let mut b64 = String::new();
    for raw_line in pem.lines() {
        let line = raw_line.trim();
        if line == "-----BEGIN CERTIFICATE-----" {
            in_cert = true;
            b64.clear();
            continue;
        }
        if line == "-----END CERTIFICATE-----" && in_cert {
            in_cert = false;
            let der = decode_standard_whitespace(&b64)
                .map_err(|e| format!("invalid PEM certificate base64: {e}"))?;
            if !der.is_empty() {
                certs.push(der);
            }
            b64.clear();
            continue;
        }
        if in_cert {
            b64.push_str(line);
        }
    }
    if certs.is_empty() {
        return Err("no PEM certificates found".to_owned());
    }
    Ok(certs)
}

#[cfg(feature = "https-transport")]
fn load_root_store(ca_bundle: Option<&Path>) -> Result<RootCertStore, String> {
    let mut paths: Vec<PathBuf> = Vec::new();
    if let Some(p) = ca_bundle {
        paths.push(p.to_path_buf());
    } else if let Some(env_p) = std::env::var_os(CA_BUNDLE_VAR).filter(|v| !v.is_empty()) {
        paths.push(PathBuf::from(env_p));
    } else {
        if let Some(ssl_cert) = std::env::var_os("SSL_CERT_FILE").filter(|v| !v.is_empty()) {
            paths.push(PathBuf::from(ssl_cert));
        }
        for candidate in [
            "/etc/ssl/certs/ca-certificates.crt",
            "/etc/pki/tls/certs/ca-bundle.crt",
            "/etc/ssl/cert.pem",
            "/etc/ssl/ca-bundle.pem",
            "/usr/local/etc/openssl/cert.pem",
        ] {
            let p = PathBuf::from(candidate);
            if p.is_file() {
                paths.push(p);
                break;
            }
        }
    }
    if paths.is_empty() {
        return Err(format!(
            "no trusted CA certificate bundle found; pass --ca-bundle <PATH> or set {CA_BUNDLE_VAR}"
        ));
    }

    let mut store = RootCertStore::empty();
    let mut added = 0usize;
    for path in paths {
        let bytes = match read_regular_file_bounded(&path, MAX_CA_BUNDLE_BYTES) {
            Ok(Some(b)) => b,
            Ok(None) => {
                return Err(format!("CA bundle {} exceeds 4 MiB", path.display()));
            }
            Err(e) => {
                return Err(format!("failed to read CA bundle {}: {e}", path.display()));
            }
        };
        let ders = if let Ok(text) = std::str::from_utf8(&bytes) {
            if text.contains("-----BEGIN CERTIFICATE-----") {
                parse_pem_certificates(text)
                    .map_err(|e| format!("CA bundle {}: {e}", path.display()))?
            } else {
                vec![bytes]
            }
        } else {
            vec![bytes]
        };
        for der in ders {
            store
                .add(CertificateDer::from(der))
                .map_err(|e| format!("invalid CA certificate in {}: {e}", path.display()))?;
            added = added.saturating_add(1);
        }
    }
    if added == 0 {
        return Err("CA bundle contained no usable certificates".to_owned());
    }
    Ok(store)
}

#[cfg(feature = "https-transport")]
fn build_tls_config(ca_bundle: Option<&Path>) -> Result<Arc<ClientConfig>, String> {
    let roots = load_root_store(ca_bundle)?;
    let config = ClientConfig::builder_with_provider(Arc::new(default_provider()))
        .with_safe_default_protocol_versions()
        .map_err(|e| format!("TLS configuration error: {e}"))?
        .with_root_certificates(roots)
        .with_no_client_auth();
    Ok(Arc::new(config))
}

/// Performs a bounded HTTPS `GET` request and returns the UTF-8 response body.
#[cfg(feature = "https-transport")]
pub fn https_get_utf8(
    url: &str,
    max_body_bytes: usize,
    ca_bundle: Option<&Path>,
    bearer_token: Option<&str>,
) -> Result<String, String> {
    let body = https_request("GET", url, None, max_body_bytes, ca_bundle, bearer_token)?;
    String::from_utf8(body).map_err(|_| "HTTPS response body is not valid UTF-8".to_owned())
}

/// Fails closed when `pqvcs-sign` is built without `--features https-transport`.
#[cfg(not(feature = "https-transport"))]
pub fn https_get_utf8(
    _url: &str,
    _max_body_bytes: usize,
    _ca_bundle: Option<&Path>,
    _bearer_token: Option<&str>,
) -> Result<String, String> {
    Err(HTTPS_TRANSPORT_DISABLED_MSG.to_owned())
}

/// Performs a bounded HTTPS `POST` request with a JSON body and returns the
/// UTF-8 response body.
#[cfg(feature = "https-transport")]
pub fn https_post_json_utf8(
    url: &str,
    json_body: &str,
    max_body_bytes: usize,
    ca_bundle: Option<&Path>,
    bearer_token: Option<&str>,
) -> Result<String, String> {
    let body = https_request(
        "POST",
        url,
        Some(json_body.as_bytes()),
        max_body_bytes,
        ca_bundle,
        bearer_token,
    )?;
    String::from_utf8(body).map_err(|_| "HTTPS response body is not valid UTF-8".to_owned())
}

/// Fails closed when `pqvcs-sign` is built without `--features https-transport`.
#[cfg(not(feature = "https-transport"))]
pub fn https_post_json_utf8(
    _url: &str,
    _json_body: &str,
    _max_body_bytes: usize,
    _ca_bundle: Option<&Path>,
    _bearer_token: Option<&str>,
) -> Result<String, String> {
    Err(HTTPS_TRANSPORT_DISABLED_MSG.to_owned())
}

#[cfg(feature = "https-transport")]
fn https_request(
    method: &str,
    raw_url: &str,
    body: Option<&[u8]>,
    max_body_bytes: usize,
    ca_bundle: Option<&Path>,
    bearer_token: Option<&str>,
) -> Result<Vec<u8>, String> {
    let parsed = HttpsUrl::parse(raw_url)?;
    let tls_config = build_tls_config(ca_bundle)?;
    let server_name = ServerName::try_from(parsed.host.clone())
        .map_err(|_| format!("invalid TLS server name '{}'", parsed.host))?;

    let addrs: Vec<_> = (parsed.host.as_str(), parsed.port)
        .to_socket_addrs()
        .map_err(|e| format!("DNS resolution failed for '{}': {e}", parsed.host))?
        .collect();
    if addrs.is_empty() {
        return Err(format!("no addresses resolved for '{}'", parsed.host));
    }
    let mut tcp = None;
    let mut last_err = None;
    for addr in addrs {
        match TcpStream::connect_timeout(&addr, CONNECT_TIMEOUT) {
            Ok(stream) => {
                tcp = Some(stream);
                break;
            }
            Err(e) => last_err = Some(e),
        }
    }
    let tcp = tcp.ok_or_else(|| {
        format!(
            "TCP connect to {}:{} failed: {}",
            parsed.host,
            parsed.port,
            last_err
                .map(|e| e.to_string())
                .unwrap_or_else(|| "unknown error".to_owned())
        )
    })?;
    tcp.set_read_timeout(Some(IO_TIMEOUT))
        .map_err(|e| format!("failed to set read timeout: {e}"))?;
    tcp.set_write_timeout(Some(IO_TIMEOUT))
        .map_err(|e| format!("failed to set write timeout: {e}"))?;

    let conn = ClientConnection::new(tls_config, server_name)
        .map_err(|e| format!("TLS connection init failed: {e}"))?;
    let mut stream = StreamOwned::new(conn, tcp);

    let mut req = format!(
        "{method} {} HTTP/1.1\r\nHost: {}\r\nUser-Agent: pqvcs-sign/0.1\r\nAccept: application/json\r\nConnection: close\r\n",
        parsed.path_and_query, parsed.host_header
    );
    if let Some(token) = bearer_token {
        if token.bytes().any(|b| b == b'\r' || b == b'\n') {
            return Err("bearer token contains invalid control characters".to_owned());
        }
        req.push_str(&format!("Authorization: Bearer {token}\r\n"));
    }
    if let Some(payload) = body {
        req.push_str("Content-Type: application/json\r\n");
        req.push_str(&format!("Content-Length: {}\r\n", payload.len()));
    }
    req.push_str("\r\n");

    stream
        .write_all(req.as_bytes())
        .map_err(|e| format!("HTTPS write failed: {e}"))?;
    if let Some(payload) = body {
        stream
            .write_all(payload)
            .map_err(|e| format!("HTTPS body write failed: {e}"))?;
    }
    stream
        .flush()
        .map_err(|e| format!("HTTPS flush failed: {e}"))?;

    let total_cap = MAX_HEADER_BYTES
        .saturating_add(max_body_bytes)
        .saturating_add(1024);
    let mut raw_resp = Vec::new();
    let cap_u64 = u64::try_from(total_cap).unwrap_or(u64::MAX);
    match Read::take(&mut stream, cap_u64.saturating_add(1)).read_to_end(&mut raw_resp) {
        Ok(_) => {}
        Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof && !raw_resp.is_empty() => {
            // Some HTTP/1.1 servers close TCP after writing the response without
            // sending a TLS close_notify alert; `parse_http_response` still
            // strictly checks Content-Length / chunked termination below.
        }
        Err(e) => return Err(format!("HTTPS read failed: {e}")),
    }
    if raw_resp.len() > total_cap {
        return Err(format!(
            "HTTPS response from '{}' exceeded size limit of {max_body_bytes} bytes",
            parsed.host
        ));
    }

    parse_http_response(&raw_resp, max_body_bytes)
}

#[cfg(feature = "https-transport")]
fn find_header_end(buf: &[u8]) -> Option<usize> {
    buf.windows(4).position(|w| w == b"\r\n\r\n")
}

#[cfg(feature = "https-transport")]
fn parse_http_response(raw: &[u8], max_body_bytes: usize) -> Result<Vec<u8>, String> {
    let Some(header_end) = find_header_end(raw) else {
        return Err("malformed HTTP response: missing header terminator".to_owned());
    };
    if header_end > MAX_HEADER_BYTES {
        return Err("HTTP response headers exceeded 16 KiB".to_owned());
    }
    let header_bytes = raw.get(..header_end).unwrap_or_default();
    let body_bytes = raw.get(header_end.saturating_add(4)..).unwrap_or_default();
    let header_text =
        std::str::from_utf8(header_bytes).map_err(|_| "HTTP headers are not UTF-8".to_owned())?;
    let mut lines = header_text.split("\r\n");
    let status_line = lines
        .next()
        .ok_or_else(|| "empty HTTP response".to_owned())?;
    let status_code = parse_status_code(status_line)?;
    if !(200..300).contains(&status_code) {
        return Err(format!("HTTPS server returned HTTP status {status_code}"));
    }

    let mut is_chunked = false;
    let mut content_length: Option<usize> = None;
    for line in lines {
        if let Some((name, val)) = line.split_once(':') {
            let name_lower = name.trim().to_ascii_lowercase();
            let val_trimmed = val.trim();
            if name_lower == "transfer-encoding"
                && val_trimmed.to_ascii_lowercase().contains("chunked")
            {
                is_chunked = true;
            } else if name_lower == "content-length" {
                content_length = Some(
                    val_trimmed
                        .parse::<usize>()
                        .map_err(|_| "invalid HTTP Content-Length header".to_owned())?,
                );
            }
        }
    }

    let decoded = if is_chunked {
        decode_chunked_body(body_bytes, max_body_bytes)?
    } else if let Some(len) = content_length {
        if len > max_body_bytes {
            return Err(format!(
                "HTTPS response Content-Length ({len}) exceeds limit of {max_body_bytes} bytes"
            ));
        }
        let slice = body_bytes
            .get(..len)
            .ok_or_else(|| "truncated HTTPS response body".to_owned())?;
        slice.to_vec()
    } else {
        if body_bytes.len() > max_body_bytes {
            return Err(format!(
                "HTTPS response body exceeds limit of {max_body_bytes} bytes"
            ));
        }
        body_bytes.to_vec()
    };

    Ok(decoded)
}

#[cfg(feature = "https-transport")]
fn parse_status_code(status_line: &str) -> Result<u16, String> {
    let mut parts = status_line.split_whitespace();
    let version = parts
        .next()
        .ok_or_else(|| "missing HTTP version".to_owned())?;
    if !version.starts_with("HTTP/1.") {
        return Err(format!("unsupported HTTP response version '{version}'"));
    }
    let code_str = parts
        .next()
        .ok_or_else(|| "missing HTTP status code".to_owned())?;
    code_str
        .parse::<u16>()
        .map_err(|_| format!("invalid HTTP status code '{code_str}'"))
}

#[cfg(feature = "https-transport")]
fn decode_chunked_body(mut data: &[u8], max_body_bytes: usize) -> Result<Vec<u8>, String> {
    let mut out = Vec::new();
    loop {
        let Some(crlf) = data.windows(2).position(|w| w == b"\r\n") else {
            return Err("malformed chunked HTTP body".to_owned());
        };
        let size_line = std::str::from_utf8(data.get(..crlf).unwrap_or_default())
            .map_err(|_| "invalid chunk size line".to_owned())?;
        let size_hex = size_line.split(';').next().unwrap_or("").trim();
        let chunk_len = usize::from_str_radix(size_hex, 16)
            .map_err(|_| format!("invalid chunk size '{size_hex}'"))?;
        data = data
            .get(crlf.saturating_add(2)..)
            .ok_or_else(|| "truncated chunked HTTP body".to_owned())?;
        if chunk_len == 0 {
            break;
        }
        if out.len().saturating_add(chunk_len) > max_body_bytes {
            return Err(format!(
                "chunked HTTPS response exceeded limit of {max_body_bytes} bytes"
            ));
        }
        let chunk = data
            .get(..chunk_len)
            .ok_or_else(|| "truncated HTTP chunk".to_owned())?;
        out.extend_from_slice(chunk);
        data = data
            .get(chunk_len..)
            .ok_or_else(|| "truncated HTTP chunk trailer".to_owned())?;
        if !data.starts_with(b"\r\n") {
            return Err("missing CRLF after HTTP chunk".to_owned());
        }
        data = data.get(2..).unwrap_or_default();
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn https_url_enforces_https_scheme_and_rejects_http() {
        assert!(HttpsUrl::parse("http://example.com/.well-known/openid-configuration").is_err());
        assert!(HttpsUrl::parse("https://user:pass@example.com/jwks").is_err());
        let parsed =
            HttpsUrl::parse("https://127.0.0.1:8443/.well-known/openid-configuration").unwrap();
        assert_eq!(parsed.host, "127.0.0.1");
        assert_eq!(parsed.port, 8443);
        assert_eq!(parsed.path_and_query, "/.well-known/openid-configuration");
        assert_eq!(parsed.host_header, "127.0.0.1:8443");
    }

    #[cfg(feature = "https-transport")]
    #[test]
    fn parse_chunked_http_response_enforces_size_limit() {
        let raw = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n6\r\n world\r\n0\r\n\r\n";
        let body = parse_http_response(raw, 64).unwrap();
        assert_eq!(body, b"hello world");
        assert!(parse_http_response(raw, 8).is_err());
    }

    #[cfg(not(feature = "https-transport"))]
    #[test]
    fn disabled_https_transport_fails_closed_with_feature_guidance() {
        let get_err = https_get_utf8("https://example.com/jwks", 1024, None, None).unwrap_err();
        assert!(get_err.contains("--features https-transport"), "{get_err}");
        assert!(get_err.contains("--oidc-jwks"), "{get_err}");
        assert!(get_err.contains("--offline"), "{get_err}");

        let post_err =
            https_post_json_utf8("https://example.com/v1/entries", "{}", 1024, None, None)
                .unwrap_err();
        assert!(
            post_err.contains("--features https-transport"),
            "{post_err}"
        );
    }
}
