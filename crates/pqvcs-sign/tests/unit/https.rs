#[cfg(feature = "https-transport")]
use pqvcs_sign::https::parse_http_response;
use pqvcs_sign::https::HttpsUrl;
#[cfg(not(feature = "https-transport"))]
use pqvcs_sign::https::{https_get_utf8, https_post_json_utf8};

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
        https_post_json_utf8("https://example.com/v1/entries", "{}", 1024, None, None).unwrap_err();
    assert!(
        post_err.contains("--features https-transport"),
        "{post_err}"
    );
}
