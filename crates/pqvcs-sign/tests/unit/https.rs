use pqvcs_sign::https::parse_http_response;
use pqvcs_sign::https::HttpsUrl;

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

#[test]
fn parse_chunked_http_response_enforces_size_limit() {
    let raw = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n6\r\n world\r\n0\r\n\r\n";
    let body = parse_http_response(raw, 64).unwrap();
    assert_eq!(body, b"hello world");
    assert!(parse_http_response(raw, 8).is_err());
}
