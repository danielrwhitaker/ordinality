use pqvcs_sign::display::{escape, utc_time};

#[test]
fn escape_examples() {
    assert_eq!(escape(b"app-1.0.tar.gz"), "app-1.0.tar.gz");
    assert_eq!(escape(b"a\\b"), "a\\\\b");
    assert_eq!(escape(b"\x1b[31m\n\x7f\xff "), "\\x1b[31m\\x0a\\x7f\\xff ");
    assert_eq!(escape(b""), "");
}

#[test]
fn utc_time_examples() {
    assert_eq!(utc_time(0), "1970-01-01T00:00:00.000Z");
    assert_eq!(utc_time(951_782_400_000), "2000-02-29T00:00:00.000Z");
    assert_eq!(utc_time(1_796_547_306_123), "2026-12-06T08:55:06.123Z");
    assert_eq!(utc_time(253_402_300_799_999), "9999-12-31T23:59:59.999Z");
    assert_eq!(utc_time(253_402_300_800_000), "10000-01-01T00:00:00.000Z");
    // The largest value prints without overflow.
    assert!(utc_time(u64::MAX).ends_with('Z'));
}
