//! Showing untrusted text from a Signature_File (Requirement 10.3): escaping
//! artifact names and claims, and ISO 8601 UTC times. Task 5.5.

use std::fmt::Write as _;

/// The displayed form of untrusted bytes: bytes 0x20 to 0x7E stay as they
/// are, except `\`, which becomes `\\`; every other byte becomes `\xHH`
/// (lowercase hex). The result is printable ASCII only, and maps back to
/// exactly one byte string.
pub fn escape(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len());
    for &b in bytes {
        match b {
            b'\\' => out.push_str("\\\\"),
            0x20..=0x7e => out.push(char::from(b)),
            _ => {
                // Writing to a String never fails.
                let _ = write!(out, "\\x{b:02x}");
            }
        }
    }
    out
}

/// Milliseconds since the Unix epoch as ISO 8601 UTC, for example
/// `2026-12-06T08:55:00.000Z`. Years past 9999 print with more digits.
pub fn utc_time(ms: u64) -> String {
    match civil(ms) {
        Some((y, mo, d, h, mi, s, milli)) => {
            format!("{y:04}-{mo:02}-{d:02}T{h:02}:{mi:02}:{s:02}.{milli:03}Z")
        }
        // Unreachable for any u64; shown rather than panicking.
        None => format!("{ms} ms after 1970-01-01T00:00:00Z"),
    }
}

/// Splits `ms` into (year, month, day, hour, minute, second, millisecond),
/// using the days-to-civil algorithm from Howard Hinnant's "chrono-Compatible
/// Low-Level Date Algorithms", with checked arithmetic throughout.
fn civil(ms: u64) -> Option<(u64, u64, u64, u64, u64, u64, u64)> {
    const MS_PER_DAY: u64 = 86_400_000;
    let days = ms.checked_div(MS_PER_DAY)?;
    let in_day = ms.checked_rem(MS_PER_DAY)?;
    let milli = in_day.checked_rem(1000)?;
    let secs = in_day.checked_div(1000)?;
    let h = secs.checked_div(3600)?;
    let mi = secs.checked_rem(3600)?.checked_div(60)?;
    let s = secs.checked_rem(60)?;

    // Days since 0000-03-01 in the proleptic Gregorian calendar.
    let z = days.checked_add(719_468)?;
    let era = z.checked_div(146_097)?;
    let doe = z.checked_sub(era.checked_mul(146_097)?)?; // [0, 146096]
    let yoe = doe
        .checked_sub(doe.checked_div(1460)?)?
        .checked_add(doe.checked_div(36_524)?)?
        .checked_sub(doe.checked_div(146_096)?)?
        .checked_div(365)?; // [0, 399]
    let doy = doe.checked_sub(
        yoe.checked_mul(365)?
            .checked_add(yoe.checked_div(4)?)?
            .checked_sub(yoe.checked_div(100)?)?,
    )?; // [0, 365]
    let mp = doy.checked_mul(5)?.checked_add(2)?.checked_div(153)?; // [0, 11]
    let d = doy
        .checked_sub(mp.checked_mul(153)?.checked_add(2)?.checked_div(5)?)?
        .checked_add(1)?;
    let mo = if mp < 10 {
        mp.checked_add(3)?
    } else {
        mp.checked_sub(9)?
    };
    let mut y = yoe.checked_add(era.checked_mul(400)?)?;
    if mo <= 2 {
        y = y.checked_add(1)?;
    }
    Some((y, mo, d, h, mi, s, milli))
}
