//! Minimal zero-dependency RFC 4648 Base64 and Base64url encoder/decoder.

const STD_ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

/// Encodes `input` as standard Base64 with `=` padding.
pub fn encode_standard(input: &[u8]) -> String {
    let mut out = String::with_capacity(input.len().div_ceil(3).saturating_mul(4));
    for chunk in input.chunks(3) {
        let b0 = chunk.first().copied().unwrap_or(0);
        let b1 = chunk.get(1).copied().unwrap_or(0);
        let b2 = chunk.get(2).copied().unwrap_or(0);
        let n = (u32::from(b0) << 16) | (u32::from(b1) << 8) | u32::from(b2);
        let idx0 = usize::try_from((n >> 18) & 0x3f).unwrap_or(0);
        let idx1 = usize::try_from((n >> 12) & 0x3f).unwrap_or(0);
        let idx2 = usize::try_from((n >> 6) & 0x3f).unwrap_or(0);
        let idx3 = usize::try_from(n & 0x3f).unwrap_or(0);
        if let Some(&c) = STD_ALPHABET.get(idx0) {
            out.push(char::from(c));
        }
        if let Some(&c) = STD_ALPHABET.get(idx1) {
            out.push(char::from(c));
        }
        if chunk.len() > 1 {
            if let Some(&c) = STD_ALPHABET.get(idx2) {
                out.push(char::from(c));
            }
        } else {
            out.push('=');
        }
        if chunk.len() > 2 {
            if let Some(&c) = STD_ALPHABET.get(idx3) {
                out.push(char::from(c));
            }
        } else {
            out.push('=');
        }
    }
    out
}

/// Encodes `input` as standard Base64 wrapped at `line_width` ASCII characters.
pub fn encode_standard_wrapped(input: &[u8], line_width: usize) -> String {
    let encoded = encode_standard(input);
    if line_width == 0 || encoded.len() <= line_width {
        return encoded;
    }
    let mut out = String::with_capacity(
        encoded
            .len()
            .saturating_add(encoded.len().checked_div(line_width).unwrap_or(0))
            .saturating_add(1),
    );
    for (idx, chunk) in encoded.as_bytes().chunks(line_width).enumerate() {
        if idx > 0 {
            out.push('\n');
        }
        if let Ok(s) = std::str::from_utf8(chunk) {
            out.push_str(s);
        }
    }
    out
}

fn decode_std_val(b: u8) -> Option<u8> {
    match b {
        b'A'..=b'Z' => Some(b.saturating_sub(b'A')),
        b'a'..=b'z' => Some(b.saturating_sub(b'a').saturating_add(26)),
        b'0'..=b'9' => Some(b.saturating_sub(b'0').saturating_add(52)),
        b'+' => Some(62),
        b'/' => Some(63),
        _ => None,
    }
}

fn decode_url_val(b: u8) -> Option<u8> {
    match b {
        b'A'..=b'Z' => Some(b.saturating_sub(b'A')),
        b'a'..=b'z' => Some(b.saturating_sub(b'a').saturating_add(26)),
        b'0'..=b'9' => Some(b.saturating_sub(b'0').saturating_add(52)),
        b'-' => Some(62),
        b'_' => Some(63),
        _ => None,
    }
}

/// Decodes standard Base64, ignoring ASCII whitespace (for armored blocks).
pub fn decode_standard_whitespace(input: &str) -> Result<Vec<u8>, &'static str> {
    let clean: Vec<u8> = input.bytes().filter(|b| !b.is_ascii_whitespace()).collect();
    decode_impl(&clean, decode_std_val, true)
}

/// Decodes Base64url (with or without `=` padding; no whitespace allowed).
pub fn decode_url(input: &str) -> Result<Vec<u8>, &'static str> {
    decode_impl(input.as_bytes(), decode_url_val, false)
}

fn decode_impl(
    bytes: &[u8],
    val_fn: fn(u8) -> Option<u8>,
    require_padding: bool,
) -> Result<Vec<u8>, &'static str> {
    if bytes.is_empty() {
        return Ok(Vec::new());
    }
    if require_padding && !bytes.len().is_multiple_of(4) {
        return Err("invalid base64 length");
    }
    let stripped = match bytes {
        [rest @ .., b'=', b'='] => rest,
        [rest @ .., b'='] => rest,
        rest => rest,
    };
    if stripped.contains(&b'=') {
        return Err("unexpected base64 padding");
    }
    if stripped.len() % 4 == 1 {
        return Err("invalid base64 quantum");
    }
    let mut out = Vec::with_capacity(stripped.len().saturating_mul(3) / 4);
    for chunk in stripped.chunks(4) {
        let v0 = val_fn(chunk.first().copied().ok_or("invalid base64")?)
            .ok_or("invalid base64 character")?;
        let v1 = val_fn(chunk.get(1).copied().ok_or("invalid base64")?)
            .ok_or("invalid base64 character")?;
        out.push((v0 << 2) | (v1 >> 4));
        if let Some(&c2) = chunk.get(2) {
            let v2 = val_fn(c2).ok_or("invalid base64 character")?;
            out.push((v1 << 4) | (v2 >> 2));
            if let Some(&c3) = chunk.get(3) {
                let v3 = val_fn(c3).ok_or("invalid base64 character")?;
                out.push((v2 << 6) | v3);
            }
        }
    }
    Ok(out)
}
