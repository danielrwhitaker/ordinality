//! Line-oriented AWS-LC primitive boundary used by the independent Python
//! trust/report checker.
//!
//! This helper deliberately exposes only primitive agreement, digest and
//! verification operations (plus deterministic test-vector emission). It does
//! not parse PQVCS records and never compares signature bytes for equality.
//! Input is hex encoded because the channel is line oriented.

use std::collections::HashMap;
use std::io::{self, BufRead, Write};

use aws_lc_rs::digest;
use pqvcs_kernel_primitives::crypto::{
    default_backend, verify_signature, KeyPair, Profile, PublicKey, SigAlgorithm, Signature,
};
use pqvcs_server_identity::strict_cert_fixtures::{
    PRIMARY_CERTIFICATE_PAYLOAD_HEX, PRIMARY_DIGEST48_HEX, Q0_SIGNATURE_HEX,
    STRICT_ROOT_PUBLIC_KEY_HEX,
};
use pqvcs_server_identity::strict_hss_l1::verify_hss_l1;

const MAX_LINE_BYTES: usize = 4 * 1024 * 1024;
const HSS_ALG: &[u8] = b"HSS-L1-LMS-SHA256-M32-H15-W8";

fn hex_encode(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len().saturating_mul(2));
    for &b in bytes {
        out.push(char::from(HEX[(b >> 4) as usize]));
        out.push(char::from(HEX[(b & 0x0f) as usize]));
    }
    out
}

fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn hex_decode(text: &str) -> Result<Vec<u8>, &'static str> {
    if !text.len().is_multiple_of(2) {
        return Err("odd hex length");
    }
    let bytes = text.as_bytes();
    let mut out = Vec::with_capacity(text.len() / 2);
    let (pairs, _) = bytes.as_chunks::<2>();
    for pair in pairs {
        let hi = hex_nibble(pair[0]).ok_or("non-hex digit")?;
        let lo = hex_nibble(pair[1]).ok_or("non-hex digit")?;
        out.push((hi << 4) | lo);
    }
    Ok(out)
}

fn take_bytes(input: &[u8], at: usize) -> Result<(Vec<u8>, usize), &'static str> {
    let len_end = at.checked_add(4).ok_or("length overflow")?;
    let len_bytes = input.get(at..len_end).ok_or("truncated length")?;
    let len_array: [u8; 4] = len_bytes.try_into().map_err(|_| "truncated length")?;
    let len = u32::from_be_bytes(len_array) as usize;
    let start = len_end;
    let end = start.checked_add(len).ok_or("length overflow")?;
    let data = input.get(start..end).ok_or("truncated bytes")?;
    Ok((data.to_vec(), end))
}

fn parse_typed_key(encoded: &[u8]) -> Result<PublicKey, &'static str> {
    let (alg_id, at) = take_bytes(encoded, 0)?;
    let (key, end) = take_bytes(encoded, at)?;
    if end != encoded.len() {
        return Err("typed key trailing bytes");
    }
    let alg = SigAlgorithm::from_id(&alg_id).ok_or("unknown key algorithm")?;
    PublicKey::from_encoded(alg, &key).map_err(|_| "malformed public key")
}

fn encode_typed_key(key: &PublicKey) -> Vec<u8> {
    let mut out = Vec::new();
    let alg = key.alg().id();
    out.extend_from_slice(&(alg.len() as u32).to_be_bytes());
    out.extend_from_slice(alg);
    let encoded = key.encode();
    out.extend_from_slice(&(encoded.len() as u32).to_be_bytes());
    out.extend_from_slice(&encoded);
    out
}

fn digest_algorithm(name: &str) -> Option<&'static digest::Algorithm> {
    match name {
        "sha256" => Some(&digest::SHA256),
        "sha384" => Some(&digest::SHA384),
        "sha512" => Some(&digest::SHA512),
        _ => None,
    }
}

fn agreement_line() -> String {
    let backend = if default_backend().supports_context() {
        "aws-lc-sys-context"
    } else {
        "aws-lc-rs"
    };
    let mut algorithms = vec!["ML-DSA-87", "pqvcs-interim-MLDSA87-ECDSA-P384-SHA512"];
    if default_backend().supports_context() {
        algorithms.push("id-MLDSA87-ECDSA-P384-SHA512");
    }
    format!(
        "ok agreement provider=aws-lc-rs provider_version=1.19.0 sys_version=0.47.0 backend={} algorithms={} digests=sha256,sha384,sha512 hss=HSS-L1-LMS-SHA256-M32-H15-W8",
        backend,
        algorithms.join(",")
    )
}

fn untyped_or_typed_hss_key(typed_key: &[u8]) -> Result<Vec<u8>, &'static str> {
    let (alg, at) = take_bytes(typed_key, 0)?;
    let (key, end) = take_bytes(typed_key, at)?;
    if end != typed_key.len() || alg != HSS_ALG {
        return Err("malformed hss typed key");
    }
    Ok(key)
}

fn verify_command(parts: &[&str]) -> String {
    if parts.len() != 5 {
        return "err input usage: verify <alg-hex> <typed-key-hex> <payload-hex> <signature-hex>"
            .to_string();
    }
    let alg_bytes = match hex_decode(parts[1]) {
        Ok(v) => v,
        Err(e) => return format!("err input algorithm {e}"),
    };
    let typed_key = match hex_decode(parts[2]) {
        Ok(v) => v,
        Err(e) => return format!("err input typed-key {e}"),
    };
    let payload = match hex_decode(parts[3]) {
        Ok(v) => v,
        Err(e) => return format!("err input payload {e}"),
    };
    let sig_bytes = match hex_decode(parts[4]) {
        Ok(v) => v,
        Err(e) => return format!("err input signature {e}"),
    };

    if alg_bytes == HSS_ALG {
        let raw_key = match untyped_or_typed_hss_key(&typed_key) {
            Ok(key) => key,
            Err(_) => return "ok verify false malformed-key".to_string(),
        };
        return match verify_hss_l1(&raw_key, &payload, &sig_bytes) {
            Ok(()) => "ok verify true".to_string(),
            Err(e) => format!("ok verify false {}", e.code()),
        };
    }

    let Some(alg) = SigAlgorithm::from_id(&alg_bytes) else {
        return "ok verify unavailable unknown-algorithm".to_string();
    };
    let key = match parse_typed_key(&typed_key) {
        Ok(k) => k,
        Err(_) => return "ok verify false malformed-key".to_string(),
    };
    let signature = Signature::new(alg, sig_bytes);
    match verify_signature(&key, &payload, &signature) {
        Ok(()) => "ok verify true".to_string(),
        Err(e) => format!("ok verify false {:?}", e),
    }
}

fn generate_command(parts: &[&str], keys: &mut HashMap<String, KeyPair>) -> String {
    if parts.len() != 2 {
        return "err input usage: generate strict|composite".to_string();
    }
    let pair = match parts[1] {
        "strict" => KeyPair::generate(Profile::Strict),
        "composite" => KeyPair::generate(Profile::Default),
        _ => return "err input unknown key kind".to_string(),
    };
    let pair = match pair {
        Ok(p) => p,
        Err(e) => return format!("ok generate unavailable {:?}", e),
    };
    let key_id = hex_encode(pair.key_id().as_bytes());
    let out = format!(
        "ok generate keyid={} alg={} typedkey={}",
        key_id,
        hex_encode(pair.alg().id()),
        hex_encode(&encode_typed_key(pair.public()))
    );
    keys.insert(key_id, pair);
    out
}

fn sign_command(parts: &[&str], keys: &HashMap<String, KeyPair>) -> String {
    if parts.len() != 3 {
        return "err input usage: sign <keyid-hex> <payload-hex>".to_string();
    }
    let payload = match hex_decode(parts[2]) {
        Ok(v) => v,
        Err(e) => return format!("err input payload {e}"),
    };
    let Some(pair) = keys.get(parts[1]) else {
        return "ok sign unavailable unknown-ephemeral-key".to_string();
    };
    match pair.sign(&payload) {
        Ok(signature) => format!(
            "ok sign alg={} signature={}",
            hex_encode(signature.alg().id()),
            hex_encode(signature.bytes())
        ),
        Err(e) => format!("ok sign unavailable {:?}", e),
    }
}

fn selftest(parts: &[&str]) -> String {
    if parts.len() != 3 {
        return "err input usage: selftest strict|composite <payload-hex>".to_string();
    }
    let payload = match hex_decode(parts[2]) {
        Ok(v) => v,
        Err(e) => return format!("err input payload {e}"),
    };
    let pair = match parts[1] {
        "strict" => KeyPair::generate(Profile::Strict),
        "composite" => KeyPair::generate(Profile::Default),
        _ => return "err input unknown selftest kind".to_string(),
    };
    let pair = match pair {
        Ok(p) => p,
        Err(e) => return format!("ok selftest unavailable {:?}", e),
    };
    let signature = match pair.sign(&payload) {
        Ok(s) => s,
        Err(e) => return format!("ok selftest unavailable {:?}", e),
    };
    format!(
        "ok selftest alg={} typedkey={} payload={} signature={}",
        hex_encode(pair.alg().id()),
        hex_encode(&encode_typed_key(pair.public())),
        hex_encode(&payload),
        hex_encode(signature.bytes())
    )
}

fn hss_fixture() -> String {
    format!(
        "ok hssfixture alg={} publickey={} message_digest={} payload={} signature={}",
        hex_encode(HSS_ALG),
        STRICT_ROOT_PUBLIC_KEY_HEX,
        PRIMARY_DIGEST48_HEX,
        PRIMARY_CERTIFICATE_PAYLOAD_HEX,
        Q0_SIGNATURE_HEX
    )
}

fn handle(line: &str, keys: &mut HashMap<String, KeyPair>) -> String {
    let parts: Vec<&str> = line.split_whitespace().collect();
    match parts.first().copied() {
        Some("agreement") if parts.len() == 1 => agreement_line(),
        Some("digest") if parts.len() == 3 => {
            let Some(alg) = digest_algorithm(parts[1]) else {
                return "err input unknown digest".to_string();
            };
            match hex_decode(parts[2]) {
                Ok(data) => format!(
                    "ok digest {}",
                    hex_encode(digest::digest(alg, &data).as_ref())
                ),
                Err(e) => format!("err input data {e}"),
            }
        }
        Some("verify") => verify_command(&parts),
        Some("generate") => generate_command(&parts, keys),
        Some("sign") => sign_command(&parts, keys),
        Some("selftest") => selftest(&parts),
        Some("hssfixture") if parts.len() == 1 => hss_fixture(),
        _ => "err input unknown command".to_string(),
    }
}

fn main() -> io::Result<()> {
    let stdin = io::stdin();
    let mut ephemeral_keys: HashMap<String, KeyPair> = HashMap::new();
    let mut stdout = io::BufWriter::new(io::stdout().lock());
    writeln!(stdout, "ready aws-lc-primitive-boundary-v1")?;
    stdout.flush()?;
    for line in stdin.lock().lines() {
        let line = line?;
        if line.len() > MAX_LINE_BYTES {
            writeln!(stdout, "err input line too long")?;
        } else if line == "quit" {
            writeln!(stdout, "ok quit")?;
            stdout.flush()?;
            return Ok(());
        } else {
            writeln!(stdout, "{}", handle(&line, &mut ephemeral_keys))?;
        }
        stdout.flush()?;
    }
    Ok(())
}
