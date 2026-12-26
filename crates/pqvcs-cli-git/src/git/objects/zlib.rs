//! Pure-Rust zlib/DEFLATE encoding, decoding, and chunked Adler-32 helpers for loose Git objects.

use std::fs::File;
use std::io::{self, BufReader, BufWriter, Read, Write};
use std::path::Path;

use pqvcs_kernel::git::GitObjectType;

use super::{split_field, CAT_FILE_OBJECT_LIMIT};

/// Maximum encoded size written through the reusable in-memory scratch buffer
/// before streaming through a `BufWriter` of the same capacity.
#[doc(hidden)]
pub const ZLIB_BUFFER_CAP: usize = 64 * 1024;

/// Maximum compressed loose-object file size decoded in-process before falling
/// back to `git cat-file --batch`.
#[doc(hidden)]
pub const MAX_LOOSE_INFLATE_COMPRESSED_BYTES: u64 = 4 * 1024 * 1024;

/// Maximum uncompressed loose-object size decoded in-process before falling
/// back to `git cat-file --batch`. Always bounded by [`CAT_FILE_OBJECT_LIMIT`].
pub(super) const MAX_LOOSE_INFLATE_UNCOMPRESSED_BYTES: usize = 16 * 1024 * 1024;

#[doc(hidden)]
pub const ADLER_MODULUS: u32 = 65_521;

/// Largest number of bytes that can be accumulated into `u32` Adler-32 state
/// before a modulo reduction is needed without overflowing (RFC 1950 `NMAX`).
#[doc(hidden)]
pub const ADLER_NMAX: usize = 5_552;

#[doc(hidden)]
pub fn adler32_update(mut first: u32, mut second: u32, data: &[u8]) -> (u32, u32) {
    for chunk in data.chunks(ADLER_NMAX) {
        for &byte in chunk {
            first = first.wrapping_add(u32::from(byte));
            second = second.wrapping_add(first);
        }
        first = first.wrapping_rem(ADLER_MODULUS);
        second = second.wrapping_rem(ADLER_MODULUS);
    }
    (first, second)
}

fn stored_zlib_encoded_len(header_len: usize, body_len: usize) -> usize {
    let body_blocks = body_len.div_ceil(usize::from(u16::MAX));
    let total_blocks = body_blocks.saturating_add(1);
    2usize
        .saturating_add(total_blocks.saturating_mul(5))
        .saturating_add(header_len)
        .saturating_add(body_len)
        .saturating_add(4)
}

#[doc(hidden)]
pub fn write_stored_zlib_unbuffered(
    out: &mut impl Write,
    header: &[u8],
    body: &[u8],
) -> io::Result<()> {
    // shortcut: objects are stored uncompressed until Git repacks them; add real deflate if loose objects' size matters before gc.
    out.write_all(&[0x78, 0x01])?;
    let mut blocks = std::iter::once(header)
        .chain(body.chunks(usize::from(u16::MAX)))
        .peekable();
    let mut first = 1u32;
    let mut second = 0u32;
    while let Some(block) = blocks.next() {
        let length = u16::try_from(block.len()).map_err(io::Error::other)?;
        let [len_lo, len_hi] = length.to_le_bytes();
        let [nlen_lo, nlen_hi] = (!length).to_le_bytes();
        out.write_all(&[
            u8::from(blocks.peek().is_none()),
            len_lo,
            len_hi,
            nlen_lo,
            nlen_hi,
        ])?;
        out.write_all(block)?;
        (first, second) = adler32_update(first, second, block);
    }
    out.write_all(&((second << 16) | first).to_be_bytes())
}

#[doc(hidden)]
pub fn write_stored_zlib_with_buf(
    out: &mut impl Write,
    header: &[u8],
    body: &[u8],
    scratch: &mut Vec<u8>,
) -> io::Result<()> {
    let encoded_len = stored_zlib_encoded_len(header.len(), body.len());
    if encoded_len <= ZLIB_BUFFER_CAP {
        scratch.clear();
        if scratch.capacity() < encoded_len {
            scratch.reserve(encoded_len.saturating_sub(scratch.len()));
        }
        write_stored_zlib_unbuffered(scratch, header, body)?;
        return out.write_all(scratch);
    }
    let mut writer = BufWriter::with_capacity(ZLIB_BUFFER_CAP, out);
    write_stored_zlib_unbuffered(&mut writer, header, body)?;
    writer.flush()
}

struct BitReader<'a> {
    data: &'a [u8],
    byte_pos: usize,
    bit_pos: u8,
    eof: bool,
}

impl<'a> BitReader<'a> {
    fn new(data: &'a [u8]) -> Self {
        Self {
            data,
            byte_pos: 0,
            bit_pos: 0,
            eof: false,
        }
    }

    fn read_bit(&mut self) -> Option<u32> {
        let Some(&byte) = self.data.get(self.byte_pos) else {
            self.eof = true;
            return None;
        };
        let bit = u32::from((byte >> self.bit_pos) & 1);
        self.bit_pos = self.bit_pos.saturating_add(1);
        if self.bit_pos == 8 {
            self.bit_pos = 0;
            self.byte_pos = self.byte_pos.saturating_add(1);
        }
        Some(bit)
    }

    fn read_bits(&mut self, count: u32) -> Option<u32> {
        let mut value = 0u32;
        for shift in 0..count {
            value |= self.read_bit()? << shift;
        }
        Some(value)
    }

    fn align_byte(&mut self) {
        if self.bit_pos != 0 {
            self.bit_pos = 0;
            self.byte_pos = self.byte_pos.saturating_add(1);
        }
    }

    fn read_u16_le(&mut self) -> Option<u16> {
        let Some(&lo) = self.data.get(self.byte_pos) else {
            self.eof = true;
            return None;
        };
        let Some(next) = self.byte_pos.checked_add(1) else {
            self.eof = true;
            return None;
        };
        let Some(&hi) = self.data.get(next) else {
            self.eof = true;
            return None;
        };
        self.byte_pos = self.byte_pos.checked_add(2)?;
        Some(u16::from_le_bytes([lo, hi]))
    }

    fn read_slice(&mut self, len: usize) -> Option<&'a [u8]> {
        let Some(end) = self.byte_pos.checked_add(len) else {
            self.eof = true;
            return None;
        };
        let Some(slice) = self.data.get(self.byte_pos..end) else {
            self.eof = true;
            return None;
        };
        self.byte_pos = end;
        Some(slice)
    }

    fn is_at_end(&self) -> bool {
        self.bit_pos == 0 && self.byte_pos == self.data.len()
    }
}

struct HuffmanTable {
    counts: [u16; 16],
    symbols: Vec<u16>,
}

impl HuffmanTable {
    fn from_lengths(lengths: &[u8]) -> Option<Self> {
        let mut counts = [0u16; 16];
        for &len in lengths {
            let bits = usize::from(len);
            let slot = counts.get_mut(bits)?;
            *slot = slot.checked_add(1)?;
        }
        if counts.get(1..)?.iter().all(|&c| c == 0) {
            return None;
        }
        let mut left: i32 = 1;
        for &count in counts.get(1..)? {
            left = left.checked_mul(2)?.checked_sub(i32::from(count))?;
            if left < 0 {
                return None;
            }
        }
        let mut offsets = [0u16; 16];
        let mut total = 0u16;
        for bits in 1..counts.len() {
            *offsets.get_mut(bits)? = total;
            total = total.checked_add(*counts.get(bits)?)?;
        }
        let mut symbols = vec![0u16; usize::from(total)];
        for (sym, &len) in lengths.iter().enumerate() {
            if len == 0 {
                continue;
            }
            let bits = usize::from(len);
            let offset = offsets.get_mut(bits)?;
            let idx = usize::from(*offset);
            *symbols.get_mut(idx)? = u16::try_from(sym).ok()?;
            *offset = offset.checked_add(1)?;
        }
        Some(Self { counts, symbols })
    }

    fn decode(&self, reader: &mut BitReader<'_>) -> Option<u16> {
        let mut code = 0i32;
        let mut first = 0i32;
        let mut index = 0i32;
        for &count in self.counts.get(1..)? {
            code |= i32::try_from(reader.read_bit()?).ok()?;
            let count_i32 = i32::from(count);
            if code.checked_sub(count_i32)? < first {
                let delta = code.checked_sub(first)?;
                let pos = usize::try_from(index.checked_add(delta)?).ok()?;
                return self.symbols.get(pos).copied();
            }
            index = index.checked_add(count_i32)?;
            first = first.checked_add(count_i32)?.checked_mul(2)?;
            code = code.checked_mul(2)?;
        }
        None
    }
}

fn inflate_huffman_block(
    reader: &mut BitReader<'_>,
    litlen: &HuffmanTable,
    dist: Option<&HuffmanTable>,
    out: &mut Vec<u8>,
    max_out: usize,
    stop_at_cap: bool,
) -> Option<()> {
    const LEN_BASE: [usize; 29] = [
        3, 4, 5, 6, 7, 8, 9, 10, 11, 13, 15, 17, 19, 23, 27, 31, 35, 43, 51, 59, 67, 83, 99, 115,
        131, 163, 195, 227, 258,
    ];
    const LEN_EXTRA: [u32; 29] = [
        0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 2, 2, 2, 2, 3, 3, 3, 3, 4, 4, 4, 4, 5, 5, 5, 5, 0,
    ];
    const DIST_BASE: [usize; 30] = [
        1, 2, 3, 4, 5, 7, 9, 13, 17, 25, 33, 49, 65, 97, 129, 193, 257, 385, 513, 769, 1025, 1537,
        2049, 3073, 4097, 6145, 8193, 12289, 16385, 24577,
    ];
    const DIST_EXTRA: [u32; 30] = [
        0, 0, 0, 0, 1, 1, 2, 2, 3, 3, 4, 4, 5, 5, 6, 6, 7, 7, 8, 8, 9, 9, 10, 10, 11, 11, 12, 12,
        13, 13,
    ];

    loop {
        if stop_at_cap && out.len() >= max_out {
            return Some(());
        }
        let sym = litlen.decode(reader)?;
        match sym {
            0..=255 => {
                if out.len() >= max_out {
                    return None;
                }
                out.push(u8::try_from(sym).ok()?);
            }
            256 => return Some(()),
            257..=285 => {
                let idx = usize::from(sym.checked_sub(257)?);
                let extra = *LEN_EXTRA.get(idx)?;
                let length = LEN_BASE
                    .get(idx)?
                    .checked_add(usize::try_from(reader.read_bits(extra)?).ok()?)?;
                let dist_sym = usize::from(dist?.decode(reader)?);
                let dist_extra = *DIST_EXTRA.get(dist_sym)?;
                let distance = DIST_BASE
                    .get(dist_sym)?
                    .checked_add(usize::try_from(reader.read_bits(dist_extra)?).ok()?)?;
                if distance == 0 || distance > out.len() {
                    return None;
                }
                let remaining = max_out.saturating_sub(out.len());
                let copy_len = if stop_at_cap {
                    length.min(remaining)
                } else {
                    if length > remaining {
                        return None;
                    }
                    length
                };
                for _ in 0..copy_len {
                    let src = out.len().checked_sub(distance)?;
                    let b = *out.get(src)?;
                    out.push(b);
                }
            }
            _ => return None,
        }
    }
}

fn validate_zlib_header(compressed: &[u8]) -> Option<&[u8]> {
    let cmf = *compressed.first()?;
    let flg = *compressed.get(1)?;
    if (cmf & 0x0f) != 8 || (cmf >> 4) > 7 {
        return None;
    }
    if ((u16::from(cmf) << 8) | u16::from(flg)).checked_rem(31)? != 0 {
        return None;
    }
    // Preset dictionaries (FDICT) are never used by Git loose objects.
    if (flg & 0x20) != 0 {
        return None;
    }
    compressed.get(2..)
}

fn inflate_deflate(
    reader: &mut BitReader<'_>,
    out: &mut Vec<u8>,
    max_out: usize,
    stop_at_cap: bool,
) -> Option<()> {
    loop {
        if stop_at_cap && out.len() >= max_out {
            break;
        }
        let bfinal = reader.read_bit()?;
        let btype = reader.read_bits(2)?;
        match btype {
            0 => {
                reader.align_byte();
                let len = reader.read_u16_le()?;
                let nlen = reader.read_u16_le()?;
                if len != !nlen {
                    return None;
                }
                let block_len = usize::from(len);
                let remaining = max_out.saturating_sub(out.len());
                if stop_at_cap {
                    let needed = block_len.min(remaining);
                    out.extend_from_slice(reader.read_slice(needed)?);
                    if out.len() < max_out {
                        let skip = block_len.checked_sub(needed)?;
                        reader.read_slice(skip)?;
                    }
                } else {
                    if block_len > remaining {
                        return None;
                    }
                    out.extend_from_slice(reader.read_slice(block_len)?);
                }
            }
            1 => {
                let mut lit_lengths = [0u8; 288];
                lit_lengths.get_mut(..144)?.fill(8);
                lit_lengths.get_mut(144..256)?.fill(9);
                lit_lengths.get_mut(256..280)?.fill(7);
                lit_lengths.get_mut(280..288)?.fill(8);
                let dist_lengths = [5u8; 32];
                let lit_table = HuffmanTable::from_lengths(&lit_lengths)?;
                let dist_table = HuffmanTable::from_lengths(&dist_lengths)?;
                inflate_huffman_block(
                    reader,
                    &lit_table,
                    Some(&dist_table),
                    out,
                    max_out,
                    stop_at_cap,
                )?;
            }
            2 => {
                const CL_ORDER: [usize; 19] = [
                    16, 17, 18, 0, 8, 7, 9, 6, 10, 5, 11, 4, 12, 3, 13, 2, 14, 1, 15,
                ];
                let hlit = usize::try_from(reader.read_bits(5)?)
                    .ok()?
                    .checked_add(257)?;
                let hdist = usize::try_from(reader.read_bits(5)?).ok()?.checked_add(1)?;
                let hclen = usize::try_from(reader.read_bits(4)?).ok()?.checked_add(4)?;
                if hlit > 286 || hdist > 32 || hclen > 19 {
                    return None;
                }
                let mut cl_lengths = [0u8; 19];
                for &slot in CL_ORDER.get(..hclen)? {
                    *cl_lengths.get_mut(slot)? = u8::try_from(reader.read_bits(3)?).ok()?;
                }
                let cl_table = HuffmanTable::from_lengths(&cl_lengths)?;
                let total = hlit.checked_add(hdist)?;
                let mut lengths = Vec::with_capacity(total);
                while lengths.len() < total {
                    let sym = cl_table.decode(reader)?;
                    match sym {
                        0..=15 => lengths.push(u8::try_from(sym).ok()?),
                        16 => {
                            let prev = *lengths.last()?;
                            let repeat =
                                usize::try_from(reader.read_bits(2)?).ok()?.checked_add(3)?;
                            let new_len = lengths.len().checked_add(repeat)?;
                            if new_len > total {
                                return None;
                            }
                            lengths.resize(new_len, prev);
                        }
                        17 => {
                            let repeat =
                                usize::try_from(reader.read_bits(3)?).ok()?.checked_add(3)?;
                            let new_len = lengths.len().checked_add(repeat)?;
                            if new_len > total {
                                return None;
                            }
                            lengths.resize(new_len, 0);
                        }
                        18 => {
                            let repeat = usize::try_from(reader.read_bits(7)?)
                                .ok()?
                                .checked_add(11)?;
                            let new_len = lengths.len().checked_add(repeat)?;
                            if new_len > total {
                                return None;
                            }
                            lengths.resize(new_len, 0);
                        }
                        _ => return None,
                    }
                }
                let lit_table = HuffmanTable::from_lengths(lengths.get(..hlit)?)?;
                let dist_table = HuffmanTable::from_lengths(lengths.get(hlit..)?);
                inflate_huffman_block(
                    reader,
                    &lit_table,
                    dist_table.as_ref(),
                    out,
                    max_out,
                    stop_at_cap,
                )?;
            }
            _ => return None,
        }
        if bfinal == 1 {
            break;
        }
    }
    Some(())
}

/// Inflates up to `max_out` prefix bytes of a zlib stream without verifying the
/// trailing Adler-32 checksum. Used for peeking loose commit/tag headers.
pub(crate) fn inflate_zlib_prefix(compressed: &[u8], max_out: usize) -> Option<Vec<u8>> {
    let body = validate_zlib_header(compressed)?;
    let mut reader = BitReader::new(body);
    let mut out = Vec::with_capacity(max_out);
    inflate_deflate(&mut reader, &mut out, max_out, true)?;
    Some(out)
}

enum StoredFastPath {
    Decoded(Vec<u8>),
    NotPureStored,
    Invalid,
}

fn try_decode_stored_zlib_slice(compressed: &[u8], max_out: usize) -> StoredFastPath {
    if !compressed.starts_with(&[0x78, 0x01]) {
        return StoredFastPath::NotPureStored;
    }
    let mut pos = 2usize;
    let mut raw = Vec::with_capacity(compressed.len().saturating_sub(6).min(max_out));
    let mut first = 1u32;
    let mut second = 0u32;
    loop {
        let Some(header) = compressed.get(pos..pos.saturating_add(5)) else {
            return StoredFastPath::Invalid;
        };
        let [bfinal, len_lo, len_hi, nlen_lo, nlen_hi] = match header {
            [a, b, c, d, e] => [*a, *b, *c, *d, *e],
            _ => return StoredFastPath::Invalid,
        };
        if bfinal > 1 {
            return StoredFastPath::NotPureStored;
        }
        let len = u16::from_le_bytes([len_lo, len_hi]);
        let nlen = u16::from_le_bytes([nlen_lo, nlen_hi]);
        if nlen != !len {
            return StoredFastPath::Invalid;
        }
        let block_len = usize::from(len);
        let Some(data_start) = pos.checked_add(5) else {
            return StoredFastPath::Invalid;
        };
        let Some(data_end) = data_start.checked_add(block_len) else {
            return StoredFastPath::Invalid;
        };
        if raw.len().checked_add(block_len).is_none_or(|n| n > max_out) {
            return StoredFastPath::Invalid;
        }
        let Some(block) = compressed.get(data_start..data_end) else {
            return StoredFastPath::Invalid;
        };
        raw.extend_from_slice(block);
        (first, second) = adler32_update(first, second, block);
        pos = data_end;
        if bfinal == 1 {
            break;
        }
    }
    let Some(trailer_end) = pos.checked_add(4) else {
        return StoredFastPath::Invalid;
    };
    if trailer_end != compressed.len() {
        return StoredFastPath::Invalid;
    }
    let Some(trailer) = compressed.get(pos..trailer_end) else {
        return StoredFastPath::Invalid;
    };
    let expected_adler = ((second << 16) | first).to_be_bytes();
    if trailer != expected_adler {
        return StoredFastPath::Invalid;
    }
    StoredFastPath::Decoded(raw)
}

fn inflate_zlib_full(compressed: &[u8], max_out: usize) -> io::Result<Vec<u8>> {
    match try_decode_stored_zlib_slice(compressed, max_out) {
        StoredFastPath::Decoded(raw) => return Ok(raw),
        StoredFastPath::Invalid => {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "invalid stored zlib stream",
            ));
        }
        StoredFastPath::NotPureStored => {}
    }

    let body = validate_zlib_header(compressed)
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "invalid zlib header"))?;
    let mut reader = BitReader::new(body);
    let mut out = Vec::with_capacity(compressed.len().min(max_out));
    inflate_deflate(&mut reader, &mut out, max_out, false)
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "invalid deflate stream"))?;
    reader.align_byte();
    let trailer = reader
        .read_slice(4)
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "missing zlib adler32"))?;
    if !reader.is_at_end() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "trailing bytes after zlib stream",
        ));
    }
    let (first, second) = adler32_update(1, 0, &out);
    let expected_adler = ((second << 16) | first).to_be_bytes();
    if trailer != expected_adler {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "zlib adler32 mismatch",
        ));
    }
    Ok(out)
}

/// Inflates a zlib stream embedded inside a larger buffer (such as a Git
/// packfile entry), allowing trailing bytes after the 4-byte Adler-32 trailer.
///
/// Returns `ErrorKind::UnexpectedEof` if `compressed` ended before the stream
/// and its Adler-32 trailer completed, allowing callers to read more bytes and
/// retry.
pub(super) fn inflate_zlib_embedded(
    compressed: &[u8],
    expected_out: usize,
    max_out: usize,
) -> io::Result<Vec<u8>> {
    if expected_out > max_out {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "zlib expected output exceeds limit",
        ));
    }
    if compressed.len() < 6 {
        return Err(io::Error::new(
            io::ErrorKind::UnexpectedEof,
            "truncated zlib stream",
        ));
    }
    let body = validate_zlib_header(compressed)
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "invalid zlib header"))?;
    let mut reader = BitReader::new(body);
    let mut out = Vec::with_capacity(expected_out);
    if inflate_deflate(&mut reader, &mut out, expected_out, false).is_none() {
        if reader.eof {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "truncated deflate stream",
            ));
        }
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "invalid deflate stream",
        ));
    }
    reader.align_byte();
    let Some(trailer) = reader.read_slice(4) else {
        return Err(io::Error::new(
            io::ErrorKind::UnexpectedEof,
            "truncated zlib adler32",
        ));
    };
    if out.len() != expected_out {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "zlib output size mismatch",
        ));
    }
    let (first, second) = adler32_update(1, 0, &out);
    let expected_adler = ((second << 16) | first).to_be_bytes();
    if trailer != expected_adler {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "zlib adler32 mismatch",
        ));
    }
    Ok(out)
}

fn parse_loose_git_object(mut raw: Vec<u8>) -> io::Result<(GitObjectType, Vec<u8>)> {
    let nul = raw
        .iter()
        .position(|&b| b == 0)
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "missing git object header"))?;
    let header_bytes = raw
        .get(..nul)
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "missing git object header"))?;
    let (ty_bytes, size_bytes) = split_field(header_bytes, b' ')
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "malformed git object header"))?;
    let ty = match ty_bytes {
        b"blob" => GitObjectType::Blob,
        b"tree" => GitObjectType::Tree,
        b"commit" => GitObjectType::Commit,
        b"tag" => GitObjectType::Tag,
        _ => {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "unknown git object type",
            ));
        }
    };
    if size_bytes.is_empty() || !size_bytes.iter().all(u8::is_ascii_digit) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "invalid git object size",
        ));
    }
    let expected_size_u64 = std::str::from_utf8(size_bytes)
        .ok()
        .and_then(|s| s.parse::<u64>().ok())
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "invalid git object size"))?;
    if expected_size_u64 > CAT_FILE_OBJECT_LIMIT {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "oversized git object",
        ));
    }
    let expected_size = usize::try_from(expected_size_u64)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "invalid git object size"))?;
    let body_start = nul.saturating_add(1);
    let body = raw.split_off(body_start);
    if body.len() != expected_size {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "git object size mismatch",
        ));
    }
    Ok((ty, body))
}

#[doc(hidden)]
pub fn decode_loose_zlib_bytes(
    compressed: &[u8],
    max_uncompressed: usize,
) -> io::Result<(GitObjectType, Vec<u8>)> {
    let raw = inflate_zlib_full(compressed, max_uncompressed)?;
    parse_loose_git_object(raw)
}

#[doc(hidden)]
pub fn read_loose_zlib_with_limits(
    path: &Path,
    max_compressed: u64,
    max_uncompressed: usize,
) -> io::Result<(GitObjectType, Vec<u8>)> {
    let file = File::open(path)?;
    let meta = file.metadata()?;
    if !meta.is_file() || meta.len() > max_compressed {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "loose object exceeds in-process inflate limit",
        ));
    }
    let mut compressed = Vec::with_capacity(usize::try_from(meta.len()).unwrap_or(0));
    file.take(max_compressed.saturating_add(1))
        .read_to_end(&mut compressed)?;
    if u64::try_from(compressed.len()).unwrap_or(u64::MAX) > max_compressed {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "loose object exceeds in-process inflate limit",
        ));
    }
    decode_loose_zlib_bytes(&compressed, max_uncompressed)
}

#[doc(hidden)]
pub fn read_loose_zlib(path: &Path) -> io::Result<(GitObjectType, Vec<u8>)> {
    read_loose_zlib_with_limits(
        path,
        MAX_LOOSE_INFLATE_COMPRESSED_BYTES,
        MAX_LOOSE_INFLATE_UNCOMPRESSED_BYTES,
    )
}

pub(super) fn read_stored_zlib(path: &Path) -> io::Result<(GitObjectType, Vec<u8>)> {
    let file = File::open(path)?;
    let mut reader = BufReader::new(file);
    let mut zlib_header = [0u8; 2];
    reader.read_exact(&mut zlib_header)?;
    if zlib_header != [0x78, 0x01] {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "unexpected stored zlib header",
        ));
    }
    let max_raw = usize::try_from(CAT_FILE_OBJECT_LIMIT)
        .unwrap_or(usize::MAX)
        .saturating_add(64);
    let mut raw = Vec::new();
    let mut first = 1u32;
    let mut second = 0u32;
    loop {
        let mut block_header = [0u8; 5];
        reader.read_exact(&mut block_header)?;
        let [bfinal, len_lo, len_hi, nlen_lo, nlen_hi] = block_header;
        if bfinal > 1 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "invalid stored deflate block header",
            ));
        }
        let len = u16::from_le_bytes([len_lo, len_hi]);
        let nlen = u16::from_le_bytes([nlen_lo, nlen_hi]);
        if nlen != !len {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "corrupt stored deflate block length",
            ));
        }
        let start = raw.len();
        let Some(new_len) = start.checked_add(usize::from(len)) else {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "oversized stored deflate object",
            ));
        };
        if new_len > max_raw {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "oversized stored deflate object",
            ));
        }
        raw.resize(new_len, 0);
        if let Some(slice) = raw.get_mut(start..new_len) {
            reader.read_exact(slice)?;
            (first, second) = adler32_update(first, second, slice);
        }
        if bfinal == 1 {
            break;
        }
    }
    let mut trailer = [0u8; 4];
    reader.read_exact(&mut trailer)?;
    let expected_adler = ((second << 16) | first).to_be_bytes();
    if trailer != expected_adler {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "stored zlib adler32 mismatch",
        ));
    }
    let mut extra = [0u8; 1];
    if reader.read(&mut extra)? != 0 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "trailing bytes after stored zlib stream",
        ));
    }
    parse_loose_git_object(raw)
}
