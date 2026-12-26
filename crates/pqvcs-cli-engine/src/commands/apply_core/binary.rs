//! Zero-dependency pure-Rust decoder for `GIT binary patch` payloads.
//!
//! Implements Git's RFC 1924-style base85 line encoding, bounded RFC 1950/1951
//! zlib/DEFLATE decompression with Adler-32 verification, and Git binary delta
//! reconstruction. All allocations and output lengths are strictly bounded by
//! [`MAX_BINARY_PATCH_BYTES`].

use crate::error::CliError;

/// Maximum decoded byte size accepted for a single binary patch payload or
/// reconstructed target file (64 MiB).
pub const MAX_BINARY_PATCH_BYTES: usize = 64 * 1024 * 1024;

/// Maximum Huffman code bit length permitted by RFC 1951.
const MAX_BITS: usize = 15;

/// Kind of one `GIT binary patch` payload block (`literal` or `delta`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BinaryBlockKind {
    /// Complete target file contents (`literal <size>`).
    Literal,
    /// Git binary delta against the source file (`delta <size>`).
    Delta,
}

/// One decoded `GIT binary patch` block (`literal` or `delta`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BinaryBlock {
    /// Block kind (`Literal` or `Delta`).
    pub kind: BinaryBlockKind,
    /// Uncompressed payload bytes (file bytes for `Literal`, delta stream for `Delta`).
    pub data: Vec<u8>,
}

/// Forward and optional reverse blocks from a `GIT binary patch` section.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BinaryPatch {
    /// Forward block (applied when `--reverse` is false).
    pub forward: BinaryBlock,
    /// Optional reverse block (applied when `--reverse` is true).
    pub reverse: Option<BinaryBlock>,
}

impl BinaryPatch {
    /// Returns the active block for forward or reverse application.
    pub fn active_block(&self, reverse: bool) -> Result<&BinaryBlock, CliError> {
        if reverse {
            self.reverse.as_ref().ok_or_else(|| {
                CliError::Apply(
                    "cannot reverse binary patch: missing reverse payload block".to_owned(),
                )
            })
        } else {
            Ok(&self.forward)
        }
    }
}

/// Decodes one Git base85-encoded zlib block and verifies its declared
/// uncompressed length.
pub fn decode_git_binary_block(
    kind: BinaryBlockKind,
    expected_len: usize,
    encoded_lines: &[&[u8]],
) -> Result<BinaryBlock, CliError> {
    if expected_len > MAX_BINARY_PATCH_BYTES {
        return Err(CliError::Apply(format!(
            "binary patch payload ({expected_len} bytes) exceeds limit of {MAX_BINARY_PATCH_BYTES} bytes"
        )));
    }
    let compressed = decode_base85_lines(encoded_lines)?;
    let data = inflate_zlib(&compressed, MAX_BINARY_PATCH_BYTES)?;
    if data.len() != expected_len {
        return Err(CliError::Apply(format!(
            "binary patch length mismatch: header declares {expected_len} bytes, decoded {} bytes",
            data.len()
        )));
    }
    Ok(BinaryBlock { kind, data })
}

/// Applies a decoded [`BinaryBlock`] to an optional source byte slice.
pub fn apply_binary_block(block: &BinaryBlock, source: Option<&[u8]>) -> Result<Vec<u8>, CliError> {
    match block.kind {
        BinaryBlockKind::Literal => Ok(block.data.clone()),
        BinaryBlockKind::Delta => {
            let base = source.ok_or_else(|| {
                CliError::Apply("binary delta patch requires an existing source file".to_owned())
            })?;
            apply_git_delta(base, &block.data, MAX_BINARY_PATCH_BYTES)
        }
    }
}

/// Decodes Git's base85 line format into raw compressed bytes.
pub fn decode_base85_lines(lines: &[&[u8]]) -> Result<Vec<u8>, CliError> {
    let mut out = Vec::new();
    for &line in lines {
        let Some(&len_char) = line.first() else {
            return Err(CliError::Apply(
                "empty base85 line in binary patch".to_owned(),
            ));
        };
        let line_len = decode_base85_line_len(len_char)?;
        let payload = line.get(1..).unwrap_or_default();
        let groups = line_len.saturating_add(3) / 4;
        let expected_chars = groups.saturating_mul(5);
        if payload.len() != expected_chars {
            return Err(CliError::Apply(format!(
                "invalid base85 line length: expected {expected_chars} characters for {line_len} bytes, got {}",
                payload.len()
            )));
        }
        let mut remaining = line_len;
        let mut offset = 0usize;
        for _ in 0..groups {
            let mut acc: u32 = 0;
            for j in 0..5usize {
                let ch = payload
                    .get(offset.saturating_add(j))
                    .copied()
                    .ok_or_else(|| CliError::Apply("truncated base85 group".to_owned()))?;
                let val = base85_value(ch)?;
                acc = acc
                    .checked_mul(85)
                    .and_then(|v| v.checked_add(u32::from(val)))
                    .ok_or_else(|| CliError::Apply("base85 32-bit value overflow".to_owned()))?;
            }
            offset = offset.saturating_add(5);
            let bytes = acc.to_be_bytes();
            let take = remaining.min(4);
            if out.len().saturating_add(take) > MAX_BINARY_PATCH_BYTES {
                return Err(CliError::Apply(format!(
                    "compressed binary patch exceeds limit of {MAX_BINARY_PATCH_BYTES} bytes"
                )));
            }
            if let Some(slice) = bytes.get(..take) {
                out.extend_from_slice(slice);
            }
            remaining = remaining.saturating_sub(take);
        }
    }
    Ok(out)
}

fn decode_base85_line_len(ch: u8) -> Result<usize, CliError> {
    match ch {
        b'A'..=b'Z' => Ok(usize::from(ch.saturating_sub(b'A')).saturating_add(1)),
        b'a'..=b'z' => Ok(usize::from(ch.saturating_sub(b'a')).saturating_add(27)),
        _ => Err(CliError::Apply(format!(
            "invalid base85 length prefix byte: 0x{ch:02x}"
        ))),
    }
}

fn base85_value(ch: u8) -> Result<u8, CliError> {
    const ALPHABET: &[u8; 85] =
        b"0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz!#$%&()*+-;<=>?@^_`{|}~";
    ALPHABET
        .iter()
        .position(|&b| b == ch)
        .and_then(|pos| u8::try_from(pos).ok())
        .ok_or_else(|| {
            CliError::Apply(format!(
                "invalid base85 character in binary patch: 0x{ch:02x}"
            ))
        })
}

/// Applies a Git binary delta stream to `base`, enforcing `max_output_len`.
pub fn apply_git_delta(
    base: &[u8],
    delta: &[u8],
    max_output_len: usize,
) -> Result<Vec<u8>, CliError> {
    let mut pos = 0usize;
    let base_size = read_delta_varint(delta, &mut pos)?;
    if base.len() != base_size {
        return Err(CliError::Apply(format!(
            "binary delta base size mismatch: patch expects {base_size} bytes, file has {} bytes",
            base.len()
        )));
    }
    let result_size = read_delta_varint(delta, &mut pos)?;
    if result_size > max_output_len {
        return Err(CliError::Apply(format!(
            "binary delta target size ({result_size} bytes) exceeds limit of {max_output_len} bytes"
        )));
    }

    let mut out = Vec::with_capacity(result_size.min(64 * 1024));
    while let Some(&cmd) = delta.get(pos) {
        pos = pos.saturating_add(1);
        if cmd & 0x80 != 0 {
            let mut cp_off: usize = 0;
            let mut cp_size: usize = 0;
            if cmd & 0x01 != 0 {
                cp_off |= usize::from(read_delta_byte(delta, &mut pos)?);
            }
            if cmd & 0x02 != 0 {
                cp_off |= usize::from(read_delta_byte(delta, &mut pos)?) << 8;
            }
            if cmd & 0x04 != 0 {
                cp_off |= usize::from(read_delta_byte(delta, &mut pos)?) << 16;
            }
            if cmd & 0x08 != 0 {
                cp_off |= usize::from(read_delta_byte(delta, &mut pos)?) << 24;
            }
            if cmd & 0x10 != 0 {
                cp_size |= usize::from(read_delta_byte(delta, &mut pos)?);
            }
            if cmd & 0x20 != 0 {
                cp_size |= usize::from(read_delta_byte(delta, &mut pos)?) << 8;
            }
            if cmd & 0x40 != 0 {
                cp_size |= usize::from(read_delta_byte(delta, &mut pos)?) << 16;
            }
            if cp_size == 0 {
                cp_size = 0x10000;
            }
            let end = cp_off
                .checked_add(cp_size)
                .ok_or_else(|| CliError::Apply("binary delta copy range overflow".to_owned()))?;
            let slice = base.get(cp_off..end).ok_or_else(|| {
                CliError::Apply("binary delta copy range out of bounds".to_owned())
            })?;
            if out.len().saturating_add(slice.len()) > result_size {
                return Err(CliError::Apply(
                    "binary delta output exceeds declared target size".to_owned(),
                ));
            }
            out.extend_from_slice(slice);
        } else if cmd != 0 {
            let len = usize::from(cmd);
            let end = pos
                .checked_add(len)
                .ok_or_else(|| CliError::Apply("binary delta insert range overflow".to_owned()))?;
            let slice = delta.get(pos..end).ok_or_else(|| {
                CliError::Apply("truncated binary delta insert instruction".to_owned())
            })?;
            pos = end;
            if out.len().saturating_add(slice.len()) > result_size {
                return Err(CliError::Apply(
                    "binary delta output exceeds declared target size".to_owned(),
                ));
            }
            out.extend_from_slice(slice);
        } else {
            return Err(CliError::Apply(
                "invalid zero opcode in binary delta stream".to_owned(),
            ));
        }
    }

    if out.len() != result_size {
        return Err(CliError::Apply(format!(
            "binary delta output size mismatch: expected {result_size} bytes, produced {} bytes",
            out.len()
        )));
    }
    Ok(out)
}

fn read_delta_byte(delta: &[u8], pos: &mut usize) -> Result<u8, CliError> {
    let b = delta
        .get(*pos)
        .copied()
        .ok_or_else(|| CliError::Apply("truncated binary delta stream".to_owned()))?;
    *pos = pos.saturating_add(1);
    Ok(b)
}

fn read_delta_varint(delta: &[u8], pos: &mut usize) -> Result<usize, CliError> {
    let mut size: usize = 0;
    let mut shift: u32 = 0;
    loop {
        let byte = read_delta_byte(delta, pos)?;
        let chunk = usize::from(byte & 0x7f)
            .checked_shl(shift)
            .ok_or_else(|| CliError::Apply("binary delta size varint overflow".to_owned()))?;
        size |= chunk;
        if byte & 0x80 == 0 {
            return Ok(size);
        }
        shift = shift.saturating_add(7);
        if shift >= usize::BITS {
            return Err(CliError::Apply(
                "binary delta size varint too wide".to_owned(),
            ));
        }
    }
}

/// Decompresses an RFC 1950 zlib stream, verifying its header and Adler-32
/// checksum while enforcing `max_output_len`.
pub fn inflate_zlib(input: &[u8], max_output_len: usize) -> Result<Vec<u8>, CliError> {
    if input.len() < 6 {
        return Err(CliError::Apply(
            "zlib stream in binary patch is too short".to_owned(),
        ));
    }
    let cmf = input.first().copied().unwrap_or(0);
    let flg = input.get(1).copied().unwrap_or(0);
    if (cmf & 0x0f) != 8 {
        return Err(CliError::Apply(
            "unsupported zlib compression method in binary patch".to_owned(),
        ));
    }
    if (cmf >> 4) > 7 {
        return Err(CliError::Apply(
            "invalid zlib window size in binary patch".to_owned(),
        ));
    }
    let header_check = (u16::from(cmf) << 8) | u16::from(flg);
    if header_check % 31 != 0 {
        return Err(CliError::Apply(
            "invalid zlib header checksum in binary patch".to_owned(),
        ));
    }
    if (flg & 0x20) != 0 {
        return Err(CliError::Apply(
            "zlib preset dictionary is not supported in binary patch".to_owned(),
        ));
    }

    let deflate_slice = input.get(2..).unwrap_or_default();
    let mut reader = BitReader::new(deflate_slice);
    let out = inflate_deflate(&mut reader, max_output_len)?;

    reader.align_to_byte();
    let trailer_offset = 2usize.saturating_add(reader.byte_pos());
    let trailer_end = trailer_offset.saturating_add(4);
    let trailer = input.get(trailer_offset..trailer_end).ok_or_else(|| {
        CliError::Apply("missing Adler-32 trailer in binary patch zlib stream".to_owned())
    })?;
    let expected_adler = u32::from_be_bytes([
        trailer.first().copied().unwrap_or(0),
        trailer.get(1).copied().unwrap_or(0),
        trailer.get(2).copied().unwrap_or(0),
        trailer.get(3).copied().unwrap_or(0),
    ]);
    let actual_adler = adler32(&out);
    if actual_adler != expected_adler {
        return Err(CliError::Apply(format!(
            "binary patch zlib Adler-32 checksum mismatch: expected 0x{expected_adler:08x}, got 0x{actual_adler:08x}"
        )));
    }
    Ok(out)
}

fn adler32(data: &[u8]) -> u32 {
    const MOD_ADLER: u32 = 65_521;
    let mut s1: u32 = 1;
    let mut s2: u32 = 0;
    for &b in data {
        s1 = s1.wrapping_add(u32::from(b)) % MOD_ADLER;
        s2 = s2.wrapping_add(s1) % MOD_ADLER;
    }
    (s2 << 16) | s1
}

struct BitReader<'a> {
    data: &'a [u8],
    byte_pos: usize,
    bit_buf: u32,
    bit_count: u8,
}

impl<'a> BitReader<'a> {
    const fn new(data: &'a [u8]) -> Self {
        Self {
            data,
            byte_pos: 0,
            bit_buf: 0,
            bit_count: 0,
        }
    }

    fn read_bits(&mut self, n: u8) -> Result<u32, CliError> {
        while self.bit_count < n {
            let next_byte = self.data.get(self.byte_pos).copied().ok_or_else(|| {
                CliError::Apply("unexpected EOF in binary patch DEFLATE stream".to_owned())
            })?;
            self.byte_pos = self.byte_pos.saturating_add(1);
            self.bit_buf |= u32::from(next_byte) << u32::from(self.bit_count);
            self.bit_count = self.bit_count.saturating_add(8);
        }
        let mask = (1u32 << u32::from(n)).saturating_sub(1);
        let value = self.bit_buf & mask;
        self.bit_buf >>= u32::from(n);
        self.bit_count = self.bit_count.saturating_sub(n);
        Ok(value)
    }

    fn align_to_byte(&mut self) {
        let discard = self.bit_count % 8;
        if discard != 0 {
            self.bit_buf >>= u32::from(discard);
            self.bit_count = self.bit_count.saturating_sub(discard);
        }
        // Rewind any whole buffered bytes back into byte_pos so byte reads stay exact.
        let buffered_bytes = usize::from(self.bit_count / 8);
        self.byte_pos = self.byte_pos.saturating_sub(buffered_bytes);
        self.bit_buf = 0;
        self.bit_count = 0;
    }

    fn read_aligned_u16(&mut self) -> Result<u16, CliError> {
        let lo =
            self.data.get(self.byte_pos).copied().ok_or_else(|| {
                CliError::Apply("unexpected EOF in stored DEFLATE block".to_owned())
            })?;
        let hi = self
            .data
            .get(self.byte_pos.saturating_add(1))
            .copied()
            .ok_or_else(|| CliError::Apply("unexpected EOF in stored DEFLATE block".to_owned()))?;
        self.byte_pos = self.byte_pos.saturating_add(2);
        Ok(u16::from_le_bytes([lo, hi]))
    }

    fn read_aligned_slice(&mut self, len: usize) -> Result<&'a [u8], CliError> {
        let end = self
            .byte_pos
            .checked_add(len)
            .ok_or_else(|| CliError::Apply("stored DEFLATE block length overflow".to_owned()))?;
        let slice = self.data.get(self.byte_pos..end).ok_or_else(|| {
            CliError::Apply("unexpected EOF in stored DEFLATE block payload".to_owned())
        })?;
        self.byte_pos = end;
        Ok(slice)
    }

    const fn byte_pos(&self) -> usize {
        self.byte_pos
    }
}

struct HuffmanTree {
    counts: [u16; MAX_BITS + 1],
    symbols: Vec<u16>,
}

impl HuffmanTree {
    fn from_lengths(lengths: &[u8]) -> Result<Self, CliError> {
        let mut counts = [0u16; MAX_BITS + 1];
        for &len in lengths {
            let idx = usize::from(len);
            if idx > MAX_BITS {
                return Err(CliError::Apply(
                    "invalid Huffman code length in DEFLATE stream".to_owned(),
                ));
            }
            if let Some(slot) = counts.get_mut(idx) {
                *slot = slot.saturating_add(1);
            }
        }
        if let Some(zero) = counts.first_mut() {
            *zero = 0;
        }

        // Check for oversubscribed tree.
        let mut left: i32 = 1;
        for bits in 1..=MAX_BITS {
            left = left.saturating_mul(2);
            let count = i32::from(counts.get(bits).copied().unwrap_or(0));
            left = left.saturating_sub(count);
            if left < 0 {
                return Err(CliError::Apply(
                    "oversubscribed Huffman tree in DEFLATE stream".to_owned(),
                ));
            }
        }

        let mut offsets = [0usize; MAX_BITS + 1];
        let mut total = 0usize;
        for bits in 1..=MAX_BITS {
            if let Some(slot) = offsets.get_mut(bits) {
                *slot = total;
            }
            total = total.saturating_add(usize::from(counts.get(bits).copied().unwrap_or(0)));
        }

        let mut symbols = vec![0u16; total];
        for (sym, &len) in lengths.iter().enumerate() {
            if len == 0 {
                continue;
            }
            let bits = usize::from(len);
            let pos = offsets.get(bits).copied().unwrap_or(0);
            if let Some(slot) = symbols.get_mut(pos) {
                *slot = u16::try_from(sym).unwrap_or(0);
            }
            if let Some(off) = offsets.get_mut(bits) {
                *off = off.saturating_add(1);
            }
        }

        Ok(Self { counts, symbols })
    }

    fn decode(&self, reader: &mut BitReader<'_>) -> Result<u16, CliError> {
        let mut code: i32 = 0;
        let mut first: i32 = 0;
        let mut index: usize = 0;
        for bits in 1..=MAX_BITS {
            let bit = reader.read_bits(1)?;
            code |= i32::try_from(bit).unwrap_or(0);
            let count = i32::from(self.counts.get(bits).copied().unwrap_or(0));
            let diff = code.saturating_sub(first);
            if diff < count {
                let sym_idx = index.saturating_add(usize::try_from(diff).unwrap_or(0));
                return self.symbols.get(sym_idx).copied().ok_or_else(|| {
                    CliError::Apply("Huffman symbol lookup out of bounds".to_owned())
                });
            }
            index = index.saturating_add(usize::try_from(count).unwrap_or(0));
            first = first.saturating_add(count).saturating_mul(2);
            code = code.saturating_mul(2);
        }
        Err(CliError::Apply(
            "invalid Huffman code in DEFLATE stream".to_owned(),
        ))
    }
}

fn inflate_deflate(reader: &mut BitReader<'_>, max_output_len: usize) -> Result<Vec<u8>, CliError> {
    let mut out = Vec::new();
    loop {
        let bfinal = reader.read_bits(1)?;
        let btype = reader.read_bits(2)?;
        match btype {
            0 => {
                reader.align_to_byte();
                let len = reader.read_aligned_u16()?;
                let nlen = reader.read_aligned_u16()?;
                if len != !nlen {
                    return Err(CliError::Apply(
                        "corrupt stored DEFLATE block length".to_owned(),
                    ));
                }
                let count = usize::from(len);
                if out.len().saturating_add(count) > max_output_len {
                    return Err(CliError::Apply(format!(
                        "decompressed binary patch exceeds limit of {max_output_len} bytes"
                    )));
                }
                let slice = reader.read_aligned_slice(count)?;
                out.extend_from_slice(slice);
            }
            1 => {
                let (lit_tree, dist_tree) = build_fixed_trees()?;
                decode_huffman_block(reader, &lit_tree, &dist_tree, &mut out, max_output_len)?;
            }
            2 => {
                let (lit_tree, dist_tree) = read_dynamic_trees(reader)?;
                decode_huffman_block(reader, &lit_tree, &dist_tree, &mut out, max_output_len)?;
            }
            _ => {
                return Err(CliError::Apply(
                    "invalid DEFLATE block type in binary patch".to_owned(),
                ));
            }
        }
        if bfinal != 0 {
            break;
        }
    }
    Ok(out)
}

fn build_fixed_trees() -> Result<(HuffmanTree, HuffmanTree), CliError> {
    let mut lit_lengths = [0u8; 288];
    for (idx, slot) in lit_lengths.iter_mut().enumerate() {
        *slot = if idx <= 143 {
            8
        } else if idx <= 255 {
            9
        } else if idx <= 279 {
            7
        } else {
            8
        };
    }
    let dist_lengths = [5u8; 32];
    Ok((
        HuffmanTree::from_lengths(&lit_lengths)?,
        HuffmanTree::from_lengths(&dist_lengths)?,
    ))
}

fn read_dynamic_trees(reader: &mut BitReader<'_>) -> Result<(HuffmanTree, HuffmanTree), CliError> {
    const CODE_LEN_ORDER: [usize; 19] = [
        16, 17, 18, 0, 8, 7, 9, 6, 10, 5, 11, 4, 12, 3, 13, 2, 14, 1, 15,
    ];
    let hlit = usize::try_from(reader.read_bits(5)?)
        .unwrap_or(0)
        .saturating_add(257);
    let hdist = usize::try_from(reader.read_bits(5)?)
        .unwrap_or(0)
        .saturating_add(1);
    let hclen = usize::try_from(reader.read_bits(4)?)
        .unwrap_or(0)
        .saturating_add(4);
    if hlit > 286 || hdist > 30 {
        return Err(CliError::Apply(
            "invalid dynamic Huffman table sizes in DEFLATE stream".to_owned(),
        ));
    }

    let mut cl_lengths = [0u8; 19];
    for i in 0..hclen {
        let val = u8::try_from(reader.read_bits(3)?).unwrap_or(0);
        if let Some(&target) = CODE_LEN_ORDER.get(i)
            && let Some(slot) = cl_lengths.get_mut(target)
        {
            *slot = val;
        }
    }
    let cl_tree = HuffmanTree::from_lengths(&cl_lengths)?;

    let total = hlit.saturating_add(hdist);
    let mut lengths = Vec::with_capacity(total);
    while lengths.len() < total {
        let sym = cl_tree.decode(reader)?;
        match sym {
            0..=15 => {
                lengths.push(u8::try_from(sym).unwrap_or(0));
            }
            16 => {
                let prev = lengths.last().copied().ok_or_else(|| {
                    CliError::Apply("invalid repeat code at start of DEFLATE table".to_owned())
                })?;
                let repeat = usize::try_from(reader.read_bits(2)?)
                    .unwrap_or(0)
                    .saturating_add(3);
                lengths.extend(std::iter::repeat_n(prev, repeat));
            }
            17 => {
                let repeat = usize::try_from(reader.read_bits(3)?)
                    .unwrap_or(0)
                    .saturating_add(3);
                lengths.extend(std::iter::repeat_n(0, repeat));
            }
            18 => {
                let repeat = usize::try_from(reader.read_bits(7)?)
                    .unwrap_or(0)
                    .saturating_add(11);
                lengths.extend(std::iter::repeat_n(0, repeat));
            }
            _ => {
                return Err(CliError::Apply(
                    "invalid code-length symbol in DEFLATE stream".to_owned(),
                ));
            }
        }
    }
    if lengths.len() != total {
        return Err(CliError::Apply(
            "dynamic Huffman code lengths exceeded declared table size".to_owned(),
        ));
    }

    let lit_slice = lengths.get(..hlit).unwrap_or_default();
    let dist_slice = lengths.get(hlit..).unwrap_or_default();
    Ok((
        HuffmanTree::from_lengths(lit_slice)?,
        HuffmanTree::from_lengths(dist_slice)?,
    ))
}

fn decode_huffman_block(
    reader: &mut BitReader<'_>,
    lit_tree: &HuffmanTree,
    dist_tree: &HuffmanTree,
    out: &mut Vec<u8>,
    max_output_len: usize,
) -> Result<(), CliError> {
    const LEN_BASE: [usize; 29] = [
        3, 4, 5, 6, 7, 8, 9, 10, 11, 13, 15, 17, 19, 23, 27, 31, 35, 43, 51, 59, 67, 83, 99, 115,
        131, 163, 195, 227, 258,
    ];
    const LEN_EXTRA: [u8; 29] = [
        0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 2, 2, 2, 2, 3, 3, 3, 3, 4, 4, 4, 4, 5, 5, 5, 5, 0,
    ];
    const DIST_BASE: [usize; 30] = [
        1, 2, 3, 4, 5, 7, 9, 13, 17, 25, 33, 49, 65, 97, 129, 193, 257, 385, 513, 769, 1025, 1537,
        2049, 3073, 4097, 6145, 8193, 12289, 16385, 24577,
    ];
    const DIST_EXTRA: [u8; 30] = [
        0, 0, 0, 0, 1, 1, 2, 2, 3, 3, 4, 4, 5, 5, 6, 6, 7, 7, 8, 8, 9, 9, 10, 10, 11, 11, 12, 12,
        13, 13,
    ];

    loop {
        let sym = lit_tree.decode(reader)?;
        if sym < 256 {
            if out.len() >= max_output_len {
                return Err(CliError::Apply(format!(
                    "decompressed binary patch exceeds limit of {max_output_len} bytes"
                )));
            }
            out.push(u8::try_from(sym).unwrap_or(0));
        } else if sym == 256 {
            break;
        } else if sym <= 285 {
            let len_idx = usize::from(sym.saturating_sub(257));
            let base_len = LEN_BASE
                .get(len_idx)
                .copied()
                .ok_or_else(|| CliError::Apply("invalid DEFLATE length symbol".to_owned()))?;
            let extra_bits = LEN_EXTRA.get(len_idx).copied().unwrap_or(0);
            let extra = if extra_bits > 0 {
                usize::try_from(reader.read_bits(extra_bits)?).unwrap_or(0)
            } else {
                0
            };
            let match_len = base_len.saturating_add(extra);

            let dist_sym = dist_tree.decode(reader)?;
            let dist_idx = usize::from(dist_sym);
            let base_dist = DIST_BASE
                .get(dist_idx)
                .copied()
                .ok_or_else(|| CliError::Apply("invalid DEFLATE distance symbol".to_owned()))?;
            let dist_extra_bits = DIST_EXTRA.get(dist_idx).copied().unwrap_or(0);
            let dist_extra = if dist_extra_bits > 0 {
                usize::try_from(reader.read_bits(dist_extra_bits)?).unwrap_or(0)
            } else {
                0
            };
            let distance = base_dist.saturating_add(dist_extra);
            if distance == 0 || distance > out.len() {
                return Err(CliError::Apply(
                    "invalid DEFLATE back-reference distance".to_owned(),
                ));
            }
            if out.len().saturating_add(match_len) > max_output_len {
                return Err(CliError::Apply(format!(
                    "decompressed binary patch exceeds limit of {max_output_len} bytes"
                )));
            }
            for _ in 0..match_len {
                let src_idx = out.len().saturating_sub(distance);
                let byte = out.get(src_idx).copied().ok_or_else(|| {
                    CliError::Apply("DEFLATE back-reference out of bounds".to_owned())
                })?;
                out.push(byte);
            }
        } else {
            return Err(CliError::Apply(format!(
                "invalid DEFLATE literal/length symbol: {sym}"
            )));
        }
    }
    Ok(())
}
