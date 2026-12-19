//! `pqvcs/capsule/v1` kind 2: the offline proof container (task 1.54).
//!
//! Grammar from `docs/m4/approved-wire-table.md` (`capsule/v1 (kind 2
//! only)`) and design.md "Proof transport · kind 2":
//!
//! ```text
//! tag || U(2) || B(manifest) || K(SHA-384(manifest))
//!     || L( U(type) || B( L( B(item) ) ) )      exactly types 1..12, ascending
//! manifest = U(subject_kind) || D(domain) || D(repo) || ID(subject) || ID(result)
//!            || U(seq) || U(index) || L(ID(object)) || L(ID(statement))
//! ```
//!
//! This is framing only. The decoder checks the tag, the closed kind (any
//! kind other than 2 is `InvalidValue` at the kind's last byte), the manifest
//! grammar (subject kind 1 land or 2 artifact, one hash algorithm across
//! every `ID`, object and statement lists strictly sorted by encoded `ID`),
//! exactly twelve sections in order (unknown, duplicate or missing types are
//! `InvalidValue`), body framing with no leftover bytes, the land/artifact
//! rule for section 1 (one item for a land, none for an artifact), and the
//! bounds of rule W7. Section items stay opaque bytes: their grammar belongs
//! to the verifier tasks that consume them. The decoder reads a byte slice
//! and never touches the network or any store.
//!
//! The core has no hash function, so [`check_manifest_hash`] compares a
//! caller-computed SHA-384 of [`Capsule::manifest_bytes`] with the stored
//! `K`. A transport checksum is not a trust anchor.
//!
//! shortcut: the whole bundle is one in-memory slice capped at 256 MiB; the
//! streaming reader over a local spool (rule W7) is the storage task's job.

use crate::rec_codec::{put_b, put_n, put_u64, RecordError, RecordErrorKind};
use crate::wire::{Reader, WireError, WireErrorKind};

/// Exact tag including its NUL (17 bytes).
pub const TAG: &[u8] = b"pqvcs/capsule/v1\0";
/// Largest accepted bundle: 256 MiB (rule W7).
pub const MAX_CAPSULE_BYTES: usize = 268_435_456;
/// The only live capsule kind: ProvenanceReceipt.
pub const KIND_PROVENANCE_RECEIPT: u64 = 2;
/// Number of sections, types 1 through 12.
pub const SECTION_COUNT: usize = 12;

/// A native-hash `ID`: algorithm name and digest.
pub type Id = (Vec<u8>, Vec<u8>);

/// What the capsule proves.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SubjectKind {
    /// 1: a land; section 1 carries its receipt.
    Land,
    /// 2: an artifact; section 1 is empty.
    Artifact,
}

/// The decoded manifest.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Manifest {
    /// Subject kind.
    pub subject_kind: SubjectKind,
    /// Authority domain.
    pub domain: [u8; 16],
    /// Repository (land) or owner repository (artifact).
    pub repo: [u8; 16],
    /// Entry (land) or statement (artifact).
    pub subject: Id,
    /// Result tree (land) or artifact object (artifact).
    pub result: Id,
    /// Journal sequence.
    pub seq: u64,
    /// Repo log index.
    pub index: u64,
    /// Declared CAS objects, strictly sorted by encoded `ID`.
    pub objects: Vec<Id>,
    /// Declared statement payloads, strictly sorted by encoded `ID`.
    pub statements: Vec<Id>,
}

/// One section: its type and its opaque items.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Section<'a> {
    /// Section type, 1 to 12.
    pub kind: u64,
    /// Items in wire order.
    pub items: Vec<&'a [u8]>,
}

/// A decoded capsule borrowing from the input.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Capsule<'a> {
    /// Exact manifest bytes (the content of `B(manifest)`).
    pub manifest_bytes: &'a [u8],
    /// The decoded manifest.
    pub manifest: Manifest,
    /// The stored `K(SHA-384(manifest))`.
    pub manifest_hash: [u8; 48],
    /// Absolute offset of the first content byte of `manifestHash`.
    pub manifest_hash_at: usize,
    /// Sections 1 to 12 in order.
    pub sections: Vec<Section<'a>>,
}

impl<'a> Capsule<'a> {
    /// The section of `kind` (1 to 12).
    pub fn section(&self, kind: u64) -> Option<&Section<'a>> {
        self.sections.iter().find(|s| s.kind == kind)
    }
}

const STAGE_BINDING_TAG: &[u8] = b"pqvcs/capsule-stage-binding/v1\0";
const STAGE_BINDING_SECTIONS: [u64; 3] = [3, 4, 8];

/// Canonical preimage binding the manifest to the exact source-section bytes
/// consumed by the native-head, note/time and strict-head verification stages.
///
/// The capsule decoder guarantees sections 1 through 12; the error return is
/// for manually constructed values that violate that invariant.  This is not a
/// wire format: it is a domain-separated digest input shared by the sans-I/O
/// stage verifiers so evidence verified for one capsule cannot be paired with
/// another capsule's section 11.
#[doc(hidden)]
pub fn stage_binding_preimage(capsule: &Capsule<'_>) -> Result<Vec<u8>, RecordError> {
    let mut out = Vec::new();
    out.extend_from_slice(STAGE_BINDING_TAG);
    put_u64(&mut out, KIND_PROVENANCE_RECEIPT);
    put_b(&mut out, capsule.manifest_bytes)?;
    put_b(&mut out, &capsule.manifest_hash)?;
    for kind in STAGE_BINDING_SECTIONS {
        let section = capsule
            .section(kind)
            .ok_or(RecordError::new(RecordErrorKind::InvalidValue, 0))?;
        put_u64(&mut out, kind);
        put_n(&mut out, section.items.len())?;
        for item in &section.items {
            put_b(&mut out, item)?;
        }
    }
    Ok(out)
}

/// Reads one `ID` of the manifest, pinning the algorithm of the first.
fn manifest_id(
    r: &mut Reader<'_>,
    base: usize,
    alg: &mut Option<Vec<u8>>,
    field: &'static str,
) -> Result<Id, WireError> {
    let start = base.saturating_add(r.pos());
    let id = r.id(field)?;
    match alg {
        Some(first) if *first != id.0 => Err(Reader::err_at(
            WireErrorKind::InvalidValue,
            field,
            start.saturating_add(4),
        )),
        Some(_) => Ok(id),
        None => {
            *alg = Some(id.0.clone());
            Ok(id)
        }
    }
}

/// Reads a list of `ID`s that must be strictly ascending by encoded bytes.
fn manifest_id_list(
    r: &mut Reader<'_>,
    base: usize,
    alg: &mut Option<Vec<u8>>,
    field: &'static str,
) -> Result<Vec<Id>, WireError> {
    // The shortest ID: B("sha384") || B(48 bytes).
    let count = r.count(62, field)?;
    let mut out = Vec::with_capacity(count);
    let mut previous: Option<&[u8]> = None;
    for _ in 0..count {
        let start = r.pos();
        let id = manifest_id(r, base, alg, field)?;
        let encoded = r.slice_from(start);
        if previous.is_some_and(|p| p >= encoded) {
            return Err(Reader::err_at(
                WireErrorKind::InvalidValue,
                field,
                base.saturating_add(start).saturating_add(4),
            ));
        }
        previous = Some(encoded);
        out.push(id);
    }
    Ok(out)
}

#[doc(hidden)]
pub fn decode_manifest(bytes: &[u8], base: usize) -> Result<Manifest, WireError> {
    let mut r = Reader::nested(bytes, base);
    let subject_kind = match r.u("subjectKind")? {
        1 => SubjectKind::Land,
        2 => SubjectKind::Artifact,
        _ => return Err(r.bad(WireErrorKind::InvalidValue, "subjectKind")),
    };
    let domain = r.d("domain")?;
    let repo = r.d("repo")?;
    let mut alg = None;
    let subject = manifest_id(&mut r, base, &mut alg, "subject")?;
    let result = manifest_id(&mut r, base, &mut alg, "result")?;
    let seq = r.u("seq")?;
    let index = r.u("index")?;
    let objects = manifest_id_list(&mut r, base, &mut alg, "objects")?;
    let statements = manifest_id_list(&mut r, base, &mut alg, "statements")?;
    r.finish()?;
    Ok(Manifest {
        subject_kind,
        domain,
        repo,
        subject,
        result,
        seq,
        index,
        objects,
        statements,
    })
}

fn decode_section<'a>(
    r: &mut Reader<'a>,
    expected: u64,
    subject: SubjectKind,
) -> Result<Section<'a>, WireError> {
    let kind = r.u("sectionType")?;
    if kind != expected {
        return Err(r.bad(WireErrorKind::InvalidValue, "sectionType"));
    }
    let body = r.b("sectionBody")?;
    let mut inner = Reader::nested(body, r.last_content());
    // The shortest item is an empty `B`: four bytes.
    let count = inner.count(4, "items")?;
    let count_at = r.last_content();
    let mut items = Vec::with_capacity(count);
    for _ in 0..count {
        items.push(inner.b("item")?);
    }
    inner.finish()?;
    if kind == 1 {
        let wanted = match subject {
            SubjectKind::Land => 1,
            SubjectKind::Artifact => 0,
        };
        if items.len() != wanted {
            return Err(Reader::err_at(
                WireErrorKind::InvalidValue,
                "items",
                count_at,
            ));
        }
    }
    Ok(Section { kind, items })
}

/// Decodes one kind-2 capsule. Offsets are absolute in `bytes`.
pub fn decode(bytes: &[u8]) -> Result<Capsule<'_>, WireError> {
    if bytes.len() > MAX_CAPSULE_BYTES {
        return Err(Reader::err_at(WireErrorKind::Malformed, "capsule", 0));
    }
    let mut r = Reader::new(bytes);
    r.tag(TAG)?;
    if r.u("kind")? != KIND_PROVENANCE_RECEIPT {
        return Err(r.bad(WireErrorKind::InvalidValue, "kind"));
    }
    let manifest_bytes = r.b("manifest")?;
    let manifest = decode_manifest(manifest_bytes, r.last_content())?;
    let manifest_hash = r.k("manifestHash")?;
    let manifest_hash_at = r.last_content();
    // The shortest section: U(type) || B(L()) = 8 + 4 + 4 bytes.
    let count_at_start = r.pos();
    let count = r.count(16, "sections")?;
    if count != SECTION_COUNT {
        return Err(Reader::err_at(
            WireErrorKind::InvalidValue,
            "sections",
            count_at_start,
        ));
    }
    let mut sections = Vec::with_capacity(count);
    for expected in 1..=12u64 {
        sections.push(decode_section(&mut r, expected, manifest.subject_kind)?);
    }
    r.finish()?;
    Ok(Capsule {
        manifest_bytes,
        manifest,
        manifest_hash,
        manifest_hash_at,
        sections,
    })
}

/// Refuses a capsule whose stored manifest hash differs from `computed`, the
/// caller's SHA-384 of [`Capsule::manifest_bytes`] (`ScopeMismatch` at the
/// first content byte of `manifestHash`).
pub fn check_manifest_hash(capsule: &Capsule<'_>, computed: &[u8; 48]) -> Result<(), WireError> {
    if &capsule.manifest_hash == computed {
        Ok(())
    } else {
        Err(Reader::err_at(
            WireErrorKind::ScopeMismatch,
            "manifestHash",
            capsule.manifest_hash_at,
        ))
    }
}

#[cfg(test)]
mod tests {
    // Feature: m4-server-core, Property AT-13/AT-C11: capsule/v1 kind 2 framing
    use super::*;
    use crate::wire::testenc as e;

    fn id(alg: &[u8], fill: u8) -> Vec<u8> {
        let mut out = e::b(alg);
        out.extend(e::b(&vec![fill; if alg == b"sha384" { 48 } else { 64 }]));
        out
    }

    fn manifest(kind: u64, objects: &[Vec<u8>], statements: &[Vec<u8>]) -> Vec<u8> {
        let mut m = e::u(kind);
        m.extend(e::d(0xd0));
        m.extend(e::d(0xa0));
        m.extend(id(b"sha384", 0x10));
        m.extend(id(b"sha384", 0x11));
        m.extend(e::u(41));
        m.extend(e::u(6));
        m.extend(e::list(objects));
        m.extend(e::list(statements));
        m
    }

    fn section(kind: u64, items: &[&[u8]]) -> Vec<u8> {
        let items: Vec<Vec<u8>> = items.iter().map(|i| e::b(i)).collect();
        let mut out = e::u(kind);
        out.extend(e::b(&e::list(&items)));
        out
    }

    fn capsule_with(kind: u64, manifest: &[u8], sections: &[Vec<u8>]) -> Vec<u8> {
        let mut out = TAG.to_vec();
        out.extend(e::u(kind));
        out.extend(e::b(manifest));
        out.extend(e::k(0x77));
        out.extend(e::list(sections));
        out
    }

    fn sections(land_items: &[&[u8]]) -> Vec<Vec<u8>> {
        (1..=12u64)
            .map(|t| {
                if t == 1 {
                    section(1, land_items)
                } else {
                    section(t, &[b"x", b"yy"])
                }
            })
            .collect()
    }

    fn good() -> Vec<u8> {
        capsule_with(
            2,
            &manifest(
                1,
                &[id(b"sha384", 1), id(b"sha384", 2)],
                &[id(b"sha384", 3)],
            ),
            &sections(&[b"receipt"]),
        )
    }

    fn err(bytes: &[u8]) -> (WireErrorKind, usize) {
        let e = decode(bytes).expect_err("must refuse");
        (e.kind, e.offset)
    }

    const INV: WireErrorKind = WireErrorKind::InvalidValue;

    #[test]
    fn positive_decodes_manifest_and_twelve_sections() {
        let bytes = good();
        let c = decode(&bytes).expect("valid");
        assert_eq!(c.manifest.subject_kind, SubjectKind::Land);
        assert_eq!((c.manifest.seq, c.manifest.index), (41, 6));
        assert_eq!(c.manifest.objects.len(), 2);
        assert_eq!(c.manifest.statements.len(), 1);
        assert_eq!(c.sections.len(), 12);
        assert_eq!(c.section(1).expect("s1").items, vec![&b"receipt"[..]]);
        assert_eq!(c.section(12).expect("s12").items.len(), 2);
        assert_eq!(check_manifest_hash(&c, &[0x77; 48]), Ok(()));
        let bad = check_manifest_hash(&c, &[0x78; 48]).expect_err("differs");
        assert_eq!(bad.kind, WireErrorKind::ScopeMismatch);
        assert_eq!(bad.offset, c.manifest_hash_at);
    }

    #[test]
    fn artifact_capsule_has_an_empty_section_one() {
        let m = manifest(2, &[], &[]);
        assert!(decode(&capsule_with(2, &m, &sections(&[]))).is_ok());
        // One item in section 1 for an artifact is refused at the list count.
        let bytes = capsule_with(2, &m, &sections(&[b"receipt"]));
        assert_eq!(err(&bytes).0, INV);
        // A land with no receipt is refused too.
        let m = manifest(1, &[], &[]);
        assert_eq!(err(&capsule_with(2, &m, &sections(&[]))).0, INV);
    }

    #[test]
    fn kind_other_than_two_is_invalid_at_its_last_byte() {
        let m = manifest(1, &[], &[]);
        for kind in [0u64, 1, 3] {
            assert_eq!(err(&capsule_with(kind, &m, &sections(&[b"r"]))), (INV, 24));
        }
    }

    #[test]
    fn manifest_negatives() {
        let ok_sections = sections(&[b"r"]);
        let at = |m: &[u8]| err(&capsule_with(2, m, &ok_sections));
        // subject kind 3: last byte of the U, absolute 25 + 4 + 7.
        assert_eq!(at(&manifest(3, &[], &[])), (INV, 36));
        // Unsorted objects: second ID's algorithm content.
        let m = manifest(1, &[id(b"sha384", 2), id(b"sha384", 1)], &[]);
        // Manifest content starts at 29; the second object starts at 283.
        assert_eq!(at(&m), (INV, 283 + 4));
        // Duplicate object.
        let m = manifest(1, &[id(b"sha384", 1), id(b"sha384", 1)], &[]);
        assert_eq!(at(&m).0, INV);
        // Mixed algorithm.
        let m = manifest(1, &[id(b"sha512", 1)], &[]);
        assert_eq!(at(&m).0, INV);
        // A list count larger than the remaining bytes.
        let mut m = manifest(1, &[], &[]);
        let n = m.len();
        m[n - 8..n - 4].copy_from_slice(&u32::MAX.to_be_bytes());
        assert_eq!(at(&m).0, WireErrorKind::Malformed);
        // Trailing byte inside the manifest.
        let mut m = manifest(1, &[], &[]);
        m.push(0);
        assert_eq!(at(&m).0, WireErrorKind::TrailingBytes);
    }

    #[test]
    fn section_framing_negatives() {
        let m = manifest(1, &[], &[]);
        let base = sections(&[b"r"]);
        let build = |s: Vec<Vec<u8>>| capsule_with(2, &m, &s);
        // Missing section 12.
        assert_eq!(err(&build(base[..11].to_vec())).0, INV);
        // Thirteen sections.
        let mut s = base.clone();
        s.push(section(13, &[]));
        assert_eq!(err(&build(s)).0, INV);
        // Duplicate type (two 4s), unknown type 0, out-of-order, type 13.
        for (slot, kind) in [(4usize, 4u64), (4, 0), (4, 13), (2, 5)] {
            let mut s = base.clone();
            if let Some(x) = s.get_mut(slot) {
                *x = section(kind, &[b"x"]);
            }
            assert_eq!(err(&build(s)).0, INV, "slot {slot} kind {kind}");
        }
        // An unused trailing element inside a section body.
        let mut s = base.clone();
        let mut body = e::list(&[e::b(b"x")]);
        body.push(9);
        let mut sec = e::u(2);
        sec.extend(e::b(&body));
        if let Some(x) = s.get_mut(1) {
            *x = sec;
        }
        assert_eq!(err(&build(s)).0, WireErrorKind::TrailingBytes);
        // An item that overruns its section body.
        let mut s = base.clone();
        let mut body = e::u(0)[..4].to_vec();
        body.clear();
        body.extend(1u32.to_be_bytes());
        body.extend(100u32.to_be_bytes());
        let mut sec = e::u(2);
        sec.extend(e::b(&body));
        if let Some(x) = s.get_mut(1) {
            *x = sec;
        }
        assert_eq!(err(&build(s)).0, WireErrorKind::Malformed);
    }

    #[test]
    fn tag_truncation_trailing_and_size_cap() {
        let bytes = good();
        for len in 0..bytes.len() {
            let e = decode(&bytes[..len]).expect_err("short");
            assert!(
                matches!(
                    e.kind,
                    WireErrorKind::Truncated
                        | WireErrorKind::Malformed
                        | WireErrorKind::UnknownRecord
                        | WireErrorKind::InvalidValue
                ),
                "len {len}: {e}"
            );
        }
        let mut extra = bytes.clone();
        extra.push(0);
        assert_eq!(err(&extra), (WireErrorKind::TrailingBytes, bytes.len()));
        let mut other = bytes.clone();
        other[16] = 1;
        assert_eq!(err(&other), (WireErrorKind::UnknownRecord, 0));
    }

    #[test]
    fn mutated_section_type_names_the_type_byte() {
        let bytes = good();
        let c = decode(&bytes).expect("valid");
        assert_eq!(c.sections.len(), SECTION_COUNT);
        // Section 1 starts after tag, kind, manifest B, K and the list count.
        let first = 17 + 8 + 4 + c.manifest_bytes.len() + 52 + 4;
        let mut bad = bytes.clone();
        bad[first + 7] = 9;
        assert_eq!(err(&bad), (INV, first + 7));
    }
}
