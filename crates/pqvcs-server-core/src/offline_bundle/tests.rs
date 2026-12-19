use super::*;
use crate::capsule;
use crate::config::Profile;
use crate::storage::FenceToken;
use crate::wire::testenc as e;

fn id(alg: &[u8], fill: u8) -> Vec<u8> {
    let mut out = e::b(alg);
    out.extend(e::b(&vec![fill; if alg == b"sha384" { 48 } else { 64 }]));
    out
}

fn manifest(subject_kind: u64) -> Vec<u8> {
    let mut out = e::u(subject_kind);
    out.extend(e::d(0xd0));
    out.extend(e::d(0xa0));
    out.extend(id(b"sha384", 0x10));
    out.extend(id(b"sha384", 0x11));
    out.extend(e::u(41));
    out.extend(e::u(6));
    out.extend(e::list(&[id(b"sha384", 1), id(b"sha384", 2)]));
    out.extend(e::list(&[id(b"sha384", 3)]));
    out
}

fn section_input<'a>(kind: u64, items: Vec<&'a [u8]>) -> OfflineBundleSectionInput<'a> {
    OfflineBundleSectionInput { kind, items }
}

fn input_for<'a>(
    manifest_bytes: &'a [u8],
    artifact: bool,
    strict_items: Vec<&'a [u8]>,
    profile: Profile,
) -> OfflineBundleInput<'a> {
    let mut sections = Vec::new();
    for kind in 1..=12u64 {
        let items = match kind {
            1 if artifact => Vec::new(),
            1 => vec![&b"receipt"[..]],
            6 => vec![&b"preimage-a"[..], &b"preimage-b"[..]],
            11 => strict_items.clone(),
            12 => vec![&b"raw-ref"[..]],
            _ => Vec::new(),
        };
        sections.push(section_input(kind, items));
    }
    OfflineBundleInput {
        manifest_bytes,
        sections,
        profile,
    }
}

fn encoded(input: &OfflineBundleInput<'_>) -> Vec<u8> {
    #[derive(Debug)]
    struct VecSink(Vec<u8>);
    impl OfflineBundleChunkSink for VecSink {
        fn write_chunk(&mut self, bytes: &[u8]) -> Result<(), StorageFailure> {
            self.0.extend_from_slice(bytes);
            Ok(())
        }
    }
    let mut sink = VecSink(Vec::new());
    stream_encode_capsule(&mut sink, input, &OfflineBundleBudget::default()).expect("encode");
    sink.0
}

fn wire_err(result: Result<OfflineCapsuleIndex, OfflineBundleError>) -> WireError {
    match result.expect_err("must refuse") {
        OfflineBundleError::Wire(error) => error,
        other => panic!("unexpected error: {other:?}"),
    }
}

#[derive(Debug, Default)]
struct MemorySpool {
    staged: Vec<u8>,
    published: Option<Vec<u8>>,
    preexisting: Option<Vec<u8>>,
    events: Vec<&'static str>,
    fail_write_call: Option<usize>,
    write_calls: usize,
    corrupt_after_sync: bool,
    discarded: bool,
    max_read_chunk: Option<usize>,
    target_path: Option<crate::storage::StoragePath>,
    temporary_path: Option<crate::storage::StoragePath>,
}

impl MemorySpool {
    fn read_slice(
        bytes: &[u8],
        offset: u64,
        buf: &mut [u8],
        max_read_chunk: Option<usize>,
    ) -> Result<usize, StorageFailure> {
        let offset = usize::try_from(offset).map_err(|_| StorageFailure::OutOfRange)?;
        if offset >= bytes.len() {
            return Err(StorageFailure::OutOfRange);
        }
        let mut count = bytes.len().saturating_sub(offset).min(buf.len());
        if let Some(limit) = max_read_chunk {
            count = count.min(limit);
        }
        let end = offset
            .checked_add(count)
            .ok_or(StorageFailure::BoundsExceeded)?;
        let Some(src) = bytes.get(offset..end) else {
            return Err(StorageFailure::OutOfRange);
        };
        let Some(dst) = buf.get_mut(..count) else {
            return Err(StorageFailure::Corrupted);
        };
        dst.copy_from_slice(src);
        Ok(count)
    }
}

impl OfflineBundleChunkSink for MemorySpool {
    fn write_chunk(&mut self, bytes: &[u8]) -> Result<(), StorageFailure> {
        self.write_calls = self.write_calls.saturating_add(1);
        if self.fail_write_call == Some(self.write_calls) {
            return Err(StorageFailure::Busy);
        }
        if self.events.is_empty() {
            self.events.push("write");
        }
        self.staged.extend_from_slice(bytes);
        Ok(())
    }
}

impl OfflineBundleExportSpool for MemorySpool {
    fn sync_data(&mut self) -> Result<(), StorageFailure> {
        self.events.push("sync-data");
        if self.corrupt_after_sync {
            if let Some(byte) = self.staged.last_mut() {
                *byte = byte.wrapping_add(1);
            }
        }
        Ok(())
    }

    fn staged_len(&mut self) -> Result<u64, StorageFailure> {
        u64::try_from(self.staged.len()).map_err(|_| StorageFailure::BoundsExceeded)
    }

    fn read_staged_at(&mut self, offset: u64, buf: &mut [u8]) -> Result<usize, StorageFailure> {
        Self::read_slice(&self.staged, offset, buf, self.max_read_chunk)
    }

    fn publish_no_replace(&mut self) -> Result<PublishReceipt, StorageFailure> {
        if self.preexisting.is_some() || self.published.is_some() {
            return Err(StorageFailure::AlreadyExists);
        }
        self.events.push("publish");
        self.published = Some(self.staged.clone());
        Ok(PublishReceipt {
            generation: 7,
            fence: FenceToken::new(19),
        })
    }

    fn sync_parent(&mut self) -> Result<(), StorageFailure> {
        self.events.push("sync-parent");
        Ok(())
    }

    fn read_published_at(&mut self, offset: u64, buf: &mut [u8]) -> Result<usize, StorageFailure> {
        let bytes = self.published.as_ref().ok_or(StorageFailure::NotFound)?;
        Self::read_slice(bytes, offset, buf, self.max_read_chunk)
    }

    fn discard_staged(&mut self) -> Result<(), StorageFailure> {
        self.discarded = true;
        self.staged.clear();
        Ok(())
    }
}

impl LocalProofArtifactSpool for MemorySpool {
    fn target_path(&self) -> &crate::storage::StoragePath {
        self.target_path.as_ref().expect("local target path")
    }

    fn temporary_path(&self) -> &crate::storage::StoragePath {
        self.temporary_path.as_ref().expect("local temporary path")
    }
}

#[test]
fn export_positive_publishes_only_after_sync_and_independent_reread() {
    let manifest = manifest(1);
    let input = input_for(&manifest, false, Vec::new(), Profile::Default);
    let mut spool = MemorySpool::default();
    let receipt = export_offline_bundle(&mut spool, &input, &OfflineBundleBudget::default())
        .expect("export succeeds");
    assert_eq!(receipt.publication.generation, 7);
    assert_eq!(receipt.publication.fence, FenceToken::new(19));
    assert_eq!(
        receipt.byte_len,
        u64::try_from(spool.published.as_ref().expect("published").len()).expect("len")
    );
    assert_eq!(spool.events.first(), Some(&"write"));
    assert!(
        spool.events.iter().position(|event| *event == "sync-data")
            < spool.events.iter().position(|event| *event == "publish")
    );
    assert!(
        spool.events.iter().position(|event| *event == "publish")
            < spool
                .events
                .iter()
                .position(|event| *event == "sync-parent")
    );
    assert!(!spool.discarded);

    let published = spool.published.as_ref().expect("published bytes");
    let capsule = capsule::decode(published).expect("in-memory framing agrees");
    capsule::check_manifest_hash(&capsule, &receipt.manifest_hash).expect("manifest hash");
    let mut readable = SliceBundleBytes::new(published);
    let index = read_offline_capsule(
        &mut readable,
        Profile::Default,
        &OfflineBundleBudget::default(),
    )
    .expect("independent read");
    assert_eq!(index.bundle_digest, receipt.bundle_digest);
    assert_eq!(index.manifest.objects.len(), 2);
    assert_eq!(index.section(6).expect("section 6").items.len(), 2);
}

#[test]
fn change_proof_wrapper_binds_capsule_and_receipts_through_publish() {
    let envelope = crate::change_proof::tests::positive_bytes();
    let mut spool = MemorySpool::default();
    let durable = crate::change_proof::tests::positive_durable_acceptance();
    let receipt = export_change_proof_bundle(&mut spool, &envelope, Profile::Strict, &durable)
        .expect("canonical PCC wrapper exports");
    assert_eq!(receipt.envelope_digest, sha384(&envelope));
    assert_eq!(receipt.byte_len, envelope.len() as u64);
    assert!(
        spool.events.iter().position(|event| *event == "sync-data")
            < spool.events.iter().position(|event| *event == "publish")
    );
    assert!(
        spool.events.iter().position(|event| *event == "publish")
            < spool
                .events
                .iter()
                .position(|event| *event == "sync-parent")
    );

    let published = spool.published.as_ref().expect("published proof");
    let mut source = SliceBundleBytes::new(published);
    let index = read_change_proof_bundle(&mut source, &OfflineBundleBudget::default())
        .expect("fresh offline read reconstructs wrapper");
    assert_eq!(index.envelope_digest, receipt.envelope_digest);
    assert_eq!(index.capsule.bundle_digest, receipt.capsule_digest);
    assert_eq!(index.capsule.manifest_hash, receipt.manifest_hash);
}

#[test]
fn local_proof_artifact_identity_and_paths_are_deterministic() {
    let envelope = crate::change_proof::tests::positive_bytes();
    let first = prepare_local_proof_artifact(&envelope, 7).expect("valid local artifact");
    let second = prepare_local_proof_artifact(&envelope, 7).expect("same artifact");
    assert_eq!(first, second);
    assert_eq!(first.proof_id, first.proof_digest);
    assert_eq!(first.proof_id, sha384(&envelope));
    assert!(first.target_path().as_bytes().starts_with(b".sor/proofs/"));
    assert!(first.target_path().as_bytes().ends_with(b".ocp"));
    assert!(first
        .temporary_path()
        .as_bytes()
        .starts_with(b".sor/proofs/."));
    assert!(first.temporary_path().as_bytes().ends_with(b".7.tmp"));
    assert_ne!(first.target_path(), first.temporary_path());
}

#[test]
fn local_proof_artifact_refuses_before_any_path_or_spool_side_effect() {
    let error =
        prepare_local_proof_artifact(b"not-a-proof", 0).expect_err("malformed proof must refuse");
    assert!(matches!(error, OfflineBundleError::InvalidInput(_)));
}

#[test]
fn local_proof_artifact_emission_binds_path_digests_and_durable_receipt() {
    let envelope = crate::change_proof::tests::positive_bytes();
    let durable = crate::change_proof::tests::positive_durable_acceptance();
    let expected = prepare_local_proof_artifact(&envelope, 19).expect("artifact paths");
    let mut spool = MemorySpool {
        target_path: Some(expected.target_path().clone()),
        temporary_path: Some(expected.temporary_path().clone()),
        ..MemorySpool::default()
    };
    let emitted = emit_local_proof_artifact(&mut spool, &envelope, 19, &durable)
        .expect("accepted proof publishes");
    assert_eq!(emitted.artifact, expected);
    assert_eq!(
        emitted.export.envelope_digest,
        emitted.artifact.proof_digest
    );
    assert_eq!(
        emitted.export.capsule_digest,
        emitted.artifact.capsule_digest
    );
    assert!(!spool.discarded);
    assert!(spool.published.is_some());
}

#[test]
fn local_proof_artifact_emission_cleans_staged_bytes_on_refusal() {
    let envelope = crate::change_proof::tests::positive_bytes();
    let durable = crate::change_proof::tests::positive_durable_acceptance();
    let expected = prepare_local_proof_artifact(&envelope, 3).expect("artifact paths");
    let mut spool = MemorySpool {
        target_path: Some(expected.target_path().clone()),
        temporary_path: Some(expected.temporary_path().clone()),
        ..MemorySpool::default()
    };
    let error = emit_local_proof_artifact(&mut spool, b"bad proof", 3, &durable)
        .expect_err("malformed proof is refused");
    assert!(matches!(error, OfflineBundleError::InvalidInput(_)));
    assert!(spool.discarded);
    assert!(spool.staged.is_empty());
    assert!(spool.published.is_none());
}

#[test]
fn local_proof_artifact_emission_rejects_mismatched_spool_paths_and_cleans() {
    let envelope = crate::change_proof::tests::positive_bytes();
    let durable = crate::change_proof::tests::positive_durable_acceptance();
    let wrong_target =
        crate::storage::StoragePath::parse(b".sor/proofs/wrong.ocp").expect("valid wrong target");
    let wrong_temporary = crate::storage::StoragePath::parse(b".sor/proofs/.wrong.tmp")
        .expect("valid wrong temporary");
    let mut spool = MemorySpool {
        target_path: Some(wrong_target),
        temporary_path: Some(wrong_temporary),
        ..MemorySpool::default()
    };
    let error = emit_local_proof_artifact(&mut spool, &envelope, 3, &durable)
        .expect_err("the caller's path cannot override default placement");
    assert!(matches!(error, OfflineBundleError::InvalidInput(_)));
    assert!(spool.discarded);
    assert!(spool.staged.is_empty());
    assert!(spool.published.is_none());
}

#[test]
fn change_proof_wrapper_refuses_bad_inputs_before_writing() {
    let mut spool = MemorySpool::default();
    let durable = crate::change_proof::tests::positive_durable_acceptance();
    let error = export_change_proof_bundle(&mut spool, b"not-a-proof", Profile::Strict, &durable)
        .expect_err("malformed envelope is refused");
    assert!(matches!(error, OfflineBundleError::InvalidInput(_)));
    assert!(spool.events.is_empty());
    assert!(spool.staged.is_empty());

    let envelope = crate::change_proof::tests::positive_bytes();
    let error = export_change_proof_bundle(&mut spool, &envelope, Profile::Default, &durable)
        .expect_err("M5 envelope cannot be downgraded from strict profile");
    assert!(matches!(error, OfflineBundleError::InvalidInput(_)));
    assert!(spool.events.is_empty());

    let mut wrong_durable = durable.clone();
    wrong_durable.facts.operation_position += 1;
    let error = export_change_proof_bundle(&mut spool, &envelope, Profile::Strict, &wrong_durable)
        .expect_err("receipt facts from another operation cannot be paired");
    assert!(matches!(error, OfflineBundleError::InvalidInput(_)));
    assert!(spool.events.is_empty());
}

#[test]
fn change_proof_reader_rejects_malformed_truncated_trailing_and_oversized_inputs() {
    let good = crate::change_proof::tests::positive_bytes();
    let budget = OfflineBundleBudget::default();

    let mut malformed = good.clone();
    malformed[0] ^= 1;
    let mut source = SliceBundleBytes::new(&malformed);
    assert!(matches!(
        read_change_proof_bundle(&mut source, &budget),
        Err(OfflineBundleError::Proof(refusal))
            if refusal.code == crate::change_proof::RefusalCode::PccSchemaUnsupported
    ));

    let truncated = good.get(..good.len().saturating_sub(1)).expect("prefix");
    let mut source = SliceBundleBytes::new(truncated);
    assert!(matches!(
        read_change_proof_bundle(&mut source, &budget),
        Err(OfflineBundleError::Proof(refusal))
            if refusal.code == crate::change_proof::RefusalCode::PccTruncated
    ));

    let mut trailing = good.clone();
    trailing.push(0);
    let mut source = SliceBundleBytes::new(&trailing);
    assert!(matches!(
        read_change_proof_bundle(&mut source, &budget),
        Err(OfflineBundleError::Proof(refusal))
            if refusal.code == crate::change_proof::RefusalCode::PccTrailingBytes
    ));

    let small_budget = OfflineBundleBudget {
        max_bytes: good.len().saturating_sub(1),
        ..budget
    };
    let mut source = SliceBundleBytes::new(&good);
    assert!(matches!(
        read_change_proof_bundle(&mut source, &small_budget),
        Err(OfflineBundleError::ResourceLimit {
            resource: "change-proof bytes",
            ..
        })
    ));

    let small_work_budget = OfflineBundleBudget {
        max_items: 1,
        ..budget
    };
    let mut source = SliceBundleBytes::new(&good);
    assert!(matches!(
        read_change_proof_bundle(&mut source, &small_work_budget),
        Err(OfflineBundleError::Proof(refusal))
            if refusal.code == crate::change_proof::RefusalCode::PccResourceLimit
    ));
}

#[test]
fn change_proof_reader_checks_the_local_source_length_boundary() {
    #[derive(Debug)]
    struct LyingLength<'a> {
        bytes: &'a [u8],
        reported_len: u64,
    }

    impl OfflineBundleBytes for LyingLength<'_> {
        fn byte_len(&mut self) -> Result<u64, StorageFailure> {
            Ok(self.reported_len)
        }

        fn read_at(&mut self, offset: u64, buf: &mut [u8]) -> Result<usize, StorageFailure> {
            let mut source = SliceBundleBytes::new(self.bytes);
            source.read_at(offset, buf)
        }
    }

    let mut bytes = crate::change_proof::tests::positive_bytes();
    let reported_len = u64::try_from(bytes.len()).expect("length");
    bytes.push(0);
    let mut source = LyingLength {
        bytes: &bytes,
        reported_len,
    };
    assert!(matches!(
        read_change_proof_bundle(&mut source, &OfflineBundleBudget::default()),
        Err(OfflineBundleError::Proof(refusal))
            if refusal.code == crate::change_proof::RefusalCode::PccTrailingBytes
    ));
}

fn proof_field_mut(
    envelope: &mut crate::change_proof::ProofEnvelope,
    kind: crate::change_proof::RecordKind,
    id: u64,
) -> &mut crate::change_proof::PccValue {
    &mut envelope
        .records
        .iter_mut()
        .find(|record| record.kind == kind)
        .expect("record")
        .fields
        .iter_mut()
        .find(|field| field.id == id)
        .expect("field")
        .value
}

// Recompute only the outer transport projection. Inner mutations must survive
// the outer checksum so each test actually reaches the capsule reader.
fn reader_fixture_bytes(mut envelope: crate::change_proof::ProofEnvelope) -> Vec<u8> {
    use crate::change_proof::{decode, encode, PccValue, RecordKind};
    let provisional = encode(&envelope).expect("encode");
    let digest = decode(&provisional).expect("decode").transport_digest;
    *proof_field_mut(&mut envelope, RecordKind::Result, 6) = PccValue::Bytes(digest.to_vec());
    encode(&envelope).expect("encode")
}

#[test]
fn change_proof_reader_checks_inner_capsule_mutation_corpus() {
    use crate::change_proof::{decode, PccValue, RecordKind};
    let envelope = decode(&crate::change_proof::tests::positive_bytes()).expect("fixture");
    let capsule = envelope.record(RecordKind::Capsule).expect("capsule");
    let good = capsule.bytes(4).expect("bytes");
    let manifest_len = capsule.bytes(2).expect("manifest").len();
    let first_section = TAG.len() + 8 + 4 + manifest_len + 4 + 48 + 4;
    let mut cases = Vec::new();
    let mut wrong_tag = good.to_vec();
    wrong_tag[0] ^= 1;
    cases.push((wrong_tag, WireErrorKind::UnknownRecord, "tag"));
    let mut wrong_order = good.to_vec();
    wrong_order[first_section..first_section + 8].copy_from_slice(&2u64.to_be_bytes());
    cases.push((wrong_order, WireErrorKind::InvalidValue, "sectionType"));
    let mut bad_manifest_hash = good.to_vec();
    bad_manifest_hash[first_section - 5] ^= 1;
    cases.push((
        bad_manifest_hash,
        WireErrorKind::ScopeMismatch,
        "manifestHash",
    ));
    let mut truncated = good.to_vec();
    truncated.pop();
    cases.push((truncated, WireErrorKind::Malformed, "sectionBody"));
    let mut trailing = good.to_vec();
    trailing.push(0);
    cases.push((trailing, WireErrorKind::TrailingBytes, "trailing"));
    let mut oversized_body = good.to_vec();
    oversized_body[first_section + 8..first_section + 12].copy_from_slice(&u32::MAX.to_be_bytes());
    cases.push((oversized_body, WireErrorKind::Malformed, "sectionBody"));
    let mut oversized_items = good.to_vec();
    oversized_items[first_section + 12..first_section + 16]
        .copy_from_slice(&u32::MAX.to_be_bytes());
    // The item count is rejected before allocating its index.
    cases.push((oversized_items, WireErrorKind::Malformed, "items"));

    for (capsule_bytes, kind, field) in cases {
        let mut mutant = envelope.clone();
        *proof_field_mut(&mut mutant, RecordKind::Capsule, 4) = PccValue::Bytes(capsule_bytes);
        let bytes = reader_fixture_bytes(mutant);
        let mut source = SliceBundleBytes::new(&bytes);
        let error = read_change_proof_bundle(&mut source, &OfflineBundleBudget::default())
            .expect_err(field);
        assert!(
            matches!(error, OfflineBundleError::Wire(error)
            if error.kind == kind && error.field == field),
            "{field}: {error:?}"
        );
    }
}

#[test]
fn change_proof_reader_binds_each_exact_digest_and_manifest_projection() {
    use crate::change_proof::{decode, PccValue, RecordKind, RefusalCode};
    let envelope = decode(&crate::change_proof::tests::positive_bytes()).expect("fixture");
    for (kind, id, field) in [
        (RecordKind::Capsule, 2, "capsule.manifestBytes"),
        (RecordKind::Capsule, 3, "capsule.manifestHash"),
        (RecordKind::Capsule, 5, "capsule.capsuleDigest"),
        (RecordKind::Capsule, 6, "capsule.requestedProfile"),
        (RecordKind::Result, 14, "result.digests.capsuleDigest"),
    ] {
        let mut mutant = envelope.clone();
        let PccValue::Bytes(value) = proof_field_mut(&mut mutant, kind, id) else {
            panic!("byte field");
        };
        value[0] ^= 1;
        let bytes = reader_fixture_bytes(mutant);
        let mut source = SliceBundleBytes::new(&bytes);
        let error = read_change_proof_bundle(&mut source, &OfflineBundleBudget::default())
            .expect_err(field);
        assert!(matches!(error, OfflineBundleError::Proof(refusal)
            if refusal.code == RefusalCode::PccCapsuleMismatch && refusal.field == field));
    }
    let mut bytes = crate::change_proof::tests::positive_bytes();
    let last = bytes.len() - 1;
    bytes[last] ^= 1;
    let mut source = SliceBundleBytes::new(&bytes);
    assert!(matches!(
        read_change_proof_bundle(&mut source, &OfflineBundleBudget::default()),
        Err(OfflineBundleError::Proof(refusal))
            if refusal.code == RefusalCode::PccDigestMismatch
                && refusal.field == "header.transportDigest"
    ));
}

#[test]
fn streaming_read_reports_item_locations_without_retaining_payloads() {
    let manifest = manifest(1);
    let input = input_for(&manifest, false, Vec::new(), Profile::Default);
    let bytes = encoded(&input);
    let mut readable = SliceBundleBytes::new(&bytes);
    let index = read_offline_capsule(
        &mut readable,
        Profile::Default,
        &OfflineBundleBudget::default(),
    )
    .expect("valid");
    let first = index
        .section(6)
        .and_then(|section| section.items.first())
        .copied()
        .expect("first preimage item");
    let start = usize::try_from(first.offset).expect("offset");
    let end = start
        .checked_add(usize::try_from(first.len).expect("len"))
        .expect("end");
    assert_eq!(bytes.get(start..end), Some(&b"preimage-a"[..]));
    assert_eq!(first.section, 6);
    assert_eq!(first.index, 0);
}

#[test]
fn strict_section_is_empty_only_for_default_profile() {
    let manifest = manifest(1);
    let default_input = input_for(&manifest, false, Vec::new(), Profile::Default);
    let default_bytes = encoded(&default_input);
    let mut default_read = SliceBundleBytes::new(&default_bytes);
    assert!(read_offline_capsule(
        &mut default_read,
        Profile::Default,
        &OfflineBundleBudget::default()
    )
    .is_ok());
    let mut strict_read = SliceBundleBytes::new(&default_bytes);
    let error = read_offline_capsule(
        &mut strict_read,
        Profile::Strict,
        &OfflineBundleBudget::default(),
    )
    .expect_err("strict profile requires strict evidence");
    assert!(matches!(
        error,
        OfflineBundleError::IncompleteEvidence {
            field: "strictSection",
            ..
        }
    ));

    let strict_input = input_for(&manifest, false, vec![&b"strict-head"[..]], Profile::Strict);
    let strict_bytes = encoded(&strict_input);
    let mut strict_ok = SliceBundleBytes::new(&strict_bytes);
    assert!(read_offline_capsule(
        &mut strict_ok,
        Profile::Strict,
        &OfflineBundleBudget::default()
    )
    .is_ok());
    let mut default_with_strict_evidence = SliceBundleBytes::new(&strict_bytes);
    let error = wire_err(read_offline_capsule(
        &mut default_with_strict_evidence,
        Profile::Default,
        &OfflineBundleBudget::default(),
    ));
    assert_eq!(error.kind, WireErrorKind::NotEnabled);
}

#[test]
fn export_rejects_profile_strictness_before_first_write() {
    let manifest = manifest(1);
    let input = input_for(&manifest, false, Vec::new(), Profile::Strict);
    let mut spool = MemorySpool::default();
    let error = export_offline_bundle(&mut spool, &input, &OfflineBundleBudget::default())
        .expect_err("strict profile cannot export an empty strict section");
    assert_eq!(error.code(), "ERR_INCOMPLETE_EVIDENCE");
    assert_eq!(spool.write_calls, 0);
    assert!(spool.published.is_none());
}

#[test]
fn artifact_capsule_keeps_section_one_empty() {
    let manifest = manifest(2);
    let input = input_for(&manifest, true, Vec::new(), Profile::Default);
    let bytes = encoded(&input);
    let mut readable = SliceBundleBytes::new(&bytes);
    let index = read_offline_capsule(
        &mut readable,
        Profile::Default,
        &OfflineBundleBudget::default(),
    )
    .expect("artifact framing");
    assert_eq!(index.manifest.subject_kind, SubjectKind::Artifact);
    assert_eq!(index.section(1).expect("section 1").items.len(), 0);
}

#[test]
fn indexed_items_stream_back_in_bounded_chunks() {
    let manifest = manifest(1);
    let large = vec![0x31u8; 11];
    let mut input = input_for(&manifest, false, Vec::new(), Profile::Default);
    if let Some(section) = input.sections.get_mut(5) {
        section.items.clear();
        section.items.push(&large);
    }
    let bytes = encoded(&input);
    let mut readable = SliceBundleBytes::new(&bytes);
    let index = read_offline_capsule(
        &mut readable,
        Profile::Default,
        &OfflineBundleBudget::default(),
    )
    .expect("index");

    #[derive(Debug)]
    struct VecSink(Vec<u8>);
    impl OfflineBundleChunkSink for VecSink {
        fn write_chunk(&mut self, bytes: &[u8]) -> Result<(), StorageFailure> {
            self.0.extend_from_slice(bytes);
            Ok(())
        }
    }
    let mut sink = VecSink(Vec::new());
    let mut readable = SliceBundleBytes::new(&bytes);
    let location =
        stream_capsule_item(&mut readable, &index, 6, 0, &mut sink, 4).expect("item stream");
    assert_eq!(location.len, 11);
    assert_eq!(sink.0, large);

    let mut sink = VecSink(Vec::new());
    let mut readable = SliceBundleBytes::new(&bytes);
    let error =
        stream_capsule_item(&mut readable, &index, 6, 1, &mut sink, 4).expect_err("absent item");
    assert!(matches!(error, OfflineBundleError::InvalidInput(_)));
}

fn section_wire(kind: u64, items: &[&[u8]]) -> Vec<u8> {
    let items: Vec<Vec<u8>> = items.iter().map(|item| e::b(item)).collect();
    let mut out = e::u(kind);
    out.extend(e::b(&e::list(&items)));
    out
}

fn raw_capsule(kind: u64, manifest: &[u8], sections: &[Vec<u8>]) -> Vec<u8> {
    let mut out = capsule::TAG.to_vec();
    out.extend(e::u(kind));
    out.extend(e::b(manifest));
    let hash = sha384(manifest);
    out.extend(e::b(&hash));
    out.extend(e::list(sections));
    out
}

fn raw_sections() -> Vec<Vec<u8>> {
    (1..=12u64)
        .map(|kind| {
            if kind == 1 {
                section_wire(kind, &[b"receipt"])
            } else {
                section_wire(kind, &[])
            }
        })
        .collect()
}

#[test]
fn malformed_streaming_inputs_retain_exact_wire_refusals() {
    let manifest = manifest(1);
    let budget = OfflineBundleBudget::default();
    let good = raw_capsule(2, &manifest, &raw_sections());

    let wrong_kind = raw_capsule(3, &manifest, &raw_sections());
    let mut bytes = SliceBundleBytes::new(&wrong_kind);
    let error = wire_err(read_offline_capsule(&mut bytes, Profile::Default, &budget));
    assert_eq!(
        (error.kind, error.field, error.offset),
        (WireErrorKind::InvalidValue, "kind", 24)
    );

    let mut trailing = good.clone();
    trailing.push(0);
    let mut bytes = SliceBundleBytes::new(&trailing);
    let error = wire_err(read_offline_capsule(&mut bytes, Profile::Default, &budget));
    assert_eq!(error.kind, WireErrorKind::TrailingBytes);
    assert_eq!(error.offset, good.len());

    let mut missing_sections = raw_sections();
    missing_sections.remove(7);
    let duplicate = missing_sections[6].clone();
    missing_sections.insert(6, duplicate);
    let wrong_order = raw_capsule(2, &manifest, &missing_sections);
    let mut bytes = SliceBundleBytes::new(&wrong_order);
    let error = wire_err(read_offline_capsule(&mut bytes, Profile::Default, &budget));
    assert_eq!(
        (error.kind, error.field),
        (WireErrorKind::InvalidValue, "sectionType")
    );

    let truncated_header = good.get(..20).expect("header prefix");
    let mut bytes = SliceBundleBytes::new(truncated_header);
    let error = wire_err(read_offline_capsule(&mut bytes, Profile::Default, &budget));
    assert_eq!(
        (error.kind, error.field),
        (WireErrorKind::Truncated, "kind")
    );

    let mut truncated_tail = good.clone();
    truncated_tail.truncate(good.len().saturating_sub(2));
    let mut bytes = SliceBundleBytes::new(&truncated_tail);
    let error = wire_err(read_offline_capsule(&mut bytes, Profile::Default, &budget));
    assert_eq!(error.kind, WireErrorKind::Malformed);
}

#[test]
fn malformed_section_count_body_and_item_lengths_are_refused() {
    let manifest = manifest(1);
    let budget = OfflineBundleBudget::default();

    let mut few_sections = raw_sections();
    few_sections.pop();
    let bytes = raw_capsule(2, &manifest, &few_sections);
    let mut readable = SliceBundleBytes::new(&bytes);
    let error = wire_err(read_offline_capsule(
        &mut readable,
        Profile::Default,
        &budget,
    ));
    assert_eq!(
        (error.kind, error.field),
        (WireErrorKind::InvalidValue, "sections")
    );

    let mut body_items = e::list(&[]);
    body_items.extend([0, 0]);
    let mut section = e::u(1);
    section.extend(e::b(&body_items));
    let mut sections = vec![section];
    sections.extend((2..=12u64).map(|kind| section_wire(kind, &[])));
    let bytes = raw_capsule(2, &manifest, &sections);
    let mut readable = SliceBundleBytes::new(&bytes);
    let error = wire_err(read_offline_capsule(
        &mut readable,
        Profile::Default,
        &budget,
    ));
    assert_eq!(error.kind, WireErrorKind::TrailingBytes);
    assert_eq!(error.field, "sectionBody");

    let mut inner = (1u32).to_be_bytes().to_vec();
    inner.extend((9u32).to_be_bytes());
    inner.extend([1, 2]);
    let mut section = e::u(1);
    section.extend(e::b(&inner));
    let mut sections = vec![section];
    sections.extend((2..=12u64).map(|kind| section_wire(kind, &[])));
    let bytes = raw_capsule(2, &manifest, &sections);
    let mut readable = SliceBundleBytes::new(&bytes);
    let error = wire_err(read_offline_capsule(
        &mut readable,
        Profile::Default,
        &budget,
    ));
    assert_eq!(
        (error.kind, error.field),
        (WireErrorKind::Malformed, "item")
    );
}

#[test]
fn wrong_manifest_hash_is_scope_mismatch_at_hash_content() {
    let manifest = manifest(1);
    let mut bytes = raw_capsule(2, &manifest, &raw_sections());
    let hash_content_at = TAG.len() + 8 + 4 + manifest.len() + 4;
    if let Some(byte) = bytes.get_mut(hash_content_at) {
        *byte = byte.wrapping_add(1);
    }
    let mut readable = SliceBundleBytes::new(&bytes);
    let error = wire_err(read_offline_capsule(
        &mut readable,
        Profile::Default,
        &OfflineBundleBudget::default(),
    ));
    assert_eq!(error.kind, WireErrorKind::ScopeMismatch);
    assert_eq!(error.field, "manifestHash");
    assert_eq!(error.offset, hash_content_at);
}

#[test]
fn byte_and_item_work_budgets_are_enforced_before_unbounded_scanning() {
    let manifest = manifest(1);
    let input = input_for(&manifest, false, vec![&b"strict"[..]], Profile::Strict);
    let bytes = encoded(&input);

    let small_byte_budget = OfflineBundleBudget {
        max_bytes: bytes.len().saturating_sub(1),
        ..OfflineBundleBudget::default()
    };
    let mut readable = SliceBundleBytes::new(&bytes);
    let error = read_offline_capsule(&mut readable, Profile::Strict, &small_byte_budget)
        .expect_err("byte budget");
    assert!(matches!(
        error,
        OfflineBundleError::ResourceLimit {
            resource: "capsule bytes",
            ..
        }
    ));

    let one_item_budget = OfflineBundleBudget {
        max_items: 1,
        ..OfflineBundleBudget::default()
    };
    let mut readable = SliceBundleBytes::new(&bytes);
    let error = read_offline_capsule(&mut readable, Profile::Strict, &one_item_budget)
        .expect_err("item budget");
    assert!(matches!(
        error,
        OfflineBundleError::ResourceLimit {
            resource: "capsule items",
            ..
        }
    ));
}

#[test]
fn short_reads_are_reassembled_transparently() {
    let manifest = manifest(1);
    let input = input_for(&manifest, false, Vec::new(), Profile::Default);
    let bytes = encoded(&input);

    #[derive(Debug)]
    struct ShortBytes<'a> {
        inner: SliceBundleBytes<'a>,
    }
    impl<'a> OfflineBundleBytes for ShortBytes<'a> {
        fn byte_len(&mut self) -> Result<u64, StorageFailure> {
            self.inner.byte_len()
        }
        fn read_at(&mut self, offset: u64, buf: &mut [u8]) -> Result<usize, StorageFailure> {
            let width = buf.len().min(1);
            let Some(slot) = buf.get_mut(..width) else {
                return Err(StorageFailure::Corrupted);
            };
            self.inner.read_at(offset, slot)
        }
    }

    let mut readable = ShortBytes {
        inner: SliceBundleBytes::new(&bytes),
    };
    let index = read_offline_capsule(
        &mut readable,
        Profile::Default,
        &OfflineBundleBudget::default(),
    )
    .expect("short reads must not alter framing");
    assert_eq!(index.byte_len, u64::try_from(bytes.len()).expect("len"));
}

#[test]
fn publication_conflict_preserves_the_old_object() {
    let old = b"old verified bundle".to_vec();
    let manifest = manifest(1);
    let input = input_for(&manifest, false, Vec::new(), Profile::Default);
    let mut spool = MemorySpool {
        preexisting: Some(old.clone()),
        ..MemorySpool::default()
    };
    let error = export_offline_bundle(&mut spool, &input, &OfflineBundleBudget::default())
        .expect_err("no replace conflict");
    assert_eq!(
        error,
        OfflineBundleError::Storage(StorageFailure::AlreadyExists)
    );
    assert_eq!(spool.preexisting, Some(old));
    assert!(spool.published.is_none());
    assert!(!spool.events.contains(&"publish"));
}

#[test]
fn malformed_export_input_is_rejected_before_first_write() {
    let mut bad_manifest = manifest(3);
    let input = input_for(&bad_manifest, false, Vec::new(), Profile::Default);
    let mut spool = MemorySpool::default();
    let error = export_offline_bundle(&mut spool, &input, &OfflineBundleBudget::default())
        .expect_err("bad subject kind");
    assert!(matches!(error, OfflineBundleError::Wire(_)));
    assert_eq!(spool.write_calls, 0);

    bad_manifest = manifest(1);
    let mut input = input_for(&bad_manifest, false, Vec::new(), Profile::Default);
    input.sections.pop();
    let mut spool = MemorySpool::default();
    let error = export_offline_bundle(&mut spool, &input, &OfflineBundleBudget::default())
        .expect_err("missing section");
    assert!(matches!(error, OfflineBundleError::InvalidInput(_)));
    assert_eq!(spool.write_calls, 0);
}

#[test]
fn write_failure_discards_staged_bytes_without_publication() {
    let manifest = manifest(1);
    let input = input_for(&manifest, false, Vec::new(), Profile::Default);
    let mut spool = MemorySpool {
        fail_write_call: Some(2),
        ..MemorySpool::default()
    };
    let error = export_offline_bundle(&mut spool, &input, &OfflineBundleBudget::default())
        .expect_err("injected write failure");
    assert_eq!(error, OfflineBundleError::Storage(StorageFailure::Busy));
    assert!(spool.discarded);
    assert!(spool.staged.is_empty());
    assert!(spool.published.is_none());
}

#[test]
fn corrupted_staged_readback_blocks_publication() {
    let manifest = manifest(1);
    let input = input_for(&manifest, false, Vec::new(), Profile::Default);
    let mut spool = MemorySpool {
        corrupt_after_sync: true,
        ..MemorySpool::default()
    };
    let error = export_offline_bundle(&mut spool, &input, &OfflineBundleBudget::default())
        .expect_err("corrupt readback");
    assert!(matches!(
        error,
        OfflineBundleError::Wire(_) | OfflineBundleError::SpoolDigestMismatch { .. }
    ));
    assert!(spool.discarded);
    assert!(spool.published.is_none());
    assert!(!spool.events.contains(&"publish"));
}

#[test]
fn export_write_is_chunked_and_item_payload_is_not_concatenated_by_encoder() {
    let manifest = manifest(1);
    let large = vec![0x5au8; DEFAULT_OFFLINE_BUNDLE_CHUNK_BYTES.saturating_add(17)];
    let mut input = input_for(&manifest, false, Vec::new(), Profile::Default);
    if let Some(section) = input.sections.get_mut(5) {
        section.items.push(&large);
    }
    #[derive(Debug)]
    struct CountingSink {
        chunks: Vec<usize>,
    }
    impl OfflineBundleChunkSink for CountingSink {
        fn write_chunk(&mut self, bytes: &[u8]) -> Result<(), StorageFailure> {
            self.chunks.push(bytes.len());
            Ok(())
        }
    }
    let budget = OfflineBundleBudget {
        chunk_bytes: DEFAULT_OFFLINE_BUNDLE_CHUNK_BYTES,
        ..OfflineBundleBudget::default()
    };
    let mut sink = CountingSink { chunks: Vec::new() };
    stream_encode_capsule(&mut sink, &input, &budget).expect("encode");
    assert!(sink.chunks.contains(&DEFAULT_OFFLINE_BUNDLE_CHUNK_BYTES));
    assert!(sink.chunks.contains(&17));
}

#[test]
fn skip_exact_reuses_bounded_scratch_for_empty_small_large_and_mixed_items() {
    let payload: Vec<u8> = (0..256u32)
        .map(|i| u8::try_from(i % 251).expect("byte"))
        .collect();
    let mut readable = SliceBundleBytes::new(&payload);
    let mut reader = SequentialReader::new(
        &mut readable,
        u64::try_from(payload.len()).expect("len"),
        32,
    );

    // Empty skips must not allocate scratch memory.
    reader.skip_exact(0, "item").expect("empty skip");
    assert!(reader.skip_scratch.is_empty());
    assert_eq!(reader.skip_scratch.capacity(), 0);
    assert_eq!(reader.position(), 0);

    // Small skips grow scratch to the largest item seen so far and reuse it.
    reader.skip_exact(8, "item").expect("8-byte skip");
    assert_eq!(reader.skip_scratch.len(), 8);
    reader.skip_exact(16, "item").expect("16-byte skip");
    assert_eq!(reader.skip_scratch.len(), 16);
    let ptr_at_16 = reader.skip_scratch.as_ptr();
    let cap_at_16 = reader.skip_scratch.capacity();
    reader.skip_exact(4, "item").expect("4-byte skip");
    reader.skip_exact(16, "item").expect("second 16-byte skip");
    assert_eq!(reader.skip_scratch.as_ptr(), ptr_at_16);
    assert_eq!(reader.skip_scratch.capacity(), cap_at_16);

    // Skipping an item larger than chunk_bytes caps scratch at chunk_bytes.
    reader.skip_exact(100, "item").expect("100-byte skip");
    assert_eq!(reader.skip_scratch.len(), 32);
    let ptr_at_max = reader.skip_scratch.as_ptr();
    let cap_at_max = reader.skip_scratch.capacity();
    reader.skip_exact(0, "item").expect("mid-stream empty skip");
    reader.skip_exact(112, "item").expect("112-byte skip");
    assert_eq!(reader.skip_scratch.as_ptr(), ptr_at_max);
    assert_eq!(reader.skip_scratch.capacity(), cap_at_max);
    assert_eq!(reader.position(), 256);
    assert_eq!(reader.finish().expect("digest"), sha384(&payload));

    // When chunk_bytes exceeds 65_536, scratch is still bounded to 64 KiB.
    let large_payload = vec![0x3cu8; 70_000];
    let mut large_readable = SliceBundleBytes::new(&large_payload);
    let mut large_reader = SequentialReader::new(
        &mut large_readable,
        u64::try_from(large_payload.len()).expect("len"),
        131_072,
    );
    large_reader
        .skip_exact(70_000, "item")
        .expect("large skip with >64KiB chunk_bytes");
    assert_eq!(large_reader.skip_scratch.len(), 65_536);
    assert_eq!(
        large_reader.finish().expect("digest"),
        sha384(&large_payload)
    );
}

#[test]
fn skip_exact_handles_short_reads_and_mid_item_truncation() {
    #[derive(Debug)]
    struct ChunkedShortBytes<'a> {
        bytes: &'a [u8],
        declared_len: u64,
        max_step: usize,
    }
    impl OfflineBundleBytes for ChunkedShortBytes<'_> {
        fn byte_len(&mut self) -> Result<u64, StorageFailure> {
            Ok(self.declared_len)
        }
        fn read_at(&mut self, offset: u64, buf: &mut [u8]) -> Result<usize, StorageFailure> {
            let offset = usize::try_from(offset).map_err(|_| StorageFailure::OutOfRange)?;
            if offset >= self.bytes.len() {
                return Ok(0);
            }
            let count = self
                .bytes
                .len()
                .saturating_sub(offset)
                .min(buf.len())
                .min(self.max_step);
            let end = offset
                .checked_add(count)
                .ok_or(StorageFailure::BoundsExceeded)?;
            buf[..count].copy_from_slice(&self.bytes[offset..end]);
            Ok(count)
        }
    }

    let payload: Vec<u8> = (0..137u8).collect();
    let mut short = ChunkedShortBytes {
        bytes: &payload,
        declared_len: 137,
        max_step: 3,
    };
    let mut reader = SequentialReader::new(&mut short, 137, 16);
    reader.skip_exact(50, "item").expect("first short skip");
    reader.skip_exact(87, "item").expect("second short skip");
    assert_eq!(reader.position(), 137);
    assert_eq!(reader.finish().expect("digest"), sha384(&payload));

    // Mid-item truncation must report the exact EOF offset and restore skip_scratch.
    let mut truncated = ChunkedShortBytes {
        bytes: &payload[..47],
        declared_len: 137,
        max_step: 5,
    };
    let mut reader = SequentialReader::new(&mut truncated, 137, 16);
    reader.skip_exact(10, "item").expect("prefix skip");
    let err = reader
        .skip_exact(60, "item")
        .expect_err("mid-item EOF must fail");
    assert_eq!(err, OfflineBundleError::truncated("item", 47));
    assert_eq!(reader.skip_scratch.len(), 16);
}

#[test]
fn multi_thousand_item_capsule_reuses_skip_scratch_and_preserves_index_and_digest() {
    let manifest = manifest(2);
    let item_count = 4_096usize;
    let empty_item: &[u8] = &[];
    let item_16 = [0x42u8; 16];
    let item_64 = [0x99u8; 64];
    let mut section_items: Vec<&[u8]> = Vec::with_capacity(item_count);
    for i in 0..item_count {
        match i % 3 {
            0 => section_items.push(&item_16),
            1 => section_items.push(&item_64),
            _ => section_items.push(empty_item),
        }
    }

    let mut sections = Vec::with_capacity(12);
    for kind in 1..=12u64 {
        let items = if kind == 6 {
            section_items.clone()
        } else {
            Vec::new()
        };
        sections.push(section_input(kind, items));
    }
    let input = OfflineBundleInput {
        manifest_bytes: &manifest,
        sections,
        profile: Profile::Default,
    };
    let bytes = encoded(&input);
    let mut readable = SliceBundleBytes::new(&bytes);
    let index = read_offline_capsule(
        &mut readable,
        Profile::Default,
        &OfflineBundleBudget::default(),
    )
    .expect("scan 4096-item capsule");

    assert_eq!(index.bundle_digest, sha384(&bytes));
    assert_eq!(
        index.byte_len,
        u64::try_from(bytes.len()).expect("byte_len")
    );
    let sec6 = index.section(6).expect("section 6");
    assert_eq!(sec6.items.len(), item_count);
    for (idx, loc) in sec6.items.iter().enumerate() {
        let expected = section_items[idx];
        let start = usize::try_from(loc.offset).expect("offset");
        let len = usize::try_from(loc.len).expect("len");
        assert_eq!(len, expected.len());
        assert_eq!(&bytes[start..start + len], expected);
    }

    // Verify SequentialReader never reallocates skip_scratch across 4,096 skips.
    let raw = vec![0xabu8; item_count * 16];
    let mut raw_readable = SliceBundleBytes::new(&raw);
    let mut reader = SequentialReader::new(
        &mut raw_readable,
        u64::try_from(raw.len()).expect("len"),
        DEFAULT_OFFLINE_BUNDLE_CHUNK_BYTES,
    );
    reader.skip_exact(16, "item").expect("first skip");
    let ptr = reader.skip_scratch.as_ptr();
    let cap = reader.skip_scratch.capacity();
    assert_eq!(reader.skip_scratch.len(), 16);
    for _ in 1..item_count {
        reader.skip_exact(16, "item").expect("subsequent skip");
        assert_eq!(reader.skip_scratch.as_ptr(), ptr);
        assert_eq!(reader.skip_scratch.capacity(), cap);
    }
    assert_eq!(reader.finish().expect("digest"), sha384(&raw));
}
