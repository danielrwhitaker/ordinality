use crate::common::{b, fill_id as typed, list};
// Feature: m4-server-core, Property AT-C18: HTTP proof export parity is established by independently verified closure, hashes, interruption behavior and exact retry bytes, not by returned HTTP status alone.

use aws_lc_rs::digest;
use pqvcs_server_core::capsule::SubjectKind;
use pqvcs_server_core::config::Profile;
use pqvcs_server_core::error::StorageFailure;
use pqvcs_server_core::export_parity::{
    verify_http_offline_parity, verify_interrupted_http_retry_parity, ExportParityError,
};
use pqvcs_server_core::http_export::{
    stream_http_export, HttpExportAuthorizationInput, HttpExportEntitlement, HttpExportError,
    HttpExportEvidence, HttpExportPermit, HttpExportReceipt, HttpExportScope, HttpExportSelector,
    HttpExportSource, HTTP_EXPORT_ROUTE,
};
use pqvcs_server_core::http_request::{
    BodyId, Ctx, HashAlgorithm, HttpRequest, Method, SignatureAlgorithm, SignedHeader,
};
use pqvcs_server_core::offline_bundle::{
    export_offline_bundle, OfflineBundleBudget, OfflineBundleChunkSink, OfflineBundleExportSpool,
    OfflineBundleInput, OfflineBundleSectionInput, SliceBundleBytes,
};
use pqvcs_server_core::proof_composition::ProofCompletion;
use pqvcs_server_core::proof_preimage::{ClosurePayload, PreimageForm, PreimageItem};
use pqvcs_server_core::rec_codec::{HashAlg, TypedId};
use pqvcs_server_core::storage::{FenceToken, PublishReceipt};

fn u64be(value: u64) -> Vec<u8> {
    value.to_be_bytes().to_vec()
}

fn capsule_id(id: &TypedId) -> (Vec<u8>, Vec<u8>) {
    (id.alg.name().to_vec(), id.digest.clone())
}

fn encode_capsule_id(id: &(Vec<u8>, Vec<u8>)) -> Vec<u8> {
    let mut out = b(&id.0);
    out.extend(b(&id.1));
    out
}

fn selector(kind: SubjectKind, profile: Profile) -> HttpExportSelector {
    HttpExportSelector {
        subject_kind: kind,
        repo: [0xa0; 16],
        subject: capsule_id(&typed(0x10)),
        result: capsule_id(&typed(0x11)),
        seq: 41,
        index: 6,
        profile,
    }
}

fn manifest_for(
    selector: &HttpExportSelector,
    domain: [u8; 16],
    object_id: &(Vec<u8>, Vec<u8>),
) -> Vec<u8> {
    let kind = match selector.subject_kind {
        SubjectKind::Land => 1,
        SubjectKind::Artifact => 2,
    };
    let mut out = u64be(kind);
    out.extend(b(&domain));
    out.extend(b(&selector.repo));
    out.extend(encode_capsule_id(&selector.subject));
    out.extend(encode_capsule_id(&selector.result));
    out.extend(u64be(selector.seq));
    out.extend(u64be(selector.index));
    out.extend(list(&[encode_capsule_id(object_id)]));
    out.extend(list(&[]));
    out
}

fn body_digest(body: &[u8]) -> Vec<u8> {
    digest::digest(&digest::SHA384, body).as_ref().to_vec()
}

fn request_for(body: &[u8], ctx: Ctx) -> HttpRequest {
    HttpRequest {
        signed_header: SignedHeader {
            profile: Profile::Default,
            algorithm: SignatureAlgorithm::CompositeMlDsa87EcdsaP384,
            key_ids: vec![[1; 48], [2; 48]],
        },
        ctx,
        method: Method::Post,
        route: HTTP_EXPORT_ROUTE.to_vec(),
        body: BodyId {
            algorithm: HashAlgorithm::Sha384,
            digest: body_digest(body),
        },
        token: [3; 16],
        nonce: [4; 16],
        expires_ms: 100,
    }
}

fn ctx() -> Ctx {
    Ctx {
        domain: [0xd0; 16],
        journal: [0xd1; 16],
        repo: Some([0xa0; 16]),
        target_log: [0xd2; 16],
        policy_epoch: 7,
    }
}

fn scope() -> HttpExportScope {
    HttpExportScope {
        domain: [0xd0; 16],
        journal: [0xd1; 16],
        repo: [0xa0; 16],
        target_log: [0xd2; 16],
        policy_epoch: 7,
    }
}

#[derive(Clone, Debug)]
struct ExportFixture {
    selector: HttpExportSelector,
    body: Vec<u8>,
    request: HttpRequest,
    manifest: Vec<u8>,
    receipt: Vec<u8>,
    preimage: Vec<u8>,
    object_item: Vec<u8>,
    strict_item: Vec<u8>,
}

fn fixture(kind: SubjectKind, profile: Profile) -> ExportFixture {
    let selector = selector(kind, profile);
    let raw_object = b"raw CAS object closed by section 12";
    let raw_digest = digest::digest(&digest::SHA384, raw_object)
        .as_ref()
        .to_vec();
    let object_typed = TypedId {
        alg: HashAlg::Sha384,
        digest: raw_digest,
    };
    let object_capsule = capsule_id(&object_typed);
    let mut object_item = encode_capsule_id(&object_capsule);
    object_item.extend(u64be(1));
    object_item.extend(b(raw_object));

    let closure_payload = ClosurePayload {
        objects: vec![object_typed],
        decision_tuple: b"decision".to_vec(),
        time_material: b"time".to_vec(),
        policy_payload: b"policy".to_vec(),
    }
    .encode()
    .expect("closure payload");
    let preimage = PreimageItem {
        seq: selector.seq,
        form: PreimageForm::PbClosure,
        subject: typed(0x71),
        payload: closure_payload,
        envelope: Vec::new(),
        packages: Vec::new(),
        evidence: Vec::new(),
    }
    .encode()
    .expect("closure preimage");

    let manifest = manifest_for(&selector, [0xd0; 16], &object_capsule);
    let body = selector.encode().expect("selector encodes");
    let request = request_for(&body, ctx());
    ExportFixture {
        selector,
        body,
        request,
        manifest,
        receipt: b"land receipt".to_vec(),
        preimage,
        object_item,
        strict_item: b"strict independent statement".to_vec(),
    }
}

fn bundle_input(fixture: &ExportFixture) -> OfflineBundleInput<'_> {
    let land = fixture.selector.subject_kind == SubjectKind::Land;
    let strict = fixture.selector.profile == Profile::Strict;
    OfflineBundleInput {
        manifest_bytes: &fixture.manifest,
        sections: (1..=12u64)
            .map(|kind| OfflineBundleSectionInput {
                kind,
                items: match kind {
                    1 if land => vec![fixture.receipt.as_slice()],
                    6 => vec![fixture.preimage.as_slice()],
                    11 if strict => vec![fixture.strict_item.as_slice()],
                    12 => vec![fixture.object_item.as_slice()],
                    _ => Vec::new(),
                },
            })
            .collect(),
        profile: fixture.selector.profile,
    }
}

#[derive(Debug)]
struct MemoryExportSource {
    fixture: ExportFixture,
    probes: usize,
}

impl MemoryExportSource {
    fn new(fixture: &ExportFixture) -> Self {
        Self {
            fixture: fixture.clone(),
            probes: 0,
        }
    }
}

impl HttpExportSource for MemoryExportSource {
    fn scoped_export<'a>(
        &'a mut self,
        _permit: &HttpExportPermit,
    ) -> Result<HttpExportEvidence<'a>, HttpExportError> {
        self.probes = self.probes.saturating_add(1);
        Ok(HttpExportEvidence {
            bundle: bundle_input(&self.fixture),
            completion: ProofCompletion::Complete,
        })
    }
}

fn authorization<'a>(fixture: &'a ExportFixture) -> HttpExportAuthorizationInput<'a> {
    HttpExportAuthorizationInput {
        request: &fixture.request,
        body: &fixture.body,
        scope: scope(),
        entitlement: Some(HttpExportEntitlement::FullDomainAudit),
    }
}

#[derive(Debug, Default)]
struct VecSink(Vec<u8>);

impl OfflineBundleChunkSink for VecSink {
    fn write_chunk(&mut self, bytes: &[u8]) -> Result<(), StorageFailure> {
        self.0.extend_from_slice(bytes);
        Ok(())
    }
}

fn http_export(fixture: &ExportFixture) -> (Vec<u8>, HttpExportReceipt) {
    let auth = authorization(fixture);
    let mut source = MemoryExportSource::new(fixture);
    let mut sink = VecSink::default();
    let receipt = stream_http_export(
        &auth,
        &mut source,
        &mut sink,
        &OfflineBundleBudget::default(),
    )
    .expect("authorized HTTP export");
    assert_eq!(source.probes, 1);
    (sink.0, receipt)
}

#[derive(Debug, Default)]
struct MemorySpool {
    staged: Vec<u8>,
    published: Option<Vec<u8>>,
}

fn read_slice(bytes: &[u8], offset: u64, buf: &mut [u8]) -> Result<usize, StorageFailure> {
    let offset = usize::try_from(offset).map_err(|_| StorageFailure::BoundsExceeded)?;
    if offset > bytes.len() {
        return Err(StorageFailure::OutOfRange);
    }
    let count = buf.len().min(bytes.len() - offset);
    buf[..count].copy_from_slice(&bytes[offset..offset + count]);
    Ok(count)
}

impl OfflineBundleChunkSink for MemorySpool {
    fn write_chunk(&mut self, bytes: &[u8]) -> Result<(), StorageFailure> {
        self.staged.extend_from_slice(bytes);
        Ok(())
    }
}

impl OfflineBundleExportSpool for MemorySpool {
    fn sync_data(&mut self) -> Result<(), StorageFailure> {
        Ok(())
    }

    fn staged_len(&mut self) -> Result<u64, StorageFailure> {
        u64::try_from(self.staged.len()).map_err(|_| StorageFailure::BoundsExceeded)
    }

    fn read_staged_at(&mut self, offset: u64, buf: &mut [u8]) -> Result<usize, StorageFailure> {
        read_slice(&self.staged, offset, buf)
    }

    fn publish_no_replace(&mut self) -> Result<PublishReceipt, StorageFailure> {
        if self.published.is_some() {
            return Err(StorageFailure::AlreadyExists);
        }
        self.published = Some(self.staged.clone());
        Ok(PublishReceipt {
            generation: 1,
            fence: FenceToken::new(1),
        })
    }

    fn sync_parent(&mut self) -> Result<(), StorageFailure> {
        Ok(())
    }

    fn read_published_at(&mut self, offset: u64, buf: &mut [u8]) -> Result<usize, StorageFailure> {
        let published = self.published.as_ref().ok_or(StorageFailure::NotFound)?;
        read_slice(published, offset, buf)
    }

    fn discard_staged(&mut self) -> Result<(), StorageFailure> {
        self.staged.clear();
        Ok(())
    }
}

fn offline_export(fixture: &ExportFixture) -> (Vec<u8>, u64, [u8; 48], [u8; 48]) {
    let mut spool = MemorySpool::default();
    let receipt = export_offline_bundle(
        &mut spool,
        &bundle_input(fixture),
        &OfflineBundleBudget::default(),
    )
    .expect("offline export");
    (
        spool.published.expect("published"),
        receipt.byte_len,
        receipt.bundle_digest,
        receipt.manifest_hash,
    )
}

fn assert_positive_parity(kind: SubjectKind, profile: Profile) {
    let fixture = fixture(kind, profile);
    let (offline_bytes, offline_len, offline_digest, offline_manifest) = offline_export(&fixture);
    let (http_bytes, http_receipt) = http_export(&fixture);
    assert_eq!(http_bytes, offline_bytes);
    assert_eq!(http_receipt.byte_len, offline_len);
    assert_eq!(http_receipt.bundle_digest, offline_digest);
    assert_eq!(http_receipt.manifest_hash, offline_manifest);

    let mut offline = SliceBundleBytes::new(&offline_bytes);
    let mut http = SliceBundleBytes::new(&http_bytes);
    let report = verify_http_offline_parity(
        &mut offline,
        &mut http,
        200,
        Some(&http_receipt),
        profile,
        &OfflineBundleBudget::default(),
    )
    .expect("independently verified exports must be in parity");
    assert_eq!(report.byte_len, offline_len);
    assert_eq!(report.bundle_digest, offline_digest);
    assert_eq!(report.manifest_hash, offline_manifest);
    assert_eq!(report.section_count, 12);
    assert_eq!(report.closure.preimage_items, 1);
    assert_eq!(report.closure.closure_preimages, 1);
    assert_eq!(report.closure.object_items, 1);
    assert_eq!(report.closure.raw_objects, 1);
    assert_eq!(report.closure.redacted_commitments, 0);
}

#[test]
fn default_land_export_matches_offline_closure_hashes_and_bytes() {
    assert_positive_parity(SubjectKind::Land, Profile::Default);
}

#[test]
fn strict_artifact_export_matches_offline_closure_hashes_and_bytes() {
    assert_positive_parity(SubjectKind::Artifact, Profile::Strict);
}

#[derive(Debug)]
struct FailAfterSink {
    bytes: Vec<u8>,
    remaining: usize,
}

impl OfflineBundleChunkSink for FailAfterSink {
    fn write_chunk(&mut self, bytes: &[u8]) -> Result<(), StorageFailure> {
        if self.remaining == 0 {
            return Err(StorageFailure::Busy);
        }
        let take = self.remaining.min(bytes.len());
        self.bytes.extend_from_slice(&bytes[..take]);
        self.remaining -= take;
        if take == bytes.len() {
            Ok(())
        } else {
            Err(StorageFailure::Busy)
        }
    }
}

#[test]
fn profile_substitution_cannot_turn_export_into_verified_success() {
    for (fixture_profile, read_profile) in [
        (Profile::Strict, Profile::Default),
        (Profile::Default, Profile::Strict),
    ] {
        let fixture = fixture(SubjectKind::Land, fixture_profile);
        let (offline_bytes, _, _, _) = offline_export(&fixture);
        let (http_bytes, receipt) = http_export(&fixture);
        let mut offline = SliceBundleBytes::new(&offline_bytes);
        let mut http = SliceBundleBytes::new(&http_bytes);
        assert!(
            verify_http_offline_parity(
                &mut offline,
                &mut http,
                200,
                Some(&receipt),
                read_profile,
                &OfflineBundleBudget::default(),
            )
            .is_err(),
            "{fixture_profile:?} bytes must not verify under substituted {read_profile:?} profile"
        );
    }
}

#[test]
fn interrupted_transfer_is_not_success_and_fresh_retry_matches_offline_bytes() {
    let fixture = fixture(SubjectKind::Land, Profile::Default);
    let (offline_bytes, _, _, _) = offline_export(&fixture);
    let auth = authorization(&fixture);
    let mut failed_source = MemoryExportSource::new(&fixture);
    let mut interrupted_sink = FailAfterSink {
        bytes: Vec::new(),
        remaining: offline_bytes.len() / 3,
    };
    stream_http_export(
        &auth,
        &mut failed_source,
        &mut interrupted_sink,
        &OfflineBundleBudget::default(),
    )
    .expect_err("interrupted sink must not produce a success receipt");
    assert!(!interrupted_sink.bytes.is_empty());
    assert!(interrupted_sink.bytes.len() < offline_bytes.len());

    let (retry_bytes, retry_receipt) = http_export(&fixture);
    let mut offline = SliceBundleBytes::new(&offline_bytes);
    let mut interrupted = SliceBundleBytes::new(&interrupted_sink.bytes);
    let mut retry = SliceBundleBytes::new(&retry_bytes);
    let report = verify_interrupted_http_retry_parity(
        &mut offline,
        &mut interrupted,
        &mut retry,
        200,
        Some(&retry_receipt),
        Profile::Default,
        &OfflineBundleBudget::default(),
    )
    .expect("fresh retry must complete with exact offline parity");
    assert_eq!(report.bundle_digest, retry_receipt.bundle_digest);
    assert_eq!(retry_bytes, offline_bytes);
}

#[test]
fn unrelated_interrupted_bytes_are_not_retry_evidence() {
    let fixture = fixture(SubjectKind::Land, Profile::Default);
    let (offline_bytes, _, _, _) = offline_export(&fixture);
    let (http_bytes, receipt) = http_export(&fixture);
    let mut unrelated = http_bytes[..http_bytes.len() / 3].to_vec();
    unrelated[0] ^= 1;

    let mut offline = SliceBundleBytes::new(&offline_bytes);
    let mut interrupted = SliceBundleBytes::new(&unrelated);
    let mut retry = SliceBundleBytes::new(&http_bytes);
    let error = verify_interrupted_http_retry_parity(
        &mut offline,
        &mut interrupted,
        &mut retry,
        200,
        Some(&receipt),
        Profile::Default,
        &OfflineBundleBudget::default(),
    )
    .expect_err("interruption evidence must be an exact prefix of the retry");
    assert_eq!(
        error,
        ExportParityError::ParityMismatch {
            field: "retryPrefix"
        }
    );
}

#[test]
fn complete_bytes_are_not_valid_interruption_evidence() {
    let fixture = fixture(SubjectKind::Land, Profile::Default);
    let (offline_bytes, _, _, _) = offline_export(&fixture);
    let (http_bytes, receipt) = http_export(&fixture);
    let mut offline = SliceBundleBytes::new(&offline_bytes);
    let mut complete = SliceBundleBytes::new(&http_bytes);
    let mut retry = SliceBundleBytes::new(&http_bytes);
    let error = verify_interrupted_http_retry_parity(
        &mut offline,
        &mut complete,
        &mut retry,
        200,
        Some(&receipt),
        Profile::Default,
        &OfflineBundleBudget::default(),
    )
    .expect_err("a complete capsule is not an interrupted transfer");
    assert_eq!(error, ExportParityError::InterruptedTransferAccepted);
}

#[test]
fn status_or_receipt_cannot_authenticate_substituted_or_truncated_bytes() {
    let fixture = fixture(SubjectKind::Land, Profile::Default);
    let (offline_bytes, _, _, _) = offline_export(&fixture);
    let (http_bytes, receipt) = http_export(&fixture);

    let truncated = http_bytes[..http_bytes.len() - 1].to_vec();
    let mut offline = SliceBundleBytes::new(&offline_bytes);
    let mut short = SliceBundleBytes::new(&truncated);
    assert!(
        verify_http_offline_parity(
            &mut offline,
            &mut short,
            200,
            Some(&receipt),
            Profile::Default,
            &OfflineBundleBudget::default(),
        )
        .is_err(),
        "200 and a receipt must not authenticate a truncated body"
    );

    let mut substituted = http_bytes.clone();
    let last = substituted.len() - 1;
    substituted[last] ^= 1;
    let mut offline = SliceBundleBytes::new(&offline_bytes);
    let mut substituted_bytes = SliceBundleBytes::new(&substituted);
    let error = verify_http_offline_parity(
        &mut offline,
        &mut substituted_bytes,
        200,
        Some(&receipt),
        Profile::Default,
        &OfflineBundleBudget::default(),
    )
    .expect_err("raw-object substitution must fail independently verified closure");
    assert_eq!(
        error,
        ExportParityError::ObjectClosure {
            field: "section12.rawObjectHash"
        }
    );
}

#[test]
fn matching_bytes_do_not_excuse_wrong_status_or_false_receipt() {
    let fixture = fixture(SubjectKind::Land, Profile::Default);
    let (offline_bytes, _, _, _) = offline_export(&fixture);
    let (http_bytes, receipt) = http_export(&fixture);

    let mut offline = SliceBundleBytes::new(&offline_bytes);
    let mut http = SliceBundleBytes::new(&http_bytes);
    let error = verify_http_offline_parity(
        &mut offline,
        &mut http,
        500,
        Some(&receipt),
        Profile::Default,
        &OfflineBundleBudget::default(),
    )
    .expect_err("status is checked after byte parity");
    assert_eq!(error, ExportParityError::HttpStatus { status: 500 });

    let mut false_receipt = receipt;
    false_receipt.bundle_digest[0] ^= 1;
    let mut offline = SliceBundleBytes::new(&offline_bytes);
    let mut http = SliceBundleBytes::new(&http_bytes);
    let error = verify_http_offline_parity(
        &mut offline,
        &mut http,
        200,
        Some(&false_receipt),
        Profile::Default,
        &OfflineBundleBudget::default(),
    )
    .expect_err("receipt must match independently verified bytes");
    assert_eq!(
        error,
        ExportParityError::ReceiptMismatch {
            field: "bundleDigest"
        }
    );
}
