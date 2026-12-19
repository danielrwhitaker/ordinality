use crate::common::{b, list};
// Feature: m4-server-core, Property AT-C18: a free HTTP proof export is authorized and scoped before existence probing, while the free offline export remains host-independent.

use pqvcs_server_core::capsule::SubjectKind;
use pqvcs_server_core::config::Profile;
use pqvcs_server_core::error::StorageFailure;
use pqvcs_server_core::http_export::{
    authorize_http_export, stream_http_export, HttpExportAuthorizationInput, HttpExportEntitlement,
    HttpExportError, HttpExportEvidence, HttpExportPermit, HttpExportScope, HttpExportSelector,
    HttpExportSource, HTTP_EXPORT_ROUTE,
};
use pqvcs_server_core::http_request::{
    BodyId, Ctx, HashAlgorithm, HttpRequest, Method, SignatureAlgorithm, SignedHeader,
};
use pqvcs_server_core::offline_bundle::{
    export_offline_bundle, stream_encode_capsule, OfflineBundleBudget, OfflineBundleChunkSink,
    OfflineBundleExportSpool, OfflineBundleInput, OfflineBundleSectionInput,
};
use pqvcs_server_core::proof_composition::ProofCompletion;
use pqvcs_server_core::storage::{FenceToken, PublishReceipt};

fn u64be(value: u64) -> Vec<u8> {
    value.to_be_bytes().to_vec()
}

fn encoded_id(fill: u8) -> Vec<u8> {
    encode_typed_id(&typed_id(fill))
}

fn encode_typed_id(id: &(Vec<u8>, Vec<u8>)) -> Vec<u8> {
    let mut out = b(&id.0);
    out.extend(b(&id.1));
    out
}

fn typed_id(fill: u8) -> (Vec<u8>, Vec<u8>) {
    (b"sha384".to_vec(), vec![fill; 48])
}

fn selector() -> HttpExportSelector {
    HttpExportSelector {
        subject_kind: SubjectKind::Land,
        repo: [0xa0; 16],
        subject: typed_id(0x10),
        result: typed_id(0x11),
        seq: 41,
        index: 6,
        profile: Profile::Default,
    }
}

fn manifest_for(selector: &HttpExportSelector, domain: [u8; 16]) -> Vec<u8> {
    let kind = match selector.subject_kind {
        SubjectKind::Land => 1,
        SubjectKind::Artifact => 2,
    };
    let mut out = u64be(kind);
    out.extend(b(&domain));
    out.extend(b(&selector.repo));
    out.extend(encode_typed_id(&selector.subject));
    out.extend(encode_typed_id(&selector.result));
    out.extend(u64be(selector.seq));
    out.extend(u64be(selector.index));
    out.extend(list(&[encoded_id(1), encoded_id(2)]));
    out.extend(list(&[encoded_id(3)]));
    out
}

fn body_digest(algorithm: HashAlgorithm, body: &[u8]) -> Vec<u8> {
    let algorithm = match algorithm {
        HashAlgorithm::Sha384 => &aws_lc_rs::digest::SHA384,
        HashAlgorithm::Sha512 => &aws_lc_rs::digest::SHA512,
    };
    aws_lc_rs::digest::digest(algorithm, body).as_ref().to_vec()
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
            digest: body_digest(HashAlgorithm::Sha384, body),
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

fn bundle_input<'a>(
    manifest: &'a [u8],
    receipt: Option<&'a [u8]>,
    profile: Profile,
) -> OfflineBundleInput<'a> {
    let sections = (1..=12u64)
        .map(|kind| OfflineBundleSectionInput {
            kind,
            items: if kind == 1 {
                receipt.into_iter().collect()
            } else {
                Vec::new()
            },
        })
        .collect();
    OfflineBundleInput {
        manifest_bytes: manifest,
        sections,
        profile,
    }
}

#[derive(Debug)]
struct VecSink {
    bytes: Vec<u8>,
    failure: Option<StorageFailure>,
}

impl OfflineBundleChunkSink for VecSink {
    fn write_chunk(&mut self, bytes: &[u8]) -> Result<(), StorageFailure> {
        if let Some(failure) = self.failure {
            return Err(failure);
        }
        self.bytes.extend_from_slice(bytes);
        Ok(())
    }
}

fn encoded(input: &OfflineBundleInput<'_>) -> Vec<u8> {
    let mut sink = VecSink {
        bytes: Vec::new(),
        failure: None,
    };
    stream_encode_capsule(&mut sink, input, &OfflineBundleBudget::default()).expect("encode");
    sink.bytes
}

#[derive(Debug)]
struct MemoryExportSource {
    manifest: Vec<u8>,
    receipt: Vec<u8>,
    include_receipt: bool,
    profile: Profile,
    completion: ProofCompletion,
    outcome: Result<(), HttpExportError>,
    probes: usize,
}

impl MemoryExportSource {
    fn positive(selector: &HttpExportSelector, completion: ProofCompletion) -> Self {
        Self {
            manifest: manifest_for(selector, [0xd0; 16]),
            receipt: b"land-receipt".to_vec(),
            include_receipt: true,
            profile: selector.profile,
            completion,
            outcome: Ok(()),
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
        if let Err(error) = &self.outcome {
            return Err(error.clone());
        }
        Ok(HttpExportEvidence {
            bundle: bundle_input(
                &self.manifest,
                self.include_receipt.then_some(self.receipt.as_slice()),
                self.profile,
            ),
            completion: self.completion,
        })
    }
}

fn authorization<'a>(
    request: &'a HttpRequest,
    body: &'a [u8],
    entitlement: Option<HttpExportEntitlement>,
) -> HttpExportAuthorizationInput<'a> {
    HttpExportAuthorizationInput {
        request,
        body,
        scope: scope(),
        entitlement,
    }
}

fn positive_parts() -> (HttpExportSelector, Vec<u8>, HttpRequest) {
    let selector = selector();
    let body = selector.encode().expect("selector encodes");
    let request = request_for(&body, ctx());
    (selector, body, request)
}

#[test]
fn authorized_full_audit_stream_uses_offline_capsule_encoder_after_one_scoped_probe() {
    let (selector, body, request) = positive_parts();
    let auth = authorization(
        &request,
        &body,
        Some(HttpExportEntitlement::FullDomainAudit),
    );
    let mut source = MemoryExportSource::positive(&selector, ProofCompletion::Complete);
    let expected = encoded(&bundle_input(
        &source.manifest,
        Some(source.receipt.as_slice()),
        source.profile,
    ));
    let mut sink = VecSink {
        bytes: Vec::new(),
        failure: None,
    };

    let receipt = stream_http_export(
        &auth,
        &mut source,
        &mut sink,
        &OfflineBundleBudget::default(),
    )
    .expect("authorized export streams");
    assert_eq!(source.probes, 1);
    assert_eq!(sink.bytes, expected);
    assert_eq!(
        receipt.byte_len,
        u64::try_from(expected.len()).expect("len")
    );
    assert_eq!(receipt.completion, ProofCompletion::Complete);
    assert_eq!(receipt.entitlement, HttpExportEntitlement::FullDomainAudit);
}

#[test]
fn authorized_artifact_export_streams_artifact_shaped_capsule() {
    let mut selector = selector();
    selector.subject_kind = SubjectKind::Artifact;
    selector.subject = typed_id(0x20);
    selector.result = typed_id(0x21);
    let body = selector.encode().expect("artifact selector encodes");
    let request = request_for(&body, ctx());
    let auth = authorization(
        &request,
        &body,
        Some(HttpExportEntitlement::FullDomainAudit),
    );
    let mut source = MemoryExportSource::positive(&selector, ProofCompletion::Complete);
    source.include_receipt = false;
    let mut sink = VecSink {
        bytes: Vec::new(),
        failure: None,
    };

    let receipt = stream_http_export(
        &auth,
        &mut source,
        &mut sink,
        &OfflineBundleBudget::default(),
    )
    .expect("artifact export streams");
    assert_eq!(receipt.completion, ProofCompletion::Complete);
    assert!(!sink.bytes.is_empty());
}

#[test]
fn denied_or_scope_mutated_requests_never_probe_export_existence() {
    let (_selector, body, request) = positive_parts();
    for (name, mutate) in [
        ("denied", 0u8),
        ("wrong domain", 1u8),
        ("domain operation", 2u8),
        ("wrong epoch", 3u8),
        ("wrong route", 4u8),
        ("wrong method", 5u8),
    ] {
        let mut request = request.clone();
        let mut entitlement = Some(HttpExportEntitlement::FullDomainAudit);
        match mutate {
            0 => entitlement = None,
            1 => request.ctx.domain = [0xee; 16],
            2 => request.ctx.repo = None,
            3 => request.ctx.policy_epoch = request.ctx.policy_epoch.saturating_add(1),
            4 => request.route = b"/v1/proofs/other".to_vec(),
            5 => request.method = Method::Put,
            _ => unreachable!("test mutation"),
        }
        let auth = authorization(&request, &body, entitlement);
        let mut source = MemoryExportSource::positive(&selector(), ProofCompletion::Complete);
        let mut sink = VecSink {
            bytes: Vec::new(),
            failure: None,
        };
        let error = stream_http_export(
            &auth,
            &mut source,
            &mut sink,
            &OfflineBundleBudget::default(),
        )
        .expect_err(name);
        assert_eq!(source.probes, 0, "{name}");
        assert!(sink.bytes.is_empty(), "{name}");
        assert!(
            matches!(
                error,
                HttpExportError::Concealed
                    | HttpExportError::ScopeMismatch { .. }
                    | HttpExportError::RouteMismatch
                    | HttpExportError::MethodMismatch
            ),
            "{name}: {error:?}"
        );
    }
}

#[test]
fn signed_body_mutation_or_selector_repo_mismatch_is_refused_before_probe() {
    let (mut selector, body, request) = positive_parts();
    let mut wrong_body = body.clone();
    if let Some(byte) = wrong_body.get_mut(0) {
        *byte = byte.wrapping_add(1);
    }
    let auth = authorization(
        &request,
        &wrong_body,
        Some(HttpExportEntitlement::FullDomainAudit),
    );
    assert_eq!(
        authorize_http_export(&auth),
        Err(HttpExportError::BodyDigestMismatch)
    );

    selector.repo = [0xee; 16];
    let wrong_selector_body = selector.encode().expect("wrong scope selector encodes");
    let wrong_request = request_for(&wrong_selector_body, ctx());
    let auth = authorization(
        &wrong_request,
        &wrong_selector_body,
        Some(HttpExportEntitlement::FullDomainAudit),
    );
    assert_eq!(
        authorize_http_export(&auth),
        Err(HttpExportError::ScopeMismatch {
            field: "selectorRepo"
        })
    );
}

#[test]
fn ordinary_writer_receives_only_explicitly_incomplete_evidence() {
    let (selector, body, request) = positive_parts();
    let auth = authorization(&request, &body, Some(HttpExportEntitlement::OrdinaryWriter));
    let mut source = MemoryExportSource::positive(&selector, ProofCompletion::Incomplete);
    let mut sink = VecSink {
        bytes: Vec::new(),
        failure: None,
    };
    let receipt = stream_http_export(
        &auth,
        &mut source,
        &mut sink,
        &OfflineBundleBudget::default(),
    )
    .expect("incomplete ordinary export");
    assert_eq!(receipt.completion, ProofCompletion::Incomplete);
    assert!(!sink.bytes.is_empty());

    let mut complete_source = MemoryExportSource::positive(&selector, ProofCompletion::Complete);
    let mut sink = VecSink {
        bytes: Vec::new(),
        failure: None,
    };
    let error = stream_http_export(
        &auth,
        &mut complete_source,
        &mut sink,
        &OfflineBundleBudget::default(),
    )
    .expect_err("ordinary writer cannot receive complete evidence");
    assert_eq!(error, HttpExportError::CompletionNotAuthorized);
    assert_eq!(complete_source.probes, 1);
    assert!(sink.bytes.is_empty());
}

#[test]
fn mismatched_assembled_evidence_is_refused_before_first_output_byte() {
    let (selector, body, request) = positive_parts();
    let auth = authorization(
        &request,
        &body,
        Some(HttpExportEntitlement::FullDomainAudit),
    );
    for mutation in 0..6u8 {
        let mut source = MemoryExportSource::positive(&selector, ProofCompletion::Complete);
        match mutation {
            0 => {
                source.manifest = manifest_for(
                    &HttpExportSelector {
                        seq: selector.seq.saturating_add(1),
                        ..selector.clone()
                    },
                    [0xd0; 16],
                )
            }
            1 => {
                source.manifest = manifest_for(
                    &HttpExportSelector {
                        subject: typed_id(0x99),
                        ..selector.clone()
                    },
                    [0xd0; 16],
                )
            }
            2 => source.profile = Profile::Strict,
            3 => {
                source.manifest = manifest_for(
                    &HttpExportSelector {
                        result: typed_id(0x98),
                        ..selector.clone()
                    },
                    [0xd0; 16],
                )
            }
            4 => source.manifest = manifest_for(&selector, [0xee; 16]),
            _ => {
                if let Some(byte) = source.manifest.get_mut(11) {
                    *byte = 15;
                }
            }
        }
        let mut sink = VecSink {
            bytes: Vec::new(),
            failure: None,
        };
        let error = stream_http_export(
            &auth,
            &mut source,
            &mut sink,
            &OfflineBundleBudget::default(),
        )
        .expect_err("mismatched evidence");
        assert!(
            matches!(
                error,
                HttpExportError::InvalidEvidence { .. } | HttpExportError::EvidenceWire(_)
            ),
            "mutation {mutation}: {error:?}"
        );
        assert!(sink.bytes.is_empty(), "mutation {mutation}");
    }
}

#[test]
fn authorized_absence_and_response_sink_failure_are_exact_and_not_retried() {
    let (selector, body, request) = positive_parts();
    let auth = authorization(
        &request,
        &body,
        Some(HttpExportEntitlement::FullDomainAudit),
    );
    let mut absent = MemoryExportSource::positive(&selector, ProofCompletion::Complete);
    absent.outcome = Err(HttpExportError::ExportUnavailable);
    let mut sink = VecSink {
        bytes: Vec::new(),
        failure: None,
    };
    let error = stream_http_export(
        &auth,
        &mut absent,
        &mut sink,
        &OfflineBundleBudget::default(),
    )
    .expect_err("authorized absence");
    assert_eq!(error, HttpExportError::ExportUnavailable);
    assert_eq!(absent.probes, 1);
    assert!(sink.bytes.is_empty());

    let mut source = MemoryExportSource::positive(&selector, ProofCompletion::Complete);
    let mut failing_sink = VecSink {
        bytes: Vec::new(),
        failure: Some(StorageFailure::Busy),
    };
    let error = stream_http_export(
        &auth,
        &mut source,
        &mut failing_sink,
        &OfflineBundleBudget::default(),
    )
    .expect_err("sink failure");
    assert_eq!(
        error,
        HttpExportError::Bundle(
            pqvcs_server_core::offline_bundle::OfflineBundleError::Storage(StorageFailure::Busy)
        )
    );
    assert_eq!(source.probes, 1);
}

#[derive(Debug)]
struct MemorySpool {
    staged: Vec<u8>,
    published: Option<Vec<u8>>,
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
        read_slice_at(&self.staged, offset, buf)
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
        let Some(published) = &self.published else {
            return Err(StorageFailure::NotFound);
        };
        read_slice_at(published, offset, buf)
    }

    fn discard_staged(&mut self) -> Result<(), StorageFailure> {
        self.staged.clear();
        Ok(())
    }
}

fn read_slice_at(bytes: &[u8], offset: u64, buf: &mut [u8]) -> Result<usize, StorageFailure> {
    let offset = usize::try_from(offset).map_err(|_| StorageFailure::OutOfRange)?;
    if offset >= bytes.len() {
        return Err(StorageFailure::OutOfRange);
    }
    let count = bytes.len().saturating_sub(offset).min(buf.len());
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

#[test]
fn free_offline_equivalent_exports_without_any_http_host_or_permit() {
    let selector = selector();
    let manifest = manifest_for(&selector, [0xd0; 16]);
    let input = bundle_input(&manifest, Some(&b"land-receipt"[..]), selector.profile);
    let mut spool = MemorySpool {
        staged: Vec::new(),
        published: None,
    };

    let receipt = export_offline_bundle(&mut spool, &input, &OfflineBundleBudget::default())
        .expect("host-free offline export");
    assert_eq!(
        spool.published.as_ref().map(Vec::len),
        Some(usize::try_from(receipt.byte_len).expect("len"))
    );
    assert_eq!(receipt.manifest_hash.len(), 48);
}
