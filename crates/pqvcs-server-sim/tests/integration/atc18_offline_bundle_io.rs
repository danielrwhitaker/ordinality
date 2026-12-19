use crate::common::{b, list};
// Feature: m4-server-core, Property AT-13: malformed kind-2 offline bundles fail at exact streaming framing positions with bounded work.
// Feature: m4-server-core, Property AT-18: local proof export publishes only a complete independently reread object and propagates storage faults without replacement.
// Feature: m4-server-core, Property AT-C18: profile substitution and stale/no-replace publication cannot turn an offline proof read into unauthorized success.

use pqvcs_server_core::config::Profile;
use pqvcs_server_core::error::StorageFailure;
use pqvcs_server_core::offline_bundle::{
    export_offline_bundle, read_offline_capsule, stream_capsule_item, stream_encode_capsule,
    OfflineBundleBudget, OfflineBundleChunkSink, OfflineBundleError, OfflineBundleExportSpool,
    OfflineBundleInput, OfflineBundleSectionInput, StorageObjectBytes,
};
use pqvcs_server_core::physical_disposal::PhysicalDisposalFs;
use pqvcs_server_core::storage::{PublishMode, PublishReceipt, StorageFs, StoragePath};
use pqvcs_server_core::wire::WireErrorKind;
use pqvcs_server_sim::{SimFs, SimStorageOperation};

fn u64be(value: u64) -> Vec<u8> {
    value.to_be_bytes().to_vec()
}

fn id(fill: u8) -> Vec<u8> {
    let mut out = b(b"sha384");
    out.extend(b(&[fill; 48]));
    out
}

fn manifest(subject_kind: u64) -> Vec<u8> {
    let mut out = u64be(subject_kind);
    out.extend(b(&[0xd0; 16]));
    out.extend(b(&[0xa0; 16]));
    out.extend(id(0x10));
    out.extend(id(0x11));
    out.extend(u64be(41));
    out.extend(u64be(6));
    out.extend(list(&[id(1), id(2)]));
    out.extend(list(&[id(3)]));
    out
}

fn input_for<'a>(
    manifest_bytes: &'a [u8],
    strict_items: Vec<&'a [u8]>,
    profile: Profile,
) -> OfflineBundleInput<'a> {
    let mut sections = Vec::new();
    for kind in 1..=12u64 {
        let items = match kind {
            1 => vec![&b"land-receipt"[..]],
            6 => vec![&b"occurrence-preimage"[..], &b"closure-preimage"[..]],
            11 => strict_items.clone(),
            12 => vec![&b"raw-reference"[..]],
            _ => Vec::new(),
        };
        sections.push(OfflineBundleSectionInput { kind, items });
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

/// Storage-backed spool adapter used by the deterministic integration tests.
/// The core sees only the local spool trait; the adapter owns SimFs paths and
/// never uses a network seam.
#[derive(Debug)]
struct SimFsSpool {
    fs: SimFs,
    target: StoragePath,
    temporary: StoragePath,
    staged: Vec<u8>,
    created_temporary: bool,
    published_len: Option<u64>,
}

impl SimFsSpool {
    fn new(target: &str) -> Self {
        let target = StoragePath::parse(target.as_bytes()).expect("valid target");
        let temporary = StoragePath::parse(
            format!("{}.tmp", String::from_utf8_lossy(&target.as_bytes())).as_bytes(),
        )
        .expect("valid temporary");
        Self {
            fs: SimFs::new(),
            target,
            temporary,
            staged: Vec::new(),
            created_temporary: false,
            published_len: None,
        }
    }

    fn into_fs(self) -> SimFs {
        self.fs
    }
}

impl OfflineBundleChunkSink for SimFsSpool {
    fn write_chunk(&mut self, bytes: &[u8]) -> Result<(), StorageFailure> {
        self.staged.extend_from_slice(bytes);
        Ok(())
    }
}

impl OfflineBundleExportSpool for SimFsSpool {
    fn sync_data(&mut self) -> Result<(), StorageFailure> {
        if !self.created_temporary {
            self.fs.create_exclusive(&self.temporary, &self.staged)?;
            self.created_temporary = true;
        }
        self.fs.sync_dir(&self.temporary.parent())
    }

    fn staged_len(&mut self) -> Result<u64, StorageFailure> {
        u64::try_from(self.staged.len()).map_err(|_| StorageFailure::BoundsExceeded)
    }

    fn read_staged_at(&mut self, offset: u64, buf: &mut [u8]) -> Result<usize, StorageFailure> {
        self.fs.read_at(&self.temporary, offset, buf)
    }

    fn publish_no_replace(&mut self) -> Result<PublishReceipt, StorageFailure> {
        let receipt = self
            .fs
            .publish(&self.target, &self.staged, PublishMode::NoReplace)?;
        self.published_len =
            Some(u64::try_from(self.staged.len()).map_err(|_| StorageFailure::BoundsExceeded)?);
        Ok(receipt)
    }

    fn sync_parent(&mut self) -> Result<(), StorageFailure> {
        self.fs.sync_dir(&self.target.parent())
    }

    fn read_published_at(&mut self, offset: u64, buf: &mut [u8]) -> Result<usize, StorageFailure> {
        self.fs.read_at(&self.target, offset, buf)
    }

    fn discard_staged(&mut self) -> Result<(), StorageFailure> {
        if !self.created_temporary {
            self.staged.clear();
            return Ok(());
        }
        let metadata = match self.fs.stat(&self.temporary) {
            Ok(metadata) => metadata,
            Err(StorageFailure::NotFound) => return Ok(()),
            Err(failure) => return Err(failure),
        };
        self.fs
            .unlink_expected(&self.temporary, metadata.generation, metadata.fence)?;
        self.staged.clear();
        Ok(())
    }
}

#[test]
fn storage_export_rereads_exact_published_capsule_without_network_fallback() {
    let manifest = manifest(1);
    let input = input_for(&manifest, Vec::new(), Profile::Default);
    let mut spool = SimFsSpool::new("exports/proof.pqcap");
    let receipt = export_offline_bundle(&mut spool, &input, &OfflineBundleBudget::default())
        .expect("export must complete");
    assert_eq!(spool.published_len, Some(receipt.byte_len));

    let mut fs = spool.into_fs();
    let target = StoragePath::parse(b"exports/proof.pqcap").expect("target");
    let mut bytes = StorageObjectBytes::new(&mut fs, &target, receipt.byte_len);
    let index = read_offline_capsule(
        &mut bytes,
        Profile::Default,
        &OfflineBundleBudget::default(),
    )
    .expect("published object independently rereads");
    assert_eq!(index.bundle_digest, receipt.bundle_digest);
    assert_eq!(index.manifest.seq, 41);
    assert_eq!(index.section(6).expect("preimage section").items.len(), 2);

    #[derive(Debug)]
    struct VecSink(Vec<u8>);
    impl OfflineBundleChunkSink for VecSink {
        fn write_chunk(&mut self, bytes: &[u8]) -> Result<(), StorageFailure> {
            self.0.extend_from_slice(bytes);
            Ok(())
        }
    }
    let mut sink = VecSink(Vec::new());
    let mut bytes = StorageObjectBytes::new(&mut fs, &target, receipt.byte_len);
    stream_capsule_item(&mut bytes, &index, 6, 0, &mut sink, 5).expect("stream one item");
    assert_eq!(sink.0, b"occurrence-preimage");
}

#[test]
fn storage_read_fault_is_exact_and_never_implicitly_retried_over_network() {
    let manifest = manifest(1);
    let input = input_for(&manifest, Vec::new(), Profile::Default);
    let bytes = encoded(&input);
    let target = StoragePath::parse(b"exports/faulty.pqcap").expect("target");
    let mut fs = SimFs::new();
    fs.publish(&target, &bytes, PublishMode::NoReplace)
        .expect("seed");
    fs.inject_failure(SimStorageOperation::ReadAt, StorageFailure::Busy);
    let len = u64::try_from(bytes.len()).expect("len");
    let mut object = StorageObjectBytes::new(&mut fs, &target, len);
    let error = read_offline_capsule(
        &mut object,
        Profile::Default,
        &OfflineBundleBudget::default(),
    )
    .expect_err("injected local storage failure");
    assert_eq!(error, OfflineBundleError::Storage(StorageFailure::Busy));
}

#[test]
fn no_replace_conflict_keeps_the_prior_verified_bytes() {
    let old = b"old complete verified capsule".to_vec();
    let target = StoragePath::parse(b"exports/conflict.pqcap").expect("target");
    let mut spool = SimFsSpool::new("exports/conflict.pqcap");
    spool
        .fs
        .publish(&target, &old, PublishMode::NoReplace)
        .expect("old object");
    let manifest = manifest(1);
    let input = input_for(&manifest, Vec::new(), Profile::Default);
    let error = export_offline_bundle(&mut spool, &input, &OfflineBundleBudget::default())
        .expect_err("publication conflict");
    assert_eq!(
        error,
        OfflineBundleError::Storage(StorageFailure::AlreadyExists)
    );

    let mut fs = spool.into_fs();
    let mut got = vec![0u8; old.len()];
    let count = fs.read_at(&target, 0, &mut got).expect("read old object");
    assert_eq!(count, old.len());
    assert_eq!(got, old);
}

#[test]
fn malformed_or_substituted_profile_input_never_reads_as_success() {
    let manifest = manifest(1);
    let default_input = input_for(&manifest, Vec::new(), Profile::Default);
    let default_bytes = encoded(&default_input);
    let strict_len = u64::try_from(default_bytes.len()).expect("len");
    let target = StoragePath::parse(b"exports/profile.pqcap").expect("target");
    let mut fs = SimFs::new();
    fs.publish(&target, &default_bytes, PublishMode::NoReplace)
        .expect("publish");
    let mut object = StorageObjectBytes::new(&mut fs, &target, strict_len);
    let error = read_offline_capsule(
        &mut object,
        Profile::Strict,
        &OfflineBundleBudget::default(),
    )
    .expect_err("default-only empty strict section");
    assert!(matches!(
        error,
        OfflineBundleError::IncompleteEvidence {
            field: "strictSection",
            ..
        }
    ));

    let mut trailing = default_bytes.clone();
    trailing.push(0xaa);
    let trailing_target = StoragePath::parse(b"exports/trailing.pqcap").expect("target");
    fs.publish(&trailing_target, &trailing, PublishMode::NoReplace)
        .expect("publish trailing");
    let trailing_len = u64::try_from(trailing.len()).expect("len");
    let mut object = StorageObjectBytes::new(&mut fs, &trailing_target, trailing_len);
    let error = read_offline_capsule(
        &mut object,
        Profile::Default,
        &OfflineBundleBudget::default(),
    )
    .expect_err("trailing byte");
    assert!(matches!(
        error,
        OfflineBundleError::Wire(error) if error.kind == WireErrorKind::TrailingBytes
    ));
}

#[test]
fn strict_profile_bundle_reads_strictly_and_manifest_hash_is_checked() {
    let manifest = manifest(1);
    let strict_input = input_for(
        &manifest,
        vec![&b"independent-strict-head"[..]],
        Profile::Strict,
    );
    let bytes = encoded(&strict_input);
    let target = StoragePath::parse(b"exports/strict.pqcap").expect("target");
    let mut fs = SimFs::new();
    fs.publish(&target, &bytes, PublishMode::NoReplace)
        .expect("publish");
    let len = u64::try_from(bytes.len()).expect("len");
    let mut object = StorageObjectBytes::new(&mut fs, &target, len);
    let index = read_offline_capsule(
        &mut object,
        Profile::Strict,
        &OfflineBundleBudget::default(),
    )
    .expect("strict bundle");
    assert_eq!(index.strict_item_count(), 1);

    let mut corrupted = bytes.clone();
    let hash_at = 17usize + 8 + 4 + manifest.len() + 4;
    if let Some(byte) = corrupted.get_mut(hash_at) {
        *byte = byte.wrapping_add(1);
    }
    let corrupted_target = StoragePath::parse(b"exports/corrupted.pqcap").expect("target");
    fs.publish(&corrupted_target, &corrupted, PublishMode::NoReplace)
        .expect("publish corrupted");
    let corrupted_len = u64::try_from(corrupted.len()).expect("len");
    let mut object = StorageObjectBytes::new(&mut fs, &corrupted_target, corrupted_len);
    let error = read_offline_capsule(
        &mut object,
        Profile::Strict,
        &OfflineBundleBudget::default(),
    )
    .expect_err("manifest hash substitution");
    assert!(matches!(
        error,
        OfflineBundleError::Wire(error)
            if error.kind == WireErrorKind::ScopeMismatch && error.field == "manifestHash"
    ));
}
