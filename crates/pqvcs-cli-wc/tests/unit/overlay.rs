use pqvcs_kernel::hash::{HashAlgorithm, ObjectId};
use pqvcs_kernel::store::{FsStore, ObjectStore, PreparedObject};
use pqvcs_kernel::KernelError;
use std::cell::Cell;
use std::fs;
use std::path::PathBuf;

use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::history::ChangeId;
use pqvcs_kernel::object::{Blob, Chunk};
use pqvcs_kernel::store::MemoryStore;

use pqvcs_cli_wc::wc::overlay::ScanOverlayStore;

struct TempStoreDir(PathBuf);

impl TempStoreDir {
    fn new(label: &str) -> Self {
        let dir = pqvcs_cli_core::test_tmp::temp_root().join(format!(
            "pqvcs-overlay-{label}-{}",
            hex::encode(ChangeId::random().unwrap().0)
        ));
        fs::create_dir_all(&dir).unwrap();
        Self(dir)
    }
}

impl Drop for TempStoreDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

struct BatchSpyStore {
    inner: MemoryStore,
    single_puts: Cell<usize>,
    batch_puts: Cell<usize>,
    batch_items: Cell<usize>,
    prepared_batch_puts: Cell<usize>,
    prepared_batch_items: Cell<usize>,
}

impl BatchSpyStore {
    fn new(alg: HashAlgorithm) -> Self {
        Self {
            inner: MemoryStore::new(alg),
            single_puts: Cell::new(0),
            batch_puts: Cell::new(0),
            batch_items: Cell::new(0),
            prepared_batch_puts: Cell::new(0),
            prepared_batch_items: Cell::new(0),
        }
    }
}

impl ObjectStore for BatchSpyStore {
    fn put(&self, encoded: &[u8]) -> Result<ObjectId, KernelError> {
        self.single_puts.set(self.single_puts.get() + 1);
        self.inner.put(encoded)
    }

    fn get(&self, id: &ObjectId) -> Result<Vec<u8>, KernelError> {
        self.inner.get(id)
    }

    fn contains(&self, id: &ObjectId) -> Result<bool, KernelError> {
        self.inner.contains(id)
    }

    fn put_batch(&self, encoded: &[&[u8]]) -> Result<Vec<ObjectId>, KernelError> {
        self.batch_puts.set(self.batch_puts.get() + 1);
        self.batch_items.set(self.batch_items.get() + encoded.len());
        self.inner.put_batch(encoded)
    }

    fn put_prepared_batch(
        &self,
        objects: Vec<PreparedObject>,
    ) -> Result<Vec<ObjectId>, KernelError> {
        self.prepared_batch_puts
            .set(self.prepared_batch_puts.get() + 1);
        self.prepared_batch_items
            .set(self.prepared_batch_items.get() + objects.len());
        self.inner.put_prepared_batch(objects)
    }
}

fn encoded_blob(data: &[u8]) -> Vec<u8> {
    Blob {
        content: data.to_vec(),
    }
    .encode()
    .unwrap()
}

fn encoded_chunk(data: &[u8]) -> Vec<u8> {
    Chunk {
        content: data.to_vec(),
    }
    .encode()
    .unwrap()
}

#[test]
fn put_validates_object_bytes_and_stores_single_copy() {
    let backing = MemoryStore::new(HashAlgorithm::Sha384);
    let overlay = ScanOverlayStore::new(&backing, HashAlgorithm::Sha384);

    let err = overlay.put(b"not-a-valid-canonical-object").unwrap_err();
    assert!(matches!(err, KernelError::Decode(_)), "got {err:?}");
    assert!(overlay.written.borrow().is_empty());

    let bytes = encoded_blob(b"hello overlay");
    let id1 = overlay.put(&bytes).unwrap();
    let id2 = overlay.put(&bytes).unwrap();
    assert_eq!(id1, id2);
    assert_eq!(overlay.written.borrow().len(), 1);
    assert_eq!(overlay.get(&id1).unwrap(), bytes);
    assert!(overlay.contains(&id1).unwrap());
    assert!(!backing.contains(&id1).unwrap());
}

#[test]
fn reads_overlay_before_backing_on_get_and_contains() {
    let backing = MemoryStore::new(HashAlgorithm::Sha384);
    let backing_bytes = encoded_blob(b"already-persisted");
    let backing_id = backing.put(&backing_bytes).unwrap();

    let overlay = ScanOverlayStore::new(&backing, HashAlgorithm::Sha384);
    let overlay_bytes = encoded_chunk(b"ephemeral-overlay");
    let overlay_id = overlay.put(&overlay_bytes).unwrap();

    assert!(overlay.contains(&overlay_id).unwrap());
    assert_eq!(overlay.get(&overlay_id).unwrap(), overlay_bytes);
    assert!(overlay.contains(&backing_id).unwrap());
    assert_eq!(overlay.get(&backing_id).unwrap(), backing_bytes);

    let missing_id = ObjectId::of_encoded(HashAlgorithm::Sha384, &encoded_blob(b"missing"));
    assert!(!overlay.contains(&missing_id).unwrap());
    assert!(matches!(
        overlay.get(&missing_id),
        Err(KernelError::NotFound(_))
    ));
}

#[test]
fn put_skips_already_backed_objects_after_validating() {
    let backing = BatchSpyStore::new(HashAlgorithm::Sha384);
    let existing_bytes = encoded_blob(b"already-in-backing");
    let existing_id = backing.put(&existing_bytes).unwrap();
    let overlay = ScanOverlayStore::new(&backing, HashAlgorithm::Sha384);

    // Corrupt bytes still fail fast even when overlay is empty.
    let err = overlay.put(b"corrupt-object").unwrap_err();
    assert!(matches!(err, KernelError::Decode(_)), "got {err:?}");

    // Valid already-backed object returns its ID and leaves `written` empty.
    let got_id = overlay.put(&existing_bytes).unwrap();
    assert_eq!(got_id, existing_id);
    assert!(overlay.written.borrow().is_empty());
    assert!(overlay.contains(&existing_id).unwrap());
    assert_eq!(overlay.get(&existing_id).unwrap(), existing_bytes);

    // Persisting an empty overlay makes zero batch calls.
    let target = BatchSpyStore::new(HashAlgorithm::Sha384);
    overlay.persist_into(&target).unwrap();
    assert_eq!(target.single_puts.get(), 0);
    assert_eq!(target.batch_puts.get(), 0);
    assert_eq!(target.prepared_batch_puts.get(), 0);
}

#[test]
fn persist_and_persist_into_forward_through_put_prepared_batch() {
    let backing = BatchSpyStore::new(HashAlgorithm::Sha384);
    let overlay = ScanOverlayStore::new(&backing, HashAlgorithm::Sha384);
    let id_a = overlay.put(&encoded_blob(b"obj-a")).unwrap();
    let id_b = overlay.put(&encoded_chunk(b"obj-b")).unwrap();

    let target = BatchSpyStore::new(HashAlgorithm::Sha384);
    overlay.persist_into(&target).unwrap();
    assert_eq!(target.single_puts.get(), 0);
    assert_eq!(target.batch_puts.get(), 0);
    assert_eq!(target.batch_items.get(), 0);
    assert_eq!(target.prepared_batch_puts.get(), 1);
    assert_eq!(target.prepared_batch_items.get(), 2);
    assert!(target.contains(&id_a).unwrap());
    assert!(target.contains(&id_b).unwrap());

    overlay.persist().unwrap();
    assert_eq!(backing.single_puts.get(), 0);
    assert_eq!(backing.batch_puts.get(), 0);
    assert_eq!(backing.batch_items.get(), 0);
    assert_eq!(backing.prepared_batch_puts.get(), 1);
    assert_eq!(backing.prepared_batch_items.get(), 2);
    assert!(backing.contains(&id_a).unwrap());
    assert!(backing.contains(&id_b).unwrap());
}

#[test]
fn persist_to_fs_and_batch_persist_into_fs_store_durably() {
    let dir = TempStoreDir::new("fs-batch");
    let fs_store = FsStore::new(&dir.0, HashAlgorithm::Sha384);

    // Dropping an overlay without persisting creates nothing under objects/.
    {
        let ephemeral = ScanOverlayStore::new(&fs_store, HashAlgorithm::Sha384);
        let id = ephemeral.put(&encoded_blob(b"never-persisted")).unwrap();
        assert!(ephemeral.contains(&id).unwrap());
    }
    assert!(!dir.0.join("objects").exists());

    // persist_to_fs flushes all buffered objects via FsStore::batch().
    let overlay = ScanOverlayStore::new(&fs_store, HashAlgorithm::Sha384);
    let mut expected = Vec::new();
    for idx in 0..12u32 {
        let bytes = encoded_blob(format!("batch-object-{idx}").as_bytes());
        let id = overlay.put(&bytes).unwrap();
        expected.push((id, bytes));
    }
    overlay.persist_to_fs(&fs_store).unwrap();
    for (id, bytes) in &expected {
        assert!(fs_store.contains(id).unwrap());
        assert_eq!(&fs_store.get(id).unwrap(), bytes);
    }

    // persist_into(&batch) can share a single FsStoreBatch with extra objects.
    let overlay2 = ScanOverlayStore::new(&fs_store, HashAlgorithm::Sha384);
    let extra_a = encoded_chunk(b"shared-batch-a");
    let extra_b = encoded_chunk(b"shared-batch-b");
    let id_a = overlay2.put(&extra_a).unwrap();
    let batch = fs_store.batch();
    overlay2.persist_into(&batch).unwrap();
    let id_b = batch.put(&extra_b).unwrap();
    batch.finish().unwrap();

    assert_eq!(fs_store.get(&id_a).unwrap(), extra_a);
    assert_eq!(fs_store.get(&id_b).unwrap(), extra_b);

    // DetachedOverlay outlives the backing store reference and persists via put_prepared_batch.
    let detached_bytes = encoded_blob(b"detached-overlay-object");
    let (detached_id, detached) = {
        let ephemeral_backing = MemoryStore::new(HashAlgorithm::Sha384);
        let overlay3 = ScanOverlayStore::new(&ephemeral_backing, HashAlgorithm::Sha384);
        let id = overlay3.put(&detached_bytes).unwrap();
        (id, overlay3.into_detached())
    };
    let target = BatchSpyStore::new(HashAlgorithm::Sha384);
    detached.persist_into(&target).unwrap();
    assert_eq!(target.prepared_batch_puts.get(), 1);
    assert_eq!(target.batch_puts.get(), 0);
    assert_eq!(target.get(&detached_id).unwrap(), detached_bytes);
}
