//! In-memory object store overlay for ephemeral working-copy scans.
//!
//! Used by pre-mutation proof capture and read-only undo dry-runs so newly
//! scanned chunks, trees, changes, and views stay in memory without touching
//! `.sor/objects`.

use std::cell::RefCell;
use std::collections::HashMap;
use std::fmt;

use pqvcs_kernel::hash::{HashAlgorithm, ObjectId};
use pqvcs_kernel::store::{MemoryStore, ObjectStore};
use pqvcs_kernel::KernelError;

/// In-memory overlay over a backing [`ObjectStore`]. New objects written while
/// scanning are held only in memory unless [`Self::persist`] is called;
/// existing repository objects are read through the backing store.
pub struct ScanOverlayStore<'a> {
    backing: &'a dyn ObjectStore,
    memory: MemoryStore,
    written: RefCell<HashMap<ObjectId, Vec<u8>>>,
}

impl<'a> ScanOverlayStore<'a> {
    /// Creates an empty overlay over the repository object store.
    pub fn new(backing: &'a dyn ObjectStore, alg: HashAlgorithm) -> Self {
        Self {
            backing,
            memory: MemoryStore::new(alg),
            written: RefCell::new(HashMap::new()),
        }
    }

    /// Writes every object captured in memory into the backing immutable store.
    pub fn persist(&self) -> Result<(), KernelError> {
        for bytes in self.written.borrow().values() {
            self.backing.put(bytes)?;
        }
        Ok(())
    }
}

impl fmt::Debug for ScanOverlayStore<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ScanOverlayStore")
            .field("memory", &self.memory)
            .field("written", &self.written.borrow().len())
            .finish_non_exhaustive()
    }
}

impl ObjectStore for ScanOverlayStore<'_> {
    fn put(&self, encoded: &[u8]) -> Result<ObjectId, KernelError> {
        let id = self.memory.put(encoded)?;
        self.written
            .borrow_mut()
            .insert(id.clone(), encoded.to_vec());
        Ok(id)
    }

    fn get(&self, id: &ObjectId) -> Result<Vec<u8>, KernelError> {
        match self.memory.get(id) {
            Ok(bytes) => Ok(bytes),
            Err(KernelError::NotFound(_)) => self.backing.get(id),
            Err(error) => Err(error),
        }
    }

    fn contains(&self, id: &ObjectId) -> Result<bool, KernelError> {
        Ok(self.memory.contains(id)? || self.backing.contains(id)?)
    }
}
