use pqvcs_kernel::store::fs::BATCH_CHUNK_SIZE;
use pqvcs_kernel::store::pack;
use std::collections::HashSet;
use std::sync::atomic::AtomicUsize;

use std::fs::{self, File, OpenOptions};

use std::io::{self, Read};

use std::path::{Path, PathBuf};

use std::sync::atomic::Ordering;

use std::sync::{Mutex, PoisonError};

use pqvcs_kernel::store::ObjectStore;

use pqvcs_kernel::atomic_rename;

use pqvcs_kernel::error::KernelError;

use pqvcs_kernel::hash::{HashAlgorithm, ObjectId};

use pqvcs_kernel::store::fs::{
    batch_get_hook, create_temp, create_temp_with, is_existing_regular_file,
    publish_immutable_object_with, read_object_from, record_missing_parents, run_bounded_parallel,
    synced, write_atomically, FsStore, MAX_OBJECT_LEN, TEMP_PREFIX,
};
#[cfg(target_os = "linux")]
use pqvcs_kernel::store::fs::{sync_data_hook, syncfs_hook, LINUX_SYNCFS_THRESHOLD};

use pqvcs_kernel_test_support::unit_test_dir::TestDir;

use std::cell::RefCell;

static CWD_LOCK: Mutex<()> = Mutex::new(());

struct CountingReader<R> {
    inner: R,
    reads: usize,
}

impl<R> CountingReader<R> {
    fn new(inner: R) -> Self {
        Self { inner, reads: 0 }
    }
}

impl<R: Read> Read for CountingReader<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        self.reads += 1;
        self.inner.read(buf)
    }
}

struct ChunkedReader<'a> {
    data: &'a [u8],
    chunk_size: usize,
    reads: usize,
}

impl<'a> ChunkedReader<'a> {
    fn new(data: &'a [u8], chunk_size: usize) -> Self {
        Self {
            data,
            chunk_size,
            reads: 0,
        }
    }
}

impl Read for ChunkedReader<'_> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        self.reads += 1;
        let n = self.data.len().min(buf.len()).min(self.chunk_size);
        buf[..n].copy_from_slice(&self.data[..n]);
        self.data = &self.data[n..];
        Ok(n)
    }
}

struct InterruptedReader<'a> {
    data: &'a [u8],
    interrupt_every_other: bool,
    step: usize,
}

impl Read for InterruptedReader<'_> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        self.step += 1;
        if self.interrupt_every_other && self.step % 2 == 1 {
            return Err(io::Error::new(
                io::ErrorKind::Interrupted,
                "simulated EINTR",
            ));
        }
        let n = self.data.len().min(buf.len()).min(16);
        buf[..n].copy_from_slice(&self.data[..n]);
        self.data = &self.data[n..];
        Ok(n)
    }
}

struct CwdGuard(PathBuf);

impl CwdGuard {
    fn enter(path: &Path) -> Self {
        let original = std::env::current_dir().unwrap();
        std::env::set_current_dir(path).unwrap();
        Self(original)
    }
}

impl Drop for CwdGuard {
    fn drop(&mut self) {
        std::env::set_current_dir(&self.0).unwrap();
    }
}

fn encoded_blob(payload: &[u8]) -> Vec<u8> {
    use pqvcs_kernel::encoding::Canonical;
    pqvcs_kernel::object::Blob {
        content: payload.to_vec(),
    }
    .encode()
    .unwrap()
}

fn assert_no_temp_files(root: &Path) {
    let objects = root.join("objects");
    if !objects.exists() {
        return;
    }
    let mut stack = vec![objects];
    while let Some(dir) = stack.pop() {
        for entry in fs::read_dir(&dir).unwrap() {
            let entry = entry.unwrap();
            let path = entry.path();
            if path.is_dir() {
                stack.push(path);
            } else {
                let name = entry.file_name();
                let name = name.to_string_lossy();
                assert!(
                    !name.starts_with(TEMP_PREFIX),
                    "leftover temp file: {}",
                    path.display()
                );
            }
        }
    }
}

mod batch_delegation;
mod batch_tests;
mod part_1;
mod part_2;
mod snapshot_tests;
