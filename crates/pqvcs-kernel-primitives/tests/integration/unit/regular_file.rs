use std::io::Read;
use std::path::Path;

#[cfg(unix)]
use pqvcs_kernel_primitives::regular_file::read_bounded_following_symlinks;
use pqvcs_kernel_primitives::regular_file::{
    open_read_only, open_with_metadata, read_bounded, read_bounded_from_file,
    read_bounded_from_reader, BoundedFile,
};
use std::fs;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};

static NEXT_ID: AtomicU64 = AtomicU64::new(0);

struct TempDir(PathBuf);

impl TempDir {
    fn new() -> Self {
        let id = NEXT_ID.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "pqvcs-regular-file-test-{}-{id}",
            std::process::id()
        ));
        fs::create_dir_all(&dir).unwrap();
        Self(dir)
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

#[test]
fn read_bounded_handles_regular_missing_oversized_and_dir() {
    let dir = TempDir::new();
    let file = dir.path().join("data");
    fs::write(&file, b"hello").unwrap();

    assert_eq!(
        read_bounded(&file, 5).unwrap(),
        BoundedFile::Bytes(b"hello".to_vec())
    );
    assert_eq!(read_bounded(&file, 4).unwrap(), BoundedFile::TooLarge);
    assert_eq!(
        read_bounded(&dir.path().join("missing"), 16).unwrap(),
        BoundedFile::NotFound
    );
    assert_eq!(
        read_bounded(dir.path(), 16).unwrap(),
        BoundedFile::NotRegular
    );
}

#[test]
fn open_with_metadata_returns_length_and_rejects_directories() {
    let dir = TempDir::new();
    let file = dir.path().join("data");
    fs::write(&file, b"hello world").unwrap();

    let (mut opened, metadata) = open_with_metadata(&file, false).unwrap();
    assert!(metadata.is_file());
    assert_eq!(metadata.len(), 11);
    let mut buf = Vec::new();
    opened.read_to_end(&mut buf).unwrap();
    assert_eq!(buf, b"hello world");

    assert!(open_with_metadata(dir.path(), false).is_err());
}

#[cfg(unix)]
#[test]
fn read_bounded_rejects_fifo_and_symlinks_without_blocking() {
    use std::os::unix::fs::symlink;

    let dir = TempDir::new();
    let regular = dir.path().join("regular");
    fs::write(&regular, b"ok").unwrap();
    let link_to_regular = dir.path().join("link-regular");
    symlink(&regular, &link_to_regular).unwrap();

    let fifo = dir.path().join("fifo");
    let status = std::process::Command::new("mkfifo")
        .args(["-m", "0600"])
        .arg(&fifo)
        .status()
        .expect("invoke mkfifo");
    assert!(status.success(), "mkfifo failed for {}", fifo.display());
    let link_to_fifo = dir.path().join("link-fifo");
    symlink(&fifo, &link_to_fifo).unwrap();
    let link_to_dev = dir.path().join("link-dev");
    symlink("/dev/null", &link_to_dev).unwrap();

    assert_eq!(read_bounded(&fifo, 16).unwrap(), BoundedFile::NotRegular);
    assert_eq!(
        read_bounded(&link_to_regular, 16).unwrap(),
        BoundedFile::NotRegular
    );
    assert_eq!(
        read_bounded(&link_to_fifo, 16).unwrap(),
        BoundedFile::NotRegular
    );
    assert_eq!(
        read_bounded(&link_to_dev, 16).unwrap(),
        BoundedFile::NotRegular
    );

    assert_eq!(
        read_bounded_following_symlinks(&link_to_regular, 16).unwrap(),
        BoundedFile::Bytes(b"ok".to_vec())
    );
    assert_eq!(
        read_bounded_following_symlinks(&fifo, 16).unwrap(),
        BoundedFile::NotRegular
    );
    assert_eq!(
        read_bounded_following_symlinks(&link_to_fifo, 16).unwrap(),
        BoundedFile::NotRegular
    );
    assert_eq!(
        read_bounded_following_symlinks(&link_to_dev, 16).unwrap(),
        BoundedFile::NotRegular
    );
}

#[test]
fn read_bounded_from_file_enforces_exact_cap_and_handles_stale_or_missing_hints() {
    let dir = TempDir::new();
    let file_path = dir.path().join("payload");
    let payload = vec![0xAB; 7_819];
    fs::write(&file_path, &payload).unwrap();

    // Exact cap succeeds with len + 1 capacity and no reallocation.
    let file = open_read_only(&file_path).unwrap();
    let bytes = read_bounded_from_file(file, Some(payload.len() as u64), 7_819)
        .unwrap()
        .expect("exact cap should succeed");
    assert_eq!(bytes, payload);
    assert_eq!(bytes.capacity(), payload.len() + 1);

    // Exceeding max_bytes by 1 byte is rejected with accurate size_hint.
    let file = open_read_only(&file_path).unwrap();
    assert_eq!(
        read_bounded_from_file(file, Some(payload.len() as u64), 7_818).unwrap(),
        None
    );

    // Exceeding max_bytes by 1 byte is rejected even with a stale smaller hint
    // (simulating concurrent growth after metadata()).
    let file = open_read_only(&file_path).unwrap();
    assert_eq!(
        read_bounded_from_file(file, Some(7_818), 7_818).unwrap(),
        None
    );

    // Missing size_hint queries file.metadata() and still preallocates + rejects +1 byte.
    let file = open_read_only(&file_path).unwrap();
    let bytes = read_bounded_from_file(file, None, 7_819)
        .unwrap()
        .expect("exact cap with None hint should succeed");
    assert_eq!(bytes.len(), 7_819);
    assert_eq!(bytes.capacity(), 7_820);

    let file = open_read_only(&file_path).unwrap();
    assert_eq!(read_bounded_from_file(file, None, 7_818).unwrap(), None);

    // Empty file with zero cap succeeds.
    let empty_path = dir.path().join("empty");
    fs::write(&empty_path, b"").unwrap();
    let file = open_read_only(&empty_path).unwrap();
    assert_eq!(
        read_bounded_from_file(file, Some(0), 0).unwrap(),
        Some(Vec::new())
    );
}

#[test]
fn read_bounded_preallocates_len_plus_one_and_completes_in_two_reads() {
    for &len in &[97usize, 260, 7_819] {
        let payload = vec![b'x'; len];
        let mut reader = CountingReader::new(&payload);
        let bytes = read_bounded_from_reader(&mut reader, Some(len as u64), 65_536)
            .unwrap()
            .expect("payload within limit");
        assert_eq!(bytes.len(), len);
        assert_eq!(
            reader.reads, 2,
            "expected 1 data read + 1 EOF probe for {len}-byte payload"
        );
        assert_eq!(
            bytes.capacity(),
            len + 1,
            "expected exact len + 1 preallocation with zero reallocations for {len}-byte payload"
        );
    }
}

struct CountingReader<'a> {
    data: &'a [u8],
    pos: usize,
    reads: usize,
}

impl<'a> CountingReader<'a> {
    fn new(data: &'a [u8]) -> Self {
        Self {
            data,
            pos: 0,
            reads: 0,
        }
    }
}

impl std::io::Read for CountingReader<'_> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        self.reads += 1;
        let remaining = &self.data[self.pos..];
        let n = remaining.len().min(buf.len());
        buf[..n].copy_from_slice(&remaining[..n]);
        self.pos += n;
        Ok(n)
    }
}
