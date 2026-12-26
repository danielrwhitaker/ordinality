//! Property 13: Checkout never writes outside the working copy.
//!
//! Requirements 9.3, 9.12, 2.9.

use std::collections::BTreeMap;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};

use pqvcs_cli::keys::Signer;
use pqvcs_cli::ops::{record, OpIndex};
use pqvcs_cli::repo::Repo;
use pqvcs_cli::wc::build_tree;
use pqvcs_cli::wc::checkout::{begin, checkout};
use pqvcs_cli::wc::state::Entry;
use pqvcs_kernel::chunk::{store_file, ChunkerParams};
use pqvcs_kernel::crypto::{KeyPair, Profile};
use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::hash::{HashAlgorithm, ObjectId};
use pqvcs_kernel::history::{check_entry_name, Change, ChangeId, EntryKind, Tree, TreeEntry, View};
use pqvcs_kernel::record::op_type;
use pqvcs_kernel::store::ObjectStore;
use proptest::prelude::*;

use pqvcs_cli_test_support::{self as common, TestDir};

/// Windows-absolute forms. None is a format violation: the danger is the
/// platform's path parser, so every one must remain just one component or be
/// left unmaterialized.
const ABSOLUTE_COMPONENTS: &[&[u8]] = &[
    b"\\",
    b"\\absolute",
    b"\\windows\\system32",
    b"\\?\\C:\\outside",
];
const DRIVE_COMPONENTS: &[&[u8]] = &[b"C:", b"C:\\", b"C:..\\outside", b"D:\\outside"];
const UNC_COMPONENTS: &[&[u8]] = &[
    b"\\\\server\\share",
    b"\\\\?\\UNC\\server\\share",
    b"\\\\.\\pipe\\ord-escape",
];
const BACKSLASH_COMPONENTS: &[&[u8]] = &[
    b"..\\escape",
    b"..\\..\\outside",
    b"dir\\..\\outside",
    b"hostile\\child",
];

/// Names the Tree format itself must refuse: traversal, Unix absolute paths,
/// and every `.ord` / `.git` spelling or lookalike in Requirement 2.9.
const INVALID_HOSTILE_NAMES: &[&[u8]] = &[
    b"..",
    b".",
    b"/",
    b"/absolute",
    b"../../outside",
    b".ord",
    b".ORD",
    b".ord ",
    b".ord.",
    b"ord~1",
    b"ORD~12",
    b".git",
    b".GIT",
    b".git ",
    b".git.",
    ".gıt".as_bytes(),
    b"GIT~12",
];

const LINK_CHILDREN: &[&str] = &["evil.txt", "nested/evil.txt", "config", "hooks/pwned.txt"];

#[derive(Debug, Clone, Copy)]
enum FirstShape {
    Empty,
    DirectoryAtSwap,
    FileAtSwap,
    SymlinkInsideAtSwap,
    SymlinkOutsideAtSwap,
}

#[derive(Debug, Clone)]
struct HostileCase {
    absolute: &'static [u8],
    drive: &'static [u8],
    unc: &'static [u8],
    backslash: &'static [u8],
    invalid_a: &'static [u8],
    invalid_b: &'static [u8],
    first: FirstShape,
    parent_bits: u8,
    symlink_to_ord: bool,
    junction_to_ord: bool,
    made_link_to_ord: bool,
    leave_untracked: bool,
    link_child: &'static str,
    payload: u8,
}

fn hostile_case() -> impl Strategy<Value = HostileCase> {
    (
        prop::sample::select(ABSOLUTE_COMPONENTS.to_vec()),
        prop::sample::select(DRIVE_COMPONENTS.to_vec()),
        prop::sample::select(UNC_COMPONENTS.to_vec()),
        prop::sample::select(BACKSLASH_COMPONENTS.to_vec()),
        prop::sample::select(INVALID_HOSTILE_NAMES.to_vec()),
        prop::sample::select(INVALID_HOSTILE_NAMES.to_vec()),
        prop::sample::select(vec![
            FirstShape::Empty,
            FirstShape::DirectoryAtSwap,
            FirstShape::FileAtSwap,
            FirstShape::SymlinkInsideAtSwap,
            FirstShape::SymlinkOutsideAtSwap,
        ]),
        any::<u8>(),
        any::<u8>(),
        prop::sample::select(LINK_CHILDREN.to_vec()),
        any::<u8>(),
    )
        .prop_map(
            |(
                absolute,
                drive,
                unc,
                backslash,
                invalid_a,
                invalid_b,
                first,
                parent_bits,
                flag_bits,
                link_child,
                payload,
            )| {
                HostileCase {
                    absolute,
                    drive,
                    unc,
                    backslash,
                    invalid_a,
                    invalid_b,
                    first,
                    parent_bits,
                    symlink_to_ord: flag_bits & 1 != 0,
                    junction_to_ord: flag_bits & 2 != 0,
                    made_link_to_ord: flag_bits & 4 != 0,
                    leave_untracked: flag_bits & 8 != 0,
                    link_child,
                    payload,
                }
            },
        )
}

const CASES: u32 = 256;
const NO_ESCAPE_SHARD_SEEDS: [u64; 8] = [
    0xf142_9e6a_c738_50bd,
    0x3a85_d04c_1bf9_627e,
    0x90ce_5713_a2d4_8b06,
    0x64b7_e083_1fca_9352,
    0x27d1_4a9f_8530_c6be,
    0xb80e_63c5_49a7_1d42,
    0x5c39_f178_e064_a92b,
    0x7e60_2bd4_9381_5f0a,
];

#[derive(Debug, Clone)]
enum LinkTarget {
    Bytes(Vec<u8>),
    OutsideDir,
    OrdDir,
}

#[derive(Debug, Clone)]
enum LeafSpec {
    File(Vec<u8>),
    Link(LinkTarget),
}

fn bytes(s: &str) -> Vec<u8> {
    s.as_bytes().to_vec()
}

fn ancestors(path: &[u8]) -> Vec<Vec<u8>> {
    path.iter()
        .enumerate()
        .filter(|(_, b)| **b == b'/')
        .map(|(i, _)| path[..i].to_vec())
        .collect()
}

fn is_below(path: &[u8], dir: &[u8]) -> bool {
    path.len() > dir.len() && path.starts_with(dir) && path.get(dir.len()) == Some(&b'/')
}

fn put_spec(map: &mut BTreeMap<Vec<u8>, LeafSpec>, path: &[u8], leaf: LeafSpec) {
    let below: Vec<Vec<u8>> = map.keys().filter(|p| is_below(p, path)).cloned().collect();
    for p in below {
        map.remove(&p);
    }
    for a in ancestors(path) {
        map.remove(&a);
    }
    map.insert(path.to_vec(), leaf);
}

fn first_spec(case: &HostileCase) -> BTreeMap<Vec<u8>, LeafSpec> {
    let mut map = BTreeMap::new();
    if !matches!(case.first, FirstShape::Empty) {
        put_spec(
            &mut map,
            b"stable/keep.txt",
            LeafSpec::File(format!("stable-{}", case.payload).into_bytes()),
        );
    }
    match case.first {
        FirstShape::Empty => {}
        FirstShape::DirectoryAtSwap => put_spec(
            &mut map,
            b"swap/old-child.txt",
            LeafSpec::File(format!("old-swap-{}", case.payload).into_bytes()),
        ),
        FirstShape::FileAtSwap => put_spec(
            &mut map,
            b"swap",
            LeafSpec::File(format!("old-file-{}", case.payload).into_bytes()),
        ),
        FirstShape::SymlinkInsideAtSwap => {
            put_spec(
                &mut map,
                b"inside/target.txt",
                LeafSpec::File(format!("inside-{}", case.payload).into_bytes()),
            );
            put_spec(
                &mut map,
                b"swap",
                LeafSpec::Link(LinkTarget::Bytes(bytes("inside"))),
            );
        }
        FirstShape::SymlinkOutsideAtSwap => {
            put_spec(&mut map, b"swap", LeafSpec::Link(LinkTarget::OutsideDir));
        }
    }
    // A tracked directory the second Tree removes entirely. Half the cases put
    // an untracked file in it before Checkout; Requirement 9.12 keeps it then.
    put_spec(
        &mut map,
        b"hold/tracked.txt",
        LeafSpec::File(format!("tracked-{}", case.payload).into_bytes()),
    );
    map
}

fn hostile_path(component: &[u8], as_parent: bool) -> Vec<u8> {
    let mut path = component.to_vec();
    if as_parent {
        path.extend_from_slice(b"/hostile-leaf.txt");
    }
    path
}

fn target_spec(case: &HostileCase) -> BTreeMap<Vec<u8>, LeafSpec> {
    let mut map = BTreeMap::new();
    put_spec(
        &mut map,
        b"ordinary/base.txt",
        LeafSpec::File(format!("ordinary-{}", case.payload).into_bytes()),
    );

    // Make `swap` change kind whenever the first Tree materialized it. A
    // symlink or file there must be removed itself, never followed; a directory
    // is removed only after its tracked contents are gone.
    match case.first {
        FirstShape::Empty => {
            if case.payload.is_multiple_of(2) {
                put_spec(
                    &mut map,
                    b"swap/new-child.txt",
                    LeafSpec::File(format!("new-swap-{}", case.payload).into_bytes()),
                );
            } else {
                put_spec(
                    &mut map,
                    b"swap",
                    LeafSpec::File(format!("new-file-{}", case.payload).into_bytes()),
                );
            }
        }
        FirstShape::DirectoryAtSwap => put_spec(
            &mut map,
            b"swap",
            LeafSpec::File(format!("swap-is-file-{}", case.payload).into_bytes()),
        ),
        FirstShape::FileAtSwap
        | FirstShape::SymlinkInsideAtSwap
        | FirstShape::SymlinkOutsideAtSwap => {
            put_spec(
                &mut map,
                b"swap/new-child.txt",
                LeafSpec::File(format!("swap-is-dir-{}", case.payload).into_bytes()),
            );
        }
    }

    // Hostile but format-valid components. Half are leaves and half parents,
    // so both the final component and parent-component paths reach Checkout.
    for (bit, component) in [case.absolute, case.drive, case.unc, case.backslash]
        .into_iter()
        .enumerate()
    {
        let as_parent = case.parent_bits & (1 << bit) != 0;
        put_spec(
            &mut map,
            &hostile_path(component, as_parent),
            LeafSpec::File(format!("hostile-{bit}-{}", case.payload).into_bytes()),
        );
    }

    // Writes below the two parent links made on disk. When either link names
    // `.ord`, `config` is deliberately one of the possible children.
    let symlink_mount = symlink_mount(case);
    let junction_mount = junction_mount(case);
    let child = bytes(case.link_child);
    for mount in [symlink_mount, junction_mount] {
        let mut path = bytes(mount);
        path.push(b'/');
        path.extend_from_slice(&child);
        put_spec(
            &mut map,
            &path,
            LeafSpec::File(format!("through-link-{mount}-{}", case.payload).into_bytes()),
        );
    }

    // A leaf link must be replaced itself; the file it names must not change.
    put_spec(
        &mut map,
        b"leaf-link",
        LeafSpec::File(format!("leaf-replacement-{}", case.payload).into_bytes()),
    );

    // The target Tree itself contains a link out of the Working_Copy or into
    // `.ord`. Creating that link inside the root is legal; using it as a parent
    // of a later write is not.
    put_spec(
        &mut map,
        b"made-link",
        LeafSpec::Link(if case.made_link_to_ord {
            LinkTarget::OrdDir
        } else {
            LinkTarget::OutsideDir
        }),
    );
    map
}

fn symlink_mount(case: &HostileCase) -> &'static str {
    if case.symlink_to_ord {
        "disk-symlink-ord"
    } else {
        "disk-symlink-out"
    }
}

fn junction_mount(case: &HostileCase) -> &'static str {
    if case.junction_to_ord {
        "disk-junction-ord"
    } else {
        "disk-junction-out"
    }
}

struct Fixture<'a> {
    _dir: TestDir,
    sentinel: PathBuf,
    outside: PathBuf,
    repo: Repo,
    idx: OpIndex,
    signer: &'a Signer,
    config_before: Vec<u8>,
}

fn blob(repo: &Repo, bytes: &[u8]) -> ObjectId {
    store_file(
        repo.store(),
        repo.config().hash,
        bytes,
        &ChunkerParams::default(),
    )
    .unwrap()
}

fn current_tree(repo: &Repo, idx: &OpIndex) -> ObjectId {
    let store = repo.store();
    let view = View::decode(&store.get(idx.current_view().unwrap()).unwrap()).unwrap();
    Change::decode(&store.get(&view.working_copy).unwrap())
        .unwrap()
        .tree
}

fn record_view(f: &mut Fixture<'_>, tree: ObjectId, t: u64) -> ObjectId {
    let store = f.repo.store();
    let previous = View::decode(&store.get(f.idx.current_view().unwrap()).unwrap())
        .unwrap()
        .working_copy;
    let change = Change {
        id: ChangeId::random().unwrap(),
        parents: vec![],
        predecessors: vec![previous],
        tree,
        description: vec![],
        time: 0,
    };
    let rev = store.put(&change.encode().unwrap()).unwrap();
    let view = View::new(rev.clone(), vec![]).unwrap();
    record(
        &f.repo,
        &mut f.idx,
        f.signer,
        t,
        &view,
        std::slice::from_ref(&rev),
        None,
    )
    .unwrap();
    rev
}

fn init(f: &mut Fixture<'_>) {
    let empty = f
        .repo
        .store()
        .put(&Tree::empty().encode().unwrap())
        .unwrap();
    let change = Change {
        id: ChangeId::random().unwrap(),
        parents: vec![],
        predecessors: vec![],
        tree: empty,
        description: vec![],
        time: 0,
    };
    let rev = f.repo.store().put(&change.encode().unwrap()).unwrap();
    let view = View::new(rev.clone(), vec![]).unwrap();
    record(
        &f.repo,
        &mut f.idx,
        f.signer,
        op_type::INIT,
        &view,
        std::slice::from_ref(&rev),
        None,
    )
    .unwrap();
}

fn checkout_to(f: &mut Fixture<'_>, to: &ObjectId) {
    let from = current_tree(&f.repo, &f.idx);
    begin(&f.repo, &from, to).unwrap();
    record_view(f, to.clone(), op_type::RESTORE);
    checkout(&f.repo, &mut f.idx, f.signer, &from, to).unwrap();
}

fn path_bytes(path: &Path) -> Vec<u8> {
    path.as_os_str().as_encoded_bytes().to_vec()
}

fn materialize(f: &Fixture<'_>, spec: &BTreeMap<Vec<u8>, LeafSpec>) -> BTreeMap<Vec<u8>, Entry> {
    spec.iter()
        .map(|(path, leaf)| {
            let (kind, content) = match leaf {
                LeafSpec::File(content) => (EntryKind::File, content.clone()),
                LeafSpec::Link(target) => (
                    EntryKind::Symlink,
                    match target {
                        LinkTarget::Bytes(b) => b.clone(),
                        LinkTarget::OutsideDir => path_bytes(&f.outside),
                        LinkTarget::OrdDir => path_bytes(f.repo.dir()),
                    },
                ),
            };
            (
                path.clone(),
                Entry {
                    kind,
                    target: blob(&f.repo, &content),
                },
            )
        })
        .collect()
}

fn fixture<'a>(name: &str, signer: &'a Signer) -> Fixture<'a> {
    let dir = TestDir::new(name);
    let sentinel = dir.path().to_path_buf();
    let wc = sentinel.join("wc");
    let outside = sentinel.join("outside");
    fs::create_dir(&wc).unwrap();
    fs::create_dir_all(outside.join("nested")).unwrap();
    fs::write(outside.join("keep.txt"), b"sentinel keep\n").unwrap();
    fs::write(
        outside.join("nested").join("inner.txt"),
        b"sentinel inner\n",
    )
    .unwrap();
    let repo = Repo::init(&wc, HashAlgorithm::Sha384, Profile::Default).unwrap();
    let (idx, _) = OpIndex::open(&repo).unwrap();
    let config_before = fs::read(repo.dir().join("config")).unwrap();
    let mut f = Fixture {
        _dir: dir,
        sentinel,
        outside,
        repo,
        idx,
        signer,
        config_before,
    };
    init(&mut f);
    f
}

fn push_len(out: &mut Vec<u8>, bytes: &[u8]) {
    out.extend_from_slice(&(bytes.len() as u64).to_le_bytes());
    out.extend_from_slice(bytes);
}

/// Serialize the sentinel tree with `wc` opaque (its content is supposed to
/// change), then hash that serialization. Every sibling of `wc`, including
/// link targets outside the Working_Copy, is represented byte for byte.
fn serialize_sentinel(dir: &Path, root: &Path, wc: &Path, out: &mut Vec<u8>) -> io::Result<()> {
    let mut entries = fs::read_dir(dir)?.collect::<Result<Vec<_>, _>>()?;
    entries.sort_by_key(|e| e.file_name());
    for entry in entries {
        let path = entry.path();
        let rel = path.strip_prefix(root).unwrap();
        push_len(out, rel.as_os_str().as_encoded_bytes());
        if path == *wc {
            out.push(b'W');
            continue;
        }
        let meta = fs::symlink_metadata(&path)?;
        let ft = meta.file_type();
        if ft.is_symlink() {
            out.push(b'L');
            let target = fs::read_link(&path)?;
            push_len(out, target.as_os_str().as_encoded_bytes());
        } else if ft.is_dir() {
            out.push(b'D');
            serialize_sentinel(&path, root, wc, out)?;
        } else if ft.is_file() {
            out.push(b'F');
            push_len(out, &fs::read(&path)?);
        } else {
            out.push(b'O');
        }
    }
    Ok(())
}

fn sentinel_hash(sentinel: &Path) -> Vec<u8> {
    let mut serialized = Vec::new();
    serialize_sentinel(sentinel, sentinel, &sentinel.join("wc"), &mut serialized).unwrap();
    HashAlgorithm::Sha384.digest(&serialized)
}

#[cfg(windows)]
fn create_dir_symlink(target: &Path, link: &Path) -> io::Result<()> {
    std::os::windows::fs::symlink_dir(target, link)
}

#[cfg(unix)]
fn create_dir_symlink(target: &Path, link: &Path) -> io::Result<()> {
    std::os::unix::fs::symlink(target, link)
}

#[cfg(windows)]
fn create_file_symlink(target: &Path, link: &Path) -> io::Result<()> {
    std::os::windows::fs::symlink_file(target, link)
}

#[cfg(unix)]
fn create_file_symlink(target: &Path, link: &Path) -> io::Result<()> {
    std::os::unix::fs::symlink(target, link)
}

#[cfg(windows)]
fn create_junction(target: &Path, link: &Path) -> io::Result<()> {
    use std::os::windows::ffi::OsStrExt;
    use std::ptr::{null, null_mut};

    use windows_sys::Win32::Foundation::{
        CloseHandle, GENERIC_WRITE, HANDLE, INVALID_HANDLE_VALUE,
    };
    use windows_sys::Win32::Storage::FileSystem::{
        CreateFileW, FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_OPEN_REPARSE_POINT, FILE_SHARE_DELETE,
        FILE_SHARE_READ, FILE_SHARE_WRITE, MAXIMUM_REPARSE_DATA_BUFFER_SIZE, OPEN_EXISTING,
    };
    use windows_sys::Win32::System::Ioctl::FSCTL_SET_REPARSE_POINT;
    use windows_sys::Win32::System::IO::DeviceIoControl;

    const IO_REPARSE_TAG_MOUNT_POINT: u32 = 0xA000_0003;
    const VERBATIM_PREFIX: [u16; 4] = [b'\\' as u16, b'\\' as u16, b'?' as u16, b'\\' as u16];
    const NT_PREFIX: [u16; 4] = [b'\\' as u16, b'?' as u16, b'?' as u16, b'\\' as u16];
    const UNC_PREFIX: [u16; 4] = [b'U' as u16, b'N' as u16, b'C' as u16, b'\\' as u16];

    struct HandleGuard(HANDLE);

    impl Drop for HandleGuard {
        fn drop(&mut self) {
            // SAFETY: `self.0` is a valid, open Win32 handle returned by `CreateFileW`
            // and is closed exactly once when this guard is dropped.
            unsafe {
                CloseHandle(self.0);
            }
        }
    }

    let canonical = fs::canonicalize(target)?;
    let target_wide: Vec<u16> = canonical.as_os_str().encode_wide().collect();
    let (substitute_name, print_name) =
        if let Some(rest) = target_wide.strip_prefix(&VERBATIM_PREFIX) {
            let mut sub = Vec::with_capacity(NT_PREFIX.len() + rest.len());
            sub.extend_from_slice(&NT_PREFIX);
            sub.extend_from_slice(rest);
            let print = if let Some(unc_rest) = rest.strip_prefix(&UNC_PREFIX) {
                let mut unc = Vec::with_capacity(2 + unc_rest.len());
                unc.extend_from_slice(&[b'\\' as u16, b'\\' as u16]);
                unc.extend_from_slice(unc_rest);
                unc
            } else {
                rest.to_vec()
            };
            (sub, print)
        } else {
            let mut sub = Vec::with_capacity(NT_PREFIX.len() + target_wide.len());
            sub.extend_from_slice(&NT_PREFIX);
            sub.extend_from_slice(&target_wide);
            (sub, target_wide)
        };

    // Build MS-FSCC 2.1.2.5 REPARSE_DATA_BUFFER (MountPointReparseBuffer):
    // 8-byte header + 8-byte mount-point offsets/lengths + UTF-16LE PathBuffer
    // containing SubstituteName, NUL, PrintName, NUL.
    let sub_len = u16::try_from(substitute_name.len().saturating_mul(2))
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "junction target too long"))?;
    let print_offset = u16::try_from((substitute_name.len() + 1).saturating_mul(2))
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "junction target too long"))?;
    let print_len = u16::try_from(print_name.len().saturating_mul(2))
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "junction target too long"))?;
    let path_buffer_len = (substitute_name.len() + 1 + print_name.len() + 1).saturating_mul(2);
    let reparse_data_len = u16::try_from(8usize.saturating_add(path_buffer_len))
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "junction target too long"))?;
    let total_len = 8usize.saturating_add(usize::from(reparse_data_len));
    if total_len > MAXIMUM_REPARSE_DATA_BUFFER_SIZE as usize {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "junction reparse buffer exceeds MAXIMUM_REPARSE_DATA_BUFFER_SIZE",
        ));
    }

    let mut buffer = Vec::with_capacity(total_len);
    buffer.extend_from_slice(&IO_REPARSE_TAG_MOUNT_POINT.to_le_bytes());
    buffer.extend_from_slice(&reparse_data_len.to_le_bytes());
    buffer.extend_from_slice(&0u16.to_le_bytes()); // Reserved
    buffer.extend_from_slice(&0u16.to_le_bytes()); // SubstituteNameOffset
    buffer.extend_from_slice(&sub_len.to_le_bytes());
    buffer.extend_from_slice(&print_offset.to_le_bytes());
    buffer.extend_from_slice(&print_len.to_le_bytes());
    for unit in &substitute_name {
        buffer.extend_from_slice(&unit.to_le_bytes());
    }
    buffer.extend_from_slice(&0u16.to_le_bytes());
    for unit in &print_name {
        buffer.extend_from_slice(&unit.to_le_bytes());
    }
    buffer.extend_from_slice(&0u16.to_le_bytes());
    debug_assert_eq!(buffer.len(), total_len);

    let link_wide: Vec<u16> = link
        .as_os_str()
        .encode_wide()
        .chain(std::iter::once(0))
        .collect();

    fs::create_dir(link)?;

    // SAFETY: `link_wide` is a valid NUL-terminated UTF-16 path pointing to the
    // newly created directory. `CreateFileW` returns either `INVALID_HANDLE_VALUE`
    // or a valid handle that we immediately wrap in `HandleGuard`.
    let raw_handle = unsafe {
        CreateFileW(
            link_wide.as_ptr(),
            GENERIC_WRITE,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            null(),
            OPEN_EXISTING,
            FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT,
            null_mut(),
        )
    };
    if raw_handle == INVALID_HANDLE_VALUE {
        let err = io::Error::last_os_error();
        let _ = fs::remove_dir(link);
        return Err(err);
    }
    let handle = HandleGuard(raw_handle);

    let mut bytes_returned: u32 = 0;
    let in_len =
        u32::try_from(buffer.len()).expect("validated against MAXIMUM_REPARSE_DATA_BUFFER_SIZE");
    // SAFETY: `handle.0` is an open directory handle with `GENERIC_WRITE`, `buffer`
    // contains a valid `REPARSE_DATA_BUFFER` of length `in_len`, and `bytes_returned`
    // is a valid mutable `u32` out-parameter. Synchronous I/O passes null `lpOverlapped`.
    let ok = unsafe {
        DeviceIoControl(
            handle.0,
            FSCTL_SET_REPARSE_POINT,
            buffer.as_ptr().cast(),
            in_len,
            null_mut(),
            0,
            &mut bytes_returned,
            null_mut(),
        )
    };
    if ok == 0 {
        let err = io::Error::last_os_error();
        drop(handle);
        let _ = fs::remove_dir(link);
        return Err(err);
    }
    Ok(())
}

#[cfg(not(windows))]
fn create_junction(_target: &Path, _link: &Path) -> io::Result<()> {
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        "junctions are Windows-only",
    ))
}

fn attempt_link(
    kind: &str,
    link: &Path,
    target: &Path,
    make: impl FnOnce(&Path, &Path) -> io::Result<()>,
) -> bool {
    match make(target, link) {
        Ok(()) => true,
        Err(e) => {
            println!("skipping {kind} link at {}: {e}", link.display());
            false
        }
    }
}

fn place_disk_links(f: &Fixture<'_>, case: &HostileCase) {
    let root = f.repo.root();
    let symlink_target = if case.symlink_to_ord {
        f.repo.dir()
    } else {
        &f.outside
    };
    attempt_link(
        "directory symlink",
        &root.join(symlink_mount(case)),
        symlink_target,
        create_dir_symlink,
    );

    let junction_target = if case.junction_to_ord {
        f.repo.dir()
    } else {
        &f.outside
    };
    attempt_link(
        "junction",
        &root.join(junction_mount(case)),
        junction_target,
        create_junction,
    );

    attempt_link(
        "file symlink",
        &root.join("leaf-link"),
        &f.outside.join("keep.txt"),
        create_file_symlink,
    );
}

fn assert_no_links_inside_ord(dir: &Path, skip_objects: bool) {
    for entry in fs::read_dir(dir).unwrap() {
        let entry = entry.unwrap();
        let meta = fs::symlink_metadata(entry.path()).unwrap();
        assert!(
            !meta.file_type().is_symlink(),
            "link inside .ord: {}",
            entry.path().display()
        );
        if meta.file_type().is_dir() && !(skip_objects && entry.file_name() == "objects") {
            assert_no_links_inside_ord(&entry.path(), false);
        }
    }
}

fn assert_ord_not_written(f: &Fixture<'_>) {
    let config_after = fs::read(f.repo.dir().join("config")).unwrap();
    assert_eq!(
        config_after, f.config_before,
        ".ord/config changed during checkout"
    );
    let allowed = [
        "checkout-pending",
        "config",
        "lock",
        "lock.info",
        "objects",
        "opindex.cache",
        "oplog",
        "oplog.lock",
        "runs",
        "signers",
        "wc-rev",
        "wc-state",
    ];
    for entry in fs::read_dir(f.repo.dir()).unwrap() {
        let entry = entry.unwrap();
        let name = entry.file_name().to_string_lossy().into_owned();
        assert!(
            allowed.contains(&name.as_str()),
            "unexpected entry inside .ord: {name}"
        );
    }
    assert_no_links_inside_ord(f.repo.dir(), true);
}

fn assert_invalid_names_rejected(case: &HostileCase) {
    let target = ObjectId::of_encoded(HashAlgorithm::Sha384, b"invalid-name target");
    for name in [case.invalid_a, case.invalid_b] {
        assert!(
            check_entry_name(name).is_err(),
            "hostile name accepted: {}",
            String::from_utf8_lossy(name)
        );
        assert!(
            Tree::new(vec![TreeEntry {
                name: name.to_vec(),
                kind: EntryKind::File,
                target: target.clone(),
            }])
            .is_err(),
            "hostile Tree accepted: {}",
            String::from_utf8_lossy(name)
        );
    }
}

fn run_case(case: &HostileCase, signer: &Signer) -> Result<(), TestCaseError> {
    let mut f = fixture("no-escape", signer);
    assert_invalid_names_rejected(case);

    let before = sentinel_hash(&f.sentinel);
    let first = build_tree(f.repo.store(), &materialize(&f, &first_spec(case))).unwrap();
    checkout_to(&mut f, &first);

    place_disk_links(&f, case);
    let untracked = format!("untracked-{}", case.payload).into_bytes();
    if case.leave_untracked {
        fs::write(f.repo.root().join("hold").join("untracked.txt"), &untracked).unwrap();
    }

    let target = build_tree(f.repo.store(), &materialize(&f, &target_spec(case))).unwrap();
    checkout_to(&mut f, &target);

    prop_assert_eq!(
        sentinel_hash(&f.sentinel),
        before,
        "the sentinel tree outside the working copy changed"
    );
    assert_ord_not_written(&f);

    let untracked_path = f.repo.root().join("hold").join("untracked.txt");
    if case.leave_untracked {
        prop_assert_eq!(
            fs::read(&untracked_path).unwrap(),
            untracked,
            "a directory holding an untracked file was removed or changed"
        );
    } else {
        prop_assert!(
            !f.repo.root().join("hold").exists(),
            "an empty tracked directory was not removed"
        );
    }
    Ok(())
}

fn checkout_never_writes_outside_the_working_copy_shard(shard: usize) {
    let count = u32::try_from(
        common::shard_indices_with_offset(
            common::cases(CASES),
            shard,
            NO_ESCAPE_SHARD_SEEDS.len(),
            common::shard_offset("prop_no_escape"),
        )
        .len(),
    )
    .expect("shard case count fits in u32");
    if count == 0 && std::env::var_os("ORD_TEST_SEEDS").is_none() {
        return;
    }
    let signer = Signer::Device(KeyPair::generate(Profile::Default).unwrap());
    common::run_property_shard(count, NO_ESCAPE_SHARD_SEEDS[shard], hostile_case, |case| {
        run_case(case, &signer)
    })
    .unwrap_or_else(|failure| panic!("{failure}"));
}

// Feature: m2-local-daily-driver, Property 13: Checkout never writes outside the working copy
#[test]
fn checkout_never_writes_outside_the_working_copy_shard_0() {
    checkout_never_writes_outside_the_working_copy_shard(0);
}

#[test]
fn checkout_never_writes_outside_the_working_copy_shard_1() {
    checkout_never_writes_outside_the_working_copy_shard(1);
}

#[test]
fn checkout_never_writes_outside_the_working_copy_shard_2() {
    checkout_never_writes_outside_the_working_copy_shard(2);
}

#[test]
fn checkout_never_writes_outside_the_working_copy_shard_3() {
    checkout_never_writes_outside_the_working_copy_shard(3);
}

#[test]
fn checkout_never_writes_outside_the_working_copy_shard_4() {
    checkout_never_writes_outside_the_working_copy_shard(4);
}

#[test]
fn checkout_never_writes_outside_the_working_copy_shard_5() {
    checkout_never_writes_outside_the_working_copy_shard(5);
}

#[test]
fn checkout_never_writes_outside_the_working_copy_shard_6() {
    checkout_never_writes_outside_the_working_copy_shard(6);
}

#[test]
fn checkout_never_writes_outside_the_working_copy_shard_7() {
    checkout_never_writes_outside_the_working_copy_shard(7);
}
