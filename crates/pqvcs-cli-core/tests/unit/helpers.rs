#[cfg(windows)]
use pqvcs_cli_core::helpers::strip_windows_verbatim_prefix;
use pqvcs_cli_core::helpers::{
    prefix_eq, read_bounded, strip_repo_prefix, strip_windows_verbatim_wide,
};
use std::ffi::OsStr;
use std::fs;
use std::io;
#[cfg(windows)]
use std::path::PathBuf;
use std::path::{Path, Prefix};

#[test]
fn strip_repo_prefix_fast_path_matches_exact_without_disk() {
    let root = Path::new("/nonexistent/ord-root");
    let target = root.join("sub").join("file.txt");
    assert_eq!(
        strip_repo_prefix(&target, root, false),
        Some(Path::new("sub/file.txt"))
    );
    assert_eq!(strip_repo_prefix(root, root, false), Some(Path::new("")));
    let sibling = Path::new("/nonexistent/ord-root-other/file.txt");
    assert_eq!(strip_repo_prefix(sibling, root, false), None);
    assert_eq!(strip_repo_prefix(sibling, root, true), None);
}

#[test]
fn read_bounded_handles_empty_exact_limit_over_limit_and_extreme_bounds() {
    let f = pqvcs_cli_core::ops::test_support::fixture();
    let base = f.repo.root();

    let empty_path = base.join("empty.bin");
    fs::write(&empty_path, b"").unwrap();
    assert_eq!(read_bounded(&empty_path, 0).unwrap(), b"");
    assert_eq!(read_bounded(&empty_path, 64).unwrap(), b"");

    let exact_path = base.join("exact.bin");
    let payload = vec![b'x'; 256];
    fs::write(&exact_path, &payload).unwrap();
    assert_eq!(read_bounded(&exact_path, 256).unwrap(), payload);
    assert_eq!(read_bounded(&exact_path, u64::MAX).unwrap(), payload);

    let over_err = read_bounded(&exact_path, 255).unwrap_err();
    assert_eq!(over_err.kind(), io::ErrorKind::InvalidData);

    let one_byte_path = base.join("one.bin");
    fs::write(&one_byte_path, b"a").unwrap();
    let zero_max_err = read_bounded(&one_byte_path, 0).unwrap_err();
    assert_eq!(zero_max_err.kind(), io::ErrorKind::InvalidData);
}

#[test]
fn prefix_eq_normalizes_disk_and_unc_verbatim_prefixes() {
    assert!(prefix_eq(Prefix::Disk(b'C'), Prefix::Disk(b'c'), false));
    assert!(prefix_eq(
        Prefix::Disk(b'c'),
        Prefix::VerbatimDisk(b'C'),
        false
    ));
    assert!(prefix_eq(
        Prefix::VerbatimDisk(b'C'),
        Prefix::Disk(b'c'),
        true
    ));
    assert!(!prefix_eq(
        Prefix::Disk(b'C'),
        Prefix::VerbatimDisk(b'D'),
        true
    ));

    let srv_lo = OsStr::new("server");
    let srv_hi = OsStr::new("SERVER");
    let shr_lo = OsStr::new("share");
    let shr_hi = OsStr::new("SHARE");
    let other = OsStr::new("other");
    assert!(prefix_eq(
        Prefix::UNC(srv_lo, shr_lo),
        Prefix::VerbatimUNC(srv_hi, shr_hi),
        false
    ));
    assert!(prefix_eq(
        Prefix::VerbatimUNC(srv_hi, shr_lo),
        Prefix::UNC(srv_lo, shr_hi),
        true
    ));
    assert!(!prefix_eq(
        Prefix::UNC(srv_lo, shr_lo),
        Prefix::VerbatimUNC(srv_lo, other),
        true
    ));
    assert!(!prefix_eq(
        Prefix::Disk(b'C'),
        Prefix::UNC(srv_lo, shr_lo),
        true
    ));

    let dev_lo = OsStr::new("pipe");
    let dev_hi = OsStr::new("PIPE");
    assert!(!prefix_eq(
        Prefix::DeviceNS(dev_lo),
        Prefix::DeviceNS(dev_hi),
        false
    ));
    assert!(prefix_eq(
        Prefix::DeviceNS(dev_lo),
        Prefix::DeviceNS(dev_hi),
        true
    ));
}

#[test]
fn strip_repo_prefix_handles_case_folding_and_rejects_distinct_dirs() {
    let f = pqvcs_cli_core::ops::test_support::fixture();
    let base = f.repo.root();
    let repo_root = base.join("RepoDir");
    std::fs::create_dir(&repo_root).unwrap();

    let other_case_root = base.join("repodir");
    let other_case_file = other_case_root.join("nested").join("a.txt");
    let same_dir = std::fs::canonicalize(&other_case_root)
        .ok()
        .zip(std::fs::canonicalize(&repo_root).ok())
        .is_some_and(|(a, b)| a == b);
    if same_dir {
        assert_eq!(
            strip_repo_prefix(&other_case_file, &repo_root, true),
            Some(Path::new("nested").join("a.txt").as_path())
        );
        assert_eq!(strip_repo_prefix(&other_case_file, &repo_root, false), None);
    } else {
        std::fs::create_dir(&other_case_root).unwrap();
        assert_eq!(strip_repo_prefix(&other_case_file, &repo_root, true), None);
        assert_eq!(strip_repo_prefix(&other_case_file, &repo_root, false), None);
    }

    let sibling = base.join("RepoDir-sibling").join("a.txt");
    assert_eq!(strip_repo_prefix(&sibling, &repo_root, true), None);
    assert_eq!(strip_repo_prefix(&sibling, &repo_root, false), None);
}

#[cfg(unix)]
#[test]
fn strip_repo_prefix_rejects_symlink_to_other_dir_and_allows_case_alias_symlink() {
    use std::os::unix::fs::symlink;

    let f = pqvcs_cli_core::ops::test_support::fixture();
    let base = f.repo.root();
    let repo_root = base.join("RepoLink");
    let other_dir = base.join("OtherDir");
    std::fs::create_dir(&repo_root).unwrap();
    std::fs::create_dir(&other_dir).unwrap();

    let alias_to_other = base.join("repolink");
    // Skip only if the filesystem is case-insensitive and `repolink` already names `RepoLink`.
    if symlink(&other_dir, &alias_to_other).is_ok() {
        let file_in_other = alias_to_other.join("a.txt");
        assert_eq!(strip_repo_prefix(&file_in_other, &repo_root, true), None);
        assert_eq!(strip_repo_prefix(&file_in_other, &repo_root, false), None);
        std::fs::remove_file(&alias_to_other).unwrap();

        symlink(&repo_root, &alias_to_other).unwrap();
        let file_via_alias = alias_to_other.join("sub").join("a.txt");
        assert_eq!(
            strip_repo_prefix(&file_via_alias, &repo_root, true),
            Some(Path::new("sub/a.txt"))
        );
        assert_eq!(strip_repo_prefix(&file_via_alias, &repo_root, false), None);
    }
}

#[cfg(windows)]
#[test]
fn strip_repo_prefix_normalizes_windows_verbatim_and_drive_casing() {
    let f = pqvcs_cli_core::ops::test_support::fixture();
    let root = f.repo.root();
    let canon = std::fs::canonicalize(root).unwrap();
    let canon_str = canon.to_str().unwrap();
    let plain_str = canon_str.strip_prefix(r"\\?\").unwrap_or(canon_str);
    let plain_root = PathBuf::from(plain_str);
    let verbatim_root = PathBuf::from(format!(r"\\?\{plain_str}"));

    let target_verbatim = verbatim_root.join("dir").join("file.txt");
    assert_eq!(
        strip_repo_prefix(&target_verbatim, &plain_root, false),
        Some(Path::new(r"dir\file.txt"))
    );
    let target_plain = plain_root.join("dir").join("file.txt");
    assert_eq!(
        strip_repo_prefix(&target_plain, &verbatim_root, false),
        Some(Path::new(r"dir\file.txt"))
    );

    let mut chars = plain_str.chars();
    if let Some(drive) = chars.next() {
        let flipped = if drive.is_ascii_uppercase() {
            drive.to_ascii_lowercase()
        } else {
            drive.to_ascii_uppercase()
        };
        let rest: String = chars.collect();
        let flipped_root = PathBuf::from(format!("{flipped}{rest}"));
        let flipped_target = flipped_root.join("dir").join("file.txt");
        assert_eq!(
            strip_repo_prefix(&flipped_target, &plain_root, false),
            Some(Path::new(r"dir\file.txt"))
        );
        let flipped_verbatim = PathBuf::from(format!(r"\\?\{flipped}{rest}")).join("file.txt");
        assert_eq!(
            strip_repo_prefix(&flipped_verbatim, &plain_root, false),
            Some(Path::new("file.txt"))
        );
    }
}

#[test]
fn strip_windows_verbatim_wide_handles_drive_unc_and_unmodified_paths() {
    let strip_str = |s: &str| {
        let wide: Vec<u16> = s.encode_utf16().collect();
        strip_windows_verbatim_wide(&wide).map(|out| String::from_utf16(&out).unwrap())
    };

    // Verbatim drive paths (uppercase, lowercase, forward slash, bare drive).
    assert_eq!(
        strip_str(r"\\?\C:\Users\runner\work\.git\worktrees\wt1"),
        Some(r"C:\Users\runner\work\.git\worktrees\wt1".to_owned())
    );
    assert_eq!(
        strip_str(r"\\?\c:\work\.git"),
        Some(r"c:\work\.git".to_owned())
    );
    assert_eq!(strip_str(r"\\?\D:/work"), Some(r"D:/work".to_owned()));
    assert_eq!(strip_str(r"\\?\C:"), Some(r"C:".to_owned()));

    // Verbatim UNC paths (uppercase and lowercase).
    assert_eq!(
        strip_str(r"\\?\UNC\server\share\repo\.git"),
        Some(r"\\server\share\repo\.git".to_owned())
    );
    assert_eq!(
        strip_str(r"\\?\unc\server\share"),
        Some(r"\\server\share".to_owned())
    );

    // Non-drive, non-UNC verbatim paths must remain untouched.
    assert_eq!(strip_str(r"\\?\Volume{1234-5678}\repo"), None);
    assert_eq!(strip_str(r"\\?\GLOBALROOT\Device\HarddiskVolume1"), None);
    assert_eq!(strip_str(r"\\?\pipe\ord-test"), None);

    // Malformed or short verbatim prefixes must remain untouched.
    assert_eq!(strip_str(r"\\?\"), None);
    assert_eq!(strip_str(r"\\?\C"), None);
    assert_eq!(strip_str(r"\\?\C:foo"), None);
    assert_eq!(strip_str(r"\\?\1:\foo"), None);
    assert_eq!(strip_str(r"\\?\UNC\"), None);

    // Already-normal paths must remain untouched.
    assert_eq!(strip_str(r"C:\Users\runner\work"), None);
    assert_eq!(strip_str(r"\\server\share\repo"), None);
    assert_eq!(strip_str("/tmp/work/.git/worktrees/wt1"), None);

    // Unpaired UTF-16 surrogates are preserved intact.
    let mut wide: Vec<u16> = r"\\?\C:\dir\".encode_utf16().collect();
    wide.push(0xD800);
    let mut expected: Vec<u16> = r"C:\dir\".encode_utf16().collect();
    expected.push(0xD800);
    assert_eq!(strip_windows_verbatim_wide(&wide), Some(expected));
}

#[cfg(windows)]
#[test]
fn strip_windows_verbatim_prefix_simplifies_canonicalized_path() {
    let f = pqvcs_cli_core::ops::test_support::fixture();
    let canon = std::fs::canonicalize(f.repo.root()).unwrap();
    let simplified = strip_windows_verbatim_prefix(&canon);
    let text = simplified.to_string_lossy();
    assert!(
        !text.starts_with(r"\\?\"),
        "canonicalized path should have verbatim prefix stripped: {text}"
    );
    assert_eq!(std::fs::canonicalize(simplified.as_ref()).unwrap(), canon);
}
