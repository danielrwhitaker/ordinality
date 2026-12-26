use std::ffi::{c_void, CStr};
use std::fs::File;
use std::io;
use std::mem::{size_of, size_of_val, transmute};
use std::os::windows::ffi::OsStrExt;
use std::os::windows::io::AsRawHandle;
use std::path::Path;
use std::ptr::{self, NonNull};
use std::sync::{Mutex, OnceLock};
use windows_sys::core::{BOOL, PCSTR};
use windows_sys::Win32::Foundation::{
    CloseHandle, LocalFree, ERROR_FILE_NOT_FOUND, ERROR_INSUFFICIENT_BUFFER, ERROR_PATH_NOT_FOUND,
    ERROR_SUCCESS, FARPROC, HANDLE, HLOCAL, HMODULE, WIN32_ERROR,
};
use windows_sys::Win32::Security::Authorization::{SE_FILE_OBJECT, SE_OBJECT_TYPE};
use windows_sys::Win32::Security::{
    SecurityImpersonation, TokenUser, WinBuiltinAdministratorsSid, ACL,
    OBJECT_SECURITY_INFORMATION, OWNER_SECURITY_INFORMATION, PSECURITY_DESCRIPTOR, PSID,
    SECURITY_IMPERSONATION_LEVEL, SECURITY_MAX_SID_SIZE, TOKEN_ACCESS_MASK, TOKEN_DUPLICATE,
    TOKEN_INFORMATION_CLASS, TOKEN_QUERY, TOKEN_USER, WELL_KNOWN_SID_TYPE,
};
use windows_sys::Win32::Storage::FileSystem::{
    GetFileAttributesW, FILE_ATTRIBUTE_DIRECTORY, FILE_ATTRIBUTE_REPARSE_POINT,
    INVALID_FILE_ATTRIBUTES,
};
use windows_sys::Win32::System::Threading::GetCurrentProcess;

use std::mem::{align_of, size_of};

#[test]
fn classify_dir_attributes_filters_missing_non_dir_and_reparse_points() {
    assert_eq!(
        classify_dir_attributes(INVALID_FILE_ATTRIBUTES, Some(ERROR_FILE_NOT_FOUND as i32)),
        DirPrecheck::NotRealDir
    );
    assert_eq!(
        classify_dir_attributes(INVALID_FILE_ATTRIBUTES, Some(ERROR_PATH_NOT_FOUND as i32)),
        DirPrecheck::NotRealDir
    );
    // Other errors (e.g. path-length or access errors) fall back to open_dir_handle.
    assert_eq!(
        classify_dir_attributes(INVALID_FILE_ATTRIBUTES, Some(206)),
        DirPrecheck::OpenHandle
    );
    assert_eq!(
        classify_dir_attributes(INVALID_FILE_ATTRIBUTES, None),
        DirPrecheck::OpenHandle
    );
    // Regular file (not a directory).
    assert_eq!(classify_dir_attributes(0, None), DirPrecheck::NotRealDir);
    // Directory reparse point (junction or directory symlink).
    assert_eq!(
        classify_dir_attributes(
            FILE_ATTRIBUTE_DIRECTORY | FILE_ATTRIBUTE_REPARSE_POINT,
            None
        ),
        DirPrecheck::NotRealDir
    );
    // Plain real directory.
    assert_eq!(
        classify_dir_attributes(FILE_ATTRIBUTE_DIRECTORY, None),
        DirPrecheck::OpenHandle
    );
}

#[test]
fn cached_sid_and_admin_lookups_are_stable_across_calls() {
    let user1 = current_process_sid().unwrap();
    let user2 = current_process_sid().unwrap();
    assert!(ptr::eq(user1, user2));
    assert_eq!(user1, user2);

    let admin1 = builtin_administrators_sid().unwrap();
    let admin2 = builtin_administrators_sid().unwrap();
    assert!(ptr::eq(admin1, admin2));
    assert_eq!(admin1, admin2);

    let member1 = current_token_is_admin_member().unwrap();
    let member2 = current_token_is_admin_member().unwrap();
    assert_eq!(member1, member2);
}

#[test]
fn sid_is_inline_copy_4_byte_aligned_and_bounds_checked() {
    fn assert_copy<T: Copy>() {}
    assert_copy::<Sid>();
    assert!(align_of::<Sid>() >= align_of::<u32>());
    assert!(size_of::<Sid>() >= SECURITY_MAX_SID_SIZE as usize);

    assert_eq!(
        validate_sid_len(0).unwrap_err().kind(),
        io::ErrorKind::InvalidData
    );
    assert_eq!(
        validate_sid_len(SECURITY_MAX_SID_SIZE).unwrap(),
        SECURITY_MAX_SID_SIZE
    );
    assert_eq!(
        validate_sid_len(SECURITY_MAX_SID_SIZE + 1)
            .unwrap_err()
            .kind(),
        io::ErrorKind::InvalidData
    );

    let everyone = parse_sid("S-1-1-0").unwrap();
    let copy = everyone;
    assert_eq!(everyone, copy);
    assert!(everyone.byte_len() > 0 && everyone.byte_len() <= SECURITY_MAX_SID_SIZE as usize);
}
