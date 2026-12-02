//! Create protected directories atomically and verify their owner and ACL on reuse.
#![expect(
    unsafe_code,
    reason = "Win32 security descriptors and file handles use raw pointers"
)]

use std::{
    ffi::{OsStr, c_void},
    io,
    mem::size_of,
    os::windows::{ffi::OsStrExt as _, fs::MetadataExt as _, io::AsRawHandle as _},
    path::Path,
    ptr, slice,
};
use windows_sys::Win32::{
    Foundation::{ERROR_SUCCESS, LocalFree},
    Security::{
        Authorization::{
            ConvertSecurityDescriptorToStringSecurityDescriptorW,
            ConvertStringSecurityDescriptorToSecurityDescriptorW, GetNamedSecurityInfoW,
            GetSecurityInfo, SDDL_REVISION_1, SE_FILE_OBJECT,
        },
        DACL_SECURITY_INFORMATION, EqualSid, OWNER_SECURITY_INFORMATION, SECURITY_ATTRIBUTES,
    },
    Storage::FileSystem::{CreateDirectoryW, FILE_ATTRIBUTE_REPARSE_POINT},
};

const DIRECTORY_ACL: &str = "D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;FA;;;OW)";

struct LocalAllocation(*mut c_void);

impl Drop for LocalAllocation {
    fn drop(&mut self) {
        // SAFETY: Win32 allocated the owned descriptor or string with LocalAlloc.
        unsafe { LocalFree(self.0) };
    }
}

fn wide(value: &OsStr) -> Vec<u16> {
    value.encode_wide().chain(Some(0)).collect()
}

/// Create a private directory or verify the protected ACL on a previous one.
///
/// # Errors
///
/// Returns an error for unsafe existing paths, unexpected owners or filesystem failures.
pub fn private_directory(path: &Path) -> io::Result<()> {
    open_directory(path, DIRECTORY_ACL)
}

/// The machine service may grant read and traverse to one explicitly provisioned
/// local, domain or Microsoft Entra account. All registry credentials stay private.
///
/// # Errors
///
/// Returns an error for invalid operator SIDs or unsafe filesystem state.
pub fn operator_directory(path: &Path) -> io::Result<()> {
    let Ok(sid) = std::env::var("ABYSS_CONNECTOR_OPERATOR_SID") else {
        return private_directory(path);
    };
    // A system installation without an interactive operator retains the private default.
    if sid == "S-1-5-18" {
        return private_directory(path);
    }
    if !(sid.starts_with("S-1-5-21-") || sid.starts_with("S-1-12-1-"))
        || !sid.bytes().skip(2).all(|c| c.is_ascii_digit() || c == b'-')
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "Expected an operator account SID",
        ));
    }
    open_directory(path, &format!("{DIRECTORY_ACL}(A;OICI;0x1200a9;;;{sid})"))
}

fn open_directory(path: &Path, acl: &str) -> io::Result<()> {
    let mut descriptor = ptr::null_mut();
    // SAFETY: the UTF-16 input is terminated and the output is writable.
    if unsafe {
        ConvertStringSecurityDescriptorToSecurityDescriptorW(
            wide(OsStr::new(acl)).as_ptr(),
            SDDL_REVISION_1,
            &raw mut descriptor,
            ptr::null_mut(),
        )
    } == 0_i32
    {
        return Err(io::Error::last_os_error());
    }
    let descriptor = LocalAllocation(descriptor);
    let attributes = SECURITY_ATTRIBUTES {
        nLength: u32::try_from(size_of::<SECURITY_ATTRIBUTES>()).map_err(io::Error::other)?,
        lpSecurityDescriptor: descriptor.0,
        bInheritHandle: 0,
    };
    let name = wide(path.as_os_str());
    // SAFETY: the security attributes and path outlive this synchronous creation call.
    if unsafe { CreateDirectoryW(name.as_ptr(), &raw const attributes) } != 0_i32 {
        return Ok(());
    }
    let error = io::Error::last_os_error();
    if error.kind() != io::ErrorKind::AlreadyExists {
        return Err(error);
    }

    let metadata = path.symlink_metadata()?;
    if !metadata.is_dir() || metadata.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "Unsafe connector directory type",
        ));
    }
    validate_existing(&name, &descriptor)
}

fn validate_existing(name: &[u16], requested: &LocalAllocation) -> io::Result<()> {
    let (mut owner, mut existing) = (ptr::null_mut(), ptr::null_mut());
    // SAFETY: name is terminated and the owner SID is borrowed from the returned descriptor.
    let status = unsafe {
        GetNamedSecurityInfoW(
            name.as_ptr(),
            SE_FILE_OBJECT,
            OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
            &raw mut owner,
            ptr::null_mut(),
            ptr::null_mut(),
            ptr::null_mut(),
            &raw mut existing,
        )
    };
    if status != ERROR_SUCCESS {
        return Err(io::Error::from_raw_os_error(status.cast_signed()));
    }
    let existing = LocalAllocation(existing);
    // A fresh OS temporary file carries this process's default owner SID, also
    // accounting for the group owner used by elevated Windows processes.
    let reference = tempfile::tempfile()?;
    let (mut expected, mut reference_sd) = (ptr::null_mut(), ptr::null_mut());
    // SAFETY: reference owns the live file handle; both outputs are writable.
    let status = unsafe {
        GetSecurityInfo(
            reference.as_raw_handle(),
            SE_FILE_OBJECT,
            OWNER_SECURITY_INFORMATION,
            &raw mut expected,
            ptr::null_mut(),
            ptr::null_mut(),
            ptr::null_mut(),
            &raw mut reference_sd,
        )
    };
    if status != ERROR_SUCCESS {
        return Err(io::Error::from_raw_os_error(status.cast_signed()));
    }
    let _reference_sd = LocalAllocation(reference_sd);
    // SAFETY: both owner SIDs are borrowed from the live file security descriptors.
    if owner.is_null() || expected.is_null() || unsafe { EqualSid(owner, expected) } == 0_i32 {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "Unsafe connector directory owner",
        ));
    }
    if acl_text(&existing)? == acl_text(requested)? {
        Ok(())
    } else {
        Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "Unexpected connector directory permissions",
        ))
    }
}

fn acl_text(descriptor: &LocalAllocation) -> io::Result<String> {
    let (mut sddl, mut length) = (ptr::null_mut(), 0_u32);
    // SAFETY: existing is a live descriptor; Win32 supplies a terminated UTF-16 string and its length.
    if unsafe {
        ConvertSecurityDescriptorToStringSecurityDescriptorW(
            descriptor.0,
            SDDL_REVISION_1,
            DACL_SECURITY_INFORMATION,
            &raw mut sddl,
            &raw mut length,
        )
    } == 0_i32
    {
        return Err(io::Error::last_os_error());
    }
    let _sddl = LocalAllocation(sddl.cast());
    let length = usize::try_from(length).map_err(io::Error::other)?;
    // SAFETY: the API allocated length UTF-16 units (including the terminator).
    let actual = unsafe { slice::from_raw_parts(sddl, length) };
    Ok(String::from_utf16_lossy(actual)
        .trim_end_matches('\0')
        .replace("D:PAI(", "D:P("))
}
